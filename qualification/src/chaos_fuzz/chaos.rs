//! Teardown, in-flight loss, and shared-ring routing on live rings.
use std::{
    cell::{Cell, RefCell},
    io::Write,
    net::TcpStream,
    rc::Rc,
    time::Duration,
};

use nexora::{CompletionRoutes, Error, HttpClient, OriginKey, Proactor, Request, RequestId};

use super::{
    harness::{Fault, Harness, Mode, Outcome, Report, expect, until},
    peer::{SilentPeer, read_some},
    service::{Loopback, NEVER, client_config, pattern, serve, stop},
};

const TURN_BUDGET: Duration = Duration::from_secs(5);
/// Enough for a ring that already has the event it waits for.
const SHORT_BUDGET: Duration = Duration::from_millis(10);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Completed,
    Cancelled,
    TimedOut,
    Failed,
}
type Ends = Rc<RefCell<Vec<End>>>;

fn submit(
    ring: &mut Proactor,
    client: &mut HttpClient,
    request: Request,
    ends: &Ends,
) -> Outcome<RequestId> {
    let ends = Rc::clone(ends);
    Ok(client.submit(ring, request, move |_, _, result| {
        ends.borrow_mut().push(match result {
            Ok(_) => End::Completed,
            Err(Error::Cancelled) => End::Cancelled,
            Err(Error::Timeout) => End::TimedOut,
            Err(error) => {
                eprintln!("exchange failed: {error:?}");
                End::Failed
            }
        });
    })?)
}

/// Closes rings whose owners still have receives, connects, and timers armed.
///
/// # Errors
/// Returns setup errors or a callback that did not fire exactly once.
pub fn shutdown_with(harness: &mut Harness, rounds: u64) -> Outcome<Report> {
    const REQUESTS: usize = 6;
    let (mut drained, mut stalls) = (0, 0);
    for mode in Mode::ALL {
        for _ in 0..rounds {
            let peer = SilentPeer::bind()?;
            let mut ring = harness.ring(mode)?;
            let mut first = HttpClient::new(&mut ring, client_config(1, NEVER)?)?;
            let mut second = HttpClient::new(&mut ring, client_config(3, NEVER)?)?;
            let ends = Ends::default();
            for _ in 0..REQUESTS / 2 {
                submit(&mut ring, &mut first, Request::get(&peer.url())?, &ends)?;
                submit(&mut ring, &mut second, Request::get(&peer.url())?, &ends)?;
            }
            let fired = Rc::new(Cell::new(false));
            let expired = Rc::clone(&fired);
            first.set_timer(&mut ring, NEVER, move |_, _| expired.set(true))?;
            let mut streams = Vec::new();
            let ready = until(TURN_BUDGET, || {
                first.drive_with(&mut ring, &mut second)?;
                second.drive_with(&mut ring, &mut first)?;
                streams.extend(peer.accept()?);
                Ok(streams.len() == REQUESTS)
            })?;
            expect(ready, "the peer did not see every connection")?;
            let armed = ring.operation_count();
            match ring.shutdown_with(&mut CompletionRoutes::new(&mut first, &mut second)) {
                Ok(()) => drained += (armed - ring.operation_count()) as u64,
                Err(error) => {
                    eprintln!("ring teardown stalled in {mode:?}: {error}");
                    stalls += 1;
                }
            }
            for stream in &mut streams {
                late_reply(stream);
            }
            drop((first, second));
            harness.retire(ring);
            expect(!fired.get(), "teardown reported a timer expiry")?;
        }
    }
    let mut report = Report::default();
    report.set("modes", Mode::ALL.len() as u64);
    report.set("drained", drained);
    report.set("stalls", stalls);
    Ok(report)
}

/// Progress of an exchange at the moment it is lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Staged,
    Submitted,
    Requested,
    Answering,
}
impl Phase {
    const ALL: [Self; 4] = [
        Self::Staged,
        Self::Submitted,
        Self::Requested,
        Self::Answering,
    ];
}

/// Writes after the exchange ended, when a stale receive would corrupt memory.
fn late_reply(stream: &mut TcpStream) {
    // The runtime may already have closed its end, which is equally valid.
    let _closed = stream.write(&[0x3c; 32 * 1024]);
}

/// Drives one exchange to `phase` or until its callback fires.
fn advance(
    ring: &mut Proactor,
    client: &mut HttpClient,
    peer: &SilentPeer,
    phase: Phase,
    ends: &Ends,
) -> Outcome<Option<TcpStream>> {
    match phase {
        Phase::Staged => return Ok(None),
        Phase::Submitted => {
            ring.submit()?;
            return Ok(None);
        }
        Phase::Requested | Phase::Answering => {}
    }
    let mut stream: Option<TcpStream> = None;
    let mut chunk = [0; 1024];
    let reached = until(TURN_BUDGET, || {
        client.drive(ring)?;
        if !ends.borrow().is_empty() {
            return Ok(true);
        }
        match &mut stream {
            None => stream = peer.accept()?,
            Some(stream) => return Ok(read_some(stream, &mut chunk)?.is_none_or(|n| n != 0)),
        }
        Ok(false)
    })?;
    expect(reached, "the request did not reach the peer")?;
    if phase == Phase::Answering
        && let Some(stream) = &mut stream
    {
        stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 65536\r\n\r\npartial")?;
        for _ in 0..8 {
            client.drive(ring)?;
        }
    }
    Ok(stream)
}

/// Drives the client until the ring holds only operations that `allowed` permits.
///
/// Returns the operations and cancellations in excess when the budget ends.
fn settle(
    harness: &Harness,
    ring: &mut Proactor,
    client: &mut HttpClient,
    allowed: impl Fn(&HttpClient) -> usize,
) -> Outcome<usize> {
    // After the first leftover the case has failed, and a long wait in every
    // later round would only delay the report.
    let budget = if harness.is_clean() {
        TURN_BUDGET
    } else {
        SHORT_BUDGET
    };
    let mut left = 0;
    until(budget, || {
        client.drive(ring)?;
        let excess = ring.operation_count().saturating_sub(allowed(client));
        left = excess + ring.pending_cancel_count();
        Ok(left == 0)
    })?;
    Ok(left)
}

/// Retires a lost exchange, then writes to every connection it left open.
///
/// With `racing`, the peer also sends while the cancellation is in progress.
fn retire_lost(
    harness: &mut Harness,
    (ring, client): (&mut Proactor, &mut HttpClient),
    floor: usize,
    mut stream: Option<TcpStream>,
    peer: &SilentPeer,
    racing: bool,
) -> Outcome<()> {
    if racing && let Some(stream) = &mut stream {
        late_reply(stream);
    }
    // The shutdown at the end of the case cancels whatever the client still
    // has on the ring, so a leftover must be counted now. A connection that was
    // established just as its request expired may stay pooled, with one receive.
    let origin = OriginKey::from_uri(&Request::get(&peer.url())?.uri);
    let kept = settle(harness, ring, client, |client| {
        floor + client.idle_connection_count(&origin)
    })?;
    harness.record_leftover(kept);
    // The client has now freed what it wants to free. If a receive is still
    // pending, these bytes complete it and land in quarantined memory.
    interfere(stream, peer)?;
    // The peer closed every connection, so nothing may stay pooled either.
    let left = settle(harness, ring, client, |_| floor)?;
    harness.record_leftover(left.saturating_sub(kept));
    Ok(())
}

/// Writes to and closes every connection of a lost exchange.
///
/// `stream` is the connection that the case accepted, if it got that far.
fn interfere(stream: Option<TcpStream>, peer: &SilentPeer) -> Outcome<()> {
    let mut next = match stream {
        Some(stream) => Some(stream),
        None => peer.accept()?,
    };
    while let Some(mut stream) = next {
        late_reply(&mut stream);
        next = peer.accept()?;
    }
    Ok(())
}

/// Loses exchanges to cancellation, deadline expiry, and owner drop.
///
/// # Errors
/// Returns setup errors or a callback with the wrong outcome or count.
pub fn in_flight(harness: &mut Harness, mode: Mode, rounds: u64) -> Outcome<Report> {
    let mut patient_ring = harness.ring(mode)?;
    let mut hasty_ring = harness.ring(mode)?;
    let mut patient = HttpClient::new(&mut patient_ring, client_config(1, NEVER)?)?;
    let mut hasty = HttpClient::new(&mut hasty_ring, client_config(1, Duration::from_millis(2))?)?;
    let mut seen = [0_u64; 3];
    for round in 0..rounds {
        let event = (round % 3) as usize;
        let phase = Phase::ALL[(round / 3 % 4) as usize];
        // Early bytes complete the receive that late bytes are meant to find,
        // so only every other pass over all events and phases sends them.
        let racing = round / 12 % 2 == 1;
        let ends = Ends::default();
        // A connection that outlives its request stays pooled for its origin.
        // A fresh origin keeps the late bytes below away from later rounds.
        let peer = SilentPeer::bind()?;
        let request = Request::get(&peer.url())?;
        let (stream, expected) = match event {
            0 => {
                let floor = patient_ring.operation_count();
                let id = submit(&mut patient_ring, &mut patient, request, &ends)?;
                let stream = advance(&mut patient_ring, &mut patient, &peer, phase, &ends)?;
                expect(
                    patient.cancel(&mut patient_ring, id),
                    "cancel found no request",
                )?;
                let owner = (&mut patient_ring, &mut patient);
                retire_lost(harness, owner, floor, stream, &peer, racing)?;
                (None, End::Cancelled)
            }
            1 => {
                let floor = hasty_ring.operation_count();
                submit(&mut hasty_ring, &mut hasty, request, &ends)?;
                let stream = advance(&mut hasty_ring, &mut hasty, &peer, phase, &ends)?;
                until(TURN_BUDGET, || {
                    hasty.drive(&mut hasty_ring)?;
                    Ok(!ends.borrow().is_empty())
                })?;
                let owner = (&mut hasty_ring, &mut hasty);
                retire_lost(harness, owner, floor, stream, &peer, racing)?;
                (None, End::TimedOut)
            }
            _ => {
                let mut ring = harness.ring(mode)?;
                let mut client = HttpClient::new(&mut ring, client_config(1, NEVER)?)?;
                submit(&mut ring, &mut client, request, &ends)?;
                let stream = advance(&mut ring, &mut client, &peer, phase, &ends)?;
                client.shutdown_with(&mut ring, &mut reject)?;
                drop(client);
                harness.retire(ring);
                (stream, End::Cancelled)
            }
        };
        interfere(stream, &peer)?;
        if *ends.borrow() != [expected] {
            return Err(Fault::Expectation(format!(
                "round {round} in {phase:?} ended as {:?}, expected {expected:?}",
                ends.borrow()
            )));
        }
        seen[event] += 1;
    }
    patient.shutdown_with(&mut patient_ring, &mut reject)?;
    hasty.shutdown_with(&mut hasty_ring, &mut reject)?;
    drop((patient, hasty));
    harness.retire(patient_ring);
    harness.retire(hasty_ring);
    let mut report = Report::default();
    report.set("rounds", seen.iter().sum());
    report.set(
        "events",
        seen.iter().filter(|&&count| count != 0).count() as u64,
    );
    Ok(report)
}

/// Refuses completions that no case operation owns.
pub(super) fn reject(
    completion: nexora::Completion,
    _: &mut nexora::SubmissionContext<'_>,
) -> liburing::Result<()> {
    Err(liburing::UringError::UnknownOperation(
        completion.operation_id,
    ))
}

#[derive(Default)]
struct Tally {
    issued: u64,
    finished: Cell<u64>,
    misrouted: Cell<u64>,
}

/// Issues one uniquely tagged echo and checks identity and content of the reply.
fn tagged(
    ring: &mut Proactor,
    client: &mut HttpClient,
    url: &str,
    owner: u64,
    tally: &mut Rc<RefCell<Tally>>,
) -> Outcome<()> {
    let serial = tally.borrow().issued;
    tally.borrow_mut().issued += 1;
    let body = pattern(serial * 2 + owner + 1, 64 + (serial % 512) as usize);
    let request = Request::post(url, body.clone())?;
    let expected = Rc::new(Cell::new(None));
    let assigned = Rc::clone(&expected);
    let observed = Rc::clone(tally);
    let id = client.submit(ring, request, move |_, id, result| {
        let tally = observed.borrow();
        let intact = result.is_ok_and(|response| response.body.as_slice() == body)
            && expected.get() == Some(id);
        tally.finished.set(tally.finished.get() + 1);
        if !intact {
            tally.misrouted.set(tally.misrouted.get() + 1);
        }
    })?;
    assigned.set(Some(id));
    Ok(())
}

/// Shares one ring between two clients and a server under concurrent load.
///
/// The HTTP/1 client leaves first while the HTTP/2 client still has requests
/// in flight, so its retirement must not disturb the remaining owners.
///
/// # Errors
/// Returns setup or dispatch errors. An unowned completion fails dispatch.
pub fn shared_ring_routes(harness: &mut Harness, completions: u64) -> Outcome<Report> {
    const WINDOW: u64 = 16;
    let share = completions.div_ceil(Mode::ALL.len() as u64 * 2);
    let (mut finished, mut misrouted) = (0, 0);
    for mode in Mode::ALL {
        let mut ring = harness.ring(mode)?;
        let mut server = serve(&mut ring, 9, Loopback::default(), None)?;
        let url = format!("http://{}/echo", server.local_addr());
        let mut first = HttpClient::new(&mut ring, client_config(1, NEVER)?)?;
        let mut config = client_config(3, NEVER)?;
        config.prefer_http2 = true;
        config.http2_prior_knowledge = true;
        let mut second = HttpClient::new(&mut ring, config)?;
        first.set_timer(&mut ring, NEVER, |_, _| {})?;
        second.set_timer(&mut ring, NEVER, |_, _| {})?;
        let mut left = Rc::new(RefCell::new(Tally::default()));
        let mut right = Rc::new(RefCell::new(Tally::default()));
        let mut retired = false;
        let done = until(Duration::from_secs(300), || {
            for (client, tally, owner) in [(&mut first, &mut left, 0), (&mut second, &mut right, 1)]
            {
                loop {
                    let state = tally.borrow();
                    let open = state.issued - state.finished.get();
                    // The second owner stays busy past the first one's exit.
                    let target = share + owner * WINDOW;
                    if state.issued == target || open == WINDOW {
                        break;
                    }
                    drop(state);
                    tagged(&mut ring, client, &url, owner, tally)?;
                }
            }
            server.drive(&mut ring)?;
            if !retired && left.borrow().finished.get() == share {
                first.shutdown_with(
                    &mut ring,
                    &mut CompletionRoutes::new(&mut second, &mut server),
                )?;
                retired = true;
            }
            if !retired {
                first.drive_with(
                    &mut ring,
                    &mut CompletionRoutes::new(&mut second, &mut server),
                )?;
            }
            second.drive_with(
                &mut ring,
                &mut CompletionRoutes::new(&mut first, &mut server),
            )?;
            Ok(retired && right.borrow().finished.get() == share + WINDOW)
        })?;
        expect(done, "shared owners did not finish")?;
        second.shutdown_with(
            &mut ring,
            &mut CompletionRoutes::new(&mut first, &mut server),
        )?;
        stop(&mut ring, &mut server)?;
        for tally in [&left, &right] {
            finished += tally.borrow().finished.get();
            misrouted += tally.borrow().misrouted.get();
        }
        drop((first, second, server));
        harness.retire(ring);
    }
    let mut report = Report::default();
    report.set("owners", 3);
    report.set("completions", finished);
    report.set("misrouted_completions", misrouted);
    Ok(report)
}
