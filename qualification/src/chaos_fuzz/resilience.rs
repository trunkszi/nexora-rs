//! Peer resets and receive deadlines that must stay local to one exchange.
use std::{
    cell::Cell,
    io::Write,
    net::TcpStream,
    os::fd::{AsRawFd, IntoRawFd},
    rc::Rc,
    time::Duration,
};

use liburing::ops::{
    Timeout,
    net::{prep_close, prep_recv},
};
use nexora::{
    Completion, Error, HttpClient, IoUringSocket, Proactor, Request, SocketState, SubmissionContext,
};

use super::{
    harness::{HARNESS, Harness, Mode, Outcome, Report, expect, operation, until, watch_sigpipe},
    peer::{SilentPeer, pair, read_some, reset},
    service::{Loopback, NEVER, client_config, pattern, retire, serve, stop},
};

const TURN_BUDGET: Duration = Duration::from_secs(5);

/// Resets connections while either side of the runtime is still sending.
///
/// # Errors
/// Returns setup errors or a reset that the runtime did not observe.
pub fn peer_reset_sigpipe(harness: &mut Harness, resets: u64) -> Outcome<Report> {
    let sigpipes = watch_sigpipe()?;
    let share = resets.div_ceil(Mode::ALL.len() as u64 * 2);
    let mut observed = 0;
    for mode in Mode::ALL {
        observed += reset_uploads(harness, mode, share)?;
        observed += reset_downloads(harness, mode, share)?;
    }
    let mut report = Report::default();
    report.set("resets", observed);
    report.set("sigpipes", sigpipes());
    Ok(report)
}

fn reset_uploads(harness: &mut Harness, mode: Mode, count: u64) -> Outcome<u64> {
    let peer = SilentPeer::bind()?;
    let mut ring = harness.ring(mode)?;
    let mut client = HttpClient::new(&mut ring, client_config(1, NEVER)?)?;
    let body = pattern(count, 2 * 1024 * 1024);
    let failures = Rc::new(Cell::new(0));
    for round in 0..count {
        let seen = Rc::clone(&failures);
        client.submit(
            &mut ring,
            Request::post(&peer.url(), body.clone())?,
            move |_, _, result| {
                if result.is_err() {
                    seen.set(seen.get() + 1);
                }
            },
        )?;
        let mut stream = None;
        let mut chunk = [0; 4096];
        let failed = until(TURN_BUDGET, || {
            client.drive(&mut ring)?;
            if stream.is_none() {
                stream = peer.accept()?;
            }
            if let Some(mut open) = stream.take() {
                match read_some(&mut open, &mut chunk)? {
                    // Unread data and a closed receive side both force a reset.
                    Some(0) => stream = Some(open),
                    _ => reset(open)?,
                }
            }
            Ok(failures.get() > round)
        })?;
        expect(failed, "an upload survived its peer's reset")?;
    }
    client.shutdown_with(&mut ring, &mut super::chaos::reject)?;
    drop(client);
    harness.retire(ring);
    Ok(failures.get())
}

fn reset_downloads(harness: &mut Harness, mode: Mode, count: u64) -> Outcome<u64> {
    let mut ring = harness.ring(mode)?;
    let mut server = serve(&mut ring, 9, Loopback::default(), None)?;
    let mut observed = 0;
    for _ in 0..count {
        let mut stream = TcpStream::connect(server.local_addr())?;
        stream.write_all(b"GET /large HTTP/1.1\r\nHost: localhost\r\n\r\n")?;
        stream.set_nonblocking(true)?;
        let mut chunk = [0; 4096];
        let started = until(TURN_BUDGET, || {
            ring.tick(&mut server)?;
            server.drive(&mut ring)?;
            Ok(read_some(&mut stream, &mut chunk)? != Some(0))
        })?;
        expect(started, "the response did not start")?;
        reset(stream)?;
        let retired = until(TURN_BUDGET, || {
            ring.tick(&mut server)?;
            server.drive(&mut ring)?;
            Ok(server.active_connections() == 0)
        })?;
        expect(retired, "a reset connection stayed open")?;
        observed += 1;
    }
    stop(&mut ring, &mut server)?;
    drop(server);
    harness.retire(ring);
    Ok(observed)
}

/// Expires receives and stream deadlines, then reuses the same connection.
///
/// # Errors
/// Returns setup errors or a deadline that did not expire.
pub fn read_timeout_keeps_socket(harness: &mut Harness, timeouts: u64) -> Outcome<Report> {
    let share = timeouts.div_ceil(Mode::ALL.len() as u64 * 2);
    let (mut expired, mut destroyed) = (0, 0);
    for mode in Mode::ALL {
        for outcome in [
            expire_receives(harness, mode, share)?,
            expire_streams(harness, mode, share)?,
        ] {
            expired += outcome.0;
            destroyed += outcome.1;
        }
    }
    let mut report = Report::default();
    report.set("timeouts", expired);
    report.set("destroyed_sockets", destroyed);
    Ok(report)
}

/// Sends bytes that no request asked for and checks who receives them.
///
/// A client must not treat data that arrived before a request was sent as the
/// response to that request (RFC 9112, section 9.2). `surplus` places the extra
/// response in the same segment as a valid one; otherwise it reaches the
/// connection while it is idle.
///
/// # Errors
/// Returns setup errors or a first exchange that did not complete.
pub fn unsolicited_response(harness: &mut Harness) -> Outcome<Report> {
    const EXPECTED: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
    const EXTRA: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nextra";
    const SECOND: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond";
    let (mut probes, mut misattributed) = (0, 0);
    for mode in Mode::ALL {
        for surplus in [true, false] {
            let peer = SilentPeer::bind()?;
            let mut ring = harness.ring(mode)?;
            let mut client = HttpClient::new(&mut ring, client_config(1, NEVER)?)?;
            let bodies: Rc<std::cell::RefCell<Vec<Vec<u8>>>> = Rc::default();
            let submit = |ring: &mut Proactor, client: &mut HttpClient| -> Outcome<()> {
                let sink = Rc::clone(&bodies);
                client.submit(ring, Request::get(&peer.url())?, move |_, _, result| {
                    if let Ok(response) = result {
                        sink.borrow_mut().push(response.body.as_slice().to_vec());
                    }
                })?;
                Ok(())
            };
            submit(&mut ring, &mut client)?;
            let mut stream = None;
            let mut chunk = [0; 1024];
            let requested = until(TURN_BUDGET, || {
                client.drive(&mut ring)?;
                match &mut stream {
                    None => stream = peer.accept()?,
                    Some(open) => return Ok(read_some(open, &mut chunk)? != Some(0)),
                }
                Ok(false)
            })?;
            let Some(mut stream) = stream.filter(|_| requested) else {
                return expect(false, "the first request did not arrive")
                    .map(|()| Report::default());
            };
            if surplus {
                stream.write_all(&[EXPECTED, EXTRA].concat())?;
            } else {
                stream.write_all(EXPECTED)?;
            }
            let answered = until(TURN_BUDGET, || {
                client.drive(&mut ring)?;
                Ok(!bodies.borrow().is_empty())
            })?;
            expect(answered, "the first response did not arrive")?;
            if !surplus {
                stream.write_all(EXTRA)?;
            }
            // Both variants give the client time to consume the extra bytes.
            until(Duration::from_millis(50), || {
                client.drive(&mut ring)?;
                Ok(false)
            })?;
            submit(&mut ring, &mut client)?;
            // The client may reuse the connection or replace it. Either way the
            // peer answers the second request once, after receiving it.
            let mut streams = vec![stream];
            let answered = until(TURN_BUDGET, || {
                client.drive(&mut ring)?;
                streams.extend(peer.accept()?);
                for open in &mut streams {
                    if read_some(open, &mut chunk)?.is_some_and(|count| count != 0) {
                        open.write_all(SECOND)?;
                    }
                }
                Ok(bodies.borrow().len() > 1)
            })?;
            expect(answered, "the second response did not arrive")?;
            probes += 1;
            let body = bodies.borrow()[1].clone();
            if body != b"second" {
                misattributed += 1;
                eprintln!(
                    "{mode:?} surplus={surplus}: the second request received {:?} on {} \
                     connection(s)",
                    String::from_utf8_lossy(&body),
                    streams.len()
                );
            }
            client.shutdown_with(&mut ring, &mut super::chaos::reject)?;
            drop(client);
            harness.retire(ring);
        }
    }
    let mut report = Report::default();
    report.set("probes", probes);
    report.set("misattributed_responses", misattributed);
    Ok(report)
}

const RECEIVE: u64 = 10;
const DEADLINE: u64 = 11;
const CLOSE: u64 = 12;

/// Results of the harness operations, indexed by payload.
#[derive(Default)]
struct Results {
    receive: Option<i32>,
    deadline: Option<i32>,
    close: Option<i32>,
}
impl Results {
    fn collect(&mut self, ring: &mut Proactor) -> Outcome<()> {
        ring.tick(
            &mut |completion: Completion, _: &mut SubmissionContext<'_>| {
                match completion.operation_id.payload().raw() {
                    RECEIVE => self.receive = Some(completion.result),
                    DEADLINE => self.deadline = Some(completion.result),
                    CLOSE => self.close = Some(completion.result),
                    other => return Err(liburing::UringError::InvalidPayload(other)),
                }
                Ok(())
            },
        )?;
        Ok(())
    }
}

fn arm_receive(ring: &mut Proactor, socket: &mut IoUringSocket) -> Outcome<()> {
    socket.begin_op()?;
    let fd = socket.fd().ok_or(Error::ConnectionClosed)?;
    let (target, length) = socket
        .rx_buffer_mut()
        .map(|buffer| (buffer.as_mut_ptr(), buffer.len()))
        .ok_or(Error::ConnectionClosed)?;
    ring.prepare_sqe_with(operation(HARNESS, RECEIVE)?, |sqe| {
        // SAFETY: `sqe` is exclusive here. The socket keeps its descriptor and
        // buffer until the in-flight operation counted by `begin_op` completes.
        unsafe { prep_recv(sqe, fd, target, length, 0) }
    })?;
    Ok(())
}

fn expire_receives(harness: &mut Harness, mode: Mode, count: u64) -> Outcome<(u64, u64)> {
    let mut ring = harness.ring(mode)?;
    let (mut near, far) = pair()?;
    let mut socket = IoUringSocket::new(far.as_raw_fd(), 4096, 4096)?;
    // The socket owns the descriptor from here on.
    let _owned = far.into_raw_fd();
    socket.begin_connect()?;
    socket.connect_completed(true)?;
    let (mut expired, mut destroyed) = (0, 0);
    for round in 0..count {
        let mut results = Results::default();
        let deadline = Timeout::new(Duration::from_millis(2))?;
        arm_receive(&mut ring, &mut socket)?;
        ring.prepare_sqe_with(operation(HARNESS, DEADLINE)?, |sqe| {
            // SAFETY: `sqe` is exclusive here and `deadline` lives until its
            // completion is collected below.
            unsafe { deadline.prepare(sqe) }
        })?;
        until(TURN_BUDGET, || {
            results.collect(&mut ring)?;
            Ok(results.deadline.is_some())
        })?;
        expect(
            results.deadline == Some(-libc::ETIME) && results.receive.is_none(),
            "the receive deadline did not expire first",
        )?;
        ring.cancel(operation(HARNESS, RECEIVE)?)?;
        until(TURN_BUDGET, || {
            results.collect(&mut ring)?;
            Ok(results.receive.is_some())
        })?;
        expect(
            results.receive == Some(-libc::ECANCELED),
            "the expired receive was not cancelled",
        )?;
        expired += 1;
        let closing = socket.complete_op()?;

        let message = pattern(round + 1, 512);
        near.write_all(&message)?;
        results.receive = None;
        arm_receive(&mut ring, &mut socket)?;
        until(TURN_BUDGET, || {
            results.collect(&mut ring)?;
            Ok(results.receive.is_some())
        })?;
        socket.complete_op()?;
        let received = results
            .receive
            .and_then(|count| usize::try_from(count).ok());
        let intact = received
            .zip(socket.rx_buffer())
            .is_some_and(|(count, buffer)| buffer.get(..count) == Some(message.as_slice()));
        destroyed += u64::from(closing || !intact || socket.state() != SocketState::Connected);
    }
    close(&mut ring, &mut socket)?;
    drop(socket);
    harness.retire(ring);
    Ok((expired, destroyed))
}

fn close(ring: &mut Proactor, socket: &mut IoUringSocket) -> Outcome<()> {
    expect(socket.request_close(), "an idle socket refused to close")?;
    let fd = socket.fd().ok_or(Error::ConnectionClosed)?;
    ring.prepare_sqe_with(operation(HARNESS, CLOSE)?, |sqe| {
        // SAFETY: `sqe` is exclusive here. No other operation uses the
        // descriptor, and `close_started` transfers its ownership once.
        unsafe { prep_close(sqe, fd) }
    })?;
    socket.close_started()?;
    let mut results = Results::default();
    until(TURN_BUDGET, || {
        results.collect(ring)?;
        Ok(results.close.is_some())
    })?;
    expect(results.close == Some(0), "the socket did not close")?;
    Ok(socket.close_completed()?)
}

fn expire_streams(harness: &mut Harness, mode: Mode, count: u64) -> Outcome<(u64, u64)> {
    let mut ring = harness.ring(mode)?;
    let service = Loopback::default();
    let held = service.held();
    let mut server = serve(&mut ring, 9, service, None)?;
    let origin = format!("http://{}", server.local_addr());
    let mut config = client_config(1, Duration::from_millis(100))?;
    config.prefer_http2 = true;
    config.http2_prior_knowledge = true;
    let mut client = HttpClient::new(&mut ring, config)?;
    let (mut expired, mut destroyed) = (0, 0);
    let mut sockets = Vec::new();
    for round in 0..count {
        let outcome = Rc::new(Cell::new(None));
        let slot = Rc::clone(&outcome);
        client.submit(
            &mut ring,
            Request::get(&format!("{origin}/hold"))?,
            move |_, _, result| slot.set(Some(matches!(result, Err(Error::Timeout)))),
        )?;
        until(TURN_BUDGET, || {
            server.drive(&mut ring)?;
            client.drive_with(&mut ring, &mut server)?;
            Ok(outcome.get().is_some())
        })?;
        expect(
            outcome.get() == Some(true) && held.borrow().len() == 1,
            "the held stream did not reach its deadline",
        )?;
        held.borrow_mut().clear();
        expired += 1;

        let body = pattern(round + 1, 512);
        let echoed = Rc::new(Cell::new(None));
        let slot = Rc::clone(&echoed);
        let expected = body.clone();
        client.submit(
            &mut ring,
            Request::post(&format!("{origin}/echo"), body)?,
            move |_, _, result| {
                slot.set(Some(
                    result.is_ok_and(|reply| reply.body.as_slice() == expected),
                ));
            },
        )?;
        until(TURN_BUDGET, || {
            server.drive(&mut ring)?;
            client.drive_with(&mut ring, &mut server)?;
            Ok(echoed.get().is_some())
        })?;
        sockets.push(connected_ports(server.local_addr().port())?);
        let kept = sockets.first() == sockets.last();
        destroyed += u64::from(echoed.get() != Some(true) || !kept);
    }
    retire(&mut ring, &mut client, &mut server)?;
    drop((client, server));
    harness.retire(ring);
    Ok((expired, destroyed))
}

/// Client ports connected to `server`, read from the kernel socket table.
fn connected_ports(server: u16) -> Outcome<Vec<String>> {
    const ESTABLISHED: &str = "01";
    let suffix = format!(":{server:04X}");
    let table = std::fs::read_to_string("/proc/self/net/tcp")?;
    Ok(table
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            let (local, remote, state) = (fields.get(1)?, fields.get(2)?, fields.get(3)?);
            (remote.ends_with(&suffix) && *state == ESTABLISHED).then(|| (*local).to_owned())
        })
        .collect())
}
