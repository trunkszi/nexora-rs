//! Large encrypted payloads that span many receives and flow-control windows.
use std::{
    cell::RefCell,
    net::{IpAddr, Ipv4Addr},
    rc::Rc,
    time::Duration,
};

use nexora::{
    AlpnProtocol, Bytes, Headers, HttpClient, Request, Response, WebSocketClient,
    websocket_client::{WebSocketClientConfig, WebSocketEvent},
};

use super::{
    harness::{Harness, Mode, Outcome, Report, expect, subsystem, until},
    peer::{SecureEcho, SilentPeer},
    service::{Loopback, NEVER, client_config, identity, pattern, retire, serve},
};

const TRANSFER_BUDGET: Duration = Duration::from_secs(60);
const BODIES: [usize; 2] = [65_537, 1_048_576];
const FRAME: usize = 4_194_305;

/// Uploads bodies over HTTP/1.1 and HTTP/2 with TLS and compares both copies.
///
/// # Errors
/// Returns setup, transport, or deadline errors.
pub fn large_https_upload(harness: &mut Harness) -> Outcome<Report> {
    let (mut uploads, mut largest, mut corrupted) = (0_u64, 0, 0_u64);
    let alpn = [AlpnProtocol::Http2, AlpnProtocol::Http11];
    let (server_tls, client_tls) = identity(&alpn)?;
    for mode in Mode::ALL {
        for http2 in [false, true] {
            let mut ring = harness.ring(mode)?;
            let service = Loopback::default();
            let stored = service.bodies();
            let mut server = serve(&mut ring, 9, service, Some(server_tls.clone()))?;
            let port = server.local_addr().port();
            let mut config = client_config(1, NEVER)?;
            config.prefer_http2 = http2;
            config.tls_config = Some(client_tls.clone());
            let mut client = HttpClient::new(&mut ring, config)?;
            client.resolve_host("localhost", port, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
            for length in BODIES {
                let body = pattern(uploads + 1, length);
                let reply: Rc<RefCell<Option<nexora::Result<Response>>>> = Rc::default();
                let slot = Rc::clone(&reply);
                client.submit(
                    &mut ring,
                    Request::post(&format!("https://localhost:{port}/store"), body.clone())?,
                    move |_, _, result| *slot.borrow_mut() = Some(result),
                )?;
                let done = until(TRANSFER_BUDGET, || {
                    server.drive(&mut ring)?;
                    client.drive_with(&mut ring, &mut server)?;
                    Ok(reply.borrow().is_some())
                })?;
                expect(done, format!("upload of {length} bytes timed out"))?;
                let echoed = reply.take().transpose()?;
                let received = stored.borrow_mut().pop();
                let intact = received.is_some_and(|copy| copy.as_slice() == body)
                    && echoed.is_some_and(|response| response.body.as_slice() == body);
                corrupted += u64::from(!intact);
                uploads += 1;
                largest = largest.max(length);
            }
            retire(&mut ring, &mut client, &mut server)?;
            drop((client, server));
            harness.retire(ring);
        }
    }
    let mut report = Report::default();
    report.set("uploads", uploads);
    report.set("largest_body_bytes", largest as u64);
    report.set("corrupted_bodies", corrupted);
    Ok(report)
}

/// Sends one binary frame above 4 MiB each way over TLS.
///
/// The peer is driven by hand because the runtime server caps frames at 1 MiB.
///
/// # Errors
/// Returns setup, transport, or deadline errors.
pub fn large_wss_frame(harness: &mut Harness) -> Outcome<Report> {
    let (mut frames, mut largest, mut corrupted) = (0_u64, 0, 0_u64);
    let (server_tls, client_tls) = identity(&[AlpnProtocol::Http11])?;
    for mode in Mode::ALL {
        let listener = SilentPeer::bind()?;
        let mut ring = harness.ring(mode)?;
        let mut client = WebSocketClient::new(
            &mut ring,
            WebSocketClientConfig {
                net_subsystem: subsystem(1)?,
                dns_subsystem: subsystem(2)?,
                connect_timeout: NEVER,
                max_frame_size: FRAME,
                max_message_size: FRAME,
                tls_config: Some(client_tls.clone()),
                dns_servers_csv: Some(String::from("127.0.0.1")),
                ..WebSocketClientConfig::default()
            },
        )?;
        client.resolve_host(
            "localhost",
            listener.port(),
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
        );
        let session = client.connect(
            &mut ring,
            &format!("wss://localhost:{}/stream", listener.port()),
            Headers::new(),
            |_, _, _| {},
        )?;
        let echoes: Rc<RefCell<Vec<Bytes>>> = Rc::default();
        let sink = Rc::clone(&echoes);
        client.set_message_handler(session, move |_, _, event| {
            if let WebSocketEvent::Binary(data) = event {
                sink.borrow_mut().push(data);
            }
        })?;
        let mut peer: Option<SecureEcho> = None;
        let opened = until(TRANSFER_BUDGET, || {
            client.drive(&mut ring)?;
            match &mut peer {
                Some(peer) => expect(peer.turn()?, "the peer lost the connection")?,
                None => {
                    if let Some(stream) = listener.accept()? {
                        peer = Some(SecureEcho::new(stream, &server_tls, FRAME)?);
                    }
                }
            }
            Ok(client.is_open(session))
        })?;
        let Some(mut peer) = peer.filter(|_| opened) else {
            return expect(false, "the secure WebSocket did not open").map(|()| Report::default());
        };
        let payload = pattern(frames + 1, FRAME);
        client.send_binary(&mut ring, session, payload.clone())?;
        let done = until(TRANSFER_BUDGET, || {
            client.drive(&mut ring)?;
            expect(peer.turn()?, "the peer lost the connection")?;
            Ok(!echoes.borrow().is_empty())
        })?;
        expect(done, "the large frame did not return")?;
        for copies in [&peer.received, &*echoes.borrow()] {
            for copy in copies {
                frames += 1;
                largest = largest.max(copy.len());
                corrupted += u64::from(copy.as_slice() != payload);
            }
        }
        client.shutdown_with(&mut ring, &mut super::chaos::reject)?;
        drop((client, peer));
        harness.retire(ring);
    }
    let mut report = Report::default();
    report.set("frames", frames);
    report.set("largest_frame_bytes", largest as u64);
    report.set("corrupted_frames", corrupted);
    Ok(report)
}
