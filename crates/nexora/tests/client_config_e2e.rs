//! Real loopback request/response limits and TLS identity separation.
//! The SNI probe replaces only the server handshake with a ClientHello parser.

#[path = "support/sni.rs"]
mod sni;
mod support;

use std::{
    cell::RefCell,
    io::{ErrorKind, Read, Write},
    net::{IpAddr, Ipv4Addr, Shutdown, TcpListener, TcpStream},
    rc::Rc,
    time::Duration,
};

use nexora::{
    AlpnProtocol, Bytes, Error, HttpClient, HttpServer, HttpService, Request, RequestContext,
    Responder, Response, Version, proto::ProtoError,
};
use support::{IntoCheck, Slot, TestResult, check};

struct Observe {
    requests: Rc<RefCell<Vec<Request>>>,
    response: Bytes,
}

impl Observe {
    fn new(response: Bytes) -> Self {
        Self {
            requests: Rc::new(RefCell::new(Vec::new())),
            response,
        }
    }
}

impl HttpService for Observe {
    fn call(
        &mut self,
        _: &mut RequestContext,
        request: Request,
        responder: Responder,
    ) -> nexora::Result<()> {
        self.requests.borrow_mut().push(request);
        responder.respond(Response::ok(self.response.clone()))
    }
}

#[test]
fn e2e_lifecycle_scenario_upload_and_response_limits_are_independent() -> TestResult {
    let _exclusive = support::exclusive();
    for protocol in [Version::Http11, Version::Http2] {
        for (receive_cap, upload_cap, response_length) in [
            (0, usize::MAX, 0),
            (0, usize::MAX, 1),
            (0, 64, 0),
            (0, 63, 0),
            (1, 64, 1),
        ] {
            let mut ring = support::proactor().t()?;
            let service = Observe::new(Bytes::copy_from_slice(&vec![b'r'; response_length]));
            let observed = Rc::clone(&service.requests);
            let mut server = HttpServer::bind(
                &mut ring,
                support::ephemeral(),
                support::server_config(3).t()?,
                service,
            )
            .t()?;
            let mut config = support::client_config(1, 2).t()?;
            config.http2_prior_knowledge = protocol == Version::Http2;
            config.max_body_size = receive_cap;
            config.max_request_body_size = upload_cap;
            let mut client = HttpClient::new(&mut ring, config).t()?;
            let result = Slot::new();
            let completion = result.clone();
            let body = Bytes::copy_from_slice(&[b'u'; 64]);
            let request = Request::post(
                &format!("http://127.0.0.1:{}/upload", server.local_addr().port()),
                body.clone(),
            )
            .t()?;
            client
                .submit(&mut ring, request, move |_, _, outcome| {
                    completion.set(outcome)
                })
                .t()?;
            check(
                support::drive_until(
                    &mut ring,
                    |ring| {
                        server.drive(ring)?;
                        client.drive_with(ring, &mut server)?;
                        Ok(result.calls() != 0)
                    },
                    Duration::from_secs(2),
                )
                .t()?,
                "independent body limits did not settle",
            )?;
            let outcome = result.take().ok_or("missing limit result")?;
            if upload_cap < body.len() {
                check(
                    matches!(outcome, Err(Error::BodyTooLarge { size: 64, max: 63 })),
                    "upload cap error",
                )?;
                check(
                    observed.borrow().is_empty(),
                    "oversized upload reached the handler",
                )?;
            } else {
                let requests = observed.borrow();
                check(
                    requests.len() == 1,
                    "upload must reach the handler exactly once",
                )?;
                check(
                    requests[0].body == body,
                    "receive cap changed the uploaded body",
                )?;
                check(requests[0].version == protocol, "expected wire protocol")?;
                if response_length > receive_cap {
                    check(
                        matches!(outcome, Err(Error::BodyTooLarge { size: 1, max: 0 })),
                        "response cap error",
                    )?;
                } else {
                    check(
                        outcome.t()?.body.len() == response_length,
                        "response below the receive cap",
                    )?;
                }
            }
            client.shutdown_with(&mut ring, &mut server).t()?;
            server.drive(&mut ring).t()?;
            check(
                result.calls() == 1,
                "body-limit completion must be terminal",
            )?;
        }
    }
    Ok(())
}

#[test]
fn e2e_scenario_tls_name_override_preserves_http_authority_and_verification() -> TestResult {
    let _exclusive = support::exclusive();
    for protocol in [AlpnProtocol::Http11, AlpnProtocol::Http2] {
        for tls_name in [None, Some("localhost"), Some("wrong.invalid")] {
            let mut ring = support::proactor().t()?;
            let identity = support::localhost_identity(&[protocol]).t()?;
            let mut server_config = support::server_config(3).t()?;
            server_config.tls = Some(identity.server);
            let service = Observe::new(Bytes::from_static(b"accepted"));
            let observed = Rc::clone(&service.requests);
            let mut server =
                HttpServer::bind(&mut ring, support::ephemeral(), server_config, service).t()?;
            let port = server.local_addr().port();
            let mut config = support::client_config(1, 2).t()?;
            config.prefer_http2 = protocol == AlpnProtocol::Http2;
            config.tls_config = Some(identity.client);
            config.tls_server_name = tls_name.map(String::from);
            let mut client = HttpClient::new(&mut ring, config).t()?;
            client.resolve_host(
                "origin.invalid",
                port,
                vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            );
            let result = Slot::new();
            let completion = result.clone();
            let request = Request::get(&format!("https://origin.invalid:{port}/authority")).t()?;
            client
                .submit(&mut ring, request, move |_, _, outcome| {
                    completion.set(outcome)
                })
                .t()?;
            check(
                support::drive_until(
                    &mut ring,
                    |ring| {
                        server.drive(ring)?;
                        client.drive_with(ring, &mut server)?;
                        Ok(result.calls() != 0)
                    },
                    Duration::from_secs(2),
                )
                .t()?,
                "TLS name override did not settle",
            )?;
            let outcome = result.take().ok_or("missing TLS result")?;
            if tls_name == Some("localhost") {
                check(
                    outcome.t()?.body.as_slice() == b"accepted",
                    "trusted override must succeed",
                )?;
                let requests = observed.borrow();
                check(
                    requests.len() == 1,
                    "one request after successful verification",
                )?;
                let request = &requests[0];
                let authority = format!("origin.invalid:{port}");
                check(
                    request.uri.authority() == authority,
                    "TLS name replaced HTTP authority",
                )?;
                if protocol == AlpnProtocol::Http11 {
                    check(
                        request.header("host") == Some(authority.as_str()),
                        "default Host must retain the URI authority",
                    )?;
                    check(request.version == Version::Http11, "HTTP/1.1 route")?;
                } else {
                    check(request.version == Version::Http2, "HTTP/2 :authority route")?;
                }
            } else {
                check(
                    matches!(outcome, Err(Error::Proto(ProtoError::Tls(_)))),
                    "hostname verification must reject mismatches",
                )?;
                check(
                    observed.borrow().is_empty(),
                    "unverified request reached the handler",
                )?;
            }
            client.shutdown_with(&mut ring, &mut server).t()?;
            server.drive(&mut ring).t()?;
            check(result.calls() == 1, "TLS name result must be terminal")?;
        }
    }
    Ok(())
}

#[test]
fn integration_scenario_tls_override_is_sent_as_client_hello_sni() -> TestResult {
    let _exclusive = support::exclusive();
    let listener = TcpListener::bind(support::ephemeral()).t()?;
    listener.set_nonblocking(true).t()?;
    let port = listener.local_addr().t()?.port();
    let mut ring = support::proactor().t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.tls_server_name = Some(String::from("localhost"));
    let mut client = HttpClient::new(&mut ring, config).t()?;
    client.resolve_host(
        "origin.invalid",
        port,
        vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
    );
    let result = Slot::new();
    let completion = result.clone();
    client
        .submit(
            &mut ring,
            Request::get(&format!("https://origin.invalid:{port}/sni")).t()?,
            move |_, _, outcome| completion.set(outcome),
        )
        .t()?;
    let mut peer = None;
    let mut acceptor = sni::SniProbe::new().t()?;
    let mut seen = None;
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                let Some(stream) = accept_peer(&listener, &mut peer)? else {
                    return Ok(false);
                };
                match acceptor.read_tls(stream) {
                    Ok(_) => {}
                    Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(false),
                    Err(error) => return Err(Error::Io(error)),
                }
                if let Some(name) = acceptor.server_name() {
                    seen = Some(name);
                    Ok(true)
                } else {
                    Ok(false)
                }
            },
            Duration::from_secs(2),
        )
        .t()?,
        "ClientHello did not arrive",
    )?;
    check(
        seen.as_deref() == Some("localhost"),
        "SNI must use the configured TLS name",
    )?;
    client.shutdown(&mut ring);
    check(
        result.calls() == 1,
        "unfinished SNI probe must settle once on shutdown",
    )?;
    Ok(())
}

#[test]
fn https_upload_restarts_after_send() -> TestResult {
    let _exclusive = support::exclusive();
    for override_h2 in [false, true] {
        let mut ring = support::proactor().t()?;
        let identity = support::localhost_identity(&[AlpnProtocol::Http11]).t()?;
        let mut cfg = support::server_config(3).t()?;
        cfg.tls = Some(identity.server);
        let service = Observe::new(Bytes::new());
        let seen = Rc::clone(&service.requests);
        let mut server = HttpServer::bind(&mut ring, support::ephemeral(), cfg, service).t()?;
        let mut config = support::client_config(1, 2).t()?;
        config.prefer_http2 = false;
        config.tls_server_name = Some("localhost".into());
        config.tls_config = Some(if override_h2 {
            identity.client.with_alpn(&[AlpnProtocol::Http2])
        } else {
            identity.client
        });
        let mut client = HttpClient::new(&mut ring, config).t()?;
        let body = Bytes::copy_from_slice(&vec![42; 196609]);
        let req = Request::post(&format!("https://{}/", server.local_addr()), body.clone()).t()?;
        let result = Slot::new();
        let done = result.clone();
        client
            .submit(&mut ring, req, move |_, _, r| done.set(r))
            .t()?;
        let settled = support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                client.drive_with(ring, &mut server)?;
                Ok(result.calls() > 0)
            },
            Duration::from_secs(2),
        )
        .t()?;
        client.shutdown_with(&mut ring, &mut server).t()?;
        check(settled, "HTTPS upload stalled")?;
        result.take().ok_or("missing response")?.t()?;
        assert_eq!(seen.borrow()[0].body, body);
        assert_eq!(seen.borrow()[0].version, Version::Http11);
    }
    Ok(())
}

#[test]
fn dns_failure_preserves_fifo_and_reason() -> TestResult {
    let _exclusive = support::exclusive();
    let dns = support::MockDns::spawn(support::DnsPlan::nxdomain()).t()?;
    let mut ring = support::proactor().t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.dns_servers_csv = Some(dns.servers_csv());
    let mut client = HttpClient::new(&mut ring, config).t()?;
    let seen = Rc::new(RefCell::new(Vec::new()));
    for i in 0..5 {
        let seen = Rc::clone(&seen);
        client
            .submit(
                &mut ring,
                Request::get("http://absent.test/").t()?,
                move |_, _, r| {
                    if let Err(Error::DnsResolutionFailed { reason, .. }) = r {
                        seen.borrow_mut().push((i, reason))
                    }
                },
            )
            .t()?;
    }
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                Ok(client.active_request_count() == 0)
            },
            Duration::from_secs(2),
        )
        .t()?,
        "DNS stalled",
    )?;
    client.shutdown(&mut ring);
    let seen = seen.borrow();
    assert_eq!(seen.len(), 5);
    assert_ne!(seen[0].1, "no usable address");
    for (i, (index, reason)) in seen.iter().enumerate() {
        assert_eq!(*index, i);
        assert_eq!(reason, &seen[0].1);
    }
    Ok(())
}

#[test]
fn parallel_connection_refreshes_expired_dns() -> TestResult {
    let _exclusive = support::exclusive();
    let dns =
        support::MockDns::spawn(support::DnsPlan::answer(vec![Ipv4Addr::LOCALHOST]).with_ttl(0))
            .t()?;
    let mut ring = support::proactor().t()?;
    let listener = TcpListener::bind("127.0.0.1:0").t()?;
    listener.set_nonblocking(true).t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.dns_servers_csv = Some(dns.servers_csv());
    let mut client = HttpClient::new(&mut ring, config).t()?;
    let url = format!("http://refresh.test:{}/", listener.local_addr().t()?.port());
    client
        .submit(&mut ring, Request::get(&url).t()?, |_, _, _| {})
        .t()?;
    let mut first = None;
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                if first.is_none() {
                    first = listener.accept().ok();
                }
                Ok(first.is_some() && dns.udp_queries() >= 2)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "initial connect stalled",
    )?;
    let initial = dns.udp_queries();
    let result = Slot::new();
    let done = result.clone();
    dns.set_plan(support::DnsPlan::nxdomain());
    client
        .submit(&mut ring, Request::get(&url).t()?, move |_, _, r| {
            done.set(r)
        })
        .t()?;
    let settled = support::drive_until(
        &mut ring,
        |ring| {
            client.drive(ring)?;
            Ok(result.calls() > 0)
        },
        Duration::from_secs(1),
    )
    .t()?;
    client.shutdown(&mut ring);
    assert!(settled && dns.udp_queries() > initial);
    assert!(matches!(
        result.take(),
        Some(Err(Error::DnsResolutionFailed { .. }))
    ));
    assert!(matches!(listener.accept(),Err(e) if e.kind()==ErrorKind::WouldBlock));
    Ok(())
}

#[test]
fn bad_peers_flush_before_close() -> TestResult {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor().t()?;
    let mut cfg = support::server_config(3).t()?;
    cfg.tls = Some(
        support::localhost_identity(&[AlpnProtocol::Http11])
            .t()?
            .server,
    );
    let mut server = HttpServer::bind(
        &mut ring,
        support::ephemeral(),
        cfg,
        Observe::new(Bytes::from_static(b"healthy")),
    )
    .t()?;
    let addr = server.local_addr();
    let mut tls = TcpStream::connect(addr).t()?;
    tls.write_all(&[22, 3, 3, 0, 4, 2, 0, 0, 0]).t()?;
    let mut h2 = TcpStream::connect(addr).t()?;
    h2.write_all(nexora::proto::http2::CLIENT_PREFACE).t()?;
    h2.write_all(&[0, 0, 0, 0, 0, 0, 0, 0, 1]).t()?;
    let mut good = TcpStream::connect(addr).t()?;
    good.write_all(b"GET / HTTP/1.1\r\nHost: a\r\nConnection: close\r\n\r\n")
        .t()?;
    let mut truncated = TcpStream::connect(addr).t()?;
    truncated.write_all(&[22, 3, 3, 0, 4, 1]).t()?;
    truncated.shutdown(Shutdown::Write).t()?;
    let mut peers = [tls, h2, good, truncated];
    let mut outputs = peers.each_ref().map(|_| Vec::new());
    for p in &peers {
        p.set_nonblocking(true).t()?;
    }
    let settled = support::drive_until(
        &mut ring,
        |ring| {
            server.drive(ring)?;
            ring.tick(&mut server)?;
            let mut closed = 0;
            for (p, out) in peers.iter_mut().zip(&mut outputs) {
                let mut buf = [0; 4096];
                match p.read(&mut buf) {
                    Ok(0) => closed += 1,
                    Ok(n) => out.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
            }
            Ok(closed == peers.len())
        },
        Duration::from_secs(2),
    )
    .t()?;
    check(settled, "peers did not close")?;
    assert_eq!(outputs[0][0], 21);
    assert_eq!(outputs[0][5], 2);
    let mut frames = nexora::BytesMut::new();
    frames.extend_from_slice(&outputs[1]);
    let mut goaway = false;
    while let Some(frame) = nexora::proto::http2::decode_frame(&mut frames, 16384).t()? {
        goaway |= matches!(frame, nexora::proto::http2::Http2Frame::GoAway { .. });
    }
    assert!(goaway);
    assert!(outputs[2].ends_with(b"healthy"));
    server.initiate_graceful_shutdown(&mut ring).t()?;
    ring.shutdown_with(&mut server).t()?;
    Ok(())
}

#[test]
fn queued_requests_reach_server_in_order() -> TestResult {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor().t()?;
    let service = Observe::new(Bytes::new());
    let seen = Rc::clone(&service.requests);
    let mut server = HttpServer::bind(
        &mut ring,
        support::ephemeral(),
        support::server_config(3).t()?,
        service,
    )
    .t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.pool.max_connections_per_origin = 1;
    let mut client = HttpClient::new(&mut ring, config).t()?;
    for i in 0..16 {
        client
            .submit(
                &mut ring,
                Request::get(&format!("http://{}/{i}", server.local_addr())).t()?,
                |_, _, r| assert!(r.is_ok()),
            )
            .t()?;
    }
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                client.drive_with(ring, &mut server)?;
                Ok(client.active_request_count() == 0)
            },
            Duration::from_secs(2),
        )
        .t()?,
        "queue stalled",
    )?;
    client.shutdown_with(&mut ring, &mut server).t()?;
    assert_eq!(seen.borrow().len(), 16);
    for (i, r) in seen.borrow().iter().enumerate() {
        assert_eq!(r.path(), format!("/{i}"));
    }
    Ok(())
}

#[test]
fn parallel_handshake_keeps_sibling_routable() -> TestResult {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor().t()?;
    let identity = support::localhost_identity(&[AlpnProtocol::Http11]).t()?;
    let mut server_config = support::server_config(3).t()?;
    server_config.tls = Some(identity.server);
    let service = support::Gate::new(support::GateMode::Echo);
    let held = service.held();
    let mut server =
        HttpServer::bind(&mut ring, support::ephemeral(), server_config, service).t()?;
    let port = server.local_addr().port();
    let other = Ipv4Addr::new(127, 0, 0, 2);
    let listener = TcpListener::bind((other, port)).t()?;
    listener.set_nonblocking(true).t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.tls_config = Some(identity.client);
    let mut client = HttpClient::new(&mut ring, config).t()?;
    client.resolve_host("localhost", port, vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]);
    let first = Slot::new();
    let done = first.clone();
    client
        .submit(
            &mut ring,
            Request::get(&format!("https://localhost:{port}/hold")).t()?,
            move |_, _, r| done.set(r),
        )
        .t()?;
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                client.drive_with(ring, &mut server)?;
                Ok(held.borrow().is_some())
            },
            Duration::from_secs(1),
        )
        .t()?,
        "missing first request",
    )?;
    client.resolve_host("localhost", port, vec![IpAddr::V4(other)]);
    let second = Slot::new();
    let done = second.clone();
    client
        .submit(
            &mut ring,
            Request::get(&format!("https://localhost:{port}/echo")).t()?,
            move |_, _, r| done.set(r),
        )
        .t()?;
    let mut stalled = None;
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                client.drive_with(ring, &mut server)?;
                if stalled.is_none()
                    && let Ok((socket, _)) = listener.accept()
                {
                    socket.set_nonblocking(true)?;
                    stalled = Some(socket);
                }
                let Some(socket) = stalled.as_mut() else {
                    return Ok(false);
                };
                let mut first_byte = [0];
                match socket.read(&mut first_byte) {
                    Ok(1) => Ok(first_byte == [22]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
                    Err(e) => Err(e.into()),
                    _ => Err(Error::ConnectionClosed),
                }
            },
            Duration::from_secs(1),
        )
        .t()?,
        "missing second ClientHello",
    )?;
    held.borrow_mut()
        .take()
        .ok_or("no deferred response")?
        .respond(Response::ok("first"))
        .t()?;
    let served = support::drive_until(
        &mut ring,
        |ring| {
            server.drive(ring)?;
            client.drive_with(ring, &mut server)?;
            Ok(second.calls() == 1)
        },
        Duration::from_millis(500),
    )
    .t()?;
    client.shutdown_with(&mut ring, &mut server).t()?;
    check(served, "sibling unavailable during handshake")?;
    assert_eq!(
        first.take().ok_or("no first result")?.t()?.body.as_slice(),
        b"first"
    );
    assert_eq!(
        second
            .take()
            .ok_or("no second result")?
            .t()?
            .body
            .as_slice(),
        b"ok"
    );
    Ok(())
}

fn accept_peer<'a>(
    listener: &TcpListener,
    peer: &'a mut Option<TcpStream>,
) -> nexora::Result<Option<&'a mut TcpStream>> {
    if peer.is_none() {
        match listener.accept() {
            Ok((socket, _)) => {
                socket.set_nonblocking(true)?;
                *peer = Some(socket);
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(None),
            Err(e) => return Err(e.into()),
        }
    }
    Ok(peer.as_mut())
}

fn eof_response(wire: &[u8], notify: Option<bool>) -> nexora::Result<Response> {
    use nexora::proto::{BytesMut, TlsSession};

    let _exclusive = support::exclusive();
    let listener = TcpListener::bind(support::ephemeral())?;
    listener.set_nonblocking(true)?;
    let port = listener.local_addr()?.port();
    let mut ring = support::proactor()?;
    let mut config = support::client_config(1, 2)?;
    let (scheme, mut tls) = if notify.is_some() {
        let identity = support::localhost_identity(&[AlpnProtocol::Http11])?;
        config.tls_config = Some(identity.client);
        ("https", Some(TlsSession::new_server(&identity.server)?))
    } else {
        ("http", None)
    };
    let mut client = HttpClient::new(&mut ring, config)?;
    client.resolve_host("localhost", port, vec![Ipv4Addr::LOCALHOST.into()]);
    let result = Slot::new();
    let done = result.clone();
    let request = Request::get(&format!("{scheme}://localhost:{port}/"))?;
    client.submit(&mut ring, request, move |_, _, res| done.set(res))?;
    let mut peer = None;
    let mut input = BytesMut::new();
    let mut output = BytesMut::new();
    let mut sent = false;
    let complete = support::drive_until(
        &mut ring,
        |ring| {
            client.drive(ring)?;
            if result.calls() != 0 || sent {
                return Ok(result.calls() != 0);
            }
            let Some(socket) = accept_peer(&listener, &mut peer)? else {
                return Ok(false);
            };
            let mut buf = [0; 8192];
            match socket.read(&mut buf) {
                Ok(0) => return Err(Error::ConnectionClosed),
                Ok(n) => {
                    if let Some(tls) = &mut tls {
                        tls.feed_ciphertext(&buf[..n])?;
                        tls.read_plaintext(&mut input)?;
                        tls.take_ciphertext(&mut output)?;
                    } else {
                        input.extend_from_slice(&buf[..n]);
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            let ready = input.ends_with(b"\r\n\r\n");
            if ready {
                if let Some(tls) = &mut tls {
                    assert_eq!(tls.write_plaintext(wire)?, wire.len());
                    if notify == Some(true) {
                        tls.send_close_notify();
                    }
                    tls.take_ciphertext(&mut output)?;
                } else {
                    output.extend_from_slice(wire);
                }
            }
            socket.write_all(&output)?;
            output.clear();
            if ready {
                socket.shutdown(Shutdown::Write)?;
                sent = true;
            }
            Ok(false)
        },
        Duration::from_secs(2),
    )?;
    client.shutdown(&mut ring);
    assert!(complete && sent);
    assert_eq!(result.calls(), 1);
    result.take().ok_or(Error::ConnectionClosed)?
}

#[test]
fn cleartext_eof_completes_both_versions() -> TestResult {
    for version in ["1.0", "1.1"] {
        let wire = format!("HTTP/{version} 200 OK\r\n\r\nbody");
        let response = eof_response(wire.as_bytes(), None).t()?;
        assert_eq!(response.body.as_slice(), b"body");
    }
    Ok(())
}

#[test]
fn tls_eof_accepts_close_notify() -> TestResult {
    let wire = b"HTTP/1.1 200 OK\r\n\r\nbody";
    assert_eq!(eof_response(wire, Some(true)).t()?.body.as_slice(), b"body");
    Ok(())
}

#[test]
fn tls_eof_rejects_truncation() {
    let wire = b"HTTP/1.1 200 OK\r\n\r\nbody";
    assert!(matches!(
        eof_response(wire, Some(false)),
        Err(Error::Proto(ProtoError::Tls(_)))
    ));
}
