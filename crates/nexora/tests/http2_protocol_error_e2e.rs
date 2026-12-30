//! A raw loopback H2 peer supplies a compressed header list beyond the receive cap.

mod support;

use std::{
    cell::RefCell,
    io::{Read, Write},
    net::TcpListener,
    rc::Rc,
    time::Duration,
};

use nexora::{
    BytesMut, Error, Http2ErrorCode, HttpClient, Request,
    proto::{
        ProtoError,
        http2::{
            CLIENT_PREFACE, HpackDecoder, HpackEncoder, Http2Frame, Http2Settings, encode_frame,
        },
    },
};
use support::{IntoCheck, TestResult, check};

#[test]
fn oversized_headers_reset_only_one_stream() -> TestResult {
    let _exclusive = support::exclusive();
    let limit = 65_536;
    let mut fields = vec![(String::from(":status"), String::from("200"))];
    fields.extend((0..80).map(|_| (String::from("x-padding"), "a".repeat(1024))));
    let mut compressed = BytesMut::new();
    HpackEncoder::default().encode(&fields, &mut compressed);
    check(
        compressed.len() < 16_384,
        "compressed block must fit one HEADERS frame",
    )?;
    check(
        matches!(HpackDecoder::new(4096, limit).decode(compressed.as_slice()), Err(ProtoError::HeaderListTooLarge { size, max }) if size > limit && max == limit),
        "decoded headers must exceed the advertised receive cap",
    )?;

    let compressed = compressed.as_slice().to_vec();
    let listener = TcpListener::bind("127.0.0.1:0").t()?;
    let address = listener.local_addr().t()?;
    let peer = std::thread::spawn(move || -> TestResult {
        let (mut socket, _) = listener.accept().t()?;
        socket.set_read_timeout(Some(Duration::from_secs(3))).t()?;
        socket.set_write_timeout(Some(Duration::from_secs(3))).t()?;
        let mut preface = [0; 24];
        socket.read_exact(&mut preface).t()?;
        check(preface == *CLIENT_PREFACE, "H2 prior-knowledge preface")?;
        let mut initial = BytesMut::new();
        encode_frame(
            &Http2Frame::Settings {
                ack: false,
                settings: Http2Settings {
                    enable_push: false,
                    ..Http2Settings::default()
                },
            },
            &mut initial,
        )
        .t()?;
        socket.write_all(initial.as_slice()).t()?;
        let mut streams = Vec::new();
        while streams.len() < 3 {
            let mut header = [0; 9];
            socket.read_exact(&mut header).t()?;
            let length = (usize::from(header[0]) << 16)
                | (usize::from(header[1]) << 8)
                | usize::from(header[2]);
            let mut payload = vec![0; length];
            socket.read_exact(&mut payload).t()?;
            if header[3] == 1 {
                let id =
                    u32::from_be_bytes([header[5], header[6], header[7], header[8]]) & 0x7fff_ffff;
                streams.push(id);
            }
        }
        check(
            streams == [1, 3, 5],
            "all three requests must be in flight on one connection",
        )?;
        let mut response = BytesMut::new();
        encode_frame(
            &Http2Frame::Headers {
                stream_id: 1,
                end_stream: true,
                end_headers: true,
                header_block: nexora::Bytes::copy_from_slice(&compressed),
            },
            &mut response,
        )
        .t()?;
        for stream_id in [3, 5] {
            encode_frame(
                &Http2Frame::Headers {
                    stream_id,
                    end_stream: true,
                    end_headers: true,
                    header_block: nexora::Bytes::from_static(&[0x88]),
                },
                &mut response,
            )
            .t()?;
        }
        socket.write_all(response.as_slice()).t()?;
        let mut frame = [0; 9];
        loop {
            socket.read_exact(&mut frame).t()?;
            let len = u32::from_be_bytes([0, frame[0], frame[1], frame[2]]) as usize;
            let mut payload = vec![0; len];
            socket.read_exact(&mut payload).t()?;
            if frame[3] == 3 {
                assert_eq!(&frame[5..], &1u32.to_be_bytes());
                assert_eq!(payload, 11u32.to_be_bytes());
                break;
            }
        }
        Ok(())
    });

    let mut ring = support::proactor().t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.http2_prior_knowledge = true;
    config.max_header_list_size = limit;
    let mut client = HttpClient::new(&mut ring, config).t()?;
    let outcomes = Rc::new(RefCell::new(Vec::new()));
    for _ in 0..3 {
        let outcomes = Rc::clone(&outcomes);
        client
            .submit(
                &mut ring,
                Request::get(&format!("http://{address}/")).t()?,
                move |_, id, result| outcomes.borrow_mut().push((id, result)),
            )
            .t()?;
    }
    let settled = support::drive_until(
        &mut ring,
        |ring| {
            client.drive(ring)?;
            Ok(outcomes.borrow().len() == 3 && peer.is_finished())
        },
        Duration::from_secs(3),
    )
    .t()?;
    client.shutdown(&mut ring);
    peer.join()
        .map_err(|_| String::from("raw H2 peer panicked"))??;
    check(
        settled && outcomes.borrow().len() == 3,
        "every affected stream must complete exactly once",
    )?;
    let expected = ProtoError::Http2StreamError {
        stream_id: 1,
        code: Http2ErrorCode::EnhanceYourCalm,
        reason: String::from("header list too large"),
    };
    let outcomes = outcomes.borrow();
    assert_eq!(outcomes.iter().filter(|(_, r)| r.is_ok()).count(), 2);
    assert!(
        outcomes
            .iter()
            .any(|(_, r)| matches!(r,Err(Error::Proto(e)) if e==&expected))
    );
    check(
        client.active_request_count() == 0,
        "all streams must retire",
    )
}

#[test]
fn saturated_h2_opens_second_connection() -> TestResult {
    use std::{io::ErrorKind, time::Instant};
    let _exclusive = support::exclusive();
    let listener = TcpListener::bind("127.0.0.1:0").t()?;
    let address = listener.local_addr().t()?;
    listener.set_nonblocking(true).t()?;
    let mut ring = support::proactor().t()?;
    let mut config = support::client_config(1, 2).t()?;
    config.http2_prior_knowledge = true;
    config.pool.max_connections_per_origin = 2;
    let mut client = HttpClient::new(&mut ring, config).t()?;
    let url = format!("http://{address}/");
    let warm = support::Slot::new();
    let done = warm.clone();
    client
        .submit(&mut ring, Request::get(&url).t()?, move |_, _, r| {
            done.set(r)
        })
        .t()?;
    let accept = |client: &mut HttpClient, ring: &mut nexora::Proactor| {
        let until = Instant::now() + Duration::from_secs(1);
        loop {
            client.drive(ring).t()?;
            match listener.accept() {
                Ok((socket, _)) => return Ok(socket),
                Err(e) if e.kind() == ErrorKind::WouldBlock && Instant::now() < until => continue,
                Err(e) => return Err(e.to_string()),
            }
        }
    };
    let mut first = accept(&mut client, &mut ring)?;
    let mut frames = BytesMut::new();
    encode_frame(
        &Http2Frame::Settings {
            ack: false,
            settings: Http2Settings {
                enable_push: false,
                max_concurrent_streams: 1,
                ..Http2Settings::default()
            },
        },
        &mut frames,
    )
    .t()?;
    encode_frame(
        &Http2Frame::Headers {
            stream_id: 1,
            end_headers: true,
            end_stream: true,
            header_block: nexora::Bytes::from_static(&[0x88]),
        },
        &mut frames,
    )
    .t()?;
    first.write_all(frames.as_slice()).t()?;
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                Ok(warm.calls() > 0)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "warmup stalled",
    )?;
    warm.take().ok_or("missing warmup")?.t()?;
    for _ in 0..3 {
        client
            .submit(&mut ring, Request::get(&url).t()?, |_, _, _| {})
            .t()?;
    }
    let mut second = accept(&mut client, &mut ring)?;
    second.set_nonblocking(true).t()?;
    let mut data = Vec::new();
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                let mut buf = [0; 4096];
                match second.read(&mut buf) {
                    Ok(n) => data.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                Ok(data.starts_with(CLIENT_PREFACE) && data.len() > CLIENT_PREFACE.len() + 9)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "second connection did not negotiate",
    )?;
    for _ in 0..10 {
        client.drive(&mut ring).t()?;
    }
    assert!(matches!(listener.accept(),Err(e) if e.kind()==ErrorKind::WouldBlock));
    client.shutdown(&mut ring);
    Ok(())
}

struct Hold(Rc<RefCell<Vec<(u32, nexora::Responder)>>>);

impl nexora::HttpService for Hold {
    fn call(
        &mut self,
        ctx: &mut nexora::RequestContext,
        _: Request,
        reply: nexora::Responder,
    ) -> nexora::Result<()> {
        self.0
            .borrow_mut()
            .push((ctx.stream_id().ok_or(Error::ConnectionClosed)?, reply));
        Ok(())
    }
}

fn request_frame(stream_id: u32, bad: bool, out: &mut BytesMut) -> TestResult {
    let mut headers = vec![
        (":method".into(), "GET".into()),
        (":scheme".into(), "http".into()),
        (":authority".into(), "localhost".into()),
        (":path".into(), "/".into()),
    ];
    if bad {
        headers.push(("content-length".into(), "4".into()));
    }
    let mut block = BytesMut::new();
    HpackEncoder::default().encode(&headers, &mut block);
    encode_frame(
        &Http2Frame::Headers {
            stream_id,
            end_headers: true,
            end_stream: true,
            header_block: block.freeze(),
        },
        out,
    )
    .t()
}

fn deferred_exchange(malformed: bool, body_len: usize) -> TestResult {
    use nexora::{Bytes, HttpServer, Response, proto::http2::decode_frame};
    let _exclusive = support::exclusive();
    let held = Rc::new(RefCell::new(Vec::new()));
    let mut ring = support::proactor().t()?;
    let mut config = support::server_config(3).t()?;
    config.max_body_size = 1024 * 1024;
    let mut server = HttpServer::bind(
        &mut ring,
        support::ephemeral(),
        config,
        Hold(Rc::clone(&held)),
    )
    .t()?;
    let mut peer = std::net::TcpStream::connect(server.local_addr()).t()?;
    let mut out = BytesMut::new();
    out.extend_from_slice(CLIENT_PREFACE);
    encode_frame(
        &Http2Frame::Settings {
            ack: false,
            settings: Http2Settings {
                initial_window_size: 4 * 1024 * 1024,
                ..Http2Settings::default()
            },
        },
        &mut out,
    )
    .t()?;
    encode_frame(
        &Http2Frame::WindowUpdate {
            stream_id: 0,
            increment: 12 * 1024 * 1024,
        },
        &mut out,
    )
    .t()?;
    request_frame(1, false, &mut out)?;
    peer.write_all(out.as_slice()).t()?;
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                ring.tick(&mut server)?;
                Ok(held.borrow().len() == 1)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "first request not deferred",
    )?;
    out.clear();
    request_frame(3, malformed, &mut out)?;
    request_frame(5, false, &mut out)?;
    peer.write_all(out.as_slice()).t()?;
    let expected = if malformed { vec![1, 5] } else { vec![1, 3, 5] };
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                ring.tick(&mut server)?;
                Ok(held.borrow().len() == expected.len() || server.active_connections() == 0)
            },
            Duration::from_secs(1),
        )
        .t()?,
        "coalesced requests stalled",
    )?;
    assert_eq!(
        held.borrow().iter().map(|(id, _)| *id).collect::<Vec<_>>(),
        expected
    );
    for (id, responder) in held.borrow_mut().drain(..) {
        assert!(!responder.is_closed());
        responder
            .respond(Response::ok(Bytes::copy_from_slice(&vec![
                id as u8;
                body_len
            ])))
            .t()?;
    }
    peer.set_nonblocking(true).t()?;
    let mut input = BytesMut::new();
    let mut resets = Vec::new();
    let mut ends = Vec::new();
    let mut lengths = [0usize; 6];
    let mut buf = [0; 32768];
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                ring.tick(&mut server)?;
                match peer.read(&mut buf) {
                    Ok(0) => return Err(Error::ConnectionClosed),
                    Ok(n) => input.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                while let Some(frame) = decode_frame(&mut input, 16384)? {
                    match frame {
                        Http2Frame::GoAway { .. } => panic!("healthy connection received GOAWAY"),
                        Http2Frame::RstStream { stream_id, .. } => resets.push(stream_id),
                        Http2Frame::Data {
                            stream_id,
                            data,
                            end_stream,
                        } => {
                            assert!(data.as_slice().iter().all(|&v| u32::from(v) == stream_id));
                            lengths[stream_id as usize] += data.len();
                            if end_stream {
                                ends.push(stream_id);
                            }
                        }
                        _ => {}
                    }
                }
                Ok(ends.len() == expected.len())
            },
            Duration::from_secs(3),
        )
        .t()?,
        "deferred responses stalled",
    )?;
    ends.sort_unstable();
    assert_eq!(ends, expected);
    for id in expected {
        assert_eq!(lengths[id as usize], body_len);
    }
    assert_eq!(resets, if malformed { vec![3] } else { vec![] });
    assert_eq!(server.active_connections(), 1);
    drop(peer);
    server.initiate_graceful_shutdown(&mut ring).t()?;
    ring.shutdown_with(&mut server).t()?;
    Ok(())
}

#[test]
fn server_resets_only_bad_stream() -> TestResult {
    deferred_exchange(true, 16)
}

#[test]
fn large_deferred_responses_drain_together() -> TestResult {
    deferred_exchange(false, 2 * 1024 * 1024)
}

#[test]
fn websocket_uses_its_own_limits() -> TestResult {
    use nexora::{Bytes, HttpServer, WebSocketMessage, proto::WebSocketCodec};
    let _exclusive = support::exclusive();
    let mut ring = support::proactor().t()?;
    let mut config = support::server_config(3).t()?;
    config.max_body_size = 1024;
    let mut server = HttpServer::bind(
        &mut ring,
        support::ephemeral(),
        config,
        support::Gate::new(support::GateMode::Echo),
    )
    .t()?
    .with_websocket_handler("/ws", support::WebSocketEcho::new());
    let mut peer = std::net::TcpStream::connect(server.local_addr()).t()?;
    peer.write_all(b"GET /ws HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n").t()?;
    let mut codec = WebSocketCodec::client_default();
    let message = WebSocketMessage::Binary(Bytes::copy_from_slice(&vec![42; 200 * 1024]));
    let mut wire = BytesMut::new();
    codec.encode_message(&message, &mut wire).t()?;
    peer.set_nonblocking(true).t()?;
    let mut input = BytesMut::new();
    let mut upgraded = false;
    let mut buf = [0; 16384];
    check(
        support::drive_until(
            &mut ring,
            |ring| {
                server.drive(ring)?;
                ring.tick(&mut server)?;
                if !wire.is_empty() {
                    match peer.write(wire.as_slice()) {
                        Ok(n) => wire.advance(n),
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                match peer.read(&mut buf) {
                    Ok(0) => return Err(Error::ConnectionClosed),
                    Ok(n) => input.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                if !upgraded
                    && let Some(i) = input.as_slice().windows(4).position(|w| w == b"\r\n\r\n")
                {
                    assert!(input.as_slice().starts_with(b"HTTP/1.1 101"));
                    input.advance(i + 4);
                    upgraded = true;
                }
                if upgraded && let Some(echo) = codec.decode_message(&mut input)? {
                    assert_eq!(echo, message);
                    return Ok(true);
                }
                Ok(false)
            },
            Duration::from_secs(2),
        )
        .t()?,
        "large websocket echo stalled",
    )?;
    drop(peer);
    server.initiate_graceful_shutdown(&mut ring).t()?;
    ring.shutdown_with(&mut server).t()?;
    Ok(())
}

#[test]
fn server_replies_to_clean_tls_eof() -> nexora::Result<()> {
    use std::{
        io::ErrorKind,
        net::{Shutdown, TcpStream},
    };

    use nexora::{AlpnProtocol, HttpServer, proto::TlsSession};
    use support::{Gate, GateMode};

    let _exclusive = support::exclusive();
    let identity = support::localhost_identity(&[AlpnProtocol::Http2])?;
    let mut ring = support::proactor()?;
    let mut config = support::server_config(3)?;
    config.tls = Some(identity.server);
    let mut server = HttpServer::bind(
        &mut ring,
        support::ephemeral(),
        config,
        Gate::new(GateMode::Echo),
    )?;
    let mut socket = TcpStream::connect(server.local_addr())?;
    socket.set_nonblocking(true)?;
    let mut tls = TlsSession::new_client(&identity.client, "localhost")?;
    let mut output = BytesMut::new();
    let mut sent_fin = false;
    assert!(support::drive_until(
        &mut ring,
        |ring| {
            if !sent_fin {
                let ready = !tls.is_handshaking();
                if ready {
                    assert_eq!(tls.alpn_protocol(), Some(AlpnProtocol::Http2));
                    tls.send_close_notify();
                }
                tls.take_ciphertext(&mut output)?;
                if !output.is_empty() {
                    match socket.write(&output) {
                        Ok(n) => output.advance(n),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                        Err(e) => return Err(e.into()),
                    }
                }
                if ready && output.is_empty() {
                    socket.shutdown(Shutdown::Write)?;
                    sent_fin = true;
                }
            }
            server.drive(ring)?;
            ring.tick(&mut server)?;
            let mut buf = [0; 16384];
            match socket.read(&mut buf) {
                Ok(0) => {
                    assert!(sent_fin);
                    tls.feed_eof()?;
                    return Ok(true);
                }
                Ok(n) => {
                    tls.feed_ciphertext(&buf[..n])?;
                    tls.read_plaintext(&mut BytesMut::new())?;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
            Ok(false)
        },
        Duration::from_secs(3)
    )?);
    server.initiate_graceful_shutdown(&mut ring)?;
    ring.shutdown_with(&mut server)?;
    Ok(())
}
