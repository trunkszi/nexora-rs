//! Protocol-seam tests for the WebSocket client.

mod support;

use std::{
    cell::RefCell,
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream},
    rc::Rc,
    time::Duration,
};

use nexora::{
    Error, Headers, HttpClient, OriginKey, Proactor, ProactorConfig, Request, Result,
    WebSocketClient, WebSocketSessionId,
    websocket_client::{WebSocketClientConfig, WebSocketEvent},
};
use nexora_proto::{
    AlpnProtocol, Bytes, BytesMut, Http1ClientCodec, Http1KeepAlive, Http1ServerCodec, Method,
    ProtoError, TlsSession, WebSocketCodec, WebSocketConfig, WebSocketHandshake, WebSocketMessage,
    WebSocketOpcode, WebSocketRole, websocket::generate_client_key,
};

/// Builds one unmasked server frame with a short payload.
fn frame(fin: bool, opcode: WebSocketOpcode, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 126);
    let mut bytes = Vec::with_capacity(2 + payload.len());
    bytes.push((if fin { 0x80 } else { 0 }) | opcode as u8);
    bytes.push(payload.len() as u8);
    bytes.extend_from_slice(payload);
    bytes
}

#[test]
fn upgrade_keeps_trailing_bytes_for_the_websocket_codec() -> Result<()> {
    let key = WebSocketHandshake::generate_key(11);
    let accept = WebSocketHandshake::compute_accept_key(&key);
    let mut wire = BytesMut::new();
    wire.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    wire.extend_from_slice(b"upgrade: websocket\r\nconnection: Upgrade\r\n");
    wire.extend_from_slice(format!("sec-websocket-accept: {accept}\r\n\r\n").as_bytes());
    wire.extend_from_slice(&frame(true, WebSocketOpcode::Text, b"hi"));

    let mut http = Http1ClientCodec::default();
    let (response, keep_alive) = match http.decode_response(&mut wire, Method::Get)? {
        Some(decoded) => decoded,
        None => {
            return Err(Error::InvalidState(String::from(
                "the complete upgrade response was not decoded",
            )));
        }
    };
    assert_eq!(keep_alive, Http1KeepAlive::Upgrade);
    WebSocketHandshake::validate_upgrade_response(&response, &key)?;
    assert_eq!(
        wire.as_slice(),
        &frame(true, WebSocketOpcode::Text, b"hi")[..]
    );

    let mut websocket = WebSocketCodec::new(WebSocketRole::Client, WebSocketConfig::default());
    assert_eq!(
        websocket.decode_message(&mut wire)?,
        Some(WebSocketMessage::Text(String::from("hi")))
    );
    assert!(wire.is_empty());
    Ok(())
}

#[test]
fn client_frames_are_masked() -> Result<()> {
    let payload = b"masked payload";
    let mut websocket = WebSocketCodec::new(WebSocketRole::Client, WebSocketConfig::default());
    let mut wire = BytesMut::new();
    websocket.encode_message(
        &WebSocketMessage::Binary(Bytes::copy_from_slice(payload)),
        &mut wire,
    )?;
    let bytes = wire.as_slice();
    assert_eq!(bytes[0] & 0x0f, WebSocketOpcode::Binary as u8);
    assert_ne!(bytes[1] & 0x80, 0, "client frames must set the mask bit");
    let mask = [bytes[2], bytes[3], bytes[4], bytes[5]];
    let unmasked: Vec<u8> = bytes[6..]
        .iter()
        .enumerate()
        .map(|(index, byte)| byte ^ mask[index % 4])
        .collect();
    assert_eq!(unmasked, payload);
    Ok(())
}

#[test]
fn fragmented_text_reassembles_around_interleaved_ping() -> Result<()> {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(&frame(false, WebSocketOpcode::Text, b"Hel"));
    wire.extend_from_slice(&frame(true, WebSocketOpcode::Ping, b"p"));
    wire.extend_from_slice(&frame(true, WebSocketOpcode::Continuation, b"lo"));

    let mut websocket = WebSocketCodec::new(WebSocketRole::Client, WebSocketConfig::default());
    assert_eq!(
        websocket.decode_message(&mut wire)?,
        Some(WebSocketMessage::Ping(Bytes::from_static(b"p")))
    );
    assert_eq!(
        websocket.decode_message(&mut wire)?,
        Some(WebSocketMessage::Text(String::from("Hello")))
    );
    Ok(())
}

#[test]
fn masked_server_frames_and_oversized_frames_are_rejected() -> Result<()> {
    let mut masked = BytesMut::new();
    masked.extend_from_slice(&[0x81, 0x81, 0, 0, 0, 0, b'x']);
    let mut websocket = WebSocketCodec::new(WebSocketRole::Client, WebSocketConfig::default());
    assert!(websocket.decode_message(&mut masked).is_err());

    let mut oversized = BytesMut::new();
    oversized.extend_from_slice(&[0x82, 127]);
    oversized.extend_from_slice(&2_000_000_u64.to_be_bytes());
    let mut websocket = WebSocketCodec::new(WebSocketRole::Client, WebSocketConfig::default());
    assert!(websocket.decode_message(&mut oversized).is_err());
    Ok(())
}

#[test]
fn fresh_client_keys_complete_a_handshake_after_interim_responses() -> Result<()> {
    let key = generate_client_key()?;
    assert_ne!(key, generate_client_key()?);
    let key = String::from_utf8_lossy(&key);
    let accept = WebSocketHandshake::compute_accept_key(&key);
    let mut wire = BytesMut::new();
    wire.extend_from_slice(b"HTTP/1.1 103 Early Hints\r\nlink: </a>\r\n\r\n");
    wire.extend_from_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    wire.extend_from_slice(b"upgrade: websocket\r\nconnection: Upgrade\r\n");
    wire.extend_from_slice(format!("sec-websocket-accept: {accept}\r\n\r\n").as_bytes());
    let mut http = Http1ClientCodec::default();
    let mut states = Vec::new();
    while let Some((response, state)) = http.decode_response(&mut wire, Method::Get)? {
        states.push((response.status.as_u16(), state));
        if state == Http1KeepAlive::Upgrade {
            WebSocketHandshake::validate_upgrade_response(&response, &key)?;
            break;
        }
    }
    assert_eq!(
        states,
        [
            (103, Http1KeepAlive::KeepAlive),
            (101, Http1KeepAlive::Upgrade)
        ]
    );
    Ok(())
}

#[test]
fn shutdown_cancels_a_pending_upgrade_once() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let port = listener.local_addr()?.port();
    let mut ring = Proactor::new(ProactorConfig::default())?;
    let mut client = WebSocketClient::new(&mut ring, WebSocketClientConfig::default())?;
    client.resolve_host(
        "Feed.Test.",
        port,
        vec![
            "127.0.0.1"
                .parse()
                .map_err(|_| Error::InvalidState(String::from("fixture address")))?,
        ],
    );
    let opened = Rc::new(RefCell::new(Vec::new()));
    let observed = Rc::clone(&opened);
    let url = format!("ws://feed.test:{port}/");
    client.connect(&mut ring, &url, Headers::new(), move |_, _, result| {
        observed.borrow_mut().push(result);
    })?;
    client.drive(&mut ring)?;
    client.shutdown(&mut ring);
    client.shutdown(&mut ring);
    assert_eq!(client.active_session_count(), 0);
    assert!(matches!(
        opened.borrow().as_slice(),
        [Err(Error::Cancelled)]
    ));
    let refused = client.connect(&mut ring, &url, Headers::new(), |_, _, _| {});
    assert!(matches!(refused, Err(Error::ConnectionClosed)));
    ring.shutdown()?;
    Ok(())
}

const BUDGET: Duration = Duration::from_secs(3);

struct WssPeer {
    id: WebSocketSessionId,
    socket: TcpStream,
    tls: TlsSession,
    events: support::Slot<WebSocketEvent>,
}

fn wss_client(ring: &mut Proactor) -> Result<(WebSocketClient, support::LocalIdentity)> {
    let identity = support::localhost_identity(&[AlpnProtocol::Http11])?;
    let config = WebSocketClientConfig {
        tls_config: Some(identity.client.clone()),
        ..WebSocketClientConfig::default()
    };
    Ok((WebSocketClient::new(ring, config)?, identity))
}

fn accept(
    ring: &mut Proactor,
    listener: &TcpListener,
    mut drive: impl FnMut(&mut Proactor) -> Result<usize>,
) -> Result<TcpStream> {
    let mut peer = None;
    assert!(support::drive_until(
        ring,
        |ring| {
            drive(ring)?;
            match listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(true)?;
                    peer = Some(socket);
                    Ok(true)
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
                Err(e) => Err(e.into()),
            }
        },
        BUDGET
    )?);
    peer.ok_or(Error::ConnectionClosed)
}

#[derive(Clone, Copy, PartialEq)]
enum Upgrade {
    Truncate,
    Open,
    MalformedTail,
}

impl WssPeer {
    fn connect(
        ring: &mut Proactor,
        client: &mut WebSocketClient,
        identity: &support::LocalIdentity,
        upgrade: Upgrade,
    ) -> Result<Self> {
        let listener = TcpListener::bind(support::ephemeral())?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        client.resolve_host("localhost", port, vec![Ipv4Addr::LOCALHOST.into()]);
        let url = format!("wss://localhost:{port}/");
        let opened = support::Slot::new();
        let outcome = opened.clone();
        let id = client.connect(ring, &url, Headers::new(), move |ctx, id, result| {
            if upgrade == Upgrade::MalformedTail && result.is_ok() {
                ctx.websocket_send(id, WebSocketMessage::Text("ready".into()));
            }
            outcome.set(result)
        })?;
        let events = support::Slot::new();
        let observed = events.clone();
        client.set_message_handler(id, move |_, _, event| observed.set(event))?;
        let mut peer = Self {
            id,
            socket: accept(ring, &listener, |ring| client.drive(ring))?,
            tls: TlsSession::new_server(&identity.server)?,
            events,
        };
        let mut http = Http1ServerCodec::default();
        let mut input = BytesMut::new();
        let mut output = BytesMut::new();
        let mut requested = false;
        assert!(support::drive_until(
            ring,
            |ring| {
                client.drive(ring)?;
                if opened.calls() != 0 {
                    return Ok(true);
                }
                if requested && upgrade == Upgrade::Truncate {
                    return Ok(false);
                }
                peer.read(&mut input)?;
                if let Some((request, _)) = http.decode_request(&mut input)? {
                    let key = WebSocketHandshake::validate_upgrade_request(&request)?;
                    requested = true;
                    if upgrade == Upgrade::Truncate {
                        peer.socket.shutdown(Shutdown::Write)?;
                        return Ok(false);
                    }
                    let mut reply = BytesMut::new();
                    http.encode_response(
                        &WebSocketHandshake::build_upgrade_response(&key),
                        &mut reply,
                    )?;
                    if upgrade == Upgrade::MalformedTail {
                        reply.extend_from_slice(b"\xc1\x00");
                    }
                    assert_eq!(peer.tls.write_plaintext(&reply)?, reply.len());
                }
                peer.flush(&mut output)?;
                Ok(false)
            },
            BUDGET
        )?);
        assert!(requested);
        assert_eq!(opened.calls(), 1);
        let result = opened.take().ok_or(Error::ConnectionClosed)?;
        if upgrade != Upgrade::Truncate {
            result?;
            assert_eq!(client.is_open(id), upgrade == Upgrade::Open);
        } else {
            assert!(matches!(result, Err(Error::Proto(ProtoError::Tls(_)))));
        }
        Ok(peer)
    }

    fn read(&mut self, input: &mut BytesMut) -> Result<()> {
        let mut buf = [0; 8192];
        match self.socket.read(&mut buf) {
            Ok(0) => return Err(Error::ConnectionClosed),
            Ok(n) => {
                self.tls.feed_ciphertext(&buf[..n])?;
                self.tls.read_plaintext(input)?;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
        Ok(())
    }

    fn flush(&mut self, output: &mut BytesMut) -> Result<()> {
        self.tls.take_ciphertext(output)?;
        if !output.is_empty() {
            match self.socket.write(output) {
                Ok(n) => output.advance(n),
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(e) => return Err(e.into()),
            }
        }
        Ok(())
    }

    fn assert_abnormal_close(&self) {
        assert_eq!(self.events.calls(), 1);
        assert!(matches!(
            self.events.take(),
            Some(WebSocketEvent::Close(None))
        ));
    }
}

#[test]
fn wss_truncation_during_upgrade() -> Result<()> {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let (mut client, identity) = wss_client(&mut ring)?;
    let peer = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Truncate)?;
    client.shutdown(&mut ring);
    assert_eq!(peer.events.calls(), 0);
    Ok(())
}

#[test]
fn wss_truncation_preserves_sibling_frames() -> Result<()> {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let (mut client, identity) = wss_client(&mut ring)?;
    let lost = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    let mut live = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    lost.socket.shutdown(Shutdown::Write)?;
    assert!(support::drive_until(
        &mut ring,
        |ring| {
            client.drive(ring)?;
            Ok(lost.events.calls() != 0)
        },
        BUDGET
    )?);
    client.send_text(&mut ring, live.id, "hello")?;
    let mut codec = WebSocketCodec::new(WebSocketRole::Server, WebSocketConfig::default());
    let mut input = BytesMut::new();
    let mut output = BytesMut::new();
    let mut replied = false;
    assert!(support::drive_until(
        &mut ring,
        |ring| {
            client.drive(ring)?;
            live.read(&mut input)?;
            if let Some(message) = codec.decode_message(&mut input)? {
                assert_eq!(message, WebSocketMessage::Text("hello".into()));
                let reply = frame(true, WebSocketOpcode::Text, b"world");
                assert_eq!(live.tls.write_plaintext(&reply)?, reply.len());
                replied = true;
            }
            live.flush(&mut output)?;
            Ok(live.events.calls() != 0)
        },
        BUDGET
    )?);
    assert!(replied && client.is_open(live.id));
    assert!(matches!(live.events.take(), Some(WebSocketEvent::Text(text)) if text == "world"));
    client.shutdown(&mut ring);
    lost.assert_abnormal_close();
    Ok(())
}

#[test]
fn wss_truncation_preserves_shared_http() -> Result<()> {
    shared_http_survives(None)
}

#[test]
fn malformed_wss_preserves_shared_http() -> Result<()> {
    shared_http_survives(Some(b"\xc1\x00"))
}

fn shared_http_survives(invalid: Option<&[u8]>) -> Result<()> {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let (mut client, identity) = wss_client(&mut ring)?;
    let mut lost = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    let mut cfg = support::client_config(3, 4)?;
    cfg.pool.max_connections_per_origin = 1;
    let mut http = HttpClient::new(&mut ring, cfg)?;
    let listener = TcpListener::bind(support::ephemeral())?;
    listener.set_nonblocking(true)?;
    let url = format!("http://{}/", listener.local_addr()?);
    for index in 0..2 {
        let request = Request::get(&url)?;
        let origin = OriginKey::from_uri(&request.uri);
        let results = support::Slot::new();
        let done = results.clone();
        http.submit(&mut ring, request, move |_, _, result| done.set(result))?;
        let mut socket = accept(&mut ring, &listener, |ring| {
            http.drive_with(ring, &mut client)
        })?;
        let mut input = Vec::new();
        assert!(support::drive_until(
            &mut ring,
            |ring| {
                http.drive_with(ring, &mut client)?;
                let mut buf = [0; 4096];
                match socket.read(&mut buf) {
                    Ok(0) => return Err(Error::ConnectionClosed),
                    Ok(n) => input.extend_from_slice(&buf[..n]),
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                    Err(e) => return Err(e.into()),
                }
                Ok(input.ends_with(b"\r\n\r\n"))
            },
            BUDGET
        )?);
        if index == 0 {
            if let Some(frame) = invalid {
                assert_eq!(lost.tls.write_plaintext(frame)?, frame.len());
                let mut output = BytesMut::new();
                lost.flush(&mut output)?;
                assert!(output.is_empty());
            } else {
                lost.socket.shutdown(Shutdown::Write)?;
            }
            assert!(support::drive_until(
                &mut ring,
                |ring| {
                    http.drive_with(ring, &mut client)?;
                    Ok(lost.events.calls() != 0)
                },
                BUDGET
            )?);
        }
        socket.write_all(b"HTTP/1.1 200 OK\r\n\r\nok")?;
        socket.shutdown(Shutdown::Write)?;
        assert!(support::drive_until(
            &mut ring,
            |ring| {
                http.drive_with(ring, &mut client)?;
                Ok(results.calls() != 0)
            },
            BUDGET
        )?);
        assert_eq!(
            results
                .take()
                .ok_or(Error::ConnectionClosed)??
                .body
                .as_slice(),
            b"ok"
        );
        assert_eq!(http.idle_connection_count(&origin), 0);
    }
    http.shutdown_with(&mut ring, &mut client)?;
    client.shutdown(&mut ring);
    lost.assert_abnormal_close();
    Ok(())
}

#[test]
fn malformed_frames_preserve_echo() -> Result<()> {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let identity = support::localhost_identity(&[AlpnProtocol::Http11])?;
    let mut client = WebSocketClient::new(
        &mut ring,
        WebSocketClientConfig {
            max_message_size: 5,
            tls_config: Some(identity.client.clone()),
            ..WebSocketClientConfig::default()
        },
    )?;
    for (suffix, status) in [
        (&b"\xc1\x00"[..], 1002),
        (&b"\x81\x01\xff"[..], 1007),
        (&b"\x82\x7f\x00\x00\x00\x00\x00\x1e\x84\x80"[..], 1009),
        (&b"\x01\x03abc\x80\x03def"[..], 1009),
    ] {
        let mut peer = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
        let events = Rc::new(RefCell::new(Vec::new()));
        let observed = events.clone();
        client.set_message_handler(peer.id, move |ctx, session, event| {
            if let WebSocketEvent::Text(text) = &event {
                session.send_text(ctx, text);
            }
            observed.borrow_mut().push(event);
        })?;
        let mut wire = frame(true, WebSocketOpcode::Text, b"Hello");
        wire.extend_from_slice(suffix);
        assert_eq!(peer.tls.write_plaintext(&wire)?, wire.len());
        let mut output = BytesMut::new();
        peer.flush(&mut output)?;
        assert!(output.is_empty());
        let replies = read_to_close(&mut ring, &mut client, &mut peer)?;
        assert_eq!(replies.len(), 2);
        assert_eq!(replies[0], WebSocketMessage::Text("Hello".into()));
        assert!(
            matches!(&replies[1], WebSocketMessage::Close(Some(close)) if close.code.as_u16() == status && close.reason.is_empty())
        );
        assert_eq!(
            *events.borrow(),
            [
                WebSocketEvent::Text("Hello".into()),
                WebSocketEvent::Close(None)
            ]
        );
    }
    client.shutdown(&mut ring);
    Ok(())
}

fn read_to_close(
    ring: &mut Proactor,
    client: &mut WebSocketClient,
    peer: &mut WssPeer,
) -> Result<Vec<WebSocketMessage>> {
    let mut input = BytesMut::new();
    assert!(support::drive_until(
        ring,
        |ring| {
            client.drive(ring)?;
            match peer.read(&mut input) {
                Err(Error::ConnectionClosed) => Ok(true),
                result => result.map(|()| false),
            }
        },
        BUDGET
    )?);
    let mut codec = WebSocketCodec::new(WebSocketRole::Server, WebSocketConfig::default());
    let mut replies = Vec::new();
    while !input.is_empty() {
        replies.push(
            codec
                .decode_message(&mut input)?
                .ok_or(Error::ConnectionClosed)?,
        );
    }
    Ok(replies)
}

#[test]
fn inline_close_preserves_sibling_order() -> Result<()> {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let (mut client, identity) = wss_client(&mut ring)?;
    let mut first = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    let mut second = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    let sibling = second.id;
    let closed = first.events.clone();
    client.set_message_handler(first.id, move |ctx, session, event| {
        if let WebSocketEvent::Text(text) = event {
            ctx.websocket_send(sibling, WebSocketMessage::Text("one".into()));
            session.send_text(ctx, text);
            ctx.websocket_send(sibling, WebSocketMessage::Text("two".into()));
            session.close(ctx, None);
            ctx.websocket_close(sibling, None);
        } else {
            closed.set(event);
        }
    })?;
    let wire = b"\x81\x05Hello\xc1\x00";
    assert_eq!(first.tls.write_plaintext(wire)?, wire.len());
    let mut output = BytesMut::new();
    first.flush(&mut output)?;
    assert!(output.is_empty());
    assert_eq!(
        read_to_close(&mut ring, &mut client, &mut first)?,
        [
            WebSocketMessage::Text("Hello".into()),
            WebSocketMessage::Close(None)
        ]
    );
    first.assert_abnormal_close();
    let mut input = BytesMut::new();
    let mut codec = WebSocketCodec::new(WebSocketRole::Server, WebSocketConfig::default());
    let mut replies = Vec::new();
    assert!(support::drive_until(
        &mut ring,
        |ring| {
            client.drive(ring)?;
            second.read(&mut input)?;
            while let Some(message) = codec.decode_message(&mut input)? {
                replies.push(message);
            }
            Ok(replies.len() == 3)
        },
        BUDGET
    )?);
    assert_eq!(
        replies,
        [
            WebSocketMessage::Text("one".into()),
            WebSocketMessage::Text("two".into()),
            WebSocketMessage::Close(None)
        ]
    );
    client.shutdown(&mut ring);
    Ok(())
}

#[test]
fn sibling_burst_keeps_drive_bounded() -> Result<()> {
    const COUNT: usize = 16_000;
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let (mut client, identity) = wss_client(&mut ring)?;
    let mut source = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    let mut sink = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::Open)?;
    let sibling = sink.id;
    let mut sequence = 0_usize;
    client.set_message_handler(source.id, move |ctx, _, event| {
        if let WebSocketEvent::Text(_) = event {
            ctx.websocket_send(sibling, WebSocketMessage::Text(sequence.to_string()));
            sequence += 1;
        } else if event == WebSocketEvent::Close(None) {
            ctx.websocket_send(sibling, WebSocketMessage::Text("end".into()));
        }
    })?;
    let mut wire = b"\x81\x01x".repeat(COUNT);
    wire.extend_from_slice(b"\xc1\x00");
    assert_eq!(source.tls.write_plaintext(&wire)?, wire.len());
    let mut output = BytesMut::new();
    source.flush(&mut output)?;
    assert!(output.is_empty());
    let mut input = BytesMut::new();
    let mut codec = WebSocketCodec::new(WebSocketRole::Server, WebSocketConfig::default());
    let mut received = 0;
    assert!(support::drive_until(
        &mut ring,
        |ring| {
            let start = std::time::Instant::now();
            client.drive(ring)?;
            let elapsed = start.elapsed();
            assert!(
                elapsed < Duration::from_millis(500),
                "drive took {elapsed:?}"
            );
            sink.read(&mut input)?;
            while let Some(message) = codec.decode_message(&mut input)? {
                if received == COUNT {
                    assert_eq!(message, WebSocketMessage::Text("end".into()));
                    return Ok(true);
                }
                assert_eq!(message, WebSocketMessage::Text(received.to_string()));
                received += 1;
            }
            Ok(false)
        },
        BUDGET
    )?);
    client.shutdown(&mut ring);
    Ok(())
}

#[test]
fn upgrade_send_precedes_protocol_close() -> Result<()> {
    let _exclusive = support::exclusive();
    let mut ring = support::proactor()?;
    let (mut client, identity) = wss_client(&mut ring)?;
    let mut peer = WssPeer::connect(&mut ring, &mut client, &identity, Upgrade::MalformedTail)?;
    let replies = read_to_close(&mut ring, &mut client, &mut peer)?;
    assert!(matches!(replies.as_slice(),
        [WebSocketMessage::Text(text), WebSocketMessage::Close(Some(close))]
            if text == "ready" && close.code.as_u16() == 1002
    ));
    peer.assert_abnormal_close();
    client.shutdown(&mut ring);
    Ok(())
}
