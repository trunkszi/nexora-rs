//! Protocol target and tunnel semantics at public codec seams.
use std::time::{Duration, Instant};

use nexora_proto::{
    Bytes, BytesMut, HpackDecoder, HpackEncoder, Http1ClientCodec, Http1ClientConfig,
    Http1KeepAlive, Http1ServerCodec, Http1ServerConfig, Http2Connection, Http2Event, Method,
    ProtoError, Request, Response, Result, StatusCode,
    http2::{
        CLIENT_PREFACE, DEFAULT_MAX_FRAME_SIZE, Http2Frame, Http2Settings, decode_frame,
        encode_frame,
    },
};

fn bytes(input: &[u8]) -> BytesMut {
    let mut out = BytesMut::new();
    out.extend_from_slice(input);
    out
}
fn request_wire(fields: &[(&str, &str)]) -> Result<BytesMut> {
    let mut wire = bytes(CLIENT_PREFACE);
    encode_frame(
        &Http2Frame::Settings {
            ack: false,
            settings: Http2Settings {
                enable_push: false,
                ..Http2Settings::default()
            },
        },
        &mut wire,
    )?;
    let mut block = BytesMut::new();
    HpackEncoder::default().encode(
        &fields
            .iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect::<Vec<_>>(),
        &mut block,
    );
    encode_frame(
        &Http2Frame::Headers {
            stream_id: 1,
            end_stream: true,
            end_headers: true,
            header_block: block.freeze(),
        },
        &mut wire,
    )?;
    Ok(wire)
}
#[test]
fn connect_ignores_response_body_framing() -> Result<()> {
    let mut wire = bytes(b"HTTP/1.1 200 Established\r\nContent-Length: nonsense\r\nTransfer-Encoding: chunked\r\n\r\ntunnel");
    let decoded = Http1ClientCodec::default().decode_response(&mut wire, Method::Connect)?;
    let (response, state) =
        decoded.ok_or_else(|| nexora_proto::ProtoError::Http1Protocol("missing tunnel".into()))?;
    assert_eq!(state, Http1KeepAlive::Upgrade);
    assert!(response.body.is_empty());
    assert_eq!(wire.as_slice(), b"tunnel");
    Ok(())
}
#[test]
fn h2_rejects_malformed_target_components() -> Result<()> {
    for (authority, path) in [
        ("host/path", "/ok"),
        ("host?query", "/ok"),
        ("host#fragment", "/ok"),
        ("host", "/ok#fragment"),
    ] {
        let mut server = Http2Connection::server_default();
        let result = server.feed_bytes(&mut request_wire(&[
            (":method", "GET"),
            (":scheme", "http"),
            (":authority", authority),
            (":path", path),
        ])?);
        assert!(
            result.is_err(),
            "accepted malformed authority/path: {authority:?} {path:?}"
        );
        assert!(server.poll_event().is_none());
    }
    Ok(())
}
#[test]
fn h2_options_preserves_asterisk_target() -> Result<()> {
    let mut server = Http2Connection::server_default();
    server.feed_bytes(&mut request_wire(&[
        (":method", "OPTIONS"),
        (":scheme", "http"),
        (":authority", "host"),
        (":path", "*"),
    ])?)?;
    let Some(Http2Event::RequestReceived { request, .. }) = server.poll_event() else {
        return Err(nexora_proto::ProtoError::Http1Protocol(
            "missing OPTIONS request".into(),
        ));
    };
    assert_eq!(request.uri.host(), "host");
    assert_eq!(request.uri.path(), "/*");
    let mut client = Http2Connection::client_default();
    client.submit_request(&request)?;
    let mut wire = BytesMut::new();
    client.take_tx_bytes(&mut wire);
    wire.advance(CLIENT_PREFACE.len());
    let mut decoder = HpackDecoder::default();
    while let Some(frame) = decode_frame(&mut wire, DEFAULT_MAX_FRAME_SIZE)? {
        if let Http2Frame::Headers { header_block, .. } = frame {
            let fields = decoder.decode(&header_block)?;
            assert!(fields.iter().any(|(n, v)| n == ":path" && v == "*"));
        }
    }
    Ok(())
}
#[test]
fn h2_connect_keeps_destination_port() -> Result<()> {
    let mut client = Http2Connection::client_default();
    let request = Request::new(Method::Connect, nexora_proto::Uri::parse("https://host/")?);
    client.submit_request(&request)?;
    let mut wire = BytesMut::new();
    client.take_tx_bytes(&mut wire);
    let mut server = Http2Connection::server_default();
    server.feed_bytes(&mut wire)?;
    let Some(Http2Event::RequestReceived { request, .. }) = server.poll_event() else {
        return Err(nexora_proto::ProtoError::Http1Protocol(
            "missing CONNECT request".into(),
        ));
    };
    assert_eq!(request.uri.host(), "host");
    assert_eq!(request.uri.port(), 443, "CONNECT lost the destination port");
    assert_eq!(request.body, Bytes::new());
    Ok(())
}

#[test]
fn h2_reset_content_rejects_body() -> Result<()> {
    let mut server = Http2Connection::server_default();
    server.feed_bytes(&mut request_wire(&[
        (":method", "GET"),
        (":scheme", "http"),
        (":authority", "host"),
        (":path", "/"),
    ])?)?;
    assert!(matches!(
        server.poll_event(),
        Some(Http2Event::RequestReceived { .. })
    ));
    let mut ignored = BytesMut::new();
    server.take_tx_bytes(&mut ignored);
    let response =
        nexora_proto::Response::new(nexora_proto::StatusCode::new(205)?).with_body("forbidden");
    assert!(
        server.submit_response(1, &response).is_err(),
        "encoded content forbidden for 205"
    );
    assert!(
        !server.has_tx_bytes(),
        "rejected response modified wire output"
    );
    Ok(())
}

fn decode_request(wire: &str) -> Result<Option<(Request, Http1KeepAlive)>> {
    Http1ServerCodec::default().decode_request(&mut bytes(wire.as_bytes()))
}

fn expect_request(wire: &str) -> Result<(Request, Http1KeepAlive)> {
    decode_request(wire)?.ok_or(ProtoError::Incomplete)
}

fn chunked_request(body: &str) -> String {
    format!("POST / HTTP/1.1\r\nHost: localhost\r\nTransfer-Encoding: chunked\r\n\r\n{body}")
}

#[test]
fn close_delimited_response_completes_only_at_eof() -> Result<()> {
    let mut codec = Http1ClientCodec::default();
    let mut wire = bytes(b"HTTP/1.1 200 OK\r\nServer: test\r\n\r\n");
    for part in [b"first ".as_slice(), b"second"] {
        assert!(codec.decode_response(&mut wire, Method::Get)?.is_none());
        wire.extend_from_slice(part);
    }
    let (response, state) = codec
        .finish_eof(&mut wire, Method::Get)?
        .ok_or(ProtoError::Incomplete)?;
    assert_eq!(response.status, StatusCode::OK);
    assert_eq!(response.body.as_slice(), b"first second");
    assert_eq!(state, Http1KeepAlive::Close);
    assert!(wire.is_empty());
    assert!(codec.finish_eof(&mut wire, Method::Get)?.is_none());
    let mut next = bytes(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n");
    assert!(
        codec.decode_response(&mut next, Method::Get).is_err(),
        "EOF must close the receive direction"
    );
    Ok(())
}

#[test]
fn close_delimited_body_respects_the_body_limit() -> Result<()> {
    let config = Http1ClientConfig {
        max_body_size: 4,
        ..Http1ClientConfig::default()
    };
    let mut wire = bytes(b"HTTP/1.1 200 OK\r\n\r\n1234");
    let mut codec = Http1ClientCodec::new(config);
    assert!(codec.decode_response(&mut wire, Method::Get)?.is_none());
    wire.extend_from_slice(b"5");
    let before = wire.clone();
    let limit = ProtoError::BodyTooLarge { size: 5, max: 4 };
    assert_eq!(
        codec.decode_response(&mut wire, Method::Get).err(),
        Some(limit.clone())
    );
    assert_eq!(codec.finish_eof(&mut wire, Method::Get).err(), Some(limit));
    assert_eq!(wire, before);
    Ok(())
}

#[test]
fn eof_inside_a_delimited_message_is_incomplete() {
    for wire in [
        "HTTP/1.1 200 OK\r\nServer:",
        "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nabc",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n",
    ] {
        let mut input = bytes(wire.as_bytes());
        let result = Http1ClientCodec::default().finish_eof(&mut input, Method::Get);
        assert_eq!(result.err(), Some(ProtoError::Incomplete), "{wire:?}");
        assert_eq!(input.as_slice(), wire.as_bytes());
    }
}

#[test]
fn eof_drains_complete_responses_before_the_close_delimited_one() -> Result<()> {
    let mut codec = Http1ClientCodec::default();
    let mut wire = bytes(
        b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\naHTTP/1.1 200 OK\r\n\r\nrest",
    );
    let mut bodies = Vec::new();
    while let Some((response, _)) = codec.finish_eof(&mut wire, Method::Get)? {
        bodies.push(response.body);
    }
    assert_eq!(
        bodies,
        [Bytes::new(), Bytes::from("a"), Bytes::from("rest")]
    );
    Ok(())
}

#[test]
fn head_replies_keep_their_length_and_omit_the_body() -> Result<()> {
    let mut server = Http1ServerCodec::default();
    let mut input = bytes(
        b"GET /a HTTP/1.1\r\nHost: h\r\n\r\nHEAD /b HTTP/1.1\r\nHost: h\r\n\r\nGET /c HTTP/1.1\r\nHost: h\r\n\r\n",
    );
    let mut methods = Vec::new();
    while let Some((request, _)) = server.decode_request(&mut input)? {
        methods.push(request.method);
    }
    assert_eq!(methods, [Method::Get, Method::Head, Method::Get]);
    let mut out = BytesMut::new();
    server.encode_response(&Response::new(StatusCode::new(100)?), &mut out)?;
    for body in ["one", "seven!!", "three"] {
        server.encode_response(&Response::ok(body), &mut out)?;
    }
    let mut client = Http1ClientCodec::default();
    let mut replies = Vec::new();
    for method in [Method::Get, methods[0], methods[1], methods[2]] {
        let (response, _) = client
            .decode_response(&mut out, method)?
            .ok_or(ProtoError::Incomplete)?;
        replies.push((response.headers.content_length()?, response.body));
    }
    assert_eq!(
        replies,
        [
            (None, Bytes::new()),
            (Some(3), Bytes::from("one")),
            (Some(7), Bytes::new()),
            (Some(5), Bytes::from("three")),
        ]
    );
    assert!(out.is_empty());
    Ok(())
}

#[test]
fn head_replies_may_declare_an_undelivered_length_or_chunking() -> Result<()> {
    for (name, value) in [("content-length", "42"), ("transfer-encoding", "chunked")] {
        let mut server = Http1ServerCodec::default();
        let head = "HEAD / HTTP/1.1\r\nHost: h\r\n\r\n";
        assert!(
            server
                .decode_request(&mut bytes(head.as_bytes()))?
                .is_some()
        );
        let mut out = BytesMut::new();
        let response = Response::new(StatusCode::OK).with_header(name, value);
        server.encode_response(&response, &mut out)?;
        assert!(out.as_slice().ends_with(b"\r\n\r\n"));
        let decoded = Http1ClientCodec::default().decode_response(&mut out, Method::Head)?;
        let (decoded, _) = decoded.ok_or(ProtoError::Incomplete)?;
        assert_eq!(decoded.headers.get(name), Some(value));
        assert!(out.is_empty(), "body framing followed a HEAD reply");
    }
    Ok(())
}

#[test]
fn websocket_upgrade_requires_its_complete_trigger() -> Result<()> {
    let wire = |line: &str, fields: &str| format!("{line}\r\nHost: h\r\n{fields}\r\n");
    let both = "Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n";
    let (_, state) = expect_request(&wire("GET / HTTP/1.1", both))?;
    assert_eq!(state, Http1KeepAlive::Upgrade);
    for (line, fields, expected) in [
        (
            "GET / HTTP/1.1",
            "Upgrade: websocket\r\n",
            Http1KeepAlive::KeepAlive,
        ),
        (
            "GET / HTTP/1.1",
            "Connection: Upgrade\r\nUpgrade: h2c\r\n",
            Http1KeepAlive::KeepAlive,
        ),
        ("GET / HTTP/1.0", both, Http1KeepAlive::KeepAlive),
        (
            "GET / HTTP/1.0",
            "Connection: Upgrade\r\nUpgrade: websocket\r\n",
            Http1KeepAlive::Close,
        ),
    ] {
        let (_, state) = expect_request(&wire(line, fields))?;
        assert_eq!(state, expected, "{line} {fields:?}");
    }
    let post = format!("POST / HTTP/1.1\r\nHost: h\r\n{both}Content-Length: 3\r\n\r\nabc");
    let (request, state) = expect_request(&post)?;
    assert_eq!(request.body.as_slice(), b"abc");
    assert_eq!(state, Http1KeepAlive::KeepAlive);
    assert!(decode_request(&post.replace("POST", "GET")).is_err());
    Ok(())
}

#[test]
fn chunk_decoding_does_not_restart_on_every_read() -> Result<()> {
    const CHUNKS: usize = 40_000;
    let wire = chunked_request(&format!("{}0\r\n\r\n", "1\r\nx\r\n".repeat(CHUNKS)));
    let mut codec = Http1ServerCodec::default();
    let mut input = BytesMut::new();
    let started = Instant::now();
    let mut decoded = None;
    for part in wire.as_bytes().chunks(32) {
        assert!(decoded.is_none());
        input.extend_from_slice(part);
        decoded = codec.decode_request(&mut input)?;
        // Restarting costs CHUNKS^2 / 11 chunk parses, far beyond this budget.
        assert!(started.elapsed() < Duration::from_secs(3), "quadratic work");
    }
    let (request, _) = decoded.ok_or(ProtoError::Incomplete)?;
    assert_eq!(request.body.len(), CHUNKS);
    assert!(input.is_empty());
    Ok(())
}

#[test]
fn chunk_fragmentation_never_changes_the_outcome() -> Result<()> {
    let wire = chunked_request("3 ;a=\"\\\"\"\r\nabc\r\n2;b\r\nde\r\n0\r\nX-Sum: 1\r\n\r\n");
    let wire = wire.as_bytes();
    for split in 0..wire.len() {
        let mut codec = Http1ServerCodec::default();
        let mut input = bytes(&wire[..split]);
        assert!(codec.decode_request(&mut input)?.is_none(), "split {split}");
        assert_eq!(input.as_slice(), &wire[..split]);
        input.extend_from_slice(&wire[split..]);
        input.extend_from_slice(b"GET");
        let (request, _) = codec
            .decode_request(&mut input)?
            .ok_or(ProtoError::Incomplete)?;
        assert_eq!(request.body.as_slice(), b"abcde", "split {split}");
        assert_eq!(input.as_slice(), b"GET");
    }
    Ok(())
}

#[test]
fn chunk_extension_bytes_are_bounded_across_chunks() -> Result<()> {
    let chunk = format!("1;{}\r\nx\r\n", "e".repeat(1023));
    let accepted = chunked_request(&format!("{}0\r\n\r\n", chunk.repeat(16)));
    assert_eq!(expect_request(&accepted)?.0.body.len(), 16);
    let rejected = chunked_request(&chunk.repeat(17));
    assert!(matches!(
        decode_request(&rejected),
        Err(ProtoError::InvalidChunkedEncoding(_))
    ));
    let mut codec = Http1ServerCodec::new(Http1ServerConfig {
        max_header_list_size: 1 << 20,
        ..Http1ServerConfig::default()
    });
    let mut input = bytes(chunked_request("1;").as_bytes());
    let refused = (0..64).any(|_| {
        input.extend_from_slice(&[b'e'; 1024]);
        codec.decode_request(&mut input).is_err()
    });
    assert!(refused, "an unterminated extension grew without bound");
    Ok(())
}

#[test]
fn chunk_size_whitespace_requires_an_extension() -> Result<()> {
    for line in ["3", "3;a", "3 ;a", "3\t; a ; b", "3;a = \"x\""] {
        let (request, _) =
            expect_request(&chunked_request(&format!("{line}\r\nabc\r\n0\r\n\r\n")))?;
        assert_eq!(request.body.as_slice(), b"abc", "{line:?}");
    }
    for line in ["3 ", "3\t", " 3", "3;", "3;a ", "3;a=b ", "3 a"] {
        let result = decode_request(&chunked_request(&format!("{line}\r\nabc\r\n0\r\n\r\n")));
        assert!(
            matches!(result, Err(ProtoError::InvalidChunkedEncoding(_))),
            "accepted {line:?}"
        );
    }
    Ok(())
}

#[test]
fn connection_scoped_trailers_are_rejected() {
    for name in ["TE", "Trailer", "Host", "Connection", "Upgrade"] {
        let result = decode_request(&chunked_request(&format!("0\r\n{name}: x\r\n\r\n")));
        assert!(
            matches!(result, Err(ProtoError::InvalidChunkedEncoding(_))),
            "accepted {name}"
        );
    }
}

#[test]
fn list_valued_content_length_is_rejected() -> Result<()> {
    let wire = |fields: &str| format!("POST / HTTP/1.1\r\nHost: h\r\n{fields}\r\n\r\nabc");
    for fields in [
        "Content-Length: 3, 3",
        "Content-Length: 3,",
        "Content-Length: 3\r\nContent-Length: 4",
    ] {
        assert!(decode_request(&wire(fields)).is_err(), "accepted {fields}");
    }
    let (request, _) = expect_request(&wire("Content-Length: 3\r\nContent-Length: 3"))?;
    assert_eq!(request.body.as_slice(), b"abc");
    Ok(())
}

#[test]
fn target_authority_must_match_host() -> Result<()> {
    for (line, host) in [
        ("GET http://a.example/ HTTP/1.1", "b.example"),
        ("GET http://a.example/ HTTP/1.1", "a.example:8080"),
        ("GET http://a.example:8080/ HTTP/1.1", "a.example"),
        ("CONNECT a.example:443 HTTP/1.1", "b.example:443"),
        ("CONNECT a.example:443 HTTP/1.1", "a.example:444"),
    ] {
        let wire = format!("{line}\r\nHost: {host}\r\n\r\n");
        assert!(decode_request(&wire).is_err(), "accepted {wire:?}");
    }
    for (line, host) in [
        ("GET http://a.example/ HTTP/1.1", "A.Example"),
        ("GET http://a.example/ HTTP/1.1", "a.example:80"),
        ("GET https://a.example:443/ HTTP/1.1", "a.example"),
        ("CONNECT a.example:443 HTTP/1.1", "a.example:443"),
        ("CONNECT a.example:443 HTTP/1.1", "a.example"),
    ] {
        let (request, _) = expect_request(&format!("{line}\r\nHost: {host}\r\n\r\n"))?;
        assert_eq!(request.uri.host(), "a.example", "{line} {host}");
    }
    Ok(())
}

#[test]
fn bodyless_methods_send_no_unsolicited_length() -> Result<()> {
    let uri = nexora_proto::Uri::parse("http://h/")?;
    for (method, announced) in [
        (Method::Get, false),
        (Method::Head, false),
        (Method::Options, false),
        (Method::Connect, false),
        (Method::Trace, false),
        (Method::Post, true),
        (Method::Put, true),
        (Method::Patch, true),
    ] {
        let mut out = BytesMut::new();
        Http1ClientCodec::default().encode_request(&Request::new(method, uri.clone()), &mut out)?;
        let text = String::from_utf8_lossy(out.as_slice()).into_owned();
        assert_eq!(text.contains("content-length: 0\r\n"), announced, "{text}");
    }
    let mut out = BytesMut::new();
    let request = Request::new(Method::Get, uri).with_body("query");
    Http1ClientCodec::default().encode_request(&request, &mut out)?;
    assert!(String::from_utf8_lossy(out.as_slice()).contains("content-length: 5\r\n"));
    Ok(())
}

#[test]
fn trace_requests_cannot_carry_a_body() -> Result<()> {
    let request = Request::new(Method::Trace, nexora_proto::Uri::parse("http://h/")?);
    let mut out = BytesMut::new();
    let result = Http1ClientCodec::default().encode_request(&request.with_body("x"), &mut out);
    assert!(result.is_err());
    assert!(out.is_empty());
    let head = "TRACE / HTTP/1.1\r\nHost: h\r\n";
    assert!(decode_request(&format!("{head}Content-Length: 1\r\n\r\nx")).is_err());
    assert!(
        decode_request(&format!(
            "{head}Transfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ))
        .is_err()
    );
    assert_eq!(
        expect_request(&format!("{head}\r\n"))?.0.method,
        Method::Trace
    );
    Ok(())
}

#[test]
fn header_end_finds_first_complete_delimiter() {
    use nexora_proto::{find_header_end, http1};

    for incomplete in [
        b"".as_slice(),
        b"\r",
        b"\r\n",
        b"\r\n\r",
        b"x\ry\n\n",
        b"head\r",
    ] {
        assert_eq!(find_header_end(incomplete), None);
    }
    for offset in 0..=65 {
        let mut input = vec![b'x'; offset];
        input.extend_from_slice(b"\r\n\r\n");
        assert_eq!(http1::find_header_end(&input), Some(offset));
        input.extend_from_slice(b"body\r\n\r\n");
        assert_eq!(find_header_end(&input), Some(offset));
    }
    assert_eq!(find_header_end(b"\r\r\n\r\n"), Some(1));
}

#[test]
fn frame_header_reads_only_nine_bytes() {
    use nexora_proto::{Http2FrameHeader, Http2FrameType, decode_frame_header, http2};

    let wire = [0xff, 0xff, 0xff, 0xfe, 0xa5, 0x81, 0x23, 0x45, 0x67];
    for len in 0..9 {
        assert_eq!(decode_frame_header(&wire[..len]), None);
    }
    assert_eq!(
        http2::decode_frame_header(&wire),
        Some(Http2FrameHeader {
            length: 0xff_ffff,
            frame_type: Http2FrameType::Unknown(0xfe),
            flags: 0xa5,
            stream_id: 0x0123_4567,
        })
    );
    assert_eq!(
        decode_frame_header(&[1, 2, 3, 6, 0, 0x80, 0, 0, 0]),
        Some(Http2FrameHeader {
            length: 0x01_0203,
            frame_type: Http2FrameType::Ping,
            flags: 0,
            stream_id: 0,
        })
    );
}

#[test]
fn extension_header_matches_decoded_frame() -> Result<()> {
    let mut wire = bytes(&[0, 0, 2, 0xee, 7, 0xff, 0xff, 0xff, 0xff, 42, 43, 44]);
    let header = nexora_proto::decode_frame_header(wire.as_slice());
    assert_eq!(
        header,
        nexora_proto::decode_frame_header(&wire.as_slice()[..9])
    );
    let Some(Http2Frame::Unknown {
        header: decoded,
        payload,
    }) = decode_frame(&mut wire, DEFAULT_MAX_FRAME_SIZE)?
    else {
        panic!("expected an extension frame");
    };
    assert_eq!(header, Some(decoded));
    assert_eq!(decoded.stream_id, 0x7fff_ffff);
    assert_eq!(payload.as_ref(), &[42, 43]);
    assert_eq!(wire.as_slice(), &[44]);
    Ok(())
}
