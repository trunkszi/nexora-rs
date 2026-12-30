//! Valid, limit, and malformed streams for equivalence runs and fuzz seeds.
use nexora_proto::{
    Bytes, BytesMut, Http2Connection, Http2ErrorCode, Http2Event, Http2Frame, Http2Settings,
    Method, Request, Response, Result, StatusCode, http2::encode_frame,
};

use super::equivalence::{Decoder, Random, open_client};

/// One stream and the decoder that reads it.
#[derive(Debug, Clone)]
pub struct Input {
    pub name: String,
    pub decoder: Decoder,
    pub stream: Vec<u8>,
}
fn input(name: impl Into<String>, decoder: Decoder, stream: impl Into<Vec<u8>>) -> Input {
    Input {
        name: name.into(),
        decoder,
        stream: stream.into(),
    }
}

/// HTTP/1 requests and responses, then `seeds` generated pipelines.
#[must_use]
pub fn http1(seeds: u64) -> Vec<Input> {
    let request = Decoder::Http1Request;
    let response = Decoder::Http1Response(Method::Get);
    let mut inputs: Vec<Input> = [
        ("get", request, "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n"),
        (
            "pipeline",
            request,
            "GET /1 HTTP/1.1\r\nHost: a.test\r\n\r\nPOST /2 HTTP/1.1\r\nHost: \
             a.test\r\nContent-Length: 5\r\n\r\nhelloDELETE /3 HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ),
        (
            "chunked-trailers",
            request,
            "POST /c HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: \
             chunked\r\n\r\n5;q=\"a;b\"\r\nhello\r\nA\r\n0123456789\r\n0\r\nX-End: yes\r\n\r\n",
        ),
        (
            "close-then-extra",
            request,
            "GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\nextra",
        ),
        (
            "absolute-form",
            request,
            "GET http://a.test:80/p?q=1 HTTP/1.1\r\nHost: a.test\r\n\r\n",
        ),
        (
            "conflicting-lengths",
            request,
            "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1\r\nContent-Length: 2\r\n\r\nab",
        ),
        (
            "invalid-chunk-size",
            request,
            "POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        ),
        (
            "space-before-colon",
            request,
            "GET / HTTP/1.1\r\nHost : a.test\r\n\r\n",
        ),
        (
            "length",
            response,
            "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhelloHTTP/1.1 404 Not \
             Found\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "chunked",
            response,
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n00\r\n\r\n",
        ),
        (
            "early-hints",
            response,
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </s>\r\n\r\nHTTP/1.1 \
             200 OK\r\nContent-Length: 2\r\n\r\nok",
        ),
        (
            "close-delimited",
            response,
            "HTTP/1.1 200 OK\r\n\r\nuntil the end",
        ),
        (
            "truncated-body",
            response,
            "HTTP/1.1 200 OK\r\nContent-Length: 9\r\n\r\nshort",
        ),
        (
            "no-content",
            response,
            "HTTP/1.1 204 No Content\r\n\r\nHTTP/1.1 304 Not Modified\r\n\r\n",
        ),
        (
            "invalid-status",
            response,
            "HTTP/1.1 20x OK\r\nContent-Length: 0\r\n\r\n",
        ),
        (
            "head",
            Decoder::Http1Response(Method::Head),
            "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: \
             10\r\n\r\n",
        ),
    ]
    .into_iter()
    .map(|(name, decoder, stream)| input(name, decoder, stream))
    .collect();
    for seed in 0..seeds {
        let mut random = Random::new(seed);
        let decoder = if seed % 2 == 0 { request } else { response };
        let mut stream = Vec::new();
        for index in 0..1 + random.below(4) {
            let length = random.below(700);
            let body = random.bytes(length);
            let start = if decoder == request {
                format!("PUT /{seed}/{index} HTTP/1.1\r\nHost: a.test\r\n")
            } else {
                String::from("HTTP/1.1 200 OK\r\n")
            };
            stream.extend_from_slice(start.as_bytes());
            for field in 0..random.below(6) {
                let value = "v".repeat(random.below(60));
                stream.extend_from_slice(format!("X-Field-{field}: {value}\r\n").as_bytes());
            }
            if random.below(2) == 0 {
                stream.extend_from_slice(format!("Content-Length: {length}\r\n\r\n").as_bytes());
                stream.extend_from_slice(&body);
                continue;
            }
            stream.extend_from_slice(b"Transfer-Encoding: chunked\r\n\r\n");
            for chunk in body.chunks(1 + random.below(200)) {
                stream.extend_from_slice(format!("{:x}\r\n", chunk.len()).as_bytes());
                stream.extend_from_slice(chunk);
                stream.extend_from_slice(b"\r\n");
            }
            stream.extend_from_slice(b"0\r\n\r\n");
        }
        inputs.push(input(format!("seed-{seed}"), decoder, stream));
    }
    inputs
}

fn sent(connection: &mut Http2Connection) -> BytesMut {
    let mut wire = BytesMut::new();
    connection.take_tx_bytes(&mut wire);
    wire
}

fn requests(random: &mut Random, count: usize) -> Result<Vec<u8>> {
    let mut client = Http2Connection::client_default();
    for index in 0..count {
        let length = random.below(900);
        let request = Request::post(&format!("https://localhost/{index}"), random.bytes(length))?
            .with_header("x-index", index.to_string())
            .with_header("x-repeated", "the same value in every block");
        client.submit_request(&request)?;
    }
    Ok(sent(&mut client).as_slice().to_vec())
}

fn responses(random: &mut Random) -> Result<Vec<u8>> {
    let mut client = open_client();
    let mut server = Http2Connection::server_default();
    server.feed_bytes(&mut sent(&mut client))?;
    while let Some(event) = server.poll_event() {
        if let Http2Event::RequestReceived { stream_id, .. } = event {
            let length = random.below(900);
            let response = Response::text(StatusCode::OK, random.bytes(length));
            server.submit_response(stream_id, &response)?;
        }
    }
    Ok(sent(&mut server).as_slice().to_vec())
}

/// Appends raw frames, bypassing the sender's own validation.
fn raw(stream: &mut Vec<u8>, kind: u8, flags: u8, id: u32, payload: &[u8]) {
    let length = payload.len() as u32;
    stream.extend_from_slice(&length.to_be_bytes()[1..]);
    stream.extend_from_slice(&[kind, flags]);
    stream.extend_from_slice(&id.to_be_bytes());
    stream.extend_from_slice(payload);
}

/// HTTP/2 streams for both roles, then `seeds` generated exchanges.
///
/// # Errors
/// Returns an error when the encoder refuses a valid message.
pub fn http2(seeds: u64) -> Result<Vec<Input>> {
    const GET: &[u8] = &[0x82, 0x84, 0x87, 0x41, 0x01, b'a'];
    let mut random = Random::new(11);
    let server = Decoder::Http2Server;
    let opening = {
        let mut idle = Http2Connection::client_default();
        sent(&mut idle).as_slice().to_vec()
    };
    let mut inputs = vec![
        input("one-request", server, requests(&mut random, 1)?),
        input("multiplexed", server, requests(&mut random, 6)?),
        input("responses", Decoder::Http2Client, responses(&mut random)?),
    ];
    let mut control = BytesMut::new();
    for frame in [
        Http2Frame::Ping {
            ack: false,
            opaque_data: *b"01234567",
        },
        Http2Frame::WindowUpdate {
            stream_id: 0,
            increment: 1000,
        },
        Http2Frame::Priority {
            stream_id: 5,
            exclusive: true,
            stream_dependency: 3,
            weight: 9,
        },
        Http2Frame::Settings {
            ack: false,
            settings: Http2Settings::default(),
        },
        Http2Frame::GoAway {
            last_stream_id: 0,
            error_code: Http2ErrorCode::NoError,
            debug_data: Bytes::from_static(b"done"),
        },
    ] {
        encode_frame(&frame, &mut control)?;
    }
    inputs.push(input(
        "control-frames",
        server,
        [&opening, control.as_slice()].concat(),
    ));
    type Frames<'a> = &'a [(u8, u8, u32, &'a [u8])];
    let rows: [(&str, Frames<'_>); 11] = [
        // HEADERS without END_HEADERS, completed by CONTINUATION frames.
        (
            "continuation",
            &[
                (1, 1, 1, &GET[..2]),
                (9, 0, 1, &GET[2..4]),
                (9, 4, 1, &GET[4..]),
            ],
        ),
        (
            "padded-data",
            &[(1, 4, 1, GET), (0, 9, 1, &[3, b'o', b'k', 0, 0, 0])],
        ),
        (
            "unknown-frame",
            &[(0xaa, 0xff, 7, b"ignored"), (1, 5, 1, GET)],
        ),
        (
            "peer-reset",
            &[(1, 4, 1, GET), (3, 0, 1, &[0, 0, 0, 8]), (1, 5, 3, GET)],
        ),
        (
            "zero-window-increment",
            &[(1, 4, 1, GET), (8, 0, 1, &[0; 4]), (1, 5, 3, GET)],
        ),
        ("data-on-idle-stream", &[(0, 1, 1, b"early")]),
        (
            "interleaved-header-block",
            &[(1, 0, 1, GET), (6, 0, 0, &[0; 8])],
        ),
        ("oversized-frame", &[(0, 0, 1, &[0; 16_385])]),
        ("invalid-hpack-index", &[(1, 5, 1, &[0xff, 0xff, 0x7f])]),
        ("even-stream", &[(1, 5, 2, GET)]),
        (
            "trailers",
            &[
                (1, 4, 1, GET),
                (0, 0, 1, b"body"),
                (1, 5, 1, &[0x00, 0x03, b'x', b'-', b't', 0x01, b'1']),
            ],
        ),
    ];
    for (name, frames) in rows {
        let mut stream = opening.clone();
        for &(kind, flags, id, payload) in frames {
            raw(&mut stream, kind, flags, id, payload);
        }
        inputs.push(input(name, server, stream));
    }
    for seed in 0..seeds {
        let mut random = Random::new(seed + 2000);
        inputs.push(if seed % 2 == 0 {
            let count = 1 + random.below(8);
            input(
                format!("seed-{seed}"),
                server,
                requests(&mut random, count)?,
            )
        } else {
            input(
                format!("seed-{seed}"),
                Decoder::Http2Client,
                responses(&mut random)?,
            )
        });
    }
    Ok(inputs)
}

/// Appends one frame, masked with a fixed key when a client sends it.
fn frame(stream: &mut Vec<u8>, first: u8, masked: bool, payload: &[u8]) {
    const KEY: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];
    let mask = if masked { 0x80 } else { 0 };
    stream.push(first);
    match payload.len() {
        length @ 0..=125 => stream.push(mask | length as u8),
        length @ 126..=0xffff => {
            stream.push(mask | 126);
            stream.extend_from_slice(&(length as u16).to_be_bytes());
        }
        length => {
            stream.push(mask | 127);
            stream.extend_from_slice(&(length as u64).to_be_bytes());
        }
    }
    if masked {
        stream.extend_from_slice(&KEY);
        stream.extend(payload.iter().zip(KEY.iter().cycle()).map(|(b, k)| b ^ k));
    } else {
        stream.extend_from_slice(payload);
    }
}

/// WebSocket streams for both roles, then `seeds` generated conversations.
#[must_use]
pub fn websocket(seeds: u64) -> Vec<Input> {
    let long = [b'x'; 126];
    let large = vec![0xc3; 70_000];
    type Frames<'a> = &'a [(u8, &'a [u8])];
    let rows: [(&str, Frames<'_>); 14] = [
        ("text", &[(0x81, "gr\u{fc}\u{df}e \u{20ac}".as_bytes())]),
        ("empty-binary", &[(0x82, b"")]),
        ("extended-16", &[(0x82, &long)]),
        ("extended-64", &[(0x82, &large)]),
        // A code point divided between fragments, with a ping in between.
        (
            "split-code-point",
            &[(0x01, &[0xe2, 0x82]), (0x89, b"ping"), (0x80, &[0xac])],
        ),
        (
            "empty-fragments",
            &[(0x02, b""), (0x00, b""), (0x80, b"tail")],
        ),
        ("close", &[(0x88, &[0x03, 0xe8, b'b', b'y', b'e'])]),
        (
            "data-after-close",
            &[(0x88, &[0x03, 0xe8]), (0x81, b"late")],
        ),
        ("invalid-utf8", &[(0x81, &[b'o', b'k', 0xff, b'x'])]),
        ("truncated-utf8", &[(0x81, &[0xe2, 0x82])]),
        ("orphan-continuation", &[(0x80, b"none")]),
        ("fragmented-ping", &[(0x09, b"no")]),
        ("one-byte-close", &[(0x88, &[0x03])]),
        (
            "messages",
            &[(0x81, b"a"), (0x82, b"b"), (0x8a, b"c"), (0x81, b"d")],
        ),
    ];
    let mut inputs = Vec::new();
    for (name, frames) in rows {
        for decoder in [Decoder::WebSocketServer, Decoder::WebSocketClient] {
            let mut stream = Vec::new();
            for &(first, payload) in frames {
                let masked = decoder == Decoder::WebSocketServer;
                frame(&mut stream, first, masked, payload);
            }
            let role = if decoder == Decoder::WebSocketServer {
                "server"
            } else {
                "client"
            };
            inputs.push(input(format!("{name}-{role}"), decoder, stream));
        }
    }
    for seed in 0..seeds {
        let mut random = Random::new(seed + 3000);
        let mut stream = Vec::new();
        for _ in 0..1 + random.below(6) {
            let length = random.below(400);
            let first = if random.below(4) == 0 { 0x89 } else { 0x82 };
            let length = if first == 0x89 { length % 126 } else { length };
            frame(&mut stream, first, true, &random.bytes(length));
        }
        inputs.push(input(
            format!("seed-{seed}"),
            Decoder::WebSocketServer,
            stream,
        ));
    }
    inputs
}
