//! Properties checked by the fuzz targets. A violation panics.
use std::cell::OnceCell;

use nexora_proto::{
    BytesMut, Headers, HpackDecoder, HpackEncoder, Http1ClientCodec, Http1ClientConfig,
    Http1ServerCodec, Http1ServerConfig, Http2Connection, Http2Event, Http2Frame, Method, Request,
    Response, StatusCode, Uri, WebSocketCodec, WebSocketMessage, http2,
};

use super::{
    equivalence::{Decoder, Framing, Plan, first_difference, message_entry},
    exchange::{self, Conversation, Damage, Ending, Identities},
};

const MAX_FRAME: u32 = 16_384;

/// Splits a fuzz input into its decoder and plan seed, and checks every plan.
fn equivalent(input: &[u8], accepted: &[Decoder]) -> Option<(Decoder, Plan, Vec<u8>)> {
    let [selector, seed, stream @ ..] = input else {
        return None;
    };
    let decoder = Decoder::ALL[usize::from(*selector) % Decoder::ALL.len()];
    if !accepted.contains(&decoder) || stream.is_empty() {
        return None;
    }
    let seed = u64::from(*seed);
    for plan in Plan::all(seed).into_iter().skip(1) {
        if let Some(difference) = decoder.difference(stream, plan) {
            panic!("{decoder:?} depends on {plan:?}: {difference}");
        }
    }
    Some((decoder, Plan::Seeded(seed), stream.to_vec()))
}

fn buffered(bytes: &[u8]) -> BytesMut {
    let mut buffer = BytesMut::new();
    buffer.extend_from_slice(bytes);
    buffer
}

fn required<T>(value: nexora_proto::Result<T>, action: &str) -> T {
    match value {
        Ok(value) => value,
        Err(error) => panic!("cannot {action}: {error}"),
    }
}

/// HTTP/1 results do not depend on reads, and encoded messages decode again.
///
/// # Panics
/// Panics when either property is violated.
pub fn http1(input: &[u8]) {
    let accepted = [
        Decoder::Http1Request,
        Decoder::Http1Response(Method::Get),
        Decoder::Http1Response(Method::Head),
    ];
    let Some((decoder, _, stream)) = equivalent(input, &accepted) else {
        return;
    };
    let mut buffer = buffered(&stream);
    match decoder {
        Decoder::Http1Request => {
            let mut codec = Http1ServerCodec::new(Http1ServerConfig::default());
            while let Ok(Some((request, _))) = codec.decode_request(&mut buffer) {
                http1_request(&request);
            }
        }
        _ => {
            let mut codec = Http1ClientCodec::new(Http1ClientConfig::default());
            while let Ok(Some((response, _))) = codec.decode_response(&mut buffer, Method::Get) {
                http1_response(&response);
            }
        }
    }
}

/// The encoder may add framing fields once. After that, a message is stable.
fn http1_request(original: &Request) {
    let pass = |request: &Request| {
        let mut wire = BytesMut::new();
        Http1ClientCodec::new(Http1ClientConfig::default())
            .encode_request(request, &mut wire)
            .ok()?;
        let decoded = Http1ServerCodec::new(Http1ServerConfig::default()).decode_request(&mut wire);
        let Some((decoded, _)) = required(decoded, "decode an encoded request") else {
            panic!("an encoded request is incomplete");
        };
        assert!(wire.is_empty(), "an encoded request has trailing bytes");
        Some(decoded)
    };
    let Some(first) = pass(original) else {
        return;
    };
    assert_eq!(first.method, original.method);
    assert_eq!(first.uri.path_and_query(), original.uri.path_and_query());
    assert_eq!(first.body, original.body);
    assert_eq!(pass(&first).as_ref(), Some(&first));
}

fn http1_response(original: &Response) {
    let pass = |response: &Response| {
        let mut wire = BytesMut::new();
        Http1ServerCodec::new(Http1ServerConfig::default())
            .encode_response(response, &mut wire)
            .ok()?;
        let decoded = Http1ClientCodec::new(Http1ClientConfig::default())
            .decode_response(&mut wire, Method::Get);
        let Some((decoded, _)) = required(decoded, "decode an encoded response") else {
            panic!("an encoded response is incomplete");
        };
        assert!(wire.is_empty(), "an encoded response has trailing bytes");
        Some(decoded)
    };
    let Some(first) = pass(original) else {
        return;
    };
    assert_eq!(first.status, original.status);
    assert_eq!(first.body, original.body);
    assert_eq!(pass(&first).as_ref(), Some(&first));
}

/// Decoded header blocks survive another encoder and decoder that share state.
///
/// # Panics
/// Panics when a block or a Huffman string changes.
pub fn hpack(input: &[u8]) {
    let Some((table, mut blocks)) = input.split_first() else {
        return;
    };
    let mut plain = BytesMut::new();
    http2::huffman_encode(blocks, &mut plain);
    let text = required(http2::huffman_decode(plain.as_slice()), "decode Huffman");
    assert_eq!(text, blocks);

    let table = usize::from(*table) * 32;
    let mut decoder = HpackDecoder::new(table, 65_536);
    let mut encoder = HpackEncoder::new(table);
    let mut mirror = HpackDecoder::new(table, 65_536);
    while let Some((length, rest)) = blocks.split_first() {
        let (block, rest) = rest.split_at(usize::from(*length).min(rest.len()));
        blocks = rest;
        if let Ok(fields) = decoder.decode(block) {
            let mut wire = BytesMut::new();
            encoder.encode(&fields, &mut wire);
            let decoded = required(mirror.decode(wire.as_slice()), "decode an encoded block");
            assert_eq!(decoded, fields);
        }
    }
}

/// HTTP/2 results do not depend on reads, frames survive re-encoding, and a
/// server that answers every request emits only valid frames.
///
/// # Panics
/// Panics when a property is violated.
pub fn http2_connection(input: &[u8]) {
    let accepted = [Decoder::Http2Server, Decoder::Http2Client];
    let Some((decoder, plan, stream)) = equivalent(input, &accepted) else {
        return;
    };
    let preface = http2::frame::CLIENT_PREFACE;
    let frames = stream.strip_prefix(preface).unwrap_or(&stream);
    let mut buffer = buffered(frames);
    while let Ok(Some(frame)) = http2::decode_frame(&mut buffer, MAX_FRAME) {
        let mut wire = BytesMut::new();
        match http2::encode_frame(&frame, &mut wire) {
            Ok(()) => {
                let decoded = http2::decode_frame(&mut wire, MAX_FRAME);
                assert_eq!(required(decoded, "decode an encoded frame"), Some(frame));
                assert!(wire.is_empty(), "an encoded frame has trailing bytes");
            }
            // Raw frames may carry types that an endpoint must not send.
            Err(_) if matches!(frame, Http2Frame::Unknown { .. }) => {}
            Err(error) => panic!("cannot encode {frame:?}: {error}"),
        }
    }
    if decoder == Decoder::Http2Server {
        answer(&stream, plan);
    }
}

fn answer(stream: &[u8], plan: Plan) {
    let mut server = Http2Connection::server_default();
    let mut buffer = BytesMut::new();
    let mut sent = BytesMut::new();
    for read in plan.cut(stream, Framing::Http2(true)) {
        buffer.extend_from_slice(read);
        // Fatal errors repeat on the next read, so the loop needs no exit.
        let _failure = server.feed_bytes(&mut buffer).err();
        while let Some(event) = server.poll_event() {
            if let Http2Event::RequestReceived { stream_id, request } = event {
                let response = Response::text(StatusCode::OK, request.body.as_slice().to_vec());
                // The peer may have reset the stream in the same read.
                let _refused = server.submit_response(stream_id, &response).err();
            }
        }
        server.take_tx_bytes(&mut sent);
    }
    while required(
        http2::decode_frame(&mut sent, MAX_FRAME),
        "decode a frame sent by the server",
    )
    .is_some()
    {}
    assert!(sent.is_empty(), "the server sent a partial frame");
}

/// WebSocket results do not depend on reads, and messages survive re-encoding.
///
/// # Panics
/// Panics when either property is violated.
pub fn websocket(input: &[u8]) {
    let accepted = [Decoder::WebSocketServer, Decoder::WebSocketClient];
    let Some((decoder, _, stream)) = equivalent(input, &accepted) else {
        return;
    };
    let pair = || {
        let server = WebSocketCodec::server_default();
        let client = WebSocketCodec::client_default();
        if decoder == Decoder::WebSocketServer {
            (client, server)
        } else {
            (server, client)
        }
    };
    let mut buffer = buffered(&stream);
    let (_, mut codec) = pair();
    while let Ok(Some(message)) = codec.decode_message(&mut buffer) {
        let (mut sender, mut receiver) = pair();
        let mut wire = BytesMut::new();
        match sender.encode_message(&message, &mut wire) {
            Ok(()) => {}
            // Messages assembled from fragments may exceed one frame.
            Err(_) if wide(&message) => continue,
            Err(error) => panic!("cannot encode a decoded message: {error}"),
        }
        let decoded = required(receiver.decode_message(&mut wire), "decode a message");
        let decoded = decoded.as_ref().map(message_entry);
        assert_eq!(decoded, Some(message_entry(&message)));
    }
}

fn wide(message: &WebSocketMessage) -> bool {
    match message {
        WebSocketMessage::Text(text) => text.len() > MAX_FRAME as usize,
        WebSocketMessage::Binary(data) => data.len() > MAX_FRAME as usize,
        _ => false,
    }
}

thread_local! {
    static IDENTITIES: OnceCell<Identities> = const { OnceCell::new() };
}

/// TLS sessions reject raw bytes consistently, carry any payload unchanged, and
/// never deliver plaintext that the peer did not send.
///
/// # Panics
/// Panics when a property is violated.
pub fn tls_session(input: &[u8]) {
    let [mode, seed, position, mask, payload @ ..] = input else {
        return;
    };
    let plan = Plan::Seeded(u64::from(*seed));
    IDENTITIES.with(|identities| {
        let identities =
            identities.get_or_init(|| required(Identities::new(), "create TLS identities"));
        if mode % 4 < 2 {
            let receive = |plan| {
                let result = exchange::receive_raw(identities, mode % 4 == 1, payload, plan);
                required(result, "create a session")
            };
            if let Some(difference) = first_difference(&receive(Plan::Whole), &receive(plan)) {
                panic!("raw records depend on {plan:?}: {difference}");
            }
            return;
        }
        let conversation = Conversation {
            name: String::from("fuzz"),
            client_alpn: Vec::new(),
            server_alpn: Vec::new(),
            trusted: true,
            upload: payload.to_vec(),
            download: payload.iter().rev().copied().collect(),
            ending: Ending::CloseNotify,
        };
        let run = |plan, damage| {
            let result = exchange::converse(identities, &conversation, plan, damage);
            required(result, "create sessions")
        };
        if mode % 4 == 2 {
            if let Some(difference) = first_difference(&run(Plan::Whole, None), &run(plan, None)) {
                panic!("the exchange depends on {plan:?}: {difference}");
            }
        } else {
            // One position byte reaches every record of a short exchange.
            let at = usize::from(*position) * 8;
            run(plan, Some(Damage { at, mask: *mask }));
        }
    });
}

/// Parsed URIs are stable, and header fields behave like an ordered list.
///
/// # Panics
/// Panics when a property is violated.
pub fn uri_headers(input: &[u8]) {
    let text = String::from_utf8_lossy(input);
    let mut lines = text.split('\n');
    let base = Uri::parse(lines.next().unwrap_or_default());
    let location = lines.next().unwrap_or_default();
    if let Ok(base) = base {
        stable(&base);
        if let Ok(target) = base.resolve_redirect(location) {
            stable(&target);
        }
    }
    let mut headers = Headers::new();
    let mut model: Vec<(String, &str)> = Vec::new();
    for (index, line) in lines.enumerate() {
        let (name, value) = line.split_once(':').unwrap_or((line, ""));
        let key = name.to_ascii_lowercase();
        let first = model.iter().position(|field| field.0 == key);
        match (index % 4, first) {
            (1, Some(first)) => {
                headers.insert(name, value);
                model[first].1 = value;
                let mut position = 0;
                model.retain(|field| {
                    position += 1;
                    position == first + 1 || field.0 != key
                });
            }
            (1, None) => {
                headers.insert(name, value);
                model.push((key.clone(), value));
            }
            (3, _) => {
                let removed = first.map(|first| model[first].1);
                assert_eq!(headers.remove(name).as_deref(), removed);
                model.retain(|field| field.0 != key);
            }
            _ => {
                headers.append(name, value);
                model.push((key.clone(), value));
            }
        }
        let expected: Vec<&str> = model
            .iter()
            .filter(|field| field.0 == key)
            .map(|field| field.1)
            .collect();
        assert_eq!(headers.get_all(name), expected);
        assert_eq!(headers.get(name), expected.first().copied());
        assert!(
            headers
                .iter()
                .map(|field| (field.name.as_str(), field.value.as_str()))
                .eq(model.iter().map(|field| (field.0.as_str(), field.1))),
            "fields {headers:?} differ from {model:?}"
        );
    }
    let _length = headers.content_length().ok();
    let _chunked = headers.is_chunked();
}

fn stable(uri: &Uri) {
    let parsed = required(Uri::parse(uri.as_str()), "parse a serialized URI");
    assert_eq!(&parsed, uri);
    let same = required(uri.resolve_redirect(""), "resolve an empty reference");
    assert_eq!(&same, uri);
}
