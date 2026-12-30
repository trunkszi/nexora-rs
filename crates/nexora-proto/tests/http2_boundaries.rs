//! Peer input that breaks a protocol rule or a resource bound fails at the narrowest scope.
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicUsize, Ordering},
};

use nexora_proto::{
    Bytes, BytesMut, HpackDecoder, HpackEncoder, Http2Config, Http2Connection, Http2ErrorCode,
    Http2Event, Http2Role, ProtoError, Request, Response, Result,
    http2::{
        CLIENT_PREFACE, DEFAULT_MAX_FRAME_SIZE, Http2Frame, Http2Settings, decode_frame,
        encode_frame,
    },
};

fn inject(connection: &mut Http2Connection, frame: Http2Frame) -> Result<()> {
    let mut wire = BytesMut::new();
    encode_frame(&frame, &mut wire)?;
    connection.feed_bytes(&mut wire)
}
fn client() -> Result<Http2Connection> {
    let mut client = Http2Connection::client_default();
    inject(
        &mut client,
        Http2Frame::Settings {
            ack: false,
            settings: Http2Settings {
                enable_push: false,
                ..Http2Settings::default()
            },
        },
    )?;
    Ok(client)
}
fn response(
    encoder: &mut HpackEncoder,
    stream_id: u32,
    fields: &[(&str, &str)],
    end: bool,
) -> Http2Frame {
    let mut block = BytesMut::new();
    encoder.encode(
        &fields
            .iter()
            .map(|(name, value)| (name.to_string(), value.to_string()))
            .collect::<Vec<_>>(),
        &mut block,
    );
    Http2Frame::Headers {
        stream_id,
        end_stream: end,
        end_headers: true,
        header_block: block.freeze(),
    }
}
fn protocol_error(result: Result<()>, id: u32) {
    assert!(
        matches!(result, Err(ProtoError::Http2StreamError { stream_id, code: Http2ErrorCode::ProtocolError, .. }) if stream_id == id)
    );
}
#[test]
fn reset_content_rejects_received_body() -> Result<()> {
    for fields in [
        vec![(":status", "205")],
        vec![(":status", "205"), ("content-length", "1")],
    ] {
        let mut client = client()?;
        let id = client.submit_request(&Request::get("https://host/reset")?)?;
        let mut encoder = HpackEncoder::default();
        inject(&mut client, response(&mut encoder, id, &fields, false))?;
        protocol_error(
            inject(
                &mut client,
                Http2Frame::Data {
                    stream_id: id,
                    end_stream: true,
                    data: Bytes::from_static(b"x"),
                },
            ),
            id,
        );
        assert!(client.poll_event().is_none());
        let next = client.submit_request(&Request::get("https://host/next")?)?;
        inject(
            &mut client,
            response(
                &mut encoder,
                next,
                &[(":status", "205"), ("content-length", "0")],
                true,
            ),
        )?;
        assert!(
            matches!(client.poll_event(), Some(Http2Event::ResponseReceived { stream_id, response })
            if stream_id == next && response.status.as_u16() == 205 && response.body.is_empty())
        );
    }
    Ok(())
}

#[test]
fn reset_content_empty_length_boundaries() -> Result<()> {
    for length in [None, Some("0"), Some("1"), Some("18446744073709551616")] {
        let mut client = client()?;
        let id = client.submit_request(&Request::get("https://host/reset")?)?;
        let mut fields = vec![(":status", "205")];
        if let Some(length) = length {
            fields.push(("content-length", length));
        }
        let mut encoder = HpackEncoder::default();
        let result = inject(&mut client, response(&mut encoder, id, &fields, true));
        if matches!(length, None | Some("0")) {
            result?;
            assert!(
                matches!(client.poll_event(), Some(Http2Event::ResponseReceived { response, .. })
                if response.status.as_u16() == 205 && response.body.is_empty())
            );
        } else {
            protocol_error(result, id);
            assert!(client.poll_event().is_none());
        }
    }
    Ok(())
}

/// Counts allocation calls so that a test can detect hidden per-field work.
struct CountingAllocator;
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
// SAFETY: every call is forwarded unchanged to the system allocator.
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        // SAFETY: the caller upholds the contract of `GlobalAlloc::alloc`.
        unsafe { System.alloc(layout) }
    }
    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        // SAFETY: `pointer` came from `alloc` above with the same layout.
        unsafe { System.dealloc(pointer, layout) }
    }
}
#[global_allocator]
static GLOBAL: CountingAllocator = CountingAllocator;

#[test]
fn rejected_list_stops_allocating() {
    let mut block = vec![0x00, 1, b'a', 1, b'b'];
    for _ in 0..10_000 {
        // Plain, Huffman coded, and indexed-name literals that are not stored.
        block.extend_from_slice(&[0x00, 1, b'x', 2, b'y', b'z']);
        block.extend_from_slice(&[0x10, 1, b'x', 0x81, 0x1f]);
        block.extend_from_slice(&[0x01, 1, b'h']);
        // An entry larger than the table is never stored either.
        block.extend_from_slice(&[0x40, 1, b'x', 1, b'y']);
    }
    let mut decoder = HpackDecoder::new(33, 33);
    let before = ALLOCATIONS.load(Ordering::Relaxed);
    let result = decoder.decode(&block);
    let allocations = ALLOCATIONS.load(Ordering::Relaxed) - before;
    assert!(matches!(
        result,
        Err(ProtoError::HeaderListTooLarge { max: 33, .. })
    ));
    assert!(allocations < 32, "{allocations} allocations");
}

const GET: &[(&str, &str)] = &[
    (":method", "GET"),
    (":scheme", "https"),
    (":path", "/"),
    (":authority", "host"),
];

fn server_with(config: Http2Config) -> Result<Http2Connection> {
    let mut server = Http2Connection::new(Http2Role::Server, config);
    let mut wire = BytesMut::new();
    wire.extend_from_slice(CLIENT_PREFACE);
    server.feed_bytes(&mut wire)?;
    inject(
        &mut server,
        Http2Frame::Settings {
            ack: false,
            settings: Http2Settings::default(),
        },
    )?;
    sent(&mut server)?;
    Ok(server)
}
fn server() -> Result<Http2Connection> {
    server_with(Http2Config::default())
}
fn sent(connection: &mut Http2Connection) -> Result<Vec<Http2Frame>> {
    let mut wire = BytesMut::new();
    connection.take_tx_bytes(&mut wire);
    let mut frames = Vec::new();
    while let Some(frame) = decode_frame(&mut wire, DEFAULT_MAX_FRAME_SIZE)? {
        frames.push(frame);
    }
    Ok(frames)
}
/// Encodes without dynamic table state so blocks can be sent in any order.
fn stateless(stream_id: u32, fields: &[(&str, &str)], end: bool) -> Http2Frame {
    response(&mut HpackEncoder::new(0), stream_id, fields, end)
}
fn open(connection: &mut Http2Connection, stream_id: u32, end: bool) -> Result<()> {
    // Static indices plus a non-indexed authority keep the block context-free.
    inject(
        connection,
        Http2Frame::Headers {
            stream_id,
            end_stream: end,
            end_headers: true,
            header_block: Bytes::from_static(b"\x82\x87\x84\x01\x04host"),
        },
    )
}
fn data(stream_id: u32, size: usize, end_stream: bool) -> Http2Frame {
    Http2Frame::Data {
        stream_id,
        end_stream,
        data: Bytes::from(vec![0; size]),
    }
}
fn reset(stream_id: u32) -> Http2Frame {
    Http2Frame::RstStream {
        stream_id,
        error_code: Http2ErrorCode::Cancel,
    }
}
fn raw(connection: &mut Http2Connection, bytes: &[u8]) -> Result<()> {
    let mut wire = BytesMut::new();
    wire.extend_from_slice(bytes);
    connection.feed_bytes(&mut wire)
}
#[track_caller]
fn connection_failure(connection: &mut Http2Connection, result: Result<()>, code: Http2ErrorCode) {
    assert!(
        matches!(&result, Err(ProtoError::Http2ConnectionError { code: actual, .. }) if *actual == code),
        "{result:?}"
    );
    let frames = sent(connection);
    assert!(
        matches!(&frames, Ok(frames) if matches!(frames.last(), Some(Http2Frame::GoAway { error_code, .. }) if *error_code == code)),
        "{frames:?}"
    );
}
#[track_caller]
fn stream_failure(
    connection: &mut Http2Connection,
    result: Result<()>,
    id: u32,
    code: Http2ErrorCode,
) {
    assert!(
        matches!(&result, Err(ProtoError::Http2StreamError { stream_id, code: actual, .. }) if (*stream_id, *actual) == (id, code)),
        "{result:?}"
    );
    let frames = sent(connection);
    assert!(
        matches!(&frames, Ok(frames) if frames.contains(&Http2Frame::RstStream { stream_id: id, error_code: code })),
        "{frames:?}"
    );
}

#[test]
fn defaults_advertise_bounded_local_limits() -> Result<()> {
    let config = Http2Config::default();
    assert_eq!(config.local_settings.max_concurrent_streams, 128);
    assert_eq!(config.local_settings.max_header_list_size, 65_536);
    // Omitted peer settings still mean "unlimited" on the wire.
    assert_eq!(Http2Settings::default().max_concurrent_streams, u32::MAX);
    assert_eq!(Http2Settings::default().max_header_list_size, u32::MAX);
    let mut server = server()?;
    for index in 0..129 {
        open(&mut server, index * 2 + 1, true)?;
    }
    assert_eq!(server.active_stream_count(), 128);
    assert_eq!(
        sent(&mut server)?,
        [Http2Frame::RstStream {
            stream_id: 257,
            error_code: Http2ErrorCode::RefusedStream
        }]
    );
    Ok(())
}

#[test]
fn empty_continuation_flood_is_bounded() -> Result<()> {
    let mut server = server()?;
    let continuation = |end_headers| Http2Frame::Continuation {
        stream_id: 1,
        end_headers,
        header_block: Bytes::new(),
    };
    let headers = |stream_id| Http2Frame::Headers {
        stream_id,
        end_stream: true,
        end_headers: false,
        header_block: Bytes::from_static(b"\x82\x87\x84\x01\x04host"),
    };
    inject(&mut server, headers(1))?;
    for _ in 0..63 {
        inject(&mut server, continuation(false))?;
    }
    inject(&mut server, continuation(true))?;
    assert!(matches!(
        server.poll_event(),
        Some(Http2Event::RequestReceived { stream_id: 1, .. })
    ));
    let mut server = self::server()?;
    inject(&mut server, headers(1))?;
    for _ in 0..64 {
        inject(&mut server, continuation(false))?;
    }
    let result = inject(&mut server, continuation(false));
    connection_failure(&mut server, result, Http2ErrorCode::EnhanceYourCalm);
    Ok(())
}

#[test]
fn rejected_list_keeps_validating_literals() -> Result<()> {
    // The first field exceeds the limit; every later literal is decoded but not returned.
    let oversized = [0x00, 1, b'a', 1, b'b'];
    let block = |tail: &[u8]| [&oversized[..], tail].concat();
    let mut decoder = HpackDecoder::new(80, 33);
    let mut mixed = block(&[0x40, 1, b'x', 0x81, 0x1f]);
    mixed.extend_from_slice(&[0x00, 2, b'y', b'y', 0]);
    assert!(matches!(
        decoder.decode(&mixed),
        Err(ProtoError::HeaderListTooLarge { size: 102, max: 33 })
    ));
    assert!(matches!(
        decoder.decode(&[0xbe]),
        Err(ProtoError::HeaderListTooLarge { size: 34, .. })
    ));
    // An entry larger than the whole table empties it, also while discarding.
    let mut huge = block(&[0x40, 1, b'z', 60]);
    huge.extend_from_slice(&[b'v'; 60]);
    assert!(matches!(
        decoder.decode(&huge),
        Err(ProtoError::HeaderListTooLarge { .. })
    ));
    assert!(matches!(decoder.decode(&[0xbe]), Err(ProtoError::Hpack(_))));
    for tail in [
        &[0x00, 1, b'x', 1, 0xff][..],
        &[0x00, 1, b'x', 0x81, 0xff],
        &[0x00, 1, b'x', 2, b'a'],
        &[0x00, 1, 0xff, 0],
        &[0x7f, 0x00, 1, b'a'],
    ] {
        let result = HpackDecoder::new(4096, 33).decode(&block(tail));
        assert!(matches!(result, Err(ProtoError::Hpack(_))), "{tail:02x?}");
    }
    Ok(())
}

#[test]
fn repeated_table_updates_are_bounded() -> Result<()> {
    let mut decoder = HpackDecoder::default();
    decoder.set_max_table_size(0);
    decoder.set_max_table_size(4096);
    // 4096 is permitted again, but only the later zero satisfies the reduction.
    let grow = [0x3f, 0xe1, 0x1f];
    let block = [&grow[..], &[0x20, 0x30], &grow, &[0x82]].concat();
    assert_eq!(decoder.decode(&block)?.len(), 1);
    let updates = |count: usize| [vec![0x20; count], vec![0x82]].concat();
    assert_eq!(HpackDecoder::default().decode(&updates(16))?.len(), 1);
    assert!(HpackDecoder::default().decode(&updates(17)).is_err());
    let mut decoder = HpackDecoder::default();
    decoder.set_max_table_size(0);
    decoder.set_max_table_size(4096);
    assert!(
        decoder
            .decode(&[&grow[..], &[0x30, 0x82]].concat())
            .is_err()
    );
    Ok(())
}

#[test]
fn rapid_reset_flood_closes_connection() -> Result<()> {
    let mut server = server()?;
    let mut accepted = 0;
    let result = (0..2000).try_for_each(|index| {
        let id = index * 2 + 1;
        open(&mut server, id, true)?;
        inject(&mut server, reset(id))?;
        accepted += 1;
        while server.poll_event().is_some() {}
        Ok(())
    });
    assert_eq!(accepted, 512);
    connection_failure(&mut server, result, Http2ErrorCode::EnhanceYourCalm);
    Ok(())
}

#[test]
fn completed_streams_restore_reset_credit() -> Result<()> {
    let mut server = server()?;
    for index in 0..2000 {
        let id = index * 4 + 1;
        open(&mut server, id, true)?;
        inject(&mut server, reset(id))?;
        open(&mut server, id + 2, true)?;
        server.submit_response(id + 2, &Response::ok("done"))?;
        window(&mut server, 0, 4)?;
        sent(&mut server)?;
        while server.poll_event().is_some() {}
    }
    assert_eq!(server.active_stream_count(), 0);
    Ok(())
}
fn window(connection: &mut Http2Connection, stream_id: u32, increment: u32) -> Result<()> {
    inject(
        connection,
        Http2Frame::WindowUpdate {
            stream_id,
            increment,
        },
    )
}

#[test]
fn induced_stream_errors_spend_reset_credit() -> Result<()> {
    // The peer provokes our RST_STREAM instead of sending its own.
    let mut server = server()?;
    let mut last = Ok(());
    let mut provoked = 0;
    for index in 0..2000 {
        let id = index * 2 + 1;
        open(&mut server, id, true)?;
        let [a, b, c, d] = id.to_be_bytes();
        last = raw(&mut server, &[0, 0, 4, 8, 0, a, b, c, d, 0, 0, 0, 0]);
        if !matches!(last, Err(ProtoError::Http2StreamError { .. })) {
            break;
        }
        provoked += 1;
    }
    assert_eq!(provoked, 512);
    connection_failure(&mut server, last, Http2ErrorCode::EnhanceYourCalm);
    Ok(())
}

#[test]
fn undrained_acknowledgements_are_bounded() -> Result<()> {
    let ping = || Http2Frame::Ping {
        ack: false,
        opaque_data: [7; 8],
    };
    let settings = || Http2Frame::Settings {
        ack: false,
        settings: Http2Settings::default(),
    };
    for frame in [&ping as &dyn Fn() -> Http2Frame, &settings] {
        let mut server = server()?;
        for _ in 0..1024 {
            inject(&mut server, frame())?;
        }
        assert_eq!(sent(&mut server)?.len(), 1024);
        // Draining the output restores the whole allowance.
        for _ in 0..1024 {
            inject(&mut server, frame())?;
        }
        let result = inject(&mut server, frame());
        connection_failure(&mut server, result, Http2ErrorCode::EnhanceYourCalm);
    }
    Ok(())
}

#[test]
fn sparse_stream_ids_keep_closed_state() -> Result<()> {
    let mut server = server()?;
    let mut id = 1;
    for _ in 0..5000 {
        open(&mut server, id, true)?;
        server.submit_response(id, &Response::ok(Bytes::new()))?;
        sent(&mut server)?;
        while server.poll_event().is_some() {}
        id += 4;
    }
    let result = open(&mut server, id - 4, true);
    connection_failure(&mut server, result, Http2ErrorCode::StreamClosed);
    Ok(())
}

#[test]
fn closed_stream_frames_match_close_reason() -> Result<()> {
    // A peer that reset the stream gets a stream error and keeps its connection.
    let mut server = server()?;
    open(&mut server, 5, false)?;
    inject(&mut server, reset(5))?;
    let result = inject(&mut server, data(5, 1, true));
    stream_failure(&mut server, result, 5, Http2ErrorCode::StreamClosed);
    let result = open(&mut server, 5, true);
    stream_failure(&mut server, result, 5, Http2ErrorCode::StreamClosed);
    // Frames in flight when this endpoint reset the stream are discarded.
    open(&mut server, 7, false)?;
    server.cancel_stream(7)?;
    sent(&mut server)?;
    inject(&mut server, data(7, 1, false))?;
    inject(&mut server, stateless(7, &[("x-late", "1")], true))?;
    assert!(sent(&mut server)?.is_empty());
    // A stream still waiting for its response rejects more input by itself.
    open(&mut server, 9, true)?;
    let result = open(&mut server, 9, true);
    stream_failure(&mut server, result, 9, Http2ErrorCode::StreamClosed);

    for skipped in [true, false] {
        for headers in [true, false] {
            let mut server = self::server()?;
            open(&mut server, 5, true)?;
            server.submit_response(5, &Response::ok(Bytes::new()))?;
            sent(&mut server)?;
            let id = if skipped { 3 } else { 5 };
            let result = if headers {
                open(&mut server, id, true)
            } else {
                inject(&mut server, data(id, 1, true))
            };
            let code = if skipped && headers {
                Http2ErrorCode::ProtocolError
            } else {
                Http2ErrorCode::StreamClosed
            };
            connection_failure(&mut server, result, code);
        }
    }
    Ok(())
}

#[test]
fn data_before_headers_is_protocol_error() -> Result<()> {
    let mut client = client()?;
    let early = client.submit_request(&Request::get("https://host/early")?)?;
    let sibling = client.submit_request(&Request::get("https://host/sibling")?)?;
    inject(&mut client, stateless(early, &[(":status", "103")], false))?;
    sent_client(&mut client);
    let result = inject(&mut client, data(early, 1, true));
    stream_failure(&mut client, result, early, Http2ErrorCode::ProtocolError);
    inject(&mut client, stateless(sibling, &[(":status", "204")], true))?;
    assert!(
        matches!(client.poll_event(), Some(Http2Event::ResponseReceived { stream_id, .. }) if stream_id == sibling)
    );
    Ok(())
}
/// Discards client output, whose preface is not a frame.
fn sent_client(client: &mut Http2Connection) {
    client.take_tx_bytes(&mut BytesMut::new());
}

#[test]
fn settings_framing_precedes_value_checks() -> Result<()> {
    for (wire, code) in [
        // Nonzero stream with a window value that would also overflow.
        (
            &[0, 0, 6, 4, 0, 0, 0, 0, 1, 0, 4, 0xff, 0xff, 0xff, 0xff][..],
            Http2ErrorCode::ProtocolError,
        ),
        // Seven octets that start with a server push setting.
        (
            &[0, 0, 7, 4, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 1, 0],
            Http2ErrorCode::FrameSizeError,
        ),
        (
            &[
                0, 0, 12, 4, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0, 1, 0, 4, 0xff, 0, 0, 0,
            ],
            Http2ErrorCode::ProtocolError,
        ),
    ] {
        let mut client = client()?;
        sent_client(&mut client);
        let result = raw(&mut client, wire);
        connection_failure(&mut client, result, code);
    }
    Ok(())
}

#[test]
fn self_dependency_resets_only_its_stream() -> Result<()> {
    let mut server = server()?;
    let result = raw(&mut server, &[0, 0, 5, 2, 0, 0, 0, 0, 1, 0x80, 0, 0, 1, 9]);
    stream_failure(&mut server, result, 1, Http2ErrorCode::ProtocolError);
    // The rejected block still inserts x-a into the shared compression context.
    let mut wire = vec![0, 0, 21, 1, 0x25, 0, 0, 0, 1, 0, 0, 0, 1, 9];
    wire.extend_from_slice(b"\x82\x87\x84\x01\x04host\x40\x03x-a\x01b");
    wire[2] = (wire.len() - 9) as u8;
    let result = raw(&mut server, &wire);
    stream_failure(&mut server, result, 1, Http2ErrorCode::ProtocolError);
    assert!(server.poll_event().is_none());
    inject(
        &mut server,
        Http2Frame::Headers {
            stream_id: 3,
            end_stream: true,
            end_headers: true,
            header_block: Bytes::from_static(b"\x82\x87\x84\x01\x04host\xbe"),
        },
    )?;
    assert!(
        matches!(server.poll_event(), Some(Http2Event::RequestReceived { stream_id: 3, request }) if request.header("x-a") == Some("b"))
    );
    Ok(())
}

#[test]
fn window_updates_wait_for_half_window() -> Result<()> {
    let mut server = server_with(Http2Config {
        local_settings: Http2Settings {
            initial_window_size: 1000,
            ..Http2Config::default().local_settings
        },
        ..Http2Config::default()
    })?;
    let update = |stream_id, increment| Http2Frame::WindowUpdate {
        stream_id,
        increment,
    };
    open(&mut server, 1, false)?;
    // Padding alone consumes credit but does not trigger one reply per frame.
    for _ in 0..4 {
        let mut padded = vec![0, 0, 100, 0, 8, 0, 0, 0, 1, 99];
        padded.resize(109, 0);
        raw(&mut server, &padded)?;
    }
    inject(&mut server, data(1, 99, false))?;
    assert!(sent(&mut server)?.is_empty());
    inject(&mut server, data(1, 1, false))?;
    assert_eq!(sent(&mut server)?, [update(1, 500)]);
    inject(&mut server, data(1, 1000, false))?;
    assert_eq!(sent(&mut server)?, [update(1, 1000)]);
    // END_STREAM leaves nothing for a stream credit to pay for.
    inject(&mut server, data(1, 1000, true))?;
    assert!(sent(&mut server)?.is_empty());
    // 2,500 octets are outstanding; the connection threshold is 32,768.
    let mut total = 2500;
    let mut id = 3;
    while total + 1000 < 32_768 {
        open(&mut server, id, false)?;
        inject(&mut server, data(id, 1000, true))?;
        assert!(sent(&mut server)?.is_empty());
        total += 1000;
        id += 2;
    }
    open(&mut server, id, false)?;
    inject(&mut server, data(id, 1000, true))?;
    assert_eq!(sent(&mut server)?, [update(0, total + 1000)]);
    Ok(())
}

#[test]
fn discarded_data_restores_connection_window() -> Result<()> {
    let mut server = server()?;
    open(&mut server, 1, false)?;
    server.cancel_stream(1)?;
    sent(&mut server)?;
    let mut credited = 0;
    for _ in 0..40 {
        inject(&mut server, data(1, 16_384, false))?;
        for frame in sent(&mut server)? {
            let Http2Frame::WindowUpdate {
                stream_id: 0,
                increment,
            } = frame
            else {
                panic!("unexpected frame {frame:?}");
            };
            credited += increment;
        }
    }
    assert_eq!(credited, 40 * 16_384);
    Ok(())
}

#[test]
fn request_header_octets_and_host_checked() -> Result<()> {
    let request = |extra: &[(&'static str, &'static str)]| [GET, extra].concat();
    for extra in [
        ("x-control", "a\u{1}b"),
        ("x-control", "a\u{7f}b"),
        ("x-control", "a\u{1b}b"),
        ("host", "other"),
        ("host", "host:443"),
    ] {
        let mut server = server()?;
        let result = inject(&mut server, stateless(1, &request(&[extra]), true));
        stream_failure(&mut server, result, 1, Http2ErrorCode::ProtocolError);
        assert!(server.poll_event().is_none(), "{extra:?}");
    }
    let mut server = server()?;
    let fields = request(&[("host", "HOST"), ("x-text", "tab\tand é")]);
    inject(&mut server, stateless(1, &fields, true))?;
    assert!(
        matches!(server.poll_event(), Some(Http2Event::RequestReceived { request, .. }) if request.header("x-text") == Some("tab\tand é"))
    );
    // Without :authority, repeated host fields must still agree.
    let hosts = |second| [&GET[..3], &[("host", "host"), ("host", second)]].concat();
    let result = inject(&mut server, stateless(3, &hosts("other"), true));
    stream_failure(&mut server, result, 3, Http2ErrorCode::ProtocolError);
    Ok(())
}

#[test]
fn trailers_cannot_alter_message_metadata() -> Result<()> {
    let mut server = server()?;
    let fields = [GET, &[("authorization", "real"), ("x-tenant", "a")]].concat();
    inject(&mut server, stateless(1, &fields, false))?;
    inject(&mut server, data(1, 2, false))?;
    let trailers = [
        ("host", "evil"),
        ("authorization", "forged"),
        ("cookie", "admin=1"),
        ("x-forwarded-for", "127.0.0.1"),
        ("content-type", "text/html"),
        ("x-tenant", "b"),
        ("x-checksum", "1"),
        ("x-checksum", "2"),
    ];
    inject(&mut server, stateless(1, &trailers, true))?;
    let Some(Http2Event::RequestReceived { request, .. }) = server.poll_event() else {
        panic!("request was not delivered");
    };
    let received: Vec<_> = request
        .headers
        .iter()
        .map(|field| (field.name.as_str(), field.value.as_str()))
        .collect();
    assert_eq!(
        received,
        [
            ("authorization", "real"),
            ("x-tenant", "a"),
            ("x-checksum", "1"),
            ("x-checksum", "2"),
        ]
    );
    assert_eq!(request.body.len(), 2);
    // Framing fields in trailers stay a hard error.
    open(&mut server, 3, false)?;
    let result = inject(&mut server, stateless(3, &[("content-length", "0")], true));
    stream_failure(&mut server, result, 3, Http2ErrorCode::ProtocolError);
    Ok(())
}
