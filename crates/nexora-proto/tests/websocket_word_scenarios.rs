//! Codec word boundaries and hostile frame sequences at the public seam.
use nexora_proto::{
    Bytes, BytesMut, ProtoError, Result, WebSocketCodec, WebSocketMessage, WebSocketRole,
};

const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

/// Builds a short frame by hand so invalid sequences reach the decoder.
fn wire(role: WebSocketRole, fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
    assert!(payload.len() < 126);
    let masked = role == WebSocketRole::Server;
    let mut out = vec![
        opcode | if fin { 0x80 } else { 0 },
        payload.len() as u8 | if masked { 0x80 } else { 0 },
    ];
    let mut body = payload.to_vec();
    if masked {
        out.extend_from_slice(&MASK);
        WebSocketCodec::apply_mask(&mut body, MASK);
    }
    out.extend_from_slice(&body);
    out
}

fn codec(role: WebSocketRole) -> WebSocketCodec {
    WebSocketCodec::new(role, Default::default())
}

const ROLES: [WebSocketRole; 2] = [WebSocketRole::Client, WebSocketRole::Server];

#[test]
fn peer_data_in_flight_during_a_local_close_is_delivered() -> Result<()> {
    for role in ROLES {
        let mut endpoint = codec(role);
        let mut out = BytesMut::new();
        endpoint.encode_message(&WebSocketMessage::Close(None), &mut out)?;
        let mut input = BytesMut::new();
        input.extend_from_slice(&wire(role, true, 1, b"late"));
        input.extend_from_slice(&wire(role, false, 2, b"frag"));
        input.extend_from_slice(&wire(role, true, 0, b"ment"));
        input.extend_from_slice(&wire(role, true, 8, &[]));
        input.extend_from_slice(&wire(role, true, 1, b"after"));
        let mut received = Vec::new();
        for _ in 0..3 {
            received.extend(endpoint.decode_message(&mut input)?);
        }
        assert_eq!(
            received,
            [
                WebSocketMessage::Text("late".into()),
                WebSocketMessage::Binary(Bytes::from("fragment")),
                WebSocketMessage::Close(None),
            ]
        );
        assert!(endpoint.decode_message(&mut input).is_err());
    }
    Ok(())
}

#[test]
fn empty_continuations_are_bounded_between_payload_octets() -> Result<()> {
    let role = WebSocketRole::Server;
    let empty = wire(role, false, 0, b"");
    let mut endpoint = codec(role);
    let mut input = BytesMut::new();
    input.extend_from_slice(&wire(role, false, 1, b"a"));
    for _ in 0..3 {
        input.extend_from_slice(&empty.repeat(64));
        input.extend_from_slice(&wire(role, false, 0, b"b"));
    }
    input.extend_from_slice(&wire(role, true, 0, b""));
    assert_eq!(
        endpoint.decode_message(&mut input)?,
        Some(WebSocketMessage::Text("abbb".into()))
    );
    input.extend_from_slice(&wire(role, false, 1, b"a"));
    input.extend_from_slice(&empty.repeat(65));
    assert!(matches!(
        endpoint.decode_message(&mut input),
        Err(ProtoError::WebSocketProtocol(_))
    ));
    Ok(())
}

#[test]
fn invalid_text_fails_before_its_frame_completes() -> Result<()> {
    // U+10FFFF is the last code point; 0xf4 0x90 already exceeds it.
    let text = b"\xce\xba\xe1\xbd\xb9\xf4\x90\x80\x80edited";
    for role in ROLES {
        for first in 0..=6 {
            let mut endpoint = codec(role);
            let mut stream = wire(role, false, 1, &text[..first]);
            let tail = wire(role, true, 0, &text[first..]);
            let header = tail.len() - (text.len() - first);
            stream.extend_from_slice(&tail);
            let invalid = stream.len() - tail.len() + header + (6 - first);
            let mut input = BytesMut::new();
            for (index, byte) in stream.iter().enumerate() {
                input.extend_from_slice(&[*byte]);
                let result = endpoint.decode_message(&mut input);
                if index == invalid {
                    assert!(matches!(result, Err(ProtoError::InvalidUtf8(_))));
                    break;
                }
                assert_eq!(result?, None, "split {first}, octet {index}");
            }
        }
    }
    Ok(())
}

#[test]
fn trickled_multibyte_text_survives_every_boundary() -> Result<()> {
    let text = "\u{3ba}\u{1f79}\u{10ffff}\u{e9}";
    for role in ROLES {
        for first in 0..=text.len() {
            let mut endpoint = codec(role);
            let mut stream = wire(role, false, 1, &text.as_bytes()[..first]);
            stream.extend_from_slice(&wire(role, true, 0, &text.as_bytes()[first..]));
            let mut input = BytesMut::new();
            let mut message = None;
            for byte in stream {
                assert!(message.is_none());
                input.extend_from_slice(&[byte]);
                message = endpoint.decode_message(&mut input)?;
            }
            assert_eq!(message, Some(WebSocketMessage::Text(text.into())));
        }
    }
    Ok(())
}

#[test]
fn word_batches_preserve_payload_boundaries() {
    for mask in [[0, 0, 0, 0], [0xff; 4], [0x37, 0xfa, 0x21, 0x3d]] {
        for offset in 0..32 {
            for len in [0, 1, 7, 8, 31, 32, 33, 63, 64, 65, 255, 256, 257, 8193] {
                let mut bytes: Vec<_> = (0..offset + len + 32).map(|i| i as u8).collect();
                let original = bytes.clone();
                WebSocketCodec::apply_mask(&mut bytes[offset..offset + len], mask);
                assert_eq!(&bytes[..offset], &original[..offset]);
                assert_eq!(&bytes[offset + len..], &original[offset + len..]);
                for (i, byte) in bytes[offset..offset + len].iter().enumerate() {
                    assert_eq!(*byte, original[offset + i] ^ mask[i & 3]);
                }
                WebSocketCodec::apply_mask(&mut bytes[offset..offset + len], mask);
                assert_eq!(bytes, original);
            }
        }
    }
}
