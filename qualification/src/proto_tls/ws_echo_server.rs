//! A WebSocket echo server that moves bytes between a blocking socket and the codec.

use std::{
    collections::VecDeque,
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

use nexora_proto::{
    BytesMut, Http1ServerCodec, ProtoError, WebSocketCloseCode, WebSocketCloseFrame,
    WebSocketCodec, WebSocketConfig, WebSocketHandshake, WebSocketMessage, WebSocketRole,
};

use super::{
    loopback::{finish, prepare},
    records::{Outcome, failed},
};

/// The largest message of the Autobahn cases.
pub const MAX_MESSAGE: usize = 16 * 1024 * 1024;
const TEXT: u8 = 1;
const BINARY: u8 = 2;

/// The defect of the negative control. It relabels text messages as binary in front of the codec,
/// so the codec has no reason to check their encoding. The echo gets the text label back.
#[derive(Default)]
struct UncheckedText {
    header: Vec<u8>,
    payload_left: u64,
    is_text: VecDeque<bool>,
}

impl UncheckedText {
    fn relabel(&mut self, mut input: &mut [u8]) {
        while let Some(first) = input.first_mut() {
            if self.payload_left != 0 {
                let skip = usize::try_from(self.payload_left)
                    .unwrap_or(usize::MAX)
                    .min(input.len());
                self.payload_left -= skip as u64;
                input = &mut input[skip..];
                continue;
            }
            if self.header.is_empty() {
                let opcode = *first & 15;
                if opcode == TEXT || opcode == BINARY {
                    self.is_text.push_back(opcode == TEXT);
                }
                if opcode == TEXT {
                    *first ^= TEXT | BINARY;
                }
            }
            self.header.push(*first);
            input = &mut input[1..];
            self.finish_header();
        }
    }

    fn finish_header(&mut self) {
        let &[_, second, ref rest @ ..] = self.header.as_slice() else {
            return;
        };
        let length = second & 127;
        let extended = match length {
            126 => 2,
            127 => 8,
            _ => 0,
        };
        let mask = if second & 128 == 0 { 0 } else { 4 };
        if rest.len() < extended + mask {
            return;
        }
        self.payload_left = if extended == 0 {
            u64::from(length)
        } else {
            rest[..extended]
                .iter()
                .fold(0, |size, &byte| size << 8 | u64::from(byte))
        };
        self.header.clear();
    }

    fn restore(&mut self, echo: &mut [u8]) {
        if self.is_text.pop_front() == Some(true)
            && let Some(first) = echo.first_mut()
        {
            *first ^= TEXT | BINARY;
        }
    }
}

struct Endpoint {
    stream: TcpStream,
    codec: WebSocketCodec,
    input: BytesMut,
    chunk: Vec<u8>,
    unchecked: Option<UncheckedText>,
}

impl Endpoint {
    fn send(&mut self, message: &WebSocketMessage) -> Outcome<()> {
        let mut wire = BytesMut::new();
        self.codec.encode_message(message, &mut wire)?;
        if matches!(
            message,
            WebSocketMessage::Text(_) | WebSocketMessage::Binary(_)
        ) && let Some(unchecked) = &mut self.unchecked
        {
            unchecked.restore(wire.as_mut_slice());
        }
        self.stream.write_all(&wire)?;
        Ok(())
    }

    fn close(&mut self, code: Option<WebSocketCloseCode>) -> Outcome<()> {
        let frame = code.map(|code| WebSocketCloseFrame {
            code,
            reason: String::new(),
        });
        self.send(&WebSocketMessage::Close(frame))?;
        // RFC 6455 section 7.1.1 lets the server close the TCP connection first.
        finish(&mut self.stream)
    }

    fn echo(&mut self) -> Outcome<()> {
        loop {
            match self.codec.decode_message(&mut self.input) {
                Ok(Some(message @ (WebSocketMessage::Text(_) | WebSocketMessage::Binary(_)))) => {
                    self.send(&message)?;
                }
                Ok(Some(WebSocketMessage::Ping(data))) => {
                    self.send(&WebSocketMessage::Pong(data))?;
                }
                Ok(Some(WebSocketMessage::Pong(_))) => {}
                Ok(Some(WebSocketMessage::Close(frame))) => {
                    return self.close(frame.map(|frame| frame.code));
                }
                Ok(None) => {
                    let count = self.stream.read(&mut self.chunk)?;
                    if count == 0 {
                        return Ok(());
                    }
                    let received = &mut self.chunk[..count];
                    if let Some(unchecked) = &mut self.unchecked {
                        unchecked.relabel(received);
                    }
                    self.input.extend_from_slice(received);
                }
                Err(error) => {
                    return self.close(Some(match error {
                        ProtoError::InvalidUtf8(_) => WebSocketCloseCode::InvalidFramePayloadData,
                        ProtoError::WebSocketFrameTooLarge { .. }
                        | ProtoError::WebSocketMessageTooLarge { .. } => {
                            WebSocketCloseCode::MessageTooBig
                        }
                        _ => WebSocketCloseCode::ProtocolError,
                    }));
                }
            }
        }
    }
}

/// Accepts the upgrade and echoes every message until the connection ends.
pub fn serve_connection(mut stream: TcpStream, unchecked_utf8: bool) -> Outcome<()> {
    prepare(&stream, Duration::from_secs(120), Duration::from_secs(10))?;
    let mut http = Http1ServerCodec::default();
    let mut input = BytesMut::new();
    let mut chunk = vec![0; 65_536];
    let request = loop {
        if let Some((request, _)) = http.decode_request(&mut input)? {
            break request;
        }
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            return Err(failed("the peer closed the connection before the upgrade"));
        }
        input.extend_from_slice(&chunk[..count]);
    };
    let key = WebSocketHandshake::validate_upgrade_request(&request)?;
    let mut wire = BytesMut::new();
    http.encode_response(&WebSocketHandshake::build_upgrade_response(&key), &mut wire)?;
    stream.write_all(&wire)?;
    let mut unchecked = unchecked_utf8.then(UncheckedText::default);
    if let Some(unchecked) = &mut unchecked {
        unchecked.relabel(input.as_mut_slice());
    }
    let config = WebSocketConfig {
        max_frame_size: MAX_MESSAGE,
        max_message_size: MAX_MESSAGE,
    };
    Endpoint {
        stream,
        codec: WebSocketCodec::new(WebSocketRole::Server, config),
        input,
        chunk,
        unchecked,
    }
    .echo()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relabeling_only_touches_text_headers() {
        // A masked text frame whose payload looks like another header, a ping, and a long binary.
        let mut wire = vec![0x81, 0x82, 1, 2, 3, 4, 0x81, 0x81, 0x89, 0x80, 1, 2, 3, 4];
        wire.extend([0x82, 126, 0, 200]);
        wire.extend([0x81; 200]);
        wire.extend([0x81, 0]);
        let mut expected = wire.clone();
        expected[0] = 0x82;
        expected[218] = 0x82;
        for piece in [1, 7, wire.len()] {
            let mut relabeled = wire.clone();
            let mut unchecked = UncheckedText::default();
            for part in relabeled.chunks_mut(piece) {
                unchecked.relabel(part);
            }
            assert_eq!(relabeled, expected);
            assert_eq!(unchecked.is_text, [true, false, true]);
        }
    }
}
