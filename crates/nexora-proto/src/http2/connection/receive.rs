//! Inbound frame processing and the limits that bound peer-driven work.

use super::*;
use crate::http2::Http2FrameType;

/// CONTINUATION frames accepted per header block, including empty ones.
const MAX_CONTINUATIONS: u32 = 64;

/// Treatment of a header block after HPACK decoding. Every block is decoded
/// because the compression context is shared by the whole connection.
#[derive(Clone, Copy)]
enum BlockFate {
    Deliver,
    Discard,
    Reject(Http2ErrorCode, &'static str),
}
pub(super) struct HeaderBlock {
    stream_id: u32,
    end_stream: bool,
    bytes: BytesMut,
    continuations: u32,
    fate: BlockFate,
}

impl Http2Connection {
    pub(super) fn feed_inner(&mut self, src: &mut BytesMut) -> Result<()> {
        while self.preface < CLIENT_PREFACE.len() && !src.is_empty() {
            if src[0] != CLIENT_PREFACE[self.preface] {
                return Err(connection_error(
                    Http2ErrorCode::ProtocolError,
                    "invalid client connection preface",
                ));
            }
            src.advance(1);
            self.preface += 1;
        }
        if self.preface < CLIENT_PREFACE.len() {
            return Ok(());
        }
        while let Some(header) = frame::peek_header(src.as_slice()) {
            let settings =
                header.frame_type == Http2FrameType::Settings && header.flags & frame::ACK == 0;
            if !self.received_settings && !settings {
                return Err(connection_error(
                    Http2ErrorCode::ProtocolError,
                    "first peer frame must be SETTINGS",
                ));
            }
            if self.block.as_ref().is_some_and(|block| {
                header.frame_type != Http2FrameType::Continuation
                    || header.stream_id != block.stream_id
            }) {
                return Err(connection_error(
                    Http2ErrorCode::ProtocolError,
                    "interleaved header block",
                ));
            }
            let end = frame::HEADER_SIZE + header.length as usize;
            let max_frame_size = self.config.local_settings.max_frame_size;
            let received = match frame::decode_received(src.as_slice(), max_frame_size) {
                Ok(Some(received)) => received,
                Ok(None) => break,
                Err(error @ ProtoError::Http2StreamError { .. }) => {
                    if src.len() < end {
                        break;
                    }
                    if header.frame_type != Http2FrameType::Priority
                        && self.is_idle(header.stream_id)
                    {
                        return Err(connection_error(
                            Http2ErrorCode::ProtocolError,
                            "invalid frame on idle stream",
                        ));
                    }
                    src.advance(end);
                    return Err(error);
                }
                Err(error) => return Err(error),
            };
            if settings {
                // The payload is well formed here. It is read again because a
                // decoded frame does not show which settings were present.
                self.receive_settings(&src.as_slice()[frame::HEADER_SIZE..end])?;
                src.advance(end);
                continue;
            }
            src.advance(end);
            self.handle_frame(received, header.length)?;
        }
        Ok(())
    }

    fn receive_settings(&mut self, payload: &[u8]) -> Result<()> {
        let mut settings = self.peer;
        let previous_window = i64::from(settings.initial_window_size);
        let largest_window = self.streams.values().map(|stream| stream.send_window).max();
        let mut table_sizes = Vec::new();
        for item in payload.as_chunks::<6>().0 {
            let id = u16::from_be_bytes([item[0], item[1]]);
            let value = u32::from_be_bytes([item[2], item[3], item[4], item[5]]);
            match id {
                1 => {
                    settings.header_table_size = value;
                    table_sizes.push(value as usize);
                }
                2 => {
                    if value == 1 && self.role == Http2Role::Client {
                        return Err(connection_error(
                            Http2ErrorCode::ProtocolError,
                            "server enabled unsupported push",
                        ));
                    }
                    settings.enable_push = value != 0;
                }
                3 => settings.max_concurrent_streams = value,
                4 => {
                    let delta = i64::from(value) - previous_window;
                    if largest_window.is_some_and(|window| window + delta > MAX_FLOW_CONTROL_WINDOW)
                    {
                        return Err(connection_error(
                            Http2ErrorCode::FlowControlError,
                            "SETTINGS occurrence overflows stream window",
                        ));
                    }
                    settings.initial_window_size = value;
                }
                5 => settings.max_frame_size = value,
                6 => settings.max_header_list_size = value,
                _ => {}
            }
        }
        let delta = i64::from(settings.initial_window_size) - previous_window;
        for stream in self.streams.values_mut() {
            stream.send_window += delta;
        }
        for size in table_sizes {
            self.encoder.set_max_table_size(size);
        }
        self.peer = settings;
        self.received_settings = true;
        self.queue_reply(Http2Frame::Settings {
            ack: true,
            settings: self.config.local_settings,
        })?;
        self.flush_data()
    }

    fn handle_frame(&mut self, received: frame::Received, length: u32) -> Result<()> {
        match received.frame {
            // Only acknowledgements arrive here; values go to receive_settings.
            Http2Frame::Settings { .. } => {
                if !self.awaiting_ack {
                    return Err(connection_error(
                        Http2ErrorCode::ProtocolError,
                        "unexpected SETTINGS acknowledgement",
                    ));
                }
                self.awaiting_ack = false;
                self.decoder
                    .set_max_table_size(self.config.local_settings.header_table_size as usize);
                self.events.push_back(Http2Event::SettingsAcknowledged);
            }
            Http2Frame::Headers {
                stream_id,
                end_stream,
                end_headers,
                header_block,
            } => {
                let mut fate = self.accept_headers(stream_id)?;
                if received.self_dependent && matches!(fate, BlockFate::Deliver) {
                    fate = BlockFate::Reject(
                        Http2ErrorCode::ProtocolError,
                        "stream cannot depend on itself",
                    );
                }
                let mut bytes = BytesMut::new();
                bytes.extend_from_slice(header_block.as_slice());
                self.block = Some(HeaderBlock {
                    stream_id,
                    end_stream,
                    bytes,
                    continuations: 0,
                    fate,
                });
                if end_headers {
                    self.finish_headers()?;
                }
            }
            Http2Frame::Continuation {
                end_headers,
                header_block,
                ..
            } => {
                let block = self.block.as_mut().ok_or_else(|| {
                    connection_error(Http2ErrorCode::ProtocolError, "unexpected CONTINUATION")
                })?;
                block.continuations += 1;
                if block.continuations > MAX_CONTINUATIONS {
                    return Err(connection_error(
                        Http2ErrorCode::EnhanceYourCalm,
                        "too many CONTINUATION frames",
                    ));
                }
                block.bytes.extend_from_slice(header_block.as_slice());
                let limit = (self.config.local_settings.max_header_list_size as usize)
                    .saturating_mul(2)
                    .saturating_add(1024);
                if block.bytes.len() > limit {
                    return Err(connection_error(
                        Http2ErrorCode::EnhanceYourCalm,
                        "compressed header block too large",
                    ));
                }
                if end_headers {
                    self.finish_headers()?;
                }
            }
            Http2Frame::Data {
                stream_id,
                end_stream,
                data,
            } => self.receive_data(stream_id, end_stream, &data, i64::from(length))?,
            Http2Frame::WindowUpdate {
                stream_id,
                increment,
            } => self.window_update(stream_id, increment)?,
            Http2Frame::RstStream {
                stream_id,
                error_code,
            } => self.receive_reset(stream_id, error_code)?,
            Http2Frame::Ping { ack, opaque_data } => {
                if ack {
                    self.events
                        .push_back(Http2Event::PingAcknowledged(opaque_data));
                } else {
                    self.queue_reply(Http2Frame::Ping {
                        ack: true,
                        opaque_data,
                    })?;
                }
            }
            Http2Frame::GoAway {
                last_stream_id,
                error_code,
                debug_data,
            } => {
                if self.received_goaway.is_some_and(|old| last_stream_id > old) {
                    return Err(connection_error(
                        Http2ErrorCode::ProtocolError,
                        "GOAWAY increases last stream identifier",
                    ));
                }
                self.received_goaway = Some(last_stream_id);
                if self.role == Http2Role::Client {
                    let refused: Vec<_> = self
                        .streams
                        .range((last_stream_id.saturating_add(1))..)
                        .map(|(&id, _)| id)
                        .collect();
                    for stream_id in refused {
                        self.close_stream(stream_id, ClosedBy::LocalReset);
                        self.events.push_back(Http2Event::StreamReset {
                            stream_id,
                            error_code: Http2ErrorCode::RefusedStream,
                        });
                    }
                }
                self.events.push_back(Http2Event::GoAwayReceived {
                    last_stream_id,
                    error_code,
                    debug_data,
                });
            }
            // Priority signals are ignored; decoding already rejected self-dependency.
            Http2Frame::Priority { .. } => {}
            Http2Frame::Unknown { header, .. } => {
                if header.frame_type == Http2FrameType::PushPromise {
                    return Err(connection_error(
                        Http2ErrorCode::ProtocolError,
                        "server push is disabled",
                    ));
                }
            }
        }
        self.retire();
        Ok(())
    }

    fn is_idle(&self, id: u32) -> bool {
        id == 0
            || id.is_multiple_of(2)
            || if self.role == Http2Role::Client {
                id >= self.next_stream
            } else {
                id > self.last_peer_stream
            }
    }

    fn accept_headers(&mut self, id: u32) -> Result<BlockFate> {
        if let Some(stream) = self.streams.get(&id) {
            return Ok(if stream.state.test(StreamState::REMOTE_CLOSED) {
                BlockFate::Reject(Http2ErrorCode::StreamClosed, "HEADERS after END_STREAM")
            } else {
                BlockFate::Deliver
            });
        }
        if !self.is_idle(id) {
            return match self.closed.cause(id) {
                Some(ClosedBy::LocalReset) => Ok(BlockFate::Discard),
                Some(ClosedBy::PeerReset) => Ok(BlockFate::Reject(
                    Http2ErrorCode::StreamClosed,
                    "HEADERS after RST_STREAM",
                )),
                Some(ClosedBy::EndStream) => Err(connection_error(
                    Http2ErrorCode::StreamClosed,
                    "HEADERS on completed stream",
                )),
                // A client opened every identifier below its next one, so an
                // unknown stream only means that the history has moved on.
                None if self.role == Http2Role::Client => Ok(BlockFate::Discard),
                None => Err(connection_error(
                    Http2ErrorCode::ProtocolError,
                    "new stream identifier is not increasing",
                )),
            };
        }
        if self.role == Http2Role::Client || id == 0 || id.is_multiple_of(2) {
            return Err(connection_error(
                Http2ErrorCode::ProtocolError,
                "invalid new stream identifier",
            ));
        }
        self.last_peer_stream = id;
        if self.sent_goaway.is_some_and(|last| id > last)
            || self.streams.len() >= self.config.local_settings.max_concurrent_streams as usize
        {
            self.closed.record(id, ClosedBy::LocalReset);
            self.queue_reply(Http2Frame::RstStream {
                stream_id: id,
                error_code: Http2ErrorCode::RefusedStream,
            })?;
            return Ok(BlockFate::Discard);
        }
        self.streams.insert(id, self.new_stream());
        Ok(BlockFate::Deliver)
    }

    fn finish_headers(&mut self) -> Result<()> {
        let block = self.block.take().ok_or_else(|| {
            connection_error(Http2ErrorCode::ProtocolError, "missing header block")
        })?;
        let id = block.stream_id;
        let decoded = match self.decoder.decode(block.bytes.as_slice()) {
            Err(error) if !matches!(error, ProtoError::HeaderListTooLarge { .. }) => {
                return Err(connection_error(
                    Http2ErrorCode::CompressionError,
                    &error.to_string(),
                ));
            }
            decoded => decoded,
        };
        match block.fate {
            BlockFate::Deliver => {}
            BlockFate::Discard => return Ok(()),
            BlockFate::Reject(code, reason) => return Err(stream_error(id, code, reason)),
        }
        let fields = decoded.map_err(|_| {
            stream_error(id, Http2ErrorCode::EnhanceYourCalm, "header list too large")
        })?;
        let stream = self.streams.get_mut(&id).ok_or_else(|| {
            stream_error(id, Http2ErrorCode::StreamClosed, "headers on closed stream")
        })?;
        let trailers = stream.headers.is_some();
        validate_headers(&fields, self.role, trailers, id)?;
        if trailers {
            if !block.end_stream {
                return Err(stream_error(
                    id,
                    Http2ErrorCode::ProtocolError,
                    "trailers must end stream",
                ));
            }
            return self.complete_message(id, fields);
        }
        if self.role == Http2Role::Client
            && fields
                .iter()
                .any(|(name, value)| name == ":status" && value.starts_with('1'))
        {
            if block.end_stream {
                return Err(stream_error(
                    id,
                    Http2ErrorCode::ProtocolError,
                    "informational response ends stream",
                ));
            }
            return Ok(());
        }
        stream.headers = Some(fields);
        if block.end_stream {
            self.complete_message(id, Vec::new())?;
        }
        Ok(())
    }

    /// `credit` is the frame length, because padding also consumes both windows.
    fn receive_data(&mut self, id: u32, end: bool, data: &Bytes, credit: i64) -> Result<()> {
        if credit > self.recv_window {
            return Err(connection_error(
                Http2ErrorCode::FlowControlError,
                "connection receive window exhausted",
            ));
        }
        self.recv_window -= credit;
        if let Some(increment) = replenish(&mut self.recv_window, DEFAULT_INITIAL_WINDOW_SIZE) {
            self.queue(Http2Frame::WindowUpdate {
                stream_id: 0,
                increment,
            })?;
        }
        let Some(stream) = self.streams.get_mut(&id) else {
            return self.data_without_stream(id);
        };
        if stream.state.test(StreamState::REMOTE_CLOSED) {
            return Err(stream_error(
                id,
                Http2ErrorCode::StreamClosed,
                "DATA after END_STREAM",
            ));
        }
        if stream.headers.is_none() {
            return Err(stream_error(
                id,
                Http2ErrorCode::ProtocolError,
                "DATA before message headers",
            ));
        }
        if credit > stream.recv_window {
            return Err(stream_error(
                id,
                Http2ErrorCode::FlowControlError,
                "stream receive window exhausted",
            ));
        }
        stream.recv_window -= credit;
        let size = stream.body.len().saturating_add(data.len());
        if size > self.config.max_body_size {
            self.events.push_back(Http2Event::StreamBodyTooLarge {
                stream_id: id,
                size,
                max: self.config.max_body_size,
            });
            self.close_stream(id, ClosedBy::LocalReset);
            return self.queue(Http2Frame::RstStream {
                stream_id: id,
                error_code: Http2ErrorCode::Cancel,
            });
        }
        stream.body.extend_from_slice(data.as_slice());
        if end {
            return self.complete_message(id, Vec::new());
        }
        let target = i64::from(self.config.local_settings.initial_window_size);
        if let Some(increment) = replenish(&mut stream.recv_window, target) {
            self.queue(Http2Frame::WindowUpdate {
                stream_id: id,
                increment,
            })?;
        }
        Ok(())
    }

    fn data_without_stream(&self, id: u32) -> Result<()> {
        if self.is_idle(id) {
            return Err(connection_error(
                Http2ErrorCode::ProtocolError,
                "DATA on idle stream",
            ));
        }
        match self.closed.cause(id) {
            Some(ClosedBy::LocalReset) => Ok(()),
            Some(ClosedBy::PeerReset) => Err(stream_error(
                id,
                Http2ErrorCode::StreamClosed,
                "DATA after RST_STREAM",
            )),
            None if self.role == Http2Role::Client => Ok(()),
            Some(ClosedBy::EndStream) | None => Err(connection_error(
                Http2ErrorCode::StreamClosed,
                "DATA on closed stream",
            )),
        }
    }

    fn receive_reset(&mut self, id: u32, error_code: Http2ErrorCode) -> Result<()> {
        if self.is_idle(id) {
            return Err(connection_error(
                Http2ErrorCode::ProtocolError,
                "RST_STREAM on idle stream",
            ));
        }
        let Some(stream) = self.close_stream(id, ClosedBy::PeerReset) else {
            return Ok(());
        };
        self.events.push_back(Http2Event::StreamReset {
            stream_id: id,
            error_code,
        });
        // A reset before the response starts frees a concurrency slot while the
        // request may still be running, which is what a reset flood exploits.
        if self.role == Http2Role::Server && !stream.state.test(StreamState::SEND_STARTED) {
            self.spend_reset()?;
        }
        Ok(())
    }

    fn window_update(&mut self, id: u32, increment: u32) -> Result<()> {
        let increment = i64::from(increment);
        if id == 0 {
            if self.send_window + increment > MAX_FLOW_CONTROL_WINDOW {
                return Err(connection_error(
                    Http2ErrorCode::FlowControlError,
                    "connection window overflow",
                ));
            }
            self.send_window += increment;
        } else if let Some(stream) = self.streams.get_mut(&id) {
            if stream.send_window + increment > MAX_FLOW_CONTROL_WINDOW {
                return Err(stream_error(
                    id,
                    Http2ErrorCode::FlowControlError,
                    "stream window overflow",
                ));
            }
            stream.send_window += increment;
        } else if self.is_idle(id) {
            return Err(connection_error(
                Http2ErrorCode::ProtocolError,
                "WINDOW_UPDATE on idle stream",
            ));
        }
        self.flush_data()
    }
}

/// Restores a receive window once at least half of it has been consumed, so
/// small or padded frames cannot each cause a WINDOW_UPDATE.
fn replenish(window: &mut i64, target: i64) -> Option<u32> {
    let consumed = target - *window;
    if consumed == 0 || consumed * 2 < target {
        return None;
    }
    *window = target;
    u32::try_from(consumed).ok()
}
