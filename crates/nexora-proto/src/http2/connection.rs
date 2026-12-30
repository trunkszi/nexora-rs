//! Sans-IO HTTP/2 connection and multiplexed stream lifecycle.
use std::collections::{BTreeMap, VecDeque};

use uarch::prelude::*;

mod closed;
mod message;
mod receive;

use closed::{ClosedBy, ClosedStreams};
use receive::HeaderBlock;

use super::{
    HpackDecoder, HpackEncoder, Http2Frame, Http2Settings, connection_error,
    frame::{self, CLIENT_PREFACE, DEFAULT_INITIAL_WINDOW_SIZE, MAX_FLOW_CONTROL_WINDOW},
    stream_error, validate_headers, validate_settings,
};
use crate::{
    Bytes, BytesMut, Headers, Http2ErrorCode, Method, ProtoError, Request, Response, Result,
    StatusCode, Uri, Version,
};

/// Early resets a peer may accumulate; each completed stream restores one.
/// Counting streams instead of time keeps the limit independent of a clock.
const RESET_CREDIT: u32 = 512;
/// Peer-triggered replies queued between two `take_tx_bytes` calls.
const MAX_QUEUED_REPLIES: u32 = 1024;
/// Default limits advertised to the peer. An omitted SETTINGS value means
/// "unlimited" on the wire, so these must not move to `Http2Settings`.
const MAX_CONCURRENT_STREAMS: u32 = 128;
const MAX_HEADER_LIST_SIZE: u32 = 65_536;

/// Endpoint role; server push is intentionally disabled.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Http2Role {
    Client,
    Server,
}
/// Local receive limits and advertised connection settings.
/// The default admits 128 concurrent peer streams and 64 KiB header lists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Http2Config {
    pub local_settings: Http2Settings,
    pub max_body_size: usize,
}
#[rustfmt::skip]
impl Default for Http2Config {
    fn default() -> Self {
        Self {
            local_settings: Http2Settings {
                enable_push: false,
                max_concurrent_streams: MAX_CONCURRENT_STREAMS,
                max_header_list_size: MAX_HEADER_LIST_SIZE,
                ..Http2Settings::default()
            },
            max_body_size: 16 * 1024 * 1024,
        }
    }
}
/// Completed messages and connection or stream lifecycle notifications.
#[derive(Debug, Clone, PartialEq, Eq)]
#[rustfmt::skip]
pub enum Http2Event {
    RequestReceived { stream_id: u32, request: Request },
    ResponseReceived { stream_id: u32, response: Response },
    StreamReset { stream_id: u32, error_code: Http2ErrorCode },
    StreamBodyTooLarge { stream_id: u32, size: usize, max: usize },
    SettingsAcknowledged,
    PingAcknowledged([u8; 8]),
    GoAwayReceived { last_stream_id: u32, error_code: Http2ErrorCode, debug_data: Bytes },
}
bitword! {
    struct StreamState(u64) {
        [0] LOCAL_CLOSED,
        [1] REMOTE_CLOSED,
        [2] SEND_STARTED,
        [3] HEAD_REQUEST,
    }
}
struct Stream {
    send_window: i64,
    recv_window: i64,
    outgoing: Bytes,
    offset: usize,
    state: StreamState,
    headers: Option<Vec<(String, String)>>,
    body: BytesMut,
}
#[rustfmt::skip]
impl Stream {
    fn new(send: i64, recv: i64) -> Self {
        Self { send_window: send, recv_window: recv, outgoing: Bytes::new(), offset: 0,
            state: StreamState::new(0), headers: None, body: BytesMut::new() }
    }
}
/// A transport-independent, single-threaded HTTP/2 multiplexer.
pub struct Http2Connection {
    role: Http2Role,
    config: Http2Config,
    peer: Http2Settings,
    streams: BTreeMap<u32, Stream>,
    closed: ClosedStreams,
    reset_credit: u32,
    queued_replies: u32,
    events: VecDeque<Http2Event>,
    tx: BytesMut,
    encoder: HpackEncoder,
    decoder: HpackDecoder,
    preface: usize,
    received_settings: bool,
    awaiting_ack: bool,
    next_stream: u32,
    last_peer_stream: u32,
    processed_peer_stream: u32,
    send_window: i64,
    recv_window: i64,
    block: Option<HeaderBlock>,
    sent_goaway: Option<u32>,
    received_goaway: Option<u32>,
    failure: Option<ProtoError>,
}
#[rustfmt::skip]
impl Http2Connection {
    /// Creates a connection and queues its initial SETTINGS and client preface.
    /// # Errors
    /// This constructor does not return errors; invalid settings fail on protocol operations.
    /// # Panics
    /// Does not panic.
    pub fn new(role: Http2Role, mut config: Http2Config) -> Self {
        config.local_settings.enable_push = false;
        let mut tx = BytesMut::new();
        if role == Http2Role::Client {
            tx.extend_from_slice(CLIENT_PREFACE);
        }
        let failure =
            validate_settings(config.local_settings).and_then(|()| frame::encode_frame(&Http2Frame::Settings { ack: false, settings: config.local_settings }, &mut tx)).err();
        Self {
            role,
            config,
            peer: Http2Settings::default(),
            streams: BTreeMap::new(),
            closed: ClosedStreams::new(),
            reset_credit: RESET_CREDIT,
            queued_replies: 0,
            events: VecDeque::new(),
            tx,
            encoder: HpackEncoder::new(4096),
            decoder: HpackDecoder::new(config.local_settings.header_table_size.max(4096) as usize, config.local_settings.max_header_list_size as usize),
            preface: if role == Http2Role::Client { 24 } else { 0 },
            received_settings: false,
            awaiting_ack: true,
            next_stream: 1,
            last_peer_stream: 0,
            processed_peer_stream: 0,
            send_window: DEFAULT_INITIAL_WINDOW_SIZE,
            recv_window: DEFAULT_INITIAL_WINDOW_SIZE,
            block: None,
            sent_goaway: None,
            received_goaway: None,
            failure,
        }
    }
    /// Creates a client with default limits.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn client_default() -> Self { Self::new(Http2Role::Client, Http2Config::default()) }
    /// Creates a server with default limits.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn server_default() -> Self { Self::new(Http2Role::Server, Http2Config::default()) }
    /// Returns the local endpoint role.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn role(&self) -> Http2Role { self.role }
    /// Consumes complete frames, retaining incomplete frames in `src`.
    /// # Errors
    /// Returns protocol, compression, stream, or flow-control errors for invalid input.
    /// A stream error resets only that stream: call again to process the rest of `src`.
    /// A connection error is permanent and queues GOAWAY. It includes
    /// `EnhanceYourCalm` for peers that exceed a reset, reply, or CONTINUATION limit.
    /// # Panics
    /// Does not panic.
    pub fn feed_bytes(&mut self, src: &mut BytesMut) -> Result<()> {
        self.check_live()?;
        let mut result = self.feed_inner(src);
        if let Err(ProtoError::Http2StreamError { stream_id, code, .. }) = &result {
            let reset = Http2Frame::RstStream { stream_id: *stream_id, error_code: *code };
            self.close_stream(*stream_id, ClosedBy::LocalReset);
            // Invalid frames that make this endpoint reset the stream cost as
            // much as a reset sent by the peer.
            if let Err(error) = self.spend_reset().and_then(|()| self.queue(reset)) {
                result = Err(error);
            }
        }
        if let Err(error @ ProtoError::Http2ConnectionError { code, .. }) = &result {
            let _queued = self.queue(Http2Frame::GoAway { last_stream_id: self.last_peer_stream, error_code: *code, debug_data: Bytes::new() });
            self.failure = Some(error.clone());
        }
        result
    }
    /// Removes the next completed-message or lifecycle notification.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn poll_event(&mut self) -> Option<Http2Event> {
        self.events.pop_front()
    }
    /// Appends all currently queued wire bytes to `out`.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn take_tx_bytes(&mut self, out: &mut BytesMut) {
        out.extend_from_slice(self.tx.as_slice());
        self.tx.clear();
        self.queued_replies = 0;
    }
    /// Reports whether encoded wire bytes are available.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn has_tx_bytes(&self) -> bool {
        !self.tx.is_empty()
    }
    /// Opens an odd-numbered client stream and queues a request.
    /// # Errors
    /// Returns an error for the wrong role, draining connections, exhausted limits, or invalid headers.
    /// # Panics
    /// Does not panic.
    pub fn submit_request(&mut self, req: &Request) -> Result<u32> {
        self.check_live()?;
        if !self.can_open_stream() {
            return Err(connection_error(Http2ErrorCode::RefusedStream, "cannot open request stream"));
        }
        let id = self.next_stream;
        let mut fields = vec![(":method".into(), req.method.as_str().into())];
        if req.method != Method::Connect {
            fields.push((":scheme".into(), req.uri.scheme().as_str().into()));
            let path = if req.method == Method::Options && req.uri.path_and_query() == "/*" {
                "*"
            } else {
                req.uri.path_and_query()
            };
            fields.push((":path".into(), path.into()));
        }
        let authority = if req.method == Method::Connect {
            if req.uri.host().contains(':') {
                format!("[{}]:{}", req.uri.host(), req.uri.port())
            } else {
                format!("{}:{}", req.uri.host(), req.uri.port())
            }
        } else {
            req.uri.authority()
        };
        fields.push((":authority".into(), authority.clone()));
        fields.extend(req.headers.iter().filter(|field| field.name != "host").map(|field| (field.name.clone(), field.value.clone())));
        validate_headers(&fields, Http2Role::Server, false, id)?;
        if req.headers.content_length()?.is_some_and(|size| size != req.body.len()) {
            return Err(stream_error(id, Http2ErrorCode::ProtocolError, "request content length disagrees with body"));
        }
        if req.headers.get("host").is_some_and(|host| !host.eq_ignore_ascii_case(&authority)) {
            return Err(stream_error(id, Http2ErrorCode::ProtocolError, "host disagrees with request authority"));
        }
        self.encode_headers(id, &fields, req.body.is_empty())?;
        let mut stream = self.new_stream();
        stream.outgoing = req.body.clone();
        stream.state = stream.state.patch(patch!(StreamState { SEND_STARTED: true })
            .with_flag(StreamState::LOCAL_CLOSED, req.body.is_empty())
            .with_flag(StreamState::HEAD_REQUEST, req.method == Method::Head));
        self.streams.insert(id, stream);
        self.next_stream += 2;
        self.flush_data()?;
        Ok(id)
    }
    /// Queues a final response on an existing server stream.
    /// # Errors
    /// Returns an error for closed streams, invalid roles, or invalid response headers.
    /// # Panics
    /// Does not panic.
    pub fn submit_response(&mut self, stream_id: u32, resp: &Response) -> Result<()> {
        self.check_live()?;
        let stream = self.streams.get(&stream_id).ok_or_else(|| stream_error(stream_id, Http2ErrorCode::StreamClosed, "unknown response stream"))?;
        if self.role != Http2Role::Server || !stream.state.matches(pattern!(StreamState { !SEND_STARTED & REMOTE_CLOSED })) {
            return Err(stream_error(stream_id, Http2ErrorCode::ProtocolError, "response stream is not ready"));
        }
        let mut fields = vec![(":status".into(), resp.status.as_u16().to_string())];
        fields.extend(resp.headers.iter().map(|field| (field.name.clone(), field.value.clone())));
        validate_headers(&fields, Http2Role::Client, false, stream_id)?;
        if resp.status.is_informational() {
            return Err(stream_error(stream_id, Http2ErrorCode::ProtocolError, "final response required"));
        }
        let no_body = stream.state.test(StreamState::HEAD_REQUEST) || matches!(resp.status.as_u16(), 204 | 304);
        let length = resp.headers.content_length()?;
        if resp.status.as_u16() == 205 && (!resp.body.is_empty() || length.is_some_and(|size| size != 0)) {
            return Err(stream_error(stream_id, Http2ErrorCode::ProtocolError, "205 response cannot contain content"));
        }
        if (resp.status.as_u16() == 204 && length.is_some()) || (!no_body && length.is_some_and(|size| size != resp.body.len())) {
            return Err(stream_error(stream_id, Http2ErrorCode::ProtocolError, "response content length disagrees with semantics"));
        }
        let body = if no_body { Bytes::new() } else { resp.body.clone() };
        self.encode_headers(stream_id, &fields, body.is_empty())?;
        if let Some(stream) = self.streams.get_mut(&stream_id) {
            stream.state = stream.state.patch(patch!(StreamState { SEND_STARTED: true })
                .with_flag(StreamState::LOCAL_CLOSED, body.is_empty()));
            stream.outgoing = body;
        }
        self.flush_data()?;
        self.retire();
        Ok(())
    }
    /// Cancels one stream without closing sibling streams.
    /// # Errors
    /// Returns an error if the connection failed or the stream is not active.
    /// # Panics
    /// Does not panic.
    pub fn cancel_stream(&mut self, stream_id: u32) -> Result<()> {
        self.check_live()?;
        if self.close_stream(stream_id, ClosedBy::LocalReset).is_none() {
            return Err(stream_error(stream_id, Http2ErrorCode::StreamClosed, "cannot cancel inactive stream"));
        }
        self.queue(Http2Frame::RstStream { stream_id, error_code: Http2ErrorCode::Cancel })
    }
    /// Queues a connection liveness probe.
    /// # Errors
    /// Returns an error if the connection failed.
    /// # Panics
    /// Does not panic.
    pub fn send_ping(&mut self, opaque_data: [u8; 8]) -> Result<()> {
        self.check_live()?;
        self.queue(Http2Frame::Ping { ack: false, opaque_data })
    }
    /// Stops accepting new streams while existing accepted streams drain.
    /// # Errors
    /// Returns an error for an invalid cutoff or debug data exceeding the peer frame limit.
    /// # Panics
    /// Does not panic.
    pub fn send_goaway(&mut self, last_stream_id: u32, code: Http2ErrorCode, debug_data: Bytes) -> Result<()> {
        self.check_live()?;
        if last_stream_id > 0x7fff_ffff || last_stream_id < self.processed_peer_stream || self.sent_goaway.is_some_and(|old| last_stream_id > old) {
            return Err(connection_error(Http2ErrorCode::ProtocolError, "invalid GOAWAY stream identifier"));
        }
        if debug_data.len().saturating_add(8) > self.peer.max_frame_size as usize {
            return Err(connection_error(Http2ErrorCode::FrameSizeError, "GOAWAY exceeds peer frame size"));
        }
        self.queue(Http2Frame::GoAway { last_stream_id, error_code: code, debug_data })?;
        self.sent_goaway = Some(last_stream_id);
        Ok(())
    }
    /// Counts streams that have not closed both directions.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn active_stream_count(&self) -> usize { self.streams.len() }
    /// Reports whether a new client request can be submitted.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn can_open_stream(&self) -> bool {
        self.role == Http2Role::Client
            && self.failure.is_none()
            && self.sent_goaway.is_none()
            && self.received_goaway.is_none()
            && self.next_stream <= 0x7fff_ffff
            && self.streams.len() < self.peer.max_concurrent_streams as usize
    }
    /// Returns remaining connection-level send credit.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn connection_send_window(&self) -> i64 { self.send_window }
    /// Returns signed send credit for an active stream.
    /// # Errors
    /// This operation is infallible.
    /// # Panics
    /// Does not panic.
    pub fn stream_send_window(&self, stream_id: u32) -> Option<i64> { self.streams.get(&stream_id).map(|s| s.send_window) }
    fn check_live(&self) -> Result<()> {
        match &self.failure {
            Some(error) => Err(error.clone()),
            None => Ok(()),
        }
    }
    fn queue(&mut self, frame: Http2Frame) -> Result<()> { frame::encode_frame(&frame, &mut self.tx) }
    fn new_stream(&self) -> Stream {
        Stream::new(i64::from(self.peer.initial_window_size), i64::from(self.config.local_settings.initial_window_size))
    }
    /// Queues a frame that the peer can trigger without consuming flow control.
    fn queue_reply(&mut self, frame: Http2Frame) -> Result<()> {
        if self.queued_replies == MAX_QUEUED_REPLIES {
            return Err(connection_error(Http2ErrorCode::EnhanceYourCalm, "too many undrained control replies"));
        }
        self.queued_replies += 1;
        self.queue(frame)
    }
    fn spend_reset(&mut self) -> Result<()> {
        self.reset_credit = self.reset_credit.checked_sub(1).ok_or_else(|| connection_error(Http2ErrorCode::EnhanceYourCalm, "streams are reset faster than they complete"))?;
        Ok(())
    }
    /// Removes an active stream and remembers why; other streams are unaffected.
    fn close_stream(&mut self, id: u32, by: ClosedBy) -> Option<Stream> {
        let stream = self.streams.remove(&id)?;
        self.closed.record(id, by);
        Some(stream)
    }
    fn retire(&mut self) {
        let Self { streams, closed, reset_credit, .. } = self;
        streams.retain(|&id, stream| {
            let ended = stream.state.matches(pattern!(StreamState { LOCAL_CLOSED & REMOTE_CLOSED }));
            if ended {
                closed.record(id, ClosedBy::EndStream);
                *reset_credit = (*reset_credit + 1).min(RESET_CREDIT);
            }
            !ended
        });
    }
    fn encode_headers(&mut self, id: u32, fields: &[(String, String)], end_stream: bool) -> Result<()> {
        let size = fields.iter().fold(0usize, |size, (name, value)| size.saturating_add(name.len()).saturating_add(value.len()).saturating_add(32));
        if size > self.peer.max_header_list_size as usize {
            return Err(ProtoError::HeaderListTooLarge { size, max: self.peer.max_header_list_size as usize });
        }
        let mut block = BytesMut::new();
        self.encoder.encode(fields, &mut block);
        let bytes = block.freeze();
        let max = self.peer.max_frame_size as usize;
        if bytes.is_empty() {
            return self.queue(Http2Frame::Headers { stream_id: id, end_stream, end_headers: true, header_block: bytes });
        }
        let mut offset = 0;
        while offset < bytes.len() {
            let end = (offset + max).min(bytes.len());
            let header_block = bytes.slice(offset..end);
            let frame = if offset == 0 {
                Http2Frame::Headers { stream_id: id, end_stream, end_headers: end == bytes.len(), header_block }
            } else {
                Http2Frame::Continuation { stream_id: id, end_headers: end == bytes.len(), header_block }
            };
            self.queue(frame)?;
            offset = end;
        }
        Ok(())
    }
    fn flush_data(&mut self) -> Result<()> {
        loop {
            let mut progress = false;
            for (&id, stream) in &mut self.streams {
                if !stream.state.matches(pattern!(StreamState { !LOCAL_CLOSED & SEND_STARTED })) || stream.offset == stream.outgoing.len() {
                    continue;
                }
                let credit = self.send_window.min(stream.send_window).min(i64::from(self.peer.max_frame_size));
                if credit <= 0 {
                    continue;
                }
                let size = (credit as usize).min(stream.outgoing.len() - stream.offset);
                let end = stream.offset + size;
                let end_stream = end == stream.outgoing.len();
                frame::encode_frame(&Http2Frame::Data { stream_id: id, end_stream, data: stream.outgoing.slice(stream.offset..end) }, &mut self.tx)?;
                stream.offset = end;
                stream.send_window -= size as i64;
                self.send_window -= size as i64;
                stream.state = stream.state.patch(BitPatch::EMPTY.with_flag(StreamState::LOCAL_CLOSED, end_stream));
                progress = true;
                if end_stream {
                    stream.outgoing.clear();
                    stream.offset = 0;
                }
            }
            if !progress {
                break;
            }
        }
        self.retire();
        Ok(())
    }
}
