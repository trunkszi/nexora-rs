//! Decoder transcripts that must not depend on how a stream is cut into reads.
use nexora_proto::{
    BytesMut, Headers, Http1ClientCodec, Http1ClientConfig, Http1KeepAlive, Http1ServerCodec,
    Http1ServerConfig, Http2Connection, Http2Event, Method, ProtoError, Request, Response,
    WebSocketCodec, WebSocketMessage,
};

/// How one stream is divided into reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Plan {
    Whole,
    Fixed(usize),
    /// Cuts inside and directly after every protocol header.
    HeaderBoundary,
    Seeded(u64),
}
impl Plan {
    pub const COUNT: usize = 5;

    /// One plan of each kind.
    #[must_use]
    pub const fn all(seed: u64) -> [Self; Self::COUNT] {
        [
            Self::Whole,
            Self::Fixed(1),
            Self::Fixed(2),
            Self::HeaderBoundary,
            Self::Seeded(seed),
        ]
    }

    /// Cuts `stream`. The parts are never empty and join to the original.
    #[must_use]
    pub fn cut(self, stream: &[u8], framing: Framing) -> Vec<&[u8]> {
        let points = match self {
            Self::Whole => Vec::new(),
            Self::Fixed(size) => (0..stream.len()).step_by(size.max(1)).collect(),
            Self::HeaderBoundary => framing.boundaries(stream),
            Self::Seeded(seed) => {
                let mut random = Random::new(seed);
                let mut at = 0;
                std::iter::from_fn(|| {
                    // Short reads dominate, with an occasional long one.
                    let limit = if random.below(4) == 0 { 2048 } else { 12 };
                    at += 1 + random.below(limit);
                    (at < stream.len()).then_some(at)
                })
                .collect()
            }
        };
        let mut parts = Vec::with_capacity(points.len() + 1);
        let mut start = 0;
        for end in points.into_iter().chain([stream.len()]) {
            if end > start && end <= stream.len() {
                parts.push(&stream[start..end]);
                start = end;
            }
        }
        parts
    }
}

/// Small deterministic generator (xorshift64*).
pub struct Random(u64);
impl Random {
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) ^ 0x2545_f491_4f6c_dd1d | 1)
    }

    pub fn next_word(&mut self) -> u64 {
        self.0 ^= self.0 >> 12;
        self.0 ^= self.0 << 25;
        self.0 ^= self.0 >> 27;
        self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
    }

    /// Value below `limit`, which must not be zero.
    pub fn below(&mut self, limit: usize) -> usize {
        ((self.next_word() >> 32) as usize) % limit
    }

    pub fn bytes(&mut self, length: usize) -> Vec<u8> {
        (0..length).map(|_| self.next_word() as u8).collect()
    }
}

/// Header layout used to place cuts at header boundaries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Framing {
    Http1,
    /// `true` when the stream starts with the client preface.
    Http2(bool),
    WebSocket,
    TlsRecord,
}
impl Framing {
    fn boundaries(self, stream: &[u8]) -> Vec<usize> {
        let mut points = Vec::new();
        let mut at = 0;
        match self {
            Self::Http1 => {
                // Between CR and LF, and after each line.
                for (index, pair) in stream.windows(2).enumerate() {
                    if pair == b"\r\n" {
                        points.extend([index + 1, index + 2]);
                    }
                }
            }
            Self::Http2(preface) => {
                if preface {
                    at = 24;
                    points.push(at);
                }
                while let Some(header) = stream.get(at..at + 9) {
                    let length = usize::from(header[0]) << 16
                        | usize::from(header[1]) << 8
                        | usize::from(header[2]);
                    points.extend([at + 3, at + 9, at + 9 + length]);
                    at += 9 + length;
                }
            }
            Self::WebSocket => {
                while let Some(header) = stream.get(at..at + 2) {
                    let (extended, length) = match header[1] & 0x7f {
                        126 => (2, big_endian(stream, at + 2, 2)),
                        127 => (8, big_endian(stream, at + 2, 8)),
                        short => (0, usize::from(short)),
                    };
                    let mask = if header[1] & 0x80 != 0 { 4 } else { 0 };
                    let body = at + 2 + extended + mask;
                    let end = body.saturating_add(length);
                    points.extend([at + 1, at + 2, at + 2 + extended, body, end]);
                    at = end;
                }
            }
            Self::TlsRecord => {
                while let Some(header) = stream.get(at..at + 5) {
                    let length = usize::from(header[3]) << 8 | usize::from(header[4]);
                    points.extend([at + 1, at + 5, at + 5 + length]);
                    at += 5 + length;
                }
            }
        }
        points
    }
}

fn big_endian(stream: &[u8], at: usize, width: usize) -> usize {
    stream
        .get(at..at + width)
        .unwrap_or_default()
        .iter()
        .fold(0, |value, &byte| value << 8 | usize::from(byte))
}

/// One observable decoder result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Entry {
    Event(String),
    Failure(String),
}
impl Entry {
    /// Names an error without its text, which may quote the buffered size.
    #[must_use]
    pub fn failure(error: &ProtoError) -> Self {
        Self::Failure(match error {
            ProtoError::Http2ConnectionError { code, .. } => format!("connection {code:?}"),
            ProtoError::Http2StreamError {
                stream_id, code, ..
            } => format!("stream {stream_id} {code:?}"),
            other => {
                let text = format!("{other:?}");
                let end = text.find(|c: char| !c.is_alphanumeric());
                text[..end.unwrap_or(text.len())].to_owned()
            }
        })
    }
}

/// Observable results of one decode, in order.
pub type Transcript = Vec<Entry>;

/// Reports whether the first result is an event. Damage to the first byte is
/// observable only in such a transcript: other streams fail either way.
#[must_use]
pub fn starts_cleanly(transcript: &Transcript) -> bool {
    matches!(transcript.first(), Some(Entry::Event(_)))
}

/// Decoder under test together with the state it needs before the first byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decoder {
    Http1Request,
    /// Responses to `Method`, followed by the end of the connection.
    Http1Response(Method),
    Http2Server,
    /// A client that has opened three streams.
    Http2Client,
    WebSocketServer,
    WebSocketClient,
}
impl Decoder {
    pub const ALL: [Self; 7] = [
        Self::Http1Request,
        Self::Http1Response(Method::Get),
        Self::Http1Response(Method::Head),
        Self::Http2Server,
        Self::Http2Client,
        Self::WebSocketServer,
        Self::WebSocketClient,
    ];

    /// Byte that selects this decoder in a fuzz input.
    #[must_use]
    pub fn selector(self) -> u8 {
        Self::ALL
            .iter()
            .position(|&decoder| decoder == self)
            .map_or_else(|| panic!("{self:?} has no selector"), |at| at as u8)
    }

    #[must_use]
    pub const fn framing(self) -> Framing {
        match self {
            Self::Http1Request | Self::Http1Response(_) => Framing::Http1,
            Self::Http2Server => Framing::Http2(true),
            Self::Http2Client => Framing::Http2(false),
            Self::WebSocketServer | Self::WebSocketClient => Framing::WebSocket,
        }
    }

    /// Decodes consecutive reads until they end or the decoder fails.
    #[must_use]
    pub fn transcript(self, reads: &[&[u8]]) -> Transcript {
        match self {
            Self::Http1Request => http1_requests(reads),
            Self::Http1Response(method) => http1_responses(reads, method),
            Self::Http2Server => http2(reads, Http2Connection::server_default()),
            Self::Http2Client => http2(reads, open_client()),
            Self::WebSocketServer => websocket(reads, WebSocketCodec::server_default()),
            Self::WebSocketClient => websocket(reads, WebSocketCodec::client_default()),
        }
    }

    /// Reports the first difference between one plan and an undivided read.
    #[must_use]
    pub fn difference(self, stream: &[u8], plan: Plan) -> Option<String> {
        let whole = self.transcript(&Plan::Whole.cut(stream, self.framing()));
        let parts = self.transcript(&plan.cut(stream, self.framing()));
        first_difference(&whole, &parts)
    }
}

/// Describes the first entry that differs, or `None` for equal transcripts.
#[must_use]
pub fn first_difference(whole: &Transcript, parts: &Transcript) -> Option<String> {
    let at = (0..whole.len().max(parts.len())).find(|&at| whole.get(at) != parts.get(at))?;
    // Entries hold complete payloads, so a report quotes only their start.
    let [whole, parts] = [whole, parts].map(|transcript| {
        let text = format!("{:?}", transcript.get(at));
        text.chars().take(160).collect::<String>()
    });
    Some(format!("entry {at}: whole {whole}, divided {parts}"))
}

/// Client with three requests in flight, so that responses have a target.
#[must_use]
pub fn open_client() -> Http2Connection {
    let mut client = Http2Connection::client_default();
    for path in ["a", "b", "c"] {
        let opened = Request::get(&format!("https://localhost/{path}"))
            .and_then(|request| client.submit_request(&request));
        if let Err(error) = opened {
            panic!("a fresh connection refused a valid request: {error}");
        }
    }
    client
}

fn fields(headers: &Headers) -> Vec<(&str, &str)> {
    headers
        .iter()
        .map(|field| (field.name.as_str(), field.value.as_str()))
        .collect()
}

fn request_entry(request: &Request) -> String {
    format!(
        "request {:?} {} {:?} {:?} {:?}",
        request.method,
        request.uri.as_str(),
        request.version,
        fields(&request.headers),
        request.body.as_slice()
    )
}

fn response_entry(response: &Response) -> String {
    format!(
        "response {} {:?} {:?} {:?}",
        response.status.as_u16(),
        response.version,
        fields(&response.headers),
        response.body.as_slice()
    )
}

/// Decodes HTTP/1 messages. A final message hands the remaining bytes over.
fn http1<M>(
    reads: &[&[u8]],
    transcript: &mut Transcript,
    mut decode: impl FnMut(&mut BytesMut) -> nexora_proto::Result<Option<(M, Http1KeepAlive)>>,
    render: impl Fn(&M) -> String,
) -> Option<BytesMut> {
    let mut buffer = BytesMut::new();
    let mut finished = false;
    for read in reads {
        buffer.extend_from_slice(read);
        while !finished {
            match decode(&mut buffer) {
                Ok(Some((message, next))) => {
                    transcript.push(Entry::Event(format!("{} {next:?}", render(&message))));
                    finished = next != Http1KeepAlive::KeepAlive;
                }
                Ok(None) => break,
                Err(error) => {
                    transcript.push(Entry::failure(&error));
                    return None;
                }
            }
        }
    }
    if finished {
        transcript.push(Entry::Event(format!("remaining {:?}", buffer.as_slice())));
        return None;
    }
    Some(buffer)
}

fn http1_requests(reads: &[&[u8]]) -> Transcript {
    let mut transcript = Transcript::new();
    let mut codec = Http1ServerCodec::new(Http1ServerConfig::default());
    http1(
        reads,
        &mut transcript,
        |buffer| codec.decode_request(buffer),
        request_entry,
    );
    transcript
}

fn http1_responses(reads: &[&[u8]], method: Method) -> Transcript {
    let mut transcript = Transcript::new();
    let mut codec = Http1ClientCodec::new(Http1ClientConfig::default());
    let open = http1(
        reads,
        &mut transcript,
        |buffer| codec.decode_response(buffer, method),
        response_entry,
    );
    if let Some(mut buffer) = open {
        transcript.push(match codec.finish_eof(&mut buffer, method) {
            Ok(Some((response, _))) => {
                Entry::Event(format!("{} at end", response_entry(&response)))
            }
            Ok(None) => Entry::Event("clean end".into()),
            Err(error) => Entry::failure(&error),
        });
    }
    transcript
}

fn http2(reads: &[&[u8]], mut connection: Http2Connection) -> Transcript {
    let mut transcript = Transcript::new();
    let mut buffer = BytesMut::new();
    let mut sent = BytesMut::new();
    for read in reads {
        buffer.extend_from_slice(read);
        loop {
            let outcome = connection.feed_bytes(&mut buffer);
            // A real transport drains replies between reads.
            connection.take_tx_bytes(&mut sent);
            sent.clear();
            while let Some(event) = connection.poll_event() {
                transcript.push(Entry::Event(event_entry(&event)));
            }
            match outcome {
                Ok(()) => break,
                Err(error @ ProtoError::Http2StreamError { .. }) => {
                    transcript.push(Entry::failure(&error))
                }
                Err(error) => {
                    transcript.push(Entry::failure(&error));
                    return transcript;
                }
            }
        }
    }
    let active = connection.active_stream_count();
    transcript.push(Entry::Event(format!("{active} active streams")));
    transcript
}

fn event_entry(event: &Http2Event) -> String {
    match event {
        Http2Event::RequestReceived { stream_id, request } => {
            format!("stream {stream_id} {}", request_entry(request))
        }
        Http2Event::ResponseReceived {
            stream_id,
            response,
        } => format!("stream {stream_id} {}", response_entry(response)),
        Http2Event::GoAwayReceived {
            last_stream_id,
            error_code,
            debug_data,
        } => format!(
            "goaway {last_stream_id} {error_code:?} {:?}",
            debug_data.as_slice()
        ),
        other => format!("{other:?}"),
    }
}

/// Renders a WebSocket message with its full payload.
#[must_use]
pub fn message_entry(message: &WebSocketMessage) -> String {
    match message {
        WebSocketMessage::Binary(data) => format!("binary {:?}", data.as_slice()),
        WebSocketMessage::Ping(data) => format!("ping {:?}", data.as_slice()),
        WebSocketMessage::Pong(data) => format!("pong {:?}", data.as_slice()),
        other => format!("{other:?}"),
    }
}

fn websocket(reads: &[&[u8]], mut codec: WebSocketCodec) -> Transcript {
    let mut transcript = Transcript::new();
    let mut buffer = BytesMut::new();
    for read in reads {
        buffer.extend_from_slice(read);
        loop {
            match codec.decode_message(&mut buffer) {
                Ok(Some(message)) => transcript.push(Entry::Event(message_entry(&message))),
                Ok(None) => break,
                Err(error) => {
                    transcript.push(Entry::failure(&error));
                    return transcript;
                }
            }
        }
    }
    transcript
}
