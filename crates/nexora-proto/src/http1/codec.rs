//! Incremental HTTP/1 message framing without transport ownership.

use std::fmt::Write;

use uarch::prelude::*;

use crate::scan::{all_bytes, is_field_value, is_token};

mod state;
use state::{Http1StateWord, ResponseOrder};

mod chunked;
mod scan;
mod validation;
use chunked::{ChunkedBody, chunk_error};
use scan::find_cr;
use validation::validate_chunk_extensions;

use super::{
    Http1ClientConfig, Http1KeepAlive, Http1ServerConfig, Method, Request, Response, StatusCode,
    Version,
};
use crate::{Bytes, BytesMut, Headers, ProtoError, Result, Uri};

/// HTTP/1 client encoder and response decoder.
#[derive(Default)]
pub struct Http1ClientCodec {
    config: Http1ClientConfig,
    state: Http1StateWord,
    head: String,
    pending: Option<(ResponseHead, ChunkedBody)>,
}

/// A validated response head whose body has not been delivered.
struct ResponseHead {
    response: Response,
    framing: Framing,
    head_len: usize,
    upgrade: bool,
    bodyless: bool,
}

impl std::fmt::Debug for Http1ClientCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http1ClientCodec")
            .field("config", &self.config)
            .field("encode_closed", &self.state.encode_closed())
            .field("decode_closed", &self.state.decode_closed())
            .finish()
    }
}

impl Http1ClientCodec {
    /// Creates a codec with bounded header and body reassembly.
    pub fn new(config: Http1ClientConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    /// Appends a complete request, generating missing Host and length headers.
    /// CONNECT uses the URI authority; OPTIONS with path `/*` uses target `*`.
    ///
    /// # Errors
    /// Returns an error for invalid fields, ambiguous framing, configured limits,
    /// or a closed or upgraded direction.
    /// The output remains unchanged on error.
    pub fn encode_request(&mut self, req: &Request, out: &mut BytesMut) -> Result<()> {
        check_open(self.state.either_closed())?;
        check_body_size(req.body.len(), self.config.max_request_body_size)?;
        let version = wire_version(req.version)?;
        let authority;
        let target = if req.method == Method::Connect {
            let uri_authority = req.uri.authority();
            authority = if authority_has_port(&uri_authority) {
                uri_authority
            } else {
                format!("{uri_authority}:{}", req.uri.port())
            };
            authority.as_str()
        } else if req.method == Method::Options && req.uri.path_and_query() == "/*" {
            "*"
        } else {
            req.uri.path_and_query()
        };
        if target.is_empty() || target.bytes().any(|byte| byte <= b' ' || byte == 127) {
            return Err(protocol("invalid request target"));
        }
        self.head.clear();
        let head = &mut self.head;
        head.push_str(req.method.as_str());
        head.push(' ');
        head.push_str(target);
        head.push(' ');
        head.push_str(version);
        head.push_str("\r\n");
        encode_headers(&req.headers, head)?;
        if !req.headers.contains("host") {
            let authority = req.uri.authority_str();
            validate_value(authority)?;
            write!(head, "host: {authority}\r\n").map_err(format_error)?;
        }
        let framing = framing(&req.headers, req.version)?;
        validate_trace(req.method, framing, req.body.len())?;
        if has_token(&req.headers, "upgrade", "websocket") {
            validate_upgrade_framing(framing, req.body.len())?;
        }
        if !(matches!(framing, Framing::Absent)
            && req.body.is_empty()
            && omits_empty_length(req.method))
        {
            append_length(head, framing, req.body.len())?;
        }
        head.push_str("\r\n");
        check_header_size(head.len(), self.config.max_header_list_size)?;
        append_message(head.as_bytes(), req.body.as_ref(), framing, out);
        self.state.close_encode(
            persistence(req.version, &req.headers, false) != Http1KeepAlive::KeepAlive,
        );
        self.state.message(
            &req.headers,
            framing,
            persistence(req.version, &req.headers, false),
            req.method == Method::Head,
        );
        Ok(())
    }

    /// Decodes one response, leaving incomplete input and following messages intact.
    ///
    /// Returns `None` while more bytes are needed. A response delimited by the end
    /// of the connection stays incomplete here; report transport EOF through
    /// [`Self::finish_eof`]. Chunked decoding resumes where the previous call
    /// stopped, so retain the unconsumed bytes and only append to `buf`.
    ///
    /// # Errors
    /// Returns an error for malformed framing, configured size limits or a closed
    /// or upgraded receive direction. Input is unchanged on error.
    pub fn decode_response(
        &mut self,
        buf: &mut BytesMut,
        request_method: Method,
    ) -> Result<Option<(Response, Http1KeepAlive)>> {
        check_open(self.state.decode_closed())?;
        if let Some((head, chunked)) = self.pending.take()
            && chunked.resumes(buf.as_ref())
        {
            return self.decode_chunked(buf, head, chunked);
        }
        let Some(head) = self.response_head(buf.as_ref(), request_method)? else {
            return Ok(None);
        };
        let length = match head.framing {
            _ if head.bodyless => 0,
            Framing::Length(length) => length,
            Framing::Chunked => {
                let chunked = ChunkedBody::new(head.head_len);
                return self.decode_chunked(buf, head, chunked);
            }
            Framing::Absent => {
                check_body_size(buf.len() - head.head_len, self.config.max_body_size)?;
                return Ok(None);
            }
        };
        let decoded = decode_length(
            buf.as_ref(),
            head.head_len,
            length,
            self.config.max_body_size,
        )?;
        let Some((body, consumed)) = decoded else {
            return Ok(None);
        };
        self.complete_response(buf, head, body, consumed).map(Some)
    }

    fn decode_chunked(
        &mut self,
        buf: &mut BytesMut,
        head: ResponseHead,
        mut chunked: ChunkedBody,
    ) -> Result<Option<(Response, Http1KeepAlive)>> {
        let ended = chunked.advance(
            buf.as_ref(),
            self.config.max_body_size,
            self.config.max_header_list_size,
        )?;
        let Some(consumed) = ended else {
            self.pending = Some((head, chunked));
            return Ok(None);
        };
        self.complete_response(buf, head, chunked.into_body(), consumed)
            .map(Some)
    }

    /// Completes the buffered response after the peer ended its byte stream.
    ///
    /// Call this repeatedly after transport EOF until it returns `None`, which
    /// means no buffered bytes remain. Complete responses are delivered as by
    /// [`Self::decode_response`]; a close-delimited body takes every remaining
    /// byte, reports [`Http1KeepAlive::Close`] and closes the receive direction.
    /// Over TLS, call this only after an authenticated close notification:
    /// otherwise truncation is indistinguishable from the end of the body.
    ///
    /// # Errors
    /// Returns [`ProtoError::Incomplete`] when EOF truncates a head, a declared
    /// length or a chunked body, and the errors of [`Self::decode_response`].
    /// Input is unchanged on error.
    pub fn finish_eof(
        &mut self,
        buf: &mut BytesMut,
        request_method: Method,
    ) -> Result<Option<(Response, Http1KeepAlive)>> {
        if buf.is_empty() {
            return Ok(None);
        }
        if let Some(decoded) = self.decode_response(buf, request_method)? {
            return Ok(Some(decoded));
        }
        self.pending = None;
        let head = self
            .response_head(buf.as_ref(), request_method)?
            .filter(|head| matches!(head.framing, Framing::Absent))
            .ok_or(ProtoError::Incomplete)?;
        let body = Bytes::copy_from_slice(&buf[head.head_len..]);
        let consumed = buf.len();
        self.complete_response(buf, head, body, consumed).map(Some)
    }

    /// Parses and validates a complete response head without consuming it.
    fn response_head(&self, data: &[u8], request_method: Method) -> Result<Option<ResponseHead>> {
        let Some((line, headers, head_len)) = parse_head(data, self.config.max_header_list_size)?
        else {
            return Ok(None);
        };
        let mut parts = line.splitn(3, ' ');
        let version = parse_version(parts.next().unwrap_or_default())?;
        let code = parts.next().unwrap_or_default();
        if code.len() != 3 || !code.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(protocol("invalid status line"));
        }
        let status = StatusCode::new(code.parse().map_err(|_| protocol("invalid status"))?)?;
        let reason = parts
            .next()
            .ok_or_else(|| protocol("missing status reason separator"))?;
        validate_value(reason)?;
        let tunnel = request_method == Method::Connect && status.is_success();
        let framing = if tunnel {
            // Successful CONNECT ends HTTP framing at the header terminator.
            Framing::Absent
        } else {
            framing(&headers, version)?
        };
        validate_status_framing(status, framing)?;
        let upgrade = status == StatusCode::SWITCHING_PROTOCOLS || tunnel;
        let head_request = request_method == Method::Head;
        Ok(Some(ResponseHead {
            bodyless: head_request
                || status.is_informational()
                || status == StatusCode::NO_CONTENT
                || status.as_u16() == 304
                || upgrade,
            response: Response {
                status,
                version,
                headers,
                body: Bytes::new(),
            },
            framing,
            head_len,
            upgrade,
        }))
    }

    /// Commits a decoded response, consuming its bytes and updating persistence.
    fn complete_response(
        &mut self,
        buf: &mut BytesMut,
        head: ResponseHead,
        body: Bytes,
        consumed: usize,
    ) -> Result<(Response, Http1KeepAlive)> {
        let ResponseHead {
            mut response,
            framing,
            upgrade,
            bodyless,
            ..
        } = head;
        let status = response.status;
        if status.as_u16() == 205 && !body.is_empty() {
            return Err(protocol("Reset Content response cannot contain content"));
        }
        let until_close = !bodyless && matches!(framing, Framing::Absent);
        let request_closed = self.state.encode_closed() && !status.is_informational() && !upgrade;
        let keep_alive = if until_close || request_closed {
            Http1KeepAlive::Close
        } else {
            persistence(response.version, &response.headers, upgrade)
        };
        self.state
            .message(&response.headers, framing, keep_alive, bodyless);
        let keep_alive = self.state.persistence();
        response.body = body;
        buf.advance(consumed);
        if !status.is_informational() || upgrade {
            self.state.close_decode(
                self.state.encode_closed() || keep_alive != Http1KeepAlive::KeepAlive,
            );
        }
        Ok((response, keep_alive))
    }
}

/// HTTP/1 server request decoder and response encoder.
#[derive(Default)]
pub struct Http1ServerCodec {
    config: Http1ServerConfig,
    state: Http1StateWord,
    head: String,
    order: ResponseOrder,
    pending: Option<(Request, ChunkedBody)>,
}

impl std::fmt::Debug for Http1ServerCodec {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Http1ServerCodec")
            .field("config", &self.config)
            .field("encode_closed", &self.state.encode_closed())
            .field("decode_closed", &self.state.decode_closed())
            .finish()
    }
}

impl Http1ServerCodec {
    /// Creates a codec with bounded header and body reassembly.
    pub fn new(config: Http1ServerConfig) -> Self {
        Self {
            config,
            ..Self::default()
        }
    }

    /// Decodes one request and preserves pipelined or upgraded bytes.
    /// Origin-form targets use Host as the URI authority. OPTIONS target `*`
    /// maps to path `/*`; CONNECT authority maps to an absolute URI with path `/`.
    /// Host must match the authority of an absolute or CONNECT target.
    ///
    /// An HTTP/1.1 GET naming both `Connection: upgrade` and `Upgrade: websocket`
    /// reports [`Http1KeepAlive::Upgrade`]; any other Upgrade field is left to the
    /// application and the request is framed normally. Chunked decoding resumes
    /// where the previous call stopped, so retain the unconsumed bytes and only
    /// append to `buf`.
    ///
    /// # Errors
    /// Returns an error for malformed messages, ambiguous framing, configured
    /// limits or a closed or upgraded direction. Input remains unchanged on errors
    /// and incomplete messages. WebSocket upgrades and TRACE cannot carry a body.
    pub fn decode_request(
        &mut self,
        buf: &mut BytesMut,
    ) -> Result<Option<(Request, Http1KeepAlive)>> {
        check_open(self.state.either_closed())?;
        if let Some((request, chunked)) = self.pending.take()
            && chunked.resumes(buf.as_ref())
        {
            return self.decode_chunked(buf, request, chunked);
        }
        let Some((request, framing, head_len)) = self.request_head(buf.as_ref())? else {
            return Ok(None);
        };
        let length = match framing {
            Framing::Absent => 0,
            Framing::Length(length) => length,
            Framing::Chunked => {
                return self.decode_chunked(buf, request, ChunkedBody::new(head_len));
            }
        };
        let decoded = decode_length(buf.as_ref(), head_len, length, self.config.max_body_size)?;
        Ok(decoded
            .map(|(body, consumed)| self.complete_request(buf, request, framing, body, consumed)))
    }

    fn decode_chunked(
        &mut self,
        buf: &mut BytesMut,
        request: Request,
        mut chunked: ChunkedBody,
    ) -> Result<Option<(Request, Http1KeepAlive)>> {
        let ended = chunked.advance(
            buf.as_ref(),
            self.config.max_body_size,
            self.config.max_header_list_size,
        )?;
        let Some(consumed) = ended else {
            self.pending = Some((request, chunked));
            return Ok(None);
        };
        let body = chunked.into_body();
        Ok(Some(self.complete_request(
            buf,
            request,
            Framing::Chunked,
            body,
            consumed,
        )))
    }

    /// Parses and validates a complete request head without consuming it.
    fn request_head(&self, data: &[u8]) -> Result<Option<(Request, Framing, usize)>> {
        let Some((line, headers, head_len)) = parse_head(data, self.config.max_header_list_size)?
        else {
            return Ok(None);
        };
        let mut parts = line.split(' ');
        let method = Method::parse(parts.next().unwrap_or_default())?;
        let target = parts
            .next()
            .ok_or_else(|| protocol("missing request target"))?;
        let version = parse_version(parts.next().unwrap_or_default())?;
        if parts.next().is_some()
            || target.is_empty()
            || target.bytes().any(|b| b <= b' ' || b == 127 || b == b'#')
        {
            return Err(protocol("invalid request line"));
        }
        let uri = request_uri(method, target, version, &headers)?;
        let framing = framing(&headers, version)?;
        validate_trace(method, framing, 0)?;
        if requests_websocket(method, version, &headers) {
            validate_upgrade_framing(framing, 0)?;
        }
        let request = Request {
            method,
            uri,
            version,
            headers,
            body: Bytes::new(),
        };
        Ok(Some((request, framing, head_len)))
    }

    /// Commits a decoded request, consuming its bytes and updating persistence.
    fn complete_request(
        &mut self,
        buf: &mut BytesMut,
        mut request: Request,
        framing: Framing,
        body: Bytes,
        consumed: usize,
    ) -> (Request, Http1KeepAlive) {
        let upgrade = requests_websocket(request.method, request.version, &request.headers);
        let keep_alive = persistence(request.version, &request.headers, upgrade);
        let head = request.method == Method::Head;
        self.state
            .message(&request.headers, framing, keep_alive, head);
        self.order.receive(head);
        let keep_alive = self.state.persistence();
        request.body = body;
        buf.advance(consumed);
        self.state
            .close_decode(keep_alive != Http1KeepAlive::KeepAlive);
        (request, keep_alive)
    }

    /// Appends a response using fixed length or chunked framing.
    ///
    /// Responses pair with decoded requests in order. The final reply to HEAD
    /// keeps its framing fields but omits body bytes, and may declare a length
    /// for a body it does not supply.
    ///
    /// # Errors
    /// Returns an error for invalid fields, ambiguous framing, configured
    /// limits or a closed or upgraded send direction. Output is unchanged on error.
    pub fn encode_response(&mut self, resp: &Response, out: &mut BytesMut) -> Result<()> {
        check_open(self.state.encode_closed())?;
        check_body_size(resp.body.len(), self.config.max_body_size)?;
        let version = wire_version(resp.version)?;
        StatusCode::new(resp.status.as_u16())?;
        let bodyless = resp.status.is_informational()
            || resp.status == StatusCode::NO_CONTENT
            || resp.status.as_u16() == 304;
        if (bodyless || resp.status.as_u16() == 205) && !resp.body.is_empty() {
            return Err(protocol("status does not permit a response body"));
        }
        self.head.clear();
        let head = &mut self.head;
        head.push_str(version);
        head.push(' ');
        let code = resp.status.as_u16();
        for digit in [code / 100, code / 10 % 10, code % 10] {
            head.push(char::from(b'0' + digit as u8));
        }
        head.push(' ');
        head.push_str(resp.status.reason_phrase());
        head.push_str("\r\n");
        encode_headers(&resp.headers, head)?;
        let message_framing = framing(&resp.headers, resp.version)?;
        validate_status_framing(resp.status, message_framing)?;
        let final_response =
            !resp.status.is_informational() || resp.status == StatusCode::SWITCHING_PROTOCOLS;
        let answers_head = final_response && self.order.answers_head();
        let undelivered_length =
            answers_head && resp.body.is_empty() && matches!(message_framing, Framing::Length(_));
        if !bodyless && !undelivered_length {
            append_length(head, message_framing, resp.body.len())?;
        }
        head.push_str("\r\n");
        check_header_size(head.len(), self.config.max_header_list_size)?;
        if bodyless || answers_head {
            out.extend_from_slice(head.as_bytes());
        } else {
            append_message(head.as_bytes(), resp.body.as_ref(), message_framing, out);
        }
        if final_response {
            self.order.answer();
            self.state.close_encode(
                self.state.decode_closed()
                    || persistence(
                        resp.version,
                        &resp.headers,
                        resp.status == StatusCode::SWITCHING_PROTOCOLS,
                    ) != Http1KeepAlive::KeepAlive,
            );
        }
        self.state.message(
            &resp.headers,
            message_framing,
            persistence(
                resp.version,
                &resp.headers,
                resp.status == StatusCode::SWITCHING_PROTOCOLS,
            ),
            answers_head,
        );
        Ok(())
    }
}

mod framing;
pub use framing::find_header_end;
use framing::*;
