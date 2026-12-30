//! Completed HTTP/2 message validation and event construction.

use std::collections::BTreeSet;

use super::*;

/// Fields that steer routing, authentication, or content handling. Consumers
/// act on them before trailers arrive, so a trailer must not supply them
/// (RFC 9110, section 6.5.1).
const HEADER_ONLY: &[&str] = &[
    "accept",
    "age",
    "authentication-info",
    "authorization",
    "cache-control",
    "content-disposition",
    "content-encoding",
    "content-language",
    "content-location",
    "content-range",
    "content-type",
    "cookie",
    "date",
    "expect",
    "expires",
    "forwarded",
    "host",
    "location",
    "max-forwards",
    "origin",
    "pragma",
    "proxy-authenticate",
    "proxy-authentication-info",
    "proxy-authorization",
    "range",
    "referer",
    "retry-after",
    "set-cookie",
    "strict-transport-security",
    "te",
    "trailer",
    "vary",
    "via",
    "warning",
    "www-authenticate",
    "x-real-ip",
];

/// Appends the trailers that cannot replace or extend a header field.
fn append_trailers(
    headers: &mut Headers,
    fields: &[(String, String)],
    trailers: Vec<(String, String)>,
) {
    if trailers.is_empty() {
        return;
    }
    let present: BTreeSet<&str> = fields.iter().map(|(name, _)| name.as_str()).collect();
    for (name, value) in trailers {
        let header_only = HEADER_ONLY.contains(&name.as_str())
            || ["access-control-", "if-", "x-forwarded-"]
                .iter()
                .any(|prefix| name.starts_with(prefix));
        if !header_only && !present.contains(name.as_str()) {
            headers.append(name, value);
        }
    }
}

impl Http2Connection {
    /// Validates and delivers a finished message. Trailers never take part in
    /// validation, and the ones that could alter header semantics are dropped.
    pub(super) fn complete_message(
        &mut self,
        id: u32,
        trailers: Vec<(String, String)>,
    ) -> Result<()> {
        let stream = self.streams.get_mut(&id).ok_or_else(|| {
            stream_error(id, Http2ErrorCode::StreamClosed, "message stream closed")
        })?;
        let fields = stream.headers.as_ref().ok_or_else(|| {
            stream_error(id, Http2ErrorCode::ProtocolError, "message has no headers")
        })?;
        let mut headers = Headers::new();
        for (name, value) in fields {
            if !name.starts_with(':') {
                headers.append(name.clone(), value.clone());
            }
        }
        let pseudo = |key: &str| {
            fields
                .iter()
                .find(|(name, _)| name == key)
                .map(|(_, value)| value.as_str())
        };
        let length = headers.content_length().map_err(|_| {
            stream_error(id, Http2ErrorCode::ProtocolError, "invalid content length")
        })?;
        if self.role == Http2Role::Client
            && pseudo(":status") == Some("205")
            && (!stream.body.is_empty() || length.is_some_and(|size| size != 0))
        {
            return Err(stream_error(
                id,
                Http2ErrorCode::ProtocolError,
                "205 response cannot contain content",
            ));
        }
        let no_body = self.role == Http2Role::Client
            && (stream.state.test(StreamState::HEAD_REQUEST)
                || matches!(pseudo(":status"), Some("204" | "304")));
        if self.role == Http2Role::Client && pseudo(":status") == Some("204") && length.is_some() {
            return Err(stream_error(
                id,
                Http2ErrorCode::ProtocolError,
                "204 response includes content length",
            ));
        }
        if (!no_body && length.is_some_and(|length| length != stream.body.len()))
            || (no_body && !stream.body.is_empty())
        {
            return Err(stream_error(
                id,
                Http2ErrorCode::ProtocolError,
                "message body disagrees with content length or semantics",
            ));
        }
        append_trailers(&mut headers, fields, trailers);
        let body = Bytes::new();
        let mut event = if self.role == Http2Role::Server {
            let method = Method::parse(pseudo(":method").unwrap_or_default()).map_err(|_| {
                stream_error(id, Http2ErrorCode::ProtocolError, "invalid request method")
            })?;
            let authority = pseudo(":authority")
                .or_else(|| headers.get("host"))
                .unwrap_or_default();
            let scheme = pseudo(":scheme").unwrap_or("http");
            let path = match pseudo(":path").unwrap_or("/") {
                "*" => "/*",
                path => path,
            };
            let uri = Uri::parse(&format!("{scheme}://{authority}{path}")).map_err(|_| {
                stream_error(id, Http2ErrorCode::ProtocolError, "invalid request URI")
            })?;
            stream.state = stream.state.patch(
                BitPatch::EMPTY.with_flag(StreamState::HEAD_REQUEST, method == Method::Head),
            );
            self.processed_peer_stream = self.processed_peer_stream.max(id);
            Http2Event::RequestReceived {
                stream_id: id,
                request: Request {
                    method,
                    uri,
                    version: Version::Http2,
                    headers,
                    body,
                },
            }
        } else {
            let status = pseudo(":status")
                .and_then(|value| value.parse::<u16>().ok())
                .ok_or_else(|| {
                    stream_error(id, Http2ErrorCode::ProtocolError, "missing response status")
                })?;
            Http2Event::ResponseReceived {
                stream_id: id,
                response: Response {
                    status: StatusCode::new(status).map_err(|_| {
                        stream_error(id, Http2ErrorCode::ProtocolError, "invalid response status")
                    })?,
                    version: Version::Http2,
                    headers,
                    body,
                },
            }
        };
        let body = std::mem::take(&mut stream.body).freeze();
        match &mut event {
            Http2Event::RequestReceived { request, .. } => request.body = body,
            Http2Event::ResponseReceived { response, .. } => response.body = body,
            _ => {}
        }
        stream.state = stream.state.patch(patch!(StreamState {
            REMOTE_CLOSED: true
        }));
        self.events.push_back(event);
        Ok(())
    }
}
