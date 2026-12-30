use super::*;

#[derive(Clone, Copy)]
pub(super) enum Framing {
    Absent,
    Length(usize),
    Chunked,
}

#[cold_sink]
pub(super) fn protocol(message: &str) -> ProtoError {
    ProtoError::Http1Protocol(message.into())
}

#[hot_inline]
pub(super) fn check_open(closed: bool) -> Result<()> {
    if closed {
        return Err(protocol("HTTP/1 direction is closed or upgraded"));
    }
    Ok(())
}

#[cold_sink]
pub(super) fn format_error(error: std::fmt::Error) -> ProtoError {
    protocol(&error.to_string())
}

pub(super) fn wire_version(version: Version) -> Result<&'static str> {
    match version {
        Version::Http10 | Version::Http11 => Ok(version.as_str()),
        Version::Http2 => Err(invalid_version(version.as_str())),
    }
}

pub(super) fn parse_version(version: &str) -> Result<Version> {
    match version {
        "HTTP/1.1" => Ok(Version::Http11),
        "HTTP/1.0" => Ok(Version::Http10),
        _ => Err(invalid_version(version)),
    }
}

#[inline]
pub(super) fn check_header_size(size: usize, max: usize) -> Result<()> {
    if size > max {
        return Err(crate::error::header_limit(size, max));
    }
    Ok(())
}

#[inline]
pub(super) fn check_body_size(size: usize, max: usize) -> Result<()> {
    if size > max {
        return Err(crate::error::body_limit(size, max));
    }
    Ok(())
}

#[inline]
pub(super) fn find_crlf<const N: usize>(data: &[u8], delimiter: &[u8; N]) -> Option<usize> {
    let mut cursor = 0;
    while let Some(offset) = find_cr(&data[cursor..]) {
        let at = cursor + offset;
        if data[at..].starts_with(delimiter) {
            return Some(at);
        }
        cursor = at + 1;
    }
    None
}
#[inline]
pub(super) fn line_end(data: &[u8]) -> Option<usize> {
    find_crlf(data, b"\r\n")
}

/// Returns the byte offset of the first `\r\n\r\n` in an HTTP/1 message,
/// or `None` if the delimiter is absent or incomplete.
///
/// # Panics
/// Does not panic for any input.
#[inline]
pub fn find_header_end(data: &[u8]) -> Option<usize> {
    find_crlf(data, b"\r\n\r\n")
}

pub(super) fn parse_head(data: &[u8], max: usize) -> Result<Option<(&str, Headers, usize)>> {
    let Some(end) = find_header_end(data) else {
        check_header_size(data.len(), max)?;
        return Ok(None);
    };
    let head_len = end + 4;
    check_header_size(head_len, max)?;
    let head =
        std::str::from_utf8(&data[..end]).map_err(|_| protocol("header block is not UTF-8"))?;
    let mut lines = head.split("\r\n");
    let first = lines.next().ok_or_else(|| protocol("missing start line"))?;
    if first.bytes().any(|byte| byte < b' ' || byte == 127) {
        return Err(protocol("control character in start line"));
    }
    let mut headers = Headers::new();
    for line in lines {
        let (name, value) = parse_field(line)?;
        headers.append(name, value);
    }
    if headers
        .iter()
        .filter(|field| field.name == "host")
        .take(2)
        .count()
        > 1
    {
        return Err(protocol("multiple Host fields"));
    }
    Ok(Some((first, headers, head_len)))
}

pub(super) fn validate_value(value: &str) -> Result<()> {
    if !all_bytes(value.as_bytes(), is_field_value) {
        return Err(crate::error::invalid_header(
            "control character in header value",
        ));
    }
    Ok(())
}

pub(super) fn parse_field(line: &str) -> Result<(&str, &str)> {
    let (name, value) = line
        .split_once(':')
        .ok_or_else(|| crate::error::invalid_header("missing field colon"))?;
    if name.is_empty() || !all_bytes(name.as_bytes(), is_token) {
        return Err(crate::error::invalid_header("invalid field name"));
    }
    validate_value(value)?;
    Ok((name, value.trim_matches([' ', '\t'])))
}

pub(super) fn encode_headers(headers: &Headers, out: &mut String) -> Result<()> {
    for field in headers.iter() {
        if field.name.is_empty() || !all_bytes(field.name.as_bytes(), is_token) {
            return Err(crate::error::invalid_header("invalid field name"));
        }
        validate_value(&field.value)?;
        write!(out, "{}: {}\r\n", field.name, field.value).map_err(format_error)?;
    }
    if headers
        .iter()
        .filter(|field| field.name == "host")
        .take(2)
        .count()
        > 1
    {
        return Err(protocol("multiple Host fields"));
    }
    if let Some(host) = headers.get("host") {
        validate_authority(host)?;
    }
    Ok(())
}

pub(super) fn framing(headers: &Headers, version: Version) -> Result<Framing> {
    let lengths = headers.contains("content-length");
    let transfers = headers.contains("transfer-encoding");
    if lengths && transfers {
        return Err(protocol(
            "both Transfer-Encoding and Content-Length present",
        ));
    }
    if transfers {
        if version == Version::Http10 {
            return Err(protocol("HTTP/1.0 does not support Transfer-Encoding"));
        }
        let mut tokens = headers
            .iter()
            .filter(|field| field.name == "transfer-encoding")
            .flat_map(|field| field.value.split(','));
        let first = tokens.next().unwrap_or_default().trim_matches([' ', '\t']);
        if !first.eq_ignore_ascii_case("chunked") || tokens.next().is_some() {
            return Err(protocol("unsupported transfer coding"));
        }
        return Ok(Framing::Chunked);
    }
    // RFC 9110 section 8.6 lets a recipient reject list-valued lengths. Repeated
    // identical fields stay valid because every line is a single number.
    let mut length = None;
    for value in headers
        .iter()
        .filter(|field| field.name == "content-length")
        .map(|field| field.value.trim_matches([' ', '\t']))
    {
        if value.is_empty() || !all_bytes(value.as_bytes(), |byte| byte.is_ascii_digit()) {
            return Err(protocol("invalid Content-Length"));
        }
        let parsed = value
            .parse::<usize>()
            .map_err(|_| protocol("Content-Length overflow"))?;
        if length.is_some_and(|previous| previous != parsed) {
            return Err(protocol("conflicting Content-Length values"));
        }
        length = Some(parsed);
    }
    Ok(length.map_or(Framing::Absent, Framing::Length))
}

pub(super) fn append_length(head: &mut String, framing: Framing, size: usize) -> Result<()> {
    match framing {
        Framing::Length(length) if length != size => {
            Err(protocol("Content-Length differs from body length"))
        }
        Framing::Absent => write!(head, "content-length: {size}\r\n").map_err(format_error),
        _ => Ok(()),
    }
}

/// Reports whether an absent body needs no explicit zero length.
///
/// These methods do not anticipate content, so RFC 9110 section 8.6 asks user
/// agents not to announce its absence.
pub(super) fn omits_empty_length(method: Method) -> bool {
    matches!(
        method,
        Method::Get | Method::Head | Method::Options | Method::Connect | Method::Trace
    )
}

/// Rejects TRACE content, which RFC 9110 section 9.3.8 forbids.
pub(super) fn validate_trace(method: Method, framing: Framing, body_size: usize) -> Result<()> {
    if method == Method::Trace
        && (body_size != 0 || !matches!(framing, Framing::Absent | Framing::Length(0)))
    {
        return Err(protocol("TRACE request must not carry a body"));
    }
    Ok(())
}

pub(super) fn append_message(head: &[u8], body: &[u8], framing: Framing, out: &mut BytesMut) {
    out.extend_from_slice(head);
    if matches!(framing, Framing::Chunked) {
        if !body.is_empty() {
            out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
            out.extend_from_slice(body);
            out.extend_from_slice(b"\r\n");
        }
        out.extend_from_slice(b"0\r\n\r\n");
    } else {
        out.extend_from_slice(body);
    }
}

pub(super) fn request_uri(
    method: Method,
    target: &str,
    version: Version,
    headers: &Headers,
) -> Result<Uri> {
    let host = headers.get("host");
    if version == Version::Http11 && host.is_none_or(str::is_empty) {
        return Err(missing_host());
    }
    if let Some(host) = host {
        validate_authority(host)?;
    }
    if method == Method::Connect {
        if target.bytes().any(|b| b"/@?#".contains(&b)) || !authority_has_port(target) {
            return Err(invalid_uri(target));
        }
        let uri = Uri::parse(&format!("http://{target}/"))?;
        // Clients may omit the port from Host, which leaves only the name to compare.
        validate_target_host(&uri, host, host.is_some_and(authority_has_port))?;
        return Ok(uri);
    }
    if target.split_once("://").is_some_and(|(scheme, _)| {
        scheme.eq_ignore_ascii_case("http") || scheme.eq_ignore_ascii_case("https")
    }) {
        let uri = Uri::parse(target)?;
        validate_target_host(&uri, host, true)?;
        return Ok(uri);
    }
    let host = host.unwrap_or("localhost");
    if !target.starts_with('/') && !(target == "*" && method == Method::Options) {
        return Err(invalid_uri(target));
    }
    Uri::parse(&format!(
        "http://{host}{}",
        if target == "*" { "/*" } else { target }
    ))
}

/// Requires Host to name the authority already selected by the request target.
///
/// Two different names let an intermediary route by one and this server by the
/// other. Case and an explicit default port are not differences.
fn validate_target_host(uri: &Uri, host: Option<&str>, compare_port: bool) -> Result<()> {
    let Some(host) = host else {
        return Ok(());
    };
    let named = Uri::parse(&format!("{}://{host}/", uri.scheme().as_str()))?;
    if named.host() != uri.host() || (compare_port && named.port() != uri.port()) {
        return Err(protocol("Host differs from the request target authority"));
    }
    Ok(())
}

/// Reports whether a request asks to leave HTTP for WebSocket framing.
///
/// Anything less than the complete RFC 6455 trigger is an ordinary request whose
/// Upgrade field a server may ignore, so its body must still be framed.
pub(super) fn requests_websocket(method: Method, version: Version, headers: &Headers) -> bool {
    method == Method::Get
        && version == Version::Http11
        && has_token(headers, "upgrade", "websocket")
        && has_token(headers, "connection", "upgrade")
}

pub(super) fn has_token(headers: &Headers, name: &str, token: &str) -> bool {
    headers
        .iter()
        .filter(|field| field.name.eq_ignore_ascii_case(name))
        .any(|field| {
            field
                .value
                .split(',')
                .any(|part| part.trim_matches([' ', '\t']).eq_ignore_ascii_case(token))
        })
}

pub(super) fn validate_upgrade_framing(framing: Framing, body_size: usize) -> Result<()> {
    if body_size != 0 || !matches!(framing, Framing::Absent | Framing::Length(0)) {
        return Err(protocol("WebSocket upgrade request must not carry a body"));
    }
    Ok(())
}

pub(super) fn persistence(version: Version, headers: &Headers, upgrade: bool) -> Http1KeepAlive {
    if upgrade {
        Http1KeepAlive::Upgrade
    } else if has_token(headers, "connection", "close")
        || (version == Version::Http10 && !has_token(headers, "connection", "keep-alive"))
    {
        Http1KeepAlive::Close
    } else {
        Http1KeepAlive::KeepAlive
    }
}

/// Extracts a fixed-length body, or `None` until every declared octet arrived.
pub(super) fn decode_length(
    data: &[u8],
    offset: usize,
    length: usize,
    max_body: usize,
) -> Result<Option<(Bytes, usize)>> {
    check_body_size(length, max_body)?;
    let end = offset
        .checked_add(length)
        .ok_or_else(|| protocol("message length overflow"))?;
    if data.len() < end {
        return Ok(None);
    }
    Ok(Some((Bytes::copy_from_slice(&data[offset..end]), end)))
}

pub(super) fn validate_status_framing(status: StatusCode, framing: Framing) -> Result<()> {
    if status.as_u16() == 205 && matches!(framing, Framing::Length(length) if length != 0) {
        return Err(protocol("Reset Content response cannot contain content"));
    }
    if (status.is_informational() || status == StatusCode::NO_CONTENT)
        && !matches!(framing, Framing::Absent)
    {
        return Err(protocol(
            "status forbids Content-Length and Transfer-Encoding",
        ));
    }
    Ok(())
}

pub(super) fn validate_authority(authority: &str) -> Result<()> {
    if authority.is_empty() || authority.bytes().any(|b| b"/@?#".contains(&b)) {
        return Err(crate::error::invalid_header("invalid Host authority"));
    }
    crate::uri::validate_authority(authority)
        .map_err(|_| crate::error::invalid_header("invalid Host authority"))
}

pub(super) fn authority_has_port(authority: &str) -> bool {
    if authority.starts_with('[') {
        authority
            .split_once(']')
            .is_some_and(|(_, suffix)| suffix.starts_with(':'))
    } else {
        authority.contains(':')
    }
}

#[cold_sink]
pub(super) fn invalid_version(version: &str) -> ProtoError {
    ProtoError::InvalidVersion(version.into())
}
#[cold_sink]
pub(super) fn invalid_uri(target: &str) -> ProtoError {
    ProtoError::InvalidUri(target.into())
}
#[cold_sink]
pub(super) fn missing_host() -> ProtoError {
    ProtoError::MissingHeader("host".into())
}
