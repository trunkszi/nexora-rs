//! Runs HTTP/1.1 framing vectors and round trips through the server and client codecs.
//!
//! Each line of the input is one command:
//!   request ID WIRE                 decode a request, with the wire image in hexadecimal digits
//!   response ID WIRE METHOD EOF     decode the response to METHOD, then end the input if EOF is 1
//!   round_trip NAME                 encode a message with one codec, decode it with the other
//! Every vector arrives twice: in one piece and byte by byte. Each delivery prints one record.

use nexora_proto::{
    BytesMut, Http1ClientCodec, Http1KeepAlive, Http1ServerCodec, Method, ProtoError, Request,
    Response, StatusCode,
};

use super::records::{Outcome, as_word, failed, from_hex, usage};

type Decoded<T> = Result<Option<(T, Http1KeepAlive)>, ProtoError>;

const BODY: &str = "abc";
const TRAILER: &str = "x-checksum";
const NEXT_MESSAGE: &[u8] = b"next";

/// Feeds the wire image in pieces. Returns the result and the number of bytes that the message
/// used.
fn deliver<T>(
    wire: &[u8],
    piece: usize,
    eof: bool,
    mut decode: impl FnMut(&mut BytesMut, bool) -> Decoded<T>,
) -> (Decoded<T>, usize) {
    let mut buffer = BytesMut::new();
    let mut fed = 0;
    for part in wire.chunks(piece) {
        buffer.extend_from_slice(part);
        fed += part.len();
        let result = decode(&mut buffer, false);
        if !matches!(result, Ok(None)) {
            return (result, fed - buffer.len());
        }
    }
    let result = if eof {
        decode(&mut buffer, true)
    } else {
        Ok(None)
    };
    (result, fed - buffer.len())
}

/// Counts the trailer fields inside the bytes that the codec consumed for one message.
///
/// The codec validates trailers and then discards them, as RFC 9112 section 7.1.2 permits, so its
/// messages do not show them. The count depends on where the codec ended the message.
fn consumed_trailers(message: &[u8]) -> Outcome<usize> {
    let broken = || failed("the consumed bytes are not one complete message");
    let mut lines = message.split_inclusive(|&byte| byte == b'\n');
    let mut offset = 0;
    let mut chunked = false;
    for line in lines.by_ref() {
        offset += line.len();
        chunked |= line
            .to_ascii_lowercase()
            .starts_with(b"transfer-encoding: chunked");
        if line == b"\r\n" {
            break;
        }
    }
    if !chunked {
        return Ok(0);
    }
    loop {
        let rest = message.get(offset..).ok_or_else(broken)?;
        let end = rest.windows(2).position(|pair| pair == b"\r\n");
        let line = &rest[..end.ok_or_else(broken)?];
        let digits = line.split(|&byte| byte == b';').next().unwrap_or_default();
        let size = std::str::from_utf8(digits)
            .ok()
            .and_then(|digits| usize::from_str_radix(digits.trim_end(), 16).ok())
            .ok_or_else(broken)?;
        offset += line.len() + 2;
        if size == 0 {
            break;
        }
        offset += size + 2;
    }
    let section = message.get(offset..).ok_or_else(broken)?;
    if !section.ends_with(b"\r\n") {
        return Err(broken());
    }
    Ok(section.split_inclusive(|&byte| byte == b'\n').count() - 1)
}

fn keep_alive_name(value: Http1KeepAlive) -> &'static str {
    match value {
        Http1KeepAlive::KeepAlive => "keep_alive",
        Http1KeepAlive::Close => "close",
        Http1KeepAlive::Upgrade => "upgrade",
    }
}

fn record<T>(
    id: &str,
    wire: &[u8],
    (result, used): (Decoded<T>, usize),
    describe: impl Fn(&T) -> (usize, String),
) -> Outcome<String> {
    Ok(match result {
        Err(error) => format!("{id} reject {}", as_word(&error.to_string())),
        Ok(None) => format!("{id} incomplete"),
        Ok(Some((message, keep_alive))) => {
            let (body, start_line) = describe(&message);
            format!(
                "{id} accept {body} {} {} {} {start_line}",
                wire.len() - used,
                keep_alive_name(keep_alive),
                consumed_trailers(&wire[..used])?
            )
        }
    })
}

fn run_request(id: &str, wire: &[u8], piece: usize) -> Outcome<String> {
    let mut codec = Http1ServerCodec::default();
    let delivered = deliver(wire, piece, false, |buffer, _| codec.decode_request(buffer));
    record(id, wire, delivered, |request: &Request| {
        let start_line = format!(
            "{} {} {} {}",
            request.method.as_str(),
            request.uri.as_str(),
            request.uri.authority_str(),
            request.uri.path_and_query()
        );
        (request.body.len(), start_line)
    })
}

fn run_response(id: &str, wire: &[u8], piece: usize, method: Method, eof: bool) -> Outcome<String> {
    let mut codec = Http1ClientCodec::default();
    let delivered = deliver(wire, piece, eof, |buffer, ended| {
        if ended {
            codec.finish_eof(buffer, method)
        } else {
            codec.decode_response(buffer, method)
        }
    });
    record(id, wire, delivered, |response: &Response| {
        (response.body.len(), response.status.as_u16().to_string())
    })
}

/// Decodes a server message with the client codec and requires that it ends where it should.
fn receive(mut wire: BytesMut, method: Method) -> Outcome<Option<Response>> {
    wire.extend_from_slice(NEXT_MESSAGE);
    let decoded = Http1ClientCodec::default().decode_response(&mut wire, method)?;
    Ok(decoded
        .filter(|_| wire.as_slice() == NEXT_MESSAGE)
        .map(|(response, _)| response))
}

/// The codecs cannot emit trailers, so this adds one to the section that ends a chunked message.
fn add_trailer(wire: &BytesMut) -> Outcome<BytesMut> {
    let head = wire
        .strip_suffix(b"0\r\n\r\n")
        .ok_or_else(|| failed("the encoded message does not end with a last chunk"))?;
    let mut extended = BytesMut::new();
    extended.extend_from_slice(head);
    extended.extend_from_slice(format!("0\r\n{TRAILER}: 900150983cd24fb0\r\n\r\n").as_bytes());
    Ok(extended)
}

fn head_response_with_length() -> Outcome<bool> {
    // The server only omits the body if it has seen the HEAD request.
    let mut client = Http1ClientCodec::default();
    let mut server = Http1ServerCodec::default();
    let mut wire = BytesMut::new();
    let mut request = Request::get("http://localhost/")?;
    request.method = Method::Head;
    client.encode_request(&request, &mut wire)?;
    let asked = server.decode_request(&mut wire)?;
    server.encode_response(&Response::ok("hello"), &mut wire)?;
    Ok(asked.is_some()
        && receive(wire, Method::Head)?.is_some_and(|response| {
            response.body.is_empty() && response.header("content-length") == Some("5")
        }))
}

fn chunked_request_trailers() -> Outcome<bool> {
    let request =
        Request::post("http://localhost/upload", BODY)?.with_header("transfer-encoding", "chunked");
    let mut wire = BytesMut::new();
    Http1ClientCodec::default().encode_request(&request, &mut wire)?;
    let mut wire = add_trailer(&wire)?;
    wire.extend_from_slice(NEXT_MESSAGE);
    let decoded = Http1ServerCodec::default().decode_request(&mut wire)?;
    Ok(wire.as_slice() == NEXT_MESSAGE
        && decoded.is_some_and(|(request, _)| {
            request.method == Method::Post
                && request.path() == "/upload"
                && request.body.as_slice() == BODY.as_bytes()
                && request.header(TRAILER).is_none()
        }))
}

fn chunked_response_trailers() -> Outcome<bool> {
    let response = Response::ok(BODY).with_header("transfer-encoding", "chunked");
    let mut wire = BytesMut::new();
    Http1ServerCodec::default().encode_response(&response, &mut wire)?;
    Ok(
        receive(add_trailer(&wire)?, Method::Get)?.is_some_and(|response| {
            response.body.as_slice() == BODY.as_bytes() && response.header(TRAILER).is_none()
        }),
    )
}

/// The server codec always states a length. So the wire image is a literal, and the decoded message
/// makes the round trip.
fn close_delimited_response() -> Outcome<bool> {
    let mut client = Http1ClientCodec::default();
    let mut wire = BytesMut::new();
    wire.extend_from_slice(b"HTTP/1.1 200 OK\r\nconnection: close\r\n\r\nabc");
    let early = client.decode_response(&mut wire, Method::Get)?;
    let Some((response, Http1KeepAlive::Close)) = client.finish_eof(&mut wire, Method::Get)? else {
        return Ok(false);
    };
    let mut again = BytesMut::new();
    Http1ServerCodec::default().encode_response(&response, &mut again)?;
    Ok(early.is_none()
        && response.status == StatusCode::OK
        && response.body.as_slice() == BODY.as_bytes()
        && receive(again, Method::Get)?.is_some_and(|response| {
            response.body.as_slice() == BODY.as_bytes()
                && response.header("connection") == Some("close")
        }))
}

fn run_round_trip(name: &str) -> Outcome<String> {
    let passed = match name {
        "head_response_with_length" => head_response_with_length(),
        "chunked_request_trailers" => chunked_request_trailers(),
        "chunked_response_trailers" => chunked_response_trailers(),
        "close_delimited_response" => close_delimited_response(),
        _ => return Err(usage(format!("unknown round trip {name}"))),
    };
    Ok(match passed {
        Ok(true) => format!("{name} ok"),
        Ok(false) => format!("{name} mismatch"),
        Err(error) => format!("{name} {}", as_word(&error.to_string())),
    })
}

/// Runs every command and returns the records in the same order.
pub fn run_commands(input: &str) -> Outcome<Vec<String>> {
    let mut records = Vec::new();
    for line in input.lines() {
        let words: Vec<&str> = line.split(' ').collect();
        match words.as_slice() {
            ["request", id, wire] => {
                let wire = from_hex(wire)?;
                for piece in [wire.len().max(1), 1] {
                    records.push(run_request(id, &wire, piece)?);
                }
            }
            ["response", id, wire, method, eof] => {
                let (wire, method) = (from_hex(wire)?, Method::parse(method)?);
                for piece in [wire.len().max(1), 1] {
                    records.push(run_response(id, &wire, piece, method, *eof == "1")?);
                }
            }
            ["round_trip", name] => records.push(run_round_trip(name)?),
            _ => return Err(usage(format!("invalid command {line:.80}"))),
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trailers_count_up_to_the_end_of_the_message() -> Outcome<()> {
        let head = "POST / HTTP/1.1\r\nTransfer-Encoding: chunked\r\n\r\n";
        for (rest, count) in [
            ("3;a=b\r\n0\r\n\r\n0\r\n\r\n", 0),
            ("3\r\nabc\r\n0\r\nA: 1\r\nB: 2\r\n\r\n", 2),
        ] {
            assert_eq!(
                consumed_trailers(format!("{head}{rest}").as_bytes())?,
                count
            );
        }
        assert_eq!(consumed_trailers(b"GET / HTTP/1.1\r\nA: 1\r\n\r\n")?, 0);
        // A codec that stops behind the last chunk leaves an incomplete message.
        for rest in ["0\r\n", "3\r\nab"] {
            assert!(consumed_trailers(format!("{head}{rest}").as_bytes()).is_err());
        }
        Ok(())
    }
}
