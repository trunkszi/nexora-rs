//! Resumable chunked body decoding over a caller-retained message prefix.

use super::*;

/// Total chunk-extension octets accepted across one message.
///
/// Extensions carry no payload, so an uncapped sum lets a peer stream framing
/// bytes forever while the decoded body stays below its own limit.
const MAX_EXTENSION_BYTES: usize = 16 * 1024;

#[derive(Clone, Copy)]
enum ChunkPhase {
    Size,
    Data(usize),
    Trailers,
}

/// Progress through one chunked message whose bytes stay in the caller's buffer.
///
/// `offset` marks the first undecoded octet and `scanned` the first octet not
/// yet searched for a line ending, so a resumed call never revisits input.
pub(super) struct ChunkedBody {
    phase: ChunkPhase,
    offset: usize,
    scanned: usize,
    metadata: usize,
    extensions: usize,
    extension_start: Option<usize>,
    body: Vec<u8>,
}

impl ChunkedBody {
    pub(super) fn new(head_len: usize) -> Self {
        Self {
            phase: ChunkPhase::Size,
            offset: head_len,
            scanned: head_len,
            metadata: head_len,
            extensions: 0,
            extension_start: None,
            body: Vec::new(),
        }
    }

    /// Reports whether `data` still holds the prefix this progress describes.
    pub(super) fn resumes(&self, data: &[u8]) -> bool {
        data.len() >= self.scanned
    }

    /// Returns the total message length once the final trailer line arrives.
    pub(super) fn advance(
        &mut self,
        data: &[u8],
        max_body: usize,
        max_headers: usize,
    ) -> Result<Option<usize>> {
        loop {
            match self.phase {
                ChunkPhase::Size => {
                    let resumed_at = self.scanned;
                    let Some(line) = self.next_line(data) else {
                        check_header_size(self.scanned - self.offset, max_headers)?;
                        self.check_partial_extension(&data[resumed_at..self.scanned], resumed_at)?;
                        return Ok(None);
                    };
                    check_header_size(line.len() + 2, max_headers)?;
                    let size = self.parse_size(line)?;
                    let total = self
                        .body
                        .len()
                        .checked_add(size)
                        .ok_or_else(|| crate::error::body_limit(usize::MAX, max_body))?;
                    check_body_size(total, max_body)?;
                    self.phase = if size == 0 {
                        ChunkPhase::Trailers
                    } else {
                        ChunkPhase::Data(size)
                    };
                }
                ChunkPhase::Data(size) => {
                    let end = self
                        .offset
                        .checked_add(size)
                        .ok_or_else(|| chunk_error("chunk length overflow"))?;
                    let after = end
                        .checked_add(2)
                        .ok_or_else(|| chunk_error("chunk length overflow"))?;
                    if data.len() < after {
                        return Ok(None);
                    }
                    if &data[end..after] != b"\r\n" {
                        return Err(chunk_error("missing chunk data terminator"));
                    }
                    self.body.extend_from_slice(&data[self.offset..end]);
                    self.offset = after;
                    self.scanned = after;
                    self.phase = ChunkPhase::Size;
                }
                ChunkPhase::Trailers => {
                    let Some(line) = self.next_line(data) else {
                        let partial = self.scanned - self.offset;
                        check_header_size(self.metadata.saturating_add(partial), max_headers)?;
                        return Ok(None);
                    };
                    if line.is_empty() {
                        return Ok(Some(self.offset));
                    }
                    self.metadata = self.metadata.saturating_add(line.len() + 2);
                    check_header_size(self.metadata, max_headers)?;
                    validate_trailer(line)?;
                }
            }
        }
    }

    pub(super) fn into_body(self) -> Bytes {
        Bytes::from(self.body)
    }

    /// Consumes one CRLF-terminated line, remembering how far it searched.
    fn next_line<'a>(&mut self, data: &'a [u8]) -> Option<&'a [u8]> {
        let Some(found) = line_end(&data[self.scanned..]) else {
            // A trailing CR may still pair with an LF from the next read.
            let trailing = usize::from(data[self.scanned..].last() == Some(&b'\r'));
            self.scanned = data.len() - trailing;
            return None;
        };
        let end = self.scanned + found;
        let line = &data[self.offset..end];
        self.offset = end + 2;
        self.scanned = self.offset;
        Some(line)
    }

    /// Bounds an unterminated extension by the octets it has already used.
    ///
    /// Only newly searched octets are inspected, and a trailing CR is excluded,
    /// so fragmentation cannot change which messages are accepted.
    fn check_partial_extension(&mut self, searched: &[u8], at: usize) -> Result<()> {
        if self.extension_start.is_none() {
            self.extension_start = searched
                .iter()
                .position(|&byte| byte == b';')
                .map(|found| at + found);
        }
        let partial = self
            .extension_start
            .map_or(0, |start| self.scanned.saturating_sub(start));
        check_extensions(self.extensions.saturating_add(partial))
    }

    fn parse_size(&mut self, line: &[u8]) -> Result<usize> {
        self.extension_start = None;
        let line = std::str::from_utf8(line).map_err(|_| chunk_error("invalid size line"))?;
        let digits = match line.split_once(';') {
            Some((digits, extension)) => {
                self.extensions = self.extensions.saturating_add(extension.len() + 1);
                check_extensions(self.extensions)?;
                validate_chunk_extensions(extension)?;
                // Whitespace is only grammatical in front of an extension.
                digits.trim_end_matches([' ', '\t'])
            }
            None => line,
        };
        if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(chunk_error("invalid chunk size"));
        }
        usize::from_str_radix(digits, 16).map_err(|_| chunk_error("chunk size overflow"))
    }
}

#[inline]
fn check_extensions(size: usize) -> Result<()> {
    if size > MAX_EXTENSION_BYTES {
        return Err(chunk_error("chunk extensions exceed the message limit"));
    }
    Ok(())
}

fn validate_trailer(line: &[u8]) -> Result<()> {
    let line = std::str::from_utf8(line).map_err(|_| chunk_error("invalid trailer text"))?;
    let (name, _) = parse_field(line)?;
    let forbidden = [
        "content-length",
        "transfer-encoding",
        "host",
        "connection",
        "upgrade",
        "te",
        "trailer",
    ];
    if forbidden
        .iter()
        .any(|forbidden| name.eq_ignore_ascii_case(forbidden))
    {
        return Err(chunk_error("forbidden framing trailer"));
    }
    Ok(())
}

#[cold_sink]
pub(super) fn chunk_error(message: &str) -> ProtoError {
    ProtoError::InvalidChunkedEncoding(message.into())
}
