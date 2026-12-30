//! An HTTP/2 origin with prior knowledge. It answers every complete request with a short body.

use std::{
    io::{Read, Write},
    net::TcpStream,
    time::Duration,
};

use nexora_proto::{BytesMut, Http2Connection, Http2Event, ProtoError, Response};

use super::{
    loopback::{finish, prepare},
    records::Outcome,
};

const BODY: &str = "nexora qualification\n";
const PREFACE: usize = 24;
const FRAME_HEADER: usize = 9;
const MAX_FRAME: usize = 16_384;
const WINDOW_UPDATE: u8 = 8;
const CONTINUATION: u8 = 9;
const END_HEADERS: u8 = 4;

/// Defects of the negative controls. They change what this driver passes on, never the library.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Defect {
    None,
    AcceptZeroWindowUpdate,
    UnboundedContinuation,
}

/// Hides the frames that a defect tolerates from the connection, which would refuse them.
struct FrameFilter {
    defect: Defect,
    held: BytesMut,
    preface_done: bool,
}

impl FrameFilter {
    fn new(defect: Defect) -> Self {
        Self {
            defect,
            held: BytesMut::new(),
            preface_done: false,
        }
    }

    fn pass(&mut self, input: &[u8], out: &mut BytesMut) {
        if self.defect == Defect::None {
            return out.extend_from_slice(input);
        }
        self.held.extend_from_slice(input);
        while let Some(size) = self.next_unit().filter(|&size| size <= self.held.len()) {
            let unit = &self.held[..size];
            if !self.preface_done || !self.tolerates(unit) {
                out.extend_from_slice(unit);
            }
            self.preface_done = true;
            self.held.advance(size);
        }
    }

    /// The size of the preface or of the next frame. `None` means that its header is incomplete.
    fn next_unit(&self) -> Option<usize> {
        if !self.preface_done {
            return Some(PREFACE);
        }
        let header = self.held.get(..FRAME_HEADER)?;
        let length =
            usize::from(header[0]) << 16 | usize::from(header[1]) << 8 | usize::from(header[2]);
        // The connection refuses an oversized frame when it sees the header.
        Some(FRAME_HEADER + if length > MAX_FRAME { 0 } else { length })
    }

    fn tolerates(&self, frame: &[u8]) -> bool {
        match self.defect {
            Defect::None => false,
            Defect::AcceptZeroWindowUpdate => {
                frame[3] == WINDOW_UPDATE && frame[FRAME_HEADER..] == [0; 4]
            }
            Defect::UnboundedContinuation => {
                frame[3] == CONTINUATION && frame[4] & END_HEADERS == 0
            }
        }
    }
}

fn flush(connection: &mut Http2Connection, stream: &mut TcpStream) -> Outcome<()> {
    let mut wire = BytesMut::new();
    connection.take_tx_bytes(&mut wire);
    stream.write_all(&wire)?;
    Ok(())
}

fn answer(connection: &mut Http2Connection) -> Outcome<()> {
    while let Some(event) = connection.poll_event() {
        if let Http2Event::RequestReceived { stream_id, .. } = event {
            match connection.submit_response(stream_id, &Response::ok(BODY)) {
                // The peer has reset the stream in the meantime, or it broke the connection.
                Ok(())
                | Err(ProtoError::Http2StreamError { .. })
                | Err(ProtoError::Http2ConnectionError { .. }) => {}
                Err(error) => return Err(error.into()),
            }
        }
    }
    Ok(())
}

/// Serves one connection until the peer closes it or the library reports a connection error.
pub fn serve_connection(mut stream: TcpStream, defect: Defect) -> Outcome<()> {
    prepare(&stream, Duration::from_secs(30), Duration::from_secs(5))?;
    let mut connection = Http2Connection::server_default();
    let mut filter = FrameFilter::new(defect);
    let mut input = BytesMut::new();
    let mut chunk = vec![0; 16_384];
    flush(&mut connection, &mut stream)?;
    loop {
        let count = stream.read(&mut chunk)?;
        if count == 0 {
            return Ok(());
        }
        filter.pass(&chunk[..count], &mut input);
        loop {
            let fed = connection.feed_bytes(&mut input);
            answer(&mut connection)?;
            flush(&mut connection, &mut stream)?;
            match fed {
                Ok(()) => break,
                // A stream error leaves the rest of the input for the next call.
                Err(ProtoError::Http2StreamError { .. }) => {}
                // The flushed output ends with GOAWAY.
                Err(_) => return finish(&mut stream),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8, flags: u8, payload: &[u8]) -> Vec<u8> {
        let mut bytes = vec![0, 0, payload.len() as u8, kind, flags, 0, 0, 0, 1];
        bytes.extend_from_slice(payload);
        bytes
    }

    fn filtered(defect: Defect, frames: &[Vec<u8>]) -> Vec<u8> {
        let mut filter = FrameFilter::new(defect);
        let mut out = BytesMut::new();
        let wire = [vec![b'P'; PREFACE], frames.concat()].concat();
        // Single bytes prove that a frame may arrive in any number of pieces.
        for byte in wire {
            filter.pass(&[byte], &mut out);
        }
        out[PREFACE..].to_vec()
    }

    #[test]
    fn each_defect_hides_only_its_own_frames() {
        let frames = [
            frame(WINDOW_UPDATE, 0, &[0; 4]),
            frame(WINDOW_UPDATE, 0, &[0, 0, 0, 1]),
            frame(CONTINUATION, 0, b"x"),
            frame(CONTINUATION, END_HEADERS, b"x"),
        ];
        assert_eq!(filtered(Defect::None, &frames), frames.concat());
        assert_eq!(
            filtered(Defect::AcceptZeroWindowUpdate, &frames),
            frames[1..].concat()
        );
        assert_eq!(
            filtered(Defect::UnboundedContinuation, &frames),
            [&frames[0][..], &frames[1], &frames[3]].concat()
        );
    }
}
