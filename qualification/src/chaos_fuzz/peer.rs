//! Loopback peers driven by hand, outside the runtime under test.
use std::{
    io::{self, ErrorKind, Read, Write},
    net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream},
    os::fd::{AsRawFd, RawFd},
    time::Duration,
};

use liburing::ops::net::prep_recv;
use nexora::{
    BytesMut, Completion, SubmissionContext, TlsServerConfig,
    proto::{
        Http1ServerCodec, Http1ServerConfig, TlsSession, WebSocketCodec, WebSocketConfig,
        WebSocketHandshake, WebSocketMessage, WebSocketRole,
    },
};

use super::harness::{HARNESS, Mode, Outcome, expect, open_ring, operation, until};

/// Listener whose connections stay silent until the case acts on them.
pub struct SilentPeer {
    listener: TcpListener,
    address: SocketAddr,
}
impl SilentPeer {
    /// # Errors
    /// Returns a socket error.
    pub fn bind() -> Outcome<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        Ok(Self { listener, address })
    }

    #[must_use]
    pub fn url(&self) -> String {
        format!("http://{}/silent", self.address)
    }

    #[must_use]
    pub fn port(&self) -> u16 {
        self.address.port()
    }

    /// Takes one pending connection, if any.
    ///
    /// # Errors
    /// Returns an accept error other than an empty backlog.
    pub fn accept(&self) -> Outcome<Option<TcpStream>> {
        match self.listener.accept() {
            Ok((stream, _)) => {
                stream.set_nonblocking(true)?;
                Ok(Some(stream))
            }
            Err(error) if is_pending(&error) => Ok(None),
            Err(error) => Err(error.into()),
        }
    }
}

fn is_pending(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::Interrupted | ErrorKind::ConnectionAborted
    )
}

/// Reads whatever is available. `None` means that the connection ended.
///
/// # Errors
/// Returns an error other than a reset or an empty receive queue.
pub fn read_some(stream: &mut TcpStream, buffer: &mut [u8]) -> Outcome<Option<usize>> {
    match stream.read(buffer) {
        Ok(0) => Ok(None),
        Ok(count) => Ok(Some(count)),
        Err(error) if is_pending(&error) => Ok(Some(0)),
        Err(error) if error.kind() == ErrorKind::ConnectionReset => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Closes with a reset instead of an orderly shutdown.
///
/// # Errors
/// Returns an error when the linger option cannot be set.
pub fn reset(stream: TcpStream) -> Outcome<()> {
    let linger = libc::linger {
        l_onoff: 1,
        l_linger: 0,
    };
    // SAFETY: The descriptor is live and the option value has the stated size.
    let status = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_LINGER,
            std::ptr::from_ref(&linger).cast(),
            size_of::<libc::linger>() as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(io::Error::last_os_error().into());
    }
    drop(stream);
    Ok(())
}

/// Connected loopback pair. The first end is blocking.
///
/// # Errors
/// Returns a socket error.
pub fn pair() -> Outcome<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
    let near = TcpStream::connect(listener.local_addr()?)?;
    let (far, _) = listener.accept()?;
    near.set_nodelay(true)?;
    far.set_nonblocking(true)?;
    Ok((near, far))
}

/// Lets the kernel complete a receive into memory that was already freed.
///
/// # Errors
/// Returns ring or socket errors.
pub fn write_into_freed_buffer() -> Outcome<()> {
    let mut ring = open_ring(Mode::EventDriven)?;
    let (mut near, far) = pair()?;
    let fd: RawFd = far.as_raw_fd();
    let mut buffer = vec![0_u8; 4096];
    let (target, length) = (buffer.as_mut_ptr(), buffer.len());
    ring.prepare_sqe_with(operation(HARNESS, 2)?, |sqe| {
        // SAFETY: `sqe` is exclusive here. The buffer is freed early on purpose:
        // the quarantine keeps it mapped, so the late write stays observable.
        unsafe { prep_recv(sqe, fd, target, length, 0) }
    })?;
    ring.submit()?;
    drop(buffer);
    near.write_all(&[0x3c; 64])?;
    let mut done = false;
    let mut observe = |_: Completion, _: &mut SubmissionContext<'_>| {
        done = true;
        Ok(())
    };
    until(Duration::from_secs(2), || Ok(ring.tick(&mut observe)? != 0))?;
    expect(done, "the late receive did not complete")
}

/// WebSocket server end with frame limits above the runtime server's fixed one.
pub struct SecureEcho {
    stream: TcpStream,
    tls: TlsSession,
    http: Http1ServerCodec,
    codec: WebSocketCodec,
    upgraded: bool,
    plain: BytesMut,
    wire: BytesMut,
    /// Binary messages received, in arrival order.
    pub received: Vec<nexora::Bytes>,
}
impl SecureEcho {
    /// # Errors
    /// Returns a TLS setup error.
    pub fn new(stream: TcpStream, identity: &TlsServerConfig, limit: usize) -> Outcome<Self> {
        Ok(Self {
            stream,
            tls: TlsSession::new_server(identity)?,
            http: Http1ServerCodec::new(Http1ServerConfig::default()),
            codec: WebSocketCodec::new(
                WebSocketRole::Server,
                WebSocketConfig {
                    max_frame_size: limit,
                    max_message_size: limit,
                },
            ),
            upgraded: false,
            plain: BytesMut::new(),
            wire: BytesMut::new(),
            received: Vec::new(),
        })
    }

    /// Moves available bytes in both directions. Returns false at end of stream.
    ///
    /// # Errors
    /// Returns transport, TLS, or framing errors.
    pub fn turn(&mut self) -> Outcome<bool> {
        let mut chunk = [0; 16 * 1024];
        let Some(count) = read_some(&mut self.stream, &mut chunk)? else {
            return Ok(false);
        };
        if count != 0 {
            self.tls.feed_ciphertext(&chunk[..count])?;
            while self.tls.read_plaintext(&mut self.plain)? != 0 {}
            self.advance()?;
        }
        self.tls.take_ciphertext(&mut self.wire)?;
        if !self.wire.is_empty() {
            match self.stream.write(self.wire.as_slice()) {
                Ok(sent) => self.wire.advance(sent),
                Err(error) if is_pending(&error) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        ErrorKind::BrokenPipe | ErrorKind::ConnectionReset
                    ) =>
                {
                    return Ok(false);
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(true)
    }

    fn advance(&mut self) -> Outcome<()> {
        let mut reply = BytesMut::new();
        if !self.upgraded {
            let Some((request, _)) = self.http.decode_request(&mut self.plain)? else {
                return Ok(());
            };
            let key = WebSocketHandshake::validate_upgrade_request(&request)?;
            self.http.encode_response(
                &WebSocketHandshake::build_upgrade_response(&key),
                &mut reply,
            )?;
            self.upgraded = true;
        }
        while let Some(message) = self.codec.decode_message(&mut self.plain)? {
            match message {
                WebSocketMessage::Binary(data) => {
                    self.codec
                        .encode_message(&WebSocketMessage::Binary(data.clone()), &mut reply)?;
                    self.received.push(data);
                }
                WebSocketMessage::Close(frame) => self
                    .codec
                    .encode_message(&WebSocketMessage::Close(frame), &mut reply)?,
                _ => {}
            }
        }
        let mut offset = 0;
        while offset < reply.len() {
            // A session accepts plaintext until its record queue is full.
            offset += self.tls.write_plaintext(&reply.as_slice()[offset..])?;
            self.tls.take_ciphertext(&mut self.wire)?;
        }
        Ok(())
    }
}
