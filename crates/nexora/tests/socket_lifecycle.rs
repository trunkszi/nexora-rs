//! Socket and pinned-storage lifecycle through the public interface.

use std::os::fd::RawFd;

use nexora::{IoUringSocket, Result, SocketState};

fn fcntl_status(fd: RawFd, command: libc::c_int, argument: libc::c_int) -> std::io::Result<i32> {
    // SAFETY: Tests query the status of their retained descriptor; no pointer operands.
    let status = unsafe { libc::fcntl(fd, command, argument) };
    if status < 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(status)
    }
}

fn pair() -> (RawFd, RawFd) {
    let mut fds = [0i32; 2];
    // SAFETY: `fds` points to two writable slots that `socketpair` fills.
    let result = unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, fds.as_mut_ptr()) };
    assert_eq!(result, 0, "socketpair failed");
    (fds[0], fds[1])
}

fn io_socket() -> Result<(IoUringSocket, RawFd)> {
    let (fd, peer) = pair();
    let socket = IoUringSocket::new(fd, 64, 64)?;
    Ok((socket, peer))
}

fn connected(socket: &mut IoUringSocket) -> Result<()> {
    socket.begin_connect()?;
    assert!(!socket.connect_completed(true)?);
    Ok(())
}

fn close_fd(fd: RawFd) {
    // SAFETY: `fd` is a live descriptor owned by the caller and closed once.
    unsafe {
        libc::close(fd);
    }
}

/// Simulates the close CQE and then closes the test's still-open descriptor.
fn complete_close(socket: &mut IoUringSocket) -> Result<()> {
    let raw = socket.fd();
    socket.close_started()?;
    socket.close_completed()?;
    if let Some(fd) = raw {
        close_fd(fd);
    }
    Ok(())
}

/// Polls the peer end: `true` means the socket end was closed.
fn peer_is_closed(peer: RawFd) -> bool {
    let mut item = libc::pollfd {
        fd: peer,
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: `item` is one initialized pollfd and the zero timeout makes
    // the call non-blocking.
    let ready = unsafe { libc::poll(&mut item, 1, 0) };
    ready > 0 && item.revents & (libc::POLLIN | libc::POLLHUP) != 0
}

#[test]
fn construction_sets_nonblocking_and_drop_closes() -> Result<()> {
    let (fd, peer) = pair();
    assert!(fcntl_status(fd, libc::F_GETFL, 0).is_ok_and(|f| f & libc::O_NONBLOCK == 0));
    let socket = IoUringSocket::new(fd, 64, 64)?;
    assert_eq!(socket.state(), SocketState::Idle);
    assert_eq!(socket.rx_buffer().map(|b| b.len()), Some(64));
    assert!(fcntl_status(fd, libc::F_GETFL, 0).is_ok_and(|f| f & libc::O_NONBLOCK != 0));
    drop(socket);
    assert!(peer_is_closed(peer));
    close_fd(peer);
    Ok(())
}

#[test]
fn connect_lifecycle() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    assert!(socket.begin_op().is_err(), "op before connect");
    socket.begin_connect()?;
    assert_eq!(socket.state(), SocketState::Connecting);
    assert_eq!(socket.in_flight_ops(), 1);
    assert!(socket.begin_connect().is_err());
    assert!(!socket.connect_completed(true)?);
    assert_eq!(socket.state(), SocketState::Connected);
    socket.begin_op()?;
    assert!(!socket.complete_op()?);
    drop(socket);
    close_fd(peer);
    Ok(())
}

#[test]
fn connect_failure_requires_a_close() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    socket.begin_connect()?;
    assert!(socket.connect_completed(false)?);
    assert_eq!(socket.state(), SocketState::Closing);
    assert!(socket.close_completed().is_err());
    socket.close_started()?;
    assert!(socket.close_started().is_err());
    let raw = socket.fd();
    socket.close_completed()?;
    assert_eq!(socket.state(), SocketState::Closed);
    assert!(socket.fd().is_none() && socket.rx_buffer().is_none());
    assert!(socket.close_completed().is_err());
    if let Some(fd) = raw {
        close_fd(fd);
    }
    close_fd(peer);
    Ok(())
}

#[test]
fn close_waits_for_the_last_operation() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    connected(&mut socket)?;
    socket.begin_op()?;
    let address = socket.rx_buffer().map(|b| b.as_ptr());
    assert!(!socket.request_close());
    assert_eq!(socket.state(), SocketState::Cancelling);
    assert!(socket.close_started().is_err());
    assert!(socket.close_completed().is_err());
    assert!(!socket.request_close());
    assert!(socket.rx_buffer().is_some() && socket.tx_buffer().is_some());
    assert_eq!(socket.rx_buffer().map(|b| b.as_ptr()), address);
    assert!(socket.complete_op()?);
    assert_eq!(socket.state(), SocketState::Closing);
    let raw = socket.fd();
    socket.close_started()?;
    assert!(socket.close_submitted() && socket.fd().is_none());
    socket.close_completed()?;
    assert!(socket.rx_buffer().is_none() && socket.tx_buffer().is_none());
    if let Some(fd) = raw {
        close_fd(fd);
    }
    close_fd(peer);
    Ok(())
}

#[test]
fn cancel_retains_buffers_until_the_last_completion() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    assert!(socket.request_cancel());
    assert_eq!(socket.state(), SocketState::Closing);
    assert!(socket.request_close());
    complete_close(&mut socket)?;
    close_fd(peer);

    let (mut socket, peer) = io_socket()?;
    connected(&mut socket)?;
    socket.begin_op()?;
    socket.begin_op()?;
    assert!(!socket.request_cancel());
    assert_eq!(socket.state(), SocketState::Cancelling);
    assert!(socket.begin_op().is_err());
    assert!(socket.renew_buffers(16, 16).is_err());
    assert!(socket.rx_buffer().is_some() && socket.tx_buffer().is_some());
    assert!(!socket.complete_op()?);
    assert_eq!(socket.state(), SocketState::Cancelling);
    assert!(socket.complete_op()?);
    assert_eq!(socket.state(), SocketState::Closing);
    assert!(socket.rx_buffer().is_some());
    complete_close(&mut socket)?;
    assert!(socket.rx_buffer().is_none());
    close_fd(peer);
    Ok(())
}

#[test]
fn spurious_completions_are_rejected() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    socket.begin_connect()?;
    assert!(socket.complete_op().is_err());
    assert_eq!(socket.state(), SocketState::Connecting);
    assert!(!socket.connect_completed(true)?);
    assert!(socket.connect_completed(true).is_err());
    assert!(socket.complete_op().is_err());
    assert_eq!(socket.state(), SocketState::Connected);
    socket.begin_op()?;
    assert!(!socket.complete_op()?);
    assert!(socket.complete_op().is_err());
    assert_eq!(socket.in_flight_ops(), 0);
    drop(socket);
    close_fd(peer);
    Ok(())
}

#[test]
fn double_close_is_rejected_and_staging_can_retry() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    assert!(socket.request_close());
    assert!(!socket.request_close());
    socket.close_submission_failed()?;
    assert!(socket.request_close());
    let raw = socket.fd();
    socket.close_started()?;
    assert!(socket.close_submission_failed().is_err());
    socket.close_completed()?;
    assert!(socket.close_started().is_err() && socket.close_completed().is_err());
    if let Some(fd) = raw {
        close_fd(fd);
    }
    close_fd(peer);
    Ok(())
}

#[test]
fn renew_buffers_rules() -> Result<()> {
    let (mut socket, peer) = io_socket()?;
    socket.renew_buffers(16, 32)?;
    assert_eq!(socket.rx_buffer().map(|b| b.len()), Some(16));
    assert!(socket.renew_buffers(0, 32).is_err());
    assert!(socket.renew_buffers(32, 0).is_err());
    assert!(socket.renew_buffers(usize::MAX, 32).is_err());
    let before = socket.rx_buffer().map(|b| b.as_ptr());
    socket.renew_buffers(128, 128)?;
    assert_ne!(socket.rx_buffer().map(|b| b.as_ptr()), before);
    connected(&mut socket)?;
    socket.begin_op()?;
    assert!(socket.renew_buffers(64, 64).is_err());
    assert!(!socket.complete_op()?);
    assert!(socket.request_close());
    assert!(socket.renew_buffers(64, 64).is_err());
    drop(socket);
    close_fd(peer);

    let (fd, peer) = pair();
    assert!(IoUringSocket::new(fd, 0, 64).is_err());
    assert!(IoUringSocket::new(fd, 64, 0).is_err());
    assert!(IoUringSocket::new(fd, usize::MAX, 64).is_err());
    close_fd(fd);
    close_fd(peer);
    Ok(())
}

#[test]
fn drop_close_ownership() -> Result<()> {
    let (fd, peer) = pair();
    let mut socket = IoUringSocket::new(fd, 64, 64)?;
    assert!(socket.request_close());
    socket.close_started()?;
    drop(socket);
    assert!(fcntl_status(fd, libc::F_GETFL, 0).is_ok());
    close_fd(fd);
    close_fd(peer);

    let (mut socket, peer) = io_socket()?;
    socket.begin_connect()?;
    drop(socket);
    assert!(peer_is_closed(peer));
    close_fd(peer);
    Ok(())
}

#[path = "../src/pool/send.rs"]
mod send;

#[test]
fn socket_sqe_suppresses_sigpipe() {
    let mut sqe = liburing::backend::RawSqe::default();
    let (fd, peer) = pair();
    let bytes = b"send";
    // SAFETY: This initialized SQE is private and never submitted.
    unsafe {
        send::prepare(&mut sqe, fd, bytes.as_ptr(), bytes.len());
    }
    close_fd(fd);
    close_fd(peer);
    assert_ne!(sqe.operation_flags & libc::MSG_NOSIGNAL as u32, 0);
}

mod support;

mod http1 {
    use std::{
        io::{ErrorKind, Read, Write},
        net::{TcpListener, TcpStream},
        time::Duration,
    };

    use nexora::{
        AlpnProtocol, Error, HttpClient, OriginKey, Request, Result,
        proto::{BytesMut, Scheme, TlsSession},
    };

    use super::support::{self, Slot};

    const FIRST: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nfirst";
    const EXTRA: &str = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nextra";
    const SECOND: &str = "HTTP/1.1 200 OK\r\nContent-Length: 6\r\n\r\nsecond";
    const BUDGET: Duration = Duration::from_secs(2);

    struct Peer {
        socket: TcpStream,
        tls: Option<TlsSession>,
        input: BytesMut,
    }

    impl Peer {
        fn send(&mut self, bytes: &[u8]) -> Result<()> {
            if let Some(tls) = &mut self.tls {
                let mut wire = BytesMut::new();
                if !bytes.is_empty() {
                    assert_eq!(tls.write_plaintext(bytes)?, bytes.len());
                }
                tls.take_ciphertext(&mut wire)?;
                self.socket.write_all(&wire)?;
            } else {
                self.socket.write_all(bytes)?;
            }
            Ok(())
        }

        fn request_ready(&mut self) -> Result<bool> {
            let mut buf = [0; 8192];
            let n = match self.socket.read(&mut buf) {
                Ok(0) => return Err(Error::ConnectionClosed),
                Ok(n) => n,
                Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                Err(e) => return Err(e.into()),
            };
            if let Some(tls) = &mut self.tls {
                tls.feed_ciphertext(&buf[..n])?;
                tls.read_plaintext(&mut self.input)?;
                self.send(&[])?;
            } else {
                self.input.extend_from_slice(&buf[..n]);
            }
            if !self.input.ends_with(b"\r\n\r\n") {
                return Ok(false);
            }
            self.input.clear();
            Ok(true)
        }
    }

    #[derive(Clone, Copy, PartialEq)]
    enum Arrival {
        Together,
        Idle,
        Clean,
    }

    fn exchange(secure: bool, arrival: Arrival) -> Result<()> {
        let _guard = support::exclusive();
        let listener = TcpListener::bind(support::ephemeral())?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let mut ring = support::proactor()?;
        let mut config = support::client_config(1, 2)?;
        config.pool.max_connections_per_origin = 1;
        let (scheme, server, prefix) = if secure {
            let identity = support::localhost_identity(&[AlpnProtocol::Http11])?;
            config.tls_config = Some(identity.client);
            (Scheme::Https, Some(identity.server), "https")
        } else {
            (Scheme::Http, None, "http")
        };
        let origin = OriginKey::new(scheme, "localhost", port);
        let mut client = HttpClient::new(&mut ring, config)?;
        client.resolve_host("localhost", port, vec![support::ipv4_loopback()]);
        let mut peer: Option<Peer> = None;
        let combined = format!("{FIRST}{EXTRA}");
        let first = if arrival == Arrival::Together {
            combined.as_str()
        } else {
            FIRST
        };
        for (index, (wire, expected)) in [(first, "first"), (SECOND, "second")]
            .into_iter()
            .enumerate()
        {
            let slot = Slot::new();
            let done = slot.clone();
            let request = Request::get(&format!("{prefix}://localhost:{port}/{index}"))?;
            client.submit(&mut ring, request, move |_, _, result| done.set(result))?;
            // Keep the original socket open until the client itself reconnects.
            let mut accept = index == 0 || arrival != Arrival::Clean;
            let mut sent = false;
            assert!(support::drive_until(
                &mut ring,
                |ring| {
                    client.drive(ring)?;
                    if slot.calls() != 0 {
                        return Ok(true);
                    }
                    if accept {
                        let socket = match listener.accept() {
                            Ok((socket, _)) => socket,
                            Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                            Err(e) => return Err(e.into()),
                        };
                        socket.set_nonblocking(true)?;
                        peer = Some(Peer {
                            socket,
                            tls: server.as_ref().map(TlsSession::new_server).transpose()?,
                            input: BytesMut::new(),
                        });
                        accept = false;
                    }
                    let active = peer.as_mut().ok_or(Error::ConnectionClosed)?;
                    if !sent && active.request_ready()? {
                        active.send(wire.as_bytes())?;
                        sent = true;
                    }
                    Ok(false)
                },
                BUDGET
            )?);
            assert!(sent);
            assert_eq!(slot.calls(), 1);
            assert_eq!(
                slot.take().ok_or(Error::ConnectionClosed)??.body.as_slice(),
                expected.as_bytes()
            );
            if index == 0 && arrival == Arrival::Idle {
                assert_eq!(client.idle_connection_count(&origin), 1);
                peer.as_mut()
                    .ok_or(Error::ConnectionClosed)?
                    .send(EXTRA.as_bytes())?;
                assert!(support::drive_until(
                    &mut ring,
                    |ring| {
                        client.drive(ring)?;
                        Ok(client.idle_connection_count(&origin) == 0)
                    },
                    BUDGET
                )?);
            }
            let reusable = index == 1 || arrival == Arrival::Clean;
            assert_eq!(client.idle_connection_count(&origin), usize::from(reusable));
        }
        client.shutdown(&mut ring);
        Ok(())
    }

    #[test]
    fn plaintext_surplus() -> Result<()> {
        exchange(false, Arrival::Together)
    }

    #[test]
    fn tls_surplus() -> Result<()> {
        exchange(true, Arrival::Together)
    }

    #[test]
    fn plaintext_idle() -> Result<()> {
        exchange(false, Arrival::Idle)
    }

    #[test]
    fn tls_idle() -> Result<()> {
        exchange(true, Arrival::Idle)
    }

    #[test]
    fn clean_keep_alive() -> Result<()> {
        exchange(false, Arrival::Clean)?;
        exchange(true, Arrival::Clean)
    }
}

mod ready {
    use std::{
        io::{ErrorKind, Read, Write},
        net::TcpListener,
        time::Duration,
    };

    use nexora::{
        AlpnProtocol, Bytes, Error, HttpClient, HttpServer, OriginKey, Request, Result, Version,
    };

    use super::support::{self, Gate, GateMode, Slot};

    const BUDGET: Duration = Duration::from_secs(2);

    #[derive(PartialEq)]
    enum Waiter {
        Live,
        Cancel,
        Expire,
    }

    fn connect(waiter: Waiter, max_idle: usize, idle_timeout: Duration) -> Result<()> {
        let _guard = support::exclusive();
        let listener = TcpListener::bind(support::ephemeral())?;
        listener.set_nonblocking(true)?;
        let url = format!("http://{}/echo", listener.local_addr()?);
        let request = Request::get(&url)?;
        let origin = OriginKey::from_uri(&request.uri);
        let mut ring = support::proactor()?;
        let mut config = support::client_config(1, 2)?;
        config.pool.max_idle_per_origin = max_idle;
        config.pool.idle_timeout = idle_timeout;
        if waiter == Waiter::Expire {
            config.request_timeout = Duration::from_millis(2);
        }
        let mut client = HttpClient::new(&mut ring, config)?;
        let result = Slot::new();
        let done = result.clone();
        let id = client.submit(&mut ring, request, move |_, _, value| done.set(value))?;
        ring.submit()?;
        let mut accepted = None;
        assert!(support::drive_until(
            &mut ring,
            |_| {
                match listener.accept() {
                    Ok((socket, _)) => {
                        socket.set_nonblocking(true)?;
                        accepted = Some(socket);
                        Ok(true)
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
                    Err(e) => Err(e.into()),
                }
            },
            BUDGET
        )?);
        let mut socket = accepted.ok_or(Error::ConnectionClosed)?;
        match waiter {
            Waiter::Expire => {
                // Collect CONNECT and the request deadline in one completion batch.
                std::thread::sleep(Duration::from_millis(10));
                client.drive(&mut ring)?;
                assert!(matches!(result.take(), Some(Err(Error::Timeout))));
                let retained = max_idle != 0 && !idle_timeout.is_zero();
                assert_eq!(client.idle_connection_count(&origin), usize::from(retained));
                assert!(support::drive_until(
                    &mut ring,
                    |ring| {
                        client.drive(ring)?;
                        match socket.read(&mut [0; 1]) {
                            Ok(0) => Ok(true),
                            Ok(_) => panic!("expired request reached the peer"),
                            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(false),
                            Err(e) => Err(e.into()),
                        }
                    },
                    BUDGET
                )?);
                assert_eq!(client.idle_connection_count(&origin), 0);
                assert_eq!(result.calls(), 1);
                client.shutdown(&mut ring);
                return Ok(());
            }
            Waiter::Cancel => {
                // Dispatch CONNECT without running the client's routing pass.
                assert!(support::drive_until(
                    &mut ring,
                    |ring| Ok(ring.tick(&mut client)? != 0),
                    BUDGET
                )?);
                assert!(client.cancel(&mut ring, id));
                assert!(matches!(result.take(), Some(Err(Error::Cancelled))));
                client.drive(&mut ring)?;
                assert_eq!(client.idle_connection_count(&origin), 1);
                let done = result.clone();
                client.submit(&mut ring, Request::get(&url)?, move |_, _, value| {
                    done.set(value)
                })?;
            }
            Waiter::Live => {}
        }
        let mut input = Vec::new();
        let mut sent = false;
        let calls = if waiter == Waiter::Cancel { 2 } else { 1 };
        assert!(support::drive_until(
            &mut ring,
            |ring| {
                client.drive(ring)?;
                assert!(
                    matches!(listener.accept(), Err(e) if e.kind() == ErrorKind::WouldBlock),
                    "unexpected second connection"
                );
                if !sent {
                    let mut bytes = [0; 1024];
                    match socket.read(&mut bytes) {
                        Ok(0) => return Err(Error::ConnectionClosed),
                        Ok(n) => input.extend_from_slice(&bytes[..n]),
                        Err(e) if e.kind() == ErrorKind::WouldBlock => return Ok(false),
                        Err(e) => return Err(e.into()),
                    }
                    if input.ends_with(b"\r\n\r\n") {
                        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok")?;
                        sent = true;
                    }
                }
                Ok(result.calls() == calls)
            },
            BUDGET
        )?);
        assert_eq!(
            result
                .take()
                .ok_or(Error::ConnectionClosed)??
                .body
                .as_slice(),
            b"ok"
        );
        client.shutdown(&mut ring);
        Ok(())
    }

    #[test]
    fn expired_waiter_leaves_timed_idle_socket() -> Result<()> {
        connect(Waiter::Expire, 1, Duration::from_millis(50))
    }

    #[test]
    fn expired_waiter_without_idle_capacity() -> Result<()> {
        connect(Waiter::Expire, 0, BUDGET)?;
        connect(Waiter::Expire, 1, Duration::ZERO)
    }

    #[test]
    fn cancelled_waiter_preserves_reuse() -> Result<()> {
        connect(Waiter::Cancel, 1, BUDGET)
    }

    #[test]
    fn live_waiter_claims_before_idle_eviction() -> Result<()> {
        connect(Waiter::Live, 0, BUDGET)
    }

    #[test]
    fn tls_upload_rejection_leaves_ready_connection_idle() -> Result<()> {
        let _guard = support::exclusive();
        for protocol in [AlpnProtocol::Http11, AlpnProtocol::Http2] {
            let mut ring = support::proactor()?;
            let identity = support::localhost_identity(&[protocol])?;
            let mut server_config = support::server_config(3)?;
            server_config.tls = Some(identity.server);
            let mut server = HttpServer::bind(
                &mut ring,
                support::ephemeral(),
                server_config,
                Gate::new(GateMode::Echo),
            )?;
            let port = server.local_addr().port();
            let mut config = support::client_config(1, 2)?;
            config.max_request_body_size = 0;
            config.prefer_http2 = protocol == AlpnProtocol::Http2;
            config.tls_config = Some(identity.client);
            let mut client = HttpClient::new(&mut ring, config)?;
            client.resolve_host("localhost", port, vec![support::ipv4_loopback()]);
            let url = format!("https://localhost:{port}/echo");
            for request in [
                Request::post(&url, Bytes::copy_from_slice(b"x"))?,
                Request::get(&url)?,
            ] {
                let origin = OriginKey::from_uri(&request.uri);
                let oversized = !request.body.is_empty();
                let result = Slot::new();
                let done = result.clone();
                client.submit(&mut ring, request, move |_, _, value| done.set(value))?;
                assert!(support::drive_until(
                    &mut ring,
                    |ring| {
                        server.drive(ring)?;
                        client.drive_with(ring, &mut server)?;
                        Ok(result.calls() != 0)
                    },
                    BUDGET
                )?);
                let outcome = result.take().ok_or(Error::ConnectionClosed)?;
                if oversized {
                    assert!(matches!(
                        outcome,
                        Err(Error::BodyTooLarge { size: 1, max: 0 })
                    ));
                } else {
                    let response = outcome?;
                    assert_eq!(response.body.as_slice(), b"ok");
                    assert_eq!(
                        response.version,
                        if protocol == AlpnProtocol::Http2 {
                            Version::Http2
                        } else {
                            Version::Http11
                        }
                    );
                }
                assert_eq!(client.idle_connection_count(&origin), 1);
            }
            client.shutdown_with(&mut ring, &mut server)?;
        }
        Ok(())
    }
}
