//! Client sessions against a loopback peer advanced on the same thread.

use std::{
    io::{ErrorKind, Read, Write},
    net::{Ipv4Addr, Shutdown, TcpListener, TcpStream, UdpSocket},
    os::fd::AsRawFd,
    time::Instant,
};

use nexora_proto::{Http1ServerCodec, TlsServerConfig};

use super::*;

const LOOPBACK: Ipv4Addr = Ipv4Addr::LOCALHOST;
/// Loopback addresses that never carry a listener on the peer's port.
const UNUSED: [Ipv4Addr; 2] = [Ipv4Addr::new(127, 0, 0, 2), Ipv4Addr::new(127, 0, 0, 3)];

/// One accepted connection with scripted protocol behavior.
struct Peer {
    listener: TcpListener,
    socket: Option<TcpStream>,
    tls: Option<TlsSession>,
    input: BytesMut,
    output: Vec<u8>,
    codec: WebSocketCodec,
    /// Most bytes taken from the socket by one poll.
    read_limit: usize,
}

impl Peer {
    fn bind(tls: Option<&TlsServerConfig>) -> Result<Self> {
        let listener = TcpListener::bind((LOOPBACK, 0))?;
        listener.set_nonblocking(true)?;
        Ok(Self {
            listener,
            socket: None,
            tls: tls.map(TlsSession::new_server).transpose()?,
            input: BytesMut::new(),
            output: Vec::new(),
            codec: WebSocketCodec::new(
                WebSocketRole::Server,
                WebSocketConfig {
                    max_frame_size: 16 << 20,
                    max_message_size: 16 << 20,
                },
            ),
            read_limit: 256 * 1024,
        })
    }

    fn port(&self) -> Result<u16> {
        Ok(self.listener.local_addr()?.port())
    }

    /// Moves whatever bytes the socket accepts or offers right now.
    fn poll(&mut self) -> Result<()> {
        if self.socket.is_none() {
            match self.listener.accept() {
                Ok((socket, _)) => {
                    socket.set_nonblocking(true)?;
                    self.socket = Some(socket);
                }
                Err(error) if error.kind() == ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error.into()),
            }
        }
        let Some(socket) = self.socket.as_mut() else {
            return Ok(());
        };
        let mut chunk = vec![0; self.read_limit];
        match socket.read(&mut chunk) {
            Ok(count) => match self.tls.as_mut() {
                Some(tls) => {
                    tls.feed_ciphertext(&chunk[..count])?;
                    tls.read_plaintext(&mut self.input)?;
                }
                None => self.input.extend_from_slice(&chunk[..count]),
            },
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        if let Some(tls) = self.tls.as_mut() {
            let mut sealed = BytesMut::new();
            tls.take_ciphertext(&mut sealed)?;
            self.output.extend_from_slice(&sealed);
        }
        if self.output.is_empty() {
            return Ok(());
        }
        match socket.write(&self.output) {
            Ok(count) => drop(self.output.drain(..count)),
            Err(error) if error.kind() == ErrorKind::WouldBlock => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    }

    fn send(&mut self, bytes: &[u8]) -> Result<()> {
        match self.tls.as_mut() {
            Some(tls) => assert_eq!(tls.write_plaintext(bytes)?, bytes.len()),
            None => self.output.extend_from_slice(bytes),
        }
        self.poll()
    }

    fn send_message(&mut self, message: &WebSocketMessage) -> Result<()> {
        let mut out = BytesMut::new();
        self.codec.encode_message(message, &mut out)?;
        self.send(&out)
    }

    /// Returns the upgrade response once the complete request has arrived.
    fn take_upgrade(&mut self) -> Result<Option<BytesMut>> {
        let mut http = Http1ServerCodec::default();
        let Some((request, _)) = http.decode_request(&mut self.input)? else {
            return Ok(None);
        };
        let key = WebSocketHandshake::validate_upgrade_request(&request)?;
        let mut out = BytesMut::new();
        http.encode_response(&WebSocketHandshake::build_upgrade_response(&key), &mut out)?;
        Ok(Some(out))
    }
}

/// Client, ring, and observed callbacks for one scenario.
struct Rig {
    /// Accepts DNS queries without ever answering them.
    _nameserver: UdpSocket,
    ring: Proactor,
    client: WebSocketClient,
    opened: Rc<RefCell<Vec<Result<()>>>>,
    events: Rc<RefCell<Vec<WebSocketEvent>>>,
}

impl Rig {
    fn new(config: WebSocketClientConfig) -> Result<Self> {
        let nameserver = UdpSocket::bind((LOOPBACK, 0))?;
        let mut ring = Proactor::builder().build()?;
        let client = WebSocketClient::new(
            &mut ring,
            WebSocketClientConfig {
                dns_servers_csv: Some(nameserver.local_addr()?.to_string()),
                ..config
            },
        )?;
        Ok(Self {
            _nameserver: nameserver,
            ring,
            client,
            opened: Rc::default(),
            events: Rc::default(),
        })
    }

    fn connect(&mut self, url: &str) -> Result<WebSocketSessionId> {
        let opened = Rc::clone(&self.opened);
        let id =
            self.client
                .connect(&mut self.ring, url, Headers::new(), move |_, _, result| {
                    opened.borrow_mut().push(result);
                })?;
        let events = Rc::clone(&self.events);
        self.client.set_message_handler(id, move |_, _, event| {
            events.borrow_mut().push(event);
        })?;
        Ok(id)
    }

    /// Advances both endpoints until `ready`, failing after three seconds.
    fn until(
        &mut self,
        peer: &mut Peer,
        what: &str,
        mut ready: impl FnMut(&mut Self, &mut Peer) -> Result<bool>,
    ) -> Result<()> {
        let deadline = Instant::now() + Duration::from_secs(3);
        while !ready(self, peer)? {
            if Instant::now() >= deadline {
                return Err(Error::InvalidState(format!("timed out: {what}")));
            }
            self.client.drive(&mut self.ring)?;
            peer.poll()?;
        }
        Ok(())
    }

    /// Completes the upgrade that `connect` started.
    fn accept(&mut self, peer: &mut Peer, id: WebSocketSessionId) -> Result<()> {
        self.until(peer, "upgrade request", |_, peer| {
            let Some(response) = peer.take_upgrade()? else {
                return Ok(false);
            };
            peer.send(&response)?;
            Ok(true)
        })?;
        self.until(peer, "open session", |rig, _| Ok(rig.client.is_open(id)))?;
        assert!(matches!(self.opened.borrow().as_slice(), [Ok(())]));
        Ok(())
    }

    fn open(config: WebSocketClientConfig) -> Result<(Self, Peer, WebSocketSessionId)> {
        let mut peer = Peer::bind(None)?;
        let mut rig = Self::new(config)?;
        let id = rig.connect(&format!("ws://{LOOPBACK}:{}/", peer.port()?))?;
        rig.accept(&mut peer, id)?;
        Ok((rig, peer, id))
    }

    /// Shrinks the kernel send buffer so that large sends complete partially.
    fn limit_send_buffer(&self, id: WebSocketSessionId) -> Result<()> {
        let fd = self
            .client
            .sessions
            .get(&id)
            .map_or(-1, |session| session.fd);
        limit_buffer(fd, libc::SO_SNDBUF, 32 * 1024)
    }

    fn retired(&mut self, peer: &mut Peer) -> Result<()> {
        self.until(peer, "retired session", |rig, _| {
            Ok(rig.client.active_session_count() == 0)
        })
    }

    fn finish(mut self) -> Result<()> {
        self.client.shutdown(&mut self.ring);
        self.ring.shutdown()?;
        Ok(())
    }
}

fn limit_buffer(fd: RawFd, option: libc::c_int, bytes: libc::c_int) -> Result<()> {
    // SAFETY: The option value points to a live `c_int` of the stated length,
    // and the kernel only reads it; an invalid descriptor is reported.
    let status = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_SOCKET,
            option,
            (&raw const bytes).cast(),
            size_of::<libc::c_int>() as libc::socklen_t,
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().into())
    }
}

fn patterned(len: usize) -> Bytes {
    (0..len).map(|i| (i >> 7) as u8).collect::<Vec<u8>>().into()
}

fn close_frame(reason: &str) -> WebSocketMessage {
    WebSocketMessage::Close(Some(WebSocketCloseFrame {
        code: WebSocketCloseCode::Normal,
        reason: reason.into(),
    }))
}

/// Opens a `wss` session whose two endpoints were both configured with `alpn`.
fn open_tls(alpn: &[AlpnProtocol]) -> Result<(Rig, Peer, WebSocketSessionId)> {
    let (server, certificate) = TlsServerConfig::self_signed_for_localhost(alpn)?;
    let client = TlsClientConfig::with_root_certificates(&[certificate], alpn)?;
    let config = WebSocketClientConfig {
        tls_config: Some(client),
        max_frame_size: 16 << 20,
        ..WebSocketClientConfig::default()
    };
    let mut peer = Peer::bind(Some(&server))?;
    let port = peer.port()?;
    let mut rig = Rig::new(config)?;
    rig.client
        .resolve_host("localhost", port, vec![LOOPBACK.into()]);
    let id = rig.connect(&format!("wss://localhost:{port}/"))?;
    rig.accept(&mut peer, id)?;
    Ok((rig, peer, id))
}

#[test]
fn wss_offers_only_http11_even_when_h2_is_configured() -> Result<()> {
    let (rig, peer, _) = open_tls(&[AlpnProtocol::Http2, AlpnProtocol::Http11])?;
    let negotiated = peer.tls.as_ref().and_then(TlsSession::alpn_protocol);
    assert_eq!(negotiated, Some(AlpnProtocol::Http11));
    rig.finish()
}

#[test]
fn wss_delivers_messages_beyond_the_tls_queue_in_order() -> Result<()> {
    let (mut rig, mut peer, id) = open_tls(&[AlpnProtocol::Http11])?;
    let large: Vec<u8> = (0..(9 << 20) + 17).map(|i: u32| (i >> 7) as u8).collect();
    rig.client
        .send_binary(&mut rig.ring, id, Bytes::copy_from_slice(&large))?;
    rig.client.send_text(&mut rig.ring, id, "after")?;
    let queued = rig
        .client
        .sessions
        .get(&id)
        .map_or(0, |session| session.wire.len() + session.deferred.len());
    assert!(queued <= 2 * WIRE_HIGH_WATER, "ciphertext grew to {queued}");
    rig.client.close(&mut rig.ring, id, None)?;
    let mut received = Vec::new();
    rig.until(&mut peer, "queued messages", |_, peer| {
        received.extend(peer.codec.decode_message(&mut peer.input)?);
        Ok(received.len() == 3)
    })?;
    assert!(received[0] == WebSocketMessage::Binary(Bytes::from(large)));
    assert_eq!(received[1], WebSocketMessage::Text("after".into()));
    assert_eq!(received[2], WebSocketMessage::Close(None));
    peer.send_message(&WebSocketMessage::Close(None))?;
    rig.retired(&mut peer)?;
    rig.finish()
}

#[test]
fn bytes_never_overtake_output_already_deferred() {
    for in_flight in [true, false] {
        let (mut wire, mut deferred) = (BytesMut::new(), BytesMut::new());
        wire.extend_from_slice(b"a");
        deferred.extend_from_slice(b"b");
        push_wire(&mut wire, &mut deferred, in_flight, b"c");
        assert_eq!((&wire[..], &deferred[..]), (&b"a"[..], &b"bc"[..]));
    }
}

#[test]
fn wss_keeps_record_order_across_partial_sends() -> Result<()> {
    let (mut rig, mut peer, id) = open_tls(&[AlpnProtocol::Http11])?;
    rig.limit_send_buffer(id)?;
    let messages = [patterned(200 * 1024), patterned(600 * 1024)];
    for message in &messages {
        rig.client.send_binary(&mut rig.ring, id, message.clone())?;
    }
    // The peer reads nothing until the socket has taken what it can hold.
    let resume = Instant::now() + Duration::from_millis(50);
    while Instant::now() < resume {
        rig.client.drive(&mut rig.ring)?;
    }
    for message in messages {
        let mut received = None;
        rig.until(&mut peer, "queued message", |_, peer| {
            received = peer.codec.decode_message(&mut peer.input)?;
            Ok(received.is_some())
        })?;
        assert!(received == Some(WebSocketMessage::Binary(message)));
    }
    rig.finish()
}

#[test]
fn close_deadline_ignores_replies_to_a_pinging_peer() -> Result<()> {
    let (mut rig, mut peer, id) = Rig::open(WebSocketClientConfig::default())?;
    rig.client.close_timeout = Duration::from_millis(60);
    let started = Instant::now();
    rig.client.close(&mut rig.ring, id, None)?;
    let mut pings = 0;
    while rig.client.active_session_count() > 0 {
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "pings kept the closing session alive"
        );
        // The client may already have closed the socket under this ping.
        pings += usize::from(peer.send(&[0x89, 0]).is_ok());
        rig.client.drive(&mut rig.ring)?;
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(pings > 5, "only {pings} pings were sent");
    // The close and every pong are empty masked frames of six bytes.
    assert!(peer.input.len() > 6, "no ping was answered");
    let events = rig.events.take();
    let closes = events
        .iter()
        .filter(|event| matches!(event, WebSocketEvent::Close(_)))
        .count();
    assert_eq!(closes, 1);
    assert_eq!(events.last(), Some(&WebSocketEvent::Close(None)));
    rig.finish()
}

#[test]
fn close_waits_for_a_slow_reader_to_drain_earlier_output() -> Result<()> {
    for secure in [false, true] {
        let (mut rig, mut peer, id) = if secure {
            open_tls(&[AlpnProtocol::Http11])?
        } else {
            Rig::open(WebSocketClientConfig {
                max_frame_size: 16 << 20,
                ..WebSocketClientConfig::default()
            })?
        };
        rig.client.close_timeout = Duration::from_millis(100);
        rig.limit_send_buffer(id)?;
        if let Some(socket) = peer.socket.as_ref() {
            limit_buffer(socket.as_raw_fd(), libc::SO_RCVBUF, 64 * 1024)?;
        }
        peer.read_limit = 32 * 1024;
        let message = patterned(4 << 20);
        let started = Instant::now();
        rig.client.send_binary(&mut rig.ring, id, message.clone())?;
        rig.client.close(&mut rig.ring, id, None)?;
        let mut received = Vec::new();
        rig.until(&mut peer, "slowly read messages", |_, peer| {
            std::thread::sleep(Duration::from_millis(4));
            received.extend(peer.codec.decode_message(&mut peer.input)?);
            Ok(received.len() == 2)
        })?;
        assert!(received[0] == WebSocketMessage::Binary(message));
        assert_eq!(received[1], WebSocketMessage::Close(None));
        assert!(started.elapsed() > 3 * rig.client.close_timeout);
        peer.send_message(&WebSocketMessage::Close(None))?;
        rig.retired(&mut peer)?;
        rig.finish()?;
    }
    Ok(())
}

#[test]
fn close_keeps_receiving_until_the_peer_closes() -> Result<()> {
    let (mut rig, mut peer, id) = Rig::open(WebSocketClientConfig {
        // The keepalive deadline must yield its timer slot to the close.
        ping_interval: Some(Duration::from_secs(60)),
        ..WebSocketClientConfig::default()
    })?;
    rig.client.close(&mut rig.ring, id, None)?;
    assert!(!rig.client.is_open(id));
    assert!(rig.client.send_text(&mut rig.ring, id, "no").is_err());
    rig.until(&mut peer, "local close", |_, peer| {
        Ok(peer.codec.decode_message(&mut peer.input)? == Some(WebSocketMessage::Close(None)))
    })?;
    for text in ["late", "later"] {
        // The peer's codec has seen the close, so these frames are hand-built.
        let mut frame = vec![0x81, text.len() as u8];
        frame.extend_from_slice(text.as_bytes());
        peer.send(&frame)?;
        rig.until(&mut peer, text, |rig, _| {
            let expected = WebSocketEvent::Text(text.into());
            Ok(rig.events.borrow().last() == Some(&expected))
        })?;
    }
    assert_eq!(rig.client.active_session_count(), 1);
    peer.send_message(&close_frame("bye"))?;
    rig.retired(&mut peer)?;
    let WebSocketMessage::Close(expected) = close_frame("bye") else {
        return Err(invalid("fixture must be a close"));
    };
    assert_eq!(
        rig.events.borrow().last(),
        Some(&WebSocketEvent::Close(expected))
    );
    assert_eq!(rig.events.borrow().len(), 3);
    rig.finish()
}

#[test]
fn close_ends_at_its_deadline_or_at_eof() -> Result<()> {
    for silent in [true, false] {
        let (mut rig, mut peer, id) = Rig::open(WebSocketClientConfig::default())?;
        rig.client.close_timeout = if silent {
            Duration::from_millis(60)
        } else {
            Duration::from_secs(60)
        };
        let started = Instant::now();
        rig.client.close(&mut rig.ring, id, None)?;
        if !silent && let Some(socket) = peer.socket.as_ref() {
            socket.shutdown(Shutdown::Write)?;
        }
        rig.retired(&mut peer)?;
        if silent {
            assert!(started.elapsed() >= Duration::from_millis(60));
        }
        assert_eq!(*rig.events.borrow(), [WebSocketEvent::Close(None)]);
        rig.finish()?;
    }
    Ok(())
}

#[test]
fn interim_responses_precede_the_upgrade() -> Result<()> {
    let mut peer = Peer::bind(None)?;
    let mut rig = Rig::new(WebSocketClientConfig::default())?;
    let id = rig.connect(&format!("ws://{LOOPBACK}:{}/", peer.port()?))?;
    let mut upgrade = BytesMut::new();
    rig.until(&mut peer, "upgrade request", |_, peer| {
        let Some(response) = peer.take_upgrade()? else {
            return Ok(false);
        };
        upgrade = response;
        Ok(true)
    })?;
    peer.send(b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 103 Early Hints\r\nLink: </a>\r\n")?;
    for _ in 0..50 {
        rig.client.drive(&mut rig.ring)?;
        peer.poll()?;
    }
    assert!(rig.opened.borrow().is_empty());
    let mut rest = b"\r\n".to_vec();
    rest.extend_from_slice(&upgrade);
    rest.extend_from_slice(b"\x81\x02hi");
    peer.send(&rest)?;
    rig.until(&mut peer, "first message", |rig, _| {
        Ok(*rig.events.borrow() == [WebSocketEvent::Text("hi".into())])
    })?;
    assert!(rig.client.is_open(id));
    rig.finish()
}

#[test]
fn a_refused_upgrade_fails_without_waiting_for_its_body() -> Result<()> {
    for refusal in [
        "HTTP/1.1 403 Forbidden\r\nContent-Length: 10\r\n\r\n",
        "HTTP/1.1 200 OK\r\n\r\npartial",
    ] {
        let mut peer = Peer::bind(None)?;
        let mut rig = Rig::new(WebSocketClientConfig::default())?;
        rig.connect(&format!("ws://{LOOPBACK}:{}/", peer.port()?))?;
        rig.until(&mut peer, "upgrade request", |_, peer| {
            Ok(peer.take_upgrade()?.is_some())
        })?;
        peer.send(refusal.as_bytes())?;
        rig.retired(&mut peer)?;
        assert!(matches!(
            rig.opened.borrow().as_slice(),
            [Err(Error::Proto(ProtoError::WebSocketProtocol(_)))]
        ));
        rig.finish()?;
    }
    Ok(())
}

#[test]
fn connection_attempts_continue_through_every_address() -> Result<()> {
    let mut peer = Peer::bind(None)?;
    let port = peer.port()?;
    let mut rig = Rig::new(WebSocketClientConfig::default())?;
    let hosts = [UNUSED[0].into(), UNUSED[1].into(), LOOPBACK.into()];
    rig.client.resolve_host("feed.test", port, hosts.into());
    let id = rig.connect(&format!("ws://feed.test:{port}/"))?;
    rig.accept(&mut peer, id)?;
    rig.finish()?;

    let mut rig = Rig::new(WebSocketClientConfig::default())?;
    rig.client
        .resolve_host("feed.test", port, hosts[..2].to_vec());
    rig.connect(&format!("ws://feed.test:{port}/"))?;
    rig.retired(&mut peer)?;
    let opened = rig.opened.take();
    assert!(
        matches!(opened.as_slice(), [Err(Error::Io(error))]
            if error.kind() == ErrorKind::ConnectionRefused),
        "{opened:?}"
    );
    rig.finish()
}

/// Fills a listener's accept queue so later connects receive no answer.
fn saturated(port: u16) -> Result<(TcpListener, Vec<TcpStream>)> {
    let listener = TcpListener::bind((UNUSED[0], port))?;
    // SAFETY: `listen` only shrinks the backlog of a live descriptor.
    if unsafe { libc::listen(listener.as_raw_fd(), 0) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let mut held = Vec::new();
    while let Ok(socket) =
        TcpStream::connect_timeout(&listener.local_addr()?, Duration::from_millis(50))
    {
        held.push(socket);
        assert!(held.len() < 16, "the accept queue never filled");
    }
    Ok((listener, held))
}

#[test]
fn an_unresponsive_address_yields_after_its_deadline() -> Result<()> {
    let config = || WebSocketClientConfig {
        connect_timeout: Duration::from_millis(80),
        ..WebSocketClientConfig::default()
    };
    let mut peer = Peer::bind(None)?;
    let port = peer.port()?;
    let _saturated = saturated(port)?;
    let mut rig = Rig::new(config())?;
    let hosts = vec![UNUSED[0].into(), LOOPBACK.into()];
    rig.client.resolve_host("feed.test", port, hosts);
    let id = rig.connect(&format!("ws://feed.test:{port}/"))?;
    rig.accept(&mut peer, id)?;
    rig.finish()?;

    let mut rig = Rig::new(config())?;
    rig.connect(&format!("ws://{}:{port}/", UNUSED[0]))?;
    rig.retired(&mut peer)?;
    let opened = rig.opened.take();
    assert!(
        matches!(opened.as_slice(), [Err(Error::Timeout)]),
        "{opened:?}"
    );
    rig.finish()
}

#[test]
fn the_slower_address_family_can_rescue_a_failed_connect() -> Result<()> {
    let mut peer = Peer::bind(None)?;
    let port = peer.port()?;
    let mut rig = Rig::new(WebSocketClientConfig::default())?;
    let id = rig.connect(&format!("ws://feed.test:{port}/"))?;
    // Answers come from this script instead of the unreachable nameserver.
    let lookup = 1 << 40;
    if let Some(session) = rig.client.sessions.get_mut(&id) {
        session.lookup = Some(lookup);
    }
    rig.client.dns_waiters.insert(lookup, id);
    let answer = |rig: &Rig, ip: Ipv4Addr| {
        let addrs = vec![SocketAddr::new(ip.into(), port)];
        rig.client
            .dns_outcomes
            .borrow_mut()
            .push_back((lookup, addrs, None));
    };
    answer(&rig, UNUSED[0]);
    rig.until(&mut peer, "refused family", |rig, _| {
        let session = rig.client.sessions.get(&id);
        Ok(session.is_some_and(|session| session.connect_error.is_some()))
    })?;
    assert!(rig.opened.borrow().is_empty());
    answer(&rig, LOOPBACK);
    rig.accept(&mut peer, id)?;
    rig.finish()
}

#[test]
fn pinned_hosts_ignore_case_and_the_root_dot() -> Result<()> {
    for (pinned, requested) in [
        ("Feed.Test.", "feed.test"),
        ("feed.test", "FEED.test."),
        ("FEED.TEST", "feed.test"),
    ] {
        let mut peer = Peer::bind(None)?;
        let port = peer.port()?;
        let mut rig = Rig::new(WebSocketClientConfig::default())?;
        rig.client.resolve_host(pinned, port, vec![LOOPBACK.into()]);
        let id = rig.connect(&format!("ws://{requested}:{port}/"))?;
        rig.accept(&mut peer, id)?;
        rig.finish()?;
    }
    Ok(())
}

#[test]
fn shutdown_retires_sessions_in_every_phase() -> Result<()> {
    let (mut rig, mut peer, id) = Rig::open(WebSocketClientConfig {
        ping_interval: Some(Duration::from_secs(60)),
        ..WebSocketClientConfig::default()
    })?;
    rig.opened.borrow_mut().clear();
    let port = peer.port()?;
    let _saturated = saturated(port)?;
    rig.connect(&format!("ws://{}:{port}/", UNUSED[0]))?;
    rig.connect("ws://unresolved.test/")?;
    for _ in 0..20 {
        rig.client.drive(&mut rig.ring)?;
    }
    let descriptors: Vec<_> = rig.client.sessions.values().map(|s| s.fd).collect();
    assert_eq!(descriptors.len(), 3);
    rig.client.shutdown(&mut rig.ring);
    assert!(rig.client.sessions.is_empty() && rig.client.handlers.is_empty());
    assert!(rig.client.cancel_owners.is_empty());
    assert!(!rig.client.dns.has_pending_io());
    let opened = rig.opened.take();
    assert!(
        matches!(
            opened.as_slice(),
            [Err(Error::Cancelled), Err(Error::Cancelled)]
        ),
        "{opened:?}"
    );
    assert_eq!(*rig.events.borrow(), [WebSocketEvent::Close(None)]);
    for fd in descriptors.into_iter().filter(|fd| *fd >= 0) {
        // SAFETY: F_GETFD only queries the saved descriptor number.
        assert_eq!(unsafe { libc::fcntl(fd, libc::F_GETFD) }, -1);
    }
    assert!(!rig.client.is_open(id));
    peer.poll()?;
    let farewell = peer.codec.decode_message(&mut peer.input)?;
    assert!(
        matches!(&farewell, Some(WebSocketMessage::Close(Some(frame)))
            if frame.code == WebSocketCloseCode::GoingAway),
        "{farewell:?}"
    );
    assert!(matches!(
        rig.connect("ws://127.0.0.1/"),
        Err(Error::ConnectionClosed)
    ));
    rig.finish()
}
