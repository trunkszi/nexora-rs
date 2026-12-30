//! Client-side RFC 6455 driver: DNS, TCP, TLS, HTTP upgrade, and message framing.

mod driver;
mod establish;
mod session;
mod shutdown;
mod transport;
use std::{
    cell::RefCell,
    collections::{HashMap, VecDeque},
    net::{IpAddr, SocketAddr},
    os::fd::RawFd,
    rc::Rc,
    time::Duration,
};

use cares::{ARecord, AaaaRecord, DnsRecordType, DnsSection, Resolver, options::ResolverOptions};
use driver::{
    PeerAddr, close_raw, drain_tls, invalid, open_socket, operation_id, push_wire,
    system_servers_csv,
};
use liburing::{
    Completion, CompletionDispatcher, OperationId, OperationPayload, Proactor, SubmissionContext,
    SubsystemId,
    ops::{Timeout, net},
};
use nexora_proto::{
    AlpnProtocol, Bytes, BytesMut, Headers, Http1ClientCodec, Method, ProtoError, TlsClientConfig,
    TlsSession, Uri, WebSocketCloseCode, WebSocketCloseFrame, WebSocketCodec, WebSocketConfig,
    WebSocketHandshake, WebSocketMessage, WebSocketRole, websocket::generate_client_key,
};
use session::{DnsOutcome, Session, SessionPhase};

use crate::{
    error::{Error, Result},
    inbox::{ClientContext, InboxCommand, SubsystemInbox, WebSocketSessionId},
};
/// Fixed receive buffer size owned by every session.
const RX_BUFFER_SIZE: usize = 64 * 1024;
/// Ciphertext staging size used while draining TLS output.
const TLS_CHUNK_SIZE: usize = 16 * 1024;
const DNS_BRIDGE_CAPACITY: usize = 8;
/// Unsent wire bytes above which further plaintext waits for a send completion.
const WIRE_HIGH_WATER: usize = 256 * 1024;
/// Longest close-handshake stall before the session is torn down.
const CLOSE_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_MAX_FRAME_SIZE: usize = 1024 * 1024;
const DEFAULT_MAX_MESSAGE_SIZE: usize = 16 * 1024 * 1024;
const DNS_QUERY_TIMEOUT: Duration = Duration::from_secs(5);
/// Bit position of the completion tag inside a 56-bit operation payload.
const TAG_SHIFT: u64 = 52;
/// Mask covering the session identifier stored below the tag.
const ID_MASK: u64 = (1 << TAG_SHIFT) - 1;
const TAG_CONNECT: u64 = 1;
const TAG_RECV: u64 = 2;
const TAG_SEND: u64 = 3;
const TAG_CLOSE: u64 = 4;
const TAG_CANCEL: u64 = 5;
const TAG_CONNECT_TIMEOUT: u64 = 6;
const TAG_PING_TIMEOUT: u64 = 7;
const TAG_CLOSE_TIMEOUT: u64 = 8;
/// Callback fired once when a connection opens or fails before opening.
type OpenCallback = Box<dyn FnOnce(&mut ClientContext, WebSocketSessionId, Result<()>) + 'static>;
/// Message and close sink registered for a session.
type EventCallback =
    Box<dyn FnMut(&mut ClientContext, &mut WebSocketSession, WebSocketEvent) + 'static>;

/// Client-wide limits for WebSocket connections, DNS, and keepalive.
#[derive(Debug, Clone)]
pub struct WebSocketClientConfig {
    /// Deadline for one TCP connect attempt; every resolved address gets its own.
    pub connect_timeout: Duration,
    /// Largest accepted incoming frame payload.
    pub max_frame_size: usize,
    /// Largest reassembled incoming message.
    pub max_message_size: usize,
    /// TLS policy for `wss` URLs. Its ALPN list is ignored: sessions offer only
    /// `http/1.1`, because the upgrade does not exist in HTTP/2 framing.
    pub tls_config: Option<TlsClientConfig>,
    /// Comma-separated DNS servers; `None` reads the system configuration.
    pub dns_servers_csv: Option<String>,
    /// Subsystem that receives resolver completions.
    pub dns_subsystem: SubsystemId,
    /// Subsystem that receives socket completions.
    pub net_subsystem: SubsystemId,
    /// Delay between keepalive pings; `None` disables them.
    pub ping_interval: Option<Duration>,
}
impl Default for WebSocketClientConfig {
    /// Creates the default policy: 10 s connect, 1 MiB frames, 16 MiB messages,
    /// no TLS, no keepalive, DNS on subsystem 1, sockets on subsystem 2.
    /// # Errors
    /// This operation does not return errors.
    /// # Panics
    /// This function does not panic.
    fn default() -> Self {
        Self {
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            max_frame_size: DEFAULT_MAX_FRAME_SIZE,
            max_message_size: DEFAULT_MAX_MESSAGE_SIZE,
            tls_config: None,
            dns_servers_csv: None,
            dns_subsystem: SubsystemId::new_unchecked(1),
            net_subsystem: SubsystemId::new_unchecked(2),
            ping_interval: None,
        }
    }
}

/// Event delivered to the sink registered with [`WebSocketClient::set_message_handler`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WebSocketEvent {
    Text(String),
    Binary(Bytes),
    Ping(Bytes),
    Pong(Bytes),
    Close(Option<WebSocketCloseFrame>),
}

/// Per-session handle passed to message callbacks; mutations are staged through
/// [`ClientContext`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WebSocketSession {
    id: WebSocketSessionId,
}
impl WebSocketSession {
    /// Returns the identifier used by [`WebSocketClient`] methods.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn id(&self) -> WebSocketSessionId {
        self.id
    }
    /// Stages one text message for the drive loop.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn send_text(&mut self, ctx: &mut ClientContext, text: impl Into<String>) {
        ctx.websocket_send(self.id, WebSocketMessage::Text(text.into()));
    }
    /// Stages one binary message for the drive loop.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn send_binary(&mut self, ctx: &mut ClientContext, data: impl Into<Bytes>) {
        ctx.websocket_send(self.id, WebSocketMessage::Binary(data.into()));
    }
    /// Stages one ping frame for the drive loop.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn ping(&mut self, ctx: &mut ClientContext, payload: impl Into<Bytes>) {
        ctx.websocket_send(self.id, WebSocketMessage::Ping(payload.into()));
    }
    /// Stages the close handshake for the drive loop.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn close(&mut self, ctx: &mut ClientContext, close: Option<WebSocketCloseFrame>) {
        ctx.websocket_close(self.id, close);
    }
}

/// Client-side WebSocket driver over one shared proactor.
pub struct WebSocketClient {
    config: WebSocketClientConfig,
    inbox: SubsystemInbox,
    retained: Vec<InboxCommand>,
    dns: Resolver,
    sessions: HashMap<WebSocketSessionId, Session>,
    handlers: HashMap<WebSocketSessionId, EventCallback>,
    static_hosts: HashMap<(String, u16), Vec<SocketAddr>>,
    dns_waiters: HashMap<u64, WebSocketSessionId>,
    dns_outcomes: Rc<RefCell<VecDeque<DnsOutcome>>>,
    next_lookup: u64,
    next_cancel: u64,
    cancel_owners: HashMap<OperationId, WebSocketSessionId>,
    close_timeout: Duration,
    shutting_down: bool,
}

impl WebSocketClient {
    /// Creates a client and its shared-ring DNS driver.
    /// # Errors
    /// Returns an error for reserved or duplicated subsystem identifiers, an
    /// invalid resolver configuration, or a driver that cannot be created.
    /// # Panics
    /// This function does not panic.
    pub fn new(proactor: &mut Proactor, mut config: WebSocketClientConfig) -> Result<Self> {
        if config.dns_subsystem == SubsystemId::INTERNAL
            || config.net_subsystem == SubsystemId::INTERNAL
            || config.dns_subsystem == config.net_subsystem
        {
            return Err(invalid(
                "subsystems must be distinct non-internal identifiers",
            ));
        }
        config.tls_config = config
            .tls_config
            .map(|tls| tls.with_alpn(&[AlpnProtocol::Http11]));
        let servers = config
            .dns_servers_csv
            .clone()
            .unwrap_or_else(system_servers_csv);
        let options = ResolverOptions::builder()
            .tries(1)
            .timeout(DNS_QUERY_TIMEOUT)
            .query_cache_ttl(Duration::ZERO)
            .build()?;
        let dns = Resolver::new(config.dns_subsystem, options, &servers, DNS_BRIDGE_CAPACITY)?;
        let mut client = Self {
            config,
            inbox: SubsystemInbox::new(),
            retained: Vec::new(),
            dns,
            sessions: HashMap::new(),
            handlers: HashMap::new(),
            static_hosts: HashMap::new(),
            dns_waiters: HashMap::new(),
            dns_outcomes: Rc::new(RefCell::new(VecDeque::new())),
            next_lookup: 1,
            next_cancel: 0,
            cancel_owners: HashMap::new(),
            close_timeout: CLOSE_TIMEOUT,
            shutting_down: false,
        };
        client.dns.flush(proactor)?;
        Ok(client)
    }
    /// Pins `host:port` to `ips`, taking precedence over resolver answers.
    ///
    /// Matching ignores ASCII case and one trailing root dot. Addresses are tried
    /// in order until one connects; an empty list leaves the host to DNS.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn resolve_host(&mut self, host: impl Into<String>, port: u16, ips: Vec<IpAddr>) {
        let addrs = ips
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect();
        self.static_hosts
            .insert((normalized_host(&host.into()), port), addrs);
    }
    /// Starts an RFC 6455 upgrade; `on_open` fires exactly once with the result.
    ///
    /// Every resolved address is tried before the attempt fails.
    /// # Errors
    /// Returns an error for a malformed or non-WebSocket URL, a `wss` URL
    /// without a TLS configuration, a DNS query that cannot be submitted,
    /// unavailable nonce entropy, or a client that is shutting down.
    /// On `Err` no session exists and `on_open` is dropped without being called;
    /// every later failure reaches it exactly once.
    /// # Panics
    /// This function does not panic.
    pub fn connect<F>(
        &mut self,
        proactor: &mut Proactor,
        url: &str,
        extra: Headers,
        on_open: F,
    ) -> Result<WebSocketSessionId>
    where
        F: FnOnce(&mut ClientContext, WebSocketSessionId, Result<()>) + 'static,
    {
        if self.shutting_down {
            return Err(Error::ConnectionClosed);
        }
        let uri = Uri::parse(url).map_err(|error| Error::InvalidUri(error.to_string()))?;
        if !uri.scheme().is_websocket() {
            return Err(Error::InvalidUri(String::from(
                "the URL requires a ws or wss scheme",
            )));
        }
        if uri.scheme().is_tls() && self.config.tls_config.is_none() {
            return Err(invalid("a wss URL requires a TLS client configuration"));
        }
        let key = String::from_utf8_lossy(&generate_client_key()?).into_owned();
        let id = self.inbox.next_websocket_session_id();
        let (host, port) = (uri.host().to_owned(), uri.port());
        let mut session = Session::new(id, uri, &self.config, extra, key, Box::new(on_open));
        session.addrs = match self.static_hosts.get(&(normalized_host(&host), port)) {
            Some(addrs) => addrs.iter().copied().collect(),
            None => host
                .parse::<IpAddr>()
                .into_iter()
                .map(|ip| SocketAddr::new(ip, port))
                .collect(),
        };
        // On error the session is dropped before any operation references it.
        if session.addrs.is_empty() {
            self.start_dns(proactor, &mut session, &host, port)?;
        } else {
            self.stage_connect(&mut session, proactor)?;
        }
        self.sessions.insert(id, session);
        Ok(id)
    }
    /// Registers the message and close sink for a session.
    /// # Errors
    /// Returns an error when `session` is not tracked by this client.
    /// # Panics
    /// This function does not panic.
    pub fn set_message_handler<F>(&mut self, session: WebSocketSessionId, on_event: F) -> Result<()>
    where
        F: FnMut(&mut ClientContext, &mut WebSocketSession, WebSocketEvent) + 'static,
    {
        if !self.sessions.contains_key(&session) {
            return Err(invalid("unknown WebSocket session"));
        }
        self.handlers.insert(session, Box::new(on_event));
        Ok(())
    }
    /// Sends one text message.
    /// # Errors
    /// Returns an error when the session is unknown or not open, or the message
    /// cannot be encoded in the current codec state.
    /// # Panics
    /// This function does not panic.
    pub fn send_text(
        &mut self,
        proactor: &mut Proactor,
        session: WebSocketSessionId,
        text: impl Into<String>,
    ) -> Result<()> {
        self.send_message(proactor, session, WebSocketMessage::Text(text.into()))
    }
    /// Sends one binary message.
    /// # Errors
    /// Returns an error when the session is unknown or not open, or the message
    /// cannot be encoded in the current codec state.
    /// # Panics
    /// This function does not panic.
    pub fn send_binary(
        &mut self,
        proactor: &mut Proactor,
        session: WebSocketSessionId,
        data: impl Into<Bytes>,
    ) -> Result<()> {
        self.send_message(proactor, session, WebSocketMessage::Binary(data.into()))
    }
    /// Sends one ping frame.
    /// # Errors
    /// Returns an error when the session is unknown or not open, or the frame
    /// cannot be encoded in the current codec state.
    /// # Panics
    /// This function does not panic.
    pub fn ping(
        &mut self,
        proactor: &mut Proactor,
        session: WebSocketSessionId,
        payload: impl Into<Bytes>,
    ) -> Result<()> {
        self.send_message(proactor, session, WebSocketMessage::Ping(payload.into()))
    }
    /// Sends one unsolicited pong frame.
    /// # Errors
    /// Returns an error when the session is unknown or not open, or the frame
    /// cannot be encoded in the current codec state.
    /// # Panics
    /// This function does not panic.
    pub fn pong(
        &mut self,
        proactor: &mut Proactor,
        session: WebSocketSessionId,
        payload: impl Into<Bytes>,
    ) -> Result<()> {
        self.send_message(proactor, session, WebSocketMessage::Pong(payload.into()))
    }
    /// Starts the close handshake and keeps receiving until the peer answers.
    ///
    /// Messages the peer sent before it saw the close are still delivered. The
    /// session then reports [`WebSocketEvent::Close`] with the peer's frame, or
    /// with `None` when the peer disconnects or stalls for five seconds.
    /// # Errors
    /// Returns an error when the session is unknown or the frame cannot be encoded.
    /// # Panics
    /// This function does not panic.
    pub fn close(
        &mut self,
        proactor: &mut Proactor,
        session: WebSocketSessionId,
        close: Option<WebSocketCloseFrame>,
    ) -> Result<()> {
        if !self.sessions.contains_key(&session) {
            return Err(invalid("unknown WebSocket session"));
        }
        self.request_close(session, close);
        self.pump(proactor)
    }
    /// Drains staged commands, DNS outcomes, completions, and expired timers.
    ///
    /// Returns the number of inbox commands, DNS outcomes, and completions
    /// handled during this turn.
    /// # Errors
    /// Returns a staging, submission, protocol, or resolver error. Sessions
    /// whose work could not be staged stay tracked and are retried next turn.
    /// # Panics
    /// This function does not panic.
    pub fn drive(&mut self, proactor: &mut Proactor) -> Result<usize> {
        self.drive_with(proactor, &mut crate::dispatch::RejectForeign)
    }
    /// Advances sessions while routing other subsystems through `peer`.
    /// # Errors
    /// Returns protocol, DNS, submission, or completion-routing errors.
    /// # Panics
    /// User callbacks may panic.
    pub fn drive_with<D: CompletionDispatcher<Kind> + ?Sized, Kind>(
        &mut self,
        proactor: &mut Proactor,
        peer: &mut D,
    ) -> Result<usize> {
        let mut processed = self.drain_inbox();
        processed += self.apply_dns();
        self.pump(proactor)?;
        self.dns.flush(proactor)?;
        let mut failure: Option<Error> = None;
        let harvested = proactor.tick(
            &mut |completion: Completion, submissions: &mut SubmissionContext<'_>| {
                if !crate::dispatch::CompletionRoute::accepts(
                    self,
                    completion.operation_id.subsystem_id(),
                ) {
                    return peer.dispatch(completion, submissions);
                }
                if let Err(error) = self.on_completion(completion, submissions)
                    && failure.is_none()
                {
                    failure = Some(error);
                }
                Ok(())
            },
        )?;
        processed += harvested;
        self.pump(proactor)?;
        self.dns.flush(proactor)?;
        proactor.submit()?;
        match failure {
            Some(error) => Err(error),
            None => Ok(processed),
        }
    }
    /// Reports whether the session completed its upgrade and is still writable.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn is_open(&self, session: WebSocketSessionId) -> bool {
        self.sessions
            .get(&session)
            .is_some_and(|owned| owned.state.phase() == SessionPhase::Open)
    }
    /// Returns the number of sessions still tracked by this client.
    /// # Panics
    /// This function does not panic.
    ///
    /// # Errors
    /// This function does not return errors.
    pub fn active_session_count(&self) -> usize {
        self.sessions.len()
    }
    fn send_message(
        &mut self,
        proactor: &mut Proactor,
        session: WebSocketSessionId,
        message: WebSocketMessage,
    ) -> Result<()> {
        let Some(mut owned) = self.sessions.remove(&session) else {
            return Err(invalid("unknown WebSocket session"));
        };
        let allowed = owned.state.phase() == SessionPhase::Open;
        let result = if allowed {
            owned.queue_message(message).map_err(Error::Proto)
        } else {
            Err(invalid("WebSocket session is not open"))
        };
        self.sessions.insert(session, owned);
        result?;
        self.pump(proactor)
    }
    /// Applies the staged commands this client owns.
    ///
    /// Sends and closes addressed to an unknown or retired session are dropped:
    /// the identifier is only valid while the session is tracked. Commands
    /// staged for other subsystems are discarded explicitly, because this loop
    /// owns none of those resources.
    fn drain_inbox(&mut self) -> usize {
        let mut applied = 0;
        while let Some(command) = self.inbox.pop() {
            applied += 1;
            match command {
                InboxCommand::WebSocketSend {
                    session_id,
                    message,
                } => self.queue_message(session_id, message),
                InboxCommand::WebSocketClose { session_id, close } => {
                    self.request_close(session_id, close)
                }
                InboxCommand::Submit(_)
                | InboxCommand::Cancel(_)
                | InboxCommand::SetTimer(_)
                | InboxCommand::DnsResolved(_)
                | InboxCommand::Respond(_) => {}
            }
        }
        applied
    }
    fn apply_staged(
        session: &mut Session,
        message: WebSocketMessage,
    ) -> std::result::Result<(), ProtoError> {
        if session.state.phase() == SessionPhase::Open {
            let closing = matches!(message, WebSocketMessage::Close(_));
            session.queue_message(message)?;
            if closing {
                session.state.set_phase(SessionPhase::CloseWait);
            }
        }
        Ok(())
    }

    fn drain_session(&mut self, session: &mut Session) {
        // Keep sibling commands out of later callbacks' scans in this read.
        while let Some(command) = self.inbox.pop() {
            let message = match command {
                InboxCommand::WebSocketSend {
                    session_id,
                    message,
                } if session_id == session.id => message,
                InboxCommand::WebSocketClose { session_id, close } if session_id == session.id => {
                    WebSocketMessage::Close(close)
                }
                other => {
                    self.retained.push(other);
                    continue;
                }
            };
            if let Err(error) = Self::apply_staged(session, message) {
                self.fail(session, Error::Proto(error));
                break;
            }
        }
    }

    fn queue_message(&mut self, session: WebSocketSessionId, message: WebSocketMessage) {
        let Some(mut owned) = self.sessions.remove(&session) else {
            return;
        };
        if let Err(error) = Self::apply_staged(&mut owned, message) {
            self.fail(&mut owned, Error::Proto(error));
        }
        self.sessions.insert(session, owned);
    }
    fn request_close(&mut self, session: WebSocketSessionId, close: Option<WebSocketCloseFrame>) {
        let Some(mut owned) = self.sessions.remove(&session) else {
            return;
        };
        // A repeated close request is idempotent: the handshake is already
        // running, and a request from inside the peer-close callback must not
        // abort the reply frame that is about to be queued.
        if !owned.state.phase().is_teardown() && !owned.state.phase().is_closing() {
            if owned.state.phase() == SessionPhase::Open {
                if let Err(error) = Self::apply_staged(&mut owned, WebSocketMessage::Close(close)) {
                    self.fail(&mut owned, Error::Proto(error));
                }
            } else {
                // Closing before the upgrade completes cancels the attempt.
                self.fail(&mut owned, Error::Cancelled);
            }
        }
        self.sessions.insert(session, owned);
    }
}

/// Reduces a host to the form shared by pinned entries and URLs.
fn normalized_host(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

impl CompletionDispatcher for WebSocketClient {
    fn dispatch(
        &mut self,
        completion: Completion,
        submissions: &mut SubmissionContext<'_>,
    ) -> liburing::Result<()> {
        if !crate::dispatch::CompletionRoute::accepts(self, completion.operation_id.subsystem_id())
        {
            return Err(liburing::UringError::InvalidSubsystemId(
                completion.operation_id.subsystem_id().raw(),
            ));
        }
        self.on_completion(completion, submissions)
            .map_err(|_| liburing::UringError::InvalidConfig("WebSocket completion failure"))
    }
}
impl crate::dispatch::CompletionRoute for WebSocketClient {
    fn accepts(&self, subsystem: SubsystemId) -> bool {
        subsystem == self.config.net_subsystem || subsystem == self.config.dns_subsystem
    }
}

#[cfg(test)]
mod tests {
    use super::{driver::decode_op, *};

    #[test]
    fn completion_payloads_round_trip_session_ids() {
        let subsystem = SubsystemId::new_unchecked(2);
        let largest = WebSocketSessionId::new((1_u64 << 52) - 1);
        let op = operation_id(subsystem, TAG_PING_TIMEOUT, largest);
        assert_eq!(op.subsystem_id(), subsystem);
        assert_eq!(decode_op(op.payload()), (TAG_PING_TIMEOUT, largest.raw()));

        let allocated = WebSocketSessionId::new(0x0000_00FF_FFFF_FFFF);
        let recv = operation_id(subsystem, TAG_RECV, allocated);
        assert_eq!(decode_op(recv.payload()).1, allocated.raw());
    }
}

#[cfg(test)]
#[path = "../tests/websocket_client/lifecycle.rs"]
mod lifecycle;

#[cfg(test)]
#[path = "../tests/websocket_client/peer_scenarios.rs"]
mod peer_scenarios;
