//! Session protocol state and retained descriptor, buffer, and TLS ownership.

use uarch::prelude::*;

use super::*;
mod word;
use word::WsSessionWord;

/// Shared guards for session establishment, delivery and terminal drain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SessionSuperstate {
    Connecting,
    Open,
    Closing,
    Closed,
}

/// Close notification and cancellation are substates, so a callback cannot
/// reopen application delivery while a close reply still owns wire bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum SessionPhase {
    Resolving,
    Connecting,
    Handshaking,
    Upgrading,
    Open,
    /// The local close is queued or sent; peer frames are still decoded.
    CloseWait,
    /// Only bytes already queued remain before teardown.
    CloseFlush,
    CloseNotified,
    Teardown,
    TeardownNotified,
    Closed,
}
impl SessionPhase {
    #[uarch::hot_inline]
    pub(super) const fn superstate(self) -> SessionSuperstate {
        match self {
            Self::Resolving | Self::Connecting | Self::Handshaking | Self::Upgrading => {
                SessionSuperstate::Connecting
            }
            Self::Open => SessionSuperstate::Open,
            Self::Closed => SessionSuperstate::Closed,
            Self::CloseWait
            | Self::CloseFlush
            | Self::CloseNotified
            | Self::Teardown
            | Self::TeardownNotified => SessionSuperstate::Closing,
        }
    }
    #[uarch::hot_inline]
    pub(super) const fn is_closing(self) -> bool {
        matches!(
            self.superstate(),
            SessionSuperstate::Closing | SessionSuperstate::Closed
        )
    }
    /// Reports whether peer frames are still decoded and delivered.
    #[uarch::hot_inline]
    pub(super) const fn is_receiving(self) -> bool {
        matches!(self, Self::Open | Self::CloseWait)
    }
    #[uarch::hot_inline]
    pub(super) const fn is_teardown(self) -> bool {
        matches!(self, Self::Teardown | Self::TeardownNotified | Self::Closed)
    }
    pub(super) fn begin_teardown(&mut self) {
        *self = if matches!(self, Self::CloseNotified | Self::TeardownNotified) {
            Self::TeardownNotified
        } else {
            Self::Teardown
        };
    }
    pub(super) fn notify_close(&mut self) -> bool {
        if matches!(
            self,
            Self::CloseNotified | Self::TeardownNotified | Self::Closed
        ) {
            return false;
        }
        *self = if self.is_teardown() {
            Self::TeardownNotified
        } else {
            Self::CloseNotified
        };
        true
    }
}

/// One completed family query: lookup ticket, addresses, failure text.
pub(super) type DnsOutcome = (u64, Vec<SocketAddr>, Option<String>);

/// Owned state of one connection attempt or established WebSocket.
pub(super) struct Session {
    pub(super) id: WebSocketSessionId,
    pub(super) uri: Uri,
    pub(super) state: WsSessionWord,
    pub(super) fd: RawFd,
    pub(super) peer: Option<Box<PeerAddr>>,
    pub(super) tls: Option<TlsSession>,
    pub(super) websocket: WebSocketCodec,
    pub(super) key: String,
    pub(super) extra: Headers,
    pub(super) plain: BytesMut,
    pub(super) rx: Box<[u8]>,
    pub(super) wire: BytesMut,
    pub(super) deferred: BytesMut,
    /// Plaintext waiting for room in the bounded TLS and wire buffers.
    pub(super) backlog: BytesMut,
    /// Whether output up to the local close was sent since the last deadline.
    pub(super) sent_since_timer: bool,
    /// Bytes of `backlog` up to and including the local close frame.
    close_plain: usize,
    /// Queued wire bytes up to and including the local close frame. Provisional
    /// while `close_plain` is nonzero.
    close_wire: usize,
    pub(super) send_op: Option<OperationId>,
    pub(super) recv_op: Option<OperationId>,
    pub(super) connect_op: Option<OperationId>,
    pub(super) close_op: Option<OperationId>,
    pub(super) cancels: Vec<OperationId>,
    pub(super) timer: Option<Timeout>,
    pub(super) timer_op: Option<OperationId>,
    pub(super) inflight: usize,
    pub(super) lookup: Option<u64>,
    pub(super) dns_reason: Option<String>,
    /// Addresses not yet tried, in connection order.
    pub(super) addrs: VecDeque<SocketAddr>,
    /// Failure to report if the remaining lookup supplies no address.
    pub(super) connect_error: Option<Error>,
    pub(super) on_open: Option<OpenCallback>,
}
impl Session {
    pub(super) fn new(
        id: WebSocketSessionId,
        uri: Uri,
        config: &WebSocketClientConfig,
        extra: Headers,
        key: String,
        on_open: OpenCallback,
    ) -> Self {
        let websocket = WebSocketCodec::new(
            WebSocketRole::Client,
            WebSocketConfig {
                max_frame_size: config.max_frame_size,
                max_message_size: config.max_message_size,
            },
        );
        Self {
            id,
            uri,
            state: WsSessionWord::default(),
            fd: -1,
            peer: None,
            tls: None,
            websocket,
            key,
            extra,
            plain: BytesMut::with_capacity(4096),
            rx: vec![0_u8; RX_BUFFER_SIZE].into_boxed_slice(),
            wire: BytesMut::with_capacity(4096),
            deferred: BytesMut::with_capacity(1024),
            backlog: BytesMut::with_capacity(0),
            sent_since_timer: false,
            close_plain: 0,
            close_wire: 0,
            send_op: None,
            recv_op: None,
            connect_op: None,
            close_op: None,
            cancels: Vec::new(),
            timer: None,
            timer_op: None,
            inflight: 0,
            lookup: None,
            dns_reason: None,
            addrs: VecDeque::new(),
            connect_error: None,
            on_open: Some(on_open),
        }
    }
    pub(super) fn queue_message(
        &mut self,
        message: WebSocketMessage,
    ) -> std::result::Result<(), ProtoError> {
        let mut bytes = BytesMut::with_capacity(64);
        self.websocket.encode_message(&message, &mut bytes)?;
        self.queue_app(&bytes)?;
        if matches!(message, WebSocketMessage::Close(_)) {
            self.close_plain = self.backlog.len();
            self.close_wire = self.wire.len() + self.deferred.len();
        }
        Ok(())
    }
    /// Releases `sent` wire bytes. Only output owed up to the local close counts
    /// as progress; replies queued behind it must not extend the deadline.
    pub(super) fn release_sent(&mut self, sent: usize) {
        self.wire.advance(sent);
        if self.wire.is_empty() && !self.deferred.is_empty() {
            let deferred = std::mem::take(&mut self.deferred);
            self.wire.extend_from_slice(&deferred);
        }
        self.sent_since_timer |= self.close_plain > 0 || self.close_wire > 0;
        self.close_wire = self.close_wire.saturating_sub(sent);
    }
    /// Queues application bytes, encrypting as much as the wire can hold now.
    pub(super) fn queue_app(&mut self, bytes: &[u8]) -> std::result::Result<(), ProtoError> {
        if self.tls.is_none() {
            let in_flight = self.send_op.is_some();
            push_wire(&mut self.wire, &mut self.deferred, in_flight, bytes);
            return Ok(());
        }
        // Bytes may not overtake plaintext that is already waiting.
        let accepted = if self.backlog.is_empty() {
            self.encrypt(bytes)?
        } else {
            0
        };
        self.backlog.extend_from_slice(&bytes[accepted..]);
        Ok(())
    }
    /// Encrypts waiting plaintext into the room released by a completed send.
    pub(super) fn flush_backlog(&mut self) -> std::result::Result<(), ProtoError> {
        if self.backlog.is_empty() {
            return Ok(());
        }
        let mut backlog = std::mem::take(&mut self.backlog);
        // Stopping at the close frame keeps its end on a known wire offset.
        let limit = match self.close_plain {
            0 => backlog.len(),
            owed => owed,
        };
        let accepted = self.encrypt(&backlog[..limit])?;
        backlog.advance(accepted);
        self.backlog = backlog;
        if self.close_plain > 0 {
            self.close_plain -= accepted;
            self.close_wire = self.wire.len() + self.deferred.len();
        }
        Ok(())
    }
    pub(super) fn has_outbound(&self) -> bool {
        self.send_op.is_some()
            || !(self.wire.is_empty() && self.deferred.is_empty() && self.backlog.is_empty())
    }
    /// Encrypts a prefix of `bytes` and returns its length.
    fn encrypt(&mut self, bytes: &[u8]) -> std::result::Result<usize, ProtoError> {
        let in_flight = self.send_op.is_some();
        let Some(tls) = self.tls.as_mut() else {
            return Ok(0);
        };
        let mut accepted = 0;
        while accepted < bytes.len() && self.wire.len() + self.deferred.len() < WIRE_HIGH_WATER {
            let count = tls.write_plaintext(&bytes[accepted..])?;
            drain_tls(tls, &mut self.wire, &mut self.deferred, in_flight)?;
            if count == 0 {
                break;
            }
            accepted += count;
        }
        Ok(accepted)
    }
}

impl Drop for Session {
    fn drop(&mut self) {
        if self.inflight == 0 {
            if self.close_op.is_none() {
                close_raw(self.fd);
            }
            return;
        }
        // A staged or submitted operation keeps the raw pointers and descriptor
        // it was prepared with until its final CQE, and `Drop` has no proactor to
        // cancel it. Freeing those operands would be a use-after-free, and
        // closing the descriptor would let a later submission target a recycled
        // file, so exactly the referenced allocations are leaked.
        std::mem::forget(std::mem::replace(&mut self.rx, Box::new([])));
        std::mem::forget(std::mem::take(&mut self.wire));
        std::mem::forget(self.peer.take());
        std::mem::forget(self.timer.take());
    }
}
