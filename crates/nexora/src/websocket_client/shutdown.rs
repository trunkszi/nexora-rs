//! Explicit retirement of the client's sessions, timers, and DNS operations.

use std::time::Instant;

use liburing::UringError;

use super::*;

/// Total time allowed for every operation to deliver its final completion.
const SHUTDOWN_BUDGET: Duration = Duration::from_secs(5);
/// Part of the budget in which queued bytes may still reach a slow peer.
const FLUSH_BUDGET: Duration = Duration::from_secs(1);

impl WebSocketClient {
    /// Closes every session and drives its operations to final completion.
    ///
    /// Call this on the owning thread before dropping the client, while its
    /// proactor remains usable. Open sessions send a going-away close without
    /// waiting for the reply; pending attempts report [`Error::Cancelled`].
    /// Repeated calls are harmless, and new connections are rejected once
    /// shutdown begins.
    ///
    /// # Errors
    /// This method does not return errors.
    ///
    /// # Panics
    /// Panics if the proactor cannot submit or dispatch teardown operations.
    /// Pending buffers remain retained on failure. User callbacks may panic.
    pub fn shutdown(&mut self, proactor: &mut Proactor) {
        if let Err(error) = self.shutdown_with(proactor, &mut crate::dispatch::RejectForeign) {
            panic!("WebSocket client shutdown failed: {error}");
        }
    }

    /// Retires sessions and DNS while routing peer completions on the same ring.
    ///
    /// The ring remains open. On failure the caller retains both ring and client
    /// and can retry; pending buffers must remain alive until final completion.
    /// # Errors
    /// Returns dispatch or submission failures, or expiry of the five-second
    /// budget.
    /// # Panics
    /// User callbacks may panic.
    pub fn shutdown_with<D: CompletionDispatcher<Kind> + ?Sized, Kind>(
        &mut self,
        proactor: &mut Proactor,
        peer: &mut D,
    ) -> Result<()> {
        let started = Instant::now();
        self.shutting_down = true;
        self.dns.begin_shutdown(proactor)?;
        self.for_each_session(Self::begin_session_shutdown);
        let mut flushing = true;
        loop {
            let elapsed = started.elapsed();
            if elapsed >= SHUTDOWN_BUDGET {
                return Err(Error::Uring(UringError::Wait(libc::ETIMEDOUT)));
            }
            if flushing && elapsed >= FLUSH_BUDGET {
                flushing = false;
                self.for_each_session(|_, session| {
                    if !session.state.phase().is_teardown() {
                        session.state.begin_teardown();
                    }
                });
            }
            match self.drive_with(proactor, peer) {
                Ok(_) => {}
                Err(Error::Uring(UringError::SqRingFull)) => {
                    proactor.submit()?;
                    continue;
                }
                Err(error) => return Err(error),
            }
            if self.sessions.is_empty() && self.inbox.is_empty() && !self.dns.has_pending_io() {
                self.handlers.clear();
                return Ok(());
            }
        }
    }

    fn begin_session_shutdown(&mut self, session: &mut Session) {
        match session.state.phase() {
            SessionPhase::Open => {
                let close = WebSocketCloseFrame {
                    code: WebSocketCloseCode::GoingAway,
                    reason: String::new(),
                };
                match session.queue_message(WebSocketMessage::Close(Some(close))) {
                    Ok(()) => {
                        session.state.set_phase(SessionPhase::CloseFlush);
                        self.emit(session, WebSocketEvent::Close(None));
                    }
                    Err(error) => self.fail(session, Error::Proto(error)),
                }
            }
            SessionPhase::CloseWait => {
                session.state.set_phase(SessionPhase::CloseFlush);
                self.emit(session, WebSocketEvent::Close(None));
            }
            // These already hold their last outbound bytes or are being retired.
            phase if phase.is_closing() => {}
            _ => self.fail(session, Error::Cancelled),
        }
    }

    fn for_each_session(&mut self, mut apply: impl FnMut(&mut Self, &mut Session)) {
        let mut sessions = std::mem::take(&mut self.sessions);
        for session in sessions.values_mut() {
            apply(self, session);
        }
        self.sessions = sessions;
    }
}
