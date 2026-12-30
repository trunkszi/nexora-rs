//! Deadline ownership ends before the kernel releases the boxed timeout.
use super::*;

impl HttpClient {
    pub(super) fn on_timer(&mut self, token: u64, result: i32) {
        let Some(entry) = self.timers.remove(&token) else {
            return;
        };
        if self.deadlines.remove(&entry.kind).is_none()
            || self.shutting_down
            || result != -libc::ETIME
        {
            return;
        }
        match entry.kind {
            TimerKind::User(id) => {
                if let Some(callback) = entry.on_expire {
                    let mut ctx = self.inbox.context();
                    callback(&mut ctx, id);
                }
            }
            TimerKind::Request(id) => self.intents.push_back(Intent::Abort(id, Error::Timeout)),
            TimerKind::Connect(id) => {
                let establishing = self.conns.get(&id).is_some_and(|conn| {
                    matches!(conn.kind, ConnKind::Connecting | ConnKind::Handshaking)
                });
                if establishing {
                    self.intents
                        .push_back(Intent::FailConnection(id, Error::Timeout));
                }
            }
        }
    }

    pub(super) fn retire_timer(&mut self, kind: TimerKind) {
        if let Some(op) = self.deadlines.remove(&kind) {
            self.retired.push(op);
        }
    }

    pub(super) fn cancel_retired(
        &mut self,
        mut cancel: impl FnMut(liburing::OperationId) -> liburing::Result<bool>,
    ) -> liburing::Result<()> {
        while let Some(&op) = self.retired.last() {
            match cancel(op) {
                Ok(_) => {
                    self.retired.pop();
                }
                // Retry with the proactor after the completion batch releases its SQ slots.
                Err(liburing::UringError::SqRingFull) => break,
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }

    pub(super) fn arm_timer(
        &mut self,
        proactor: &mut Proactor,
        delay: Duration,
        kind: TimerKind,
        on_expire: Option<TimerCallback>,
    ) -> std::result::Result<(), (Error, Option<TimerCallback>)> {
        if self.shutting_down {
            return Err((Error::ConnectionClosed, on_expire));
        }
        let timeout = match Timeout::new(delay) {
            Ok(timeout) => Box::new(timeout),
            Err(error) => return Err((Error::Uring(error), on_expire)),
        };
        let token = next_token();
        let id = match operation_id(self.config.net_subsystem, token) {
            Ok(id) => id,
            Err(error) => return Err((error, on_expire)),
        };
        // SAFETY: The boxed timespec is retained in `self.timers` until its final
        // timeout CQE, and boxing keeps its address stable while the map moves.
        if let Err(error) = proactor.prepare_sqe_with(id, |sqe| unsafe { timeout.prepare(sqe) }) {
            return Err((Error::Uring(error), on_expire));
        }
        self.deadlines.insert(kind, id);
        self.ops.insert(token, OpKind::Timer(token));
        self.timers.insert(
            token,
            TimerEntry {
                kind,
                _timeout: timeout,
                on_expire,
            },
        );
        Ok(())
    }
}
