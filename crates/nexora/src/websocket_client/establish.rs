//! Address resolution and connection attempts across every resolved address.

use super::*;

impl WebSocketClient {
    /// Queries both address families for one session.
    pub(super) fn start_dns(
        &mut self,
        proactor: &mut Proactor,
        session: &mut Session,
        host: &str,
        port: u16,
    ) -> Result<()> {
        let lookup = self.next_lookup;
        self.next_lookup = self.next_lookup.wrapping_add(1);
        self.dns_waiters.insert(lookup, session.id);
        session.lookup = Some(lookup);
        session.state.set_dns_left(2);
        let mut handles = Vec::with_capacity(2);
        for record_type in [DnsRecordType::A, DnsRecordType::AAAA] {
            let outcomes = Rc::clone(&self.dns_outcomes);
            let submitted = self
                .dns
                .submit_query(host, record_type, move |_ctx, outcome| {
                    let mut addrs = Vec::new();
                    if let Some(record) = outcome.record.as_ref() {
                        addrs.extend(
                            record
                                .records::<ARecord>(DnsSection::Answer)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|a| SocketAddr::new(IpAddr::V4(a.address), port)),
                        );
                        addrs.extend(
                            record
                                .records::<AaaaRecord>(DnsSection::Answer)
                                .unwrap_or_default()
                                .into_iter()
                                .map(|a| SocketAddr::new(IpAddr::V6(a.address), port)),
                        );
                    }
                    let error = if outcome.status.is_success() {
                        None
                    } else {
                        Some(format!("{:?}", outcome.status))
                    };
                    if let Ok(mut queue) = outcomes.try_borrow_mut() {
                        queue.push_back((lookup, addrs, error));
                    }
                });
            match submitted {
                Ok(handle) => handles.push(handle),
                Err(error) => {
                    for handle in &handles {
                        drop(self.dns.cancel_query(*handle));
                    }
                    self.dns_waiters.remove(&lookup);
                    return Err(Error::Dns(error));
                }
            }
        }
        if let Err(error) = self.dns.flush(proactor) {
            // The queries are already submitted; leaving them unflushed would
            // keep the waiter alive after `connect` reports the failure.
            for handle in &handles {
                drop(self.dns.cancel_query(*handle));
            }
            self.dns_waiters.remove(&lookup);
            return Err(Error::Dns(error));
        }
        Ok(())
    }

    /// Stages a connect to the next usable address, with its own deadline.
    ///
    /// The address stays queued when the ring refuses the operation, so the
    /// same attempt can be staged again.
    pub(super) fn stage_connect(
        &mut self,
        session: &mut Session,
        proactor: &mut Proactor,
    ) -> Result<()> {
        let mut failure = None;
        let (fd, addr) = loop {
            let Some(&addr) = session.addrs.front() else {
                return Err(failure.unwrap_or_else(|| invalid("no address is left to connect")));
            };
            match open_socket(&addr) {
                Ok(fd) => break (fd, addr),
                Err(error) => {
                    failure = Some(error);
                    session.addrs.pop_front();
                }
            }
        };
        let peer = Box::new(PeerAddr::new(addr));
        let (ptr, len) = peer.raw();
        let op = operation_id(self.config.net_subsystem, TAG_CONNECT, session.id);
        if let Err(error) = proactor.prepare_sqe_with(op, |sqe| {
            // SAFETY: `peer` is boxed in the session and neither moved nor
            // dropped until this connect's final CQE, so the kernel reads an
            // initialized `sockaddr`; the descriptor stays open until that CQE
            // has been observed.
            unsafe { net::prep_connect(sqe, fd, ptr, len) }
        }) {
            close_raw(fd);
            return Err(Error::from(error));
        }
        session.addrs.pop_front();
        session.fd = fd;
        session.peer = Some(peer);
        session.connect_op = Some(op);
        session.inflight += 1;
        session.state.set_phase(SessionPhase::Connecting);
        // A missing deadline must not lose the staged connect, so failure to
        // arm the timer only leaves the attempt without a connect timeout.
        let _armed = self.stage_timer(
            session,
            proactor,
            TAG_CONNECT_TIMEOUT,
            self.config.connect_timeout,
        );
        Ok(())
    }

    /// Moves a session whose connect completed with `error` to its next address.
    ///
    /// The attempt fails only when no address is left and no lookup can still
    /// supply one.
    pub(super) fn retry_connect(&mut self, session: &mut Session, error: Error) {
        if session.addrs.is_empty() && session.lookup.is_none() {
            return self.fail(session, error);
        }
        close_raw(std::mem::replace(&mut session.fd, -1));
        if session.addrs.is_empty() {
            session.connect_error = Some(error);
            session.state.set_phase(SessionPhase::Resolving);
        }
    }

    /// Applies completed family lookups to their sessions.
    ///
    /// Addresses from both families accumulate, so the slower answer can still
    /// rescue an attempt whose first addresses are unreachable.
    pub(super) fn apply_dns(&mut self) -> usize {
        let mut applied = 0;
        loop {
            let popped = self
                .dns_outcomes
                .try_borrow_mut()
                .ok()
                .and_then(|mut queue| queue.pop_front());
            let Some((lookup, addrs, error)) = popped else {
                break;
            };
            applied += 1;
            let Some(id) = self.dns_waiters.get(&lookup).copied() else {
                continue;
            };
            let Some(mut owned) = self.sessions.remove(&id) else {
                self.dns_waiters.remove(&lookup);
                continue;
            };
            if owned.lookup == Some(lookup) {
                self.apply_family(&mut owned, lookup, addrs, error);
            } else {
                self.dns_waiters.remove(&lookup);
            }
            self.sessions.insert(id, owned);
        }
        applied
    }

    /// Records one family's answer and settles the lookup after the last one.
    fn apply_family(
        &mut self,
        session: &mut Session,
        lookup: u64,
        addrs: Vec<SocketAddr>,
        error: Option<String>,
    ) {
        let left = session.state.dns_left().saturating_sub(1);
        session.state.set_dns_left(left);
        session.dns_reason = session.dns_reason.take().or(error);
        if left == 0 {
            session.lookup = None;
            self.dns_waiters.remove(&lookup);
        }
        let phase = session.state.phase();
        if matches!(phase, SessionPhase::Resolving | SessionPhase::Connecting) {
            session.addrs.extend(addrs);
        }
        if phase != SessionPhase::Resolving {
            return;
        }
        if !session.addrs.is_empty() {
            // The pump stages the connect once earlier operands are retired.
            session.state.set_phase(SessionPhase::Connecting);
        } else if left == 0 {
            let error = session.connect_error.take().unwrap_or_else(|| {
                let reason = session.dns_reason.take();
                Error::DnsResolutionFailed {
                    host: session.uri.host().to_owned(),
                    reason: reason.unwrap_or_else(|| String::from("no records")),
                }
            });
            self.fail(session, error);
        }
    }
}
