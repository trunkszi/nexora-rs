//! Bounded history of closed streams.

use std::collections::VecDeque;

/// Closed streams remembered per connection, four times the default stream limit.
const CAPACITY: usize = 512;

/// The event that closed a stream decides how later frames on it are treated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ClosedBy {
    /// This endpoint sent RST_STREAM, so frames may still be in flight.
    LocalReset,
    /// The peer sent RST_STREAM and must not send anything else.
    PeerReset,
    /// Both directions finished with END_STREAM.
    EndStream,
}

/// Ring of recently closed streams. Older identifiers stay covered by the
/// connection's highest peer stream identifier, which needs no storage.
pub(super) struct ClosedStreams {
    ring: VecDeque<(u32, ClosedBy)>,
}

impl ClosedStreams {
    pub(super) fn new() -> Self {
        Self {
            ring: VecDeque::new(),
        }
    }

    /// The caller records each stream once, when it leaves the active set.
    pub(super) fn record(&mut self, id: u32, by: ClosedBy) {
        if self.ring.len() == CAPACITY {
            self.ring.pop_front();
        }
        self.ring.push_back((id, by));
    }

    pub(super) fn cause(&self, id: u32) -> Option<ClosedBy> {
        self.ring
            .iter()
            .rev()
            .find(|(closed, _)| *closed == id)
            .map(|(_, by)| *by)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oldest_entry_leaves_at_capacity() {
        let mut closed = ClosedStreams::new();
        for index in 0..CAPACITY as u32 {
            closed.record(index * 4 + 1, ClosedBy::EndStream);
        }
        assert_eq!(closed.cause(1), Some(ClosedBy::EndStream));
        closed.record(3, ClosedBy::PeerReset);
        assert_eq!(closed.ring.len(), CAPACITY);
        assert_eq!(closed.cause(1), None);
        assert_eq!(closed.cause(5), Some(ClosedBy::EndStream));
        assert_eq!(closed.cause(3), Some(ClosedBy::PeerReset));
    }
}
