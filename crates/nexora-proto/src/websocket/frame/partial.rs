//! UTF-8 validation of a text frame whose payload is still arriving.

use super::{Result, WebSocketCodec, validate_utf8};

/// Payload octets unmasked per step, sized to stay in the first-level cache.
const STEP: usize = 1024;

/// Validation progress through the incomplete frame at the front of the input.
///
/// Remembering the validated length keeps repeated calls linear in the payload.
pub(super) struct PartialText {
    validated: usize,
    tail: [u8; 4],
    tail_len: usize,
}

impl PartialText {
    /// Starts after the code-point prefix left by the preceding fragment.
    pub(super) fn new(tail: [u8; 4], tail_len: usize) -> Self {
        Self {
            validated: 0,
            tail,
            tail_len,
        }
    }

    /// Validates octets of `payload` that earlier calls have not seen.
    pub(super) fn advance(&mut self, payload: &[u8], mask: Option<[u8; 4]>) -> Result<()> {
        let mut plain = [0; STEP];
        while self.validated < payload.len() {
            let end = payload.len().min(self.validated + STEP);
            let step = &mut plain[..end - self.validated];
            step.copy_from_slice(&payload[self.validated..end]);
            if let Some(mut mask) = mask {
                mask.rotate_left(self.validated & 3);
                WebSocketCodec::apply_mask(step, mask);
            }
            (self.tail, self.tail_len) = validate_utf8(&self.tail[..self.tail_len], step, false)?;
            self.validated = end;
        }
        Ok(())
    }
}
