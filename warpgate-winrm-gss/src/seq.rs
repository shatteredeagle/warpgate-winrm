//! Sequence numbers of RFC 4121 wrap tokens.
//!
//! sspi's Kerberos `decrypt_message` verifies a wrap token's checksum and its
//! header but does not compare its SND_SEQ with anything, so a sealed message
//! that was seen once can be replayed on its connection, or an older one
//! presented after a newer one. The header (SND_SEQ included) is protected by
//! the checksum, so the number can be trusted once the token has been opened;
//! this guard then insists that numbers only ever grow in one direction.

use crate::error::GssError;

const WRAP_TOKEN_ID: [u8; 2] = [0x05, 0x04];
const WRAP_HEADER_LEN: usize = 16;
const FLAG_SENT_BY_ACCEPTOR: u8 = 0x01;
const FLAG_SEALED: u8 = 0x02;

/// What a wrap token's 16-byte header says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct WrapHeader {
    pub sent_by_acceptor: bool,
    /// Confidentiality was applied (the message is encrypted, not just signed).
    pub sealed: bool,
    pub sequence: u64,
}

impl WrapHeader {
    /// `None` when `token` does not start with an RFC 4121 wrap token header
    /// (an NTLM signature, for one).
    pub fn parse(token: &[u8]) -> Option<Self> {
        let header = token.get(..WRAP_HEADER_LEN)?;
        if header.get(..2)? != WRAP_TOKEN_ID || *header.get(3)? != 0xff {
            return None;
        }
        let flags = *header.get(2)?;
        let sequence = u64::from_be_bytes(header.get(8..16)?.try_into().ok()?);
        Some(Self {
            sent_by_acceptor: flags & FLAG_SENT_BY_ACCEPTOR != 0,
            sealed: flags & FLAG_SEALED != 0,
            sequence,
        })
    }
}

/// Numbers received in one direction of a context: strictly increasing. The
/// first number received sets the start (the peer's initial number is not
/// visible through sspi); gaps are allowed, going back or repeating is not.
#[derive(Clone, Debug, Default)]
pub struct SequenceGuard {
    last: Option<u64>,
}

impl SequenceGuard {
    pub const fn new() -> Self {
        Self { last: None }
    }

    /// Records `sequence`; an error when it is not above everything seen
    /// before (a replay or a reordered message).
    pub fn accept(&mut self, sequence: u64) -> Result<(), GssError> {
        if self.last.is_some_and(|last| sequence <= last) {
            return Err(GssError::Sequence);
        }
        self.last = Some(sequence);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(flags: u8, sequence: u64) -> Vec<u8> {
        let mut token = vec![0x05, 0x04, flags, 0xff, 0, 0, 0, 0];
        token.extend_from_slice(&sequence.to_be_bytes());
        token
    }

    #[test]
    fn parses_headers() {
        let parsed = WrapHeader::parse(&header(0x02, 7)).unwrap();
        assert!(parsed.sealed && !parsed.sent_by_acceptor);
        assert_eq!(parsed.sequence, 7);
        let parsed = WrapHeader::parse(&header(0x01, u64::MAX)).unwrap();
        assert!(!parsed.sealed && parsed.sent_by_acceptor);
        assert_eq!(parsed.sequence, u64::MAX);
    }

    #[test]
    fn other_tokens_are_not_wrap_tokens() {
        assert!(WrapHeader::parse(&[]).is_none());
        assert!(WrapHeader::parse(&[0x05, 0x04, 0x02, 0xff]).is_none());
        // NTLM signature: version 1, then checksum and sequence
        assert!(WrapHeader::parse(&[1, 0, 0, 0, 9, 9, 9, 9, 9, 9, 9, 9, 0, 0, 0, 0]).is_none());
        let mut bad_filler = header(0x02, 1);
        bad_filler[3] = 0;
        assert!(WrapHeader::parse(&bad_filler).is_none());
    }

    #[test]
    fn numbers_only_grow() {
        let mut guard = SequenceGuard::new();
        assert!(guard.accept(10).is_ok());
        assert!(guard.accept(10).is_err(), "replay");
        assert!(guard.accept(12).is_ok(), "a gap is not a replay");
        assert!(guard.accept(11).is_err(), "reordering");
        assert!(guard.accept(13).is_ok());
    }

    #[test]
    fn the_first_number_sets_the_start() {
        let mut guard = SequenceGuard::new();
        assert!(guard.accept(500).is_ok());
        assert!(guard.accept(500).is_err());
        assert!(guard.accept(499).is_err());
    }
}
