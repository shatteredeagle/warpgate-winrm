//! Deterministic mock GSS context for tests (also used by the fixture generator).
//!
//! `seal`: token = `MOCKTOK!` + sequence number (u64 LE), ciphertext = each
//! byte XOR `0x5a`. `unseal` checks the token and the expected sequence number.
//! The `tests/fixtures/gen_fixtures.py` script implements the same function
//! so the reference implementations produce byte-identical bodies.

use crate::seal::SealContext;

const MAGIC: &[u8; 8] = b"MOCKTOK!";
const XOR: u8 = 0x5a;

/// Mock context with independent send/receive sequence numbers.
#[derive(Debug, Default, Clone)]
pub struct MockSealContext {
    send_seq: u64,
    recv_seq: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum MockError {
    #[error("bad mock token")]
    BadToken,
    #[error("sequence mismatch: expected {expected}, got {got}")]
    Sequence { expected: u64, got: u64 },
}

impl MockSealContext {
    pub fn new() -> Self {
        Self::default()
    }
}

fn xor(data: &[u8]) -> Vec<u8> {
    data.iter().map(|b| b ^ XOR).collect()
}

impl SealContext for MockSealContext {
    type Error = MockError;

    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), MockError> {
        let mut token = MAGIC.to_vec();
        token.extend_from_slice(&self.send_seq.to_le_bytes());
        self.send_seq += 1;
        Ok((token, xor(plaintext)))
    }

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, MockError> {
        let seq = token
            .strip_prefix(MAGIC.as_slice())
            .and_then(|s| <[u8; 8]>::try_from(s).ok())
            .map(u64::from_le_bytes)
            .ok_or(MockError::BadToken)?;
        if seq != self.recv_seq {
            return Err(MockError::Sequence {
                expected: self.recv_seq,
                got: seq,
            });
        }
        self.recv_seq += 1;
        Ok(xor(ciphertext))
    }
}
