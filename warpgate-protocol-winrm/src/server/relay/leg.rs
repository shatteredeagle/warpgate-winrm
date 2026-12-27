//! The leg to the client: what an audited answer looks like on the wire. A
//! client that logged in over TLS gets the held chunks as they are; a client
//! with message encryption gets one sealed document for the whole answer, and one
//! of its own for each Keepalive.

#[cfg(any(test, feature = "fuzzing"))]
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use http::HeaderValue;
#[cfg(any(test, feature = "fuzzing"))]
use warpgate_winrm_seal::{Protocol, SealContext, content_type_header, seal_body};

/// A sealed document could not be made. The sequence numbers of the context
/// may have moved, so the connection must end.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the answer could not be sealed: {0}")]
pub struct SealFailure(pub String);

/// Seals one document with the security context of the client's connection.
/// Sealing advances the context's sequence numbers, so every document is sealed
/// once, in the order in which it is sent.
pub trait DocumentSealer: Send {
    /// The body of the sealed document, ready to send.
    fn seal_document(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealFailure>;

    /// The `Content-Type` of what `seal_document` makes.
    fn content_type(&self) -> String;
}

/// A [`DocumentSealer`] over a context that implements the seal crate's trait: what the
/// tests seal with.
#[cfg(any(test, feature = "fuzzing"))]
pub struct ContextSealer<C> {
    context: Arc<Mutex<C>>,
    protocol: Protocol,
}

#[cfg(any(test, feature = "fuzzing"))]
impl<C> ContextSealer<C> {
    pub const fn new(context: Arc<Mutex<C>>, protocol: Protocol) -> Self {
        Self { context, protocol }
    }
}

#[cfg(any(test, feature = "fuzzing"))]
impl<C> DocumentSealer for ContextSealer<C>
where
    C: SealContext + Send,
    C::Error: std::fmt::Display,
{
    fn seal_document(&mut self, plaintext: &[u8]) -> Result<Vec<u8>, SealFailure> {
        let mut context = self
            .context
            .lock()
            .map_err(|_| SealFailure("the security context is unusable".into()))?;
        seal_body(&mut *context, self.protocol, plaintext)
            .map(|(_, body)| body)
            .map_err(|error| SealFailure(error.to_string()))
    }

    fn content_type(&self) -> String {
        content_type_header(self.protocol, false)
    }
}

/// How the answer reaches the client.
pub trait ClientLeg: Send {
    /// The frames that carry the held `chunks`. Plain: the chunks as they are.
    /// Sealed: one sealed document for the whole message, none for an empty
    /// answer (sealing nothing would advance one side's sequence numbers only).
    fn release(&mut self, chunks: Vec<Bytes>) -> Result<Vec<Bytes>, SealFailure>;

    /// One complete Keepalive document of the target in this leg's wire form
    /// (plain: the document; sealed: one sealed document).
    fn keepalive(&mut self, document: Bytes) -> Result<Vec<Bytes>, SealFailure>;

    /// The `Content-Type` of the answer's head, when the leg decides it.
    fn content_type(&self) -> Option<HeaderValue>;
}

/// The client logged in over TLS: nothing is sealed.
#[derive(Debug, Default, Clone, Copy)]
pub struct PlainLeg;

impl ClientLeg for PlainLeg {
    fn release(&mut self, chunks: Vec<Bytes>) -> Result<Vec<Bytes>, SealFailure> {
        Ok(chunks)
    }

    fn keepalive(&mut self, document: Bytes) -> Result<Vec<Bytes>, SealFailure> {
        Ok(vec![document])
    }

    fn content_type(&self) -> Option<HeaderValue> {
        None
    }
}

/// The client logged in with Negotiate or Kerberos and every message is sealed.
pub struct SealedLeg<S> {
    sealer: S,
}

impl<S> SealedLeg<S> {
    pub const fn new(sealer: S) -> Self {
        Self { sealer }
    }
}

impl<S: DocumentSealer> ClientLeg for SealedLeg<S> {
    fn release(&mut self, chunks: Vec<Bytes>) -> Result<Vec<Bytes>, SealFailure> {
        let total: usize = chunks.iter().map(Bytes::len).sum();
        if total == 0 {
            return Ok(Vec::new());
        }
        // The sealing API takes one slice: the chunks are joined, and dropped
        // before the sealed copy is made, so that a held answer is never in
        // memory three times
        let plaintext = match <[Bytes; 1]>::try_from(chunks) {
            Ok([only]) => only,
            Err(chunks) => {
                let mut joined = Vec::with_capacity(total);
                for chunk in &chunks {
                    joined.extend_from_slice(chunk);
                }
                drop(chunks);
                Bytes::from(joined)
            }
        };
        let sealed = self.sealer.seal_document(&plaintext)?;
        Ok(vec![Bytes::from(sealed)])
    }

    fn keepalive(&mut self, document: Bytes) -> Result<Vec<Bytes>, SealFailure> {
        let sealed = self.sealer.seal_document(&document)?;
        Ok(vec![Bytes::from(sealed)])
    }

    fn content_type(&self) -> Option<HeaderValue> {
        HeaderValue::from_str(&self.sealer.content_type()).ok()
    }
}

#[cfg(test)]
mod tests {
    use warpgate_winrm_seal::mock::MockSealContext;
    use warpgate_winrm_seal::unseal_body;

    use super::*;

    fn leg() -> (SealedLeg<ContextSealer<MockSealContext>>, MockSealContext) {
        let context = Arc::new(Mutex::new(MockSealContext::new()));
        (
            SealedLeg::new(ContextSealer::new(context, Protocol::Spnego)),
            MockSealContext::new(),
        )
    }

    #[test]
    fn the_plain_leg_passes_chunks_and_keepalives_through() {
        let mut leg = PlainLeg;
        let chunks = vec![Bytes::from_static(b"ab"), Bytes::from_static(b"cd")];
        assert_eq!(leg.release(chunks.clone()).unwrap(), chunks);
        assert_eq!(
            leg.keepalive(Bytes::from_static(b"<ka/>")).unwrap(),
            vec![Bytes::from_static(b"<ka/>")]
        );
        assert!(leg.content_type().is_none());
    }

    #[test]
    fn the_sealed_leg_makes_one_document_for_the_whole_answer() {
        let (mut leg, mut client) = leg();
        let chunks = vec![
            Bytes::from_static(b"<a>"),
            Bytes::from_static(b"text"),
            Bytes::from_static(b"</a>"),
        ];
        let frames = leg.release(chunks).unwrap();
        assert_eq!(frames.len(), 1);
        let content_type = leg.content_type().unwrap();
        let plain = unseal_body(
            &mut client,
            content_type.to_str().unwrap(),
            frames.first().unwrap(),
        )
        .unwrap();
        assert_eq!(plain, b"<a>text</a>");
    }

    #[test]
    fn a_keepalive_is_a_sealed_document_of_its_own_in_sequence() {
        let (mut leg, mut client) = leg();
        let content_type = leg.content_type().unwrap();
        let content_type = content_type.to_str().unwrap();
        let first = leg.keepalive(Bytes::from_static(b"<ka/>")).unwrap();
        let answer = leg.release(vec![Bytes::from_static(b"<a/>")]).unwrap();
        // the client unseals in the order sent: sequence numbers follow
        assert_eq!(
            unseal_body(&mut client, content_type, first.first().unwrap()).unwrap(),
            b"<ka/>"
        );
        assert_eq!(
            unseal_body(&mut client, content_type, answer.first().unwrap()).unwrap(),
            b"<a/>"
        );
    }

    #[test]
    fn an_empty_answer_is_not_sealed() {
        let (mut leg, mut client) = leg();
        assert!(leg.release(Vec::new()).unwrap().is_empty());
        assert!(leg.release(vec![Bytes::new()]).unwrap().is_empty());
        // the sequence did not move: the next document is number zero
        let frames = leg.release(vec![Bytes::from_static(b"<a/>")]).unwrap();
        let content_type = leg.content_type().unwrap();
        assert_eq!(
            unseal_body(
                &mut client,
                content_type.to_str().unwrap(),
                frames.first().unwrap()
            )
            .unwrap(),
            b"<a/>"
        );
    }

    #[test]
    fn a_poisoned_context_is_a_seal_failure() {
        let context = Arc::new(Mutex::new(MockSealContext::new()));
        let poisoner = context.clone();
        let _ = std::thread::spawn(move || {
            let _guard = poisoner.lock().unwrap();
            panic!("poison");
        })
        .join();
        let mut leg = SealedLeg::new(ContextSealer::new(context, Protocol::Spnego));
        assert!(leg.release(vec![Bytes::from_static(b"x")]).is_err());
    }
}
