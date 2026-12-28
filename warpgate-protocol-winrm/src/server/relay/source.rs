//! Where the target's answer comes from: a stream of pieces of one message, or a
//! stream of whole messages, behind one trait so that the relay does not know
//! whether the target connection is TLS or sealed.

use std::future::Future;

use bytes::Bytes;
use http_body_util::BodyExt;

/// One step of an answer as the relay reads it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpstreamItem {
    Data(Bytes),
    /// The message that the data since the last end belongs to is complete.
    EndOfMessage,
}

/// The target's answer could not be read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0}")]
pub struct SourceError(pub String);

/// The answer of the target.
///
/// A TLS target yields `Data` for each piece of the body and one `EndOfMessage`
/// when the body ends. A sealed target yields, for each message it sent, the
/// whole unsealed message as one `Data` and then an `EndOfMessage`: a GSS token
/// is one unit. After the last message `next` returns `None`.
pub trait ResponseSource: Send {
    fn next(&mut self) -> impl Future<Output = Result<Option<UpstreamItem>, SourceError>> + Send;

    /// The length of the answer when the target's head announced it (a
    /// `Content-Length`), so that a hold that cannot fit is refused before it
    /// is read.
    fn expected_len(&self) -> Option<u64> {
        None
    }

    /// What the announced length covers besides the answer: the framing of a sealed
    /// message.
    fn framing_overhead(&self) -> u64 {
        0
    }
}

/// An answer read from a TLS target: the frames of its body.
pub struct FrameSource<B> {
    body: B,
    ended: bool,
    /// The body is not polled again once it has ended or failed
    finished: bool,
    expected: Option<u64>,
}

impl<B> FrameSource<B> {
    pub const fn new(body: B) -> Self {
        Self {
            body,
            ended: false,
            finished: false,
            expected: None,
        }
    }

    /// Records the length the head announced.
    #[must_use]
    pub const fn with_expected_len(mut self, len: Option<u64>) -> Self {
        self.expected = len;
        self
    }
}

impl<B> ResponseSource for FrameSource<B>
where
    B: http_body::Body<Data = Bytes> + Unpin + Send,
    B::Error: std::fmt::Display,
{
    async fn next(&mut self) -> Result<Option<UpstreamItem>, SourceError> {
        if self.finished {
            return Ok(None);
        }
        loop {
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        return Ok(Some(UpstreamItem::Data(data)));
                    }
                }
                Some(Err(error)) => {
                    self.finished = true;
                    return Err(SourceError(error.to_string()));
                }
                None if self.ended => {
                    self.finished = true;
                    return Ok(None);
                }
                None => {
                    self.ended = true;
                    self.finished = true;
                    return Ok(Some(UpstreamItem::EndOfMessage));
                }
            }
        }
    }

    fn expected_len(&self) -> Option<u64> {
        self.expected
    }
}

/// An answer read from a body whose every frame is one whole message: what the
/// body of an answer from a sealed target is (each message unsealed, one frame
/// each).
pub struct MessageSource<B> {
    body: B,
    end_pending: bool,
    /// The body is not polled again once it has ended or failed
    finished: bool,
    expected: Option<u64>,
}

impl<B> MessageSource<B> {
    pub const fn new(body: B) -> Self {
        Self {
            body,
            end_pending: false,
            finished: false,
            expected: None,
        }
    }

    /// Records the length the head announced (a sealed answer has one).
    #[must_use]
    pub const fn with_expected_len(mut self, len: Option<u64>) -> Self {
        self.expected = len;
        self
    }
}

impl<B> ResponseSource for MessageSource<B>
where
    B: http_body::Body<Data = Bytes> + Unpin + Send,
    B::Error: std::fmt::Display,
{
    async fn next(&mut self) -> Result<Option<UpstreamItem>, SourceError> {
        if std::mem::take(&mut self.end_pending) {
            return Ok(Some(UpstreamItem::EndOfMessage));
        }
        if self.finished {
            return Ok(None);
        }
        loop {
            match self.body.frame().await {
                Some(Ok(frame)) => {
                    if let Ok(data) = frame.into_data() {
                        self.end_pending = true;
                        return Ok(Some(UpstreamItem::Data(data)));
                    }
                }
                Some(Err(error)) => {
                    self.finished = true;
                    return Err(SourceError(error.to_string()));
                }
                None => {
                    self.finished = true;
                    return Ok(None);
                }
            }
        }
    }

    fn expected_len(&self) -> Option<u64> {
        self.expected
    }

    fn framing_overhead(&self) -> u64 {
        super::SEAL_OVERHEAD as u64
    }
}

#[cfg(test)]
pub(crate) mod scripted {
    //! A target that says what it is told to, when it is told to.

    use std::collections::VecDeque;
    use std::time::Duration;

    use super::*;

    /// One step of a scripted answer.
    #[derive(Debug, Clone)]
    pub enum Step {
        /// Wait, then give the item
        Item(Duration, UpstreamItem),
        /// Wait, then fail
        Fail(Duration),
        /// Wait for ever (the target says nothing more)
        Silence,
    }

    pub struct Scripted {
        steps: VecDeque<Step>,
        expected: Option<u64>,
    }

    impl Scripted {
        pub fn new(steps: Vec<Step>) -> Self {
            Self {
                steps: steps.into(),
                expected: None,
            }
        }

        pub const fn expecting(mut self, len: u64) -> Self {
            self.expected = Some(len);
            self
        }

        /// The message in the given pieces, then its end, all at once.
        pub fn message(pieces: &[&[u8]]) -> Vec<Step> {
            let mut steps: Vec<Step> = pieces
                .iter()
                .map(|piece| {
                    Step::Item(
                        Duration::ZERO,
                        UpstreamItem::Data(Bytes::copy_from_slice(piece)),
                    )
                })
                .collect();
            steps.push(Step::Item(Duration::ZERO, UpstreamItem::EndOfMessage));
            steps
        }
    }

    impl ResponseSource for Scripted {
        async fn next(&mut self) -> Result<Option<UpstreamItem>, SourceError> {
            match self.steps.pop_front() {
                None => Ok(None),
                Some(Step::Item(delay, item)) => {
                    tokio::time::sleep(delay).await;
                    Ok(Some(item))
                }
                Some(Step::Fail(delay)) => {
                    tokio::time::sleep(delay).await;
                    Err(SourceError("scripted failure".into()))
                }
                Some(Step::Silence) => std::future::pending().await,
            }
        }

        fn expected_len(&self) -> Option<u64> {
            self.expected
        }

        fn framing_overhead(&self) -> u64 {
            crate::server::relay::SEAL_OVERHEAD as u64
        }
    }
}

#[cfg(test)]
mod tests {
    use http_body_util::StreamBody;

    use super::*;

    type Frames = Vec<Result<http_body::Frame<Bytes>, std::convert::Infallible>>;

    fn body(
        frames: &[&'static [u8]],
    ) -> StreamBody<
        futures::stream::Iter<
            std::vec::IntoIter<Result<http_body::Frame<Bytes>, std::convert::Infallible>>,
        >,
    > {
        let frames: Frames = frames
            .iter()
            .map(|frame| Ok(http_body::Frame::data(Bytes::from_static(frame))))
            .collect();
        StreamBody::new(futures::stream::iter(frames))
    }

    #[tokio::test]
    async fn a_tls_answer_is_its_frames_and_one_end() {
        let mut source = FrameSource::new(body(&[b"ab", b"cd"]));
        assert_eq!(
            source.next().await.unwrap(),
            Some(UpstreamItem::Data(Bytes::from_static(b"ab")))
        );
        assert_eq!(
            source.next().await.unwrap(),
            Some(UpstreamItem::Data(Bytes::from_static(b"cd")))
        );
        assert_eq!(
            source.next().await.unwrap(),
            Some(UpstreamItem::EndOfMessage)
        );
        assert_eq!(source.next().await.unwrap(), None);
        assert_eq!(source.next().await.unwrap(), None);
    }

    #[tokio::test]
    async fn an_empty_tls_body_is_an_end_and_nothing_else() {
        let mut source = FrameSource::new(body(&[]));
        assert_eq!(
            source.next().await.unwrap(),
            Some(UpstreamItem::EndOfMessage)
        );
        assert_eq!(source.next().await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_sealed_answer_is_one_data_and_one_end_per_message() {
        let mut source = MessageSource::new(body(&[b"one", b"two"]));
        for message in [&b"one"[..], b"two"] {
            assert_eq!(
                source.next().await.unwrap(),
                Some(UpstreamItem::Data(Bytes::copy_from_slice(message)))
            );
            assert_eq!(
                source.next().await.unwrap(),
                Some(UpstreamItem::EndOfMessage)
            );
        }
        assert_eq!(source.next().await.unwrap(), None);
    }

    #[tokio::test]
    async fn a_failing_body_is_a_source_error() {
        let failing = StreamBody::new(futures::stream::iter(vec![
            Ok(http_body::Frame::data(Bytes::from_static(b"x"))),
            Err("cut".to_owned()),
        ]));
        let mut source = FrameSource::new(failing);
        assert!(source.next().await.unwrap().is_some());
        assert_eq!(source.next().await, Err(SourceError("cut".into())));
    }
}
