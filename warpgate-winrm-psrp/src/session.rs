//! One PowerShell remoting session as seen on the wire: feed the WS-Man payloads of each
//! direction in order, get decoded messages and terminal text back.

use base64::Engine as _;
use base64::engine::{DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use thiserror::Error;

use crate::body::{Body, decode_body};
use crate::clixml::Limits as ClixmlLimits;
use crate::fragment::{DropReason, FragmentDecoder, FragmentEvent, FragmentLimits};
use crate::message::Message;
use crate::render::{Direction, RenderOptions, Renderer};
use crate::seen::SeenObjects;
use crate::xpress::{self, XpressError};

const B64: GeneralPurpose = GeneralPurpose::new(
    &base64::alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        // .NET's Convert.FromBase64String, which decodes what the client sends on the target,
        // accepts a last symbol with bits that are not zero
        .with_decode_allow_trailing_bits(true),
);

/// Compression of `Send`/`Receive` stream payloads.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Compression {
    /// Never compressed (the shell was created without a `CompressionType` header).
    None,
    /// Xpress blocks (the Create request carried `CompressionType` `xpress`).
    Xpress,
    /// Decide per stream payload by checking whether it tiles exactly into blocks.
    #[default]
    Auto,
}

/// Where a payload came from. `creationXml` and command `Arguments` carry plain fragments even
/// when compression is negotiated (observed with Windows PowerShell 5.1); only `Send` and
/// `Receive` streams are compressed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PayloadKind {
    /// `rsp:Stream` data of a Send or Receive.
    Stream,
    /// `creationXml` of a shell Create, or `Arguments` of a Command.
    Plain,
}

/// Configuration of a [`Session`].
#[derive(Clone, Debug)]
pub struct SessionConfig {
    pub fragments: FragmentLimits,
    pub clixml: ClixmlLimits,
    pub render: RenderOptions,
    pub compression: Compression,
    /// Largest base64 text accepted for one payload (characters).
    pub max_base64_len: usize,
    /// Largest decompressed size of one stream payload.
    pub max_decompressed: usize,
    /// Produce [`Event::Terminal`] text.
    pub render_terminal: bool,
    /// Keep the CLIXML text in [`MessageEvent::message`] (otherwise it is emptied after decoding
    /// to save memory; the digest and length stay).
    pub keep_payload: bool,
    /// Server messages remembered so that one that arrives again is dropped instead of decoded
    /// twice (see [`SeenObjects`]). `0` turns it off.
    pub seen_objects: usize,
}

/// How many server messages a session remembers by default: about eleven answers of the size
/// Windows sends.
pub const DEFAULT_SEEN_OBJECTS: usize = 8192;

impl Default for SessionConfig {
    fn default() -> Self {
        Self {
            fragments: FragmentLimits::default(),
            clixml: ClixmlLimits::default(),
            render: RenderOptions::default(),
            compression: Compression::Auto,
            max_base64_len: 48 * 1024 * 1024,
            max_decompressed: 32 * 1024 * 1024,
            render_terminal: true,
            keep_payload: false,
            seen_objects: DEFAULT_SEEN_OBJECTS,
        }
    }
}

/// Problems met while decoding. They never stop the session; the affected data is skipped.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum Problem {
    #[error("payload is not valid base64")]
    Base64,
    #[error("payload is larger than the configured limit")]
    PayloadTooLarge,
    #[error("xpress decompression failed: {0}")]
    Decompress(XpressError),
    #[error("fragment dropped: {0:?}")]
    FragmentDropped(DropReason),
    #[error("a server message that was decoded before arrived again and was dropped")]
    Repeated,
    #[error(
        "fragment stream is corrupt (fragment length {0}); the rest of this direction is ignored"
    )]
    Poisoned(u32),
    #[error("a message of one client channel is in progress and another channel sent data")]
    ChannelConflict,
    #[error("the work allowed for the payloads of one request was used up")]
    WorkBudget,
}

/// A decoded message.
#[derive(Clone, Debug, PartialEq)]
pub struct MessageEvent {
    pub direction: Direction,
    pub message: Message,
    pub body: Body,
    /// The CLIXML was cut by a cap.
    pub truncated: bool,
}

/// Something the session produced.
#[derive(Clone, Debug, PartialEq)]
pub enum Event {
    Message(Box<MessageEvent>),
    /// Terminal text (CR LF line ends) to append to a recording.
    Terminal(String),
    Problem {
        direction: Direction,
        problem: Problem,
    },
}

/// The client direction of a shell is defragmented per channel: PowerShell keeps one
/// defragmenter for each command and each priority stream (`stdin`, `pr`), and the object ids of
/// MS-PSRP only mean something inside one of them. Only one channel holds a message in progress
/// at a time (see [`Session::feed_base64_on`]), so the text that is audited is the text of one
/// channel, whichever way PowerShell splits the channels.
struct Channel {
    name: String,
    frags: FragmentDecoder,
}

struct Side {
    frags: FragmentDecoder,
}

/// A decoder for both directions of one runspace pool.
pub struct Session {
    cfg: SessionConfig,
    /// The channel of the client direction that holds a partial message, if any
    client: Option<Channel>,
    server: Side,
    renderer: Renderer,
    dropped_fragments: u64,
    /// Server messages decoded so far; survives [`Session::reset`], which only forgets partial
    /// messages
    seen: SeenObjects,
    repeated: u64,
    /// Bytes of payload that may still be decoded, when the caller bounds the work of one
    /// request
    work_left: Option<usize>,
}

impl Session {
    pub fn new(cfg: SessionConfig) -> Self {
        let side = || Side {
            frags: FragmentDecoder::new(cfg.fragments.clone()),
        };
        Self {
            client: None,
            server: side(),
            renderer: Renderer::new(cfg.render.clone()),
            dropped_fragments: 0,
            seen: SeenObjects::new(cfg.seen_objects),
            repeated: 0,
            work_left: None,
            cfg,
        }
    }

    /// Changes the compression mode (for example once the Create request has been seen).
    pub const fn set_compression(&mut self, c: Compression) {
        self.cfg.compression = c;
    }

    /// Bounds the work of what is fed next to `bytes` of payload (decoded and decompressed
    /// together); `None` lifts the bound. A payload over what is left is refused with
    /// [`Problem::WorkBudget`]. For a caller that decodes input of a client on a shared thread.
    pub const fn set_work_budget(&mut self, bytes: Option<usize>) {
        self.work_left = bytes;
    }

    /// Feeds a base64 payload (the text content of `creationXml`, `Arguments` or `rsp:Stream`)
    /// on the default channel.
    pub fn feed_base64(&mut self, dir: Direction, kind: PayloadKind, b64: &str) -> Vec<Event> {
        self.feed_base64_on(dir, kind, "", b64)
    }

    /// Feeds a base64 payload of the channel `channel` (for the client direction: the command
    /// and stream it was sent to). A message may only be in progress in one channel: data for
    /// another channel while one holds a partial message is a [`Problem::ChannelConflict`], and
    /// both are dropped. Whatever PowerShell makes of the channels, it then cannot join
    /// fragments that this decoder kept apart or the other way round.
    pub fn feed_base64_on(
        &mut self,
        dir: Direction,
        kind: PayloadKind,
        channel: &str,
        b64: &str,
    ) -> Vec<Event> {
        if b64.len() > self.cfg.max_base64_len {
            return vec![Event::Problem {
                direction: dir,
                problem: Problem::PayloadTooLarge,
            }];
        }
        let cleaned: String;
        let text = if b64.bytes().any(|b| b.is_ascii_whitespace()) {
            cleaned = b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            cleaned.as_str()
        } else {
            b64
        };
        match B64.decode(text) {
            Ok(bytes) => self.feed_bytes_on(dir, kind, channel, &bytes),
            Err(_) => vec![Event::Problem {
                direction: dir,
                problem: Problem::Base64,
            }],
        }
    }

    /// Feeds raw payload bytes (already base64-decoded) on the default channel.
    pub fn feed_bytes(&mut self, dir: Direction, kind: PayloadKind, bytes: &[u8]) -> Vec<Event> {
        self.feed_bytes_on(dir, kind, "", bytes)
    }

    /// Feeds raw payload bytes of the channel `channel`, see [`Self::feed_base64_on`].
    pub fn feed_bytes_on(
        &mut self,
        dir: Direction,
        kind: PayloadKind,
        channel: &str,
        bytes: &[u8],
    ) -> Vec<Event> {
        let mut events = Vec::new();
        if let Some(left) = self.work_left {
            if bytes.len() > left {
                self.work_left = Some(0);
                return vec![Event::Problem {
                    direction: dir,
                    problem: Problem::WorkBudget,
                }];
            }
            self.work_left = Some(left - bytes.len());
        }
        let compressed = match (kind, self.cfg.compression) {
            (PayloadKind::Plain, _) | (_, Compression::None) => false,
            (PayloadKind::Stream, Compression::Xpress) => true,
            (PayloadKind::Stream, Compression::Auto) => xpress::looks_like_block_stream(bytes),
        };
        let data;
        let plain: &[u8] = if compressed {
            let max_out = self.work_left.map_or(self.cfg.max_decompressed, |left| {
                left.min(self.cfg.max_decompressed)
            });
            let d = xpress::decompress_stream(bytes, max_out);
            if let Some(err) = d.error {
                events.push(Event::Problem {
                    direction: dir,
                    problem: if self.work_left.is_some()
                        && max_out < self.cfg.max_decompressed
                        && matches!(err, XpressError::TooLarge(_))
                    {
                        Problem::WorkBudget
                    } else {
                        Problem::Decompress(err)
                    },
                });
            }
            if let Some(left) = &mut self.work_left {
                *left = left.saturating_sub(d.data.len());
            }
            data = d.data;
            &data
        } else {
            bytes
        };
        let mut frag_events = Vec::new();
        match dir {
            Direction::ServerToClient => self.server.frags.push(plain, &mut frag_events),
            Direction::ClientToServer => {
                if self.client.as_ref().is_some_and(|c| c.name != channel) {
                    // the partial message is dropped with the data that does not belong to it
                    self.client = None;
                    events.push(Event::Problem {
                        direction: dir,
                        problem: Problem::ChannelConflict,
                    });
                    return events;
                }
                let chan = self.client.get_or_insert_with(|| Channel {
                    name: channel.to_owned(),
                    frags: FragmentDecoder::new(self.cfg.fragments.clone()),
                });
                chan.frags.push(plain, &mut frag_events);
                if chan.frags.is_idle() || chan.frags.is_poisoned() {
                    // nothing of it is in progress, or it was reported and is given up on
                    self.client = None;
                }
            }
        }
        let mut reported: Vec<DropReason> = Vec::new();
        for fe in frag_events {
            match fe {
                FragmentEvent::Message { object_id, message } => {
                    self.on_message(dir, object_id, message, &mut events);
                }
                FragmentEvent::Dropped { reason, .. } => {
                    self.dropped_fragments = self.dropped_fragments.saturating_add(1);
                    // One report per reason and payload; the total is kept in a counter.
                    if !reported.contains(&reason) {
                        reported.push(reason);
                        events.push(Event::Problem {
                            direction: dir,
                            problem: Problem::FragmentDropped(reason),
                        });
                    }
                }
                FragmentEvent::Poisoned { fragment_len } => events.push(Event::Problem {
                    direction: dir,
                    problem: Problem::Poisoned(fragment_len),
                }),
            }
        }
        events
    }

    /// Forgets the partial messages of one direction and clears a poisoned state (for example
    /// after the transport reconnected and the stream restarts at a fragment boundary).
    pub fn reset(&mut self, dir: Direction) {
        match dir {
            Direction::ClientToServer => self.client = None,
            Direction::ServerToClient => self.server.frags.reset(),
        }
    }

    /// Forgets the partial message of the client direction when it belongs to the command
    /// `command_id` (the client ended or abandoned it): a message that no one will finish must
    /// not make the next, unrelated request look like an interleaved one. Another command's
    /// partial message is kept.
    pub fn reset_command(&mut self, command_id: &str) {
        let prefix = format!("{}/", command_id.trim().to_ascii_lowercase());
        if self
            .client
            .as_ref()
            .is_some_and(|c| c.name.starts_with(&prefix))
        {
            self.client = None;
        }
    }

    /// Fragments dropped so far (orphans, out of order, over the open-message cap), all payloads.
    pub const fn dropped_fragments(&self) -> u64 {
        self.dropped_fragments
    }

    /// Server messages dropped because the session had decoded them before.
    pub const fn repeated_messages(&self) -> u64 {
        self.repeated
    }

    /// Bytes of partial messages held for both directions (an idle session holds none).
    pub fn held_bytes(&self) -> usize {
        self.client.as_ref().map_or(0, |c| c.frags.held_bytes()) + self.server.frags.held_bytes()
    }

    /// Messages that have started but not finished in one direction (a partial message at the
    /// end of a capture, for example).
    pub fn incomplete_objects(&self, dir: Direction) -> usize {
        match dir {
            Direction::ClientToServer => self.client.as_ref().map_or(0, |c| c.frags.open_objects()),
            Direction::ServerToClient => self.server.frags.open_objects(),
        }
    }

    fn on_message(
        &mut self,
        dir: Direction,
        object_id: u64,
        mut message: Message,
        events: &mut Vec<Event>,
    ) {
        if dir == Direction::ServerToClient && !self.seen.insert(object_id, &message) {
            self.repeated = self.repeated.saturating_add(1);
            events.push(Event::Problem {
                direction: dir,
                problem: Problem::Repeated,
            });
            return;
        }
        let decoded = decode_body(&message, &self.cfg.clixml);
        if self.cfg.render_terminal {
            let text = self.renderer.render(dir, &message, &decoded.body);
            if !text.is_empty() {
                events.push(Event::Terminal(text));
            }
        }
        if !self.cfg.keep_payload {
            message.payload = Vec::new();
        }
        events.push(Event::Message(Box::new(MessageEvent {
            direction: dir,
            message,
            body: decoded.body,
            truncated: decoded.truncated,
        })));
    }
}
