//! Reading and parsing the body of a supply: `{"username": "...", "password": "..."}`.
//!
//! The password is the one value that must not be copied around. The body is read into one
//! buffer of its final size (so that it is never reallocated and left behind), the JSON is
//! parsed by hand straight into a second zeroizing buffer, and both are zeroized when dropped.
//! A general JSON parser would build a `String` per value, and an escaped value would be built
//! twice; neither is wiped.
//!
//! What stays outside this code's reach: the chunks hyper hands over (`Bytes` of its read
//! buffer, not wiped when released) and the socket and TLS buffers below it. Measured on a test system:
//! the one copy left after the wipe was the record buffer rustls decrypted the body
//! into, alive while the client connection is open and freed, not cleared, after it closes.

use std::fmt;

use bytes::Buf;
use http_body_util::BodyExt;
use zeroize::Zeroizing;

use crate::server::limits::SUPPLY_BODY_LIMIT;

/// The longest account name taken.
pub const MAX_ACCOUNT_BYTES: usize = 256;
/// The longest password taken (Windows accepts 127 characters).
pub const MAX_PASSWORD_BYTES: usize = 1024;

/// Why the body of a supply could not be read.
#[derive(Debug, PartialEq, Eq)]
pub enum ReadError {
    TooLarge,
    Unreadable,
    Timeout,
}

/// Reads the whole body, at most [`SUPPLY_BODY_LIMIT`] bytes, in `timeout`.
pub async fn read_limited<B>(
    body: B,
    timeout: std::time::Duration,
) -> Result<Zeroizing<Vec<u8>>, ReadError>
where
    B: http_body::Body<Data = bytes::Bytes> + Unpin,
{
    // The final size up front: growing it would leave the earlier allocation behind
    let mut buffer = Zeroizing::new(Vec::with_capacity(SUPPLY_BODY_LIMIT));
    let read = async {
        let mut body = body;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| ReadError::Unreadable)?;
            if let Ok(mut data) = frame.into_data() {
                if buffer.len() + data.remaining() > SUPPLY_BODY_LIMIT {
                    return Err(ReadError::TooLarge);
                }
                while data.has_remaining() {
                    let chunk = data.chunk();
                    buffer.extend_from_slice(chunk);
                    let taken = chunk.len();
                    data.advance(taken);
                }
            }
        }
        Ok(())
    };
    match tokio::time::timeout(timeout, read).await {
        Ok(Ok(())) => Ok(buffer),
        Ok(Err(error)) => Err(error),
        Err(_) => Err(ReadError::Timeout),
    }
}

/// What is wrong with a body. Each text is fixed: nothing of the body is repeated.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum BodyError {
    NotUtf8,
    /// Not a JSON object of strings
    Malformed,
    UnknownField,
    DuplicateField,
    NoPassword,
    PasswordTooLong,
    AccountTooLong,
    /// A NUL in the password
    BadPassword,
}

impl BodyError {
    pub const fn message(self) -> &'static str {
        match self {
            Self::NotUtf8 => "The body is not UTF-8 text.",
            Self::Malformed => {
                "The body must be a JSON object with the string fields \"username\" (optional) and \"password\"."
            }
            Self::UnknownField => "The body has a field other than \"username\" and \"password\".",
            Self::DuplicateField => "The body repeats a field.",
            Self::NoPassword => "The body has no password.",
            Self::PasswordTooLong => "The password is too long.",
            Self::AccountTooLong => "The account name is too long.",
            Self::BadPassword => "The password contains a character that cannot be sent.",
        }
    }
}

/// A parsed supply. `Debug` shows that there is a password, never what it is.
pub struct SupplyBody {
    pub username: Option<String>,
    pub password: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for SupplyBody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SupplyBody")
            .field("username", &self.username)
            .field("password", &"[secret]")
            .finish()
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl Parser<'_> {
    fn skip_space(&mut self) {
        while matches!(self.bytes.get(self.at), Some(b' ' | b'\t' | b'\r' | b'\n')) {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn expect(&mut self, byte: u8) -> Result<(), BodyError> {
        self.skip_space();
        if self.peek() == Some(byte) {
            self.at += 1;
            Ok(())
        } else {
            Err(BodyError::Malformed)
        }
    }

    fn hex4(&mut self) -> Result<u32, BodyError> {
        let digits = self
            .bytes
            .get(self.at..self.at + 4)
            .ok_or(BodyError::Malformed)?;
        let mut value = 0_u32;
        for digit in digits {
            value = value * 16
                + char::from(*digit)
                    .to_digit(16)
                    .ok_or(BodyError::Malformed)?;
        }
        self.at += 4;
        Ok(value)
    }

    /// Decodes a string (the opening quote is next) into `out`, which has room for all of it:
    /// a decoded string is never longer than its source, so `out` never grows.
    fn string(&mut self, out: &mut Vec<u8>) -> Result<(), BodyError> {
        self.skip_space();
        if self.peek() != Some(b'"') {
            return Err(BodyError::Malformed);
        }
        self.at += 1;
        loop {
            let byte = self.peek().ok_or(BodyError::Malformed)?;
            self.at += 1;
            match byte {
                b'"' => return Ok(()),
                0..=0x1f => return Err(BodyError::Malformed),
                b'\\' => {
                    let escape = self.peek().ok_or(BodyError::Malformed)?;
                    self.at += 1;
                    let decoded = match escape {
                        b'"' => '"',
                        b'\\' => '\\',
                        b'/' => '/',
                        b'b' => '\u{8}',
                        b'f' => '\u{c}',
                        b'n' => '\n',
                        b'r' => '\r',
                        b't' => '\t',
                        b'u' => {
                            let first = self.hex4()?;
                            let code = if (0xD800..0xDC00).contains(&first) {
                                if self.bytes.get(self.at..self.at + 2) != Some(b"\\u") {
                                    return Err(BodyError::Malformed);
                                }
                                self.at += 2;
                                let second = self.hex4()?;
                                if !(0xDC00..0xE000).contains(&second) {
                                    return Err(BodyError::Malformed);
                                }
                                0x10000 + ((first - 0xD800) << 10) + (second - 0xDC00)
                            } else {
                                first
                            };
                            char::from_u32(code).ok_or(BodyError::Malformed)?
                        }
                        _ => return Err(BodyError::Malformed),
                    };
                    let mut utf8 = Zeroizing::new([0_u8; 4]);
                    out.extend_from_slice(decoded.encode_utf8(&mut *utf8).as_bytes());
                }
                // the whole body was checked to be UTF-8, so its bytes can be copied as they are
                _ => out.push(byte),
            }
        }
    }

    fn null(&mut self) -> bool {
        self.skip_space();
        if self.bytes.get(self.at..self.at + 4) == Some(b"null") {
            self.at += 4;
            true
        } else {
            false
        }
    }

    /// A key, which is not secret and may be a plain `String`
    fn key(&mut self) -> Result<Vec<u8>, BodyError> {
        let mut key = Vec::with_capacity(16);
        self.string(&mut key)?;
        Ok(key)
    }
}

/// Parses a supply body. The bytes are validated as UTF-8 first (a borrow, no copy).
pub fn parse_supply(bytes: &[u8]) -> Result<SupplyBody, BodyError> {
    std::str::from_utf8(bytes).map_err(|_| BodyError::NotUtf8)?;
    let mut parser = Parser { bytes, at: 0 };
    parser.expect(b'{')?;
    let mut username: Option<String> = None;
    let mut seen_username = false;
    let mut password: Option<Zeroizing<Vec<u8>>> = None;
    parser.skip_space();
    if parser.peek() == Some(b'}') {
        parser.at += 1;
    } else {
        loop {
            let key = parser.key()?;
            parser.expect(b':')?;
            match key.as_slice() {
                b"username" => {
                    if seen_username {
                        return Err(BodyError::DuplicateField);
                    }
                    seen_username = true;
                    if !parser.null() {
                        let mut name = Vec::with_capacity(bytes.len().min(MAX_ACCOUNT_BYTES * 6));
                        parser.string(&mut name)?;
                        if name.len() > MAX_ACCOUNT_BYTES {
                            return Err(BodyError::AccountTooLong);
                        }
                        username = Some(String::from_utf8(name).map_err(|_| BodyError::NotUtf8)?);
                    }
                }
                b"password" => {
                    if password.is_some() {
                        return Err(BodyError::DuplicateField);
                    }
                    // the decoded password is never longer than the body
                    let mut value = Zeroizing::new(Vec::with_capacity(bytes.len()));
                    parser.string(&mut value)?;
                    if value.len() > MAX_PASSWORD_BYTES {
                        return Err(BodyError::PasswordTooLong);
                    }
                    password = Some(value);
                }
                _ => return Err(BodyError::UnknownField),
            }
            parser.skip_space();
            match parser.peek() {
                Some(b',') => parser.at += 1,
                Some(b'}') => {
                    parser.at += 1;
                    break;
                }
                _ => return Err(BodyError::Malformed),
            }
        }
    }
    parser.skip_space();
    if parser.at != bytes.len() {
        return Err(BodyError::Malformed);
    }
    let password = password
        .filter(|password| !password.is_empty())
        .ok_or(BodyError::NoPassword)?;
    if password.contains(&0) {
        return Err(BodyError::BadPassword);
    }
    Ok(SupplyBody { username, password })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use bytes::Bytes;
    use http_body_util::{Full, StreamBody};

    use super::*;

    fn parse(text: &str) -> Result<SupplyBody, BodyError> {
        parse_supply(text.as_bytes())
    }

    #[test]
    fn a_password_and_an_account_are_taken() {
        let body = parse(r#"{"username": "svc-app", "password": "p:a\"ss\\wérd😀"}"#).unwrap();
        assert_eq!(body.username.as_deref(), Some("svc-app"));
        assert_eq!(
            std::str::from_utf8(&body.password).unwrap(),
            "p:a\"ss\\wérd\u{1F600}"
        );
    }

    #[test]
    fn the_account_is_optional_and_may_be_null() {
        assert_eq!(parse(r#"{"password":"x"}"#).unwrap().username, None);
        assert_eq!(
            parse(r#" { "username" : null , "password" : "x" } "#)
                .unwrap()
                .username,
            None
        );
        // unescaped unicode is kept as it is
        assert_eq!(
            std::str::from_utf8(&parse("{\"password\":\"pässwörd\"}").unwrap().password).unwrap(),
            "pässwörd"
        );
    }

    #[test]
    fn what_is_not_a_plain_supply_is_refused() {
        let cases: &[(&str, BodyError)] = &[
            ("", BodyError::Malformed),
            ("[]", BodyError::Malformed),
            ("{", BodyError::Malformed),
            (r#"{"password":"x"} trailing"#, BodyError::Malformed),
            (r#"{"password":"x",}"#, BodyError::Malformed),
            (r#"{"password":5}"#, BodyError::Malformed),
            (r#"{"password":"x\q"}"#, BodyError::Malformed),
            (r#"{"password":"x\ud800"}"#, BodyError::Malformed),
            (r#"{"password":"x\udc00"}"#, BodyError::Malformed),
            ("{\"password\":\"a\nb\"}", BodyError::Malformed),
            (
                r#"{"password":"x","ttl_minutes":5}"#,
                BodyError::UnknownField,
            ),
            (
                r#"{"password":"x","password":"y"}"#,
                BodyError::DuplicateField,
            ),
            (
                r#"{"username":"a","username":"b","password":"y"}"#,
                BodyError::DuplicateField,
            ),
            (r#"{}"#, BodyError::NoPassword),
            (r#"{"username":"a"}"#, BodyError::NoPassword),
            (r#"{"password":""}"#, BodyError::NoPassword),
            (r#"{"password":"a\u0000b"}"#, BodyError::BadPassword),
        ];
        for (text, expected) in cases {
            assert_eq!(parse(text).err(), Some(*expected), "{text:?}");
        }
        assert_eq!(
            parse_supply(&[b'{', 0xff, b'}']).err(),
            Some(BodyError::NotUtf8)
        );
    }

    #[test]
    fn lengths_are_limited() {
        let long_password = format!(r#"{{"password":"{}"}}"#, "a".repeat(MAX_PASSWORD_BYTES + 1));
        assert_eq!(
            parse(&long_password).err(),
            Some(BodyError::PasswordTooLong)
        );
        let long_account = format!(
            r#"{{"username":"{}","password":"x"}}"#,
            "a".repeat(MAX_ACCOUNT_BYTES + 1)
        );
        assert_eq!(parse(&long_account).err(), Some(BodyError::AccountTooLong));
        let at_the_limit = format!(r#"{{"password":"{}"}}"#, "a".repeat(MAX_PASSWORD_BYTES));
        assert!(parse(&at_the_limit).is_ok());
    }

    #[test]
    fn debug_and_error_texts_never_hold_the_password() {
        let canary = "Canary:9f3\"x%é";
        let body = parse(&format!(
            r#"{{"username":"u","password":"{}"}}"#,
            canary.replace('"', "\\\"")
        ))
        .unwrap();
        let shown = format!("{body:?}");
        assert!(
            shown.contains("[secret]") && !shown.contains("Canary"),
            "{shown}"
        );
        for error in [
            BodyError::NotUtf8,
            BodyError::Malformed,
            BodyError::UnknownField,
            BodyError::DuplicateField,
            BodyError::NoPassword,
            BodyError::PasswordTooLong,
            BodyError::AccountTooLong,
            BodyError::BadPassword,
        ] {
            assert!(!error.message().contains("Canary"));
        }
    }

    fn stream(
        parts: Vec<&'static [u8]>,
    ) -> impl http_body::Body<Data = Bytes, Error = std::convert::Infallible> + Unpin {
        StreamBody::new(futures::stream::iter(parts.into_iter().map(|part| {
            Ok::<_, std::convert::Infallible>(http_body::Frame::data(Bytes::from_static(part)))
        })))
    }

    #[tokio::test]
    async fn a_body_is_read_in_pieces_up_to_the_limit() {
        let read = read_limited(
            stream(vec![b"{\"pass", b"word\":\"x\"}"]),
            Duration::from_secs(1),
        )
        .await
        .unwrap();
        assert_eq!(&**read, br#"{"password":"x"}"#);
        let full = vec![b'a'; SUPPLY_BODY_LIMIT];
        let full: &'static [u8] = Box::leak(full.into_boxed_slice());
        assert!(
            read_limited(Full::new(Bytes::from_static(full)), Duration::from_secs(1))
                .await
                .is_ok()
        );
        let over: &'static [u8] = Box::leak(vec![b'a'; SUPPLY_BODY_LIMIT + 1].into_boxed_slice());
        assert_eq!(
            read_limited(
                stream(vec![&over[..100], &over[100..]]),
                Duration::from_secs(1)
            )
            .await
            .err(),
            Some(ReadError::TooLarge)
        );
    }

    #[tokio::test(start_paused = true)]
    async fn a_body_that_does_not_arrive_times_out() {
        let never = http_body_util::StreamBody::new(futures::stream::pending::<
            Result<http_body::Frame<Bytes>, std::convert::Infallible>,
        >());
        let never = Box::pin(never);
        assert_eq!(
            read_limited(never, Duration::from_secs(5)).await.err(),
            Some(ReadError::Timeout)
        );
    }
}
