use crate::build::{build_footer, build_part, content_type_header};
use crate::error::{FramingError, SealError};
use crate::params::EncryptedContentType;
use crate::parse::{Limits, parse_body};
use crate::protocol::Protocol;

/// Maximum original content per message pair when chunking (16 KiB).
pub const CHUNK_SIZE: usize = 16 * 1024;

/// The cryptographic side, implemented over `sspi` or any other GSS stack.
///
/// `seal` is GSS `wrap` (encrypt + sign) returning the token (header or
/// signature) and the ciphertext separately; `unseal` is the inverse and must
/// verify integrity. Both advance the context's sequence numbers, so calls
/// must happen in wire order.
pub trait SealContext {
    type Error;

    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Self::Error>;

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

impl<T: SealContext + ?Sized> SealContext for &mut T {
    type Error = T::Error;

    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Self::Error> {
        (**self).seal(plaintext)
    }

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Self::Error> {
        (**self).unseal(token, ciphertext)
    }
}

/// Options for [`seal_body_with`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SealOptions {
    /// `Some(n)` splits plaintext into pairs of at most `n` bytes (and uses
    /// `multipart/x-multi-encrypted` when more than one results). `None`
    /// always emits a single pair.
    pub chunk_size: Option<usize>,
}

impl SealOptions {
    /// Same behaviour as pywinrm and pypsrp: 16 KiB chunks for CredSSP only.
    pub const fn for_protocol(protocol: Protocol) -> Self {
        Self {
            chunk_size: protocol.default_chunk_size(),
        }
    }
}

/// Seals `plaintext_xml` with the reference clients' chunking rules. Returns
/// the `Content-Type` header value and the body.
pub fn seal_body<C: SealContext>(
    ctx: &mut C,
    protocol: Protocol,
    plaintext_xml: &[u8],
) -> Result<(String, Vec<u8>), SealError<C::Error>> {
    seal_body_with(
        ctx,
        protocol,
        plaintext_xml,
        &SealOptions::for_protocol(protocol),
    )
}

/// [`seal_body`] with explicit options.
pub fn seal_body_with<C: SealContext>(
    ctx: &mut C,
    protocol: Protocol,
    plaintext_xml: &[u8],
    options: &SealOptions,
) -> Result<(String, Vec<u8>), SealError<C::Error>> {
    let chunk = options.chunk_size.map_or(usize::MAX, |n| n.max(1));
    let mut out = Vec::new();
    let mut count = 0usize;
    let mut seal_one = |piece: &[u8], out: &mut Vec<u8>| -> Result<(), SealError<C::Error>> {
        let (token, ciphertext) = ctx.seal(piece).map_err(SealError::Context)?;
        build_part(out, protocol, piece.len(), &token, &ciphertext)?;
        count += 1;
        Ok(())
    };
    if plaintext_xml.is_empty() {
        seal_one(&[], &mut out)?;
    } else {
        for piece in plaintext_xml.chunks(chunk) {
            seal_one(piece, &mut out)?;
        }
    }
    build_footer(&mut out);
    Ok((content_type_header(protocol, count > 1), out))
}

/// Parses and unseals a body with [`Limits::default`]. Returns the
/// concatenated plaintext of all pairs.
pub fn unseal_body<C: SealContext>(
    ctx: &mut C,
    content_type: &str,
    body: &[u8],
) -> Result<Vec<u8>, SealError<C::Error>> {
    unseal_body_with(ctx, content_type, body, &Limits::default())
}

/// [`unseal_body`] with explicit limits. All framing is validated before the
/// first `unseal` call, and each unsealed length must equal the part's
/// `Length=`.
pub fn unseal_body_with<C: SealContext>(
    ctx: &mut C,
    content_type: &str,
    body: &[u8],
    limits: &Limits,
) -> Result<Vec<u8>, SealError<C::Error>> {
    let ct = EncryptedContentType::parse(content_type)?;
    let parts = parse_body(body, &ct.boundary, ct.protocol, limits)?;
    let mut out = Vec::new();
    for part in parts {
        let plain = ctx
            .unseal(part.token, part.ciphertext)
            .map_err(SealError::Context)?;
        if plain.len() != part.original_length {
            return Err(FramingError::LengthMismatch {
                expected: part.original_length,
                actual: plain.len(),
            }
            .into());
        }
        out.extend_from_slice(&plain);
    }
    Ok(out)
}
