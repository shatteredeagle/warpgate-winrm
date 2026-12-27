//! Decompression of the WinRM `xpress` payload compression (MS-WSMV 2.2.4.? `CompressionType`).
//!
//! Observed on the wire (real Windows PowerShell 5.1 against a real Windows Server 2022 WinRM
//! service, see the crate notes): a stream payload is a sequence of blocks,
//!
//! ```text
//! u16 LE  original size - 1      (1..=65536)
//! u16 LE  stored size   - 1      (1..=original size)
//! bytes   stored size bytes
//! ```
//!
//! When both sizes are equal the bytes are the data itself (the sender found no gain). Otherwise
//! they are one chunk of MS-XCA "LZ77 + Huffman" ("Xpress Huffman", MS-XCA 2.2): a 256 byte table
//! of 512 four-bit code lengths followed by the bit stream. Chunks never reference data of a
//! previous chunk. The decoder here is a from-scratch implementation of that algorithm with hard
//! output caps; no compressor exists outside of the tests.

use thiserror::Error;

/// Largest uncompressed size of one block.
pub const BLOCK_MAX: usize = 65536;
const TABLE_BYTES: usize = 256;
const SYMBOLS: usize = 512;
const MAX_CODE_LEN: usize = 15;

#[derive(Debug, Error, PartialEq, Eq, Clone, Copy)]
pub enum XpressError {
    #[error("compressed data is truncated")]
    Truncated,
    #[error("block header is inconsistent")]
    BadHeader,
    #[error("decompressed data would exceed the {0} byte limit")]
    TooLarge(usize),
    #[error("invalid Huffman code length table")]
    BadTable,
    #[error("invalid Huffman code in the bit stream")]
    BadCode,
    #[error("invalid match (offset or length out of range)")]
    BadMatch,
}

/// Result of a (possibly partial) decompression.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct Decompressed {
    /// Everything that could be decoded, in order.
    pub data: Vec<u8>,
    /// The first error met; blocks after it are not decoded.
    pub error: Option<XpressError>,
}

/// Cheap structural test: do the bytes tile exactly into blocks with sane headers? Used to tell a
/// compressed stream from a plain fragment stream. It cannot prove the payload is compressed (a
/// plain stream can in theory tile), so callers that know the negotiated mode should pass it
/// explicitly.
pub fn looks_like_block_stream(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    while pos < data.len() {
        let Some((orig, stored)) = read_header(data, pos) else {
            return false;
        };
        if stored > orig {
            return false;
        }
        let Some(next) = pos.checked_add(4).and_then(|p| p.checked_add(stored)) else {
            return false;
        };
        if next > data.len() {
            return false;
        }
        // A real Huffman chunk always carries the 256 byte code table.
        if stored < orig && stored <= TABLE_BYTES {
            return false;
        }
        pos = next;
    }
    true
}

fn read_header(data: &[u8], pos: usize) -> Option<(usize, usize)> {
    let h = data.get(pos..pos.checked_add(4)?)?;
    let orig = usize::from(u16::from_le_bytes([*h.first()?, *h.get(1)?])) + 1;
    let stored = usize::from(u16::from_le_bytes([*h.get(2)?, *h.get(3)?])) + 1;
    Some((orig, stored))
}

/// Decompresses a block stream. Never panics; output never exceeds `max_out` bytes. On error the
/// data decoded so far is returned together with the error.
pub fn decompress_stream(data: &[u8], max_out: usize) -> Decompressed {
    let mut out = Vec::new();
    let error = decompress_into(data, &mut out, max_out).err();
    Decompressed { data: out, error }
}

/// Like [`decompress_stream`] but appends to `out`. `max_out` bounds `out.len()` after the call.
pub fn decompress_into(data: &[u8], out: &mut Vec<u8>, max_out: usize) -> Result<(), XpressError> {
    let mut pos = 0usize;
    while pos < data.len() {
        let (orig, stored) = read_header(data, pos).ok_or(XpressError::Truncated)?;
        if stored > orig {
            return Err(XpressError::BadHeader);
        }
        let start = pos + 4;
        let end = start.checked_add(stored).ok_or(XpressError::Truncated)?;
        let body = data.get(start..end).ok_or(XpressError::Truncated)?;
        if out.len().saturating_add(orig) > max_out {
            return Err(XpressError::TooLarge(max_out));
        }
        if stored == orig {
            out.extend_from_slice(body);
        } else {
            decode_chunk(body, orig, out)?;
        }
        pos = end;
    }
    Ok(())
}

/// MS-XCA bit reader: a 32 bit window refilled lazily, one 16 bit little-endian word at a time.
struct Bits<'a> {
    src: &'a [u8],
    pos: usize,
    window: u32,
    extra: i32,
}

impl<'a> Bits<'a> {
    fn new(src: &'a [u8]) -> Result<Self, XpressError> {
        let mut b = Self {
            src,
            pos: 0,
            window: 0,
            extra: 16,
        };
        let hi = b.word()?;
        let lo = b.word()?;
        b.window = (u32::from(hi) << 16) | u32::from(lo);
        Ok(b)
    }

    fn word(&mut self) -> Result<u16, XpressError> {
        // Reading up to 4 bytes past the end is tolerated (zero bits): a stream may end in the
        // middle of the prefetch window. Anything further means the data is cut.
        let w = if let Some(s) = self.src.get(self.pos..self.pos + 2) {
            u16::from_le_bytes([
                s.first().copied().unwrap_or(0),
                s.get(1).copied().unwrap_or(0),
            ])
        } else {
            if self.pos > self.src.len().saturating_add(4) {
                return Err(XpressError::Truncated);
            }
            let lo = self.src.get(self.pos).copied().unwrap_or(0);
            u16::from_le_bytes([lo, 0])
        };
        self.pos += 2;
        Ok(w)
    }

    fn byte(&mut self) -> Result<u8, XpressError> {
        let b = self
            .src
            .get(self.pos)
            .copied()
            .ok_or(XpressError::Truncated)?;
        self.pos += 1;
        Ok(b)
    }

    const fn peek(&self, n: u32) -> u32 {
        if n == 0 { 0 } else { self.window >> (32 - n) }
    }

    fn skip(&mut self, n: u32) -> Result<(), XpressError> {
        if n == 0 {
            return Ok(());
        }
        self.window <<= n;
        self.extra -= i32::try_from(n).unwrap_or(i32::MAX);
        if self.extra < 0 {
            let w = u32::from(self.word()?);
            // extra is negative here, so the shift is 1..=15
            self.window |= w << ((-self.extra) as u32);
            self.extra += 16;
        }
        Ok(())
    }
}

/// Canonical Huffman decoder (codes assigned by increasing length, then symbol value).
struct Huffman {
    /// Number of codes of each length 1..=15 (index 0 unused).
    count: [u16; MAX_CODE_LEN + 1],
    /// Symbols sorted by (length, symbol).
    symbols: [u16; SYMBOLS],
    used: usize,
}

impl Huffman {
    fn from_table(table: &[u8]) -> Result<Self, XpressError> {
        let mut lens = [0u8; SYMBOLS];
        for (i, b) in table.iter().take(TABLE_BYTES).enumerate() {
            if let Some(l) = lens.get_mut(2 * i) {
                *l = b & 0x0f;
            }
            if let Some(l) = lens.get_mut(2 * i + 1) {
                *l = b >> 4;
            }
        }
        let mut count = [0u16; MAX_CODE_LEN + 1];
        for &l in &lens {
            if l != 0
                && let Some(c) = count.get_mut(usize::from(l))
            {
                *c += 1;
            }
        }
        // Reject over-subscribed codes (Kraft sum above 1). Incomplete codes are accepted.
        let mut left: i32 = 1;
        for len in 1..=MAX_CODE_LEN {
            left <<= 1;
            left -= i32::from(count.get(len).copied().unwrap_or(0));
            if left < 0 {
                return Err(XpressError::BadTable);
            }
        }
        let mut offs = [0u16; MAX_CODE_LEN + 2];
        for len in 1..=MAX_CODE_LEN {
            let prev = offs.get(len).copied().unwrap_or(0);
            let c = count.get(len).copied().unwrap_or(0);
            if let Some(o) = offs.get_mut(len + 1) {
                *o = prev + c;
            }
        }
        let mut symbols = [0u16; SYMBOLS];
        let mut used = 0;
        for (sym, &l) in lens.iter().enumerate() {
            if l != 0 {
                let o = offs.get_mut(usize::from(l)).ok_or(XpressError::BadTable)?;
                if let Some(slot) = symbols.get_mut(usize::from(*o)) {
                    *slot = sym as u16;
                }
                *o += 1;
                used += 1;
            }
        }
        if used == 0 {
            return Err(XpressError::BadTable);
        }
        Ok(Self {
            count,
            symbols,
            used,
        })
    }

    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, XpressError> {
        let mut first: u32 = 0; // first canonical code of this length
        let mut index: u32 = 0; // index of the first symbol of this length
        for len in 1..=MAX_CODE_LEN {
            let c = u32::from(self.count.get(len).copied().unwrap_or(0));
            let code = bits.peek(len as u32);
            if code >= first && code - first < c {
                bits.skip(len as u32)?;
                let idx = (index + (code - first)) as usize;
                debug_assert!(idx < self.used);
                return self.symbols.get(idx).copied().ok_or(XpressError::BadCode);
            }
            index += c;
            first = (first + c) << 1;
        }
        Err(XpressError::BadCode)
    }
}

fn decode_chunk(body: &[u8], orig: usize, out: &mut Vec<u8>) -> Result<(), XpressError> {
    let table = body.get(..TABLE_BYTES).ok_or(XpressError::Truncated)?;
    let stream = body.get(TABLE_BYTES..).ok_or(XpressError::Truncated)?;
    let huff = Huffman::from_table(table)?;
    let mut bits = Bits::new(stream)?;
    let base = out.len();
    let end = base + orig;
    out.reserve(orig);
    while out.len() < end {
        let sym = huff.decode(&mut bits)?;
        if sym < 256 {
            out.push(sym as u8);
            continue;
        }
        let s = u32::from(sym) - 256;
        let mut len = (s & 0x0f) as usize;
        let offset_bits = s >> 4;
        if len == 15 {
            let b = bits.byte()?;
            if b == 255 {
                let lo = bits.byte()?;
                let hi = bits.byte()?;
                let mut w = usize::from(u16::from_le_bytes([lo, hi]));
                if w == 0 {
                    let b0 = bits.byte()?;
                    let b1 = bits.byte()?;
                    let b2 = bits.byte()?;
                    let b3 = bits.byte()?;
                    w = u32::from_le_bytes([b0, b1, b2, b3]) as usize;
                }
                len = w;
            } else {
                len = usize::from(b) + 15;
            }
        }
        len += 3;
        let offset = (1usize << offset_bits) | bits.peek(offset_bits) as usize;
        bits.skip(offset_bits)?;
        let have = out.len() - base;
        if offset > have || len > end - out.len() {
            return Err(XpressError::BadMatch);
        }
        let from = out.len() - offset;
        if offset >= len {
            out.extend_from_within(from..from + len);
        } else {
            for i in 0..len {
                let b = out.get(from + i).copied().ok_or(XpressError::BadMatch)?;
                out.push(b);
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stored_block() {
        let mut v = vec![4, 0, 4, 0];
        v.extend_from_slice(b"hello");
        let d = decompress_stream(&v, 100);
        assert_eq!(d.error, None);
        assert_eq!(d.data, b"hello");
        assert!(looks_like_block_stream(&v));
    }

    #[test]
    fn rejects_garbage_without_panicking() {
        for len in 0..40usize {
            let v: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            let _ = decompress_stream(&v, 1024);
        }
        assert_eq!(
            decompress_stream(&[1, 0], 10).error,
            Some(XpressError::Truncated)
        );
        // stored larger than original
        assert_eq!(
            decompress_stream(&[0, 0, 5, 0, 1, 2, 3, 4, 5, 6], 10).error,
            Some(XpressError::BadHeader)
        );
    }

    #[test]
    fn output_cap_is_enforced() {
        let mut v = vec![0xff, 0xff, 0xff, 0xff];
        v.extend(std::iter::repeat_n(7u8, 65536));
        let d = decompress_stream(&v, 1000);
        assert_eq!(d.error, Some(XpressError::TooLarge(1000)));
        assert!(d.data.is_empty());
    }
}
