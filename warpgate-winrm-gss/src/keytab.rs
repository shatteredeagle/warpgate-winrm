//! MIT keytab parser (file format version 5.2, big-endian).

use secrecy::SecretSlice;

pub const ETYPE_AES128_CTS_HMAC_SHA1_96: u16 = 17;
pub const ETYPE_AES256_CTS_HMAC_SHA1_96: u16 = 18;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeytabError {
    #[error("not a version 5.2 keytab")]
    BadVersion,
    #[error("keytab is truncated or malformed")]
    Truncated,
    #[error("keytab holds a non-UTF-8 name")]
    BadName,
}

/// One keytab record.
#[derive(Clone)]
pub struct KeytabEntry {
    pub realm: String,
    pub components: Vec<String>,
    pub kvno: u32,
    pub etype: u16,
    pub key: SecretSlice<u8>,
}

impl std::fmt::Debug for KeytabEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeytabEntry")
            .field("principal", &self.principal())
            .field("kvno", &self.kvno)
            .field("etype", &self.etype)
            .field("key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl KeytabEntry {
    /// `HTTP/host@REALM`
    pub fn principal(&self) -> String {
        format!("{}@{}", self.components.join("/"), self.realm)
    }

    pub const fn is_aes(&self) -> bool {
        matches!(
            self.etype,
            ETYPE_AES128_CTS_HMAC_SHA1_96 | ETYPE_AES256_CTS_HMAC_SHA1_96
        )
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], KeytabError> {
        let end = self.pos.checked_add(n).ok_or(KeytabError::Truncated)?;
        let out = self.data.get(self.pos..end).ok_or(KeytabError::Truncated)?;
        self.pos = end;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, KeytabError> {
        self.take(1)?.first().copied().ok_or(KeytabError::Truncated)
    }

    fn u16(&mut self) -> Result<u16, KeytabError> {
        let b: [u8; 2] = self
            .take(2)?
            .try_into()
            .map_err(|_| KeytabError::Truncated)?;
        Ok(u16::from_be_bytes(b))
    }

    fn u32(&mut self) -> Result<u32, KeytabError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| KeytabError::Truncated)?;
        Ok(u32::from_be_bytes(b))
    }

    fn i32(&mut self) -> Result<i32, KeytabError> {
        let b: [u8; 4] = self
            .take(4)?
            .try_into()
            .map_err(|_| KeytabError::Truncated)?;
        Ok(i32::from_be_bytes(b))
    }

    fn string(&mut self) -> Result<String, KeytabError> {
        let len = usize::from(self.u16()?);
        String::from_utf8(self.take(len)?.to_vec()).map_err(|_| KeytabError::BadName)
    }

    const fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }
}

/// Parse every record (all encryption types) of a keytab file.
pub fn parse(data: &[u8]) -> Result<Vec<KeytabEntry>, KeytabError> {
    let mut r = Reader { data, pos: 0 };
    if r.take(2)? != [5, 2] {
        return Err(KeytabError::BadVersion);
    }

    let mut out = Vec::new();
    while r.remaining() >= 4 {
        let size = r.i32()?;
        if size < 0 {
            // A hole left by a deleted entry.
            let hole = usize::try_from(size.unsigned_abs()).map_err(|_| KeytabError::Truncated)?;
            r.take(hole)?;
            continue;
        }
        let size = usize::try_from(size).map_err(|_| KeytabError::Truncated)?;
        let record = r.take(size)?;
        out.push(parse_record(record)?);
    }
    Ok(out)
}

fn parse_record(record: &[u8]) -> Result<KeytabEntry, KeytabError> {
    let mut r = Reader {
        data: record,
        pos: 0,
    };
    let count = usize::from(r.u16()?);
    let realm = r.string()?;
    let mut components = Vec::with_capacity(count);
    for _ in 0..count {
        components.push(r.string()?);
    }
    let _name_type = r.u32()?;
    let _timestamp = r.u32()?;
    let kvno8 = r.u8()?;
    let etype = r.u16()?;
    let key_len = usize::from(r.u16()?);
    let key = r.take(key_len)?.to_vec();
    // Optional trailing 32-bit kvno (overrides the 8-bit one).
    let kvno = if r.remaining() >= 4 {
        r.u32()?
    } else {
        u32::from(kvno8)
    };
    Ok(KeytabEntry {
        realm,
        components,
        kvno,
        etype,
        key: key.into(),
    })
}

/// Parse and keep only AES entries.
pub fn parse_aes(data: &[u8]) -> Result<Vec<KeytabEntry>, KeytabError> {
    Ok(parse(data)?
        .into_iter()
        .filter(KeytabEntry::is_aes)
        .collect())
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use secrecy::ExposeSecret as _;

    use super::*;

    fn record(
        realm: &str,
        comps: &[&str],
        kvno: u8,
        etype: u16,
        key: &[u8],
        long_kvno: Option<u32>,
    ) -> Vec<u8> {
        let mut r = Vec::new();
        r.extend((comps.len() as u16).to_be_bytes());
        r.extend((realm.len() as u16).to_be_bytes());
        r.extend(realm.as_bytes());
        for c in comps {
            r.extend((c.len() as u16).to_be_bytes());
            r.extend(c.as_bytes());
        }
        r.extend(1u32.to_be_bytes());
        r.extend(0u32.to_be_bytes());
        r.push(kvno);
        r.extend(etype.to_be_bytes());
        r.extend((key.len() as u16).to_be_bytes());
        r.extend(key);
        if let Some(k) = long_kvno {
            r.extend(k.to_be_bytes());
        }
        let mut out = (r.len() as i32).to_be_bytes().to_vec();
        out.extend(r);
        out
    }

    fn keytab(records: &[Vec<u8>]) -> Vec<u8> {
        let mut k = vec![5, 2];
        for r in records {
            k.extend(r);
        }
        k
    }

    #[test]
    fn parses_entries_and_long_kvno() {
        let kt = keytab(&[
            record(
                "EXAMPLE.TEST",
                &["HTTP", "a.example.test"],
                3,
                18,
                &[1; 32],
                Some(300),
            ),
            record(
                "EXAMPLE.TEST",
                &["HTTP", "a.example.test"],
                3,
                23,
                &[2; 16],
                None,
            ),
        ]);
        let e = parse(&kt).unwrap();
        assert_eq!(e.len(), 2);
        assert_eq!(e[0].principal(), "HTTP/a.example.test@EXAMPLE.TEST");
        assert_eq!(e[0].kvno, 300);
        assert_eq!(e[1].kvno, 3);
        assert_eq!(e[0].key.expose_secret(), &[1u8; 32]);
        assert_eq!(parse_aes(&kt).unwrap().len(), 1);
        assert!(!format!("{:?}", e[0]).contains("key: ["));
    }

    #[test]
    fn skips_holes() {
        let mut kt = keytab(&[]);
        kt.extend((-5i32).to_be_bytes());
        kt.extend([0u8; 5]);
        kt.extend(record("R", &["HTTP", "h"], 1, 17, &[9; 16], None));
        assert_eq!(parse(&kt).unwrap().len(), 1);
    }

    #[test]
    fn rejects_bad_input_without_panicking() {
        assert_eq!(parse(&[]).unwrap_err(), KeytabError::Truncated);
        assert_eq!(parse(&[5, 1]).unwrap_err(), KeytabError::BadVersion);
        let kt = keytab(&[record("R", &["HTTP", "h"], 1, 18, &[1; 32], None)]);
        for cut in 2..kt.len() {
            // Every truncation must be an error or a clean (shorter) parse, never a panic.
            let _ = parse(&kt[..cut]);
        }
        // Absurd record size.
        let mut bad = vec![5, 2];
        bad.extend(i32::MAX.to_be_bytes());
        assert!(parse(&bad).is_err());
        // Hole larger than the file.
        let mut bad = vec![5, 2];
        bad.extend(i32::MIN.to_be_bytes());
        assert!(parse(&bad).is_err());
    }
}
