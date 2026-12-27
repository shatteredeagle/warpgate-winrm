//! The Privilege Attribute Certificate ([MS-PAC]) a Windows KDC puts in a
//! service ticket.
//!
//! Warpgate only needs the user's SID from it, to bind a Kerberos credential
//! to the account that was issued the ticket and not merely to the name the
//! account had (a deleted and recreated account gets a new SID). The PAC sits
//! in the encrypted part of the ticket (`AD-IF-RELEVANT` containing
//! `AD-WIN2K-PAC`, type 128), which the acceptor decrypts with the service
//! key anyway, so nothing extra has to be asked of the KDC.
//!
//! What can be checked here:
//!
//! * The server signature (buffer 6) is a keyed checksum over the whole PAC
//!   with the service key. A PAC that does not pass was not made by a KDC that
//!   knows the service key: it is refused.
//! * The KDC signature (buffer 7) and the ticket signature (buffer 16) are
//!   made with the krbtgt key, which a service never has. They cannot be
//!   checked here, so the PAC is trusted as far as the service key is: whoever
//!   holds the service key (the keytab) can forge a ticket and a PAC for any
//!   user. That is the same trust the ticket already needs.
//!
//! The parser reads only what it needs and never panics on hostile bytes:
//! every length is checked against what is left, and the fuzz target
//! `winrm_pac` feeds it arbitrary input.
//!
//! [MS-PAC]: https://learn.microsoft.com/openspecs/windows_protocols/ms-pac

use std::fmt;
use std::str::FromStr;

use picky_krb::crypto::aes::{AesSize, checksum_sha_aes};
use time::OffsetDateTime;

/// `KERB_NON_KERB_CKSUM_SALT`, the key usage of the PAC checksums (MS-PAC 2.8)
const KEY_USAGE_PAC_CHECKSUM: i32 = 17;

const BUFFER_VALIDATION_INFO: u32 = 1;
const BUFFER_SERVER_CHECKSUM: u32 = 6;
const BUFFER_KDC_CHECKSUM: u32 = 7;
const BUFFER_CLIENT_INFO: u32 = 10;
const BUFFER_UPN_DNS_INFO: u32 = 12;
const BUFFER_TICKET_CHECKSUM: u32 = 16;
const BUFFER_ATTRIBUTES_INFO: u32 = 17;
const BUFFER_REQUESTER_SID: u32 = 18;

/// Checksum types (RFC 3962, RFC 4757)
const CKSUM_HMAC_SHA1_96_AES128: u32 = 15;
const CKSUM_HMAC_SHA1_96_AES256: u32 = 16;
const CKSUM_HMAC_MD5: u32 = 0xFFFF_FF76;

/// A PAC larger than this is not parsed. KDCs cap tickets far below it.
const MAX_PAC_BYTES: usize = 1 << 20;
/// More buffers than there are buffer types is hostile.
const MAX_BUFFERS: usize = 64;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PacError {
    #[error("the PAC is truncated or malformed")]
    Malformed,
    #[error("the PAC is larger than {MAX_PAC_BYTES} bytes")]
    TooLarge,
    #[error("the PAC has an unsupported version {0}")]
    Version(u32),
    #[error("the PAC holds {0} twice")]
    Duplicate(&'static str),
    #[error("the PAC has no server signature")]
    NoServerSignature,
    #[error("the PAC server signature uses the unsupported checksum type {0}")]
    UnsupportedChecksum(u32),
    #[error(
        "the PAC server signature does not match: it was not made with this service's key (a forged or damaged ticket, or a keytab for another password)"
    )]
    BadServerSignature,
    #[error("the PAC holds two different SIDs for the user ({0} and {1})")]
    InconsistentSid(String, String),
}

/// A security identifier, `S-1-5-21-a-b-c-rid`.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct Sid {
    pub revision: u8,
    pub authority: u64,
    pub sub_authorities: Vec<u32>,
}

impl Sid {
    /// The domain part: the SID without its last sub-authority (the RID).
    #[must_use]
    pub fn domain(&self) -> Self {
        let mut domain = self.clone();
        domain.sub_authorities.pop();
        domain
    }

    /// This domain SID with `rid` appended.
    #[must_use]
    pub fn with_rid(&self, rid: u32) -> Self {
        let mut sid = self.clone();
        sid.sub_authorities.push(rid);
        sid
    }

    /// The last sub-authority.
    pub fn rid(&self) -> Option<u32> {
        self.sub_authorities.last().copied()
    }

    /// Reads a binary SID (`SID` in MS-DTYP 2.4.2.2) from the start of `data`,
    /// returns it with the number of bytes it takes.
    pub fn parse(data: &[u8]) -> Result<(Self, usize), PacError> {
        let mut r = Reader::new(data);
        let revision = r.u8()?;
        let count = usize::from(r.u8()?);
        // an account SID has at least one sub-authority (the same rule as for
        // the text form), and a SID at most 15 (MS-DTYP)
        if revision != 1 || count == 0 || count > 15 {
            return Err(PacError::Malformed);
        }
        let authority = r
            .take(6)?
            .iter()
            .fold(0u64, |acc, byte| (acc << 8) | u64::from(*byte));
        let mut sub_authorities = Vec::with_capacity(count);
        for _ in 0..count {
            sub_authorities.push(r.u32()?);
        }
        Ok((
            Self {
                revision,
                authority,
                sub_authorities,
            },
            r.pos,
        ))
    }
}

impl fmt::Display for Sid {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "S-{}-{}", self.revision, self.authority)?;
        for sub in &self.sub_authorities {
            write!(f, "-{sub}")?;
        }
        Ok(())
    }
}

impl FromStr for Sid {
    type Err = PacError;

    /// `S-1-5-21-1-2-3-1105`; the text form an admin gets from
    /// `Get-ADUser alice | select SID`.
    fn from_str(text: &str) -> Result<Self, PacError> {
        let mut parts = text.trim().split('-');
        if !parts.next().is_some_and(|s| s.eq_ignore_ascii_case("S")) {
            return Err(PacError::Malformed);
        }
        let revision: u8 = parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or(PacError::Malformed)?;
        let authority: u64 = parts
            .next()
            .and_then(|p| p.parse().ok())
            .ok_or(PacError::Malformed)?;
        let sub_authorities: Vec<u32> = parts
            .map(|p| p.parse().map_err(|_| PacError::Malformed))
            .collect::<Result<_, _>>()?;
        if revision != 1
            || authority >= 1 << 48
            || sub_authorities.is_empty()
            || sub_authorities.len() > 15
        {
            return Err(PacError::Malformed);
        }
        Ok(Self {
            revision,
            authority,
            sub_authorities,
        })
    }
}

/// What `KERB_VALIDATION_INFO` (buffer 1) says about the user.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ValidationInfo {
    /// `EffectiveName`: the account's sAMAccountName
    pub effective_name: String,
    /// The user's RID
    pub user_id: u32,
    pub primary_group_id: u32,
    /// The SID of the domain the account is in
    pub logon_domain_id: Sid,
}

impl ValidationInfo {
    /// Domain SID plus RID: the account's SID.
    pub fn user_sid(&self) -> Sid {
        self.logon_domain_id.with_rid(self.user_id)
    }
}

/// `PAC_CLIENT_INFO` (buffer 10): who the PAC says the ticket is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClientInfo {
    /// When the ticket-granting ticket was issued (`ClientId`)
    pub auth_time: Option<OffsetDateTime>,
    pub name: String,
}

/// `UPN_DNS_INFO` (buffer 12)
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UpnDnsInfo {
    pub upn: String,
    pub dns_domain: String,
    /// Present when the KDC sends the extended form (2022 and later)
    pub sam_name: Option<String>,
    pub sid: Option<Sid>,
}

/// A PAC signature buffer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signature {
    pub kind: u32,
    pub value: Vec<u8>,
}

/// Everything the login needs from a PAC. Parsing never trusts it: see
/// [`verify_server_signature`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pac {
    pub validation_info: Option<ValidationInfo>,
    pub client_info: Option<ClientInfo>,
    pub upn_dns_info: Option<UpnDnsInfo>,
    /// `PAC_REQUESTER_SID` (buffer 18). MS-PAC 2.15 adds it to TGTs (the KB5008380 hardening),
    /// not to service tickets, so a service normally never sees it. Parsed only; it is not
    /// compared with anything and not used for any decision.
    pub requester_sid: Option<Sid>,
    /// `PAC_ATTRIBUTES_INFO` flags (buffer 17): bit 0 the PAC was requested,
    /// bit 1 it was given implicitly
    pub attributes: Option<u32>,
    pub server_signature: Option<Signature>,
    pub kdc_signature_present: bool,
    pub ticket_signature_present: bool,
}

impl Pac {
    /// The SID of the user the ticket was issued to. It is the domain SID and
    /// RID of the validation info. When the extended UPN buffer carries a SID too, it must say
    /// the same (a KDC that sends both sends the same value, so a difference means a damaged or
    /// forged PAC). The requester SID (buffer 18) is not compared: it names whoever asked for
    /// the ticket, which can legitimately be another account.
    pub fn user_sid(&self) -> Result<Option<Sid>, PacError> {
        let from_validation = self.validation_info.as_ref().map(ValidationInfo::user_sid);
        let from_upn = self.upn_dns_info.as_ref().and_then(|u| u.sid.clone());
        match (from_validation, from_upn) {
            (Some(a), Some(b)) if a != b => {
                Err(PacError::InconsistentSid(a.to_string(), b.to_string()))
            }
            (Some(sid), _) | (None, Some(sid)) => Ok(Some(sid)),
            (None, None) => Ok(None),
        }
    }
}

struct Reader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    const fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], PacError> {
        let end = self.pos.checked_add(n).ok_or(PacError::Malformed)?;
        let out = self.data.get(self.pos..end).ok_or(PacError::Malformed)?;
        self.pos = end;
        Ok(out)
    }

    fn skip(&mut self, n: usize) -> Result<(), PacError> {
        self.take(n).map(|_| ())
    }

    fn u8(&mut self) -> Result<u8, PacError> {
        self.take(1)?.first().copied().ok_or(PacError::Malformed)
    }

    fn u16(&mut self) -> Result<u16, PacError> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| PacError::Malformed)?;
        Ok(u16::from_le_bytes(b))
    }

    fn u32(&mut self) -> Result<u32, PacError> {
        let b: [u8; 4] = self.take(4)?.try_into().map_err(|_| PacError::Malformed)?;
        Ok(u32::from_le_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, PacError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| PacError::Malformed)?;
        Ok(u64::from_le_bytes(b))
    }

    /// Skips to the next multiple of four, as NDR does after a string.
    fn align4(&mut self) -> Result<(), PacError> {
        let pad = (4 - self.pos % 4) % 4;
        self.skip(pad)
    }
}

fn utf16(bytes: &[u8]) -> Result<String, PacError> {
    if bytes.len() % 2 != 0 {
        return Err(PacError::Malformed);
    }
    let units: Vec<u16> = bytes
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .collect();
    String::from_utf16(&units).map_err(|_| PacError::Malformed)
}

fn filetime(ticks: u64) -> Option<OffsetDateTime> {
    // 100 ns units since 1601-01-01; 0 and u64::MAX mean "never" in Windows
    const EPOCH_DIFFERENCE: i64 = 11_644_473_600;
    if ticks == 0 || ticks == u64::MAX {
        return None;
    }
    let seconds = i64::try_from(ticks / 10_000_000).ok()?;
    OffsetDateTime::from_unix_timestamp(seconds.checked_sub(EPOCH_DIFFERENCE)?).ok()
}

/// One entry of the PAC's buffer directory.
struct Entry {
    kind: u32,
    offset: usize,
    size: usize,
}

/// Reads and checks the directory (`PACTYPE`): the version, the buffer count,
/// and that every buffer lies inside the PAC, at an 8-byte boundary.
fn directory(pac: &[u8]) -> Result<Vec<Entry>, PacError> {
    if pac.len() > MAX_PAC_BYTES {
        return Err(PacError::TooLarge);
    }
    let mut r = Reader::new(pac);
    let count = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
    let version = r.u32()?;
    if version != 0 {
        return Err(PacError::Version(version));
    }
    if count > MAX_BUFFERS {
        return Err(PacError::Malformed);
    }
    let mut entries = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = r.u32()?;
        let size = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
        let offset = usize::try_from(r.u64()?).map_err(|_| PacError::Malformed)?;
        let end = offset.checked_add(size).ok_or(PacError::Malformed)?;
        if offset % 8 != 0 || end > pac.len() {
            return Err(PacError::Malformed);
        }
        entries.push(Entry { kind, offset, size });
    }
    // The buffers must not overlap each other or the directory itself. Harmless for the decision
    // (the signature covers the layout and only the key holder can make one), but a PAC that
    // reads one byte as two things is not one a KDC made.
    let mut spans: Vec<(usize, usize)> = entries
        .iter()
        .filter(|entry| entry.size > 0)
        .map(|entry| (entry.offset, entry.offset + entry.size))
        .collect();
    spans.sort_unstable();
    let directory_end = 8 + 16 * count;
    let mut previous_end = directory_end;
    for (start, end) in spans {
        if start < previous_end {
            return Err(PacError::Malformed);
        }
        previous_end = end;
    }
    Ok(entries)
}

fn data_of<'a>(pac: &'a [u8], entry: &Entry) -> Result<&'a [u8], PacError> {
    pac.get(entry.offset..entry.offset + entry.size)
        .ok_or(PacError::Malformed)
}

/// Parses a PAC (`PACTYPE`): the buffers needed to identify the user.
/// Unknown buffer types are skipped.
pub fn parse(pac: &[u8]) -> Result<Pac, PacError> {
    let mut out = Pac::default();
    for entry in directory(pac)? {
        let data = data_of(pac, &entry)?;
        match entry.kind {
            BUFFER_VALIDATION_INFO => {
                set_once(
                    &mut out.validation_info,
                    parse_validation_info(data)?,
                    "KERB_VALIDATION_INFO",
                )?;
            }
            BUFFER_CLIENT_INFO => {
                set_once(
                    &mut out.client_info,
                    parse_client_info(data)?,
                    "PAC_CLIENT_INFO",
                )?;
            }
            BUFFER_UPN_DNS_INFO => {
                set_once(
                    &mut out.upn_dns_info,
                    parse_upn_dns_info(data)?,
                    "UPN_DNS_INFO",
                )?;
            }
            BUFFER_REQUESTER_SID => {
                let (sid, _) = Sid::parse(data)?;
                set_once(&mut out.requester_sid, sid, "PAC_REQUESTER_SID")?;
            }
            BUFFER_ATTRIBUTES_INFO => {
                let mut b = Reader::new(data);
                let _bits = b.u32()?;
                set_once(&mut out.attributes, b.u32()?, "PAC_ATTRIBUTES_INFO")?;
            }
            BUFFER_SERVER_CHECKSUM => {
                set_once(
                    &mut out.server_signature,
                    parse_signature(data)?,
                    "the server signature",
                )?;
            }
            BUFFER_KDC_CHECKSUM => out.kdc_signature_present = true,
            BUFFER_TICKET_CHECKSUM => out.ticket_signature_present = true,
            _ => {}
        }
    }
    Ok(out)
}

fn set_once<T>(slot: &mut Option<T>, value: T, name: &'static str) -> Result<(), PacError> {
    if slot.replace(value).is_some() {
        return Err(PacError::Duplicate(name));
    }
    Ok(())
}

fn parse_signature(data: &[u8]) -> Result<Signature, PacError> {
    let mut r = Reader::new(data);
    let kind = r.u32()?;
    let len = signature_len(kind).ok_or(PacError::UnsupportedChecksum(kind))?;
    Ok(Signature {
        kind,
        value: r.take(len)?.to_vec(),
    })
}

const fn signature_len(kind: u32) -> Option<usize> {
    match kind {
        CKSUM_HMAC_SHA1_96_AES128 | CKSUM_HMAC_SHA1_96_AES256 => Some(12),
        CKSUM_HMAC_MD5 => Some(16),
        _ => None,
    }
}

fn parse_client_info(data: &[u8]) -> Result<ClientInfo, PacError> {
    let mut r = Reader::new(data);
    let auth_time = filetime(r.u64()?);
    let len = usize::from(r.u16()?);
    Ok(ClientInfo {
        auth_time,
        name: utf16(r.take(len)?)?,
    })
}

fn parse_upn_dns_info(data: &[u8]) -> Result<UpnDnsInfo, PacError> {
    let mut r = Reader::new(data);
    let upn_len = usize::from(r.u16()?);
    let upn_off = usize::from(r.u16()?);
    let dns_len = usize::from(r.u16()?);
    let dns_off = usize::from(r.u16()?);
    let flags = r.u32()?;
    let at = |offset: usize, len: usize| -> Result<&[u8], PacError> {
        data.get(offset..offset.checked_add(len).ok_or(PacError::Malformed)?)
            .ok_or(PacError::Malformed)
    };
    let upn = utf16(at(upn_off, upn_len)?)?;
    let dns_domain = utf16(at(dns_off, dns_len)?)?;
    let (mut sam_name, mut sid) = (None, None);
    // flag 0x2: SamName and Sid follow the header
    if flags & 0x2 != 0 {
        let sam_len = usize::from(r.u16()?);
        let sam_off = usize::from(r.u16()?);
        let sid_len = usize::from(r.u16()?);
        let sid_off = usize::from(r.u16()?);
        sam_name = Some(utf16(at(sam_off, sam_len)?)?);
        sid = Some(Sid::parse(at(sid_off, sid_len)?)?.0);
    }
    Ok(UpnDnsInfo {
        upn,
        dns_domain,
        sam_name,
        sid,
    })
}

/// A deferred NDR string: conformant and varying, UTF-16LE.
fn ndr_string(r: &mut Reader<'_>) -> Result<String, PacError> {
    let max = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
    let _offset = r.u32()?;
    let actual = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
    if actual > max || actual > r.data.len().saturating_sub(r.pos) / 2 {
        return Err(PacError::Malformed);
    }
    let text = utf16(r.take(actual * 2)?)?;
    r.align4()?;
    Ok(text)
}

/// `KERB_VALIDATION_INFO`, NDR-marshalled (MS-PAC 2.5, MS-RPCE 2.2.6): the
/// type serialization header, the top-level pointer, the fixed part with
/// pointers, then the pointed-to data in field order.
fn parse_validation_info(data: &[u8]) -> Result<ValidationInfo, PacError> {
    let mut r = Reader::new(data);
    // common header: version 1, little-endian (0x10), length 8, filler
    if r.u8()? != 1 || r.u8()? != 0x10 {
        return Err(PacError::Malformed);
    }
    r.skip(6)?;
    // private header: object length, filler
    r.skip(8)?;
    // referent of the top-level pointer
    if r.u32()? == 0 {
        return Err(PacError::Malformed);
    }
    // six FILETIMEs
    r.skip(48)?;
    // EffectiveName, FullName, LogonScript, ProfilePath, HomeDirectory,
    // HomeDirectoryDrive: (length, maximum length, pointer)
    let mut strings = [false; 6];
    for present in &mut strings {
        r.skip(4)?;
        *present = r.u32()? != 0;
    }
    r.skip(4)?; // LogonCount, BadPasswordCount
    let user_id = r.u32()?;
    let primary_group_id = r.u32()?;
    let group_count = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
    let groups_present = r.u32()? != 0;
    r.skip(4 + 16)?; // UserFlags, UserSessionKey
    let mut more_strings = [false; 2]; // LogonServer, LogonDomainName
    for present in &mut more_strings {
        r.skip(4)?;
        *present = r.u32()? != 0;
    }
    let domain_sid_present = r.u32()? != 0;
    // Reserved1[2], UserAccountControl, Reserved3[7], SidCount, ExtraSids,
    // ResourceGroupDomainSid, ResourceGroupCount, ResourceGroupIds
    r.skip(8 + 4 + 28 + 4 + 4 + 4 + 4 + 4)?;

    let mut effective_name = String::new();
    for (index, present) in strings.iter().enumerate() {
        if *present {
            let text = ndr_string(&mut r)?;
            if index == 0 {
                effective_name = text;
            }
        }
    }
    if groups_present {
        let max = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
        if max < group_count || max > r.data.len().saturating_sub(r.pos) / 8 {
            return Err(PacError::Malformed);
        }
        r.skip(max * 8)?;
    }
    for present in more_strings {
        if present {
            ndr_string(&mut r)?;
        }
    }
    if !domain_sid_present {
        return Err(PacError::Malformed);
    }
    // the SID is a conformant structure: the sub-authority count comes first
    let max = usize::try_from(r.u32()?).map_err(|_| PacError::Malformed)?;
    let rest = r.data.get(r.pos..).ok_or(PacError::Malformed)?;
    let (logon_domain_id, _) = Sid::parse(rest)?;
    if max != logon_domain_id.sub_authorities.len() {
        return Err(PacError::Malformed);
    }
    Ok(ValidationInfo {
        effective_name,
        user_id,
        primary_group_id,
        logon_domain_id,
    })
}

/// What the PAC of a ticket says about its client, once the PAC is known to
/// come from a KDC that knows the service key and to describe the ticket's own
/// client.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacIdentity {
    /// Domain SID and RID of the account
    pub user_sid: Sid,
    /// `PAC_REQUESTER_SID`, when the PAC has one (MS-PAC 2.15 puts it in TGTs, so a service
    /// ticket normally has none). Informational: nothing compares it or acts on it, and it does
    /// not identify delegated (S4U) tickets. That marker is `S4U_DELEGATION_INFO` (buffer 11),
    /// which Warpgate does not parse.
    pub requester_sid: Option<Sid>,
    /// `EffectiveName`
    pub account_name: String,
    pub upn: Option<String>,
}

/// What a ticket's PAC amounts to for the login.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PacStatus {
    /// The ticket carries no PAC (a KDC that does not make them, or a ticket
    /// issued without one)
    Absent,
    /// The server signature is valid and the PAC describes the ticket's client
    Verified(PacIdentity),
    /// The server signature is valid but the PAC cannot be used (not
    /// understood, inconsistent, or not about the ticket's client)
    Unusable(String),
    /// Like [`PacStatus::Unusable`] (valid server signature, but the PAC is not about the ticket's
    /// client or is inconsistent), but a user SID could still be read from it. A credential bound
    /// to another SID is refused on this, whatever `require_pac` says: the SID is the identity the
    /// ticket vouches for, so a mismatch is never ignorable.
    UnusableWithSid { reason: String, user_sid: Sid },
}

/// Checks a ticket's PAC. A server signature that does not verify is an
/// error (the ticket must be refused); anything else that is wrong with the
/// PAC makes it [`PacStatus::Unusable`]. `cname` and `auth_time` are the
/// ticket's own client name and authentication time, which the PAC must
/// repeat in `PAC_CLIENT_INFO` (MS-PAC 2.7).
pub fn examine(
    pac: &[u8],
    key: &[u8],
    key_etype: u16,
    cname: &[String],
    auth_time: Option<OffsetDateTime>,
) -> Result<PacStatus, PacError> {
    verify_server_signature(pac, key, key_etype)?;
    Ok(match identity(pac, cname, auth_time) {
        Ok(identity) => PacStatus::Verified(identity),
        Err((reason, Some(user_sid))) => PacStatus::UnusableWithSid { reason, user_sid },
        Err((reason, None)) => PacStatus::Unusable(reason),
    })
}

fn identity(
    pac: &[u8],
    cname: &[String],
    auth_time: Option<OffsetDateTime>,
) -> Result<PacIdentity, (String, Option<Sid>)> {
    let parsed = parse(pac).map_err(|e| (e.to_string(), None))?;
    let user_sid = parsed
        .user_sid()
        .map_err(|e| (e.to_string(), None))?
        .ok_or_else(|| ("the PAC holds no user SID".to_owned(), None))?;
    let sid = Some(user_sid.clone());
    let client = parsed
        .client_info
        .as_ref()
        .ok_or_else(|| ("the PAC has no client information".to_owned(), sid.clone()))?;
    let ticket_name = cname.join("/");
    if !client.name.eq_ignore_ascii_case(&ticket_name) {
        return Err((
            format!(
                "the PAC is for {} but the ticket is for {ticket_name}",
                client.name
            ),
            sid,
        ));
    }
    if let (Some(in_pac), Some(in_ticket)) = (client.auth_time, auth_time)
        && in_pac.unix_timestamp() != in_ticket.unix_timestamp()
    {
        return Err((
            "the PAC's authentication time is not the ticket's".to_owned(),
            sid,
        ));
    }
    Ok(PacIdentity {
        user_sid,
        requester_sid: parsed.requester_sid,
        account_name: parsed.validation_info.map_or_default(|v| v.effective_name),
        upn: parsed.upn_dns_info.map(|u| u.upn),
    })
}

/// Checks the server signature of `pac` (the exact bytes from the ticket)
/// with the service key. `key_etype` is the key's encryption type (17 or 18).
///
/// The checksum is computed over the whole PAC with the signature values of
/// the server and KDC signature buffers zeroed (MS-PAC 2.8.1). Whether the
/// checksum type matches the key is part of the check: a PAC signed for an
/// AES256 key is not accepted for an AES128 one.
pub fn verify_server_signature(pac: &[u8], key: &[u8], key_etype: u16) -> Result<(), PacError> {
    let entries = directory(pac)?;
    let mut signature = None;
    for entry in &entries {
        if entry.kind == BUFFER_SERVER_CHECKSUM {
            set_once(
                &mut signature,
                parse_signature(data_of(pac, entry)?)?,
                "the server signature",
            )?;
        }
    }
    let signature = signature.ok_or(PacError::NoServerSignature)?;
    let (size, expected_kind) = match key_etype {
        18 => (AesSize::Aes256, CKSUM_HMAC_SHA1_96_AES256),
        17 => (AesSize::Aes128, CKSUM_HMAC_SHA1_96_AES128),
        _ => return Err(PacError::UnsupportedChecksum(signature.kind)),
    };
    if signature.kind != expected_kind {
        return Err(PacError::UnsupportedChecksum(signature.kind));
    }
    // the signature values of the server and KDC buffers count as zero (the
    // 4-byte type stays; what follows the value in the KDC buffer, an RODC
    // identifier, is not part of the checksum either)
    let mut zeroed = pac.to_vec();
    for entry in entries
        .iter()
        .filter(|e| e.kind == BUFFER_SERVER_CHECKSUM || e.kind == BUFFER_KDC_CHECKSUM)
    {
        zeroed
            .get_mut(entry.offset + 4..entry.offset + entry.size)
            .ok_or(PacError::Malformed)?
            .fill(0);
    }
    let computed = checksum_sha_aes(key, KEY_USAGE_PAC_CHECKSUM, &zeroed, &size)
        .map_err(|_| PacError::BadServerSignature)?;
    if constant_time_eq(&computed, &signature.value) {
        Ok(())
    } else {
        Err(PacError::BadServerSignature)
    }
}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// Builders of PACs for tests (and for `mint_pac_token`, which makes logins
/// with chosen SIDs for end-to-end tests). Not for production use.
#[cfg(any(test, feature = "test-util"))]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing,
    clippy::cast_possible_truncation
)]
pub mod testing {
    use super::*;

    /// The pieces of a PAC a test wants to build.
    pub struct Spec {
        pub name: String,
        pub rid: u32,
        pub domain: Sid,
        /// The ticket's authentication time as a FILETIME
        pub auth_time: u64,
        pub requester: Option<Sid>,
        pub upn_sid: Option<Sid>,
    }

    pub fn domain_sid() -> Sid {
        "S-1-5-21-1111111111-2222222222-3333333333-0"
            .parse::<Sid>()
            .map(|s| s.domain())
            .unwrap()
    }

    pub fn spec() -> Spec {
        Spec {
            name: "alice".to_owned(),
            rid: 1105,
            domain: domain_sid(),
            auth_time: 134_100_000_000_000_000,
            requester: None,
            upn_sid: None,
        }
    }

    fn put_string(out: &mut Vec<u8>, text: &str) {
        let units: Vec<u16> = text.encode_utf16().collect();
        let n = units.len() as u32;
        out.extend(n.to_le_bytes());
        out.extend(0u32.to_le_bytes());
        out.extend(n.to_le_bytes());
        for u in units {
            out.extend(u.to_le_bytes());
        }
        while out.len() % 4 != 0 {
            out.push(0);
        }
    }

    pub fn sid_bytes(sid: &Sid) -> Vec<u8> {
        let mut out = vec![sid.revision, sid.sub_authorities.len() as u8];
        out.extend(&sid.authority.to_be_bytes()[2..]);
        for sub in &sid.sub_authorities {
            out.extend(sub.to_le_bytes());
        }
        out
    }

    fn rpc_string(len_chars: usize, present: bool) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend(((len_chars * 2) as u16).to_le_bytes());
        out.extend(((len_chars * 2) as u16).to_le_bytes());
        out.extend((if present { 0x0002_0000u32 } else { 0 }).to_le_bytes());
        out
    }

    pub fn validation_info(spec: &Spec) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend(0x0002_0000u32.to_le_bytes()); // top-level referent
        body.extend([0u8; 48]); // times
        body.extend(rpc_string(spec.name.len(), true)); // EffectiveName
        for _ in 0..4 {
            body.extend(rpc_string(0, false));
        }
        body.extend(rpc_string(0, false)); // HomeDirectoryDrive
        body.extend([0u8; 4]); // counts
        body.extend(spec.rid.to_le_bytes());
        body.extend(513u32.to_le_bytes()); // primary group
        body.extend(1u32.to_le_bytes()); // GroupCount
        body.extend(0x0002_0004u32.to_le_bytes()); // GroupIds ptr
        body.extend(0x20u32.to_le_bytes()); // UserFlags
        body.extend([0u8; 16]);
        body.extend(rpc_string(3, true)); // LogonServer
        body.extend(rpc_string(3, true)); // LogonDomainName
        body.extend(0x0002_0008u32.to_le_bytes()); // LogonDomainId
        body.extend([0u8; 8 + 4 + 28]);
        body.extend([0u8; 4 + 4 + 4 + 4 + 4]);
        assert_eq!(body.len(), 4 + 216);
        put_string(&mut body, &spec.name);
        // GroupIds: one group
        body.extend(1u32.to_le_bytes());
        body.extend(513u32.to_le_bytes());
        body.extend(7u32.to_le_bytes());
        put_string(&mut body, "DC");
        put_string(&mut body, "EXAMPLE");
        body.extend((spec.domain.sub_authorities.len() as u32).to_le_bytes());
        body.extend(sid_bytes(&spec.domain));

        let mut out = vec![1, 0x10, 8, 0, 0xCC, 0xCC, 0xCC, 0xCC];
        out.extend((body.len() as u32).to_le_bytes());
        out.extend([0u8; 4]);
        out.extend(body);
        while out.len() % 8 != 0 {
            out.push(0);
        }
        out
    }

    fn client_info(spec: &Spec) -> Vec<u8> {
        let mut out = spec.auth_time.to_le_bytes().to_vec();
        let name: Vec<u8> = spec
            .name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        out.extend((name.len() as u16).to_le_bytes());
        out.extend(name);
        out
    }

    fn upn_dns_info(spec: &Spec) -> Vec<u8> {
        let upn: Vec<u8> = format!("{}@example.test", spec.name)
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let dns: Vec<u8> = "EXAMPLE.TEST"
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let sam: Vec<u8> = spec
            .name
            .encode_utf16()
            .flat_map(u16::to_le_bytes)
            .collect();
        let extended = spec.upn_sid.is_some();
        let header = if extended { 20 } else { 12 };
        let upn_off = header;
        let dns_off = upn_off + upn.len();
        let sam_off = dns_off + dns.len();
        let sid = spec.upn_sid.as_ref().map_or_default(sid_bytes);
        let sid_off = sam_off + sam.len();
        let mut out = Vec::new();
        out.extend((upn.len() as u16).to_le_bytes());
        out.extend((upn_off as u16).to_le_bytes());
        out.extend((dns.len() as u16).to_le_bytes());
        out.extend((dns_off as u16).to_le_bytes());
        out.extend((if extended { 2u32 } else { 0 }).to_le_bytes());
        if extended {
            out.extend((sam.len() as u16).to_le_bytes());
            out.extend((sam_off as u16).to_le_bytes());
            out.extend((sid.len() as u16).to_le_bytes());
            out.extend((sid_off as u16).to_le_bytes());
        }
        out.extend(upn);
        out.extend(dns);
        if extended {
            out.extend(sam);
            out.extend(sid);
        }
        out
    }

    /// A PAC with the buffers the spec asks for and a server signature made
    /// with `key` (AES256), or a zero signature when `key` is `None`.
    pub fn build(spec: &Spec, key: Option<&[u8]>) -> Vec<u8> {
        let mut buffers: Vec<(u32, Vec<u8>)> = vec![
            (BUFFER_VALIDATION_INFO, validation_info(spec)),
            (BUFFER_CLIENT_INFO, client_info(spec)),
            (BUFFER_UPN_DNS_INFO, upn_dns_info(spec)),
        ];
        if let Some(requester) = &spec.requester {
            buffers.push((BUFFER_REQUESTER_SID, sid_bytes(requester)));
        }
        let mut server = CKSUM_HMAC_SHA1_96_AES256.to_le_bytes().to_vec();
        server.extend([0u8; 12]);
        buffers.push((BUFFER_SERVER_CHECKSUM, server));
        let mut kdc = CKSUM_HMAC_SHA1_96_AES256.to_le_bytes().to_vec();
        kdc.extend([0u8; 12]);
        buffers.push((BUFFER_KDC_CHECKSUM, kdc));

        let directory = 8 + buffers.len() * 16;
        let mut out = Vec::new();
        out.extend((buffers.len() as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        let mut offset = directory;
        for (kind, data) in &buffers {
            out.extend(kind.to_le_bytes());
            out.extend((data.len() as u32).to_le_bytes());
            out.extend((offset as u64).to_le_bytes());
            offset += data.len().div_ceil(8) * 8;
        }
        for (_, data) in &buffers {
            out.extend(data);
            while out.len() % 8 != 0 {
                out.push(0);
            }
        }
        if let Some(key) = key {
            let signature =
                checksum_sha_aes(key, KEY_USAGE_PAC_CHECKSUM, &out, &AesSize::Aes256).unwrap();
            // the server buffer's value
            let at = directory
                + buffers[..3 + usize::from(spec.requester.is_some())]
                    .iter()
                    .map(|(_, d)| d.len().div_ceil(8) * 8)
                    .sum::<usize>()
                + 4;
            out[at..at + 12].copy_from_slice(&signature);
        }
        out
    }
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::testing::{build, domain_sid, sid_bytes, spec};
    use super::*;

    #[test]
    fn a_pac_gives_the_user_sid() {
        let pac = parse(&build(&spec(), None)).unwrap();
        let info = pac.validation_info.as_ref().unwrap();
        assert_eq!(info.effective_name, "alice");
        assert_eq!(info.user_id, 1105);
        assert_eq!(info.primary_group_id, 513);
        assert_eq!(
            pac.user_sid().unwrap().unwrap().to_string(),
            "S-1-5-21-1111111111-2222222222-3333333333-1105"
        );
        let client = pac.client_info.as_ref().unwrap();
        assert_eq!(client.name, "alice");
        assert!(client.auth_time.is_some());
        let upn = pac.upn_dns_info.as_ref().unwrap();
        assert_eq!(upn.upn, "alice@example.test");
        assert_eq!(upn.dns_domain, "EXAMPLE.TEST");
        assert!(upn.sid.is_none());
        assert!(pac.kdc_signature_present);
    }

    #[test]
    fn overlapping_buffers_are_refused() {
        let pac = build(&spec(), None);
        assert!(parse(&pac).is_ok());
        // point the second buffer of the directory at the first one's offset
        let mut bad = pac.clone();
        let first_offset = u64::from_le_bytes(bad[16..24].try_into().unwrap());
        bad[8 + 16 + 8..8 + 16 + 16].copy_from_slice(&first_offset.to_le_bytes());
        assert!(matches!(parse(&bad), Err(PacError::Malformed)));
        // a buffer that starts inside the directory
        let mut bad = pac;
        bad[16..24].copy_from_slice(&8u64.to_le_bytes());
        assert!(matches!(parse(&bad), Err(PacError::Malformed)));
    }

    #[test]
    fn the_requester_sid_is_read_but_never_compared_with_the_user_sid() {
        // pins what the docs say: informational only, no check
        let mut s = spec();
        let requester = domain_sid().with_rid(4242);
        s.requester = Some(requester.clone());
        let pac = parse(&build(&s, None)).unwrap();
        assert_eq!(pac.requester_sid.as_ref(), Some(&requester));
        let user = pac.user_sid().unwrap();
        assert_eq!(user, Some(domain_sid().with_rid(1105)));
        assert_ne!(user, Some(requester));
    }

    #[test]
    fn the_extended_upn_buffer_and_the_requester_sid_are_read() {
        let mut s = spec();
        let sid = domain_sid().with_rid(1105);
        s.upn_sid = Some(sid.clone());
        s.requester = Some(sid.clone());
        let pac = parse(&build(&s, None)).unwrap();
        let upn = pac.upn_dns_info.as_ref().unwrap();
        assert_eq!(upn.sam_name.as_deref(), Some("alice"));
        assert_eq!(upn.sid.as_ref(), Some(&sid));
        assert_eq!(pac.requester_sid.as_ref(), Some(&sid));
        assert_eq!(pac.user_sid().unwrap(), Some(sid));
    }

    #[test]
    fn two_different_sids_in_one_pac_are_refused() {
        let mut s = spec();
        s.upn_sid = Some(domain_sid().with_rid(1106));
        let pac = parse(&build(&s, None)).unwrap();
        assert!(matches!(pac.user_sid(), Err(PacError::InconsistentSid(..))));
    }

    #[test]
    fn the_server_signature_is_checked_with_the_service_key() {
        let key = [7u8; 32];
        let pac = build(&spec(), Some(&key));
        assert_eq!(verify_server_signature(&pac, &key, 18), Ok(()));
        // another key
        assert_eq!(
            verify_server_signature(&pac, &[8u8; 32], 18),
            Err(PacError::BadServerSignature)
        );
        // a PAC that was altered after signing: another RID
        let mut other = spec();
        other.rid = 500;
        let mut forged = build(&other, Some(&[9u8; 32]));
        let signature_of_alice = pac[pac.len() - 8 * 3 - 12..].to_vec();
        let _ = signature_of_alice;
        assert_eq!(
            verify_server_signature(&forged, &key, 18),
            Err(PacError::BadServerSignature)
        );
        // flip one byte of a signed PAC (the RID)
        let mut tampered = pac.clone();
        let rid_at = tampered
            .windows(4)
            .position(|w| w == 1105u32.to_le_bytes())
            .unwrap();
        tampered[rid_at] ^= 1;
        assert_eq!(
            verify_server_signature(&tampered, &key, 18),
            Err(PacError::BadServerSignature)
        );
        // no signature at all
        forged.truncate(8);
        assert!(verify_server_signature(&forged, &key, 18).is_err());
        // the checksum type must match the key
        assert!(matches!(
            verify_server_signature(&pac, &key[..16], 17),
            Err(PacError::UnsupportedChecksum(_))
        ));
    }

    #[test]
    fn a_pac_must_describe_the_ticket_it_is_in() {
        let key = [7u8; 32];
        let pac = build(&spec(), Some(&key));
        let auth_time = OffsetDateTime::from_unix_timestamp(1_765_526_400).ok();
        let alice = vec!["alice".to_owned()];
        let status = examine(&pac, &key, 18, &alice, auth_time).unwrap();
        let PacStatus::Verified(identity) = status else {
            panic!("{status:?}");
        };
        assert_eq!(identity.user_sid.rid(), Some(1105));
        assert_eq!(identity.account_name, "alice");
        assert_eq!(identity.upn.as_deref(), Some("alice@example.test"));
        // the user name is compared without regard to case
        assert!(matches!(
            examine(&pac, &key, 18, &["ALICE".to_owned()], auth_time),
            Ok(PacStatus::Verified(_))
        ));
        // a PAC for another user than the ticket's
        let bob = vec!["bob".to_owned()];
        assert!(matches!(
            examine(&pac, &key, 18, &bob, auth_time),
            Ok(PacStatus::UnusableWithSid { reason, user_sid }) if reason.contains("but the ticket is for bob") && user_sid.rid() == Some(1105)
        ));
        // another authentication time
        let later = OffsetDateTime::from_unix_timestamp(1_765_526_401).ok();
        assert!(matches!(
            examine(&pac, &key, 18, &alice, later),
            Ok(PacStatus::UnusableWithSid { .. })
        ));
        // a signature made with another key is an error, not Unusable
        assert_eq!(
            examine(&pac, &[1u8; 32], 18, &alice, auth_time),
            Err(PacError::BadServerSignature)
        );
        // a signed PAC that cannot be read is Unusable, and still refused
        // for a bound credential by the caller
        let mut broken = build(&spec(), None);
        let validation = directory(&broken).unwrap()[0].offset;
        broken[validation] ^= 0xff; // the NDR header version
        let resigned = {
            let mut zeroed = broken.clone();
            for entry in directory(&zeroed).unwrap() {
                if entry.kind == BUFFER_SERVER_CHECKSUM || entry.kind == BUFFER_KDC_CHECKSUM {
                    zeroed[entry.offset + 4..entry.offset + entry.size].fill(0);
                }
            }
            let signature =
                checksum_sha_aes(&key, KEY_USAGE_PAC_CHECKSUM, &zeroed, &AesSize::Aes256).unwrap();
            let server = directory(&broken)
                .unwrap()
                .into_iter()
                .find(|e| e.kind == BUFFER_SERVER_CHECKSUM)
                .unwrap();
            broken[server.offset + 4..server.offset + 16].copy_from_slice(&signature);
            broken
        };
        assert!(matches!(
            examine(&resigned, &key, 18, &alice, auth_time),
            Ok(PacStatus::Unusable(_))
        ));
    }

    /// A PAC with the layout of one issued by a Windows Server KDC for a
    /// service ticket for alice, with a synthetic domain (see
    /// `tests/fixtures/remint_pac.py`). The signatures are placeholders:
    /// they parse but do not verify.
    const LAB_ALICE: &[u8] = include_bytes!("../tests/fixtures/lab-alice.pac");

    #[test]
    fn a_pac_laid_out_like_a_windows_kdc_one_is_read() {
        let pac = parse(LAB_ALICE).unwrap();
        let sid = pac.user_sid().unwrap().unwrap();
        assert_eq!(
            sid.to_string(),
            "S-1-5-21-1111111111-2222222222-3333333333-1103"
        );
        assert_eq!(
            sid.domain().to_string(),
            "S-1-5-21-1111111111-2222222222-3333333333"
        );
        let info = pac.validation_info.unwrap();
        assert_eq!(info.effective_name, "alice");
        assert_eq!(info.user_id, 1103);
        assert_eq!(info.primary_group_id, 513);
        let client = pac.client_info.unwrap();
        assert_eq!(client.name, "alice");
        assert_eq!(client.auth_time.unwrap().unix_timestamp(), 1_798_043_763);
        let upn = pac.upn_dns_info.unwrap();
        // the names are the synthetic ones of the fixture
        assert_eq!(upn.upn, "alice@example.test");
        assert_eq!(upn.dns_domain, "EXAMPLE.TEST");
        assert_eq!(upn.sam_name.as_deref(), Some("alice"));
        // the KDC and ticket signatures are present and cannot be checked here
        let signature = pac.server_signature.unwrap();
        assert_eq!(signature.kind, CKSUM_HMAC_SHA1_96_AES256);
        assert_eq!(signature.value.len(), 12);
        assert!(pac.kdc_signature_present && pac.ticket_signature_present);
    }

    #[test]
    fn sids_round_trip_through_text() {
        let text = "S-1-5-21-1111111111-2222222222-3333333333-1105";
        let sid: Sid = text.parse().unwrap();
        assert_eq!(sid.to_string(), text);
        assert_eq!(sid.rid(), Some(1105));
        assert_eq!(
            sid.domain().to_string(),
            "S-1-5-21-1111111111-2222222222-3333333333"
        );
        let (parsed, used) = Sid::parse(&sid_bytes(&sid)).unwrap();
        assert_eq!(parsed, sid);
        assert_eq!(used, 8 + 5 * 4);
        for bad in [
            "",
            "S",
            "S-1",
            "S-2-5-21-1",
            "S-1-5-x",
            "X-1-5-21-1",
            "S-1-5-21-99999999999",
        ] {
            assert!(bad.parse::<Sid>().is_err(), "{bad}");
        }
    }

    /// Found by the `pac` fuzz target: a binary SID without sub-authorities
    /// was read, but its text form `S-1-17196646400` is not accepted back.
    #[test]
    fn a_sid_without_sub_authorities_is_refused() {
        let found = [
            0x01, 0x00, 0x00, 0x04, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00,
            0x00, 0x00, 0x4f, 0x04, 0x00, 0x00,
        ];
        assert_eq!(Sid::parse(&found), Err(PacError::Malformed));
        assert_eq!(
            Sid::parse(&[1, 0, 0, 0, 0, 0, 0, 5]),
            Err(PacError::Malformed)
        );
        assert!("S-1-5".parse::<Sid>().is_err());
        assert!(Sid::parse(&[1, 1, 0, 0, 0, 0, 0, 5, 18, 0, 0, 0]).is_ok());
    }

    #[test]
    fn hostile_bytes_are_errors_not_panics() {
        let good = build(&spec(), Some(&[7u8; 32]));
        // every truncation and every single-byte corruption
        for cut in 0..good.len() {
            let _ = parse(&good[..cut]);
            let _ = verify_server_signature(&good[..cut], &[7u8; 32], 18);
        }
        for at in 0..good.len() {
            let mut bad = good.clone();
            bad[at] = bad[at].wrapping_add(0x55);
            let _ = parse(&bad);
            let _ = verify_server_signature(&bad, &[7u8; 32], 18);
        }
        // absurd counts and sizes
        let mut huge = vec![0xFF, 0xFF, 0xFF, 0x7F, 0, 0, 0, 0];
        huge.extend([0xFF; 64]);
        assert!(parse(&huge).is_err());
        assert!(parse(&[]).is_err());
        assert_eq!(parse(&[0; 4]), Err(PacError::Malformed));
        assert_eq!(parse(&[0, 0, 0, 0, 1, 0, 0, 0]), Err(PacError::Version(1)));
    }
}
