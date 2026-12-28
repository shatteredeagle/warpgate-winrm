//! Makes Kerberos logins for tests: a service ticket sealed with a service
//! key, holding a PAC with the SIDs a test chooses, and the AP-REQ around it.
//! No KDC is involved: the acceptor only needs the service key to open it.
//! Not for production use (feature `test-util`).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use picky_asn1::bit_string::BitString;
use picky_asn1::date::GeneralizedTime;
use picky_asn1::restricted_string::Ia5String;
use picky_asn1::wrapper::{
    Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
    ExplicitContextTag3, ExplicitContextTag4, ExplicitContextTag5, ExplicitContextTag7,
    ExplicitContextTag10, GeneralStringAsn1, GeneralizedTimeAsn1, IntegerAsn1, OctetStringAsn1,
    Optional,
};
use picky_krb::constants::gss_api::AP_REQ_TOKEN_ID;
use picky_krb::constants::key_usages::{AP_REQ_AUTHENTICATOR, TICKET_REP};
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{
    ApOptions, AuthenticatorInner, AuthorizationDataInner, EncTicketPart, EncTicketPartInner,
    EncryptedData, EncryptionKey, KerberosFlags, PrincipalName, Ticket, TicketInner,
    TransitedEncoding,
};
use picky_krb::gss_api::{ApplicationTag0, KrbMessage};
use picky_krb::messages::{ApReq, ApReqInner};
use time::OffsetDateTime;

use crate::pac::Sid;
use crate::pac::testing::{Spec, build};

/// The session key every minted ticket carries.
pub const SESSION_KEY: [u8; 32] = [5; 32];

/// What the PAC of a minted ticket looks like.
#[derive(Clone, Debug)]
pub enum PacKind {
    /// The ticket has no authorization data
    None,
    /// A PAC signed with this AES256 key (the service key for a valid one)
    SignedWith(Vec<u8>),
    /// The PAC is placed straight in the authorization data
    /// (not wrapped in `AD-IF-RELEVANT`), signed with the service key
    Unwrapped,
    /// Two PACs (both signed with the service key): a KDC never does this
    Twice,
    /// A valid PAC after an authorization-data element whose type does not
    /// fit an `i64`
    AfterOddElement,
}

/// A login to make.
#[derive(Clone, Debug)]
pub struct TicketSpec {
    /// `["HTTP", "warpgate.example.test"]`
    pub service: Vec<String>,
    pub realm: String,
    pub kvno: u8,
    /// AES256 service key (32 bytes)
    pub service_key: Vec<u8>,
    /// The client's name in the ticket and the authenticator
    pub client: String,
    pub domain: Sid,
    pub rid: u32,
    /// What the PAC holds as `EffectiveName`; the client name when `None`
    pub pac_name: Option<String>,
    pub pac: PacKind,
    /// The ticket's authentication time (unix seconds)
    pub auth_time: i64,
    /// The authenticator's time (unix seconds) and microseconds; make them
    /// differ between logins, the acceptor refuses a repeated authenticator
    pub ctime: i64,
    pub cusec: u32,
}

fn name(text: &str) -> GeneralStringAsn1 {
    GeneralStringAsn1::from(Ia5String::from_string(text.to_owned()).unwrap())
}

fn principal(parts: &[String]) -> PrincipalName {
    PrincipalName {
        name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![1])),
        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(
            parts.iter().map(|p| name(p)).collect::<Vec<_>>(),
        )),
    }
}

fn time(unix: i64) -> GeneralizedTimeAsn1 {
    GeneralizedTimeAsn1::from(GeneralizedTime::from(
        OffsetDateTime::from_unix_timestamp(unix).unwrap(),
    ))
}

fn element(kind: u8, data: Vec<u8>) -> AuthorizationDataInner {
    AuthorizationDataInner {
        ad_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![kind])),
        ad_data: ExplicitContextTag1::from(OctetStringAsn1::from(data)),
    }
}

/// A PAC wrapped the way a KDC does it: `AD-IF-RELEVANT` around `AD-WIN2K-PAC`.
fn if_relevant(pac: Vec<u8>) -> AuthorizationDataInner {
    let inner = Asn1SequenceOf::from(vec![element(128, pac)]);
    element(1, picky_asn1_der::to_vec(&inner).unwrap())
}

fn encrypted(key: &[u8], usage: i32, kvno: Option<u8>, plain: &[u8]) -> EncryptedData {
    EncryptedData {
        etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![18])),
        kvno: Optional::from(kvno.map(|k| ExplicitContextTag1::from(IntegerAsn1::from(vec![k])))),
        cipher: ExplicitContextTag2::from(OctetStringAsn1::from(
            CipherSuite::Aes256CtsHmacSha196
                .cipher()
                .encrypt(key, usage, plain)
                .unwrap(),
        )),
    }
}

/// Departures from an ordinary login, for testing what the acceptor does with each.
#[derive(Clone, Debug, Default)]
pub struct Variant {
    /// The value of the authenticator's GSS checksum (type 0x8003); none by default
    pub gss_checksum: Option<Vec<u8>>,
    /// Ask for no mutual authentication
    pub no_mutual: bool,
}

/// A well-formed value of the GSS checksum (RFC 4121 section 4.1.1) carrying `bnd`.
pub fn gss_checksum(bnd: [u8; 16]) -> Vec<u8> {
    let mut value = vec![16, 0, 0, 0];
    value.extend_from_slice(&bnd);
    // flags
    value.extend_from_slice(&[0; 4]);
    value
}

/// The AP-REQ of a login.
pub fn ap_req(spec: &TicketSpec) -> ApReq {
    ap_req_with(spec, &Variant::default())
}

/// The AP-REQ of a login, with the departures of `variant`.
pub fn ap_req_with(spec: &TicketSpec, variant: &Variant) -> ApReq {
    let authorization_data = match &spec.pac {
        PacKind::None => None,
        kind => {
            let key = match kind {
                PacKind::SignedWith(key) => key.clone(),
                _ => spec.service_key.clone(),
            };
            let pac = build(
                &Spec {
                    name: spec.pac_name.clone().unwrap_or_else(|| spec.client.clone()),
                    rid: spec.rid,
                    domain: spec.domain.clone(),
                    auth_time: u64::try_from(spec.auth_time + 11_644_473_600).unwrap() * 10_000_000,
                    requester: None,
                    upn_sid: None,
                },
                Some(&key),
            );
            Some(match kind {
                PacKind::Unwrapped => vec![element(128, pac)],
                PacKind::Twice => vec![if_relevant(pac.clone()), element(128, pac)],
                PacKind::AfterOddElement => vec![
                    AuthorizationDataInner {
                        ad_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![
                            1, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                        ])),
                        ad_data: ExplicitContextTag1::from(OctetStringAsn1::from(vec![1, 2, 3])),
                    },
                    if_relevant(pac),
                ],
                _ => vec![if_relevant(pac)],
            })
        }
    };
    let part = EncTicketPart::from(EncTicketPartInner {
        flags: ExplicitContextTag0::from(KerberosFlags::from(BitString::with_bytes(vec![
            0, 0, 0, 0,
        ]))),
        key: ExplicitContextTag1::from(EncryptionKey {
            key_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![18])),
            key_value: ExplicitContextTag1::from(OctetStringAsn1::from(SESSION_KEY.to_vec())),
        }),
        crealm: ExplicitContextTag2::from(name(&spec.realm)),
        cname: ExplicitContextTag3::from(principal(std::slice::from_ref(&spec.client))),
        transited: ExplicitContextTag4::from(TransitedEncoding {
            tr_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![0])),
            contents: ExplicitContextTag1::from(OctetStringAsn1::from(Vec::new())),
        }),
        auth_time: ExplicitContextTag5::from(time(spec.auth_time)),
        starttime: Optional::from(None),
        endtime: ExplicitContextTag7::from(time(spec.auth_time + 36_000)),
        renew_till: Optional::from(None),
        caddr: Optional::from(None),
        authorization_data: Optional::from(
            authorization_data
                .map(|elements| ExplicitContextTag10::from(Asn1SequenceOf::from(elements))),
        ),
    });
    let ticket = Ticket::from(TicketInner {
        tkt_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
        realm: ExplicitContextTag1::from(name(&spec.realm)),
        sname: ExplicitContextTag2::from(principal(&spec.service)),
        enc_part: ExplicitContextTag3::from(encrypted(
            &spec.service_key,
            TICKET_REP,
            Some(spec.kvno),
            &picky_asn1_der::to_vec(&part).unwrap(),
        )),
    });
    let authenticator = picky_krb::data_types::Authenticator::from(AuthenticatorInner {
        authenticator_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
        crealm: ExplicitContextTag1::from(name(&spec.realm)),
        cname: ExplicitContextTag2::from(principal(std::slice::from_ref(&spec.client))),
        cksum: Optional::from(variant.gss_checksum.as_ref().map(|value| {
            ExplicitContextTag3::from(picky_krb::data_types::Checksum {
                cksumtype: ExplicitContextTag0::from(IntegerAsn1::from(vec![0, 0x80, 0x03])),
                checksum: ExplicitContextTag1::from(OctetStringAsn1::from(value.clone())),
            })
        })),
        cusec: ExplicitContextTag4::from(IntegerAsn1::from(spec.cusec.to_be_bytes().to_vec())),
        ctime: ExplicitContextTag5::from(time(spec.ctime)),
        subkey: Optional::from(None),
        seq_number: Optional::from(None),
        authorization_data: Optional::from(None),
    });
    ApReq::from(ApReqInner {
        pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
        msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x0e])),
        // MUTUAL-REQUIRED, which every WinRM client asks for
        ap_options: ExplicitContextTag2::from(ApOptions::from(BitString::with_bytes(vec![
            if variant.no_mutual { 0 } else { 0x20 },
            0,
            0,
            0,
        ]))),
        ticket: ExplicitContextTag3::from(ticket),
        authenticator: ExplicitContextTag4::from(encrypted(
            &SESSION_KEY,
            AP_REQ_AUTHENTICATOR,
            None,
            &picky_asn1_der::to_vec(&authenticator).unwrap(),
        )),
    })
}

/// `ap_req` with the service name the ticket carries (in the clear) changed.
pub fn with_service(mut ap_req: ApReq, service: &[String]) -> ApReq {
    ap_req.0.ticket.0.0.sname = ExplicitContextTag2::from(principal(service));
    ap_req
}

/// The GSS-framed Kerberos token of an AP-REQ.
pub fn frame(ap_req: ApReq) -> Vec<u8> {
    let krb5 = picky_asn1::wrapper::ObjectIdentifierAsn1::from(picky_asn1_x509::oids::krb5());
    picky_asn1_der::to_vec(&ApplicationTag0(KrbMessage {
        krb5_oid: krb5,
        krb5_token_id: AP_REQ_TOKEN_ID,
        krb_msg: ap_req,
    }))
    .unwrap()
}

/// The GSS-framed Kerberos token of a login: what follows `Authorization:
/// Kerberos ` in base64.
pub fn kerberos_token(spec: &TicketSpec) -> Vec<u8> {
    frame(ap_req(spec))
}

/// The Kerberos 5 mechanism of a SPNEGO offer
pub fn mech_krb5() -> picky_asn1::wrapper::ObjectIdentifierAsn1 {
    picky_asn1::wrapper::ObjectIdentifierAsn1::from(picky_asn1_x509::oids::krb5())
}

/// The Microsoft Kerberos 5 mechanism of a SPNEGO offer
pub fn mech_ms_krb5() -> picky_asn1::wrapper::ObjectIdentifierAsn1 {
    picky_asn1::wrapper::ObjectIdentifierAsn1::from(picky_asn1_x509::oids::ms_krb5())
}

/// A SPNEGO `NegTokenInit` offering `mechanisms` (in this order), optionally with the
/// optimistic token of the first.
pub fn spnego_init(
    mechanisms: &[picky_asn1::wrapper::ObjectIdentifierAsn1],
    mech_token: Option<Vec<u8>>,
) -> Vec<u8> {
    use picky_krb::gss_api::{GssApiNegInit, NegTokenInit};
    let mechs = Asn1SequenceOf::from(mechanisms.to_vec());
    picky_asn1_der::to_vec(&ApplicationTag0(GssApiNegInit {
        oid: picky_asn1::wrapper::ObjectIdentifierAsn1::from(picky_asn1_x509::oids::spnego()),
        neg_token_init: ExplicitContextTag0::from(NegTokenInit {
            mech_types: Optional::from(Some(ExplicitContextTag0::from(mechs))),
            req_flags: Optional::from(None),
            mech_token: Optional::from(
                mech_token.map(|token| ExplicitContextTag2::from(OctetStringAsn1::from(token))),
            ),
            mech_list_mic: Optional::from(None),
        }),
    }))
    .unwrap()
}

/// A SPNEGO `NegTokenTarg` (accept-incomplete) carrying `response_token`.
pub fn spnego_targ(response_token: Vec<u8>) -> Vec<u8> {
    use picky_krb::gss_api::{NegTokenTarg, NegTokenTarg1};
    picky_asn1_der::to_vec(&NegTokenTarg1::from(NegTokenTarg {
        // ENUMERATED accept-incomplete
        neg_result: Optional::from(Some(ExplicitContextTag0::from(picky_asn1_der::Asn1RawDer(
            vec![0x0a, 0x01, 0x01],
        )))),
        supported_mech: Optional::from(None),
        response_token: Optional::from(Some(ExplicitContextTag2::from(OctetStringAsn1::from(
            response_token,
        )))),
        mech_list_mic: Optional::from(None),
    }))
    .unwrap()
}

/// The key the acceptor chose for the context, read from the AP-REP of a login made with
/// [`kerberos_token`] (the acceptor's token in its `Complete` answer). The client's wrap
/// tokens are made with it.
pub fn acceptor_subkey(ap_rep_token: &[u8]) -> Vec<u8> {
    use picky_krb::constants::key_usages::AP_REP_ENC;
    use picky_krb::data_types::EncApRepPart;
    use picky_krb::messages::ApRep;
    let message = KrbMessage::<ApRep>::decode_application_krb_message(ap_rep_token)
        .unwrap()
        .0;
    let enc = &message.krb_msg.0.enc_part.0;
    let plain = CipherSuite::Aes256CtsHmacSha196
        .cipher()
        .decrypt(&SESSION_KEY, AP_REP_ENC, &enc.cipher.0.0)
        .unwrap();
    let part: EncApRepPart = picky_asn1_der::from_bytes(&plain).unwrap();
    part.0.subkey.0.unwrap().0.key_value.0.0
}

/// The sealed wrap token a client sends after a login made with [`kerberos_token`], split into
/// the security trailer and the ciphertext the way [`SealContext::unseal`](crate::SealContext)
/// takes them. The token is made with `key` (see [`acceptor_subkey`]) and `sequence` as its SND_SEQ.
pub fn initiator_wrap_token(key: &[u8], sequence: u64, plaintext: &[u8]) -> (Vec<u8>, Vec<u8>) {
    const INITIATOR_SEAL: i32 = 24;
    const RRC: u16 = 28;
    const TRAILER_LEN: usize = 60;
    let header = |rrc: u16| {
        // sealed, made with the acceptor's subkey
        let mut h = vec![0x05, 0x04, 0x06, 0xff, 0, 0];
        h.extend_from_slice(&rrc.to_be_bytes());
        h.extend_from_slice(&sequence.to_be_bytes());
        h
    };
    let cipher = CipherSuite::Aes256CtsHmacSha196.cipher();
    let mut payload = plaintext.to_vec();
    payload.extend_from_slice(&header(0));
    let sealed = cipher
        .encrypt_no_checksum(key, INITIATOR_SEAL, &payload)
        .unwrap();
    let mut signed = sealed.confounder;
    signed.extend_from_slice(plaintext);
    signed.extend_from_slice(&header(0));
    let checksum = cipher
        .encryption_checksum(key, INITIATOR_SEAL, &signed)
        .unwrap();
    let mut body = sealed.encrypted;
    body.extend_from_slice(&checksum);
    body.rotate_right(usize::from(RRC));
    let mut raw = header(RRC);
    raw.extend_from_slice(&body);
    let data = raw.split_off(TRAILER_LEN);
    (raw, data)
}
