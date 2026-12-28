//! What the client's AP-REQ authenticator says about channel binding.
//!
//! RFC 4121 section 4.1.1: the authenticator of a GSS Kerberos token carries a
//! checksum of type 0x8003 whose first field is the MD5 of the GSS channel
//! bindings the client used (all zero when it used none). sspi's acceptor
//! decrypts the authenticator but throws that checksum away, so a login on a
//! TLS connection could not be tied to that connection. This module reads the
//! checksum from the same token, with the same picky types sspi parses it
//! with, and the acceptor refuses a login whose binding does not match.

use md5::{Digest as _, Md5};
use picky_asn1::wrapper::IntegerAsn1;
use picky_asn1_x509::oids;
use picky_krb::constants::gss_api::AP_REQ_TOKEN_ID;
use picky_krb::constants::key_usages::{AP_REQ_AUTHENTICATOR, TICKET_REP};
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{AuthorizationData, EncTicketPart, PrincipalName};
use picky_krb::gss_api::{ApplicationTag0, GssApiNegInit, KrbMessage, NegTokenInit, NegTokenTarg1};
use picky_krb::messages::ApReq;
use sha2::Sha256;
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::error::TicketProblem;
use crate::pac::{self, PacStatus};
use crate::token::AuthScheme;

/// `MUTUAL-REQUIRED` of the AP-REQ's `ap-options` (RFC 4120 section 5.5.1)
const AP_OPTION_MUTUAL_REQUIRED: u32 = 0x2000_0000;

/// GSS authenticator checksum type (RFC 4121 section 4.1.1).
const GSS_CHECKSUM_TYPE: i64 = 0x8003;
/// Length of the `Bnd` field.
pub const BINDING_LEN: usize = 16;

/// The channel binding hash of a GSS-API `gss_channel_bindings_struct` with no
/// addresses and `application_data` (RFC 4121 section 4.1.1.2), as Windows and
/// MIT compute it for `tls-server-end-point:<hash>` (RFC 5929).
pub fn channel_binding_hash(application_data: &[u8]) -> [u8; BINDING_LEN] {
    let mut md5 = Md5::new();
    // initiator address type + length, acceptor address type + length: all zero
    md5.update([0u8; 16]);
    let length = u32::try_from(application_data.len()).unwrap_or(u32::MAX);
    md5.update(length.to_le_bytes());
    md5.update(application_data);
    md5.finalize().into()
}

/// The `tls-server-end-point` application data for a certificate digest.
pub fn tls_server_end_point_data(certificate_digest: &[u8]) -> Vec<u8> {
    let mut data = b"tls-server-end-point:".to_vec();
    data.extend_from_slice(certificate_digest);
    data
}

/// What one AP-REQ carried.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ApReqFacts {
    /// `Bnd`; `None` when the authenticator has no GSS checksum (no binding
    /// requested). All-zero `Bnd` is also "no binding".
    pub bnd: Option<[u8; BINDING_LEN]>,
    /// Client principal as the ticket names it.
    pub components: Vec<String>,
    pub realm: String,
    /// The authenticator's `ctime`
    pub ctime: Option<OffsetDateTime>,
    /// What the ticket's PAC says about the client
    pub pac: PacStatus,
    /// The service name the ticket carries, `HTTP/host@REALM`
    pub service: String,
    /// The version of the key that opened the ticket
    pub key_kvno: u32,
    /// The key is the other service class's (see `AcceptorOptions`)
    pub alias: bool,
    /// SHA-256 of the authenticator's ciphertext. It is covered by the
    /// authenticator's own integrity check, so unlike the cleartext fields of the
    /// ticket nobody can change it without breaking the login.
    pub authenticator_hash: [u8; 32],
}

/// Where sspi's SPNEGO state machine is, as far as it decides which token's
/// AP-REQ it uses. The two must agree: a PAC read from an AP-REQ sspi did not
/// authenticate says nothing about the client.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Spnego {
    /// No mechanism has been committed to: the next token is a `NegTokenInit`
    #[default]
    Initial,
    /// The next tokens are `NegTokenTarg`
    Running,
}

/// The AP-REQ that sspi will use from `token`, if any, and the state after it.
///
/// * Raw Kerberos: the token is the AP-REQ.
/// * SPNEGO, first: a `NegTokenInit`. Its `mechToken` is used only when the
///   mechanism sspi picks (MS-KRB5 over KRB5, wherever the client lists it) is
///   the client's first choice; otherwise sspi drops it and waits for the
///   client to send the AP-REQ again. A `NegTokenInit` without a `mechToken`
///   commits nothing, so another `NegTokenInit` may follow.
/// * SPNEGO, after that: `NegTokenTarg`.
pub(crate) fn locate_ap_req(scheme: AuthScheme, state: &mut Spnego, token: &[u8]) -> Option<ApReq> {
    match (scheme, *state) {
        (AuthScheme::Kerberos, _) => parse_kerberos(token),
        (AuthScheme::Negotiate, Spnego::Initial) => {
            let init = picky_asn1_der::from_bytes::<ApplicationTag0<GssApiNegInit>>(token).ok()?;
            let NegTokenInit {
                mech_types,
                mech_token,
                ..
            } = init.0.neg_token_init.0;
            let mechs = mech_types.0?.0.0;
            let chosen = [oids::ms_krb5(), oids::krb5()]
                .iter()
                .find_map(|wanted| mechs.iter().position(|mech| mech.0 == *wanted))?;
            if chosen != 0 {
                *state = Spnego::Running;
                return None;
            }
            let mech_token = mech_token.0?.0.0;
            *state = Spnego::Running;
            parse_kerberos(&mech_token)
        }
        (AuthScheme::Negotiate, Spnego::Running) => {
            picky_asn1_der::from_bytes::<NegTokenTarg1>(token)
                .ok()
                .and_then(|targ| targ.0.response_token.0)
                .and_then(|token| parse_kerberos(&token.0.0))
        }
    }
}

/// What picks the keys that open a ticket: the key version and realm it names
/// (both in the clear). Neither is trusted: a wrong guess finds no working key.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct KeyChoice {
    pub kvno: Option<u32>,
    pub realm: Option<String>,
}

pub(crate) fn key_choice(ap_req: &ApReq) -> KeyChoice {
    let ticket = &ap_req.0.ticket.0.0;
    KeyChoice {
        kvno: ticket
            .enc_part
            .0
            .kvno
            .0
            .as_ref()
            .and_then(|kvno| integer_value(&kvno.0))
            .and_then(|n| u32::try_from(n).ok()),
        realm: Some(ticket.realm.0.to_string()),
    }
}

/// Whether the client asked for mutual authentication. Without it sspi keeps
/// the client's own keys for the context, so everything the acceptor sends and
/// accepts afterwards follows from the AP-REQ bytes alone and a replay of the
/// login gets the same context.
pub(crate) fn mutual_required(ap_req: &ApReq) -> bool {
    let options = ap_req.0.ap_options.0.0.as_bytes();
    // the first byte counts the unused bits, as sspi reads it
    options
        .get(1..5)
        .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        .is_some_and(|bytes| u32::from_be_bytes(bytes) & AP_OPTION_MUTUAL_REQUIRED != 0)
}

fn parse_kerberos(token: &[u8]) -> Option<ApReq> {
    let message = KrbMessage::<ApReq>::decode_application_krb_message(token)
        .ok()?
        .0;
    (message.krb5_token_id == AP_REQ_TOKEN_ID).then_some(message.krb_msg)
}

fn component_strings(name: &PrincipalName) -> Vec<String> {
    name.name_string
        .0
        .0
        .iter()
        .map(|component| component.to_string())
        .collect()
}

/// Opens the ticket with the service key whose name the ticket carries, then
/// the authenticator with the ticket's session key.
pub(crate) fn open(
    ap_req: &ApReq,
    keys: &[ServiceKeyRef<'_>],
) -> Result<ApReqFacts, TicketProblem> {
    let ticket = &ap_req.0.ticket.0.0;
    let sname = component_strings(&ticket.sname.0);
    let realm = ticket.realm.0.to_string();
    let service = format!("{}@{realm}", sname.join("/"));
    let Some(key) = keys.iter().find(|key| key.components == sname) else {
        return Err(TicketProblem::UnknownService {
            service,
            keytab: keys.iter().map(|key| key.components.join("/")).collect(),
        });
    };

    let enc = &ticket.enc_part.0;
    let etype = integer_value(&enc.etype.0).and_then(|n| i32::try_from(n).ok());
    if !matches!(etype, Some(17 | 18)) {
        return Err(TicketProblem::NotAes {
            etype: etype.unwrap_or(-1),
        });
    }
    let wrong_key = || {
        let ticket_kvno = enc
            .kvno
            .0
            .as_ref()
            .and_then(|kvno| integer_value(&kvno.0))
            .and_then(|n| u32::try_from(n).ok());
        match ticket_kvno {
            Some(ticket) if ticket != key.kvno => TicketProblem::KeyVersion {
                service: service.clone(),
                ticket,
                keytab: key.kvno,
            },
            _ => TicketProblem::WrongKey {
                service: service.clone(),
            },
        }
    };
    let cipher = CipherSuite::try_from(enc.etype.0.0.as_slice())
        .map_err(|_| wrong_key())?
        .cipher();
    // The decrypted ticket holds the session key: wiped when done (the copy that the parsed
    // ticket holds is wiped right after it is taken)
    let encoded = Zeroizing::new(
        cipher
            .decrypt(key.key, TICKET_REP, &enc.cipher.0.0)
            .map_err(|_| wrong_key())?,
    );
    let mut ticket_part: EncTicketPart =
        picky_asn1_der::from_bytes(&encoded).map_err(|_| wrong_key())?;
    let session_key = Zeroizing::new(std::mem::take(&mut ticket_part.0.key.0.key_value.0.0));

    let bad_authenticator = || TicketProblem::Authenticator {
        service: service.clone(),
    };
    let enc = &ap_req.0.authenticator.0;
    let cipher = CipherSuite::try_from(enc.etype.0.0.as_slice())
        .map_err(|_| bad_authenticator())?
        .cipher();
    let encoded = Zeroizing::new(
        cipher
            .decrypt(&session_key, AP_REQ_AUTHENTICATOR, &enc.cipher.0.0)
            .map_err(|_| bad_authenticator())?,
    );
    let authenticator: picky_krb::data_types::Authenticator =
        picky_asn1_der::from_bytes(&encoded).map_err(|_| bad_authenticator())?;
    let inner = authenticator.0;

    let bnd = match inner.cksum.0 {
        Some(checksum) => {
            let checksum = checksum.0;
            if integer_value(&checksum.cksumtype.0) == Some(GSS_CHECKSUM_TYPE) {
                let value = &checksum.checksum.0.0;
                // Lgth (4, little endian, 16), Bnd (16), Flags (4), ...
                let length = value.get(..4).ok_or_else(bad_authenticator)?;
                if length != [16, 0, 0, 0] {
                    return Err(bad_authenticator());
                }
                let bnd: [u8; BINDING_LEN] = value
                    .get(4..4 + BINDING_LEN)
                    .and_then(|bnd| bnd.try_into().ok())
                    .ok_or_else(bad_authenticator)?;
                (bnd != [0u8; BINDING_LEN]).then_some(bnd)
            } else {
                None
            }
        }
        None => None,
    };
    let ctime = OffsetDateTime::try_from(inner.ctime.0.0).ok();
    let components = component_strings(&ticket_part.0.cname.0);
    let mut pacs = find_pacs(&ticket_part);
    // MS-PAC: a ticket has one PAC, a second one is an error
    if pacs.len() > 1 {
        return Err(TicketProblem::Pac {
            service,
            reason: "the ticket carries more than one PAC".to_owned(),
        });
    }
    let pac = match pacs.pop() {
        None => PacStatus::Absent,
        Some(bytes) => pac::examine(
            &bytes,
            key.key,
            key.etype,
            &components,
            OffsetDateTime::try_from(ticket_part.0.auth_time.0.0).ok(),
        )
        .map_err(|e| TicketProblem::Pac {
            service: service.clone(),
            reason: e.to_string(),
        })?,
    };
    Ok(ApReqFacts {
        bnd,
        ctime,
        components,
        realm: ticket_part.0.crealm.0.to_string(),
        pac,
        service,
        key_kvno: key.kvno,
        alias: key.alias,
        authenticator_hash: Sha256::digest(&ap_req.0.authenticator.0.cipher.0.0).into(),
    })
}

/// The PAC(s) of a ticket: `AD-WIN2K-PAC` (128) elements, normally wrapped in an
/// `AD-IF-RELEVANT` (1) element of the ticket's authorization data. An element whose type is
/// not a plain number is skipped, not a reason to stop looking.
fn find_pacs(ticket: &EncTicketPart) -> Vec<Vec<u8>> {
    const AD_IF_RELEVANT: i64 = 1;
    const AD_WIN2K_PAC: i64 = 128;
    let mut found = Vec::new();
    let Some(elements) = ticket.0.authorization_data.0.as_ref().map(|data| &data.0.0) else {
        return found;
    };
    for element in elements {
        let Some(kind) = integer_value(&element.ad_type.0) else {
            continue;
        };
        let data = &element.ad_data.0.0;
        match kind {
            AD_WIN2K_PAC => found.push(data.clone()),
            AD_IF_RELEVANT => {
                if let Ok(inner) = picky_asn1_der::from_bytes::<AuthorizationData>(data) {
                    for nested in &inner.0 {
                        if integer_value(&nested.ad_type.0) == Some(AD_WIN2K_PAC) {
                            found.push(nested.ad_data.0.0.clone());
                        }
                    }
                }
            }
            _ => {}
        }
    }
    found
}

/// A service key as the ticket lookup needs it.
///
/// The key is borrowed from the keytab's secret storage (which wipes it on drop), never copied.
pub(crate) struct ServiceKeyRef<'a> {
    pub components: Vec<String>,
    pub key: &'a [u8],
    pub kvno: u32,
    pub etype: u16,
    pub alias: bool,
}

fn integer_value(value: &IntegerAsn1) -> Option<i64> {
    let bytes = value.as_unsigned_bytes_be();
    let bytes = bytes
        .iter()
        .position(|byte| *byte != 0)
        .map_or(&[][..], |at| bytes.get(at..).unwrap_or_default());
    if bytes.len() > 8 {
        return None;
    }
    let mut buf = [0u8; 8];
    buf.get_mut(8 - bytes.len()..)?.copy_from_slice(bytes);
    i64::try_from(u64::from_be_bytes(buf)).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_hash_of_no_bindings_is_not_zero() {
        // A client that sent no bindings has an all-zero Bnd, not the hash of
        // empty bindings: the two must stay distinguishable
        assert_ne!(channel_binding_hash(b""), [0u8; BINDING_LEN]);
    }

    #[test]
    fn the_hash_covers_the_application_data() {
        let a = channel_binding_hash(&tls_server_end_point_data(&[1; 32]));
        let b = channel_binding_hash(&tls_server_end_point_data(&[2; 32]));
        assert_ne!(a, b);
        assert_eq!(
            a,
            channel_binding_hash(&tls_server_end_point_data(&[1; 32]))
        );
    }

    mod diagnosis {
        use picky_asn1::bit_string::BitString;
        use picky_asn1::restricted_string::Ia5String;
        use picky_asn1::wrapper::{
            Asn1SequenceOf, ExplicitContextTag0, ExplicitContextTag1, ExplicitContextTag2,
            ExplicitContextTag3, GeneralStringAsn1, IntegerAsn1, OctetStringAsn1, Optional,
        };
        use picky_krb::data_types::{ApOptions, EncryptedData, PrincipalName, Ticket, TicketInner};
        use picky_krb::messages::ApReqInner;

        use super::*;

        fn name(text: &str) -> GeneralStringAsn1 {
            GeneralStringAsn1::from(Ia5String::from_string(text.to_owned()).unwrap())
        }

        /// An AP-REQ whose ticket is for `service` and claims `etype`/`kvno`;
        /// the ciphertext is noise, so no key opens it.
        fn ap_req(service: &[&str], etype: u8, kvno: Option<u8>) -> ApReq {
            let encrypted = |etype: u8, kvno: Option<u8>| EncryptedData {
                etype: ExplicitContextTag0::from(IntegerAsn1::from(vec![etype])),
                kvno: Optional::from(
                    kvno.map(|kvno| ExplicitContextTag1::from(IntegerAsn1::from(vec![kvno]))),
                ),
                cipher: ExplicitContextTag2::from(OctetStringAsn1::from(vec![7; 64])),
            };
            ApReq::from(ApReqInner {
                pvno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
                msg_type: ExplicitContextTag1::from(IntegerAsn1::from(vec![0x0e])),
                ap_options: ExplicitContextTag2::from(ApOptions::from(BitString::with_bytes(
                    vec![0, 0, 0, 0],
                ))),
                ticket: ExplicitContextTag3::from(Ticket::from(TicketInner {
                    tkt_vno: ExplicitContextTag0::from(IntegerAsn1::from(vec![5])),
                    realm: ExplicitContextTag1::from(name("EXAMPLE.TEST")),
                    sname: ExplicitContextTag2::from(PrincipalName {
                        name_type: ExplicitContextTag0::from(IntegerAsn1::from(vec![2])),
                        name_string: ExplicitContextTag1::from(Asn1SequenceOf::from(
                            service.iter().map(|part| name(part)).collect::<Vec<_>>(),
                        )),
                    }),
                    enc_part: ExplicitContextTag3::from(encrypted(etype, kvno)),
                })),
                authenticator: picky_asn1::wrapper::ExplicitContextTag4::from(encrypted(18, None)),
            })
        }

        fn keytab() -> Vec<ServiceKeyRef<'static>> {
            vec![ServiceKeyRef {
                alias: false,
                components: vec!["HTTP".into(), "warpgate.example.test".into()],
                key: &[1; 32],
                kvno: 3,
                etype: 18,
            }]
        }

        #[test]
        fn a_ticket_for_a_service_the_keytab_lacks_names_the_service() {
            let problem = open(
                &ap_req(&["HTTP", "wg2.example.test"], 18, Some(3)),
                &keytab(),
            )
            .unwrap_err();
            let TicketProblem::UnknownService { service, keytab } = &problem else {
                panic!("{problem:?}");
            };
            assert_eq!(service, "HTTP/wg2.example.test@EXAMPLE.TEST");
            assert_eq!(keytab, &["HTTP/warpgate.example.test"]);
            assert!(problem.to_string().contains("not in the keytab"));
        }

        #[test]
        fn an_rc4_ticket_is_named_as_such_and_never_tried() {
            for etype in [23, 24, 3, 1] {
                let problem = open(
                    &ap_req(&["HTTP", "warpgate.example.test"], etype, Some(3)),
                    &keytab(),
                )
                .unwrap_err();
                assert_eq!(
                    problem,
                    TicketProblem::NotAes {
                        etype: i32::from(etype)
                    }
                );
            }
            let text = TicketProblem::NotAes { etype: 23 }.to_string();
            assert!(
                text.contains("RC4-HMAC") && text.contains("only AES"),
                "{text}"
            );
        }

        #[test]
        fn a_ticket_of_another_key_version_says_which() {
            let problem = open(
                &ap_req(&["HTTP", "warpgate.example.test"], 18, Some(2)),
                &keytab(),
            )
            .unwrap_err();
            assert_eq!(
                problem,
                TicketProblem::KeyVersion {
                    service: "HTTP/warpgate.example.test@EXAMPLE.TEST".into(),
                    ticket: 2,
                    keytab: 3
                }
            );
            assert!(problem.to_string().contains("key version 2"));
        }

        #[test]
        fn the_same_key_version_that_does_not_open_is_a_wrong_key() {
            for kvno in [Some(3), None] {
                let problem = open(
                    &ap_req(&["HTTP", "warpgate.example.test"], 18, kvno),
                    &keytab(),
                )
                .unwrap_err();
                assert!(
                    matches!(problem, TicketProblem::WrongKey { .. }),
                    "{problem:?}"
                );
            }
        }
    }

    /// Whole tickets, sealed with a service key, carrying a PAC.
    mod pac_in_ticket {
        use super::*;
        use crate::pac::testing::domain_sid;
        use crate::testing::{PacKind, TicketSpec, ap_req};

        const SERVICE_KEY: [u8; 32] = [3; 32];

        fn spec(pac: PacKind) -> TicketSpec {
            TicketSpec {
                service: vec!["HTTP".into(), "warpgate.example.test".into()],
                realm: "EXAMPLE.TEST".into(),
                kvno: 3,
                service_key: SERVICE_KEY.to_vec(),
                client: "alice".into(),
                domain: domain_sid(),
                rid: 1105,
                pac_name: None,
                pac,
                auth_time: 1_765_526_400,
                ctime: 1_765_526_500,
                cusec: 0,
            }
        }

        fn keys() -> Vec<ServiceKeyRef<'static>> {
            vec![ServiceKeyRef {
                alias: false,
                components: vec!["HTTP".into(), "warpgate.example.test".into()],
                key: &SERVICE_KEY,
                kvno: 3,
                etype: 18,
            }]
        }

        #[test]
        fn the_user_sid_comes_out_of_a_signed_pac() {
            let facts = open(
                &ap_req(&spec(PacKind::SignedWith(SERVICE_KEY.to_vec()))),
                &keys(),
            )
            .unwrap();
            let PacStatus::Verified(identity) = facts.pac else {
                panic!("{:?}", facts.pac);
            };
            assert_eq!(identity.user_sid, domain_sid().with_rid(1105));
            assert_eq!(identity.account_name, "alice");
            assert_eq!(facts.components, ["alice"]);
        }

        #[test]
        fn a_pac_placed_directly_in_the_ticket_is_found_too() {
            let facts = open(&ap_req(&spec(PacKind::Unwrapped)), &keys()).unwrap();
            assert!(matches!(facts.pac, PacStatus::Verified(_)));
        }

        #[test]
        fn a_pac_after_an_authorization_element_with_an_odd_type_is_still_found() {
            let facts = open(&ap_req(&spec(PacKind::AfterOddElement)), &keys()).unwrap();
            assert!(
                matches!(facts.pac, PacStatus::Verified(_)),
                "{:?}",
                facts.pac
            );
        }

        #[test]
        fn a_ticket_with_two_pacs_is_refused() {
            let problem = open(&ap_req(&spec(PacKind::Twice)), &keys()).unwrap_err();
            assert!(matches!(problem, TicketProblem::Pac { .. }), "{problem:?}");
            assert!(
                problem.to_string().contains("more than one PAC"),
                "{problem}"
            );
        }

        #[test]
        fn a_ticket_without_authorization_data_has_no_pac() {
            let facts = open(&ap_req(&spec(PacKind::None)), &keys()).unwrap();
            assert_eq!(facts.pac, PacStatus::Absent);
        }

        #[test]
        fn a_pac_signed_with_another_key_refuses_the_ticket() {
            let problem =
                open(&ap_req(&spec(PacKind::SignedWith(vec![9; 32]))), &keys()).unwrap_err();
            assert!(matches!(problem, TicketProblem::Pac { .. }), "{problem:?}");
            assert!(problem.to_string().contains("does not match"), "{problem}");
        }

        #[test]
        fn a_pac_for_another_user_is_unusable_not_trusted() {
            let mut bob = spec(PacKind::SignedWith(SERVICE_KEY.to_vec()));
            bob.pac_name = Some("bob".into());
            let facts = open(&ap_req(&bob), &keys()).unwrap();
            assert!(
                matches!(&facts.pac, PacStatus::UnusableWithSid { reason, .. } if reason.contains("bob")),
                "{:?}",
                facts.pac
            );
        }
    }

    #[test]
    fn hostile_tokens_find_nothing() {
        for token in [
            &b""[..],
            &[0x60, 0x03, 0x06, 0x01, 0x05],
            &[0x6e, 0x82, 0xff, 0xff, 0x30],
            &[0xa0; 300],
        ] {
            for scheme in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
                for state in [Spnego::Initial, Spnego::Running] {
                    assert!(locate_ap_req(scheme, &mut { state }, token).is_none());
                }
            }
        }
    }
}
