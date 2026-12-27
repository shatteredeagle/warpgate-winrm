//! Prints an `Authorization: Kerberos` header for a login made without a KDC:
//! a service ticket sealed with the given service key, with a PAC that names
//! the SID you choose. For end-to-end tests of SID binding.
//!
//! `mint_pac_token KEY_HEX HOST USER REALM DOMAIN_SID RID [pac=signed|none|forged|unwrapped|other-user] [mutual=off]`
//! (`mutual=off` leaves MUTUAL-REQUIRED out of the AP-REQ, as no WinRM client does)
//! (build with `--features test-util`)

use base64::Engine as _;
use warpgate_winrm_gss::testing::{PacKind, TicketSpec, Variant, ap_req_with, frame};

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [key, host, user, realm, domain, rid, rest @ ..] = args.as_slice() else {
        eprintln!(
            "usage: mint_pac_token KEY_HEX HOST USER REALM DOMAIN_SID RID [pac=signed|none|forged|unwrapped|other-user] [mutual=off]"
        );
        std::process::exit(2);
    };
    let service_key: Vec<u8> = (0..key.len() / 2)
        .map(|i| u8::from_str_radix(&key[2 * i..2 * i + 2], 16).expect("hex key"))
        .collect();
    let mode = rest
        .iter()
        .find_map(|a| a.strip_prefix("pac="))
        .unwrap_or("signed");
    let no_mutual = rest.iter().any(|a| a == "mutual=off");
    let pac = match mode {
        "none" => PacKind::None,
        "forged" => PacKind::SignedWith(vec![0x42; 32]),
        "unwrapped" => PacKind::Unwrapped,
        _ => PacKind::SignedWith(service_key.clone()),
    };
    let now = time::OffsetDateTime::now_utc();
    let spec = TicketSpec {
        service: vec!["HTTP".to_owned(), host.clone()],
        realm: realm.clone(),
        kvno: 3,
        service_key,
        client: user.clone(),
        domain: domain.parse().expect("domain SID"),
        rid: rid.parse().expect("RID"),
        pac_name: (mode == "other-user").then(|| "mallory".to_owned()),
        pac,
        auth_time: now.unix_timestamp() - 60,
        ctime: now.unix_timestamp(),
        cusec: now.microsecond(),
    };
    println!(
        "Kerberos {}",
        base64::engine::general_purpose::STANDARD.encode(frame(ap_req_with(
            &spec,
            &Variant {
                no_mutual,
                ..Variant::default()
            }
        )))
    );
}
