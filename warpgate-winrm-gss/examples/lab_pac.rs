//! Opens a service ticket with a keytab and writes the PAC it carries.
//!
//! Offline: nothing is contacted. The ticket is the DER `Ticket` of a ticket
//! cache entry (a service ticket for the keytab's service).
//!
//! `lab_pac TICKET.der KEYTAB [PAC-OUT]`

use picky_krb::constants::key_usages::TICKET_REP;
use picky_krb::crypto::CipherSuite;
use picky_krb::data_types::{AuthorizationData, EncTicketPart, Ticket};
use warpgate_winrm_gss::{keytab, pac};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let ticket = std::fs::read(&args[1]).unwrap();
    let keytab_bytes = std::fs::read(&args[2]).unwrap();
    let ticket: Ticket = picky_asn1_der::from_bytes(&ticket).unwrap();
    let inner = &ticket.0;
    let sname: Vec<String> = inner
        .sname
        .0
        .name_string
        .0
        .0
        .iter()
        .map(|c| c.to_string())
        .collect();
    let entry = keytab::parse_aes(&keytab_bytes)
        .unwrap()
        .into_iter()
        .find(|e| e.components == sname)
        .expect("no key for the service");
    use secrecy::ExposeSecret as _;
    let enc = &inner.enc_part.0;
    let plain = CipherSuite::try_from(enc.etype.0.0.as_slice())
        .unwrap()
        .cipher()
        .decrypt(entry.key.expose_secret(), TICKET_REP, &enc.cipher.0.0)
        .unwrap();
    let part: EncTicketPart = picky_asn1_der::from_bytes(&plain).unwrap();
    let elements = &part.0.authorization_data.0.as_ref().unwrap().0.0;
    let mut pac_bytes = None;
    for element in elements {
        let data = &element.ad_data.0.0;
        let nested: AuthorizationData = picky_asn1_der::from_bytes(data).unwrap();
        for n in &nested.0 {
            println!(
                "authorization data: wrapper {:?}, inner {:?}, {} bytes",
                element.ad_type.0.0,
                n.ad_type.0.0,
                n.ad_data.0.0.len()
            );
            pac_bytes = Some(n.ad_data.0.0.clone());
        }
    }
    let pac_bytes = pac_bytes.expect("no PAC");
    if let Some(out) = args.get(3) {
        std::fs::write(out, &pac_bytes).unwrap();
    }
    println!("{:#?}", pac::parse(&pac_bytes));
    println!(
        "server signature with the keytab key: {:?}",
        pac::verify_server_signature(&pac_bytes, entry.key.expose_secret(), entry.etype)
    );
}
