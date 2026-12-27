#![no_main]

use std::collections::HashSet;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, Once, OnceLock};
use std::time::Duration;

use libfuzzer_sys::fuzz_target;
use secrecy::SecretSlice;
use warpgate_winrm_gss::keytab::KeytabEntry;
use warpgate_winrm_gss::{
    AcceptOutcome, AcceptorOptions, AuthScheme, AuthorizationHeader, GssError, KerberosAcceptor,
    SealContext as _,
};

static SSPI_PANICS: AtomicU64 = AtomicU64::new(0);
static HOOK: Once = Once::new();
static SEEN: Mutex<Option<HashSet<String>>> = Mutex::new(None);
static KEYTAB: OnceLock<Option<Vec<u8>>> = OnceLock::new();

/// `accept` wraps sspi in `catch_unwind`. libFuzzer aborts on any panic, so replace its hook
/// with one that only counts: a panic that is caught is the designed outcome (`GssError::Panicked`);
/// one that escapes still aborts the process through the `extern "C"` boundary.
fn install_hook() {
    HOOK.call_once(|| {
        std::panic::set_hook(Box::new(|info| {
            SSPI_PANICS.fetch_add(1, Ordering::Relaxed);
            // Print each distinct panic site once.
            let site = info.location().map(ToString::to_string).unwrap_or_default();
            if let Ok(mut seen) = SEEN.lock() {
                if seen.get_or_insert_with(HashSet::new).insert(site.clone()) {
                    eprintln!("caught sspi panic at {site}: {info}");
                }
            }
        }));
    });
}

fn acceptor() -> KerberosAcceptor {
    // FUZZ_KEYTAB: a real keytab, so that seeds minted against a test KDC decrypt.
    let path =
        KEYTAB.get_or_init(|| std::env::var_os("FUZZ_KEYTAB").and_then(|p| std::fs::read(p).ok()));
    let options = AcceptorOptions {
        // Old seeds must still be inside the window.
        max_clock_skew: Duration::from_secs(10 * 365 * 24 * 3600),
        ..AcceptorOptions::default()
    };
    if let Some(bytes) = path {
        if let Ok(a) = KerberosAcceptor::from_keytab_bytes(bytes, options.clone()) {
            return a;
        }
    }
    let entry = KeytabEntry {
        realm: "EXAMPLE.TEST".to_owned(),
        components: vec!["HTTP".to_owned(), "warpgate.example.test".to_owned()],
        kvno: 3,
        etype: 18,
        key: SecretSlice::from(vec![7u8; 32]),
    };
    KerberosAcceptor::from_entries(vec![entry], options).expect("one AES key")
}

// Layout: [scheme, legs, split] token. The token is fed as the first leg; when the acceptor
// asks for more, the remainder is fed as a second one. Also tried through the header parser.
fuzz_target!(|data: &[u8]| {
    install_hook();
    let [scheme, split, token @ ..] = data else {
        return;
    };
    let scheme = if scheme & 1 == 0 {
        AuthScheme::Negotiate
    } else {
        AuthScheme::Kerberos
    };
    let acceptor = acceptor();
    let mut ctx = acceptor.new_context(scheme).expect("context");
    let cut = usize::from(*split).min(token.len());
    let (first, second) = token.split_at(cut);
    match ctx.accept(first) {
        Ok(AcceptOutcome::Continue { .. }) => {
            let _ = ctx.accept(second);
        }
        Ok(AcceptOutcome::Complete { principal, .. }) => {
            let _ = principal.name();
        }
        Err(GssError::Panicked) | Err(_) => {}
    }
    // Whatever happened, an unestablished context must not seal, unseal or vouch for a binding.
    if !ctx.is_established() {
        assert!(ctx.unseal(second, first).is_err());
        assert!(ctx.verify_channel_binding(first, false).is_err());
        assert!(ctx.verify_channel_binding(first, true).is_err());
        assert!(ctx.security_trailer_size().is_err());
    }

    // The same bytes behind an Authorization header.
    let text = String::from_utf8_lossy(data);
    if let Ok(h) = AuthorizationHeader::parse(&text) {
        let mut ctx = acceptor.new_context(h.scheme).expect("context");
        let _ = ctx.accept(&h.token);
    }
});
