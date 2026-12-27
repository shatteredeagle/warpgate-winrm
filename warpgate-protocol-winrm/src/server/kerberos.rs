//! The Kerberos side of the listeners: the keytab (loaded at startup and
//! whenever it, or the configuration that names it, changes), identity
//! mapping from a ticket's principal to a Warpgate user, and the glue between
//! the GSS acceptor and message sealing.

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::{Duration, Instant, SystemTime};

use base64::Engine as _;
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, QueryFilter, Set};
use sha2::{Digest as _, Sha256};
use tracing::{debug, info, warn};
use uuid::Uuid;
use warpgate_common::helpers::fs::secure_file;
use warpgate_common::{
    KeytabSource, SecretRef, SecretResolver, WinRmKerberosConfig, emit_runtime_warning,
    retract_runtime_warnings,
};
use warpgate_core::Services;
use warpgate_core::logging::{AuditEvent, CredentialChange, CredentialChangedVia};
use warpgate_db_entities::KerberosCredential::{self, realm_key, ticket_principal_key};
use warpgate_db_entities::User;
use warpgate_winrm_gss::pac::{PacStatus, Sid};
use warpgate_winrm_gss::{
    AcceptorContext, AcceptorOptions, ClientPrincipal, GssError, KerberosAcceptor, read_keytab_file,
};
use warpgate_winrm_seal::SealContext;
use zeroize::Zeroizing;

/// How often the keytab file and the configuration are checked for changes.
const RELOAD_POLL: Duration = Duration::from_secs(10);

/// How often a keytab held in a secret backend is fetched again (it is also
/// fetched when the configuration changes). Each fetch is an
/// audited secret resolution, so this is much slower than the file poll.
const SECRET_POLL: Duration = Duration::from_secs(300);

/// When a fetch failed, it is tried again after this long.
const SECRET_RETRY: Duration = Duration::from_secs(30);

/// Start of every admin UI warning about the keytab.
const WARNING_PREFIX: &str = "WinRM Kerberos keytab";

/// What identifies the loaded keytab: reloading happens when it changes.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Signature {
    /// The path or the secret reference
    origin: String,
    spns: Vec<String>,
    modified: Option<SystemTime>,
    len: Option<u64>,
    /// Owner, group and mode of the file, so that fixing the permissions of
    /// a refused keytab reloads it
    access: Option<(u32, u32, u32)>,
    /// SHA-256 of the keytab fetched from a secret backend
    digest: Option<[u8; 32]>,
}

struct Loaded {
    acceptor: Option<Arc<KerberosAcceptor>>,
    signature: Option<Signature>,
    /// When a keytab in a secret backend is fetched again
    next_fetch: Option<Instant>,
    /// The warning this state put in the admin UI, taken back when the
    /// keytab loads
    warning: Option<String>,
    /// The `realm_aliases` problems already written to the log, so that each is
    /// written once per change
    alias_notes: Vec<String>,
}

impl Loaded {
    fn retract_warning(&mut self) {
        if let Some(warning) = self.warning.take() {
            retract_runtime_warnings(&warning);
        }
    }
}

/// The process-wide acceptor, shared by every connection of both listeners.
pub struct KerberosState {
    loaded: RwLock<Loaded>,
    base: PathBuf,
    /// Whether Warpgate may change the keytab's permissions
    /// (`--skip-securing-files` turns it off)
    secure_files: bool,
}

/// Why a keytab file may not be loaded.
fn refuse(reason: &str) -> String {
    format!("{WARNING_PREFIX} was not loaded: {reason}")
}

/// Whether a keytab with these permissions may be read: never when others
/// can read or write it. The group may read it only when it is a group the
/// process is in and the process does not own the file: a Kubernetes Secret
/// volume with `fsGroup` is `root:<fsGroup>` mode 0440 (the group is the
/// pod's own, the file cannot be chmodded from inside). A file the process
/// owns could have been tightened, so it counts as unsecured.
#[cfg(unix)]
fn check_access(
    mode: u32,
    owner: u32,
    group: u32,
    process_uid: u32,
    process_gids: &[u32],
) -> Result<(), String> {
    if mode & 0o007 != 0 {
        return Err(format!(
            "it is accessible by every user (mode {:o}): restrict it to the Warpgate user (chmod 600)",
            mode & 0o777
        ));
    }
    if mode & 0o070 != 0 && (owner == process_uid || !process_gids.contains(&group)) {
        return Err(format!(
            "it is accessible by group {group} (mode {:o}): restrict it to the Warpgate user (chmod 600)",
            mode & 0o777
        ));
    }
    Ok(())
}

#[cfg(unix)]
fn access_of(meta: &std::fs::Metadata) -> (u32, u32, u32) {
    use std::os::unix::fs::MetadataExt;
    (meta.uid(), meta.gid(), meta.mode())
}

/// The supplementary groups of the process; empty when they cannot be read.
#[cfg(all(unix, not(target_vendor = "apple")))]
fn supplementary_gids() -> Vec<u32> {
    nix::unistd::getgroups()
        .unwrap_or_default()
        .into_iter()
        .map(nix::unistd::Gid::as_raw)
        .collect()
}

/// `nix` has no `getgroups` on Apple targets.
#[cfg(target_vendor = "apple")]
#[allow(unsafe_code)]
fn supplementary_gids() -> Vec<u32> {
    // SAFETY: a zero count only asks for the number of groups; the second
    // call writes at most `count` entries into a buffer of that size.
    unsafe {
        let count = libc::getgroups(0, std::ptr::null_mut());
        let Ok(len) = usize::try_from(count) else {
            return Vec::new();
        };
        let mut groups: Vec<libc::gid_t> = vec![0; len];
        let written = libc::getgroups(count, groups.as_mut_ptr());
        let Ok(written) = usize::try_from(written) else {
            return Vec::new();
        };
        groups.truncate(written);
        groups
    }
}

#[cfg(unix)]
fn check_keytab_file(path: &Path, secure: bool) -> Result<(), String> {
    let check = || -> Result<(), String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("cannot stat it: {e}"))?;
        let (owner, group, mode) = access_of(&meta);
        let mut gids = supplementary_gids();
        gids.push(nix::unistd::getegid().as_raw());
        check_access(mode, owner, group, nix::unistd::geteuid().as_raw(), &gids)
    };
    match check() {
        Ok(()) => Ok(()),
        Err(_) if secure => {
            // best effort: the helper logs why it could not
            let _ = secure_file(path);
            check()
        }
        Err(reason) => Err(reason),
    }
}

#[cfg(not(unix))]
fn check_keytab_file(path: &Path, secure: bool) -> Result<(), String> {
    // no ACL support: the helper says so once and leaves the file as it is
    if secure {
        let _ = secure_file(path);
    }
    Ok(())
}

#[cfg(unix)]
fn access_signature(path: &Path) -> Option<(u32, u32, u32)> {
    std::fs::metadata(path).ok().map(|m| access_of(&m))
}

#[cfg(not(unix))]
fn access_signature(_path: &Path) -> Option<(u32, u32, u32)> {
    None
}

/// The bytes of a base64 keytab, wiped when dropped.
fn decode_keytab(encoded: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let engine = &base64::engine::general_purpose::STANDARD;
    let trimmed = encoded.trim();
    // KV fields often hold line-wrapped base64
    let bytes = if trimmed.chars().any(char::is_whitespace) {
        let compact: Zeroizing<String> =
            Zeroizing::new(trimmed.chars().filter(|c| !c.is_whitespace()).collect());
        engine.decode(compact.as_bytes())
    } else {
        engine.decode(trimmed.as_bytes())
    };
    bytes
        .map(Zeroizing::new)
        .map_err(|_| "the secret is not valid base64".to_owned())
}

impl KerberosState {
    pub fn new(base: PathBuf, secure_files: bool) -> Arc<Self> {
        Arc::new(Self {
            loaded: RwLock::new(Loaded {
                acceptor: None,
                signature: None,
                next_fetch: None,
                warning: None,
                alias_notes: Vec::new(),
            }),
            base,
            secure_files,
        })
    }

    /// The acceptor, if a usable keytab is loaded.
    pub fn acceptor(&self) -> Option<Arc<KerberosAcceptor>> {
        self.loaded.read().ok()?.acceptor.clone()
    }

    fn resolve(&self, path: &str) -> PathBuf {
        let path = Path::new(path);
        if path.is_absolute() {
            path.to_path_buf()
        } else {
            self.base.join(path)
        }
    }

    /// Loads (or reloads) the keytab named by `config`. A failed reload keeps
    /// the keys in use. Returns whether anything changed.
    pub async fn reload(
        &self,
        config: &WinRmKerberosConfig,
        force: bool,
        resolver: &dyn SecretResolver,
    ) -> bool {
        let changed = self.reload_keytab(config, force, resolver).await;
        self.note_alias_problems(config);
        changed
    }

    /// Writes the problems of `realm_aliases` against the realms of the loaded
    /// keytab to the log, once each until they change.
    fn note_alias_problems(&self, config: &WinRmKerberosConfig) {
        let Ok(mut loaded) = self.loaded.write() else {
            return;
        };
        let problems = loaded
            .acceptor
            .as_ref()
            .map(|acceptor| alias_problems(&acceptor.realms(), config))
            .unwrap_or_default();
        if problems != loaded.alias_notes {
            for problem in &problems {
                warn!("{problem}");
            }
            loaded.alias_notes = problems;
        }
    }

    async fn reload_keytab(
        &self,
        config: &WinRmKerberosConfig,
        force: bool,
        resolver: &dyn SecretResolver,
    ) -> bool {
        match config.keytab_source() {
            Err(message) => {
                if let Ok(mut loaded) = self.loaded.write() {
                    let warning = refuse(&message);
                    if loaded.warning.as_ref() != Some(&warning) {
                        loaded.retract_warning();
                        emit_runtime_warning(warning.clone());
                        loaded.warning = Some(warning);
                    }
                }
                false
            }
            Ok(KeytabSource::None) => {
                let Ok(mut loaded) = self.loaded.write() else {
                    return false;
                };
                loaded.retract_warning();
                let changed = loaded.acceptor.is_some();
                loaded.acceptor = None;
                loaded.signature = None;
                loaded.next_fetch = None;
                changed
            }
            Ok(KeytabSource::File(path)) => self.reload_file(&path, &config.spns, force),
            Ok(KeytabSource::Secret(reference)) => {
                self.reload_secret(&reference, &config.spns, force, resolver)
                    .await
            }
        }
    }

    fn reload_file(&self, configured: &str, spns: &[String], force: bool) -> bool {
        let path = self.resolve(configured);
        let meta = std::fs::metadata(&path).ok();
        let signature = Signature {
            origin: configured.to_owned(),
            spns: spns.to_vec(),
            modified: meta.as_ref().and_then(|m| m.modified().ok()),
            len: meta.as_ref().map(std::fs::Metadata::len),
            access: access_signature(&path),
            digest: None,
        };
        if !force && self.is_current(&signature) {
            return false;
        }
        let fresh = match check_keytab_file(&path, self.secure_files) {
            Ok(()) => read_keytab_file(&path).and_then(|bytes| build(&bytes, spns)),
            Err(reason) => {
                let message = refuse(&format!("{}: {reason}", path.display()));
                return self.failed(signature, &message);
            }
        };
        self.finish(fresh, signature, &path.display().to_string())
    }

    async fn reload_secret(
        &self,
        reference: &SecretRef,
        spns: &[String],
        force: bool,
        resolver: &dyn SecretResolver,
    ) -> bool {
        let mut signature = Signature {
            origin: reference.to_string(),
            spns: spns.to_vec(),
            modified: None,
            len: None,
            access: None,
            digest: None,
        };
        let fetch_due = force
            || self.loaded.read().is_ok_and(|loaded| {
                loaded.next_fetch.is_none_or(|at| Instant::now() >= at)
                    || loaded.signature.as_ref().map(|s| (&s.origin, &s.spns))
                        != Some((&signature.origin, &signature.spns))
            });
        if !fetch_due {
            return false;
        }
        let decoded = match resolver.resolve(reference).await {
            Ok(secret) => decode_keytab(secret.expose_secret()),
            Err(error) => Err(format!("the secret could not be fetched: {error}")),
        };
        let bytes = match decoded {
            Ok(bytes) => bytes,
            Err(reason) => {
                self.fetch_again_in(SECRET_RETRY);
                let message = refuse(&format!("{reference}: {reason}"));
                return self.failed(signature, &message);
            }
        };
        self.fetch_again_in(SECRET_POLL);
        signature.digest = Some(Sha256::digest(&bytes[..]).into());
        if !force && self.is_current(&signature) {
            return false;
        }
        let fresh = build(&bytes, spns);
        self.finish(fresh, signature, &reference.to_string())
    }

    fn fetch_again_in(&self, after: Duration) {
        if let Ok(mut loaded) = self.loaded.write() {
            loaded.next_fetch = Some(Instant::now() + after);
        }
    }

    fn is_current(&self, signature: &Signature) -> bool {
        self.loaded
            .read()
            .is_ok_and(|loaded| loaded.signature.as_ref() == Some(signature))
    }

    /// Remembers a failed attempt so that it is not retried every poll, and
    /// tells the admin (log and UI banner).
    fn failed(&self, signature: Signature, reason: &str) -> bool {
        let Ok(mut loaded) = self.loaded.write() else {
            return false;
        };
        let consequence = if loaded.acceptor.is_some() {
            "keeping the keys in use"
        } else {
            "Kerberos logins are refused"
        };
        let warning = format!("{reason} ({consequence})");
        if loaded.warning.as_ref() != Some(&warning) {
            loaded.retract_warning();
            emit_runtime_warning(warning.clone());
            loaded.warning = Some(warning);
        }
        loaded.signature = Some(signature);
        false
    }

    /// Swaps in a freshly built acceptor (keeping the replay cache), or keeps
    /// the current one when building failed.
    fn finish(
        &self,
        fresh: Result<KerberosAcceptor, GssError>,
        signature: Signature,
        origin: &str,
    ) -> bool {
        match fresh {
            Ok(fresh) => {
                let Ok(mut loaded) = self.loaded.write() else {
                    return false;
                };
                // never log keys; principals, key versions and enctypes only
                info!(keys = ?describe_keys(&fresh.key_info()), "WinRM Kerberos keytab loaded");
                let aliased = host_from_http(&fresh.http_without_host());
                if !aliased.is_empty() {
                    info!(
                        principals = ?aliased,
                        "HOST/<host> is served from the HTTP/<host> key; Windows 11 WinRM clients ask the KDC for HOST/<host>, so register that SPN on the service account too (see docs/winrm/01-admin-setup.md)"
                    );
                }
                let acceptor = match &loaded.acceptor {
                    // keep the replay cache across reloads
                    Some(current) => current.with_keys_of(&fresh),
                    None => fresh,
                };
                loaded.acceptor = Some(Arc::new(acceptor));
                loaded.signature = Some(signature);
                loaded.retract_warning();
                true
            }
            Err(error) => {
                let message = refuse(&format!("{origin}: {error}"));
                self.failed(signature, &message)
            }
        }
    }

    /// Loads the keytab once, now, so that the first connection finds it, then
    /// watches the configuration and the keytab file and reloads when either
    /// changes. The watcher waits one poll before its first check: the load
    /// here is the only one at startup.
    pub async fn start(self: &Arc<Self>, services: Services) {
        let config = services.config.lock().await.store.winrm.kerberos.clone();
        self.reload(&config, true, &*services.secret_backends).await;
        let this = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(RELOAD_POLL).await;
                let config = services.config.lock().await.store.winrm.kerberos.clone();
                this.reload(&config, false, &*services.secret_backends)
                    .await;
            }
        });
    }
}

/// The keys of a keytab as the startup log shows them: principal, key
/// version, enctype, and whether the key is the newest of its principal or
/// the one before it, which still opens the tickets issued before a rotation.
fn describe_keys(keys: &[(String, u32, u16)]) -> Vec<String> {
    keys.iter()
        .map(|(principal, kvno, etype)| {
            let newest = keys
                .iter()
                .filter(|(other, ..)| other == principal)
                .map(|(_, kvno, _)| *kvno)
                .max()
                .unwrap_or(*kvno);
            let role = if *kvno < newest {
                "previous, still accepted"
            } else {
                "newest"
            };
            format!("{principal} kvno {kvno} etype {etype} ({role})")
        })
        .collect()
}

/// The `HOST/` principals that borrow the key of the `HTTP/` principals given.
fn host_from_http(http_only: &[String]) -> Vec<String> {
    http_only
        .iter()
        .filter_map(|principal| {
            let (class, rest) = principal.split_once('/')?;
            class
                .eq_ignore_ascii_case("HTTP")
                .then(|| format!("HOST/{rest}"))
        })
        .collect()
}

fn build(bytes: &[u8], spns: &[String]) -> Result<KerberosAcceptor, GssError> {
    KerberosAcceptor::from_keytab_bytes(bytes, AcceptorOptions::default())
        .and_then(|acceptor| acceptor.restrict_to(spns))
        .and_then(|acceptor| acceptor.check_realm_spellings().map(|()| acceptor))
}

/// Whether `realm` is the realm of a keytab key or a configured alias. Realms
/// are compared ignoring ASCII letter case (see [`realm_key`]), the way the
/// stored credentials are; only a dotless name, a NetBIOS-style one, can match
/// an alias, so a real realm is never taken for an alias.
pub fn realm_is_accepted(
    realm: &str,
    keytab_realms: &[String],
    config: &WinRmKerberosConfig,
) -> bool {
    let key = realm_key(realm);
    keytab_realms.iter().any(|r| realm_key(r) == key)
        || (!realm.contains('.')
            && config
                .realm_aliases
                .keys()
                .any(|alias| realm_key(alias) == key))
}

/// The principal as `user@REALM` with a realm alias resolved to its realm. The
/// realm of a ticket is otherwise kept as the ticket spelled it; only the keys
/// derived from the result fold case.
pub fn canonical_principal(principal: &ClientPrincipal, config: &WinRmKerberosConfig) -> String {
    let realm = if principal.realm.contains('.') {
        principal.realm.clone()
    } else {
        let wanted = realm_key(&principal.realm);
        config
            .realm_aliases
            .iter()
            .find(|(alias, _)| realm_key(alias) == wanted)
            .map_or_else(|| principal.realm.clone(), |(_, realm)| realm_key(realm))
    };
    format!("{}@{}", principal.components.join("/"), realm)
}

/// The principal of a ticket as the ticket spelled it, for the log (no alias is
/// resolved).
pub fn canonical_principal_text(principal: &ClientPrincipal) -> String {
    format!("{}@{}", principal.components.join("/"), principal.realm)
}

/// Whether a ticket's principal is a plain name: every component and the realm
/// non-empty and free of white space and control characters, and no `/` or `@`
/// inside a component (or the realm). A name that is not would be told apart
/// from another only by characters the stored credentials never contain, so it
/// is refused instead of being trimmed or joined into the name of another
/// principal (`["alice", "admin"]` and `["alice/admin"]` would otherwise read
/// the same).
pub fn is_plain_principal(principal: &ClientPrincipal) -> bool {
    let plain = |text: &str, forbidden: &[char]| {
        !text.is_empty()
            && !text
                .chars()
                .any(|c| c.is_control() || c.is_whitespace() || forbidden.contains(&c))
    };
    !principal.components.is_empty()
        && principal.components.iter().all(|c| plain(c, &['/', '@']))
        && plain(&principal.realm, &['/', '@'])
}

/// A ticket realm that is accepted only because case was ignored.
#[derive(Debug, PartialEq, Eq)]
pub struct RealmCaseFold {
    /// The realm as the ticket spelled it
    pub ticket: String,
    /// The spelling it was matched with: the keytab's, or the upper-case form
    /// of the stored credentials
    pub matched: String,
}

/// Whether the (dotted) realm of a ticket matches a keytab realm or the stored
/// credentials only after case folding. A KDC sends its realm in the spelling
/// it has, so this fires for a keytab made with another spelling than the
/// KDC's (a harmless slip), and for a realm that differs from the one Warpgate
/// serves only in case (which Warpgate cannot tell from it: see the security
/// notes).
pub fn realm_case_fold(ticket_realm: &str, keytab_realms: &[String]) -> Option<RealmCaseFold> {
    if !ticket_realm.contains('.') || keytab_realms.iter().any(|r| r == ticket_realm) {
        return None;
    }
    let key = realm_key(ticket_realm);
    let matched = keytab_realms
        .iter()
        .find(|r| realm_key(r) == key)
        .cloned()
        // no keytab realm of that name: stored credentials are keyed in upper case
        .or_else(|| (key != ticket_realm).then_some(key))?;
    Some(RealmCaseFold {
        ticket: ticket_realm.to_owned(),
        matched,
    })
}

/// The case-folded realms already reported in the process log.
static FOLDED_REPORTED: LazyLock<Mutex<HashSet<String>>> = LazyLock::new(Mutex::default);

/// Writes the process log line for a [`RealmCaseFold`], once per spelling.
pub fn report_case_fold(fold: &RealmCaseFold) {
    let first = FOLDED_REPORTED
        .lock()
        .is_ok_and(|mut seen| seen.insert(fold.ticket.clone()));
    if first {
        warn!(
            ticket_realm = %fold.ticket,
            matched_realm = %fold.matched,
            "A Kerberos ticket names its realm in another letter case than the keytab or the stored credentials; it is accepted because realms are compared ignoring case. If the KDC does not send this spelling itself, check that no other realm with this name is trusted"
        );
    }
}

/// Problems of `realm_aliases` against the realms of the loaded keytab, one
/// sentence each: an alias named like a keytab realm (the alias then rewrites
/// the realm of tickets that name it), and an alias that names none of them
/// (it could never map a ticket).
pub fn alias_problems(realms: &[String], config: &WinRmKerberosConfig) -> Vec<String> {
    let mut problems = Vec::new();
    for (alias, target) in &config.realm_aliases {
        if realms.iter().any(|r| realm_key(r) == realm_key(alias)) {
            problems.push(format!(
                "winrm.kerberos.realm_aliases: the alias `{alias}` has the name of a realm of the keytab, so tickets for that realm are rewritten to `{}`",
                realm_key(target)
            ));
        }
        if !realms.iter().any(|r| realm_key(r) == realm_key(target)) {
            problems.push(format!(
                "winrm.kerberos.realm_aliases: `{alias}` points at `{target}`, which is no realm of the keytab ({}); no ticket can be mapped through it",
                realms.join(", ")
            ));
        }
    }
    problems
}

/// What a login resolves to.
#[derive(Debug, PartialEq, Eq)]
pub enum Resolution {
    /// The Warpgate user the principal belongs to
    User(String),
    /// No Warpgate user has this principal
    UnknownPrincipal,
    /// The principal's credential exists but this ticket is not accepted for
    /// it: the account SID in the PAC is not the one the credential is bound
    /// to, or a bound credential needs a PAC the ticket does not have
    Refused {
        username: String,
        user_id: warpgate_common::UserId,
        reason: String,
    },
}

/// What the SID binding of a credential says about a ticket's PAC.
#[derive(Debug, PartialEq, Eq)]
enum Binding {
    Accept,
    /// Accept, and store this SID as the credential's bound SID
    Bind(Sid),
    Refuse(String),
}

/// Compares a ticket's PAC with what the credential is bound to. `bound` is
/// the stored SID text; `bind_next` the admin's request to bind at the next
/// login.
fn decide(bound: Option<&str>, bind_next: bool, pac: &PacStatus, require_pac: bool) -> Binding {
    let Some(bound) = bound else {
        return match pac {
            PacStatus::Verified(identity) if bind_next => Binding::Bind(identity.user_sid.clone()),
            _ => Binding::Accept,
        };
    };
    let Ok(bound) = bound.parse::<Sid>() else {
        return Binding::Refuse(
            "the SID stored for this credential is not a valid SID: correct it in the credential"
                .to_owned(),
        );
    };
    match pac {
        PacStatus::Verified(identity) if identity.user_sid == bound => Binding::Accept,
        PacStatus::Verified(identity) => Binding::Refuse(format!(
            "the ticket is for the account with SID {} but this credential is bound to {bound}: the account was deleted and created again under the same name, or another account has taken it over",
            identity.user_sid
        )),
        PacStatus::Absent if require_pac => Binding::Refuse(format!(
            "this credential is bound to the SID {bound} but the ticket carries no PAC (the KDC sent none), and winrm.kerberos.require_pac is on"
        )),
        PacStatus::Unusable(reason) if require_pac => Binding::Refuse(format!(
            "this credential is bound to the SID {bound} but the ticket's PAC cannot be used ({reason}), and winrm.kerberos.require_pac is on"
        )),
        // a readable SID that is not the bound one is refused whatever require_pac says:
        // only a PAC with no readable SID at all follows require_pac
        PacStatus::UnusableWithSid { user_sid, .. } if *user_sid != bound => {
            Binding::Refuse(format!(
                "the ticket's PAC names the account with SID {user_sid} but this credential is bound to {bound}: the account was deleted and created again under the same name, or another account has taken it over"
            ))
        }
        PacStatus::UnusableWithSid { reason, .. } if require_pac => Binding::Refuse(format!(
            "this credential is bound to the SID {bound} but the ticket's PAC cannot be used ({reason}), and winrm.kerberos.require_pac is on"
        )),
        PacStatus::Absent | PacStatus::Unusable(_) | PacStatus::UnusableWithSid { .. } => {
            Binding::Accept
        }
    }
}

/// The SID check for a further login on a connection that is already open
/// (every re-login is resolved again). Same rule as the first
/// login, but it never stores a SID: binding on the next login is for the
/// login that opens a connection.
pub fn check_relogin_pac(
    bound_sid: Option<&str>,
    pac: &PacStatus,
    require_pac: bool,
) -> Result<(), String> {
    match decide(bound_sid, false, pac, require_pac) {
        Binding::Refuse(reason) => Err(reason),
        Binding::Accept | Binding::Bind(_) => Ok(()),
    }
}

/// Credentials that were already told to be unbound, so that the hint is
/// logged once per process and not at every login.
static HINTED: std::sync::LazyLock<std::sync::Mutex<std::collections::HashSet<Uuid>>> =
    std::sync::LazyLock::new(Default::default);

fn hint_unbound(credential: &KerberosCredential::Model, pac: &PacStatus) {
    let first = HINTED
        .lock()
        .is_ok_and(|mut hinted| hinted.insert(credential.id));
    if !first {
        return;
    }
    match pac {
        PacStatus::Verified(identity) => info!(
            principal = %credential.principal,
            sid = %identity.user_sid,
            "This Kerberos credential is not bound to an account SID: bind the SID {} in the credential so that a deleted and recreated account cannot use it",
            identity.user_sid
        ),
        PacStatus::Absent | PacStatus::Unusable(_) | PacStatus::UnusableWithSid { .. } => info!(
            principal = %credential.principal,
            "This Kerberos credential is not bound to an account SID, and the ticket has no usable PAC to take one from"
        ),
    }
}

/// Applies the binding of `credential` to a login. An unbound credential with
/// the admin's "bind on next login" takes the SID of the PAC (only one login
/// wins the update).
async fn check_binding(
    db: &sea_orm::DatabaseConnection,
    credential: KerberosCredential::Model,
    username: &str,
    pac: &PacStatus,
    require_pac: bool,
) -> Result<(), String> {
    let decision = decide(
        credential.bound_sid.as_deref(),
        credential.bind_on_next_login,
        pac,
        require_pac,
    );
    match decision {
        Binding::Accept => {
            if credential.bound_sid.is_none() {
                if credential.bind_on_next_login {
                    warn!(
                        principal = %credential.principal,
                        "This Kerberos credential should bind to an SID at the next login, but the ticket has no usable PAC: not bound"
                    );
                } else {
                    hint_unbound(&credential, pac);
                }
            }
            Ok(())
        }
        Binding::Refuse(reason) => Err(reason),
        Binding::Bind(sid) => {
            let sid_text = sid.to_string();
            // only the login that still finds it unbound stores the SID
            let updated = KerberosCredential::Entity::update_many()
                .col_expr(
                    KerberosCredential::Column::BoundSid,
                    sea_orm::sea_query::Expr::value(sid_text.clone()),
                )
                .col_expr(
                    KerberosCredential::Column::BindOnNextLogin,
                    sea_orm::sea_query::Expr::value(false),
                )
                .filter(KerberosCredential::Column::Id.eq(credential.id))
                .filter(KerberosCredential::Column::BoundSid.is_null())
                .filter(KerberosCredential::Column::BindOnNextLogin.eq(true))
                .exec(db)
                .await
                .map_err(|error| {
                    warn!(%error, "Could not store the SID of a Kerberos credential");
                    "the SID of the account could not be stored".to_owned()
                })?;
            if updated.rows_affected == 1 {
                info!(principal = %credential.principal, sid = %sid_text, "Bound a Kerberos credential to the account SID of its first login");
                AuditEvent::CredentialChanged {
                    change: CredentialChange::Updated,
                    credential_type: "kerberos".to_owned(),
                    credential_name: Some(credential.principal.clone()),
                    bound_sid: Some(sid_text.clone()),
                    previous_bound_sid: None,
                    via: CredentialChangedVia::AutoMap,
                    user_id: credential.user_id,
                    username: username.to_owned(),
                    actor_user_id: credential.user_id,
                }
                .emit();
                return Ok(());
            }
            // somebody else bound it first: compare with what is stored now
            let current = KerberosCredential::Entity::find_by_id(credential.id)
                .one(db)
                .await
                .ok()
                .flatten()
                .ok_or_else(|| "the credential was removed during the login".to_owned())?;
            match decide(current.bound_sid.as_deref(), false, pac, require_pac) {
                Binding::Refuse(reason) => Err(reason),
                Binding::Accept | Binding::Bind(_) => Ok(()),
            }
        }
    }
}

/// The Warpgate user a ticket's principal belongs to: the owner of a stored
/// Kerberos credential, or (only with the WinRM setting 'Map Kerberos principals to users
/// automatically', and only for the keytab's realms) the user named like the principal's user part, in which
/// case the credential is stored so that it can be seen and revoked. A
/// credential bound to an account SID only accepts tickets whose PAC names
/// that SID (see [`decide`]); an auto-mapped credential is bound to the SID
/// of the PAC it was mapped from, when there is one.
pub async fn resolve_user(
    db: &sea_orm::DatabaseConnection,
    principal: &str,
    keytab_realms: &[String],
    config: &WinRmKerberosConfig,
    pac: &PacStatus,
) -> Resolution {
    // the callers refuse a principal that is not plain; a name with white space
    // or control characters must not reach the key (which would not trim it)
    if principal
        .chars()
        .any(|c| c.is_control() || c.is_whitespace())
    {
        return Resolution::UnknownPrincipal;
    }
    let key = ticket_principal_key(principal);
    match KerberosCredential::find_by_key(db, &key).await {
        Ok(Some(credential)) => {
            return match User::Entity::find_by_id(credential.user_id).one(db).await {
                Ok(Some(user)) => {
                    match check_binding(db, credential, &user.username, pac, config.require_pac)
                        .await
                    {
                        Ok(()) => Resolution::User(user.username),
                        Err(reason) => Resolution::Refused {
                            username: user.username,
                            user_id: user.id,
                            reason,
                        },
                    }
                }
                Ok(None) => Resolution::UnknownPrincipal,
                Err(error) => {
                    warn!(%error, "Could not look up the user of a Kerberos credential");
                    Resolution::UnknownPrincipal
                }
            };
        }
        Ok(None) => {}
        Err(error) => {
            warn!(%error, "Could not look up a Kerberos credential");
            return Resolution::UnknownPrincipal;
        }
    }
    if !crate::policy::current(db).await.auto_map_username {
        return Resolution::UnknownPrincipal;
    }
    let Some((user_part, realm)) = principal.rsplit_once('@') else {
        return Resolution::UnknownPrincipal;
    };
    if user_part.contains(['/', '@']) || !realm_is_accepted(realm, keytab_realms, config) {
        return Resolution::UnknownPrincipal;
    }
    let Some(user) = mappable_user(db, user_part).await else {
        return Resolution::UnknownPrincipal;
    };
    let bound_sid = match pac {
        PacStatus::Verified(identity) => Some(identity.user_sid.to_string()),
        PacStatus::Absent | PacStatus::Unusable(_) | PacStatus::UnusableWithSid { .. } => None,
    };
    let model = KerberosCredential::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(user.id),
        bound_sid: Set(bound_sid.clone()),
        ..KerberosCredential::ActiveModel::from(warpgate_common::UserKerberosCredential {
            principal: principal.to_owned(),
        })
    };
    match model.insert(db).await {
        Ok(_) => {
            info!(username = %user.username, principal, sid = ?bound_sid, "Mapped a Kerberos principal to the user of the same name");
            AuditEvent::CredentialChanged {
                change: CredentialChange::Created,
                credential_type: "kerberos".to_owned(),
                credential_name: Some(principal.to_owned()),
                bound_sid: bound_sid.clone(),
                previous_bound_sid: None,
                via: CredentialChangedVia::AutoMap,
                user_id: user.id,
                username: user.username.clone(),
                actor_user_id: user.id,
            }
            .emit();
            Resolution::User(user.username)
        }
        // lost a race with the same login, or the principal belongs to someone
        // else now: look again, and use whatever the stored credential says
        Err(error) => {
            debug!(%error, "Could not store the auto-mapped Kerberos credential");
            let Some(credential) = KerberosCredential::find_by_key(db, &key)
                .await
                .ok()
                .flatten()
            else {
                return Resolution::UnknownPrincipal;
            };
            let Some(user) = User::Entity::find_by_id(credential.user_id)
                .one(db)
                .await
                .ok()
                .flatten()
            else {
                return Resolution::UnknownPrincipal;
            };
            match check_binding(db, credential, &user.username, pac, config.require_pac).await {
                Ok(()) => Resolution::User(user.username),
                Err(reason) => Resolution::Refused {
                    username: user.username,
                    user_id: user.id,
                    reason,
                },
            }
        }
    }
}

/// Case-insensitive match of a user name, the same condition the admin API and the SSH
/// login use to look an account up.
fn user_name_eq_ci(username: &str) -> sea_orm::sea_query::SimpleExpr {
    // `ExprTrait` is imported here because it shadows `serde_json::Value::is_null`.
    use sea_orm::sea_query::{Expr, ExprTrait, Func};
    Expr::expr(Func::lower(Expr::col(User::Column::Username))).eq(username.to_lowercase())
}

/// The user an automatically mapped login may be mapped to: the account named like the
/// principal's user part, unless it holds any administrator permission (or that cannot be
/// found out): whoever can create or rename accounts in the realm could become that user, so
/// administrators get their credential from an administrator.
async fn mappable_user(db: &sea_orm::DatabaseConnection, user_part: &str) -> Option<User::Model> {
    let user = User::Entity::find()
        .filter(user_name_eq_ci(user_part))
        .one(db)
        .await
        .ok()
        .flatten()?;
    if user_is_admin(db, user.id).await.unwrap_or(true) {
        warn!(
            username = %user.username,
            "Not mapping a Kerberos principal to a user with administrator roles: add the credential by hand"
        );
        return None;
    }
    Some(user)
}

/// Whether the user holds a role with any administrative permission.
async fn user_is_admin(
    db: &sea_orm::DatabaseConnection,
    user_id: warpgate_common::UserId,
) -> Result<bool, sea_orm::DbErr> {
    let roles = User::Entity::find_by_id(user_id)
        .find_with_related(warpgate_db_entities::AdminRole::Entity)
        .all(db)
        .await?
        .into_iter()
        .next()
        .map(|(_, roles)| roles)
        .unwrap_or_default();
    Ok(
        warpgate_common::AdminPermissionSet::from_roles(roles.into_iter().map(Into::into))
            .is_admin(),
    )
}

/// Adapts the GSS context to the sealing library.
pub struct Sealer<'a>(pub &'a mut AcceptorContext);

impl SealContext for Sealer<'_> {
    type Error = GssError;

    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), GssError> {
        warpgate_winrm_gss::SealContext::seal(self.0, plaintext)
    }

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, GssError> {
        warpgate_winrm_gss::SealContext::unseal(self.0, token, ciphertext)
    }
}

#[cfg(test)]
mod tests {
    #[cfg(all(unix, not(target_vendor = "apple")))]
    #[test]
    fn supplementary_gids_are_the_groups_of_the_process() {
        let expected: Vec<u32> = nix::unistd::getgroups()
            .unwrap()
            .into_iter()
            .map(nix::unistd::Gid::as_raw)
            .collect();
        assert_eq!(super::supplementary_gids(), expected);
    }

    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;

    use warpgate_db_entities::KerberosCredential::principal_key;

    use super::*;

    fn config(aliases: &[(&str, &str)]) -> WinRmKerberosConfig {
        WinRmKerberosConfig {
            realm_aliases: aliases
                .iter()
                .map(|(a, r)| ((*a).to_owned(), (*r).to_owned()))
                .collect::<BTreeMap<_, _>>(),
            ..WinRmKerberosConfig::default()
        }
    }

    #[test]
    fn realms_match_ignoring_case_and_only_dotless_names_match_aliases() {
        let realms = vec!["EXAMPLE.TEST".to_owned()];
        let aliases = config(&[("EXAMPLE", "EXAMPLE.TEST")]);
        for accepted in ["EXAMPLE.TEST", "example.test", "Example.Test"] {
            assert!(
                realm_is_accepted(accepted, &realms, &config(&[])),
                "{accepted}"
            );
            assert!(realm_is_accepted(accepted, &realms, &aliases), "{accepted}");
        }
        assert!(realm_is_accepted("Example", &realms, &aliases));
        assert!(realm_is_accepted("example", &realms, &aliases));
        for refused in [
            "OTHER.TEST",
            "EXAMPLE.TEST.EVIL",
            "EXAMPLE.TES",
            "",
            "EXAMPLE.TEST ",
            " EXAMPLE.TEST",
        ] {
            assert!(
                !realm_is_accepted(refused, &realms, &config(&[])),
                "{refused:?}"
            );
            assert!(
                !realm_is_accepted(refused, &realms, &aliases),
                "{refused:?}"
            );
        }
        // a dotted realm never matches through an alias, whatever the alias is called
        let only_alias = vec!["OTHER.TEST".to_owned()];
        assert!(!realm_is_accepted("example.test", &only_alias, &aliases));
        assert!(!realm_is_accepted("EXAMPLE.", &only_alias, &aliases));
    }

    #[test]
    fn a_keytab_realm_spelled_in_mixed_case_is_accepted_in_every_case() {
        let realms = vec!["Example.Com".to_owned()];
        for accepted in ["EXAMPLE.COM", "Example.Com", "example.com"] {
            assert!(
                realm_is_accepted(accepted, &realms, &config(&[])),
                "{accepted}"
            );
        }
        assert!(!realm_is_accepted("EXAMPLE.ORG", &realms, &config(&[])));
    }

    #[test]
    fn realms_are_folded_in_ascii_only() {
        // `ß`, the long s, the dotless i and the Kelvin sign fold to nothing ASCII
        assert_eq!(realm_key("straße"), "STRAßE");
        assert_ne!(realm_key("EXAMPLE.TEſT"), "EXAMPLE.TEST");
        assert_ne!(realm_key("EXAMPLE.TEST"), realm_key("EXAMPLE.TEST\u{212a}"));
        assert_ne!(realm_key("ıpv4.test"), "IPV4.TEST");
        assert_ne!(realm_key("ｅｘａｍｐｌｅ.test"), "EXAMPLE.TEST");
        let realms = vec!["EXAMPLE.TEST".to_owned(), "KRB.TEST".to_owned()];
        for lookalike in [
            "EXAMPLE.TEſT",
            "example.teſt",
            "ıEXAMPLE.TEST",
            "ＬＡＢ.TEST",
            "KRB.TEST\u{212a}",
            "krb.test\u{212a}",
        ] {
            assert!(
                !realm_is_accepted(lookalike, &realms, &config(&[("EXAMPLE", "EXAMPLE.TEST")])),
                "{lookalike}"
            );
        }
        assert!(!realm_is_accepted(
            "ＬＡＢ",
            &realms,
            &config(&[("EXAMPLE", "EXAMPLE.TEST")])
        ));
        assert!(!realm_is_accepted(
            "EXAMPLE\u{212a}",
            &realms,
            &config(&[("EXAMPLEK", "EXAMPLE.TEST")])
        ));
        // the key of a ticket principal is ASCII-folded too
        assert_ne!(
            ticket_principal_key("alicé@EXAMPLE.TEST"),
            ticket_principal_key("alice@EXAMPLE.TEST")
        );
        assert_ne!(
            ticket_principal_key("alice@EXAMPLE.TEſT"),
            ticket_principal_key("alice@EXAMPLE.TEST")
        );
        assert_ne!(
            ticket_principal_key("\u{212a}@EXAMPLE.TEST"),
            ticket_principal_key("k@EXAMPLE.TEST")
        );
    }

    #[test]
    fn principals_are_written_with_the_aliased_realm() {
        let principal = ClientPrincipal {
            pac: PacStatus::Absent,
            components: vec!["alice".into()],
            realm: "example".into(),
        };
        assert_eq!(
            canonical_principal(&principal, &config(&[("EXAMPLE", "EXAMPLE.TEST")])),
            "alice@EXAMPLE.TEST"
        );
        assert_eq!(
            canonical_principal(&principal, &config(&[])),
            "alice@example"
        );
        // an alias in another case, and a target in another case, give one key
        for aliases in [
            config(&[("EXAMPLE", "example.test")]),
            config(&[("example", "EXAMPLE.TEST")]),
            config(&[("Example", "Example.Test")]),
        ] {
            assert_eq!(
                canonical_principal(&principal, &aliases),
                "alice@EXAMPLE.TEST"
            );
        }
        // an alias never rewrites a realm with a dot
        let dotted = ClientPrincipal {
            components: vec!["alice".into()],
            realm: "EXAMPLE.TEST".into(),
            pac: PacStatus::Absent,
        };
        assert_eq!(
            canonical_principal(&dotted, &config(&[("EXAMPLE.TEST", "OTHER.TEST")])),
            "alice@EXAMPLE.TEST"
        );
    }

    #[test]
    fn a_ticket_realm_in_another_case_is_not_the_stored_principal() {
        let upper = ClientPrincipal {
            components: vec!["Alice".into()],
            realm: "EXAMPLE.TEST".into(),
            pac: PacStatus::Absent,
        };
        let lower = ClientPrincipal {
            components: vec!["alice".into()],
            realm: "example.test".into(),
            pac: PacStatus::Absent,
        };
        let none = config(&[]);
        let stored = principal_key("alice@EXAMPLE.TEST");
        // the user part and the realm are both case-insensitive
        assert_eq!(principal_key(&canonical_principal(&upper, &none)), stored);
        assert_eq!(principal_key(&canonical_principal(&lower, &none)), stored);
    }

    fn client(components: &[&str], realm: &str) -> ClientPrincipal {
        ClientPrincipal {
            components: components.iter().map(|c| (*c).to_owned()).collect(),
            realm: realm.to_owned(),
            pac: PacStatus::Absent,
        }
    }

    #[test]
    fn ticket_principals_are_plain_names_or_refused() {
        assert!(is_plain_principal(&client(&["alice"], "EXAMPLE.TEST")));
        assert!(is_plain_principal(&client(
            &["HTTP", "host.example.test"],
            "EXAMPLE.TEST"
        )));
        for bad in [
            client(&[" alice"], "EXAMPLE.TEST"),
            client(&["alice "], "EXAMPLE.TEST"),
            client(&["alice"], "EXAMPLE.TEST "),
            client(&["alice"], " EXAMPLE.TEST"),
            client(&["alice/admin"], "EXAMPLE.TEST"),
            client(&["a@b"], "EXAMPLE.TEST"),
            client(&["al\tice"], "EXAMPLE.TEST"),
            client(&["al\0ice"], "EXAMPLE.TEST"),
            client(&["a b"], "EXAMPLE.TEST"),
            client(&[""], "EXAMPLE.TEST"),
            client(&["alice"], ""),
            client(&["alice"], "EXAMPLE@TEST"),
            client(&["alice"], "EXAMPLE/TEST"),
            client(&[], "EXAMPLE.TEST"),
        ] {
            assert!(!is_plain_principal(&bad), "{bad:?}");
        }
    }

    #[test]
    fn a_ticket_key_is_not_trimmed() {
        assert_ne!(
            ticket_principal_key(" alice@EXAMPLE.TEST"),
            ticket_principal_key("alice@EXAMPLE.TEST")
        );
        assert_ne!(
            ticket_principal_key("alice@EXAMPLE.TEST "),
            ticket_principal_key("alice@EXAMPLE.TEST")
        );
        // an administrator's input is trimmed
        assert_eq!(
            principal_key(" alice@EXAMPLE.TEST "),
            ticket_principal_key("alice@EXAMPLE.TEST")
        );
        // two components and one component holding a slash are two names
        let two = canonical_principal(&client(&["alice", "admin"], "EXAMPLE.TEST"), &config(&[]));
        let one = canonical_principal(&client(&["alice/admin"], "EXAMPLE.TEST"), &config(&[]));
        assert_eq!(two, one);
        assert!(is_plain_principal(&client(
            &["alice", "admin"],
            "EXAMPLE.TEST"
        )));
        assert!(!is_plain_principal(&client(
            &["alice/admin"],
            "EXAMPLE.TEST"
        )));
    }

    #[test]
    fn a_ticket_realm_matched_only_after_folding_is_reported() {
        let realms = vec!["EXAMPLE.TEST".to_owned()];
        assert_eq!(realm_case_fold("EXAMPLE.TEST", &realms), None);
        assert_eq!(
            realm_case_fold("example.test", &realms),
            Some(RealmCaseFold {
                ticket: "example.test".into(),
                matched: "EXAMPLE.TEST".into()
            })
        );
        // a keytab made with the lower-case spelling: the KDC's upper case matches the
        // stored credentials, not the keytab
        assert_eq!(
            realm_case_fold("EXAMPLE.TEST", &["example.test".to_owned()]),
            Some(RealmCaseFold {
                ticket: "EXAMPLE.TEST".into(),
                matched: "example.test".into()
            })
        );
        assert_eq!(
            realm_case_fold("example.test", &["example.test".to_owned()]),
            None
        );
        // a realm that is not the keytab's but has credentials stored in upper case
        assert_eq!(
            realm_case_fold("partner.test", &realms),
            Some(RealmCaseFold {
                ticket: "partner.test".into(),
                matched: "PARTNER.TEST".into()
            })
        );
        assert_eq!(realm_case_fold("PARTNER.TEST", &realms), None);
        // a dotless realm (a NetBIOS name) is not a spelling of anything
        assert_eq!(realm_case_fold("example", &realms), None);
    }

    #[test]
    fn alias_problems_name_shadowing_and_dangling_aliases() {
        let realms = vec!["EXAMPLE".to_owned(), "KRB.TEST".to_owned()];
        assert!(alias_problems(&realms, &config(&[("CORP", "KRB.TEST")])).is_empty());
        let shadow = alias_problems(&realms, &config(&[("example", "KRB.TEST")]));
        assert_eq!(shadow.len(), 1, "{shadow:?}");
        assert!(shadow[0].contains("`example`") && shadow[0].contains("KRB.TEST"));
        let dangling = alias_problems(&realms, &config(&[("CORP", "NOWHERE.TEST")]));
        assert_eq!(dangling.len(), 1, "{dangling:?}");
        assert!(dangling[0].contains("NOWHERE.TEST"));
        // the target is compared in any case
        assert!(alias_problems(&realms, &config(&[("CORP", "krb.test")])).is_empty());
    }

    /// A database with the migrations applied, one user and the automatic
    /// mapping switched on or off.
    async fn database(auto_map: bool, users: &[&str]) -> sea_orm::DatabaseConnection {
        use sea_orm::Database;
        use warpgate_db_entities::Parameters::{
            self, ConfigMigrationValues, set_config_migration_values,
        };
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        Parameters::Entity::update_many()
            .col_expr(
                Parameters::Column::WinrmAutoMapUsername,
                sea_orm::sea_query::Expr::value(auto_map),
            )
            .exec(&db)
            .await
            .unwrap();
        for name in users {
            User::ActiveModel {
                id: Set(warpgate_common::UserId(Uuid::new_v4())),
                username: Set((*name).to_owned()),
                credential_policy: Set(serde_json::json!({})),
                description: Set(String::new()),
                rate_limit_bytes_per_second: Set(None),
                ldap_server_id: Set(None),
                ldap_object_uuid: Set(None),
                allowed_ip_ranges: Set(serde_json::Value::Null),
                provider: Set(None),
            }
            .insert(&db)
            .await
            .unwrap();
        }
        db
    }

    async fn stored(db: &sea_orm::DatabaseConnection) -> Vec<(String, String)> {
        let mut rows: Vec<_> = KerberosCredential::Entity::find()
            .all(db)
            .await
            .unwrap()
            .into_iter()
            .map(|c| (c.principal, c.principal_key))
            .collect();
        rows.sort();
        rows
    }

    fn pac_of(sid: &str) -> PacStatus {
        PacStatus::Verified(warpgate_winrm_gss::pac::PacIdentity {
            user_sid: sid.parse().unwrap(),
            requester_sid: None,
            account_name: "alice".into(),
            upn: None,
        })
    }

    async fn resolve(
        db: &sea_orm::DatabaseConnection,
        ticket: &ClientPrincipal,
        keytab_realms: &[&str],
        pac: &PacStatus,
    ) -> Resolution {
        let config = WinRmKerberosConfig::default();
        let realms: Vec<String> = keytab_realms.iter().map(|r| (*r).to_owned()).collect();
        resolve_user(
            db,
            &canonical_principal(ticket, &config),
            &realms,
            &config,
            pac,
        )
        .await
    }

    #[tokio::test]
    async fn auto_map_accepts_the_keytab_realm_in_any_case_and_stores_it_in_upper_case() {
        let db = database(true, &["alice"]).await;
        let resolution = resolve(
            &db,
            &client(&["alice"], "example.test"),
            &["EXAMPLE.TEST"],
            &PacStatus::Absent,
        )
        .await;
        assert_eq!(resolution, Resolution::User("alice".into()));
        assert_eq!(
            stored(&db).await,
            [(
                "alice@EXAMPLE.TEST".to_owned(),
                "alice@EXAMPLE.TEST".to_owned()
            )]
        );
        // the same ticket in the KDC's spelling finds that credential
        let again = resolve(
            &db,
            &client(&["alice"], "EXAMPLE.TEST"),
            &["EXAMPLE.TEST"],
            &PacStatus::Absent,
        )
        .await;
        assert_eq!(again, Resolution::User("alice".into()));
        assert_eq!(stored(&db).await.len(), 1);
    }

    #[tokio::test]
    async fn auto_map_in_the_kdcs_spelling_stores_the_same_row() {
        let db = database(true, &["alice"]).await;
        let resolution = resolve(
            &db,
            &client(&["alice"], "EXAMPLE.TEST"),
            &["EXAMPLE.TEST"],
            &PacStatus::Absent,
        )
        .await;
        assert_eq!(resolution, Resolution::User("alice".into()));
        assert_eq!(
            stored(&db).await,
            [(
                "alice@EXAMPLE.TEST".to_owned(),
                "alice@EXAMPLE.TEST".to_owned()
            )]
        );
    }

    #[tokio::test]
    async fn a_bound_credential_refuses_another_account_whatever_the_realm_case() {
        let db = database(false, &["alice"]).await;
        let user = User::Entity::find().one(&db).await.unwrap().unwrap();
        let mut model =
            KerberosCredential::ActiveModel::from(warpgate_common::UserKerberosCredential {
                principal: "alice@EXAMPLE.TEST".into(),
            });
        model.id = Set(Uuid::new_v4());
        model.user_id = Set(user.id);
        model.bound_sid = Set(Some("S-1-5-21-1-2-3-1105".into()));
        model.insert(&db).await.unwrap();
        let lower = client(&["alice"], "example.test");
        let refused = resolve(
            &db,
            &lower,
            &["EXAMPLE.TEST"],
            &pac_of("S-1-5-21-1-2-3-9999"),
        )
        .await;
        assert!(matches!(refused, Resolution::Refused { .. }), "{refused:?}");
        let accepted = resolve(
            &db,
            &lower,
            &["EXAMPLE.TEST"],
            &pac_of("S-1-5-21-1-2-3-1105"),
        )
        .await;
        assert_eq!(accepted, Resolution::User("alice".into()));
    }

    #[tokio::test]
    async fn auto_map_refuses_another_realm_and_stores_nothing() {
        let db = database(true, &["alice"]).await;
        for realm in [
            "OTHER.TEST",
            "other.test",
            "EXAMPLE.TEST.EVIL",
            "EXAMPLE.TEſT",
        ] {
            let resolution = resolve(
                &db,
                &client(&["alice"], realm),
                &["EXAMPLE.TEST"],
                &PacStatus::Absent,
            )
            .await;
            assert_eq!(resolution, Resolution::UnknownPrincipal, "{realm}");
        }
        assert!(stored(&db).await.is_empty());
    }

    #[tokio::test]
    async fn auto_map_never_maps_a_name_that_is_not_plain() {
        let db = database(true, &["alice", "admin"]).await;
        for principal in [
            "alice@EXAMPLE.TEST ",
            " alice@EXAMPLE.TEST",
            "alice /x@EXAMPLE.TEST",
            "a@b@EXAMPLE.TEST",
            "alice\t@EXAMPLE.TEST",
        ] {
            let config = WinRmKerberosConfig::default();
            let realms = vec!["EXAMPLE.TEST".to_owned()];
            let resolution =
                resolve_user(&db, principal, &realms, &config, &PacStatus::Absent).await;
            assert_eq!(resolution, Resolution::UnknownPrincipal, "{principal:?}");
        }
        assert!(stored(&db).await.is_empty());
    }

    #[tokio::test]
    async fn a_stored_credential_is_not_found_through_a_trimmed_or_joined_name() {
        let db = database(false, &["alice", "bob"]).await;
        let alice = User::Entity::find()
            .filter(user_name_eq_ci("alice"))
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        for principal in ["alice@EXAMPLE.TEST", "alice/admin@EXAMPLE.TEST"] {
            let mut model =
                KerberosCredential::ActiveModel::from(warpgate_common::UserKerberosCredential {
                    principal: principal.into(),
                });
            model.id = Set(Uuid::new_v4());
            model.user_id = Set(alice.id);
            model.insert(&db).await.unwrap();
        }
        let config = WinRmKerberosConfig::default();
        let realms = vec!["EXAMPLE.TEST".to_owned()];
        for principal in [
            " alice@EXAMPLE.TEST",
            "alice@EXAMPLE.TEST ",
            "alice\n@EXAMPLE.TEST",
        ] {
            let resolution =
                resolve_user(&db, principal, &realms, &config, &PacStatus::Absent).await;
            assert_eq!(resolution, Resolution::UnknownPrincipal, "{principal:?}");
        }
        // `["alice", "admin"]` is the stored `alice/admin`: a service-style name with a
        // slash only comes from two components, which the callers check
        let two = canonical_principal(&client(&["alice", "admin"], "EXAMPLE.TEST"), &config);
        assert_eq!(
            resolve_user(&db, &two, &realms, &config, &PacStatus::Absent).await,
            Resolution::User("alice".into())
        );
    }

    /// A row stored by an older version, in another case than the key it is
    /// looked up by, is still the credential of that name.
    #[tokio::test]
    async fn a_row_whose_key_has_another_case_still_matches() {
        let db = database(false, &["alice"]).await;
        let user = User::Entity::find().one(&db).await.unwrap().unwrap();
        KerberosCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(user.id),
            principal: Set("Alice@example.test".into()),
            principal_key: Set("Alice@example.test".into()),
            date_added: Set(None),
            bound_sid: Set(None),
            bind_on_next_login: Set(false),
        }
        .insert(&db)
        .await
        .unwrap();
        for realm in ["EXAMPLE.TEST", "example.test", "Example.Test"] {
            let resolution = resolve(
                &db,
                &client(&["alice"], realm),
                &["EXAMPLE.TEST"],
                &PacStatus::Absent,
            )
            .await;
            assert_eq!(resolution, Resolution::User("alice".into()), "{realm}");
        }
        assert_eq!(
            resolve(
                &db,
                &client(&["alice"], "OTHER.TEST"),
                &["EXAMPLE.TEST"],
                &PacStatus::Absent
            )
            .await,
            Resolution::UnknownPrincipal
        );
    }

    /// The credential lookup on every engine that is configured: SQLite always,
    /// PostgreSQL and MySQL when `WARPGATE_TEST_POSTGRES_URL` and
    /// `WARPGATE_TEST_MYSQL_URL` point at a server the user may create databases
    /// on. On MySQL the columns have an accent-insensitive collation.
    #[tokio::test]
    async fn the_credential_lookup_is_exact_in_ascii_on_every_engine() {
        use sea_orm::{ConnectionTrait, Database};
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };

        async fn checks(db: &sea_orm::DatabaseConnection) {
            let user = {
                let name = format!("u{}", Uuid::new_v4().simple());
                User::ActiveModel {
                    id: Set(warpgate_common::UserId(Uuid::new_v4())),
                    username: Set(name),
                    credential_policy: Set(serde_json::json!({})),
                    description: Set(String::new()),
                    rate_limit_bytes_per_second: Set(None),
                    ldap_server_id: Set(None),
                    ldap_object_uuid: Set(None),
                    allowed_ip_ranges: Set(serde_json::Value::Null),
                    provider: Set(None),
                }
                .insert(db)
                .await
                .unwrap()
            };
            let insert = |key: &'static str| {
                let user_id = user.id;
                async move {
                    KerberosCredential::ActiveModel {
                        id: Set(Uuid::new_v4()),
                        user_id: Set(user_id),
                        principal: Set(key.to_owned()),
                        principal_key: Set(key.to_owned()),
                        date_added: Set(None),
                        bound_sid: Set(None),
                        bind_on_next_login: Set(false),
                    }
                    .insert(db)
                    .await
                }
            };
            // a row an older version stored with accents: no ticket can name it
            insert("alicé@EXAMPLE.TEST").await.unwrap();
            assert!(
                KerberosCredential::find_by_key(db, "alice@EXAMPLE.TEST")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                KerberosCredential::find_by_key(db, "alicé@EXAMPLE.TEST")
                    .await
                    .unwrap()
                    .is_none()
            );
            // a row stored in another case than the key it is looked up by
            insert("Bob@example.test").await.unwrap();
            let found = KerberosCredential::find_by_key(db, "bob@EXAMPLE.TEST")
                .await
                .unwrap();
            assert_eq!(
                found.map(|c| c.principal_key).as_deref(),
                Some("Bob@example.test")
            );
            // an exact row
            insert("carol@EXAMPLE.TEST").await.unwrap();
            assert!(
                KerberosCredential::find_by_key(db, "carol@EXAMPLE.TEST")
                    .await
                    .unwrap()
                    .is_some()
            );
            assert!(
                KerberosCredential::find_by_key(db, "carol@EXAMPLE.TEST ")
                    .await
                    .unwrap()
                    .is_none()
            );
            assert!(
                KerberosCredential::find_by_key(db, "dave@EXAMPLE.TEST")
                    .await
                    .unwrap()
                    .is_none()
            );
        }

        set_config_migration_values(ConfigMigrationValues::default());
        let sqlite = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&sqlite)
            .await
            .unwrap();
        checks(&sqlite).await;

        for variable in ["WARPGATE_TEST_POSTGRES_URL", "WARPGATE_TEST_MYSQL_URL"] {
            let Some(url) = crate::shell_store::testing::server_url(variable) else {
                continue;
            };
            let server = Database::connect(&url).await.unwrap();
            let name = format!("wgtest_{}", Uuid::new_v4().simple());
            server
                .execute_unprepared(&format!("CREATE DATABASE {name}"))
                .await
                .unwrap();
            let (base, query) = url.split_once('?').unwrap_or((&url, ""));
            let (server_url, _) = base.rsplit_once('/').unwrap();
            let mut own_url = format!("{server_url}/{name}");
            if !query.is_empty() {
                own_url.push('?');
                own_url.push_str(query);
            }
            let db = Database::connect(own_url).await.unwrap();
            warpgate_db_migrations::migrate_database(&db).await.unwrap();
            checks(&db).await;
            db.close().await.unwrap();
            server
                .execute_unprepared(&format!("DROP DATABASE {name}"))
                .await
                .unwrap();
        }
    }

    /// Automatic mapping never maps to an account with any admin permission.
    #[tokio::test]
    async fn auto_map_never_maps_to_a_user_with_admin_rights() {
        use sea_orm::{Database, QueryFilter as _};
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };
        use warpgate_db_entities::{AdminRole, UserAdminRoleAssignment};

        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let new_user = |name: &str| User::ActiveModel {
            id: Set(warpgate_common::UserId(Uuid::new_v4())),
            username: Set(name.to_owned()),
            credential_policy: Set(serde_json::json!({})),
            description: Set(String::new()),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            provider: Set(None),
        };
        let plain = new_user("plain").insert(&db).await.unwrap();
        let admin = new_user("boss").insert(&db).await.unwrap();
        let role = AdminRole::Entity::find()
            .filter(AdminRole::Column::Builtin.eq(true))
            .one(&db)
            .await
            .unwrap()
            .expect("a built-in admin role");
        UserAdminRoleAssignment::ActiveModel {
            user_id: Set(admin.id),
            admin_role_id: Set(role.id),
        }
        .insert(&db)
        .await
        .unwrap();

        assert!(user_is_admin(&db, admin.id).await.unwrap());
        assert!(!user_is_admin(&db, plain.id).await.unwrap());
        assert!(mappable_user(&db, "boss").await.is_none());
        assert_eq!(mappable_user(&db, "plain").await.unwrap().id, plain.id);
        assert!(mappable_user(&db, "nobody").await.is_none());
    }

    #[test]
    fn dotted_realm_aliases_are_refused() {
        assert!(
            config(&[("EXAMPLE", "EXAMPLE.TEST")])
                .check_realm_aliases()
                .is_ok()
        );
        for bad in [
            "example.test",
            "EXAMPLE.",
            "",
            "A B",
            "EXAMPLE@X",
            "ABCDEFGHIJKLMNOP",
        ] {
            let error = config(&[(bad, "EXAMPLE.TEST")])
                .check_realm_aliases()
                .unwrap_err();
            assert!(error.contains("realm_aliases"), "{bad}: {error}");
        }
        assert!(config(&[("EXAMPLE", " ")]).check_realm_aliases().is_err());
        // two names that differ only in case are one alias
        let error = config(&[("EXAMPLE", "EXAMPLE.TEST"), ("example", "EXAMPLE.TEST")])
            .check_realm_aliases()
            .unwrap_err();
        assert!(
            error.contains("`EXAMPLE`") && error.contains("`example`"),
            "{error}"
        );
        // realm names are ASCII
        assert!(
            config(&[("ＥＸＡＭＰＬＥ", "EXAMPLE.TEST")])
                .check_realm_aliases()
                .is_err()
        );
        assert!(
            config(&[("EXAMPLEé", "EXAMPLE.TEST")])
                .check_realm_aliases()
                .is_err()
        );
    }

    /// A keytab with one AES256 key for `HTTP/<host>@EXAMPLE.TEST`.
    fn keytab_bytes(host: &str, kvno: u8, fill: u8) -> Vec<u8> {
        let mut record = Vec::new();
        record.extend(2u16.to_be_bytes());
        record.extend(12u16.to_be_bytes());
        record.extend(b"EXAMPLE.TEST");
        for part in ["HTTP", host] {
            record.extend((part.len() as u16).to_be_bytes());
            record.extend(part.as_bytes());
        }
        record.extend(1u32.to_be_bytes());
        record.extend(0u32.to_be_bytes());
        record.push(kvno);
        record.extend(18u16.to_be_bytes());
        record.extend(32u16.to_be_bytes());
        record.extend([fill; 32]);
        let mut out = vec![5, 2];
        out.extend((record.len() as i32).to_be_bytes());
        out.extend(record);
        out
    }

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(tag: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("wg-kt-{tag}-{}", Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn file(&self, name: &str, bytes: &[u8], mode: u32) -> PathBuf {
            use std::os::unix::fs::PermissionsExt;
            let path = self.0.join(name);
            std::fs::write(&path, bytes).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            path
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// A resolver that answers with what the test put in it.
    #[derive(Default)]
    struct FakeResolver {
        value: std::sync::Mutex<Option<String>>,
        calls: std::sync::atomic::AtomicUsize,
    }

    impl FakeResolver {
        fn holding(value: &str) -> Self {
            Self {
                value: std::sync::Mutex::new(Some(value.to_owned())),
                calls: 0.into(),
            }
        }

        fn calls(&self) -> usize {
            self.calls.load(std::sync::atomic::Ordering::SeqCst)
        }
    }

    #[async_trait::async_trait]
    impl SecretResolver for FakeResolver {
        async fn resolve(
            &self,
            reference: &SecretRef,
        ) -> Result<warpgate_common::Secret<String>, warpgate_common::SecretError> {
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.value
                .lock()
                .unwrap()
                .clone()
                .map(warpgate_common::Secret::new)
                .ok_or_else(|| warpgate_common::SecretError::NotFound {
                    path: reference.kv_path(),
                })
        }
    }

    const NO_SECRETS: FakeNone = FakeNone;

    struct FakeNone;

    #[async_trait::async_trait]
    impl SecretResolver for FakeNone {
        async fn resolve(
            &self,
            reference: &SecretRef,
        ) -> Result<warpgate_common::Secret<String>, warpgate_common::SecretError> {
            Err(warpgate_common::SecretError::BackendNotConfigured {
                backend: reference.backend.clone(),
            })
        }
    }

    fn file_config(path: &Path) -> WinRmKerberosConfig {
        WinRmKerberosConfig {
            keytab_path: path.display().to_string(),
            ..WinRmKerberosConfig::default()
        }
    }

    fn secret_config() -> WinRmKerberosConfig {
        WinRmKerberosConfig {
            keytab_secret: "secret://bao/kv/winrm#keytab".into(),
            ..WinRmKerberosConfig::default()
        }
    }

    fn principals(state: &KerberosState) -> Vec<String> {
        state.acceptor().unwrap().service_principals()
    }

    #[tokio::test]
    async fn a_missing_or_broken_keytab_leaves_kerberos_off() {
        let dir = TempDir::new("broken");
        let state = KerberosState::new(dir.0.clone(), true);
        let mut config = config(&[]);
        assert!(!state.reload(&config, true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
        config.keytab_path = "/nonexistent/winrm.keytab".into();
        assert!(!state.reload(&config, true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
        let junk = dir.file("junk.keytab", b"not a keytab", 0o600);
        config.keytab_path = junk.display().to_string();
        assert!(!state.reload(&config, true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
    }

    #[test]
    fn the_permission_rule_for_every_kind_of_file() {
        let me = 1000;
        let my_groups = [1000, 27];
        let ok = |mode, owner, group| check_access(mode, owner, group, me, &my_groups);
        // owned by the process, closed to everyone else
        assert!(ok(0o600, me, 1000).is_ok());
        assert!(ok(0o400, me, 1000).is_ok());
        // others can read or write: never
        assert!(ok(0o644, me, 1000).is_err());
        assert!(ok(0o604, 0, 0).is_err());
        assert!(ok(0o440 | 0o002, 0, 1000).is_err());
        // group-readable and owned by the process: it could have been
        // tightened, so refuse
        assert!(ok(0o640, me, 1000).is_err());
        assert!(ok(0o660, me, 27).is_err());
        // a Kubernetes Secret volume with fsGroup: root-owned 0440, group the
        // pod's own: accepted
        assert!(ok(0o440, 0, 1000).is_ok());
        assert!(ok(0o440, 0, 27).is_ok());
        // group-readable by a group the process is not in: refused
        assert!(ok(0o440, 0, 4).is_err());
        assert!(ok(0o640, 0, 0).is_err());
    }

    #[tokio::test]
    async fn a_keytab_that_others_can_read_is_not_loaded_unless_it_can_be_secured() {
        let dir = TempDir::new("perm");
        let bytes = keytab_bytes("a.example.test", 3, 1);
        let open = dir.file("open.keytab", &bytes, 0o644);

        // --skip-securing-files: the file is left alone and refused
        let state = KerberosState::new(dir.0.clone(), false);
        assert!(!state.reload(&file_config(&open), true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
        assert_eq!(
            std::fs::metadata(&open).unwrap().permissions().mode() & 0o777,
            0o644
        );

        // by default Warpgate tightens its own file, then loads it
        let state = KerberosState::new(dir.0.clone(), true);
        assert!(state.reload(&file_config(&open), true, &NO_SECRETS).await);
        assert_eq!(
            std::fs::metadata(&open).unwrap().permissions().mode() & 0o777,
            0o600
        );

        // group-readable and owned by the process is tightened too
        let group = dir.file("group.keytab", &bytes, 0o640);
        let state = KerberosState::new(dir.0.clone(), true);
        assert!(state.reload(&file_config(&group), true, &NO_SECRETS).await);
        let state = KerberosState::new(dir.0.clone(), false);
        let group = dir.file("group2.keytab", &bytes, 0o640);
        assert!(!state.reload(&file_config(&group), true, &NO_SECRETS).await);
    }

    #[tokio::test]
    async fn a_file_that_cannot_be_chmodded_is_refused_when_others_can_read_it() {
        // owned by root, so the helper cannot change it (a read-only mount
        // behaves the same: the chmod fails, the mode stays)
        let system = Path::new("/etc/hostname");
        let Ok(meta) = std::fs::metadata(system) else {
            return;
        };
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        if meta.uid() == nix::unistd::geteuid().as_raw() || meta.permissions().mode() & 0o004 == 0 {
            return;
        }
        let state = KerberosState::new(std::env::temp_dir(), true);
        assert!(!state.reload(&file_config(system), true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
        assert_eq!(
            std::fs::metadata(system).unwrap().permissions().mode(),
            meta.permissions().mode()
        );
    }

    #[test]
    fn the_key_summary_names_the_newest_and_the_previous_key() {
        let keys = vec![
            ("HTTP/a@EXAMPLE.TEST".to_owned(), 4, 18),
            ("HTTP/a@EXAMPLE.TEST".to_owned(), 3, 18),
            ("HTTP/b@EXAMPLE.TEST".to_owned(), 7, 17),
        ];
        assert_eq!(
            describe_keys(&keys),
            vec![
                "HTTP/a@EXAMPLE.TEST kvno 4 etype 18 (newest)",
                "HTTP/a@EXAMPLE.TEST kvno 3 etype 18 (previous, still accepted)",
                "HTTP/b@EXAMPLE.TEST kvno 7 etype 17 (newest)",
            ]
        );
    }

    #[test]
    fn host_names_served_from_an_http_key_are_derived_from_the_http_principals() {
        assert_eq!(
            host_from_http(&["HTTP/a.example.test@EXAMPLE.TEST".to_owned()]),
            vec!["HOST/a.example.test@EXAMPLE.TEST"]
        );
        assert!(host_from_http(&["WSMAN/a.example.test@EXAMPLE.TEST".to_owned()]).is_empty());
        assert!(host_from_http(&[]).is_empty());
    }

    #[tokio::test]
    async fn appending_a_new_key_keeps_the_old_one_until_it_is_removed() {
        let dir = TempDir::new("rotate");
        let old = keytab_bytes("a.example.test", 3, 1);
        let mut both = old.clone();
        both.extend_from_slice(&keytab_bytes("a.example.test", 4, 2)[2..]);
        let path = dir.file("a.keytab", &old, 0o600);
        let state = KerberosState::new(dir.0.clone(), false);
        assert!(state.reload(&file_config(&path), true, &NO_SECRETS).await);
        let kvnos = |state: &KerberosState| {
            let mut kvnos: Vec<u32> = state
                .acceptor()
                .unwrap()
                .key_info()
                .into_iter()
                .filter(|(principal, ..)| principal.starts_with("HTTP/"))
                .map(|(_, kvno, _)| kvno)
                .collect();
            kvnos.sort_unstable();
            kvnos
        };
        assert_eq!(kvnos(&state), vec![3]);

        // the new key is appended: both are held, and the poll sees the change
        std::fs::write(&path, &both).unwrap();
        assert!(state.reload(&file_config(&path), false, &NO_SECRETS).await);
        assert_eq!(kvnos(&state), vec![3, 4]);

        // the old key is removed later
        std::fs::write(&path, keytab_bytes("a.example.test", 4, 2)).unwrap();
        assert!(state.reload(&file_config(&path), false, &NO_SECRETS).await);
        assert_eq!(kvnos(&state), vec![4]);
    }

    #[tokio::test]
    async fn a_refusal_keeps_the_loaded_keys_and_fixing_the_file_reloads_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = TempDir::new("keep");
        let path = dir.file("a.keytab", &keytab_bytes("a.example.test", 3, 1), 0o600);
        let state = KerberosState::new(dir.0.clone(), false);
        assert!(state.reload(&file_config(&path), true, &NO_SECRETS).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/a.example.test@EXAMPLE.TEST",
                "HOST/a.example.test@EXAMPLE.TEST"
            ]
        );

        // somebody rewrites it with new keys and opens it up
        std::fs::write(&path, keytab_bytes("b.example.test", 4, 2)).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(!state.reload(&file_config(&path), false, &NO_SECRETS).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/a.example.test@EXAMPLE.TEST",
                "HOST/a.example.test@EXAMPLE.TEST"
            ]
        );
        // the refusal is shown to the admin
        let mine =
            |w: &String| w.starts_with(WARNING_PREFIX) && w.contains(&dir.0.display().to_string());
        assert!(
            warpgate_common::warnings()
                .iter()
                .any(|w| mine(w) && w.contains("keeping the keys in use"))
        );

        // chmod 600 alone changes nothing about the content, but the file
        // is looked at again
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(state.reload(&file_config(&path), false, &NO_SECRETS).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/b.example.test@EXAMPLE.TEST",
                "HOST/b.example.test@EXAMPLE.TEST"
            ]
        );
        assert!(!warpgate_common::warnings().iter().any(mine));
    }

    fn pac_for(rid: u32) -> PacStatus {
        PacStatus::Verified(warpgate_winrm_gss::pac::PacIdentity {
            user_sid: format!("S-1-5-21-1-2-3-{rid}").parse().unwrap(),
            requester_sid: None,
            account_name: "alice".into(),
            upn: None,
        })
    }

    #[test]
    fn a_bound_credential_needs_the_same_sid() {
        let bound = Some("S-1-5-21-1-2-3-1105");
        assert_eq!(decide(bound, false, &pac_for(1105), true), Binding::Accept);
        // the stored text is parsed, not compared as text
        assert_eq!(
            decide(Some(" s-1-5-21-1-2-3-1105"), false, &pac_for(1105), true),
            Binding::Accept
        );
        // recreated: same name, new SID
        let Binding::Refuse(reason) = decide(bound, false, &pac_for(1301), true) else {
            panic!("accepted");
        };
        assert!(reason.contains("S-1-5-21-1-2-3-1301") && reason.contains("S-1-5-21-1-2-3-1105"));
        // the same RID in another domain is another account
        let other_domain = PacStatus::Verified(warpgate_winrm_gss::pac::PacIdentity {
            user_sid: "S-1-5-21-9-9-9-1105".parse().unwrap(),
            requester_sid: None,
            account_name: "alice".into(),
            upn: None,
        });
        assert!(matches!(
            decide(bound, false, &other_domain, true),
            Binding::Refuse(_)
        ));
        // a stored value that is not a SID refuses instead of accepting
        assert!(matches!(
            decide(Some("garbage"), false, &pac_for(1105), false),
            Binding::Refuse(_)
        ));
    }

    /// A further login on a live connection is checked against the bound SID again,
    /// and never binds one.
    #[test]
    fn a_relogin_is_checked_against_the_bound_sid_and_never_binds() {
        let bound = Some("S-1-5-21-1-2-3-1105");
        assert_eq!(check_relogin_pac(bound, &pac_for(1105), true), Ok(()));
        let reason = check_relogin_pac(bound, &pac_for(1301), false).unwrap_err();
        assert!(reason.contains("S-1-5-21-1-2-3-1301") && reason.contains("S-1-5-21-1-2-3-1105"));
        assert!(check_relogin_pac(bound, &PacStatus::Absent, true).is_err());
        assert_eq!(check_relogin_pac(bound, &PacStatus::Absent, false), Ok(()));
        // an unbound credential accepts, even for a PAC that would have been bound at the first login
        assert_eq!(check_relogin_pac(None, &pac_for(1301), true), Ok(()));
    }

    #[test]
    fn a_bound_credential_without_a_usable_pac_follows_require_pac() {
        let bound = Some("S-1-5-21-1-2-3-1105");
        let unusable = PacStatus::Unusable("the PAC is for bob".into());
        for pac in [PacStatus::Absent, unusable] {
            assert!(matches!(
                decide(bound, false, &pac, true),
                Binding::Refuse(_)
            ));
            assert_eq!(decide(bound, false, &pac, false), Binding::Accept);
        }
        // but a PAC that names another SID is refused whatever require_pac says
        assert!(matches!(
            decide(bound, false, &pac_for(1301), false),
            Binding::Refuse(_)
        ));
    }

    /// A PAC that is unusable (not about the ticket's client, bad auth time) but still
    /// shows a different user SID is refused with require_pac off; the same SID follows
    /// require_pac; a missing PAC stays allowed.
    #[test]
    fn an_unusable_pac_with_another_sid_is_refused_even_without_require_pac() {
        let bound = Some("S-1-5-21-1-2-3-1105");
        let with = |rid: u32| PacStatus::UnusableWithSid {
            reason: "the PAC is for bob".into(),
            user_sid: format!("S-1-5-21-1-2-3-{rid}").parse().unwrap(),
        };
        for require in [true, false] {
            let reason = match decide(bound, false, &with(1301), require) {
                Binding::Refuse(r) => r,
                other => panic!("{other:?}"),
            };
            assert!(reason.contains("S-1-5-21-1-2-3-1301") && reason.contains("-1105"));
            assert!(check_relogin_pac(bound, &with(1301), require).is_err());
        }
        assert!(matches!(
            decide(bound, false, &with(1105), true),
            Binding::Refuse(_)
        ));
        assert_eq!(decide(bound, false, &with(1105), false), Binding::Accept);
        assert_eq!(
            decide(bound, false, &PacStatus::Absent, false),
            Binding::Accept
        );
        // an unbound credential is not affected
        assert_eq!(decide(None, false, &with(1301), true), Binding::Accept);
    }

    #[test]
    fn an_unbound_credential_binds_only_when_asked_and_only_to_a_verified_sid() {
        assert_eq!(decide(None, false, &pac_for(1105), true), Binding::Accept);
        assert_eq!(
            decide(None, false, &PacStatus::Absent, true),
            Binding::Accept
        );
        assert_eq!(
            decide(None, true, &pac_for(1105), true),
            Binding::Bind("S-1-5-21-1-2-3-1105".parse().unwrap())
        );
        assert_eq!(
            decide(None, true, &PacStatus::Absent, true),
            Binding::Accept
        );
        assert_eq!(
            decide(None, true, &PacStatus::Unusable("x".into()), true),
            Binding::Accept
        );
    }

    #[test]
    fn the_keytab_source_is_exactly_one_of_path_and_secret() {
        let mut config = WinRmKerberosConfig::default();
        assert_eq!(config.keytab_source(), Ok(KeytabSource::None));
        config.keytab_path = "/etc/k.keytab".into();
        assert_eq!(
            config.keytab_source(),
            Ok(KeytabSource::File("/etc/k.keytab".into()))
        );
        config.keytab_secret = "secret://bao/kv/winrm#keytab".into();
        assert!(config.keytab_source().unwrap_err().contains("exactly one"));
        config.keytab_path.clear();
        assert!(matches!(
            config.keytab_source(),
            Ok(KeytabSource::Secret(_))
        ));
        config.keytab_secret = "not a reference".into();
        assert!(config.keytab_source().is_err());
        config.keytab_secret = "secret://bao/kv/winrm".into();
        assert!(config.keytab_source().is_err());
    }

    #[tokio::test]
    async fn a_keytab_from_a_secret_loads_rotates_and_survives_failures() {
        use base64::Engine as _;
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::STANDARD.encode(bytes);
        let dir = TempDir::new("secret");
        let resolver = FakeResolver::holding(&b64(&keytab_bytes("a.example.test", 3, 1)));
        let state = KerberosState::new(dir.0.clone(), true);
        let config = secret_config();
        assert!(state.reload(&config, false, &resolver).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/a.example.test@EXAMPLE.TEST",
                "HOST/a.example.test@EXAMPLE.TEST"
            ]
        );
        assert_eq!(resolver.calls(), 1);

        // the poll does not ask the backend again within the interval
        assert!(!state.reload(&config, false, &resolver).await);
        assert_eq!(resolver.calls(), 1);

        // a forced reload asks again; an unchanged keytab changes nothing
        // (forced reloads rebuild, so it reports a change but keeps the keys)
        assert!(state.reload(&config, true, &resolver).await);
        assert_eq!(resolver.calls(), 2);

        // rotation
        *resolver.value.lock().unwrap() = Some(b64(&keytab_bytes("b.example.test", 4, 2)));
        assert!(state.reload(&config, true, &resolver).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/b.example.test@EXAMPLE.TEST",
                "HOST/b.example.test@EXAMPLE.TEST"
            ]
        );

        // not base64, not a keytab, a missing secret: the keys stay
        for bad in ["%%% not base64 %%%", &b64(b"not a keytab")] {
            *resolver.value.lock().unwrap() = Some(bad.to_owned());
            assert!(!state.reload(&config, true, &resolver).await);
            assert_eq!(
                principals(&state),
                vec![
                    "HTTP/b.example.test@EXAMPLE.TEST",
                    "HOST/b.example.test@EXAMPLE.TEST"
                ]
            );
        }
        *resolver.value.lock().unwrap() = None;
        assert!(!state.reload(&config, true, &resolver).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/b.example.test@EXAMPLE.TEST",
                "HOST/b.example.test@EXAMPLE.TEST"
            ]
        );

        // line-wrapped base64, as people paste it into a KV field
        let wrapped = b64(&keytab_bytes("c.example.test", 5, 3))
            .as_bytes()
            .chunks(20)
            .map(|c| String::from_utf8_lossy(c).into_owned())
            .collect::<Vec<_>>()
            .join("\n");
        *resolver.value.lock().unwrap() = Some(wrapped);
        assert!(state.reload(&config, true, &resolver).await);
        assert_eq!(
            principals(&state),
            vec![
                "HTTP/c.example.test@EXAMPLE.TEST",
                "HOST/c.example.test@EXAMPLE.TEST"
            ]
        );
    }

    #[tokio::test]
    async fn a_secret_that_cannot_be_fetched_leaves_kerberos_off() {
        let state = KerberosState::new(std::env::temp_dir(), true);
        assert!(!state.reload(&secret_config(), true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
        // both sources set: refused as a whole, nothing is loaded
        let mut config = secret_config();
        config.keytab_path = "/etc/x.keytab".into();
        assert!(!state.reload(&config, true, &NO_SECRETS).await);
        assert!(state.acceptor().is_none());
    }

    #[tokio::test]
    #[ignore = "needs the WinRM lab: set WARPGATE_TEST_LAB_DIR (see tests/README-winrm.md)"]
    async fn the_lab_keytab_loads_and_survives_a_broken_reload() {
        let lab = Path::new(
            &std::env::var_os("WARPGATE_TEST_LAB_DIR")
                .expect("WARPGATE_TEST_LAB_DIR must name the WinRM lab directory"),
        )
        .join("warpgate.keytab");
        // a copy: loading secures the file it is given
        let dir = TempDir::new("lab");
        let copy = dir.file("lab.keytab", &std::fs::read(&lab).unwrap(), 0o600);
        let state = KerberosState::new(std::env::temp_dir(), true);
        let mut config = config(&[]);
        config.keytab_path = copy.display().to_string();
        assert!(state.reload(&config, true, &NO_SECRETS).await);
        let acceptor = state.acceptor().unwrap();
        assert_eq!(acceptor.realms(), vec!["EXAMPLE.TEST".to_owned()]);
        // an SPN filter that matches nothing keeps the loaded keys
        config.spns = vec!["HTTP/other.example".into()];
        assert!(!state.reload(&config, false, &NO_SECRETS).await);
        assert!(state.acceptor().is_some());
        // listed with or without the realm
        config.spns = vec!["http/warpgate.example.test".into()];
        assert!(state.reload(&config, false, &NO_SECRETS).await);
        config.spns = vec!["HTTP/warpgate.example.test@example.test".into()];
        assert!(state.reload(&config, false, &NO_SECRETS).await);
    }
}
