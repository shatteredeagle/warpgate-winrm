use std::collections::BTreeMap;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use secrecy::{ExposeSecret as _, SecretSlice};
use sspi::credssp::SspiContext;
use sspi::kerberos::{AuthenticatorsCache, ServerProperties};
use sspi::{
    BufferType, CredentialsBuffers, DataRepresentation, EncryptionFlags, KdcResolution, Kerberos,
    KerberosConfig, KerberosServerConfig, Negotiate, NegotiateConfig, SecurityBuffer,
    SecurityBufferRef, SecurityStatus, ServerRequestFlags, Sspi, SspiImpl as _,
};
use time::OffsetDateTime;
use zeroize::Zeroizing;

use crate::binding::{self, ApReqFacts, BINDING_LEN, KeyChoice, ServiceKeyRef, Spnego};
use crate::error::{GssError, NO_CHANNEL_BINDING, TicketProblem};
use crate::keytab::{self, ETYPE_AES256_CTS_HMAC_SHA1_96, KeytabEntry};
use crate::pac::PacStatus;
use crate::replay::{Owner, ReplayCache};
use crate::seq::{SequenceGuard, WrapHeader};
use crate::token::{AuthScheme, TokenKind, classify_token, token_framing};

/// Message-level encryption of an established context, with the same method
/// shapes as `warpgate_winrm_seal::SealContext` (this crate does not depend on
/// it; a two-line adapter connects them).
pub trait SealContext {
    type Error;

    /// Encrypt `plaintext`; returns `(token, ciphertext)`. Advances the send sequence number.
    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), Self::Error>;

    /// Verify and decrypt. Advances the receive sequence number.
    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, Self::Error>;
}

/// The authenticated client, exactly as named in the ticket.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClientPrincipal {
    pub components: Vec<String>,
    pub realm: String,
    /// What the ticket's PAC says about the client (its SID), as far as it
    /// could be verified
    pub pac: PacStatus,
}

impl ClientPrincipal {
    /// `alice@EXAMPLE.TEST`
    pub fn name(&self) -> String {
        format!("{}@{}", self.components.join("/"), self.realm)
    }
}

impl std::fmt::Display for ClientPrincipal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name())
    }
}

#[derive(Debug, Clone)]
pub struct AcceptorOptions {
    /// Maximum client/server clock difference.
    pub max_clock_skew: Duration,
    /// Workstation name reported to sspi (cosmetic for an acceptor).
    pub computer_name: String,
    /// Open a `HOST/h` ticket with the key of `HTTP/h`, and the other way
    /// round, when the keytab holds only one of the two. Both names belong to
    /// the same host and realm; a principal of another host or class never
    /// borrows a key.
    pub alias_service_classes: bool,
    /// Also open a ticket made with the key version just before the newest
    /// one in the keytab (the tickets a client got before a password change
    /// stay valid until they expire).
    pub accept_previous_kvno: bool,
}

impl Default for AcceptorOptions {
    fn default() -> Self {
        Self {
            max_clock_skew: Duration::from_secs(300),
            computer_name: "WARPGATE".to_owned(),
            alias_service_classes: true,
            accept_previous_kvno: true,
        }
    }
}

struct ServiceKey {
    components: Vec<String>,
    realm: String,
    kvno: u32,
    etype: u16,
    key: SecretSlice<u8>,
    /// Made from the key of the other service class of the same host
    alias: bool,
}

/// The keys as the ticket lookup reads them: borrowed from the secret storage, which wipes them
/// on drop. A copy per login token would leave service keys in freed memory.
///
/// A principal may hold two key versions; the one named by the ticket's `kvno` is used, the
/// newest when the ticket names none that is held.
fn key_refs<'a>(keys: &'a [ServiceKey], choice: &KeyChoice) -> Vec<ServiceKeyRef<'a>> {
    selected(keys, choice)
        .into_iter()
        .map(|k| ServiceKeyRef {
            components: k.components.clone(),
            key: k.key.expose_secret(),
            kvno: k.kvno,
            etype: k.etype,
            alias: k.alias,
        })
        .collect()
}

/// One key per principal: the one with the ticket's `kvno` if held, else the newest. When
/// the ticket's realm has keys, only those are used: two realms may hold the same service
/// name, and a ticket must not be tried against the other realm's key.
fn selected<'a>(keys: &'a [ServiceKey], choice: &KeyChoice) -> Vec<&'a ServiceKey> {
    let in_realm = choice
        .realm
        .as_ref()
        .filter(|realm| keys.iter().any(|k| &k.realm == *realm));
    let mut chosen: Vec<&ServiceKey> = Vec::new();
    for k in keys
        .iter()
        .filter(|k| in_realm.is_none_or(|realm| &k.realm == realm))
    {
        match chosen
            .iter_mut()
            .find(|c| c.components == k.components && c.realm == k.realm)
        {
            None => chosen.push(k),
            Some(cur) => {
                let rank = |key: &ServiceKey| (Some(key.kvno) == choice.kvno, key.kvno);
                if rank(k) > rank(cur) {
                    *cur = k;
                }
            }
        }
    }
    chosen
}

/// Which keys a context was built with (components, realm, key version), to tell whether another
/// ticket needs others
type Signature = Vec<(String, String, u32)>;

fn signature(keys: &[&ServiceKey]) -> Signature {
    keys.iter()
        .map(|k| (k.components.join("/"), k.realm.clone(), k.kvno))
        .collect()
}

impl ServiceKey {
    fn component_refs(&self) -> Vec<&str> {
        self.components.iter().map(String::as_str).collect()
    }

    fn secret(&self) -> SecretSlice<u8> {
        SecretSlice::from(self.key.expose_secret().to_vec())
    }
}

/// `HOST/h` for `HTTP/h` and the other way round (lower case), `None` for any
/// other service name.
fn twin_class(components: &[String]) -> Option<String> {
    let [class, host] = components else {
        return None;
    };
    let other = match class.to_ascii_uppercase().as_str() {
        "HTTP" => "host",
        "HOST" => "http",
        _ => return None,
    };
    Some(format!("{other}/{}", host.to_lowercase()))
}

/// For every `HTTP/h` (or `HOST/h`) principal whose twin class of the same host and realm is
/// not in the keytab, a copy of its keys under the twin's name. The keys of a service account are
/// the same whatever name it is known by, so the copy opens exactly the tickets the KDC makes for
/// the twin.
fn add_class_aliases(keys: &mut Vec<ServiceKey>) {
    let mut aliases = Vec::new();
    for k in keys.iter() {
        let Some(twin) = twin_class(&k.components) else {
            continue;
        };
        let held = keys.iter().any(|other| {
            other.realm == k.realm && other.components.join("/").to_lowercase() == twin
        });
        if held {
            continue;
        }
        let [class, host] = k.components.as_slice() else {
            continue;
        };
        let class = if class.eq_ignore_ascii_case("HTTP") {
            "HOST"
        } else {
            "HTTP"
        };
        aliases.push(ServiceKey {
            components: vec![class.to_owned(), host.clone()],
            realm: k.realm.clone(),
            kvno: k.kvno,
            etype: k.etype,
            key: k.secret(),
            alias: true,
        });
    }
    keys.extend(aliases);
}

/// Process-wide acceptor state: the service keys and the replay cache, which
/// must be shared by all connections.
#[derive(Clone)]
pub struct KerberosAcceptor {
    keys: Arc<Vec<ServiceKey>>,
    cache: Arc<Mutex<AuthenticatorsCache>>,
    /// Authenticators seen, by hash of their ciphertext
    replay: Arc<Mutex<ReplayCache>>,
    options: AcceptorOptions,
    /// When the replay cache began (this process), less [`RESTART_GRACE`]. An
    /// authenticator made before that cannot be checked against what the
    /// cache has seen, so it is refused: a replay of one captured before a
    /// restart is the only way such an authenticator can arrive. A client
    /// whose clock is behind by more than the grace is refused until the
    /// server has been up that much longer. The grace leaves a replay window
    /// only for authenticators captured in the last `RESTART_GRACE` before a
    /// restart.
    cache_started: OffsetDateTime,
}

impl std::fmt::Debug for KerberosAcceptor {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KerberosAcceptor")
            .field("principals", &self.service_principals())
            .finish_non_exhaustive()
    }
}

impl KerberosAcceptor {
    /// Build from keytab records. Non-AES records are dropped (AES only). When a
    /// principal has several AES records, the highest kvno wins, then AES256.
    pub fn from_entries(
        entries: Vec<KeytabEntry>,
        options: AcceptorOptions,
    ) -> Result<Self, GssError> {
        // per principal and key version, the strongest key
        let mut held: BTreeMap<String, BTreeMap<u32, ServiceKey>> = BTreeMap::new();
        for e in entries.into_iter().filter(KeytabEntry::is_aes) {
            if e.components.is_empty() {
                continue;
            }
            let candidate = ServiceKey {
                components: e.components.clone(),
                realm: e.realm.clone(),
                kvno: e.kvno,
                etype: e.etype,
                key: e.key,
                alias: false,
            };
            let name = format!("{}@{}", e.components.join("/"), e.realm);
            let versions = held.entry(name).or_default();
            let better = versions.get(&candidate.kvno).is_none_or(|cur| {
                candidate.etype == ETYPE_AES256_CTS_HMAC_SHA1_96
                    && cur.etype != ETYPE_AES256_CTS_HMAC_SHA1_96
            });
            if better {
                versions.insert(candidate.kvno, candidate);
            }
        }
        // the newest version, and the one before it when asked
        let mut keys: Vec<ServiceKey> = Vec::new();
        for versions in held.into_values() {
            let Some(newest) = versions.keys().next_back().copied() else {
                continue;
            };
            for (kvno, key) in versions {
                if kvno == newest || (options.accept_previous_kvno && kvno + 1 == newest) {
                    keys.push(key);
                }
            }
        }
        if keys.is_empty() {
            return Err(GssError::NoAesKeys);
        }
        if options.alias_service_classes {
            add_class_aliases(&mut keys);
        }
        Ok(Self {
            keys: Arc::new(keys),
            cache: Arc::default(),
            replay: Arc::default(),
            options,
            cache_started: now_seconds() - RESTART_GRACE,
        })
    }

    pub fn from_keytab_bytes(data: &[u8], options: AcceptorOptions) -> Result<Self, GssError> {
        Self::from_entries(keytab::parse(data)?, options)
    }

    pub fn from_keytab_file(path: &Path, options: AcceptorOptions) -> Result<Self, GssError> {
        let data = read_keytab_file(path)?;
        Self::from_keytab_bytes(&data, options)
    }

    /// Keeps only the keys whose principal (`HTTP/host@REALM`, matched with or
    /// without the realm, case-insensitively) is listed. An empty list keeps all.
    pub fn restrict_to(self, spns: &[String]) -> Result<Self, GssError> {
        if spns.is_empty() {
            return Ok(self);
        }
        let wanted: Vec<String> = spns.iter().map(|s| s.trim().to_lowercase()).collect();
        let keys: Vec<ServiceKey> = Arc::try_unwrap(self.keys)
            .unwrap_or_else(|shared| {
                shared
                    .iter()
                    .map(|k| ServiceKey {
                        components: k.components.clone(),
                        realm: k.realm.clone(),
                        kvno: k.kvno,
                        etype: k.etype,
                        key: k.secret(),
                        alias: k.alias,
                    })
                    .collect()
            })
            .into_iter()
            .filter(|k| {
                let bare = k.components.join("/").to_lowercase();
                let full = format!("{bare}@{}", k.realm.to_lowercase());
                // Windows 11 asks for `HOST/<name>` where older clients ask
                // for `HTTP/<name>`: listing one class of a host admits the
                // other class of the same host (and realm) when the keytab
                // holds it
                let twin = twin_class(&k.components)
                    .map(|twin| (twin.clone(), format!("{twin}@{}", k.realm.to_lowercase())));
                wanted.iter().any(|w| {
                    *w == bare
                        || *w == full
                        || twin
                            .as_ref()
                            .is_some_and(|(bare, full)| w == bare || w == full)
                })
            })
            .collect();
        if keys.is_empty() {
            return Err(GssError::NoAesKeys);
        }
        Ok(Self {
            keys: Arc::new(keys),
            cache: self.cache,
            replay: self.replay,
            options: self.options,
            cache_started: self.cache_started,
        })
    }

    /// A new acceptor with `new`'s keys that keeps this one's replay cache, so
    /// that reloading the keytab does not reopen a replay window.
    pub fn with_keys_of(&self, new: &Self) -> Self {
        Self {
            keys: Arc::clone(&new.keys),
            cache: Arc::clone(&self.cache),
            replay: Arc::clone(&self.replay),
            options: new.options.clone(),
            cache_started: self.cache_started,
        }
    }

    /// Refuses a key set whose realms include two spellings of one name
    /// (`EXAMPLE.TEST` and `example.test`). Realms are compared ignoring ASCII case when
    /// a ticket is mapped to a user, while the key of a ticket is chosen by its realm
    /// as spelled, so such a keytab would give two spellings of one realm two sets
    /// of keys that nothing could tell apart afterwards.
    pub fn check_realm_spellings(&self) -> Result<(), GssError> {
        let realms = self.realms();
        for (i, first) in realms.iter().enumerate() {
            if let Some(second) = realms
                .iter()
                .skip(i + 1)
                .find(|second| second.eq_ignore_ascii_case(first))
            {
                return Err(GssError::RealmSpellings {
                    first: first.clone(),
                    second: second.clone(),
                });
            }
        }
        Ok(())
    }

    /// The realms of the keys in use.
    pub fn realms(&self) -> Vec<String> {
        let mut realms: Vec<String> = self.keys.iter().map(|k| k.realm.clone()).collect();
        realms.sort();
        realms.dedup();
        realms
    }

    /// `HTTP/host@REALM` for every key in use.
    pub fn service_principals(&self) -> Vec<String> {
        self.keys
            .iter()
            .map(|k| format!("{}@{}", k.components.join("/"), k.realm))
            .collect()
    }

    /// The `HTTP/host@REALM` keys that have no `HOST/host@REALM` beside them.
    /// A Windows 11 WinRM client asks the KDC for `HOST/<name>` (Kerberos, and
    /// Negotiate over plain HTTP), so a login from one fails without it.
    pub fn http_without_host(&self) -> Vec<String> {
        self.keys
            .iter()
            .filter(|k| !k.alias)
            .filter(|k| matches!(k.components.as_slice(), [class, _] if class.eq_ignore_ascii_case("HTTP")))
            .filter(|k| {
                let host = k.components.get(1).map_or(String::new(), |h| h.to_lowercase());
                !self.keys.iter().any(|other| {
                    !other.alias
                        && other.realm == k.realm
                        && matches!(other.components.as_slice(), [class, name]
                            if class.eq_ignore_ascii_case("HOST") && name.to_lowercase() == host)
                })
            })
            .map(|k| format!("{}@{}", k.components.join("/"), k.realm))
            .collect()
    }

    /// `(principal, kvno, etype)` of the selected keys, for logging.
    pub fn key_info(&self) -> Vec<(String, u32, u16)> {
        self.keys
            .iter()
            .map(|k| {
                (
                    format!("{}@{}", k.components.join("/"), k.realm),
                    k.kvno,
                    k.etype,
                )
            })
            .collect()
    }

    /// Start a context for the first token of a login, framed the way the token
    /// is (see [`token_framing`]) whatever scheme name the client sent it under.
    /// `scheme` is only the fallback for a token that names no known mechanism,
    /// which the context then refuses.
    pub fn new_context_for_token(
        &self,
        scheme: AuthScheme,
        token: &[u8],
    ) -> Result<AcceptorContext, GssError> {
        let scheme = token_framing(token).unwrap_or(scheme);
        // the keys the ticket asks for, when the first token carries one that sspi will use
        let choice = binding::locate_ap_req(scheme, &mut Spnego::default(), token)
            .map_or_else(KeyChoice::default, |ap_req| binding::key_choice(&ap_req));
        self.new_context_for(scheme, &choice)
    }

    /// Start a context for one client connection, with the given framing:
    /// `Negotiate` accepts SPNEGO, `Kerberos` a raw Kerberos token.
    pub fn new_context(&self, scheme: AuthScheme) -> Result<AcceptorContext, GssError> {
        self.new_context_for(scheme, &KeyChoice::default())
    }

    /// A context whose keys are those of `choice`, where held (see [`key_refs`]).
    fn new_context_for(
        &self,
        scheme: AuthScheme,
        choice: &KeyChoice,
    ) -> Result<AcceptorContext, GssError> {
        let (inner, selection) = self.build_inner(scheme, choice)?;
        Ok(AcceptorContext {
            inner,
            scheme,
            state: State::Pending,
            credentials: None,
            acceptor: self.clone(),
            selection,
            spnego: Spnego::default(),
            history: Vec::new(),
            ap_reqs: 0,
            ap_req: None,
            ticket_problem: None,
            received: SequenceGuard::new(),
            source: None,
        })
    }

    /// The sspi context for `choice`, and the keys it was given.
    fn build_inner(
        &self,
        scheme: AuthScheme,
        choice: &KeyChoice,
    ) -> Result<(SspiContext, Signature), GssError> {
        let keys = selected(&self.keys, choice);
        let first = keys.first().ok_or(GssError::NoAesKeys)?;

        let mut props = ServerProperties::new(
            &first.component_refs(),
            None,
            self.options.max_clock_skew,
            Some(first.secret()),
            Arc::clone(&self.cache),
        )
        .map_err(|e| GssError::Sspi(e.to_string()))?;
        for k in keys.iter().skip(1) {
            props
                .add_service_key(&k.component_refs(), k.secret())
                .map_err(|e| GssError::Sspi(e.to_string()))?;
        }

        let kerberos_config = KerberosConfig::new(
            KdcResolution::KdcUrl(None),
            self.options.computer_name.clone(),
        );
        let inner = match scheme {
            AuthScheme::Kerberos => SspiContext::Kerberos(
                Kerberos::new_server_from_config(kerberos_config, props)
                    .map_err(|e| GssError::Sspi(e.to_string()))?,
            ),
            AuthScheme::Negotiate => {
                let config = NegotiateConfig::new(
                    Box::new(KerberosServerConfig {
                        kerberos_config,
                        server_properties: props,
                    }),
                    Some("kerberos,!ntlm".to_owned()),
                    self.options.computer_name.clone(),
                );
                SspiContext::Negotiate(
                    Negotiate::new_server_authorizing_externally(config)
                        .map_err(|e| GssError::Sspi(e.to_string()))?,
                )
            }
        };
        Ok((inner, signature(&keys)))
    }
}

#[derive(Debug, PartialEq, Eq)]
enum State {
    Pending,
    Established(ClientPrincipal),
    /// A previous call failed or panicked; the sspi context is in an unknown state.
    Failed,
}

/// Result of one [`AcceptorContext::accept`] step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AcceptOutcome {
    /// Send `token` (possibly empty) back with a 401 and expect another request.
    Continue { token: Vec<u8> },
    /// Authentication finished. Send `token` (possibly empty) with a 200.
    Complete {
        token: Vec<u8>,
        principal: ClientPrincipal,
    },
}

/// Per-connection acceptor state, and the sealing context once established.
pub struct AcceptorContext {
    inner: SspiContext,
    scheme: AuthScheme,
    state: State,
    credentials: Option<CredentialsBuffers>,
    acceptor: KerberosAcceptor,
    /// The keys `inner` was built with
    selection: Signature,
    /// Which token of a SPNEGO exchange holds the AP-REQ (as sspi decides it)
    spnego: Spnego,
    /// Tokens sspi has taken that held no AP-REQ, to feed a context built later
    history: Vec<Vec<u8>>,
    /// AP-REQs sspi was given (a client sends one)
    ap_reqs: u32,
    /// What that AP-REQ carried, when it could be opened
    ap_req: Option<ApReqFacts>,
    /// Why the AP-REQ's ticket could not be opened, to name the cause
    /// should sspi refuse it
    ticket_problem: Option<TicketProblem>,
    /// Sequence numbers of the wrap tokens the client sent
    received: SequenceGuard,
    /// Where the login comes from (an address, or an IPv6 prefix), which the replay cache
    /// limits the records of
    source: Option<String>,
}

impl std::fmt::Debug for AcceptorContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AcceptorContext")
            .field("scheme", &self.scheme)
            .field("state", &self.state)
            .finish_non_exhaustive()
    }
}

impl AcceptorContext {
    /// Names where this login comes from. The replay cache holds a bounded number of records
    /// for each source, so that clients behind one address cannot fill it between them.
    pub fn set_source(&mut self, source: impl Into<String>) {
        self.source = Some(source.into());
    }

    /// The framing of the login (SPNEGO or raw Kerberos), which is not
    /// necessarily the scheme the client sent it under.
    pub const fn scheme(&self) -> AuthScheme {
        self.scheme
    }

    pub const fn principal(&self) -> Option<&ClientPrincipal> {
        match &self.state {
            State::Established(p) => Some(p),
            _ => None,
        }
    }

    pub const fn is_established(&self) -> bool {
        matches!(self.state, State::Established(_))
    }

    /// Process one token from the client. NTLM-only tokens are refused up front;
    /// the sspi parsing of the (attacker-controlled) token is wrapped in `catch_unwind`.
    /// After an error the context must be discarded.
    pub fn accept(&mut self, token: &[u8]) -> Result<AcceptOutcome, GssError> {
        match self.state {
            State::Established(_) => return Err(GssError::AlreadyEstablished),
            State::Failed => {
                return Err(GssError::Authentication(
                    "context already failed".to_owned(),
                ));
            }
            State::Pending => {}
        }
        if token.is_empty() {
            self.state = State::Failed;
            return Err(GssError::MalformedToken);
        }
        if classify_token(token) != TokenKind::Other {
            self.state = State::Failed;
            return Err(GssError::NtlmRefused);
        }

        let result = catch_unwind(AssertUnwindSafe(|| self.accept_inner(token)));
        match result {
            Ok(Ok(outcome)) => {
                if let AcceptOutcome::Complete { principal, .. } = &outcome {
                    self.state = State::Established(principal.clone());
                }
                Ok(outcome)
            }
            Ok(Err(e)) => {
                self.state = State::Failed;
                // sspi only says that the login failed; the ticket's own
                // fields say why
                Err(match self.ticket_problem.take() {
                    Some(problem) if !matches!(e, GssError::Replay) => GssError::Ticket(problem),
                    _ => e,
                })
            }
            Err(_) => {
                self.state = State::Failed;
                tracing::error!("sspi panicked while accepting a token");
                Err(GssError::Panicked)
            }
        }
    }

    /// Whether the ticket was opened with a key older than the newest one held for its service.
    fn is_previous_version(&self, facts: &binding::ApReqFacts) -> bool {
        self.acceptor.keys.iter().any(|k| {
            k.kvno > facts.key_kvno
                && format!("{}@{}", k.components.join("/"), k.realm) == facts.service
        })
    }

    /// The AP-REQ sspi is about to use: checked here, before it goes to sspi, because this
    /// crate must read the same ticket sspi authenticates (its PAC and channel binding).
    fn take_ap_req(&mut self, ap_req: &picky_krb::messages::ApReq) -> Result<(), GssError> {
        self.ap_reqs = self.ap_reqs.saturating_add(1);
        if self.ap_reqs > 1 {
            return Err(GssError::Authentication(
                "the login carries more than one AP-REQ".to_owned(),
            ));
        }
        if !binding::mutual_required(ap_req) {
            return Err(GssError::Authentication(
                "the client did not ask for mutual authentication (MUTUAL-REQUIRED)".to_owned(),
            ));
        }
        let choice = binding::key_choice(ap_req);
        self.use_keys_of(&choice)?;
        let keys = key_refs(&self.acceptor.keys, &choice);
        let facts = match binding::open(ap_req, &keys) {
            Ok(facts) => {
                if facts.alias {
                    tracing::info!(
                        service = %facts.service,
                        kvno = facts.key_kvno,
                        "ticket opened with the key of the other service class of the host"
                    );
                }
                if self.is_previous_version(&facts) {
                    tracing::info!(
                        service = %facts.service,
                        kvno = facts.key_kvno,
                        "ticket opened with the previous key version of the service"
                    );
                }
                Some(facts)
            }
            // A PAC that is not what the KDC signed is refused even if
            // sspi would take the ticket
            Err(problem @ TicketProblem::Pac { .. }) => {
                return Err(GssError::Ticket(problem));
            }
            Err(problem) => {
                self.ticket_problem = Some(problem);
                None
            }
        };
        if let Some(facts) = &facts {
            let skew = self.acceptor.options.max_clock_skew;
            let now = now_seconds();
            let window = time::Duration::seconds(i64::try_from(skew.as_secs()).unwrap_or(0) + 1);
            let expires = if let Some(ctime) = facts.ctime {
                // The clock is checked here, not left to sspi, so that the
                // answer says "skew" whichever way it points
                clock_skew(ctime, now, skew)?;
                if ctime < self.acceptor.cache_started {
                    let wait = (self.acceptor.cache_started - ctime).whole_seconds();
                    return Err(GssError::Authentication(format!(
                        "the authenticator was made before this server's replay cache began (this server started a moment ago and the client's clock is behind); try again in about {wait} s, or set the client's clock right"
                    )));
                }
                ctime
            } else {
                now
            } + window;
            // only an authenticator that opened and is in time is recorded, and it is held
            // against the principal the ticket names, so one client's logins cannot use up
            // the room of others
            let principal = format!("{}@{}", facts.components.join("/"), facts.realm);
            self.acceptor
                .replay
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .insert(
                    facts.authenticator_hash,
                    expires,
                    now,
                    Owner {
                        principal: &principal,
                        source: self.source.as_deref(),
                    },
                )?;
        }
        self.ap_req = facts;
        Ok(())
    }

    /// Makes sure sspi holds the keys that open this ticket. Its key lookup goes by service
    /// name alone, so a ticket of another key version or realm than the keys the context
    /// started with needs a context of its own, brought to the same point by the tokens
    /// that came before (none of them held an AP-REQ).
    fn use_keys_of(&mut self, choice: &KeyChoice) -> Result<(), GssError> {
        let wanted = signature(&selected(&self.acceptor.keys, choice));
        if wanted == self.selection {
            return Ok(());
        }
        let (mut inner, selection) = self.acceptor.build_inner(self.scheme, choice)?;
        let mut credentials = None;
        for earlier in &self.history {
            step(&mut inner, &mut credentials, earlier)?;
        }
        self.inner = inner;
        self.credentials = credentials;
        self.selection = selection;
        Ok(())
    }

    /// Whether the client's login was made for the TLS connection whose
    /// `tls-server-end-point` application data is `expected_data` (see
    /// [`binding::tls_server_end_point_data`]). The client's authenticator
    /// carries the MD5 of its channel bindings (RFC 4121 section 4.1.1); Windows
    /// sets it over HTTPS and sets nothing over plain HTTP.
    ///
    /// * A binding that does not match is always refused.
    /// * A login with no binding is refused when `required`: such a login was
    ///   made for some other connection, possibly one without TLS.
    /// * With `required`, the login must also be exactly one AP-REQ that this
    ///   crate could open and that names the client sspi authenticated, so that
    ///   no other token in the exchange can stand in for the one that counted.
    pub fn verify_channel_binding(
        &self,
        expected_data: &[u8],
        required: bool,
    ) -> Result<(), GssError> {
        let principal = self.principal().ok_or(GssError::NotEstablished)?;
        let facts = if self.ap_reqs == 1 {
            self.ap_req.as_ref()
        } else {
            None
        };
        let Some(facts) = facts else {
            return if required {
                Err(GssError::ChannelBinding(
                    "the login could not be tied to this connection",
                ))
            } else {
                Ok(())
            };
        };
        if facts.components != principal.components || facts.realm != principal.realm {
            return Err(GssError::ChannelBinding(
                "the ticket does not match the authenticated client",
            ));
        }
        match &facts.bnd {
            None if required => Err(GssError::ChannelBinding(NO_CHANNEL_BINDING)),
            None => Ok(()),
            Some(bnd) => {
                let expected: [u8; BINDING_LEN] = binding::channel_binding_hash(expected_data);
                if *bnd == expected {
                    Ok(())
                } else {
                    Err(GssError::ChannelBinding(
                        "the client's channel binding is not this connection's",
                    ))
                }
            }
        }
    }

    fn accept_inner(&mut self, token: &[u8]) -> Result<AcceptOutcome, GssError> {
        if let Some(ap_req) = binding::locate_ap_req(self.scheme, &mut self.spnego, token) {
            self.take_ap_req(&ap_req)?;
        } else {
            if self.history.len() >= MAX_LEGS_WITHOUT_AP_REQ {
                return Err(GssError::Authentication(
                    "too many tokens without a ticket".to_owned(),
                ));
            }
            self.history.push(token.to_vec());
        }
        let (status, mut output) = step(&mut self.inner, &mut self.credentials, token)?;

        match status {
            SecurityStatus::ContinueNeeded | SecurityStatus::CompleteAndContinue => {
                if status == SecurityStatus::CompleteAndContinue {
                    self.inner
                        .complete_auth_token(&mut output)
                        .map_err(|e| GssError::from_sspi(&e))?;
                }
                Ok(AcceptOutcome::Continue {
                    token: take_token(&mut output),
                })
            }
            _ => {
                if status == SecurityStatus::CompleteNeeded {
                    self.inner
                        .complete_auth_token(&mut output)
                        .map_err(|e| GssError::from_sspi(&e))?;
                }
                let principal = self.client_principal()?;
                Ok(AcceptOutcome::Complete {
                    token: take_token(&mut output),
                    principal,
                })
            }
        }
    }

    /// The client sspi authenticated, with the PAC of the ticket that did it.
    ///
    /// A login whose ticket this crate did not read is refused, not passed on with no PAC:
    /// "no PAC" is an answer about the ticket, and one that cannot be read has not given it.
    /// A ticket that really has no PAC reads as [`PacStatus::Absent`].
    fn client_principal(&self) -> Result<ClientPrincipal, GssError> {
        let p = match &self.inner {
            SspiContext::Negotiate(n) => n.client_principal(),
            SspiContext::Kerberos(k) => k.client_principal(),
            _ => None,
        }
        .ok_or_else(|| {
            GssError::Authentication(
                "the context completed without an authenticated principal".to_owned(),
            )
        })?;
        let unread = || {
            GssError::Authentication(
                "the login's ticket could not be read, so its PAC cannot be checked".to_owned(),
            )
        };
        let facts = self
            .ap_req
            .as_ref()
            .filter(|_| self.ap_reqs == 1)
            .ok_or_else(unread)?;
        if facts.components != p.components() || facts.realm != p.realm() {
            return Err(unread());
        }
        Ok(ClientPrincipal {
            components: p.components().to_vec(),
            realm: p.realm().to_owned(),
            pac: facts.pac.clone(),
        })
    }

    const fn require_established(&self) -> Result<(), GssError> {
        if self.is_established() {
            Ok(())
        } else {
            Err(GssError::NotEstablished)
        }
    }

    /// Size of the signature token `seal` will produce.
    pub fn security_trailer_size(&mut self) -> Result<usize, GssError> {
        self.require_established()?;
        let sizes = self
            .inner
            .query_context_sizes()
            .map_err(|e| GssError::Seal(e.to_string()))?;
        Ok(sizes.security_trailer as usize)
    }

    fn seal_inner(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), GssError> {
        let mut token = vec![0u8; self.security_trailer_size()?];
        let mut data = plaintext.to_vec();
        {
            let mut buffers = [
                SecurityBufferRef::token_buf(&mut token),
                SecurityBufferRef::data_buf(&mut data),
            ];
            self.inner
                .encrypt_message(EncryptionFlags::empty(), &mut buffers)
                .map_err(|e| GssError::Seal(e.to_string()))?;
        }
        Ok((token, data))
    }

    fn unseal_inner(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, GssError> {
        self.require_established()?;
        // Everything WinRM sends is sealed, from an initiator, with a number
        // that has not been used (the number is covered by the checksum, so
        // it is checked after sspi has opened the token)
        let header = WrapHeader::parse(token)
            .filter(|header| header.sealed && !header.sent_by_acceptor)
            .ok_or_else(|| GssError::Seal("not a sealed wrap token from the client".to_owned()))?;
        let mut token = token.to_vec();
        let mut data = ciphertext.to_vec();
        {
            let mut buffers = [
                SecurityBufferRef::token_buf(&mut token),
                SecurityBufferRef::data_buf(&mut data),
            ];
            self.inner
                .decrypt_message(&mut buffers)
                .map_err(|e| GssError::Seal(e.to_string()))?;
        }
        self.received.accept(header.sequence)?;
        Ok(data)
    }
}

/// Clock differences between domain hosts are normally well under this (the
/// lab's Windows VM runs about 8 s behind, and must still log in right after
/// a restart).
/// Refuses an authenticator made at `ctime` when `now` is further from it than `max`.
/// The keytab file's bytes, wiped from memory when dropped.
pub fn read_keytab_file(path: &Path) -> Result<Zeroizing<Vec<u8>>, GssError> {
    std::fs::read(path)
        .map(Zeroizing::new)
        .map_err(|e| GssError::Sspi(format!("cannot read keytab {}: {e}", path.display())))
}

/// Tokens before the one with the AP-REQ that the acceptor keeps to replay into a new context
const MAX_LEGS_WITHOUT_AP_REQ: usize = 4;

/// One sspi step: the status, and the output buffers.
fn step(
    inner: &mut SspiContext,
    credentials: &mut Option<CredentialsBuffers>,
    token: &[u8],
) -> Result<(SecurityStatus, Vec<SecurityBuffer>), GssError> {
    let mut input = [SecurityBuffer::new(token.to_vec(), BufferType::Token)];
    let mut output = vec![SecurityBuffer::new(Vec::new(), BufferType::Token)];
    let builder = inner
        .accept_security_context()
        .with_credentials_handle(credentials)
        .with_context_requirements(
            ServerRequestFlags::MUTUAL_AUTH
                | ServerRequestFlags::INTEGRITY
                | ServerRequestFlags::SEQUENCE_DETECT
                | ServerRequestFlags::REPLAY_DETECT
                | ServerRequestFlags::CONFIDENTIALITY
                | ServerRequestFlags::ALLOCATE_MEMORY,
        )
        .with_target_data_representation(DataRepresentation::Native)
        .with_input(&mut input)
        .with_output(&mut output);
    let status = inner
        .accept_security_context_impl(builder)
        .and_then(|mut generator| generator.resolve_to_result())
        .map_err(|e| GssError::from_sspi(&e))?
        .status;
    Ok((status, output))
}

fn clock_skew(ctime: OffsetDateTime, now: OffsetDateTime, max: Duration) -> Result<(), GssError> {
    let seconds = (ctime - now).whole_seconds();
    let limit = max.as_secs();
    if seconds.unsigned_abs() > limit {
        Err(GssError::ClockSkew { seconds, limit })
    } else {
        Ok(())
    }
}

/// How far before the start of a process an authenticator may be dated and still be accepted.
/// An authenticator older than the cache cannot be told from a replay of one the previous
/// process accepted, so it is refused; the grace spares clients that are a little behind.
const RESTART_GRACE: time::Duration = time::Duration::seconds(10);

fn now_seconds() -> OffsetDateTime {
    let now = OffsetDateTime::now_utc();
    now.replace_nanosecond(0).unwrap_or(now)
}

fn take_token(output: &mut [SecurityBuffer]) -> Vec<u8> {
    output
        .first_mut()
        .map_or_else(Vec::new, |b| std::mem::take(&mut b.buffer))
}

impl SealContext for AcceptorContext {
    type Error = GssError;

    fn seal(&mut self, plaintext: &[u8]) -> Result<(Vec<u8>, Vec<u8>), GssError> {
        catch_unwind(AssertUnwindSafe(|| self.seal_inner(plaintext)))
            .unwrap_or(Err(GssError::Panicked))
    }

    fn unseal(&mut self, token: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, GssError> {
        let result = catch_unwind(AssertUnwindSafe(|| self.unseal_inner(token, ciphertext)))
            .unwrap_or(Err(GssError::Panicked));
        // A token that does not open, or repeats a number, ends the context:
        // nothing may be sealed or unsealed with it afterwards
        if result.is_err() && self.is_established() {
            self.state = State::Failed;
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(comps: &[&str], kvno: u32, etype: u16, fill: u8) -> KeytabEntry {
        KeytabEntry {
            realm: "EXAMPLE.TEST".into(),
            components: comps.iter().map(|s| (*s).to_owned()).collect(),
            kvno,
            etype,
            key: vec![fill; if etype == 18 { 32 } else { 16 }].into(),
        }
    }

    #[test]
    fn the_ticket_lookup_borrows_the_service_keys_instead_of_copying_them() {
        let keys = vec![ServiceKey {
            components: vec!["HTTP".into(), "h".into()],
            realm: "EXAMPLE.TEST".into(),
            kvno: 1,
            etype: 18,
            key: vec![7u8; 32].into(),
            alias: false,
        }];
        let refs = key_refs(&keys, &KeyChoice::default());
        // the same bytes, not a copy that nobody wipes
        assert!(std::ptr::eq(
            refs[0].key.as_ptr(),
            keys[0].key.expose_secret().as_ptr()
        ));
        assert_eq!(refs[0].key, &[7u8; 32][..]);
    }

    #[test]
    fn rejects_keytab_without_aes() {
        let r = KerberosAcceptor::from_entries(
            vec![entry(&["HTTP", "h"], 1, 23, 1)],
            AcceptorOptions::default(),
        );
        assert!(matches!(r, Err(GssError::NoAesKeys)));
    }

    fn in_realm(realm: &str, host: &str, fill: u8) -> KeytabEntry {
        let mut e = entry(&["HTTP", host], 1, 18, fill);
        e.realm = realm.into();
        e
    }

    #[test]
    fn a_keytab_with_realms_differing_only_in_case_is_refused() {
        let acceptor = KerberosAcceptor::from_entries(
            vec![
                in_realm("EXAMPLE.TEST", "h.example.test", 1),
                in_realm("example.test", "h.example.test", 2),
            ],
            AcceptorOptions::default(),
        )
        .unwrap();
        let error = acceptor.check_realm_spellings().unwrap_err();
        assert!(matches!(error, GssError::RealmSpellings { .. }));
        let text = error.to_string();
        assert!(
            text.contains("EXAMPLE.TEST") && text.contains("example.test"),
            "{text}"
        );
    }

    #[test]
    fn realms_that_differ_in_more_than_case_are_not_a_collision() {
        let acceptor = KerberosAcceptor::from_entries(
            vec![
                in_realm("EXAMPLE.TEST", "h.example.test", 1),
                in_realm("OTHER.TEST", "h.example.test", 2),
                in_realm("Mixed.Test", "m.example.test", 3),
            ],
            AcceptorOptions::default(),
        )
        .unwrap();
        assert!(acceptor.check_realm_spellings().is_ok());
    }

    #[test]
    fn a_restriction_that_drops_one_spelling_leaves_no_collision() {
        let acceptor = KerberosAcceptor::from_entries(
            vec![
                in_realm("EXAMPLE.TEST", "h.example.test", 1),
                in_realm("example.test", "other.example.test", 2),
            ],
            AcceptorOptions::default(),
        )
        .unwrap();
        assert!(acceptor.check_realm_spellings().is_err());
        let restricted = acceptor
            .restrict_to(&["HTTP/h.example.test".to_owned()])
            .unwrap();
        assert!(restricted.check_realm_spellings().is_ok());
    }

    #[test]
    fn selects_per_principal_key() {
        let a = KerberosAcceptor::from_entries(
            vec![
                entry(&["HTTP", "a.example.test"], 2, 18, 1),
                entry(&["HTTP", "a.example.test"], 3, 17, 2),
                entry(&["HTTP", "a.example.test"], 3, 18, 3),
                entry(&["HTTP", "a.example.test"], 9, 23, 4),
                entry(&["WSMAN", "a.example.test"], 1, 18, 5),
            ],
            AcceptorOptions {
                alias_service_classes: false,
                accept_previous_kvno: false,
                ..AcceptorOptions::default()
            },
        )
        .unwrap();
        let info = a.key_info();
        assert_eq!(info.len(), 2);
        assert!(info.contains(&("HTTP/a.example.test@EXAMPLE.TEST".into(), 3, 18)));
        assert!(info.contains(&("WSMAN/a.example.test@EXAMPLE.TEST".into(), 1, 18)));
        assert!(a.new_context(AuthScheme::Negotiate).is_ok());
        assert!(a.new_context(AuthScheme::Kerberos).is_ok());
    }

    fn ctx(scheme: AuthScheme) -> AcceptorContext {
        KerberosAcceptor::from_entries(
            vec![entry(&["HTTP", "h.example.test"], 1, 18, 7)],
            AcceptorOptions::default(),
        )
        .unwrap()
        .new_context(scheme)
        .unwrap()
    }

    #[test]
    fn refuses_ntlm() {
        let mut c = ctx(AuthScheme::Negotiate);
        assert!(matches!(
            c.accept(b"NTLMSSP\0\x01\0\0\0"),
            Err(GssError::NtlmRefused)
        ));
        // The context is dead afterwards.
        assert!(c.accept(&[1, 2, 3]).is_err());
    }

    const SPNEGO_HEAD: [u8; 12] = [
        0x60, 0x82, 0x00, 0x10, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02,
    ];
    const KRB5_HEAD: [u8; 15] = [
        0x60, 0x82, 0x00, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7, 0x12, 0x01, 0x02, 0x02,
    ];
    const MS_KRB5_HEAD: [u8; 15] = [
        0x60, 0x82, 0x00, 0x10, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x82, 0xf7, 0x12, 0x01, 0x02, 0x02,
    ];

    fn acceptor() -> KerberosAcceptor {
        KerberosAcceptor::from_entries(
            vec![entry(&["HTTP", "h.example.test"], 1, 18, 7)],
            AcceptorOptions::default(),
        )
        .unwrap()
    }

    /// Whatever the scheme name, the inner token decides the framing.
    #[test]
    fn the_inner_token_picks_the_framing_not_the_scheme_name() {
        let a = acceptor();
        for header in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
            for (token, framing) in [
                (&SPNEGO_HEAD[..], AuthScheme::Negotiate),
                (&KRB5_HEAD[..], AuthScheme::Kerberos),
                (&MS_KRB5_HEAD[..], AuthScheme::Kerberos),
                // no known mechanism: the scheme the client named is kept
                (&[0x01, 0x02][..], header),
            ] {
                let mut c = a.new_context_for_token(header, token).unwrap();
                assert_eq!(c.scheme(), framing, "{header:?} {token:02x?}");
                // truncated tokens still end in an error, not a panic
                let r = c.accept(token);
                assert!(r.is_err() && !matches!(r, Err(GssError::Panicked)));
            }
        }
    }

    /// NTLM is refused under either scheme name, raw or inside SPNEGO.
    #[test]
    fn ntlm_is_refused_under_both_scheme_names() {
        let a = acceptor();
        let mut spnego_ntlm = SPNEGO_HEAD.to_vec();
        spnego_ntlm.extend([
            0x06, 0x0a, 0x2b, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0a,
        ]);
        for header in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
            for token in [b"NTLMSSP\0\x01\0\0\0".to_vec(), spnego_ntlm.clone()] {
                let mut c = a.new_context_for_token(header, &token).unwrap();
                assert!(
                    matches!(c.accept(&token), Err(GssError::NtlmRefused)),
                    "{header:?} {token:02x?}"
                );
            }
        }
    }

    #[test]
    fn garbage_tokens_are_errors_not_panics() {
        // Includes the inputs that crashed picky-krb 0.13.3 before that was fixed.
        let samples: Vec<Vec<u8>> = vec![
            vec![],
            vec![0x60, 0x03, 0x06, 0x01, 0x05],
            vec![0x6e, 0x00],
            vec![0x6e, 0x82, 0xff, 0xff, 0x30],
            (0..50u8)
                .map(|i| i.wrapping_mul(37).wrapping_add(11))
                .collect(),
            vec![0xa0; 300],
            vec![
                0x60, 0x82, 0x00, 0x10, 0x06, 0x06, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x02, 0xa0, 0x82,
                0x00, 0x00,
            ],
        ];
        for scheme in [AuthScheme::Negotiate, AuthScheme::Kerberos] {
            for s in &samples {
                let mut c = ctx(scheme);
                let r = c.accept(s);
                assert!(r.is_err(), "{scheme:?} {s:02x?} unexpectedly succeeded");
                assert!(
                    !matches!(r, Err(GssError::Panicked)),
                    "{scheme:?} {s:02x?} panicked inside sspi"
                );
            }
        }
    }

    #[test]
    fn sealing_requires_an_established_context() {
        let mut c = ctx(AuthScheme::Negotiate);
        assert!(matches!(c.seal(b"x"), Err(GssError::NotEstablished)));
        assert!(matches!(
            c.unseal(&[0; 16], b"x"),
            Err(GssError::NotEstablished)
        ));
    }

    /// Tickets minted for a chosen service name, opened by the whole acceptor.
    mod service_classes {
        use super::*;
        use crate::pac::testing::domain_sid;
        use crate::testing::{PacKind, TicketSpec, kerberos_token};

        const HTTP_KEY: u8 = 0x11;
        const HOST_KEY: u8 = 0x22;

        fn key_entry(class: &str, fill: u8) -> KeytabEntry {
            entry(&[class, "warpgate.example.test"], 3, 18, fill)
        }

        fn ticket(class: &str, fill: u8, cusec: u32) -> Vec<u8> {
            kerberos_token(&TicketSpec {
                service: vec![class.into(), "warpgate.example.test".into()],
                realm: "EXAMPLE.TEST".into(),
                kvno: 3,
                service_key: vec![fill; 32],
                client: "alice".into(),
                domain: domain_sid(),
                rid: 1105,
                pac_name: None,
                pac: PacKind::SignedWith(vec![fill; 32]),
                auth_time: now_seconds().unix_timestamp() - 60,
                ctime: now_seconds().unix_timestamp(),
                cusec,
            })
        }

        fn login(acceptor: &KerberosAcceptor, token: &[u8]) -> Result<AcceptOutcome, GssError> {
            acceptor
                .new_context(AuthScheme::Kerberos)
                .unwrap()
                .accept(token)
        }

        fn plain() -> AcceptorOptions {
            AcceptorOptions {
                alias_service_classes: false,
                ..AcceptorOptions::default()
            }
        }

        fn both() -> KerberosAcceptor {
            KerberosAcceptor::from_entries(
                vec![key_entry("HTTP", HTTP_KEY), key_entry("HOST", HOST_KEY)],
                plain(),
            )
            .unwrap()
        }

        #[test]
        fn a_keytab_with_both_classes_opens_a_ticket_of_either() {
            let acceptor = both();
            for (class, key, cusec) in [("HTTP", HTTP_KEY, 1), ("HOST", HOST_KEY, 2)] {
                let outcome = login(&acceptor, &ticket(class, key, cusec));
                assert!(
                    matches!(outcome, Ok(AcceptOutcome::Complete { .. })),
                    "{class}: {outcome:?}"
                );
            }
        }

        #[test]
        fn each_class_is_opened_with_its_own_key_not_the_other() {
            // A HOST ticket sealed with the HTTP key does not open with the
            // HOST entry (the key chosen follows the service name)
            let outcome = login(&both(), &ticket("HOST", HTTP_KEY, 3));
            assert!(
                matches!(
                    outcome,
                    Err(GssError::Ticket(TicketProblem::WrongKey { .. }))
                ),
                "{outcome:?}"
            );
        }

        #[test]
        fn a_missing_class_is_named_in_the_refusal() {
            let http_only =
                KerberosAcceptor::from_entries(vec![key_entry("HTTP", HTTP_KEY)], plain()).unwrap();
            let outcome = login(&http_only, &ticket("HOST", HOST_KEY, 4));
            let Err(error @ GssError::Ticket(TicketProblem::UnknownService { .. })) = outcome
            else {
                panic!("{outcome:?}");
            };
            let text = error.to_string();
            assert!(
                text.contains("HOST/warpgate.example.test@EXAMPLE.TEST"),
                "{text}"
            );
            assert!(text.contains("HTTP/warpgate.example.test"), "{text}");
        }

        #[test]
        fn an_http_key_without_a_host_key_is_reported() {
            assert!(both().http_without_host().is_empty());
            let http_only = KerberosAcceptor::from_entries(
                vec![
                    key_entry("HTTP", HTTP_KEY),
                    entry(&["HTTP", "b.example.test"], 1, 18, 8),
                ],
                plain(),
            )
            .unwrap();
            assert_eq!(
                http_only.http_without_host(),
                [
                    "HTTP/b.example.test@EXAMPLE.TEST",
                    "HTTP/warpgate.example.test@EXAMPLE.TEST"
                ]
            );
        }

        #[test]
        fn the_spn_filter_of_one_class_admits_the_twin() {
            let acceptor = both()
                .restrict_to(&["HTTP/warpgate.example.test".into()])
                .unwrap();
            assert_eq!(acceptor.service_principals().len(), 2);
            let outcome = login(&acceptor, &ticket("HOST", HOST_KEY, 5));
            assert!(
                matches!(outcome, Ok(AcceptOutcome::Complete { .. })),
                "{outcome:?}"
            );
            // another host or another class is still left out
            let other = KerberosAcceptor::from_entries(
                vec![
                    key_entry("HTTP", HTTP_KEY),
                    key_entry("WSMAN", HOST_KEY),
                    entry(&["HOST", "other.example.test"], 3, 18, 9),
                ],
                plain(),
            )
            .unwrap()
            .restrict_to(&["HTTP/warpgate.example.test@example.test".into()])
            .unwrap();
            assert_eq!(
                other.service_principals(),
                ["HTTP/warpgate.example.test@EXAMPLE.TEST"]
            );
        }
    }

    /// One keytab entry opening the tickets of both service classes, and a
    /// key version held beside the newest.
    mod aliases_and_versions {
        use super::*;
        use crate::pac::testing::domain_sid;
        use crate::testing::{PacKind, TicketSpec, kerberos_token};

        fn ticket(class: &str, host: &str, kvno: u8, key: u8, cusec: u32) -> Vec<u8> {
            kerberos_token(&TicketSpec {
                service: vec![class.into(), host.into()],
                realm: "EXAMPLE.TEST".into(),
                kvno,
                service_key: vec![key; 32],
                client: "alice".into(),
                domain: domain_sid(),
                rid: 1105,
                pac_name: None,
                pac: PacKind::SignedWith(vec![key; 32]),
                auth_time: now_seconds().unix_timestamp() - 60,
                ctime: now_seconds().unix_timestamp(),
                cusec,
            })
        }

        fn login(acceptor: &KerberosAcceptor, token: &[u8]) -> Result<AcceptOutcome, GssError> {
            acceptor
                .new_context_for_token(AuthScheme::Kerberos, token)
                .unwrap()
                .accept(token)
        }

        fn http_only(kvnos: &[(u32, u8)]) -> Vec<KeytabEntry> {
            kvnos
                .iter()
                .map(|(kvno, fill)| entry(&["HTTP", "warpgate.example.test"], *kvno, 18, *fill))
                .collect()
        }

        fn complete(outcome: &Result<AcceptOutcome, GssError>) -> bool {
            matches!(outcome, Ok(AcceptOutcome::Complete { .. }))
        }

        #[test]
        fn one_http_entry_opens_a_host_ticket_and_the_other_way_round() {
            let acceptor =
                KerberosAcceptor::from_entries(http_only(&[(3, 0x11)]), AcceptorOptions::default())
                    .unwrap();
            let mut principals = acceptor.service_principals();
            principals.sort();
            assert_eq!(
                principals,
                [
                    "HOST/warpgate.example.test@EXAMPLE.TEST",
                    "HTTP/warpgate.example.test@EXAMPLE.TEST"
                ]
            );
            let host = ticket("HOST", "warpgate.example.test", 3, 0x11, 1);
            assert!(complete(&login(&acceptor, &host)));
            let http = ticket("HTTP", "warpgate.example.test", 3, 0x11, 2);
            assert!(complete(&login(&acceptor, &http)));

            let host_only = KerberosAcceptor::from_entries(
                vec![entry(&["HOST", "warpgate.example.test"], 3, 18, 0x22)],
                AcceptorOptions::default(),
            )
            .unwrap();
            let http = ticket("HTTP", "warpgate.example.test", 3, 0x22, 3);
            assert!(complete(&login(&host_only, &http)));
        }

        #[test]
        fn an_alias_is_not_made_when_aliasing_is_off_or_the_twin_is_held() {
            let off = KerberosAcceptor::from_entries(
                http_only(&[(3, 0x11)]),
                AcceptorOptions {
                    alias_service_classes: false,
                    ..AcceptorOptions::default()
                },
            )
            .unwrap();
            let host = ticket("HOST", "warpgate.example.test", 3, 0x11, 4);
            assert!(matches!(
                login(&off, &host),
                Err(GssError::Ticket(TicketProblem::UnknownService { .. }))
            ));

            // the keytab's own HOST key stays; the HTTP key does not replace it
            let both = KerberosAcceptor::from_entries(
                vec![
                    entry(&["HTTP", "warpgate.example.test"], 3, 18, 0x11),
                    entry(&["HOST", "warpgate.example.test"], 3, 18, 0x22),
                ],
                AcceptorOptions::default(),
            )
            .unwrap();
            assert_eq!(both.service_principals().len(), 2);
            let with_http_key = ticket("HOST", "warpgate.example.test", 3, 0x11, 5);
            assert!(matches!(
                login(&both, &with_http_key),
                Err(GssError::Ticket(TicketProblem::WrongKey { .. }))
            ));
        }

        #[test]
        fn an_alias_never_crosses_hosts_or_classes() {
            let acceptor =
                KerberosAcceptor::from_entries(http_only(&[(3, 0x11)]), AcceptorOptions::default())
                    .unwrap();
            for (class, host, cusec) in [
                ("HOST", "other.example.test", 6),
                ("WSMAN", "warpgate.example.test", 7),
                ("CIFS", "warpgate.example.test", 8),
            ] {
                let outcome = login(&acceptor, &ticket(class, host, 3, 0x11, cusec));
                assert!(
                    matches!(
                        outcome,
                        Err(GssError::Ticket(TicketProblem::UnknownService { .. }))
                    ),
                    "{class}/{host}: {outcome:?}"
                );
            }
        }

        #[test]
        fn the_previous_key_version_opens_its_tickets_beside_the_newest() {
            let acceptor = KerberosAcceptor::from_entries(
                http_only(&[(3, 0x11), (4, 0x44)]),
                AcceptorOptions::default(),
            )
            .unwrap();
            let old = ticket("HTTP", "warpgate.example.test", 3, 0x11, 9);
            assert!(complete(&login(&acceptor, &old)));
            let new = ticket("HTTP", "warpgate.example.test", 4, 0x44, 10);
            assert!(complete(&login(&acceptor, &new)));
            // the old key under a new version number, or the reverse, is no ticket
            let mixed = ticket("HTTP", "warpgate.example.test", 4, 0x11, 11);
            assert!(matches!(
                login(&acceptor, &mixed),
                Err(GssError::Ticket(TicketProblem::WrongKey { .. }))
            ));
            // the previous version works for the alias too
            let host = ticket("HOST", "warpgate.example.test", 3, 0x11, 12);
            assert!(complete(&login(&acceptor, &host)));
        }

        #[test]
        fn only_the_version_just_before_the_newest_is_kept() {
            let acceptor = KerberosAcceptor::from_entries(
                http_only(&[(2, 0x22), (3, 0x33), (5, 0x55)]),
                AcceptorOptions::default(),
            )
            .unwrap();
            // 5 is the newest; 4 is not held; 3 and 2 are older than the previous
            assert_eq!(acceptor.key_info().len(), 2 /* HTTP + alias */);
            for (kvno, key, cusec) in [(3, 0x33, 13), (2, 0x22, 14)] {
                let outcome = login(
                    &acceptor,
                    &ticket("HTTP", "warpgate.example.test", kvno, key, cusec),
                );
                assert!(
                    matches!(
                        outcome,
                        Err(GssError::Ticket(TicketProblem::KeyVersion { .. }))
                    ),
                    "kvno {kvno}: {outcome:?}"
                );
            }
        }

        #[test]
        fn the_previous_version_is_refused_when_not_asked_for() {
            let acceptor = KerberosAcceptor::from_entries(
                http_only(&[(3, 0x11), (4, 0x44)]),
                AcceptorOptions {
                    accept_previous_kvno: false,
                    ..AcceptorOptions::default()
                },
            )
            .unwrap();
            let old = ticket("HTTP", "warpgate.example.test", 3, 0x11, 15);
            assert!(matches!(
                login(&acceptor, &old),
                Err(GssError::Ticket(TicketProblem::KeyVersion {
                    ticket: 3,
                    keytab: 4,
                    ..
                }))
            ));
        }

        #[test]
        fn a_context_made_without_the_ticket_still_opens_the_previous_version() {
            // `new_context` starts with the newest key; the ticket's own version is read
            // when it arrives and the context is given the key that opens it
            let acceptor = KerberosAcceptor::from_entries(
                http_only(&[(3, 0x11), (4, 0x44)]),
                AcceptorOptions::default(),
            )
            .unwrap();
            let old = ticket("HTTP", "warpgate.example.test", 3, 0x11, 16);
            let outcome = acceptor
                .new_context(AuthScheme::Kerberos)
                .unwrap()
                .accept(&old);
            assert!(
                matches!(outcome, Ok(AcceptOutcome::Complete { .. })),
                "{outcome:?}"
            );
        }

        #[test]
        fn an_alias_stays_in_its_realm() {
            let mut other_realm = entry(&["HTTP", "warpgate.example.test"], 3, 18, 0x11);
            other_realm.realm = "OTHER.TEST".into();
            let acceptor = KerberosAcceptor::from_entries(
                vec![
                    entry(&["HOST", "warpgate.example.test"], 3, 18, 0x22),
                    other_realm,
                ],
                AcceptorOptions::default(),
            )
            .unwrap();
            let mut principals = acceptor.service_principals();
            principals.sort();
            // each realm's twin is made from its own key, none from the other realm's entry
            assert_eq!(
                principals,
                [
                    "HOST/warpgate.example.test@EXAMPLE.TEST",
                    "HOST/warpgate.example.test@OTHER.TEST",
                    "HTTP/warpgate.example.test@EXAMPLE.TEST",
                    "HTTP/warpgate.example.test@OTHER.TEST",
                ]
            );
        }

        #[test]
        fn the_twin_is_found_whatever_the_case_of_the_host() {
            let acceptor = KerberosAcceptor::from_entries(
                vec![
                    entry(&["HTTP", "WarpGate.example.test"], 3, 18, 0x11),
                    entry(&["HOST", "warpgate.EXAMPLE.test"], 3, 18, 0x22),
                ],
                AcceptorOptions::default(),
            )
            .unwrap();
            // both classes are in the keytab, so nothing is made
            assert_eq!(acceptor.service_principals().len(), 2);

            let acceptor = KerberosAcceptor::from_entries(
                vec![entry(&["http", "WarpGate.example.test"], 3, 18, 0x11)],
                AcceptorOptions::default(),
            )
            .unwrap();
            assert_eq!(acceptor.service_principals().len(), 2);
            let host = ticket("HOST", "WarpGate.example.test", 3, 0x11, 21);
            assert!(complete(&login(&acceptor, &host)));
        }

        #[test]
        fn restricting_to_one_class_keeps_the_alias_of_the_other() {
            let acceptor =
                KerberosAcceptor::from_entries(http_only(&[(3, 0x11)]), AcceptorOptions::default())
                    .unwrap()
                    .restrict_to(&["HTTP/warpgate.example.test".into()])
                    .unwrap();
            assert_eq!(acceptor.service_principals().len(), 2);
            let host = ticket("HOST", "warpgate.example.test", 3, 0x11, 22);
            assert!(complete(&login(&acceptor, &host)));

            let other =
                KerberosAcceptor::from_entries(http_only(&[(3, 0x11)]), AcceptorOptions::default())
                    .unwrap()
                    .restrict_to(&["HTTP/other.example.test".into()]);
            assert!(matches!(other, Err(GssError::NoAesKeys)));
        }

        /// A second `ktpass` run changes the account's key: the HTTP entry of the first run and
        /// the HOST entry of the second then hold different keys, and neither borrows the other's.
        #[test]
        fn a_keytab_of_two_runs_keeps_each_class_on_its_own_key() {
            let acceptor = KerberosAcceptor::from_entries(
                vec![
                    entry(&["HTTP", "warpgate.example.test"], 3, 18, 0x11),
                    entry(&["HOST", "warpgate.example.test"], 4, 18, 0x44),
                ],
                AcceptorOptions::default(),
            )
            .unwrap();
            let host = ticket("HOST", "warpgate.example.test", 4, 0x44, 23);
            assert!(complete(&login(&acceptor, &host)));
            let http = ticket("HTTP", "warpgate.example.test", 3, 0x11, 24);
            assert!(complete(&login(&acceptor, &http)));
            let crossed = ticket("HTTP", "warpgate.example.test", 4, 0x44, 25);
            assert!(matches!(
                login(&acceptor, &crossed),
                Err(GssError::Ticket(TicketProblem::KeyVersion { .. }))
            ));
        }

        #[test]
        fn only_the_newest_and_the_version_before_it_open_tickets_whatever_the_keytab_holds() {
            let acceptor = KerberosAcceptor::from_entries(
                http_only(&[(3, 0x33), (4, 0x44), (5, 0x55)]),
                AcceptorOptions::default(),
            )
            .unwrap();
            for (kvno, key, cusec) in [(5, 0x55, 41), (4, 0x44, 42)] {
                let outcome = login(
                    &acceptor,
                    &ticket("HTTP", "warpgate.example.test", kvno, key, cusec),
                );
                assert!(complete(&outcome), "kvno {kvno}: {outcome:?}");
            }
            let outcome = login(
                &acceptor,
                &ticket("HTTP", "warpgate.example.test", 3, 0x33, 43),
            );
            assert!(
                matches!(
                    outcome,
                    Err(GssError::Ticket(TicketProblem::KeyVersion {
                        ticket: 3,
                        keytab: 5,
                        ..
                    }))
                ),
                "{outcome:?}"
            );
        }

        /// An authenticator dated before the cache began cannot be told from a replay of one the
        /// last process accepted, so it is refused with the number of seconds to wait; one dated
        /// after is accepted.
        #[test]
        fn an_authenticator_older_than_the_cache_is_refused_and_says_for_how_long() {
            let mut acceptor =
                KerberosAcceptor::from_entries(http_only(&[(3, 0x11)]), AcceptorOptions::default())
                    .unwrap();
            // the ticket's ctime is `now`; pretend the process began 40 s after it
            acceptor.cache_started = now_seconds() + time::Duration::seconds(40);
            let outcome = login(
                &acceptor,
                &ticket("HTTP", "warpgate.example.test", 3, 0x11, 44),
            );
            let Err(GssError::Authentication(text)) = outcome else {
                panic!("{outcome:?}");
            };
            assert!(text.contains("in about 4"), "{text}");
            acceptor.cache_started = now_seconds() - time::Duration::seconds(1);
            assert!(complete(&login(
                &acceptor,
                &ticket("HTTP", "warpgate.example.test", 3, 0x11, 45)
            )));
        }

        /// One principal that logs in without end loses only its own oldest records; another
        /// principal still logs in, and its own replay is still refused.
        #[test]
        fn a_principal_that_fills_its_share_does_not_lock_the_others_out() {
            let mut acceptor =
                KerberosAcceptor::from_entries(http_only(&[(3, 0x11)]), AcceptorOptions::default())
                    .unwrap();
            acceptor.replay = Arc::new(Mutex::new(ReplayCache::with_limits(6, 3, 100)));
            for cusec in 100..130 {
                let outcome = login(
                    &acceptor,
                    &ticket("HTTP", "warpgate.example.test", 3, 0x11, cusec),
                );
                assert!(complete(&outcome), "{cusec}: {outcome:?}");
            }
            assert!(acceptor.replay.lock().unwrap().len() <= 3);
            let bob = |cusec| {
                kerberos_token(&TicketSpec {
                    service: vec!["HTTP".into(), "warpgate.example.test".into()],
                    realm: "EXAMPLE.TEST".into(),
                    kvno: 3,
                    service_key: vec![0x11; 32],
                    client: "bob".into(),
                    domain: domain_sid(),
                    rid: 1106,
                    pac_name: None,
                    pac: PacKind::SignedWith(vec![0x11; 32]),
                    auth_time: now_seconds().unix_timestamp() - 60,
                    ctime: now_seconds().unix_timestamp(),
                    cusec,
                })
            };
            let first = bob(500);
            assert!(complete(&login(&acceptor, &first)));
            assert!(
                login(&acceptor, &first).is_err(),
                "bob's replay is accepted"
            );
            assert!(complete(&login(&acceptor, &bob(501))));
        }

        #[test]
        fn a_login_on_the_previous_version_is_still_guarded_against_replay() {
            let acceptor = KerberosAcceptor::from_entries(
                http_only(&[(3, 0x11), (4, 0x44)]),
                AcceptorOptions::default(),
            )
            .unwrap();
            let old = ticket("HTTP", "warpgate.example.test", 3, 0x11, 26);
            // the same authenticator twice
            assert!(complete(&login(&acceptor, &old)));
            assert!(login(&acceptor, &old).is_err());

            // and the sequence rules of the sealed channel apply as for the newest version
            let token = ticket("HTTP", "warpgate.example.test", 3, 0x11, 27);
            let mut context = acceptor
                .new_context_for_token(AuthScheme::Kerberos, &token)
                .unwrap();
            let Ok(AcceptOutcome::Complete { token: reply, .. }) = context.accept(&token) else {
                panic!("the login does not complete");
            };
            let key = crate::testing::acceptor_subkey(&reply);
            let (wrap, data) = crate::testing::initiator_wrap_token(&key, 5, b"first");
            assert_eq!(context.unseal(&wrap, &data).unwrap(), b"first");
            assert!(context.unseal(&wrap, &data).is_err());
        }
    }

    /// What the acceptor makes of logins that are formed to confuse it: the same login with its
    /// ticket's service name rewritten, a malformed checksum, a SPNEGO exchange in which the
    /// AP-REQ is not where sspi takes it from, tickets of an older key version or of another
    /// realm.
    mod tricks {
        use super::*;
        use crate::pac::testing::domain_sid;
        use crate::testing::{
            PacKind, TicketSpec, Variant, ap_req_with, frame, gss_checksum, mech_krb5,
            mech_ms_krb5, spnego_init, spnego_targ, with_service,
        };

        const HOST: &str = "warpgate.example.test";

        fn spec(realm: &str, kvno: u8, key: u8, cusec: u32) -> TicketSpec {
            TicketSpec {
                service: vec!["HTTP".into(), HOST.into()],
                realm: realm.into(),
                kvno,
                service_key: vec![key; 32],
                client: "alice".into(),
                domain: domain_sid(),
                rid: 1105,
                pac_name: None,
                pac: PacKind::SignedWith(vec![key; 32]),
                auth_time: now_seconds().unix_timestamp() - 60,
                ctime: now_seconds().unix_timestamp(),
                cusec,
            }
        }

        fn acceptor_of(entries: Vec<KeytabEntry>) -> KerberosAcceptor {
            KerberosAcceptor::from_entries(entries, AcceptorOptions::default()).unwrap()
        }

        fn http(kvno: u32, key: u8) -> KeytabEntry {
            entry(&["HTTP", HOST], kvno, 18, key)
        }

        fn principal_of(outcome: Result<AcceptOutcome, GssError>) -> ClientPrincipal {
            match outcome {
                Ok(AcceptOutcome::Complete { principal, .. }) => principal,
                other => panic!("the login did not complete: {other:?}"),
            }
        }

        /// The ticket's service name is not covered by anything: a captured AP-REQ with
        /// `HTTP/h` changed to `HOST/h` (or back) opens with the same key. sspi's own replay
        /// record names the service, so the edit made a used authenticator look new.
        #[test]
        fn a_used_authenticator_is_a_replay_whatever_service_name_the_ticket_carries() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let base = spec("EXAMPLE.TEST", 3, 0x31, 5);
            // one AP-REQ, one authenticator: only the ticket's service name differs
            let request = ap_req_with(&base, &Variant::default());
            let original = frame(request.clone());
            let host = frame(with_service(request, &["HOST".to_owned(), HOST.to_owned()]));

            let mut first = acceptor.new_context(AuthScheme::Kerberos).unwrap();
            principal_of(first.accept(&original));
            for token in [&host, &original] {
                let mut again = acceptor.new_context(AuthScheme::Kerberos).unwrap();
                assert!(
                    matches!(again.accept(token), Err(GssError::Replay)),
                    "a replay was accepted"
                );
            }

            // and the other way round: the HOST ticket is used first, its HTTP twin refused
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let mut first = acceptor.new_context(AuthScheme::Kerberos).unwrap();
            principal_of(first.accept(&host));
            let mut again = acceptor.new_context(AuthScheme::Kerberos).unwrap();
            assert!(matches!(again.accept(&original), Err(GssError::Replay)));
        }

        #[test]
        fn a_malformed_checksum_does_not_turn_the_pac_into_an_absent_one() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            for (cusec, checksum) in [
                (1, vec![0u8; 0]),
                (2, vec![1, 2, 3]),
                (3, vec![0, 0, 0, 0]),
                (4, vec![15, 0, 0, 0, 0, 0, 0, 0]),
            ] {
                let token = frame(ap_req_with(
                    &spec("EXAMPLE.TEST", 3, 0x31, cusec),
                    &Variant {
                        gss_checksum: Some(checksum),
                        ..Variant::default()
                    },
                ));
                let outcome = acceptor
                    .new_context(AuthScheme::Kerberos)
                    .unwrap()
                    .accept(&token);
                assert!(
                    matches!(outcome, Err(GssError::Ticket(_))),
                    "cusec {cusec}: {outcome:?}"
                );
            }
            // the same login with a well-formed checksum carries its PAC
            let token = frame(ap_req_with(
                &spec("EXAMPLE.TEST", 3, 0x31, 9),
                &Variant {
                    gss_checksum: Some(gss_checksum([0; 16])),
                    ..Variant::default()
                },
            ));
            let principal = principal_of(
                acceptor
                    .new_context(AuthScheme::Kerberos)
                    .unwrap()
                    .accept(&token),
            );
            assert!(matches!(principal.pac, PacStatus::Verified(_)));
        }

        #[test]
        fn a_ticket_that_really_has_no_pac_is_absent_not_refused() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let mut none = spec("EXAMPLE.TEST", 3, 0x31, 11);
            none.pac = PacKind::None;
            let token = frame(ap_req_with(&none, &Variant::default()));
            let principal = principal_of(
                acceptor
                    .new_context(AuthScheme::Kerberos)
                    .unwrap()
                    .accept(&token),
            );
            assert_eq!(principal.pac, PacStatus::Absent);
        }

        #[test]
        fn a_login_that_does_not_ask_for_mutual_authentication_is_refused() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let token = frame(ap_req_with(
                &spec("EXAMPLE.TEST", 3, 0x31, 12),
                &Variant {
                    no_mutual: true,
                    ..Variant::default()
                },
            ));
            let outcome = acceptor
                .new_context(AuthScheme::Kerberos)
                .unwrap()
                .accept(&token);
            assert!(
                matches!(&outcome, Err(GssError::Authentication(text)) if text.contains("mutual")),
                "{outcome:?}"
            );
        }

        fn ap_req_token(spec: &TicketSpec) -> Vec<u8> {
            frame(ap_req_with(spec, &Variant::default()))
        }

        /// A second `NegTokenInit` that carries the AP-REQ, after a first that carried none:
        /// sspi takes it in one step, so its PAC is the login's.
        #[test]
        fn an_ap_req_in_a_second_neg_token_init_is_read_like_sspi_reads_it() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let first = spnego_init(&[mech_ms_krb5()], None);
            let second = spnego_init(
                &[mech_ms_krb5()],
                Some(ap_req_token(&spec("EXAMPLE.TEST", 3, 0x31, 20))),
            );
            let mut context = acceptor
                .new_context_for_token(AuthScheme::Negotiate, &first)
                .unwrap();
            assert!(matches!(
                context.accept(&first),
                Ok(AcceptOutcome::Continue { .. })
            ));
            let principal = principal_of(context.accept(&second));
            assert_eq!(context.ap_reqs, 1);
            assert!(
                matches!(principal.pac, PacStatus::Verified(_)),
                "{:?}",
                principal.pac
            );
        }

        /// The optimistic token of a mechanism sspi does not choose is dropped by sspi; the
        /// AP-REQ that counts is the one in the next leg, and it is the only one.
        #[test]
        fn a_dropped_optimistic_token_is_not_counted_as_the_login() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let dropped = spnego_init(
                &[mech_krb5(), mech_ms_krb5()],
                Some(ap_req_token(&spec("EXAMPLE.TEST", 3, 0x31, 30))),
            );
            let real = spnego_targ(ap_req_token(&spec("EXAMPLE.TEST", 3, 0x31, 31)));
            let mut context = acceptor
                .new_context_for_token(AuthScheme::Negotiate, &dropped)
                .unwrap();
            assert!(matches!(
                context.accept(&dropped),
                Ok(AcceptOutcome::Continue { .. })
            ));
            assert_eq!(context.ap_reqs, 0);
            // sspi now wants the mechanism list MIC, so the exchange goes on
            assert!(matches!(
                context.accept(&real),
                Ok(AcceptOutcome::Continue { .. })
            ));
            assert_eq!(context.ap_reqs, 1);
            let facts = context.ap_req.as_ref().expect("the AP-REQ was read");
            assert!(matches!(facts.pac, PacStatus::Verified(_)));
            // the dropped token's authenticator was not used up by sspi, so its record is not
            // made either: the client may send that very AP-REQ again
            assert!(
                acceptor
                    .new_context(AuthScheme::Kerberos)
                    .unwrap()
                    .accept(&ap_req_token(&spec("EXAMPLE.TEST", 3, 0x31, 30)))
                    .is_ok()
            );
        }

        /// A second AP-REQ in one login is refused: the login is one ticket.
        #[test]
        fn a_second_ap_req_in_a_login_is_refused() {
            let acceptor = acceptor_of(vec![http(3, 0x31)]);
            let first = spnego_init(
                &[mech_krb5(), mech_ms_krb5()],
                Some(ap_req_token(&spec("EXAMPLE.TEST", 3, 0x31, 40))),
            );
            let mut context = acceptor
                .new_context_for_token(AuthScheme::Negotiate, &first)
                .unwrap();
            assert!(context.accept(&first).is_ok());
            assert!(
                context
                    .accept(&spnego_targ(ap_req_token(&spec(
                        "EXAMPLE.TEST",
                        3,
                        0x31,
                        41
                    ))))
                    .is_ok()
            );
            assert!(
                context
                    .accept(&spnego_targ(ap_req_token(&spec(
                        "EXAMPLE.TEST",
                        3,
                        0x31,
                        42
                    ))))
                    .is_err()
            );
        }

        /// The first leg of non-optimistic SPNEGO carries no AP-REQ, so the key version of the
        /// ticket is not known when the context is built.
        #[test]
        fn the_previous_key_version_opens_a_ticket_that_comes_in_a_later_leg() {
            let acceptor = acceptor_of(vec![http(4, 0x41), http(5, 0x51)]);
            let first = spnego_init(&[mech_ms_krb5()], None);
            let second = spnego_init(
                &[mech_ms_krb5()],
                Some(ap_req_token(&spec("EXAMPLE.TEST", 4, 0x41, 50))),
            );
            let mut context = acceptor
                .new_context_for_token(AuthScheme::Negotiate, &first)
                .unwrap();
            assert!(context.accept(&first).is_ok());
            let principal = principal_of(context.accept(&second));
            assert_eq!(principal.components, ["alice"]);

            // a ticket of the newest version works the same way
            let second = spnego_init(
                &[mech_ms_krb5()],
                Some(ap_req_token(&spec("EXAMPLE.TEST", 5, 0x51, 51))),
            );
            let mut context = acceptor
                .new_context_for_token(AuthScheme::Negotiate, &first)
                .unwrap();
            assert!(context.accept(&first).is_ok());
            principal_of(context.accept(&second));
        }

        fn in_realm(realm: &str, kvno: u32, key: u8) -> KeytabEntry {
            let mut e = http(kvno, key);
            e.realm = realm.into();
            e
        }

        /// Two forests, one DNS name, one keytab: a ticket is opened with the key of its realm.
        #[test]
        fn the_same_service_name_in_two_realms_is_told_apart_by_the_realm() {
            let acceptor = acceptor_of(vec![
                in_realm("A.TEST", 1, 0x61),
                in_realm("B.TEST", 1, 0x62),
            ]);
            let mut cusec = 60;
            for (realm, key) in [("A.TEST", 0x61), ("B.TEST", 0x62)] {
                for from_the_token in [false, true] {
                    cusec += 1;
                    let token = ap_req_token(&spec(realm, 1, key, cusec));
                    let mut context = if from_the_token {
                        acceptor.new_context_for_token(AuthScheme::Kerberos, &token)
                    } else {
                        acceptor.new_context(AuthScheme::Kerberos)
                    }
                    .unwrap();
                    let principal = principal_of(context.accept(&token));
                    assert_eq!(principal.realm, realm);
                }
            }
        }
    }

    /// Behaviours of sspi and picky-krb that the acceptor relies on without being able to check
    /// them at build time. The versions are pinned in the workspace manifest; when one of these
    /// fails after a bump, review the compensation it guards before adjusting the test.
    mod sspi_canaries {
        use super::*;
        use crate::pac::testing::domain_sid;
        use crate::testing::{PacKind, TicketSpec, initiator_wrap_token, kerberos_token};

        const KEY: u8 = 0x31;

        fn login() -> (AcceptorContext, ClientPrincipal, Vec<u8>) {
            let acceptor = KerberosAcceptor::from_entries(
                vec![entry(&["HTTP", "warpgate.example.test"], 3, 18, KEY)],
                AcceptorOptions::default(),
            )
            .unwrap();
            let token = kerberos_token(&TicketSpec {
                service: vec!["HTTP".into(), "warpgate.example.test".into()],
                realm: "EXAMPLE.TEST".into(),
                kvno: 3,
                service_key: vec![KEY; 32],
                client: "alice".into(),
                domain: domain_sid(),
                rid: 1105,
                pac_name: None,
                pac: PacKind::SignedWith(vec![KEY; 32]),
                auth_time: now_seconds().unix_timestamp() - 60,
                ctime: now_seconds().unix_timestamp(),
                cusec: 77,
            });
            let mut context = acceptor.new_context(AuthScheme::Kerberos).unwrap();
            let Ok(AcceptOutcome::Complete {
                principal,
                token: reply,
            }) = context.accept(&token)
            else {
                panic!("the minted login no longer completes");
            };
            (context, principal, crate::testing::acceptor_subkey(&reply))
        }

        /// sspi decrypts a wrap token without comparing its sequence number; if it starts to,
        /// `SequenceGuard` and the first-number-sets-the-start rule need a second look.
        #[test]
        fn sspi_accepts_a_replayed_wrap_token() {
            let (mut context, _, key) = login();
            let (token, data) = initiator_wrap_token(&key, 1, b"hello");
            for _ in 0..2 {
                let mut token = token.clone();
                let mut data = data.clone();
                let mut buffers = [
                    SecurityBufferRef::token_buf(&mut token),
                    SecurityBufferRef::data_buf(&mut data),
                ];
                context.inner.decrypt_message(&mut buffers).unwrap();
                assert_eq!(data, b"hello");
            }
        }

        #[test]
        fn the_guard_refuses_what_sspi_lets_through() {
            // each login has its own key, and a failed unseal ends the context, so each
            // refusal gets its own login
            let tokens = |key: &[u8]| {
                (
                    initiator_wrap_token(key, 5, b"first"),
                    initiator_wrap_token(key, 4, b"older"),
                    initiator_wrap_token(key, 6, b"newer"),
                )
            };

            let (mut context, _, key) = login();
            let ((token, data), _, _) = tokens(&key);
            assert_eq!(context.unseal(&token, &data).unwrap(), b"first");
            assert!(context.unseal(&token, &data).is_err());

            let (mut context, _, key) = login();
            let ((token, data), (older, older_data), _) = tokens(&key);
            assert_eq!(context.unseal(&token, &data).unwrap(), b"first");
            assert!(context.unseal(&older, &older_data).is_err());

            let (mut context, _, key) = login();
            let ((token, data), _, (newer, newer_data)) = tokens(&key);
            assert_eq!(context.unseal(&token, &data).unwrap(), b"first");
            assert_eq!(context.unseal(&newer, &newer_data).unwrap(), b"newer");
        }

        /// The principal sspi authenticated is the one in the ticket that `binding` read, and
        /// the PAC it carries was attached.
        #[test]
        fn the_principal_matches_the_ticket() {
            let (context, principal, _) = login();
            assert_eq!(principal.components, ["alice"]);
            assert_eq!(principal.realm, "EXAMPLE.TEST");
            assert!(
                matches!(principal.pac, PacStatus::Verified(_)),
                "{principal:?}"
            );
            assert_eq!(context.ap_reqs, 1);
        }

        /// The vendored picky-krb returns an error for a malformed GSS token instead of
        /// panicking in `ApplicationTag0::deserialize`.
        #[test]
        fn picky_krb_does_not_panic_on_a_malformed_application_tag() {
            use picky_krb::gss_api::{ApplicationTag0, GssApiNegInit};
            let inputs: [&[u8]; 3] = [
                &[0x60, 0x03, 0x06, 0x01, 0x05],
                &[0x60, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05],
                &[0x60, 0x00],
            ];
            for input in inputs {
                let result = catch_unwind(|| {
                    picky_asn1_der::from_bytes::<ApplicationTag0<GssApiNegInit>>(input).is_err()
                });
                assert_eq!(result.ok(), Some(true), "{input:02x?}");
            }
        }

        /// The sspi that is built is the pinned one (the lock file moves only with the pin).
        #[test]
        fn the_locked_sspi_is_the_pinned_version() {
            let lock = include_str!("../../Cargo.lock");
            let version = lock
                .split("[[package]]")
                .find(|block| block.trim_start().starts_with("name = \"sspi\""))
                .and_then(|block| block.lines().find_map(|l| l.strip_prefix("version = ")))
                .unwrap();
            assert_eq!(version, "\"0.24.0\"");
        }
    }
}
