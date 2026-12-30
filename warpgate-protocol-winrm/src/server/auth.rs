//! Client authentication for the WinRM listener: HTTP Basic with
//! `user:target` credentials, target selection by URL path, and tickets.
//!
//! Basic arrives on every request, but the expensive part (password check,
//! credential policy, web approval, admission) runs once per connection and
//! once per correlated session; see `correlator.rs`.

use std::net::IpAddr;
use std::sync::Arc;

use base64::Engine;
use http::HeaderValue;
use tokio::sync::Mutex;
use tracing::{debug, warn};
use uuid::Uuid;
use warpgate_common::auth::{
    AuthCredential, AuthResult, AuthSelector, AuthState, AuthStateUserInfo, CredentialKind,
};
use warpgate_common::consts::TICKET_SELECTOR_PREFIX;
use warpgate_common::{Secret, Target, TargetOptions, UserId, UserSessionId, WarpgateError};
use warpgate_core::auth::submit_credential;
use warpgate_core::logging::{AuditEvent, WinRmAuditEvent};
use warpgate_core::{
    AuthStateOptions, AuthorizedIdentity, ConfigProvider, Services, TargetAuthorization,
    ValidatedTicket, authorize_for_target, validate_ticket,
};

use crate::PROTOCOL_NAME;

/// What the credential of one request is keyed on when sessions are correlated.
/// Part of the key so that an approval given for one credential never covers
/// another.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum TransportCredential {
    Password,
    /// A Kerberos ticket: its own key, so an approval given to a password
    /// login never covers a ticket login and the other way round.
    Kerberos,
    Ticket(Uuid),
}

impl TransportCredential {
    /// Stable text form for the cross-node session key.
    pub fn key_segment(&self) -> String {
        match self {
            Self::Password => "password".into(),
            Self::Kerberos => "kerberos".into(),
            Self::Ticket(id) => format!("ticket:{id}"),
        }
    }
}

/// Decodes `Basic base64(...)` into its text, which is still `user:password`
/// with the target possibly embedded in the user. Splitting is left to
/// [`interpret`], because only it knows whether the target is in the path. `None`
/// for any other scheme, malformed input, or an empty user.
pub fn parse_basic(header: &HeaderValue) -> Option<Secret<String>> {
    let value = header.to_str().ok()?;
    let (scheme, encoded) = value.split_once(' ')?;
    if !scheme.eq_ignore_ascii_case("basic") {
        return None;
    }
    let decoded = base64::engine::general_purpose::STANDARD
        .decode(encoded.trim())
        .ok()?;
    let decoded = String::from_utf8(decoded).ok()?;
    match decoded.split_once(':') {
        Some((user, _)) if !user.is_empty() => Some(Secret::new(decoded)),
        _ => None,
    }
}

/// What the client asked for, before anything is checked.
pub enum Presented {
    Password {
        username: String,
        password: Secret<String>,
        target_name: String,
    },
    Ticket {
        secret: Secret<String>,
        /// Target named in the URL, if any; must match the ticket's.
        target_name: Option<String>,
        /// What the same credentials mean as a password login, when the ticket was only read
        /// from the password field: tried when no ticket matches, so that a password that
        /// happens to start with `ticket-` still logs in, and the miss is not counted as a
        /// failed ticket.
        fallback: Option<Box<Self>>,
    },
    /// A client authenticated by a Kerberos ticket; the Warpgate user has
    /// already been resolved from the principal.
    Kerberos {
        username: String,
        principal_key: String,
        /// Always from the URL path: the SPN of a ticket names the host only.
        target_name: String,
    },
}

#[derive(Debug, PartialEq, Eq)]
pub enum SelectionError {
    /// Neither the username nor the path names a target.
    NoTarget,
    /// The credentials do not have the `user:password` shape.
    Malformed,
}

/// Works out the identity and the target from the decoded Basic credentials
/// and the URL path.
///
/// RFC 7617 ends the user at the first colon and lets the password contain
/// more, so the split is:
///
/// - `ticket-<secret>` as the user, or as the password with any user: a ticket. A password
///   that starts with `ticket-` and goes on with a colon is `target:password`, not a ticket; one
///   that does not is a ticket first and a password when no ticket matches.
/// - `user#target:password`: target in the user (Warpgate's other `#` form).
/// - target in the path `/<target>/wsman`: `user:password`.
/// - neither: `user:target:password`, the target ends at the next colon (target
///   names cannot contain one, passwords can).
pub fn interpret(
    decoded: &Secret<String>,
    path_target: Option<&str>,
) -> Result<Presented, SelectionError> {
    let (user, rest) = decoded
        .expose_secret()
        .split_once(':')
        .ok_or(SelectionError::Malformed)?;

    let user_ticket = user.strip_prefix(TICKET_SELECTOR_PREFIX);
    // A colon after the prefix makes it `target:password` of the `user:target:password` form
    // (a ticket secret has none)
    let password_ticket = rest
        .strip_prefix(TICKET_SELECTOR_PREFIX)
        .filter(|secret| !secret.contains(':'));
    if let Some(secret) = user_ticket.or(password_ticket) {
        let fallback = if user_ticket.is_none() {
            interpret_password(user, rest, path_target)
                .ok()
                .map(Box::new)
        } else {
            None
        };
        return Ok(Presented::Ticket {
            secret: Secret::new(secret.to_owned()),
            target_name: path_target.map(str::to_owned),
            fallback,
        });
    }
    interpret_password(user, rest, path_target)
}

/// The password reading of `user` and everything after the first colon.
fn interpret_password(
    user: &str,
    rest: &str,
    path_target: Option<&str>,
) -> Result<Presented, SelectionError> {
    let (selector_user, password, target_name) = if user.contains('#') {
        let AuthSelector::User {
            username,
            target_name,
        } = AuthSelector::from(user)
        else {
            return Err(SelectionError::Malformed);
        };
        match path_target {
            Some(path) if path != target_name => return Err(SelectionError::Malformed),
            _ => (username, rest.to_owned(), target_name),
        }
    } else if let Some(path) = path_target {
        (user.to_owned(), rest.to_owned(), path.to_owned())
    } else {
        let (target, password) = rest.split_once(':').ok_or(SelectionError::NoTarget)?;
        (user.to_owned(), password.to_owned(), target.to_owned())
    };
    if selector_user.is_empty() || target_name.is_empty() {
        return Err(SelectionError::NoTarget);
    }
    Ok(Presented::Password {
        username: selector_user,
        password: Secret::new(password),
        target_name,
    })
}

/// Why a client was not let in. Maps to the HTTP answer; the detail stays in
/// the log.
#[derive(Debug, PartialEq, Eq)]
pub enum Refusal {
    /// Bad or missing credentials, blocked or locked out: 401 with a challenge.
    /// The failure is already in the audit log.
    Unauthorized,
    /// Like `Unauthorized`, but nothing has audited it yet: the reason (never
    /// sent to the client) is for the audit log.
    Rejected(&'static str),
    /// Authenticated, but the target is unknown, not a WinRM target, or not
    /// theirs: 403, the same for all three. The detail is for the audit log.
    Forbidden(Box<TargetRefusal>),
    /// An internal failure: 503. Never a way in.
    Unavailable,
    /// The user already has as many connections as the listener allows (to
    /// this target from this address, or in all): 429.
    TooManyConnections,
    /// An administrator ended this session a moment ago and this login would
    /// start the same one again: 503 (not 401, which clients take for bad
    /// credentials). The reason is for the audit log.
    SessionEnded(Box<TargetRefusal>),
    /// The node is stopping and takes no new session: 503 with the connection
    /// closed, so that the client's retry is routed to another node. Nothing
    /// is claimed or remembered for it.
    ShuttingDown,
}

/// Why a user who authenticated may not have the target they named.
#[derive(Debug, PartialEq, Eq)]
pub struct TargetRefusal {
    pub user_id: UserId,
    pub username: String,
    /// As the client wrote it
    pub target_name: String,
    /// Fixed text. A refusal because the session was just ended names no
    /// reason in the audit log: its event type says it.
    pub reason: &'static str,
}

pub const REASON_UNKNOWN_TARGET: &str = "unknown target";
pub const REASON_NOT_WINRM_TARGET: &str = "not a WinRM target";
pub const REASON_NOT_AUTHORIZED: &str = "user not authorized for the target";
pub const REASON_TICKET_OTHER_TARGET: &str = "ticket is for another target than the URL names";

/// Writes `WinRmTargetRefused1`. `target_name` comes from the client: it is cut
/// and its control characters are escaped, so it cannot forge log lines.
pub fn emit_target_refused(session_id: UserSessionId, client_ip: IpAddr, refusal: &TargetRefusal) {
    WinRmAuditEvent::TargetRefused {
        session_id,
        client_ip: Some(client_ip),
        user_id: refusal.user_id,
        username: refusal.username.clone(),
        target_name: printable(&refusal.target_name),
        reason: refusal.reason.to_owned(),
    }
    .emit();
}

/// Writes `WinRmSessionEndedRefused1`, for a login that an administrator's
/// kill of the same session a moment ago refused. `target_name` is treated like
/// [`emit_target_refused`] does.
pub fn emit_session_ended_refused(
    session_id: UserSessionId,
    client_ip: IpAddr,
    refusal: &TargetRefusal,
) {
    WinRmAuditEvent::SessionEndedRefused {
        session_id,
        client_ip: Some(client_ip),
        user_id: refusal.user_id,
        username: refusal.username.clone(),
        target_name: printable(&refusal.target_name),
    }
    .emit();
}

/// Longest client-supplied name written to the audit log.
const MAX_LOGGED_NAME_CHARS: usize = 128;

/// `text` cut to [`MAX_LOGGED_NAME_CHARS`] characters, control characters escaped.
pub fn printable(text: &str) -> String {
    let mut out = String::new();
    for (count, c) in text.chars().enumerate() {
        if count >= MAX_LOGGED_NAME_CHARS {
            out.push_str("...");
            break;
        }
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// A client that authenticated but is not admitted yet.
#[allow(clippy::large_enum_variant, reason = "one value per login, moved once")]
pub enum Identified {
    Password {
        user_info: AuthStateUserInfo,
        target: Target,
        state: Arc<Mutex<AuthState>>,
    },
    Kerberos {
        user_info: AuthStateUserInfo,
        target: Target,
        state: Arc<Mutex<AuthState>>,
    },
    Ticket {
        ticket: ValidatedTicket,
    },
}

impl Identified {
    pub const fn user_info(&self) -> &AuthStateUserInfo {
        match self {
            Self::Password { user_info, .. } | Self::Kerberos { user_info, .. } => user_info,
            Self::Ticket { ticket } => ticket.user_info(),
        }
    }

    pub fn target(&self) -> &Target {
        match self {
            Self::Password { target, .. } | Self::Kerberos { target, .. } => target,
            Self::Ticket { ticket } => ticket.target(),
        }
    }

    pub const fn credential(&self) -> TransportCredential {
        match self {
            Self::Password { .. } => TransportCredential::Password,
            Self::Kerberos { .. } => TransportCredential::Kerberos,
            Self::Ticket { ticket } => TransportCredential::Ticket(ticket.id()),
        }
    }
}

/// What a joining connection proved at the transport.
pub enum JoinCredential {
    /// A password or a Kerberos principal: the user is checked against the
    /// target's roles again.
    User,
    /// A ticket binds its user to its target directly, so joining needs no
    /// role; it was validated (not expired, user and target usable) for this
    /// connection and spends no use.
    Ticket(ValidatedTicket),
}

/// The identity of one connection, handed to whichever of the opener path and
/// the joiner path runs. At most one of them takes a ticket out.
pub struct IdentifiedOnce(std::sync::Mutex<Option<Identified>>);

impl IdentifiedOnce {
    pub const fn new(identified: Identified) -> Self {
        Self(std::sync::Mutex::new(Some(identified)))
    }

    /// For the opener path.
    pub fn take(&self) -> Option<Identified> {
        self.0.lock().ok()?.take()
    }

    /// For the joiner path: the ticket when this connection presented one,
    /// `User` otherwise. `None` when the opener path has taken the identity.
    pub fn for_join(&self) -> Option<JoinCredential> {
        let mut slot = self.0.lock().ok()?;
        match slot.take()? {
            Identified::Ticket { ticket } => Some(JoinCredential::Ticket(ticket)),
            other => {
                *slot = Some(other);
                Some(JoinCredential::User)
            }
        }
    }
}

/// For joining a session another node admitted: checks again that the user may
/// reach the target, but leaves out the credential policy and the approvals
/// that the opener satisfied, and spends no ticket use. `None` when the user
/// may no longer reach the target.
pub async fn authorize_winrm_join(
    provider: &(impl ConfigProvider + ?Sized),
    credential: JoinCredential,
    user: &AuthStateUserInfo,
    target: Target,
) -> Result<Option<TargetAuthorization<warpgate_common::TargetWinRmOptions>>, WarpgateError> {
    match credential {
        JoinCredential::Ticket(ticket) => ticket.join().narrow().map(Some),
        JoinCredential::User => {
            let identity =
                AuthorizedIdentity::for_authenticated_session(user.clone(), PROTOCOL_NAME);
            authorize_for_target(provider, &identity, target)
                .await?
                .map(TargetAuthorization::narrow)
                .transpose()
        }
    }
}

fn emit_authentication_failed(
    session_id: UserSessionId,
    client_ip: IpAddr,
    username: &str,
    credentials: &str,
    reason: &str,
) {
    AuditEvent::UserAuthenticationFailed {
        session_id,
        client_ip: Some(client_ip),
        username: printable(username),
        credentials: credentials.to_owned(),
        reason: reason.to_owned(),
        user_id: None,
    }
    .emit();
}

const fn is_winrm_target(target: &Target) -> bool {
    matches!(target.options, TargetOptions::WinRm(_))
}

/// Verifies the credentials and applies everything that does not need to run
/// per session: login protection, the password, the policy's factors that WinRM
/// cannot prompt for, and the target lookup and role check. A policy that still
/// needs web approval is left pending in the returned state.
///
/// `session_id` is this connection's own user session, which the auth state is
/// keyed by.
pub async fn identify(
    services: &Services,
    session_id: UserSessionId,
    client_ip: IpAddr,
    presented: Presented,
    joining: bool,
) -> Result<Identified, Refusal> {
    match presented {
        Presented::Ticket {
            secret,
            target_name,
            fallback,
        } => {
            let policy = services
                .post_quantum_policy()
                .await
                .map_err(|error| internal(&error))?;
            let ticket = validate_ticket(
                &services.db,
                &services.login_protection,
                &secret,
                Some(client_ip),
                PROTOCOL_NAME,
                &policy,
            )
            .await
            .map_err(|error| internal_or_refused(&error))?;
            let Some(ticket) = ticket else {
                if let Some(password_login) = fallback {
                    // not a ticket after all: the credentials are a password login, which
                    // counts its own failure
                    return Box::pin(identify(
                        services,
                        session_id,
                        client_ip,
                        *password_login,
                        joining,
                    ))
                    .await;
                }
                services
                    .login_protection
                    .note_failed_login(client_ip, "", PROTOCOL_NAME, "ticket")
                    .await;
                emit_authentication_failed(
                    session_id,
                    client_ip,
                    "",
                    "ticket",
                    "no matching credential",
                );
                return Err(Refusal::Unauthorized);
            };
            if let Some(name) = target_name
                && name != ticket.target().name
            {
                debug!("Ticket presented for a different target than the URL names");
                return Err(Refusal::Forbidden(Box::new(TargetRefusal {
                    user_id: ticket.user_info().id,
                    username: ticket.user_info().username.clone(),
                    target_name: name,
                    reason: REASON_TICKET_OTHER_TARGET,
                })));
            }
            Ok(Identified::Ticket { ticket })
        }
        Presented::Password {
            username,
            password,
            target_name,
        } => {
            // Web approval is the one interactive factor a WinRM client can wait for
            let kinds = [CredentialKind::Password, CredentialKind::WebUserApproval];
            let (user_info, target, state) = identify_login(
                services,
                session_id,
                client_ip,
                &username,
                &target_name,
                AuthCredential::Password(password),
                &kinds,
                "password",
                joining,
            )
            .await?;
            Ok(Identified::Password {
                user_info,
                target,
                state,
            })
        }
        Presented::Kerberos {
            username,
            principal_key,
            target_name,
        } => {
            let kinds = [
                CredentialKind::KerberosPrincipal,
                CredentialKind::WebUserApproval,
            ];
            let (user_info, target, state) = identify_login(
                services,
                session_id,
                client_ip,
                &username,
                &target_name,
                AuthCredential::KerberosPrincipal { principal_key },
                &kinds,
                "kerberos",
                joining,
            )
            .await?;
            Ok(Identified::Kerberos {
                user_info,
                target,
                state,
            })
        }
    }
}

/// The part of a login that is the same whatever proves the identity: the auth
/// state, the credential, the factors WinRM cannot collect, then the target
/// lookup and role check.
#[allow(
    clippy::too_many_arguments,
    reason = "the parts of one login that differ per caller"
)]
async fn identify_login(
    services: &Services,
    session_id: UserSessionId,
    client_ip: IpAddr,
    username: &str,
    target_name: &str,
    credential: AuthCredential,
    kinds: &[CredentialKind],
    label: &str,
    joining: bool,
) -> Result<(AuthStateUserInfo, Target, Arc<Mutex<AuthState>>), Refusal> {
    {
        {
            // A connection that joins an open session relies on its approval
            // and raises none of its own
            let state = services
                .create_auth_state_with(
                    &session_id,
                    username,
                    PROTOCOL_NAME,
                    target_name,
                    kinds,
                    Some(client_ip),
                    Some(label),
                    AuthStateOptions { joining },
                )
                .await;
            let state = match state {
                Ok(state) => state,
                Err(WarpgateError::LoginRefused(cause)) => {
                    debug!(%cause, "Login refused by login protection");
                    return Err(Refusal::Rejected(login_refused_reason(cause)));
                }
                Err(error) => {
                    // Unknown user, no usable policy: indistinguishable from a bad password.
                    // Audited by the caller (cut and escaped, under the per-address cap), not
                    // here: the name is whatever the client wrote.
                    debug!(%error, "Could not start authentication");
                    return Err(Refusal::Rejected(
                        "unknown user or no usable credential policy",
                    ));
                }
            };

            let valid = {
                let mut state = state.lock().await;
                let outcome = submit_credential(
                    &mut state,
                    credential,
                    services.config_provider.as_ref(),
                    &services.login_protection,
                )
                .await;
                match outcome {
                    Ok(outcome) => outcome.is_valid(),
                    Err(WarpgateError::LoginRefused(cause)) => {
                        debug!(%cause, "Login refused by login protection");
                        return Err(Refusal::Rejected(login_refused_reason(cause)));
                    }
                    Err(error) => return Err(internal(&error)),
                }
            };
            if !valid {
                // submit_credential has already counted it and the auth state audited it
                return Err(Refusal::Unauthorized);
            }

            // Anything but web approval still missing (an OTP, say) can never be
            // supplied over WinRM, so fail now rather than wait for nothing.
            let (user_info, verification) = {
                let state = state.lock().await;
                (state.user_info().clone(), state.verify())
            };
            match verification {
                AuthResult::Accepted { .. } => {}
                AuthResult::Need(kinds)
                    if kinds
                        .iter()
                        .all(|kind| *kind == CredentialKind::WebUserApproval) => {}
                AuthResult::Need(_) | AuthResult::Rejected => {
                    warn!(%username, "WinRM login needs a factor that cannot be collected over WinRM");
                    return Err(Refusal::Rejected(
                        "the credential policy needs a factor that cannot be given over WinRM",
                    ));
                }
            }

            // Resolved only after the password is proven, so a wrong password
            // cannot be used to probe which targets exist.
            let target = match services
                .config_provider
                .get_target_by_name(target_name)
                .await
            {
                Ok(Some(target)) if is_winrm_target(&target) => target,
                Ok(found) => {
                    debug!(%target_name, "Unknown or non-WinRM target requested");
                    return Err(Refusal::Forbidden(Box::new(TargetRefusal {
                        user_id: user_info.id,
                        username: user_info.username.clone(),
                        target_name: target_name.to_owned(),
                        reason: if found.is_some() {
                            REASON_NOT_WINRM_TARGET
                        } else {
                            REASON_UNKNOWN_TARGET
                        },
                    })));
                }
                Err(error) => return Err(internal(&error)),
            };
            match services
                .config_provider
                .authorize_target_by_id(user_info.id, target.id)
                .await
            {
                Ok(true) => {}
                Ok(false) => {
                    debug!(%target_name, "User may not access the target");
                    return Err(Refusal::Forbidden(Box::new(TargetRefusal {
                        user_id: user_info.id,
                        username: user_info.username.clone(),
                        target_name: target_name.to_owned(),
                        reason: REASON_NOT_AUTHORIZED,
                    })));
                }
                Err(error) => return Err(internal(&error)),
            }

            Ok((user_info, target, state))
        }
    }
}

/// Why a Basic login in use did not pass its check again.
#[derive(Debug, PartialEq, Eq)]
pub enum RecheckFailure {
    /// The password, the account or the address rules no longer let it in
    Invalid(String),
    /// The check could not be made; the login may well still hold
    Unavailable(String),
    /// Login protection holds the account (or the client address) for now. The request is
    /// refused, but the session does not end: an automatic lock after failed attempts is
    /// something anyone can cause by guessing at the account name, so it must not be able to
    /// cut running sessions.
    Locked(String),
}

/// The part of a re-check that asks whether the account may log in now: an automatic lock
/// only holds the request back ([`RecheckFailure::Locked`]); the address ranges of the
/// account refuse for good ([`RecheckFailure::Invalid`]).
pub async fn vet_for_recheck(
    login_protection: &warpgate_core::login_protection::LoginProtectionService,
    user: &warpgate_common::User,
    remote_ip: IpAddr,
) -> Result<(), RecheckFailure> {
    match login_protection.check_user_locked(&user.username).await {
        Ok(Some(_)) => {
            return Err(RecheckFailure::Locked(
                "the account is locked by login protection".to_owned(),
            ));
        }
        Ok(None) => {}
        Err(error) => {
            warn!(%error, "Could not vet the user of a login again");
            return Err(RecheckFailure::Unavailable(
                "the user could not be vetted again".to_owned(),
            ));
        }
    }
    warpgate_core::check_ip_allowed(
        user.allowed_ip_ranges.as_ref(),
        Some(remote_ip),
        &user.username,
    )
    .map_err(|_| RecheckFailure::Invalid("the user is not allowed from this address".to_owned()))
}

/// Whether a Basic login that is already in use is still valid: the user exists, the presented
/// password still matches one of the user's, and the user is not locked or kept out by the
/// allowed address ranges. Nothing is counted against the login protection and no auth state is
/// made: this is the check of a connection that has passed the login once.
///
/// A check that could not be made (the database does not answer, the hash task failed) is not a
/// credential that no longer holds: it is [`RecheckFailure::Unavailable`].
pub async fn check_basic_login<P>(
    db: &sea_orm::DatabaseConnection,
    config_provider: &Arc<P>,
    login_protection: &warpgate_core::login_protection::LoginProtectionService,
    remote_ip: IpAddr,
    user_id: UserId,
    password: Secret<String>,
) -> Result<(), RecheckFailure>
where
    P: ConfigProvider + Send + Sync + 'static,
{
    use sea_orm::EntityTrait as _;

    let user = warpgate_db_entities::User::Entity::find_by_id(user_id)
        .one(db)
        .await
        .map_err(|error| {
            warn!(%error, "Could not look the user of a login up again");
            RecheckFailure::Unavailable("the user could not be looked up again".to_owned())
        })?
        .ok_or_else(|| RecheckFailure::Invalid("the user no longer exists".to_owned()))?;
    let user = warpgate_common::User::try_from(user).map_err(|error| {
        warn!(%error, "Could not read the user of a login again");
        RecheckFailure::Unavailable("the user could not be looked up again".to_owned())
    })?;
    // The hash is slow on purpose: it runs on a thread of its own so that the runtime's
    // workers keep serving other requests.
    let provider = Arc::clone(config_provider);
    // The check is made for the account the login is attributed to, under its name now: a name
    // the header carries that has been taken over by another account (after a rename) must not
    // vouch for this one.
    let name = user.username.clone();
    let handle = tokio::runtime::Handle::current();
    let matched = tokio::task::spawn_blocking(move || {
        handle.block_on(async move {
            provider
                .validate_credential(&name, &AuthCredential::Password(password))
                .await
        })
    })
    .await
    .map_err(|error| {
        warn!(%error, "The password check of a login did not finish");
        RecheckFailure::Unavailable("the password could not be checked again".to_owned())
    })?
    .map_err(|error| {
        warn!(%error, "Could not check the password of a login again");
        RecheckFailure::Unavailable("the password could not be checked again".to_owned())
    })?;
    if matched.is_none() {
        return Err(RecheckFailure::Invalid(
            "the password no longer matches".to_owned(),
        ));
    }
    vet_for_recheck(login_protection, &user, remote_ip).await
}

/// Whether a login by ticket that is already in use still holds: the ticket exists, has not
/// expired, its user is the one the connection is attributed to and is not locked or kept out by
/// the allowed address ranges. Nothing is counted and no use is spent.
pub async fn check_ticket_login(
    db: &sea_orm::DatabaseConnection,
    login_protection: &warpgate_core::login_protection::LoginProtectionService,
    policy: &warpgate_common::PostQuantumPolicy,
    remote_ip: IpAddr,
    user_id: UserId,
    secret: &Secret<String>,
) -> Result<(), RecheckFailure> {
    match validate_ticket(
        db,
        login_protection,
        secret,
        Some(remote_ip),
        PROTOCOL_NAME,
        policy,
    )
    .await
    {
        Ok(Some(ticket)) if ticket.user_info().id == user_id => Ok(()),
        Ok(_) => {
            // a locked account is answered like a bad ticket: tell the two apart here, so that
            // an automatic lock does not read as a ticket that has gone
            use sea_orm::EntityTrait as _;
            let name = match warpgate_db_entities::User::Entity::find_by_id(user_id)
                .one(db)
                .await
            {
                Ok(Some(user)) => user.username,
                Ok(None) => {
                    return Err(RecheckFailure::Invalid(
                        "the ticket is no longer valid".to_owned(),
                    ));
                }
                Err(error) => {
                    warn!(%error, "Could not look the user of a ticket in use up again");
                    return Err(RecheckFailure::Unavailable(
                        "the ticket could not be checked again".to_owned(),
                    ));
                }
            };
            match login_protection.check_user_locked(&name).await {
                Ok(Some(_)) => Err(RecheckFailure::Locked(
                    "the account is locked by login protection".to_owned(),
                )),
                Ok(None) => Err(RecheckFailure::Invalid(
                    "the ticket is no longer valid".to_owned(),
                )),
                Err(error) => {
                    warn!(%error, "Could not check the lock of the user of a ticket again");
                    Err(RecheckFailure::Unavailable(
                        "the ticket could not be checked again".to_owned(),
                    ))
                }
            }
        }
        // login protection holding the account or the address is a pause, not an ending
        Err(WarpgateError::LoginRefused(cause)) => Err(RecheckFailure::Locked(
            login_refused_reason(cause).to_owned(),
        )),
        Err(error) => {
            warn!(%error, "Could not check a ticket in use again");
            Err(RecheckFailure::Unavailable(
                "the ticket could not be checked again".to_owned(),
            ))
        }
    }
}

const fn login_refused_reason(cause: warpgate_common::LoginRefusal) -> &'static str {
    match cause {
        warpgate_common::LoginRefusal::IpBlocked => {
            "login refused: the client address is blocked by login protection"
        }
        warpgate_common::LoginRefusal::UserLocked => {
            "login refused: the account is locked by login protection"
        }
    }
}

/// A ticket check that failed because login protection refused it is a
/// refused login, not a service fault.
fn internal_or_refused(error: &WarpgateError) -> Refusal {
    match error {
        WarpgateError::LoginRefused(cause) => Refusal::Rejected(login_refused_reason(*cause)),
        other => internal(other),
    }
}

fn internal(error: &dyn std::fmt::Display) -> Refusal {
    warn!(%error, "WinRM authentication failed internally");
    Refusal::Unavailable
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]
mod tests {
    use super::*;

    fn basic(text: &str) -> HeaderValue {
        let encoded = base64::engine::general_purpose::STANDARD.encode(text);
        HeaderValue::from_str(&format!("Basic {encoded}")).unwrap()
    }

    fn interpreted(text: &str, path: Option<&str>) -> Result<Presented, SelectionError> {
        interpret(&parse_basic(&basic(text)).unwrap(), path)
    }

    fn password(presented: Result<Presented, SelectionError>) -> (String, String, String) {
        match presented {
            Ok(Presented::Password {
                username,
                password,
                target_name,
            }) => (username, password.expose_secret().clone(), target_name),
            _ => panic!("expected a password login"),
        }
    }

    #[test]
    fn rejects_other_schemes_and_garbage() {
        assert!(parse_basic(&HeaderValue::from_static("Bearer abc")).is_none());
        assert!(parse_basic(&HeaderValue::from_static("Basic !!!")).is_none());
        assert!(parse_basic(&HeaderValue::from_static("Basic")).is_none());
        assert!(parse_basic(&basic("nocolon")).is_none());
        assert!(parse_basic(&basic(":pw")).is_none());
    }

    #[test]
    fn scheme_is_case_insensitive() {
        let value = HeaderValue::from_str(&format!(
            "basic {}",
            base64::engine::general_purpose::STANDARD.encode("a:b")
        ))
        .unwrap();
        assert!(parse_basic(&value).is_some());
    }

    #[test]
    fn user_target_password_keeps_colons_in_the_password() {
        assert_eq!(
            password(interpreted("alice:web-01:pa:ss", None)),
            ("alice".into(), "pa:ss".into(), "web-01".into())
        );
    }

    #[test]
    fn hash_form_puts_the_target_in_the_user() {
        assert_eq!(
            password(interpreted("alice#web-01:pa:ss", None)),
            ("alice".into(), "pa:ss".into(), "web-01".into())
        );
        assert_eq!(
            password(interpreted("alice#web-01:pw", Some("web-01"))),
            ("alice".into(), "pw".into(), "web-01".into())
        );
        assert!(interpreted("alice#web-01:pw", Some("other")).is_err());
    }

    #[test]
    fn path_target_leaves_the_password_alone() {
        assert_eq!(
            password(interpreted("alice:web-01:pw", Some("web-01"))),
            ("alice".into(), "web-01:pw".into(), "web-01".into())
        );
        assert_eq!(
            password(interpreted("alice:pa:ss", Some("db"))),
            ("alice".into(), "pa:ss".into(), "db".into())
        );
    }

    #[test]
    fn no_target_anywhere_is_an_error() {
        assert_eq!(
            interpreted("alice:pw", None).err(),
            Some(SelectionError::NoTarget)
        );
        assert_eq!(
            interpreted("alice::pw", None).err(),
            Some(SelectionError::NoTarget)
        );
    }

    #[test]
    fn logged_names_are_cut_and_cannot_carry_line_breaks() {
        assert_eq!(printable("web-01"), "web-01");
        assert_eq!(
            printable("a\nINFO forged\r\x1b[31m"),
            "a\\nINFO forged\\r\\u{1b}[31m"
        );
        let long = "x".repeat(1000);
        let cut = printable(&long);
        assert!(cut.chars().count() <= MAX_LOGGED_NAME_CHARS + 3);
        assert!(cut.ends_with("..."));
    }

    #[test]
    fn target_and_password_that_start_with_ticket_are_not_tickets() {
        // `target:password` of the `user:target:password` form
        match interpreted("alice:ticket-prod:pw", None) {
            Ok(Presented::Password {
                username,
                password,
                target_name,
            }) => {
                assert_eq!(username, "alice");
                assert_eq!(target_name, "ticket-prod");
                assert_eq!(password.expose_secret(), "pw");
            }
            _ => panic!("expected a password login"),
        }
        // a password that starts with the prefix: a ticket first, then the password login
        match interpreted("alice:ticket-abc", Some("web-01")) {
            Ok(Presented::Ticket {
                secret, fallback, ..
            }) => {
                assert_eq!(secret.expose_secret(), "abc");
                match fallback.as_deref() {
                    Some(Presented::Password {
                        username,
                        password,
                        target_name,
                    }) => {
                        assert_eq!(username, "alice");
                        assert_eq!(target_name, "web-01");
                        assert_eq!(password.expose_secret(), "ticket-abc");
                    }
                    _ => panic!("expected the password reading as the fallback"),
                }
            }
            _ => panic!("expected a ticket"),
        }
        // the prefix in the user field is only ever a ticket
        assert!(matches!(
            interpreted("ticket-abc:x", Some("web-01")),
            Ok(Presented::Ticket { fallback: None, .. })
        ));
    }

    #[test]
    fn tickets_as_user_or_password() {
        for text in ["ticket-s3cret:whatever", "anyone:ticket-s3cret"] {
            match interpreted(text, Some("web-01")) {
                Ok(Presented::Ticket {
                    secret,
                    target_name,
                    ..
                }) => {
                    assert_eq!(secret.expose_secret(), "s3cret");
                    assert_eq!(target_name.as_deref(), Some("web-01"));
                }
                _ => panic!("expected a ticket for {text}"),
            }
        }
    }
}

#[cfg(test)]
mod join_tests {
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, Set};
    use warpgate_common::helpers::hash::hash_secret;
    use warpgate_common::{PostQuantumPolicy, Protocol, TargetWinRmOptions};
    use warpgate_core::login_protection::LoginProtectionService;
    use warpgate_core::{CachedParameter, DatabaseConfigProvider};
    use warpgate_db_entities as e;

    use super::*;

    struct Fixture {
        db: DatabaseConnection,
        provider: Arc<DatabaseConfigProvider>,
        login_protection: LoginProtectionService,
        user: AuthStateUserInfo,
        target: Target,
    }

    /// One user without any role, one WinRM target and one ticket for it.
    async fn fixture(role_access: bool) -> Fixture {
        use warpgate_db_entities::Parameters::{
            ConfigMigrationValues, set_config_migration_values,
        };
        set_config_migration_values(ConfigMigrationValues::default());
        let db = Database::connect("sqlite::memory:").await.unwrap();
        warpgate_db_migrations::migrate_database(&db).await.unwrap();
        let login_protection = LoginProtectionService::new(db.clone()).await.unwrap();

        let options = TargetOptions::WinRm(
            serde_json::from_value::<TargetWinRmOptions>(serde_json::json!({
                "host": "box",
                "auth": {"kind": "basic", "password": "secret"},
            }))
            .unwrap(),
        );
        let user_id = UserId(Uuid::new_v4());
        e::User::ActiveModel {
            id: Set(user_id),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        let target_id = warpgate_common::TargetId(Uuid::new_v4());
        e::Target::ActiveModel {
            id: Set(target_id),
            name: Set("box".into()),
            description: Set(String::new()),
            kind: Set(e::Target::TargetKind::WinRm),
            options: Set(serde_json::to_value(&options).unwrap()),
            rate_limit_bytes_per_second: Set(None),
            group_id: Set(None),
            ticket_max_duration_seconds: Set(None),
            ticket_requests_disabled: Set(false),
            ticket_require_approval: Set(false),
            ticket_max_uses: Set(None),
            require_approval: Set(false),
            ..Default::default()
        }
        .insert(&db)
        .await
        .unwrap();
        if role_access {
            let role = e::Role::ActiveModel {
                id: Set(warpgate_common::RoleId(Uuid::new_v4())),
                name: Set("ops".into()),
                description: Set(String::new()),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            e::UserRoleAssignment::ActiveModel {
                user_id: Set(user_id),
                role_id: Set(role.id),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
            e::TargetRoleAssignment::ActiveModel {
                target_id: Set(target_id),
                role_id: Set(role.id),
                ..Default::default()
            }
            .insert(&db)
            .await
            .unwrap();
        }
        e::Ticket::ActiveModel {
            id: Set(Uuid::new_v4()),
            secret_hash: Set(hash_secret("t1cket")),
            user_id: Set(user_id),
            description: Set(String::new()),
            target_id: Set(target_id),
            // used up: only a join can still use it
            uses_left: Set(Some(0)),
            origin: Set(e::Ticket::TicketOrigin::AdminIssued),
            expiry: Set(None),
            created: Set(time::OffsetDateTime::now_utc()),
        }
        .insert(&db)
        .await
        .unwrap();

        let provider = DatabaseConfigProvider::new(
            &db,
            Arc::new(CachedParameter::new(db.clone(), |_| {
                Box::pin(async { Ok(PostQuantumPolicy::default()) })
            })),
        );
        let target = provider.get_target_by_name("box").await.unwrap().unwrap();
        Fixture {
            db,
            provider: Arc::new(provider),
            login_protection,
            user: AuthStateUserInfo {
                id: user_id,
                username: "alice".into(),
            },
            target,
        }
    }

    async fn ticket(fixture: &Fixture, secret: &str) -> Option<ValidatedTicket> {
        validate_ticket(
            &fixture.db,
            &fixture.login_protection,
            &Secret::new(secret.to_owned()),
            None,
            Protocol::WinRm,
            &PostQuantumPolicy::default(),
        )
        .await
        .unwrap()
    }

    #[tokio::test]
    async fn a_ticket_joins_without_a_role_and_without_a_use() {
        let fixture = fixture(false).await;
        let validated = ticket(&fixture, "t1cket").await.expect("validates");
        let id = validated.id();
        let joined = authorize_winrm_join(
            &*fixture.provider,
            JoinCredential::Ticket(validated),
            &fixture.user,
            fixture.target.clone(),
        )
        .await
        .unwrap()
        .expect("joins");
        assert_eq!(joined.target().id, fixture.target.id);
        assert_eq!(joined.user_info().id, fixture.user.id);
        // the used-up ticket stays at zero and cannot open a new session
        let again = ticket(&fixture, "t1cket").await.unwrap();
        assert_eq!(again.id(), id);
        assert!(again.spend(&fixture.db).await.unwrap().is_none());
    }

    #[tokio::test]
    async fn a_user_without_role_access_does_not_join() {
        let fixture = fixture(false).await;
        let joined = authorize_winrm_join(
            &*fixture.provider,
            JoinCredential::User,
            &fixture.user,
            fixture.target.clone(),
        )
        .await
        .unwrap();
        assert!(joined.is_none());
    }

    #[tokio::test]
    async fn a_user_with_role_access_joins() {
        let fixture = fixture(true).await;
        let joined = authorize_winrm_join(
            &*fixture.provider,
            JoinCredential::User,
            &fixture.user,
            fixture.target.clone(),
        )
        .await
        .unwrap();
        assert!(joined.is_some_and(|joined| joined.target().id == fixture.target.id));
    }

    #[tokio::test]
    async fn a_deleted_ticket_does_not_validate_so_it_cannot_join() {
        let fixture = fixture(false).await;
        assert!(ticket(&fixture, "other").await.is_none());
    }

    async fn recheck(fixture: &Fixture, password: &str, ip: &str) -> Result<(), RecheckFailure> {
        check_basic_login(
            &fixture.db,
            &fixture.provider,
            &fixture.login_protection,
            ip.parse().unwrap(),
            fixture.user.id,
            Secret::new(password.to_owned()),
        )
        .await
    }

    /// A Basic login stays in force only as long as the password, the account and the address
    /// rules that let it in.
    #[tokio::test]
    async fn a_basic_login_in_use_is_checked_again() {
        use sea_orm::{EntityTrait, IntoActiveModel};

        let fixture = fixture(false).await;
        let credential = e::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(fixture.user.id),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password("pw")),
        }
        .insert(&fixture.db)
        .await
        .unwrap();
        assert_eq!(recheck(&fixture, "pw", "192.0.2.1").await, Ok(()));
        assert!(recheck(&fixture, "other", "192.0.2.1").await.is_err());

        // the address ranges are narrowed
        let mut user = e::User::Entity::find_by_id(fixture.user.id)
            .one(&fixture.db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        user.allowed_ip_ranges = Set(serde_json::json!(["10.0.0.0/8"]));
        user.update(&fixture.db).await.unwrap();
        assert!(recheck(&fixture, "pw", "192.0.2.1").await.is_err());
        assert_eq!(recheck(&fixture, "pw", "10.1.2.3").await, Ok(()));

        // the password is changed
        let mut changed = credential.into_active_model();
        changed.argon_hash = Set(warpgate_common::helpers::hash::hash_password("new"));
        changed.update(&fixture.db).await.unwrap();
        assert!(recheck(&fixture, "pw", "10.1.2.3").await.is_err());
        assert_eq!(recheck(&fixture, "new", "10.1.2.3").await, Ok(()));

        // the user is gone
        e::Ticket::Entity::delete_many()
            .exec(&fixture.db)
            .await
            .unwrap();
        e::PasswordCredential::Entity::delete_many()
            .exec(&fixture.db)
            .await
            .unwrap();
        e::User::Entity::delete_by_id(fixture.user.id)
            .exec(&fixture.db)
            .await
            .unwrap();
        assert!(recheck(&fixture, "new", "10.1.2.3").await.is_err());
    }

    /// The password of the header is checked for the account of the connection, not for whoever
    /// bears that name now.
    #[tokio::test]
    async fn a_basic_recheck_is_for_the_account_of_the_login_not_its_old_name() {
        use sea_orm::{EntityTrait, IntoActiveModel};

        let fixture = fixture(false).await;
        let credential = e::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(fixture.user.id),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password("pw")),
        }
        .insert(&fixture.db)
        .await
        .unwrap();
        assert_eq!(recheck(&fixture, "pw", "192.0.2.1").await, Ok(()));

        // the account is renamed and another one takes the name, with the old password
        let mut renamed = e::User::Entity::find_by_id(fixture.user.id)
            .one(&fixture.db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        renamed.username = Set("alice-renamed".into());
        renamed.update(&fixture.db).await.unwrap();
        let other = UserId(Uuid::new_v4());
        e::User::ActiveModel {
            id: Set(other),
            username: Set("alice".into()),
            description: Set(String::new()),
            credential_policy: Set(serde_json::json!({})),
            rate_limit_bytes_per_second: Set(None),
            ldap_server_id: Set(None),
            ldap_object_uuid: Set(None),
            allowed_ip_ranges: Set(serde_json::Value::Null),
            ..Default::default()
        }
        .insert(&fixture.db)
        .await
        .unwrap();
        e::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(other),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password("pw")),
        }
        .insert(&fixture.db)
        .await
        .unwrap();
        // the first account's own password still holds under its new name
        assert_eq!(recheck(&fixture, "pw", "192.0.2.1").await, Ok(()));
        // and once it is changed, the other account's password does not carry the old login
        let mut changed = credential.into_active_model();
        changed.argon_hash = Set(warpgate_common::helpers::hash::hash_password("new"));
        changed.update(&fixture.db).await.unwrap();
        assert!(matches!(
            recheck(&fixture, "pw", "192.0.2.1").await,
            Err(RecheckFailure::Invalid(_))
        ));
    }

    #[tokio::test]
    async fn a_ticket_login_in_use_is_checked_again() {
        use sea_orm::{EntityTrait, IntoActiveModel};

        let fixture = fixture(false).await;
        let check = |ip: &str, secret: &str, user: UserId| {
            let (ip, secret) = (
                ip.parse::<IpAddr>().unwrap(),
                Secret::new(secret.to_owned()),
            );
            let fixture = &fixture;
            async move {
                check_ticket_login(
                    &fixture.db,
                    &fixture.login_protection,
                    &warpgate_common::PostQuantumPolicy::default(),
                    ip,
                    user,
                    &secret,
                )
                .await
            }
        };
        assert_eq!(check("192.0.2.1", "t1cket", fixture.user.id).await, Ok(()));
        // another user's connection is not vouched for by this ticket
        assert!(
            check("192.0.2.1", "t1cket", UserId(Uuid::new_v4()))
                .await
                .is_err()
        );
        // an unknown or deleted ticket
        assert!(check("192.0.2.1", "gone", fixture.user.id).await.is_err());
        // the address ranges are narrowed
        let mut user = e::User::Entity::find_by_id(fixture.user.id)
            .one(&fixture.db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        user.allowed_ip_ranges = Set(serde_json::json!(["10.0.0.0/8"]));
        user.update(&fixture.db).await.unwrap();
        assert!(check("192.0.2.1", "t1cket", fixture.user.id).await.is_err());
        assert_eq!(check("10.1.2.3", "t1cket", fixture.user.id).await, Ok(()));
        // the ticket is deleted
        e::Ticket::Entity::delete_many()
            .exec(&fixture.db)
            .await
            .unwrap();
        assert!(check("10.1.2.3", "t1cket", fixture.user.id).await.is_err());
    }

    /// Each way a login in use can stop being allowed is a definite refusal (which ends the
    /// session); a database that does not answer is not (it ends nothing).
    #[tokio::test]
    async fn every_recheck_failure_is_definite_except_a_database_that_does_not_answer() {
        use sea_orm::{EntityTrait, IntoActiveModel};

        fn invalid<T: std::fmt::Debug>(result: Result<(), T>) {
            assert!(
                matches!(
                    format!("{result:?}").as_str(),
                    text if text.starts_with("Err(Invalid(")
                ),
                "{result:?}"
            );
        }
        let fixture = fixture(false).await;
        let credential = e::PasswordCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(fixture.user.id),
            argon_hash: Set(warpgate_common::helpers::hash::hash_password("pw")),
        }
        .insert(&fixture.db)
        .await
        .unwrap();
        let ticket_check = |ip: &str| {
            let ip = ip.parse::<IpAddr>().unwrap();
            let fixture = &fixture;
            async move {
                check_ticket_login(
                    &fixture.db,
                    &fixture.login_protection,
                    &warpgate_common::PostQuantumPolicy::default(),
                    ip,
                    fixture.user.id,
                    &Secret::new("t1cket".to_owned()),
                )
                .await
            }
        };
        // the user is locked by login protection
        for n in 0..50 {
            fixture
                .login_protection
                .note_failed_login(
                    format!("198.51.100.{n}").parse().unwrap(),
                    "alice",
                    PROTOCOL_NAME,
                    "password",
                )
                .await;
        }
        let locked = fixture
            .login_protection
            .check_user_locked("alice")
            .await
            .unwrap()
            .is_some();
        assert!(locked, "fifty failed attempts lock the account");
        // an automatic lock holds the request back, it does not revoke the login
        assert!(matches!(
            recheck(&fixture, "pw", "192.0.2.1").await,
            Err(RecheckFailure::Locked(_))
        ));
        assert!(matches!(
            ticket_check("192.0.2.1").await,
            Err(RecheckFailure::Locked(_))
        ));
        fixture.login_protection.unlock_user("alice").await.unwrap();

        // the password is changed
        let mut changed = credential.into_active_model();
        changed.argon_hash = Set(warpgate_common::helpers::hash::hash_password("new"));
        changed.update(&fixture.db).await.unwrap();
        invalid(recheck(&fixture, "pw", "192.0.2.1").await);

        // the ticket expired
        let mut expired = e::Ticket::Entity::find()
            .one(&fixture.db)
            .await
            .unwrap()
            .unwrap()
            .into_active_model();
        expired.expiry = Set(Some(
            time::OffsetDateTime::now_utc() - time::Duration::minutes(1),
        ));
        expired.update(&fixture.db).await.unwrap();
        invalid(ticket_check("192.0.2.1").await);

        // the database goes away: not a refusal
        fixture.db.clone().close().await.unwrap();
        assert!(matches!(
            recheck(&fixture, "new", "192.0.2.1").await,
            Err(RecheckFailure::Unavailable(_))
        ));
        assert!(matches!(
            ticket_check("192.0.2.1").await,
            Err(RecheckFailure::Unavailable(_))
        ));
    }

    #[tokio::test]
    async fn the_identity_goes_to_one_of_the_two_paths() {
        let fixture = fixture(false).await;
        let validated = ticket(&fixture, "t1cket").await.unwrap();
        let once = IdentifiedOnce::new(Identified::Ticket { ticket: validated });
        assert!(matches!(once.for_join(), Some(JoinCredential::Ticket(_))));
        // taken by the joiner: the opener path finds nothing, nor does a second join
        assert!(once.take().is_none());
        assert!(once.for_join().is_none());

        let validated = ticket(&fixture, "t1cket").await.unwrap();
        let once = IdentifiedOnce::new(Identified::Ticket { ticket: validated });
        assert!(matches!(once.take(), Some(Identified::Ticket { .. })));
        assert!(once.for_join().is_none());
    }
}
