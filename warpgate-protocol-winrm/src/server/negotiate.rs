//! Kerberos logins on a connection: the Negotiate legs, further logins and
//! the periodic check that a login is still valid.

use std::sync::Arc;
use std::time::{Duration, Instant};

use anyhow::Result;
use http::header::{CONNECTION, CONTENT_LENGTH, WWW_AUTHENTICATE};
use http::{Response, StatusCode};
use sea_orm::EntityTrait;
use tracing::{debug, warn};
use warpgate_winrm_gss::{AcceptorContext, AuthorizationHeader, GssError, www_authenticate};

use super::auth::{Presented, RecheckFailure};
use super::connection::{ConnectionState, Credentials, GssConnection, Phase};
use super::response::{
    FinishResponse, KERBEROS_FAILED, KERBEROS_NEEDS_TARGET_PATH, KERBEROS_NOT_BOUND,
    KERBEROS_NOT_BOUND_RETRY, KERBEROS_NOT_CONFIGURED, KERBEROS_REPLAY, KERBEROS_SID_MISMATCH,
    KERBEROS_TOO_MANY, KERBEROS_UNKNOWN_PRINCIPAL, NTLM_REFUSED, ResponseBody, empty_body, plain,
    plain_close, plain_status, refusal_response_for, respond,
};
use super::route::WsManRoute;
use super::{kerberos, limits};

/// Why the client offered only NTLM, for the audit log (the client is told in
/// [`NTLM_REFUSED`]).
const NTLM_ONLY_REASON: &str = "the client offered only NTLM, so it had no Kerberos ticket for this host: it connected by IP address or by a name with no HTTP/ SPN, or it is not in the domain";

/// The cause of a failed Kerberos login, for the audit log and the process
/// log. Built from the error text, which names principals and key versions but
/// never keys or tickets.
fn login_failure_reason(error: &GssError) -> String {
    match error {
        GssError::Replay => "the authenticator was already used (replay)".to_owned(),
        GssError::MalformedToken | GssError::InvalidBase64 | GssError::UnsupportedScheme => {
            format!("the Kerberos token was not understood: {error}")
        }
        GssError::Ticket(_) | GssError::ClockSkew { .. } | GssError::ChannelBinding(_) => {
            error.to_string()
        }
        _ => format!("the Kerberos token was not accepted: {error}"),
    }
}

/// How long a Kerberos login on a connection is trusted without looking the
/// user and the credential up again. A client that never logs in again on a
/// connection (Windows does so only now and then) is held to the same rules as
/// one that does: a deleted credential, a locked user or a changed binding
/// stops the next request after at most this long.
pub(super) const REVALIDATE_EVERY: Duration = Duration::from_secs(5);

pub(super) fn token_id(header: &str) -> [u8; 8] {
    use sha2::Digest as _;
    let digest = sha2::Sha256::digest(header.as_bytes());
    let mut id = [0u8; 8];
    for (to, from) in id.iter_mut().zip(digest.iter()) {
        *to = *from;
    }
    id
}

impl ConnectionState {
    /// Whether a Kerberos login on this connection is tied to it. Always
    /// fine on the plain listener (nothing to tie it to; the message sealing
    /// keys protect it there).
    async fn verify_channel_binding(&self, ctx: &AcceptorContext) -> Result<(), GssError> {
        if !self.tls {
            return Ok(());
        }
        let (mode, http_listener) = {
            let config = self.services.config.lock().await;
            (
                config.store.winrm.kerberos.tls_channel_binding,
                config.store.winrm.http_listen.is_some(),
            )
        };
        let required = mode.required(http_listener);
        match &self.tls_binding {
            Some(data) => ctx.verify_channel_binding(data, required),
            None if required => Err(GssError::ChannelBinding(
                "this listener's certificate has no channel binding",
            )),
            None => Ok(()),
        }
    }

    /// A further login on a connection that has one. It must be the same
    /// principal; the new context replaces the old one (the client seals with
    /// it from now on). `None` when the header is the one the connection
    /// logged in with or carries no token.
    pub(super) async fn reauthenticate(
        &self,
        gss: &Arc<std::sync::Mutex<GssConnection>>,
        header: &str,
        user_id: warpgate_common::UserId,
    ) -> Result<Option<String>, Response<ResponseBody>> {
        let id = token_id(header);
        let Ok(parsed) = AuthorizationHeader::parse(header) else {
            return Ok(None);
        };
        if parsed.token.is_empty() || gss.lock().is_ok_and(|gss| gss.login_id == id) {
            return Ok(None);
        }
        let refuse = |text: &'static str| plain_close(StatusCode::FORBIDDEN, text);
        if self
            .login_guard
            .check(self.remote_address.ip(), &limits::Limits::default())
            == limits::Verdict::Limited
        {
            return Err(plain_close(
                StatusCode::TOO_MANY_REQUESTS,
                KERBEROS_TOO_MANY,
            ));
        }
        let Some(acceptor) = self.kerberos.acceptor() else {
            return Err(refuse(KERBEROS_NOT_CONFIGURED));
        };
        let Ok(mut ctx) = acceptor.new_context_for_token(parsed.scheme, &parsed.token) else {
            return Err(refuse(KERBEROS_FAILED));
        };
        ctx.set_source(limits::login_source(self.remote_address.ip()).to_string());
        let (token, principal) = match ctx.accept(&parsed.token) {
            Ok(warpgate_winrm_gss::AcceptOutcome::Complete { token, principal }) => {
                (token, principal)
            }
            Ok(warpgate_winrm_gss::AcceptOutcome::Continue { .. }) => {
                return Err(refuse(KERBEROS_FAILED));
            }
            Err(error) => {
                debug!(%error, "A further Kerberos login on a connection failed");
                self.audit_login_failure(
                    self.remote_address.ip(),
                    "",
                    &login_failure_reason(&error),
                )
                .await;
                let text = if matches!(error, GssError::Replay) {
                    KERBEROS_REPLAY
                } else {
                    KERBEROS_FAILED
                };
                return Err(plain_close(StatusCode::UNAUTHORIZED, text));
            }
        };
        if let Err(error) = self.verify_channel_binding(&ctx).await {
            warn!(%error, "A further Kerberos login on a connection is not bound to it");
            self.audit_login_failure(
                self.remote_address.ip(),
                "",
                "the Kerberos login is not bound to this TLS connection",
            )
            .await;
            return Err(refuse(KERBEROS_NOT_BOUND));
        }
        let config = self
            .services
            .config
            .lock()
            .await
            .store
            .winrm
            .kerberos
            .clone();
        if !kerberos::is_plain_principal(&principal) {
            return Err(self
                .refuse_unplain_principal(self.remote_address.ip(), &principal)
                .await);
        }
        let canonical = kerberos::canonical_principal(&principal, &config);
        self.note_case_fold(self.remote_address.ip(), &principal, &acceptor.realms());
        let key = warpgate_db_entities::KerberosCredential::ticket_principal_key(&canonical);
        {
            let Ok(gss) = gss.lock() else {
                return Err(refuse(KERBEROS_FAILED));
            };
            if gss.principal_key != key {
                warn!("A client logged in as another principal on a connection that is in use");
                return Err(refuse(KERBEROS_UNKNOWN_PRINCIPAL));
            }
        }
        // The login proves the ticket, not that the user may still log in with it: whatever
        // changed since the first login (credential deleted or moved to another user, account
        // locked, address no longer allowed) applies now, not when the connection ends.
        match self
            .revalidate_login(user_id, &key, &principal.pac, config.require_pac)
            .await
        {
            Ok(()) => {}
            Err(RecheckFailure::Unavailable(reason)) => {
                warn!(%reason, "A further Kerberos login on a connection could not be checked");
                return Err(super::login::unavailable_retry());
            }
            Err(RecheckFailure::Invalid(reason)) => {
                warn!(
                    %reason,
                    "A further Kerberos login on a connection is no longer valid"
                );
                self.audit_login_failure(self.remote_address.ip(), &canonical, &reason)
                    .await;
                return Err(refuse(KERBEROS_UNKNOWN_PRINCIPAL));
            }
        }
        let Ok(mut gss) = gss.lock() else {
            return Err(refuse(KERBEROS_FAILED));
        };
        let scheme = parsed.scheme;
        *gss = GssConnection {
            ctx,
            scheme,
            principal_key: key,
            login_id: id,
            pac: principal.pac.clone(),
            principal: canonical.clone(),
            validated: Instant::now(),
        };
        Ok(Some(www_authenticate(scheme, &token)))
    }

    /// The login of a Kerberos connection is looked up again (user, credential,
    /// binding, lockout, address) when it was last looked up more than
    /// [`REVALIDATE_EVERY`] ago, whether or not the client logs in again.
    pub(super) async fn revalidate_connection(
        &self,
        gss: &Arc<std::sync::Mutex<GssConnection>>,
        user_id: warpgate_common::UserId,
        session: &super::login::SessionRef,
    ) -> Result<(), Response<ResponseBody>> {
        let (key, pac, principal) = {
            let Ok(gss) = gss.lock() else {
                return Err(plain_close(StatusCode::FORBIDDEN, KERBEROS_FAILED));
            };
            if gss.validated.elapsed() < REVALIDATE_EVERY {
                return Ok(());
            }
            if let Some(refused) = self.recheck_pause() {
                return Err(refused);
            }
            (
                gss.principal_key.clone(),
                gss.pac.clone(),
                gss.principal.clone(),
            )
        };
        let require_pac = self
            .services
            .config
            .lock()
            .await
            .store
            .winrm
            .kerberos
            .require_pac;
        let outcome = tokio::time::timeout(
            super::login::RECHECK_TIMEOUT,
            self.revalidate_login(user_id, &key, &pac, require_pac),
        )
        .await
        .ok();
        let timed_out = outcome.is_none();
        match super::login::verdict_of(outcome) {
            super::login::Recheck::Valid => {
                if let Ok(mut gss) = gss.lock() {
                    gss.validated = Instant::now();
                }
                Ok(())
            }
            // The database did not answer: that says nothing about the login. The request is
            // refused for now and the connection (and the session) stays for the client's retry.
            super::login::Recheck::Unavailable => {
                if timed_out {
                    warn!(
                        "The check of a Kerberos login in use took too long, the request is refused for now"
                    );
                } else {
                    warn!(
                        "A Kerberos login in use could not be checked, the request is refused for now"
                    );
                }
                Err(self.recheck_unavailable())
            }
            super::login::Recheck::Revoked(reason) => {
                warn!(
                    %reason,
                    "A Kerberos login that is in use is no longer valid, the request is refused"
                );
                self.audit_login_failure(
                    self.remote_address.ip(),
                    &principal,
                    &format!("login no longer allowed, the session ends: {reason}"),
                )
                .await;
                self.end_session_of_revoked_login(session, &reason);
                Err(plain_close(
                    StatusCode::FORBIDDEN,
                    KERBEROS_UNKNOWN_PRINCIPAL,
                ))
            }
        }
    }

    /// The answer to a ticket whose principal is not a plain name (see
    /// [`kerberos::is_plain_principal`]); the audit log names the reason.
    async fn refuse_unplain_principal(
        &self,
        ip: std::net::IpAddr,
        principal: &warpgate_winrm_gss::ClientPrincipal,
    ) -> Response<ResponseBody> {
        warn!(
            "A Kerberos ticket names a principal with white space, a control character, `/` or `@` inside a name"
        );
        self.audit_login_failure(
            ip,
            &super::auth::printable(&kerberos::canonical_principal_text(principal)),
            "the principal in the ticket is not a plain name (white space, a control character, `/` or `@` inside a name, or an empty name)",
        )
        .await;
        plain_close(StatusCode::FORBIDDEN, KERBEROS_UNKNOWN_PRINCIPAL)
    }

    /// Reports a ticket realm that is accepted only because case was ignored:
    /// one process log line per spelling, and an audit event each time.
    fn note_case_fold(
        &self,
        ip: std::net::IpAddr,
        principal: &warpgate_winrm_gss::ClientPrincipal,
        keytab_realms: &[String],
    ) {
        let Some(fold) = kerberos::realm_case_fold(&principal.realm, keytab_realms) else {
            return;
        };
        kerberos::report_case_fold(&fold);
        warpgate_core::logging::WinRmAuditEvent::RealmCaseFolded {
            session_id: self.session_id,
            client_ip: Some(ip),
            principal: super::auth::printable(&kerberos::canonical_principal_text(principal)),
            matched_realm: super::auth::printable(&fold.matched),
        }
        .emit();
    }

    /// Looks the user and the credential of a login up again, as the first login
    /// did: the user must still exist, the stored Kerberos credential for the
    /// principal must still exist and still belong to the same user, and the
    /// user must still pass the login protection (lockout) and the allowed
    /// address ranges. The reason, if not, is for the audit log only.
    async fn revalidate_login(
        &self,
        user_id: warpgate_common::UserId,
        principal_key: &str,
        pac: &warpgate_winrm_gss::pac::PacStatus,
        require_pac: bool,
    ) -> Result<(), RecheckFailure> {
        let services = &self.services;
        let user = warpgate_db_entities::User::Entity::find_by_id(user_id)
            .one(&services.db)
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
        let credential =
            warpgate_db_entities::KerberosCredential::find_by_key(&services.db, principal_key)
                .await
                .map_err(|error| {
                    warn!(%error, "Could not look the Kerberos credential of a login up again");
                    RecheckFailure::Unavailable(
                        "the Kerberos credential could not be looked up again".to_owned(),
                    )
                })?
                .ok_or_else(|| {
                    RecheckFailure::Invalid(
                        "the Kerberos credential for this principal was removed".to_owned(),
                    )
                })?;
        if credential.user_id != user_id {
            return Err(RecheckFailure::Invalid(
                "the Kerberos principal now belongs to another user".to_owned(),
            ));
        }
        // a recreated account has another SID: the ticket of this login must still be the
        // account the credential is bound to
        kerberos::check_relogin_pac(credential.bound_sid.as_deref(), pac, require_pac)
            .map_err(RecheckFailure::Invalid)?;
        match warpgate_core::vet_credential_bearer(
            &services.login_protection,
            &user,
            Some(self.remote_address.ip()),
        )
        .await
        {
            Ok(true) => Ok(()),
            Ok(false) => Err(RecheckFailure::Invalid(
                "the user is locked or not allowed from this address".to_owned(),
            )),
            Err(error) => {
                warn!(%error, "Could not vet the user of a login again");
                Err(RecheckFailure::Unavailable(
                    "the user could not be vetted again".to_owned(),
                ))
            }
        }
    }

    /// One `Authorization: Negotiate|Kerberos` request of a login. Returns the
    /// `WWW-Authenticate` value for the answer once the login is complete, or the
    /// response to send instead (a further leg, or a refusal).
    pub(super) async fn negotiate_step(
        self: &Arc<Self>,
        phase: &mut Phase,
        header: &str,
        route: &WsManRoute,
    ) -> Result<String, Response<ResponseBody>> {
        let ip = self.remote_address.ip();
        let fail = |status: StatusCode, text: &'static str| {
            plain_status(status, text, self.challenge_headers())
        };
        // A failed login ends the connection: clients start a new one
        let fail_close = |status: StatusCode, text: &'static str| {
            let mut response = plain_status(status, text, self.challenge_headers());
            response
                .headers_mut()
                .insert(CONNECTION, http::HeaderValue::from_static("close"));
            response
        };
        let Ok(parsed) = AuthorizationHeader::parse(header) else {
            *phase = Phase::Anonymous;
            return Err(self.challenge_response());
        };
        let Some(acceptor) = self.kerberos.acceptor() else {
            *phase = Phase::Anonymous;
            return Err(fail(StatusCode::UNAUTHORIZED, KERBEROS_NOT_CONFIGURED));
        };
        let Some(target_name) = route.target_name.clone() else {
            *phase = Phase::Anonymous;
            return Err(plain(StatusCode::FORBIDDEN, KERBEROS_NEEDS_TARGET_PATH));
        };
        if parsed.token.is_empty() {
            // The client asks how to authenticate
            *phase = Phase::Anonymous;
            return Err(self.challenge_response());
        }
        if self.login_guard.check(ip, &limits::Limits::default()) == limits::Verdict::Limited {
            *phase = Phase::Anonymous;
            return Err(plain_close(
                StatusCode::TOO_MANY_REQUESTS,
                KERBEROS_TOO_MANY,
            ));
        }
        let mut gss = match std::mem::replace(phase, Phase::Anonymous) {
            Phase::Negotiating(gss) if gss.scheme == parsed.scheme => gss,
            _ => match acceptor.new_context_for_token(parsed.scheme, &parsed.token) {
                Ok(mut ctx) => {
                    ctx.set_source(limits::login_source(ip).to_string());
                    Box::new(GssConnection {
                        ctx,
                        scheme: parsed.scheme,
                        principal_key: String::new(),
                        login_id: token_id(header),
                        pac: warpgate_winrm_gss::pac::PacStatus::Absent,
                        principal: String::new(),
                        validated: Instant::now(),
                    })
                }
                Err(error) => {
                    warn!(%error, "Could not start a Kerberos context");
                    return Err(plain(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "Kerberos is unavailable\n",
                    ));
                }
            },
        };

        let outcome = match gss.ctx.accept(&parsed.token) {
            Ok(outcome) => outcome,
            Err(GssError::NtlmRefused) => {
                *phase = Phase::Anonymous;
                self.audit_login_note(ip, "", NTLM_ONLY_REASON).await;
                return Err(fail(StatusCode::UNAUTHORIZED, NTLM_REFUSED));
            }
            Err(error) => {
                // No brute-force surface: a ticket cannot be guessed, so a failed
                // login is audited but does not feed the IP block (a client with a
                // wrong SPN or a skewed clock would otherwise lock itself out)
                debug!(%error, "Kerberos login failed");
                self.audit_login_failure(ip, "", &login_failure_reason(&error))
                    .await;
                let text = if matches!(error, GssError::Replay) {
                    KERBEROS_REPLAY
                } else {
                    KERBEROS_FAILED
                };
                return Err(fail_close(StatusCode::UNAUTHORIZED, text));
            }
        };
        let (token, principal) = match outcome {
            warpgate_winrm_gss::AcceptOutcome::Continue { token } => {
                let value = www_authenticate(gss.scheme, &token);
                *phase = Phase::Negotiating(gss);
                return Err(respond(StatusCode::UNAUTHORIZED)
                    .header(WWW_AUTHENTICATE, value)
                    .header(CONTENT_LENGTH, 0)
                    .finish(empty_body()));
            }
            warpgate_winrm_gss::AcceptOutcome::Complete { token, principal } => (token, principal),
        };

        let config = self
            .services
            .config
            .lock()
            .await
            .store
            .winrm
            .kerberos
            .clone();
        if !kerberos::is_plain_principal(&principal) {
            return Err(self.refuse_unplain_principal(ip, &principal).await);
        }
        let canonical = kerberos::canonical_principal(&principal, &config);
        self.note_case_fold(ip, &principal, &acceptor.realms());
        if let Err(error) = self.verify_channel_binding(&gss.ctx).await {
            // Some clients (pywinrm) send their token with the first request,
            // before they have seen the server certificate, and bind on the
            // second try. The first login without a binding on a connection is
            // therefore answered with a new challenge (the login is dropped,
            // nothing is accepted); a second one is refused.
            if error.is_missing_channel_binding()
                && !self
                    .binding_retry_offered
                    .swap(true, std::sync::atomic::Ordering::Relaxed)
            {
                debug!(%error, principal = %canonical, "A Kerberos login without channel binding: asking the client to log in again");
                self.audit_login_note(
                    ip,
                    &canonical,
                    "the Kerberos login carried no channel binding: the client was asked to log in again",
                )
                .await;
                return Err(fail(StatusCode::UNAUTHORIZED, KERBEROS_NOT_BOUND_RETRY));
            }
            warn!(%error, principal = %canonical, "A Kerberos login is not bound to this TLS connection");
            self.audit_login_failure(
                ip,
                &canonical,
                "the Kerberos login is not bound to this TLS connection",
            )
            .await;
            return Err(plain_close(StatusCode::FORBIDDEN, KERBEROS_NOT_BOUND));
        }
        let username = match kerberos::resolve_user(
            &self.services.db,
            &canonical,
            &acceptor.realms(),
            &config,
            &principal.pac,
        )
        .await
        {
            kerberos::Resolution::User(username) => username,
            kerberos::Resolution::UnknownPrincipal => {
                self.audit_login_failure(
                    ip,
                    &canonical,
                    "no Warpgate user has this Kerberos principal",
                )
                .await;
                return Err(plain_close(
                    StatusCode::FORBIDDEN,
                    KERBEROS_UNKNOWN_PRINCIPAL,
                ));
            }
            kerberos::Resolution::Refused {
                username,
                user_id,
                reason,
            } => {
                warn!(%username, principal = %canonical, %reason, "A Kerberos login was refused: the ticket does not match the account the credential is bound to");
                self.audit_login_failure_of(ip, &canonical, Some(user_id), &reason)
                    .await;
                return Err(plain_close(StatusCode::FORBIDDEN, KERBEROS_SID_MISMATCH));
            }
        };
        let scheme = gss.scheme;
        gss.principal_key =
            warpgate_db_entities::KerberosCredential::ticket_principal_key(&canonical);
        gss.login_id = token_id(header);
        gss.pac = principal.pac.clone();
        gss.principal = canonical.clone();
        gss.validated = Instant::now();
        let presented = Presented::Kerberos {
            username,
            principal_key: warpgate_db_entities::KerberosCredential::ticket_principal_key(
                &canonical,
            ),
            target_name,
        };
        let authenticated = self
            .authenticate(
                presented,
                Credentials::Gss(Arc::new(std::sync::Mutex::new(*gss))),
                route.target_name.clone(),
            )
            .await
            .map_err(refusal_response_for)?;
        *phase = Phase::Authenticated(Box::new(authenticated));
        Ok(www_authenticate(scheme, &token))
    }
}
