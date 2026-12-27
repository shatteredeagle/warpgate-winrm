//! The per-session step after authentication: the web-approval wait the credential
//! policy asks for, the role check, and the admin approval gate. Runs once per
//! correlated session, in the connection that opened it.

use std::net::IpAddr;
use std::sync::Arc;

use tokio::sync::Mutex;
use tracing::{info, warn};
use warpgate_common::auth::{
    AuthResult, AuthState, AuthStateUserInfo, CredentialKind, RememberApprovalBy,
};
use warpgate_common::{Target, TargetSessionId, TargetWinRmOptions};
use warpgate_core::approvals::{Admission, GatedConnection, admit_target_session};
use warpgate_core::{
    AdmittedTarget, AuthorizedIdentity, Services, TargetAuthorization, TargetSessionStart,
    WarpgateServerHandle, authorize_for_target, wait_for_auth_completion,
};

use crate::audit::{ExchangeObserver, SessionAuditContext};
use crate::correlator::{Denied, WinRmTargetSession};
use crate::server::auth::{Identified, JoinCredential, authorize_winrm_join};

/// Blocks until the pending web approval resolves, from a grace-period bypass or
/// from the user acting on the request in the Warpgate UI.
async fn await_web_approval(
    services: &Services,
    state: &Arc<Mutex<AuthState>>,
) -> Result<AuthorizedIdentity, Denied> {
    loop {
        let verification = state.lock().await.verify();
        match verification {
            AuthResult::Accepted { .. } => {
                return AuthorizedIdentity::from_auth_state(&*state.lock().await).ok_or(Denied);
            }
            AuthResult::Need(kinds) if kinds.contains(&CredentialKind::WebUserApproval) => {
                match services.try_web_approval_bypass(state).await {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(error) => {
                        warn!(%error, "Web approval bypass check failed");
                        return Err(Denied);
                    }
                }
                // Keeps the pre-auth deadline from closing a connection that waits
                state
                    .lock()
                    .await
                    .awaiting_web_approval(*warpgate_core::TIMEOUT);
                info!("Waiting for web approval of a WinRM login");
                if !matches!(
                    wait_for_auth_completion(state).await,
                    AuthResult::Accepted { .. }
                ) {
                    warn!("WinRM web approval was not granted");
                    return Err(Denied);
                }
            }
            AuthResult::Need(_) | AuthResult::Rejected => return Err(Denied),
        }
    }
}

/// Turns an identified client into an admitted target session.
pub async fn open_session(
    services: &Services,
    handle: &Arc<Mutex<WarpgateServerHandle>>,
    identified: Identified,
    client_ip: IpAddr,
) -> Result<Arc<WinRmTargetSession>, Denied> {
    let (authorization, remember) = match identified {
        Identified::Password { target, state, .. } | Identified::Kerberos { target, state, .. } => {
            // This connection expected to join a session that has ended since,
            // so its state raised no approval request and nobody could grant
            // one. Refuse; the client's retry opens the session properly.
            if state.lock().await.is_joining() {
                warn!("The WinRM session this connection meant to join has ended");
                return Err(Denied);
            }
            let identity = await_web_approval(services, &state).await?;
            let remember = state.lock().await.remembered_by();
            let authorization =
                authorize_for_target(services.config_provider.as_ref(), &identity, target)
                    .await
                    .map_err(|error| {
                        warn!(%error, "Authorizing the target failed");
                        Denied
                    })?
                    .ok_or(Denied)?;
            (authorization, remember)
        }
        Identified::Ticket { ticket } => {
            let authorization = ticket
                .spend(&services.db)
                .await
                .map_err(|error| {
                    warn!(%error, "Spending the ticket failed");
                    Denied
                })?
                .ok_or(Denied)?;
            (authorization, RememberApprovalBy::Nothing)
        }
    };
    let authorization: TargetAuthorization<TargetWinRmOptions> =
        authorization.narrow().map_err(|_| Denied)?;
    let user_info = authorization.user_info().clone();

    let admission = Box::pin(admit_target_session(
        services,
        handle,
        authorization,
        GatedConnection {
            remote_ip: Some(client_ip),
            credentials: remember,
        },
        || async { Ok(()) },
    ))
    .await
    .map_err(|error| {
        warn!(%error, "Admitting the WinRM session failed");
        Denied
    })?;
    let Admission::Admitted(admitted) = admission else {
        return Err(Denied);
    };

    Ok(target_session(services, handle, admitted, user_info, client_ip).await)
}

/// Turns a client that joins a session another node admitted into a target
/// session of this node: the user may still reach the target, and the target
/// session is the one the opener started, so no approval is asked for and
/// nothing is spent (a ticket joins without a use).
pub async fn join_session(
    services: &Services,
    view: &Arc<Mutex<WarpgateServerHandle>>,
    credential: JoinCredential,
    user_info: &AuthStateUserInfo,
    target: Target,
    target_session_id: TargetSessionId,
    client_ip: IpAddr,
) -> Result<Arc<WinRmTargetSession>, Denied> {
    let authorization = authorize_winrm_join(
        services.config_provider.as_ref(),
        credential,
        user_info,
        target,
    )
    .await
    .map_err(|error| {
        warn!(%error, "Authorizing the joined target failed");
        Denied
    })?
    .ok_or(Denied)?;
    let started = view.lock().await.start_target_session(authorization).await;
    match started {
        Ok(TargetSessionStart::Started(admitted)) if admitted.id() == target_session_id => {
            Ok(target_session(services, view, admitted, user_info.clone(), client_ip).await)
        }
        Ok(_) => {
            warn!(%target_session_id, "The joined WinRM session has no open target session");
            Err(Denied)
        }
        Err(error) => {
            warn!(%error, "Joining a WinRM session failed");
            Err(Denied)
        }
    }
}

async fn target_session(
    services: &Services,
    handle: &Arc<Mutex<WarpgateServerHandle>>,
    admitted: AdmittedTarget<TargetWinRmOptions>,
    user_info: AuthStateUserInfo,
    client_ip: IpAddr,
) -> Arc<WinRmTargetSession> {
    let observer = ExchangeObserver::new(SessionAuditContext {
        session_id: handle.lock().await.user_session_id().0,
        user_id: user_info.id,
        username: user_info.username,
        target_id: admitted.target().id,
        target_name: admitted.target().name.clone(),
        client_ip: Some(client_ip),
    })
    .with_command_text(crate::policy::current(&services.db).await.command_text)
    .with_allow_wmi(admitted.options().allow_wmi);
    WinRmTargetSession::new(admitted, observer)
}
