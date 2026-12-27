use poem_openapi::param::Path;
use poem_openapi::payload::Json;
use poem_openapi::types::MaybeUndefined;
use poem_openapi::{ApiResponse, Object, OpenApi};
use sea_orm::{ActiveModelTrait, ColumnTrait, EntityTrait, ModelTrait, QueryFilter, Set};
use uuid::Uuid;
use warpgate_common::{AdminPermission, UserId, UserKerberosCredential, WarpgateError};
use warpgate_core::logging::CredentialChange;
use warpgate_db_entities::KerberosCredential::{is_valid_principal, normalize_sid};
use warpgate_db_entities::{KerberosCredential, User};

use super::common::{BoundSid, audit_credential, is_unique_violation};
use super::{AdminContext, guard_user_mutation};

#[derive(Object)]
struct ExistingKerberosCredential {
    id: Uuid,
    principal: String,
    /// The account's SID the credential is bound to (`S-1-5-21-...`), if any
    bound_sid: Option<String>,
    /// The credential binds to the SID of the PAC at the next successful login
    bind_on_next_login: bool,
}

#[derive(Object)]
struct NewKerberosCredential {
    /// `user@REALM`, e.g. `alice@EXAMPLE.COM`
    #[oai(validator(min_length = 3, max_length = 255))]
    principal: String,
    /// Bind the credential to this account SID (`Get-ADUser alice | select SID`).
    /// A ticket whose PAC names another SID is refused, so an account deleted
    /// and recreated under the same name does not inherit the credential.
    /// Empty/absent: not bound
    #[oai(validator(max_length = 255))]
    bound_sid: Option<String>,
    /// Bind to the SID of the PAC at the next successful login (ignored when
    /// `bound_sid` is set)
    #[oai(default)]
    bind_on_next_login: bool,
}

#[derive(Object)]
struct UpdateKerberosCredential {
    /// `user@REALM`, e.g. `alice@EXAMPLE.COM`
    #[oai(validator(min_length = 3, max_length = 255))]
    principal: String,
    /// The account SID the credential is bound to. Absent: the binding is
    /// left as it is. `null` or empty: the binding is removed. A SID: bound
    /// to it. (A client that predates this field and omits it no longer
    /// removes the binding.)
    #[oai(validator(max_length = 255))]
    bound_sid: MaybeUndefined<String>,
    /// Bind to the SID of the PAC at the next successful login. Only applies
    /// while the credential has no SID. Absent: left as it is, unless the
    /// binding is removed by this request (then off).
    bind_on_next_login: Option<bool>,
}

impl From<KerberosCredential::Model> for ExistingKerberosCredential {
    fn from(credential: KerberosCredential::Model) -> Self {
        Self {
            id: credential.id,
            principal: credential.principal,
            bound_sid: credential.bound_sid,
            bind_on_next_login: credential.bind_on_next_login,
        }
    }
}

#[derive(ApiResponse)]
enum GetKerberosCredentialsResponse {
    #[oai(status = 200)]
    Ok(Json<Vec<ExistingKerberosCredential>>),
}

#[derive(ApiResponse)]
enum CreateKerberosCredentialResponse {
    #[oai(status = 201)]
    Created(Json<ExistingKerberosCredential>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

#[derive(ApiResponse)]
enum UpdateKerberosCredentialResponse {
    #[oai(status = 200)]
    Updated(Json<ExistingKerberosCredential>),
    #[oai(status = 400)]
    BadRequest(Json<String>),
    #[oai(status = 404)]
    NotFound,
    #[oai(status = 409)]
    Conflict(Json<String>),
}

const PRINCIPAL_TAKEN: &str = "This Kerberos principal already belongs to a user";
const BAD_PRINCIPAL: &str =
    "A Kerberos principal looks like user@REALM, in ASCII characters without white space";
const BAD_SID: &str = "A SID looks like S-1-5-21-1111111111-2222222222-3333333333-1105";
const CHANGED_MEANWHILE: &str = "The credential was changed while it was being saved, try again";
const MAX_UPDATE_ATTEMPTS: usize = 3;

/// The SID of a request in canonical form: `Ok(None)` when none was given
fn requested_sid(body: &NewKerberosCredential) -> Result<Option<String>, ()> {
    match body.bound_sid.as_deref().map(str::trim) {
        None | Some("") => Ok(None),
        Some(text) => normalize_sid(text).map(Some).ok_or(()),
    }
}

/// What an update does with the binding: the new SID and the new `bind_on_next_login`.
/// `requested`: what the request said about the SID (absent keeps the stored one, `null` or empty
/// clears it, a SID sets it, already in canonical form); `bind_requested`: what it said about
/// binding at the next login.
fn resolve_binding(
    stored_sid: Option<&str>,
    stored_bind: bool,
    requested: &MaybeUndefined<String>,
    bind_requested: Option<bool>,
) -> (Option<String>, bool) {
    let sid = match requested {
        MaybeUndefined::Undefined => stored_sid.map(str::to_owned),
        MaybeUndefined::Null => None,
        MaybeUndefined::Value(sid) => Some(sid.clone()),
    };
    let kept = matches!(requested, MaybeUndefined::Undefined);
    let bind = sid.is_none() && bind_requested.unwrap_or(kept && stored_bind);
    (sid, bind)
}

pub struct ListApi;

#[OpenApi]
impl ListApi {
    #[oai(
        path = "/users/:user_id/credentials/kerberos",
        method = "get",
        operation_id = "get_kerberos_credentials"
    )]
    async fn api_get_all(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
    ) -> Result<GetKerberosCredentialsResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let objects = KerberosCredential::Entity::find()
            .filter(KerberosCredential::Column::UserId.eq(*user_id))
            .all(db)
            .await?;

        Ok(GetKerberosCredentialsResponse::Ok(Json(
            objects.into_iter().map(Into::into).collect(),
        )))
    }

    #[oai(
        path = "/users/:user_id/credentials/kerberos",
        method = "post",
        operation_id = "create_kerberos_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_create(
        &self,
        admin: AdminContext,
        body: Json<NewKerberosCredential>,
        user_id: Path<UserId>,
    ) -> Result<CreateKerberosCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        if !is_valid_principal(&body.principal) {
            return Ok(CreateKerberosCredentialResponse::BadRequest(Json(
                BAD_PRINCIPAL.into(),
            )));
        }

        let Ok(bound_sid) = requested_sid(&body) else {
            return Ok(CreateKerberosCredentialResponse::BadRequest(Json(
                BAD_SID.into(),
            )));
        };

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(CreateKerberosCredentialResponse::NotFound);
        };

        let object = match (KerberosCredential::ActiveModel {
            id: Set(Uuid::new_v4()),
            user_id: Set(*user_id),
            bind_on_next_login: Set(bound_sid.is_none() && body.bind_on_next_login),
            bound_sid: Set(bound_sid),
            ..KerberosCredential::ActiveModel::from(UserKerberosCredential {
                principal: body.principal.clone(),
            })
        })
        .insert(db)
        .await
        {
            Ok(object) => object,
            Err(e) if is_unique_violation(&e) => {
                return Ok(CreateKerberosCredentialResponse::Conflict(Json(
                    PRINCIPAL_TAKEN.into(),
                )));
            }
            Err(e) => return Err(e.into()),
        };

        audit_credential(
            &admin,
            CredentialChange::Created,
            "kerberos",
            Some(&object.principal),
            &user,
            Some(BoundSid {
                new: object.bound_sid.clone(),
                previous: None,
            }),
        );

        Ok(CreateKerberosCredentialResponse::Created(Json(
            object.into(),
        )))
    }
}

#[derive(ApiResponse)]
enum DeleteCredentialResponse {
    #[oai(status = 204)]
    Deleted,
    #[oai(status = 404)]
    NotFound,
}

pub struct DetailApi;

#[OpenApi]
impl DetailApi {
    #[oai(
        path = "/users/:user_id/credentials/kerberos/:id",
        method = "put",
        operation_id = "update_kerberos_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_update(
        &self,
        admin: AdminContext,
        body: Json<UpdateKerberosCredential>,
        user_id: Path<UserId>,
        id: Path<Uuid>,
    ) -> Result<UpdateKerberosCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;
        if !is_valid_principal(&body.principal) {
            return Ok(UpdateKerberosCredentialResponse::BadRequest(Json(
                BAD_PRINCIPAL.into(),
            )));
        }

        let requested = match &body.bound_sid {
            MaybeUndefined::Undefined => MaybeUndefined::Undefined,
            MaybeUndefined::Null => MaybeUndefined::Null,
            MaybeUndefined::Value(text) => match text.trim() {
                "" => MaybeUndefined::Null,
                text => match normalize_sid(text) {
                    Some(sid) => MaybeUndefined::Value(sid),
                    None => {
                        return Ok(UpdateKerberosCredentialResponse::BadRequest(Json(
                            BAD_SID.into(),
                        )));
                    }
                },
            },
        };

        let db = &admin.services().db;

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(UpdateKerberosCredentialResponse::NotFound);
        };

        let new = KerberosCredential::ActiveModel::from(UserKerberosCredential {
            principal: body.principal.clone(),
        });
        // The binding can also change at a login (bind on next login), so the
        // row is only written if it is still what the new binding was computed
        // from; otherwise it is read again.
        let mut attempts = 0;
        let stored = loop {
            let Some(stored) = KerberosCredential::Entity::find_by_id(id.0)
                .filter(KerberosCredential::Column::UserId.eq(*user_id))
                .one(db)
                .await?
            else {
                return Ok(UpdateKerberosCredentialResponse::NotFound);
            };
            let (bound_sid, bind_on_next_login) = resolve_binding(
                stored.bound_sid.as_deref(),
                stored.bind_on_next_login,
                &requested,
                body.bind_on_next_login,
            );

            let updated = match KerberosCredential::Entity::update_many()
                .set(KerberosCredential::ActiveModel {
                    principal: new.principal.clone(),
                    principal_key: new.principal_key.clone(),
                    bind_on_next_login: Set(bind_on_next_login),
                    bound_sid: Set(bound_sid),
                    ..Default::default()
                })
                .filter(KerberosCredential::Column::Id.eq(id.0))
                .filter(KerberosCredential::Column::UserId.eq(*user_id))
                .filter(KerberosCredential::Column::BindOnNextLogin.eq(stored.bind_on_next_login))
                .filter(match &stored.bound_sid {
                    Some(sid) => KerberosCredential::Column::BoundSid.eq(sid.as_str()),
                    None => KerberosCredential::Column::BoundSid.is_null(),
                })
                .exec(db)
                .await
            {
                Ok(updated) => updated,
                Err(e) if is_unique_violation(&e) => {
                    return Ok(UpdateKerberosCredentialResponse::Conflict(Json(
                        PRINCIPAL_TAKEN.into(),
                    )));
                }
                Err(e) => return Err(e.into()),
            };

            if updated.rows_affected > 0 {
                break stored;
            }
            attempts += 1;
            if attempts >= MAX_UPDATE_ATTEMPTS {
                return Ok(UpdateKerberosCredentialResponse::Conflict(Json(
                    CHANGED_MEANWHILE.into(),
                )));
            }
        };
        let Some(model) = KerberosCredential::Entity::find_by_id(id.0).one(db).await? else {
            return Ok(UpdateKerberosCredentialResponse::NotFound);
        };

        audit_credential(
            &admin,
            CredentialChange::Updated,
            "kerberos",
            Some(&model.principal),
            &user,
            Some(BoundSid {
                new: model.bound_sid.clone(),
                previous: stored.bound_sid.clone(),
            }),
        );

        Ok(UpdateKerberosCredentialResponse::Updated(Json(
            model.into(),
        )))
    }

    #[oai(
        path = "/users/:user_id/credentials/kerberos/:id",
        method = "delete",
        operation_id = "delete_kerberos_credential",
        transform = "guard_user_mutation"
    )]
    async fn api_delete(
        &self,
        admin: AdminContext,
        user_id: Path<UserId>,
        id: Path<Uuid>,
    ) -> Result<DeleteCredentialResponse, WarpgateError> {
        admin.require(AdminPermission::UsersEdit)?;

        let db = &admin.services().db;

        let Some(credential) = KerberosCredential::Entity::find_by_id(id.0)
            .filter(KerberosCredential::Column::UserId.eq(*user_id))
            .one(db)
            .await?
        else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        let Some(user) = User::Entity::find_by_id(*user_id).one(db).await? else {
            return Ok(DeleteCredentialResponse::NotFound);
        };

        let principal = credential.principal.clone();
        let bound_sid = credential.bound_sid.clone();
        credential.delete(db).await?;

        audit_credential(
            &admin,
            CredentialChange::Deleted,
            "kerberos",
            Some(&principal),
            &user,
            Some(BoundSid {
                new: bound_sid,
                previous: None,
            }),
        );

        Ok(DeleteCredentialResponse::Deleted)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SID: &str = "S-1-5-21-1-2-3-1105";
    const OTHER: &str = "S-1-5-21-1-2-3-1106";

    fn value(sid: &str) -> MaybeUndefined<String> {
        MaybeUndefined::Value(sid.to_owned())
    }

    #[test]
    fn an_update_that_does_not_mention_the_sid_keeps_the_binding() {
        // a script or client generated from the old API
        assert_eq!(
            resolve_binding(Some(SID), false, &MaybeUndefined::Undefined, None),
            (Some(SID.to_owned()), false)
        );
        // also when it asks to bind at the next login: the credential has a SID already
        assert_eq!(
            resolve_binding(Some(SID), false, &MaybeUndefined::Undefined, Some(true)),
            (Some(SID.to_owned()), false)
        );
        // a credential waiting for its first login keeps waiting
        assert_eq!(
            resolve_binding(None, true, &MaybeUndefined::Undefined, None),
            (None, true)
        );
        assert_eq!(
            resolve_binding(None, true, &MaybeUndefined::Undefined, Some(false)),
            (None, false)
        );
    }

    #[test]
    fn an_explicit_null_removes_the_binding_and_a_sid_sets_it() {
        assert_eq!(
            resolve_binding(Some(SID), false, &MaybeUndefined::Null, None),
            (None, false)
        );
        assert_eq!(
            resolve_binding(Some(SID), false, &MaybeUndefined::Null, Some(true)),
            (None, true)
        );
        assert_eq!(
            resolve_binding(Some(SID), false, &value(OTHER), Some(true)),
            (Some(OTHER.to_owned()), false)
        );
        assert_eq!(
            resolve_binding(None, true, &value(SID), None),
            (Some(SID.to_owned()), false)
        );
    }
}
