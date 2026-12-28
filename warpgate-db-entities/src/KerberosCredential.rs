use sea_orm::Set;
use sea_orm::entity::prelude::*;
use sea_orm::sea_query::ForeignKeyAction;
use serde::Serialize;
use time::OffsetDateTime;
use uuid::Uuid;
use warpgate_common::{UserAuthCredential, UserId, UserKerberosCredential};

pub use warpgate_common::realm_key;

/// The form principals are compared in: the user part is lower-cased (AD
/// treats account names case-insensitively and clients send what the user
/// typed) and the realm is upper-cased (realm names are DNS names, which
/// Kerberos clients may send in either case; AD tickets name them in upper
/// case). Surrounding white space is dropped: this is for what an administrator
/// typed. A principal taken from a ticket goes through [`ticket_principal_key`].
pub fn principal_key(principal: &str) -> String {
    ticket_principal_key(principal.trim())
}

/// [`principal_key`] for a principal taken from a ticket: nothing is trimmed, so
/// a name with white space around it never gets the key of the name without.
pub fn ticket_principal_key(principal: &str) -> String {
    match principal.rsplit_once('@') {
        Some((user, realm)) => format!("{}@{}", user.to_ascii_lowercase(), realm_key(realm)),
        None => principal.to_ascii_lowercase(),
    }
}

/// Whether a stored row is the credential of `key` (a key made by
/// [`principal_key`] or [`ticket_principal_key`]): equal ignoring ASCII case, so
/// a row whose key was stored in another case still matches, and nothing else.
/// A database collation that treats accents or Unicode look-alikes as equal
/// cannot make a row match this way.
pub fn key_matches(stored_key: &str, key: &str) -> bool {
    stored_key.is_ascii() && stored_key.eq_ignore_ascii_case(key)
}

/// The rows that may be the credential of `key`, to be passed to
/// [`pick_credential`]: the exact key, or the key in any ASCII case.
pub fn key_filter(key: &str) -> sea_orm::Condition {
    use sea_orm::ColumnTrait;
    use sea_orm::sea_query::{Expr, ExprTrait as _, Func};
    sea_orm::Condition::any()
        .add(Column::PrincipalKey.eq(key))
        .add(
            Expr::expr(Func::lower(Expr::col(Column::PrincipalKey)))
                .eq(key.to_ascii_lowercase()),
        )
}

/// The one credential among `rows` (found with [`key_filter`]) that belongs to
/// `key`. Two rows that differ only in case, which the unique key does not allow
/// for rows this code wrote, are ambiguous unless one has exactly the key.
pub fn pick_credential(rows: Vec<Model>, key: &str) -> Option<Model> {
    let mut rows: Vec<Model> = rows
        .into_iter()
        .filter(|row| key_matches(&row.principal_key, key))
        .collect();
    if rows.len() > 1 {
        rows.retain(|row| row.principal_key == key);
    }
    if rows.len() == 1 { rows.pop() } else { None }
}

/// The credential of `key`, if there is exactly one.
pub async fn find_by_key(
    db: &impl sea_orm::ConnectionTrait,
    key: &str,
) -> Result<Option<Model>, sea_orm::DbErr> {
    let rows = Entity::find().filter(key_filter(key)).all(db).await?;
    Ok(pick_credential(rows, key))
}

/// The principal as it is stored for display: the user part as entered, the realm in
/// upper case.
pub fn normalize_principal(principal: &str) -> String {
    let principal = principal.trim();
    match principal.rsplit_once('@') {
        Some((user, realm)) => format!("{user}@{}", realm_key(realm)),
        None => principal.to_owned(),
    }
}

/// Whether `principal` looks like `user@REALM` with both parts non-empty and
/// nothing but printable ASCII without white space (tickets cannot carry
/// anything else, so a name with other characters could only ever match through
/// a case mapping or a database collation).
pub fn is_valid_principal(principal: &str) -> bool {
    let principal = principal.trim();
    match principal.rsplit_once('@') {
        Some((user, realm)) => {
            !user.is_empty()
                && !realm.is_empty()
                && principal.is_ascii()
                && !principal.chars().any(|c| c.is_control() || c.is_whitespace())
        }
        None => false,
    }
}

/// A SID in its canonical text form (`S-1-5-21-a-b-c-rid`, upper-case `S`),
/// or `None` when `text` is not a SID. What `Get-ADUser alice | select SID`
/// prints is accepted, surrounding white space and a lower-case `s` included.
pub fn normalize_sid(text: &str) -> Option<String> {
    let mut parts = text.trim().split('-');
    if !parts.next()?.eq_ignore_ascii_case("S") {
        return None;
    }
    let revision: u8 = parts.next()?.parse().ok()?;
    let authority: u64 = parts.next()?.parse().ok()?;
    let subs: Vec<u32> = parts.map(|p| p.parse().ok()).collect::<Option<_>>()?;
    // at least one and at most 15 sub-authorities, a 48-bit authority
    if revision != 1 || authority >= 1 << 48 || subs.is_empty() || subs.len() > 15 {
        return None;
    }
    let mut out = format!("S-{revision}-{authority}");
    for sub in subs {
        out.push('-');
        out.push_str(&sub.to_string());
    }
    Some(out)
}

#[derive(Clone, Debug, PartialEq, Eq, DeriveEntityModel, Serialize)]
#[sea_orm(table_name = "credentials_kerberos")]
pub struct Model {
    #[sea_orm(primary_key, auto_increment = false)]
    pub id: Uuid,
    pub user_id: UserId,
    /// As entered, for display
    pub principal: String,
    /// `principal_key(principal)`; unique, so a principal names one user
    #[sea_orm(unique)]
    pub principal_key: String,
    pub date_added: Option<OffsetDateTime>,
    /// The SID of the account (from the PAC of its tickets) this credential
    /// belongs to; `None` = unbound, the name alone decides. An account that
    /// is deleted and created again under the same name has a new SID.
    pub bound_sid: Option<String>,
    /// Bind to the SID of the PAC at the next successful login
    pub bind_on_next_login: bool,
}

#[derive(Copy, Clone, Debug, EnumIter)]
pub enum Relation {
    User,
}

impl RelationTrait for Relation {
    fn def(&self) -> RelationDef {
        match self {
            Self::User => Entity::belongs_to(super::User::Entity)
                .from(Column::UserId)
                .to(super::User::Column::Id)
                .on_delete(ForeignKeyAction::Cascade)
                .into(),
        }
    }
}

impl Related<super::User::Entity> for Entity {
    fn to() -> RelationDef {
        Relation::User.def()
    }
}

impl ActiveModelBehavior for ActiveModel {}

impl From<Model> for UserKerberosCredential {
    fn from(credential: Model) -> Self {
        Self {
            principal: credential.principal,
        }
    }
}

impl From<Model> for UserAuthCredential {
    fn from(model: Model) -> Self {
        Self::Kerberos(model.into())
    }
}

impl From<UserKerberosCredential> for ActiveModel {
    fn from(credential: UserKerberosCredential) -> Self {
        Self {
            principal_key: Set(principal_key(&credential.principal)),
            principal: Set(normalize_principal(&credential.principal)),
            date_added: Set(Some(OffsetDateTime::now_utc())),
            bound_sid: Set(None),
            bind_on_next_login: Set(false),
            ..Default::default()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_user_and_the_realm_are_case_insensitive() {
        assert_eq!(principal_key(" Alice@EXAMPLE.COM "), "alice@EXAMPLE.COM");
        assert_eq!(principal_key("ALICE@EXAMPLE.COM"), principal_key("alice@EXAMPLE.COM"));
        // the realm is compared in upper case
        assert_eq!(principal_key("alice@example.com"), "alice@EXAMPLE.COM");
        assert_eq!(principal_key("Alice@Example.Test"), principal_key("ALICE@example.test"));
        assert_eq!(normalize_principal(" Alice@example.com "), "Alice@EXAMPLE.COM");
        let stored = ActiveModel::from(UserKerberosCredential {
            principal: "Alice@example.com".into(),
        });
        assert_eq!(stored.principal.unwrap(), "Alice@EXAMPLE.COM");
        assert_eq!(stored.principal_key.unwrap(), "alice@EXAMPLE.COM");
        assert_eq!(principal_key("HTTP/Host@EXAMPLE.COM"), "http/host@EXAMPLE.COM");
    }

    #[test]
    fn realms_and_principals_fold_ascii_only() {
        assert_eq!(realm_key("straße"), "STRAßE");
        assert_eq!(realm_key("example.test"), "EXAMPLE.TEST");
        assert_ne!(realm_key("EXAMPLE.TEſT"), "EXAMPLE.TEST");
        assert_eq!(principal_key("Straße@example.test"), "straße@EXAMPLE.TEST");
        assert_ne!(principal_key("alicé@EXAMPLE.TEST"), principal_key("alice@EXAMPLE.TEST"));
        assert_ne!(principal_key("alice@EXAMPLE.TEſT"), principal_key("alice@EXAMPLE.TEST"));
        assert_ne!(principal_key("İ@EXAMPLE.TEST"), principal_key("i@EXAMPLE.TEST"));
        assert_ne!(principal_key("ı@EXAMPLE.TEST"), principal_key("i@EXAMPLE.TEST"));
        assert_ne!(principal_key("\u{212a}@EXAMPLE.TEST"), principal_key("k@EXAMPLE.TEST"));
        assert_ne!(principal_key("ａlice@EXAMPLE.TEST"), principal_key("alice@EXAMPLE.TEST"));
    }

    #[test]
    fn a_stored_key_matches_in_ascii_only() {
        assert!(key_matches("alice@EXAMPLE.TEST", "alice@EXAMPLE.TEST"));
        assert!(key_matches("Alice@example.test", "alice@EXAMPLE.TEST"));
        assert!(!key_matches("alicé@EXAMPLE.TEST", "alice@EXAMPLE.TEST"));
        assert!(!key_matches("alice@EXAMPLE.TEſT", "alice@EXAMPLE.TEST"));
        assert!(!key_matches("alice@EXAMPLE.TEST", "alice@EXAMPLE.TEST "));
    }

    #[test]
    fn two_rows_in_different_case_are_ambiguous_unless_one_is_the_key() {
        let row = |key: &str| Model {
            id: Uuid::new_v4(),
            user_id: UserId(Uuid::new_v4()),
            principal: key.to_owned(),
            principal_key: key.to_owned(),
            date_added: None,
            bound_sid: None,
            bind_on_next_login: false,
        };
        let key = "alice@EXAMPLE.TEST";
        assert!(pick_credential(vec![row("Alice@example.test")], key).is_some());
        assert!(pick_credential(vec![row("Alice@example.test"), row("ALICE@example.test")], key).is_none());
        let picked = pick_credential(vec![row("Alice@example.test"), row(key)], key).unwrap();
        assert_eq!(picked.principal_key, key);
        assert!(pick_credential(vec![row("alicé@EXAMPLE.TEST")], key).is_none());
        assert!(pick_credential(vec![], key).is_none());
    }

    #[test]
    fn sids_are_normalized_or_refused() {
        assert_eq!(
            normalize_sid(" s-1-5-21-1111111111-2222222222-3333333333-1105 ").as_deref(),
            Some("S-1-5-21-1111111111-2222222222-3333333333-1105")
        );
        assert_eq!(normalize_sid("S-1-5-18").as_deref(), Some("S-1-5-18"));
        for bad in [
            "", "S", "S-1", "S-1-5", "S-2-5-21-1", "S-1-5-x", "alice", "S-1-5-21--1",
            "S-1-5-4294967296", "S-1-281474976710656-1",
        ] {
            assert_eq!(normalize_sid(bad), None, "{bad}");
        }
    }

    #[test]
    fn validates_shape() {
        assert!(is_valid_principal("alice@EXAMPLE.COM"));
        assert!(!is_valid_principal("alice"));
        assert!(!is_valid_principal("@EXAMPLE"));
        assert!(!is_valid_principal("a@"));
        assert!(!is_valid_principal("a b@EXAMPLE"));
        // ASCII only: tickets carry nothing else
        assert!(!is_valid_principal("alice@EXAMPLE.TEſT"));
        assert!(!is_valid_principal("alicé@EXAMPLE.TEST"));
        assert!(!is_valid_principal("ａlice@EXAMPLE.TEST"));
        assert!(!is_valid_principal("alice@ＬＡＢ"));
    }
}
