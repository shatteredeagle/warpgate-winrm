//! The WinRM settings that administrators change at run time (Settings >
//! WinRM), read when they are needed.

use sea_orm::DatabaseConnection;
use tracing::warn;
use warpgate_db_entities::Parameters::{self, WinRmPolicy};

/// The WinRM policy as stored now. When the read fails the defaults apply
/// (redacted command text, no auto-mapping), which are the safe choices for
/// what the callers do with it; the work that closes shells uses [`read`].
pub(crate) async fn current(db: &DatabaseConnection) -> WinRmPolicy {
    Parameters::Entity::winrm_policy(db)
        .await
        .unwrap_or_else(|error| {
            warn!(%error, "Could not read the WinRM settings, using the defaults");
            WinRmPolicy::default()
        })
}

/// The WinRM policy as stored now, or the error when it cannot be read. For the
/// work that closes shells: a setting that is unknown must not be taken as
/// "on", so that work waits for the next try instead.
pub(crate) async fn read(db: &DatabaseConnection) -> Result<WinRmPolicy, sea_orm::DbErr> {
    Parameters::Entity::winrm_policy(db)
        .await
        .inspect_err(|error| {
            warn!(%error, "Could not read the WinRM settings, shells are not closed now");
        })
}
