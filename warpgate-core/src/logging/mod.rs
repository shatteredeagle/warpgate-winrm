mod audit_queue;
// Upstream's own writer; the fork stores through `audit_queue` (bounded, fail-closed), so
// its queue is only written by tests
#[allow(dead_code)]
pub mod database;
mod escape;
mod events;
mod json_console;
pub(crate) mod layer;
#[cfg(unix)]
mod socket;
mod values;
mod winrm_events;

#[cfg(feature = "test-hooks")]
#[doc(hidden)]
pub use audit_queue::test_hooks;
pub use audit_queue::{
    CapturedRows, NotStored, audit_requests_refused, audit_rows_lost, audit_start_rows_refused,
    capture_audit_rows, drain_database_logger, flush_database_logger, install_database_logger,
    wait_for_audit_room,
};
pub use database::{format_related_ids, make_database_logger_layer};
pub use escape::escape_control_chars;
pub use events::{
    AuditEvent, CredentialChange, CredentialChangedVia, KubernetesAuditSubject, SessionApprovalStep,
};
pub use json_console::make_json_console_logger_layer;
#[cfg(unix)]
pub use socket::make_socket_logger_layer;
pub use winrm_events::{
    CLEANUP_IMPOSSIBLE_DETAIL, CLEANUP_OUTCOME_IMPOSSIBLE, WinRmAuditEvent, WinRmAuditSubject,
    WinRmCredentialWipeReason,
};
