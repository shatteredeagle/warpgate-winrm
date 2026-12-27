"""Matching on the text of the Warpgate process log.

Only for what no API answer or audit event carries: the keytab load messages,
the warnings written next to an audit event, and the absence of secrets or
panics in the log. Everything the product records as an audit event is read
with `winrm_client.wait_for_login_failure` or `wait_for_audit_event` instead.

Each constant is the text of one log line and names the code that writes it.
"""

import time
from pathlib import Path

# server/kerberos.rs: the keytab was read and its keys are in use
KEYTAB_LOADED = "WinRM Kerberos keytab loaded"
# server/kerberos.rs (WARNING_PREFIX): the keytab was refused and the old one stays
KEYTAB_NOT_LOADED = "WinRM Kerberos keytab was not loaded"
# server/kerberos.rs, `keytab_source`: `keytab_path` and `keytab_secret` are both set
KEYTAB_BOTH_SOURCES = "exactly one"
# server/kerberos.rs, the `keytab loaded` line: `keys=["<principal> kvno N etype E (role)"]`
KEYTAB_KEY_OF_KVNO_3 = "kvno 3 etype 18"
# server/kerberos.rs: the keytab has HTTP/ entries but no HOST/ entry, so HOST/ borrows the key
KEYTAB_HOST_FROM_HTTP = "is served from the HTTP/"
# server/request.rs: a request to the target failed (the audit has no event for it)
UPSTREAM_REQUEST_FAILED = "Upstream request failed"
# server/kerberos.rs: an unbound credential logged in; the line names the SID to bind
BIND_THE_SID = "bind the SID"
# server/login.rs, `emit_login_failure`: the warning written next to the audit event
KERBEROS_LOGIN_REFUSED = "A Kerberos login was refused"
# server/relay_legacy.rs: part of a target answer was relayed without being audited


def _path(source) -> Path:
    """The log file of a Warpgate process, or a path."""
    return Path(getattr(source, "log_path", source))


def log_text(source) -> str:
    return _path(source).read_text(errors="replace")


def log_mark(source) -> int:
    """The end of the log now: pass it as `after` to read only what comes later."""
    return len(log_text(source))


def log_since(source, mark: int) -> str:
    return log_text(source)[mark:]


def lines_with(source, needle: str, after: int = 0) -> list[str]:
    return [line for line in log_since(source, after).splitlines() if needle in line]


def wait_for_log(source, needle: str, timeout: float = 40, after: int = 0) -> int:
    """Waits until the log has `needle` after offset `after`; returns the offset after it."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        at = log_text(source).find(needle, after)
        if at >= 0:
            return at + len(needle)
        time.sleep(0.25)
    raise AssertionError(
        f"{needle!r} not in the log after {timeout}s:\n{log_text(source)[-3000:]}"
    )
