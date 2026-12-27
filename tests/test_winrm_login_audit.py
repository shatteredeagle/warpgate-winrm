"""Refused WinRM logins and targets leave an audit event at the default log
level, and the HTTP answer does not tell the client what exists.

- an authenticated user naming an unknown target, a target that is not a WinRM
  target, or a target they have no role for: the same 403 for all three,
  `WinRmTargetRefused1` with the real reason in the audit log;
- a wrong password or an unknown user: the same 401, `UserAuthenticationFailed1`;
- a login refused by login protection: `UserAuthenticationFailed1` with the reason;
- the rows are limited per client address and no secret reaches the log.
"""

import base64
import time
from uuid import uuid4

import pytest
import requests
from requests.adapters import HTTPAdapter

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .winrm_conftest import start_winrm_server
from .util import wait_port
from .winrm_client import IDENTIFY_BODY, SOAP_CT, create_winrm_setup, log_value


PASSWORD = "fake-login-password-4821"
WRONG_PASSWORD = "Wr0ng-Zq7-Distinct-9137"
TYPE_REFUSED = "WinRmTargetRefused1"
TYPE_FAILED = "UserAuthenticationFailed1"


@pytest.fixture(scope="module")
def wg(processes: ProcessManager):
    """Login protection stays on (default thresholds are far above what is used here)."""
    wg = processes.start_wg(winrm=True)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    return wg


class FromAddress(HTTPAdapter):
    """Connects from one of the loopback addresses, so that each test has its
    own client address (the audit limits are per address)."""

    def __init__(self, source):
        self.source = source
        super().__init__()

    def init_poolmanager(self, *args, **kwargs):
        kwargs["source_address"] = (self.source, 0)
        super().init_poolmanager(*args, **kwargs)


def post(wg, user, password, target, source="127.0.0.1"):
    token = base64.b64encode(f"{user}:{password}".encode()).decode()
    with requests.Session() as session:
        session.mount("https://", FromAddress(source))
        return session.post(
            f"https://127.0.0.1:{wg.winrm_port}/{target}/wsman",
            data=IDENTIFY_BODY.encode(),
            headers={"Content-Type": SOAP_CT, "Authorization": f"Basic {token}"},
            verify=False,
            timeout=30,
        )


def logs(wg, username=None):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        time.sleep(1.5)
        request = sdk.GetLogsRequest(limit=1000, username=username) if username else sdk.GetLogsRequest(limit=1000)
        return api.get_logs(request)


def of_type(entries, event_type, **fields):
    return [
        e
        for e in entries
        if log_value(e, "_type") == event_type
        and all(log_value(e, k) == v for k, v in fields.items())
    ]


@pytest.fixture(scope="module")
def winrm_server_module(processes: ProcessManager):
    return start_winrm_server(processes)


@pytest.fixture(scope="module")
def setup(wg, winrm_server_module):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server_module, password=PASSWORD)
        # a target of another protocol, and a WinRM target the user has no role for
        other_role = api.create_role(sdk.RoleDataRequest(name=f"other-{uuid4()}"))
        ssh = api.create_target(
            sdk.TargetDataRequest(
                name=f"ssh-{uuid4()}",
                require_approval=False,
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetSSHOptions(
                        kind="Ssh",
                        allow_insecure_algos=False,
                        host="localhost",
                        port=22,
                        username="root",
                        auth=sdk.SSHTargetAuth(
                            sdk.SSHTargetAuthSshTargetPublicKeyAuth(kind="PublicKey")
                        ),
                    )
                ),
            )
        )
        api.add_target_role(ssh.id, setup.role.id)
        foreign = create_winrm_setup(api, winrm_server_module, password="x")
        setup.ssh_name = ssh.name
        setup.foreign_name = foreign.target.name
        _ = other_role
        return setup


def test_unknown_forbidden_and_non_winrm_targets_look_the_same_and_are_audited(wg, setup):
    user = setup.user.username
    cases = {
        "unknown target": f"nope-{uuid4()}",
        "not a WinRM target": setup.ssh_name,
        "user not authorized for the target": setup.foreign_name,
    }
    answers = set()
    for reason, name in cases.items():
        r = post(wg, user, PASSWORD, name, source="127.0.0.2")
        answers.add((r.status_code, r.text, r.headers.get("WWW-Authenticate")))
    # nothing in the answer says which of the three it was
    assert answers == {(403, "Forbidden\n", None)}, answers
    entries = logs(wg, user)
    for reason, name in cases.items():
        found = of_type(entries, TYPE_REFUSED, target_name=name)
        assert len(found) == 1, (reason, [log_value(e, "reason") for e in entries])
        assert log_value(found[0], "reason") == reason
        assert log_value(found[0], "username") == user
        assert log_value(found[0], "client_ip") == "127.0.0.2"


def test_a_wrong_password_and_an_unknown_user_look_the_same_and_are_audited(wg, setup):
    unknown = f"nobody-{uuid4()}"
    a = post(wg, setup.user.username, WRONG_PASSWORD, setup.target.name)
    b = post(wg, unknown, WRONG_PASSWORD, setup.target.name)
    assert (a.status_code, a.text, a.headers.get("WWW-Authenticate")) == (
        b.status_code,
        b.text,
        b.headers.get("WWW-Authenticate"),
    )
    assert a.status_code == 401
    assert of_type(logs(wg, setup.user.username), TYPE_FAILED, reason="invalid credential")
    assert of_type(logs(wg, unknown), TYPE_FAILED, username=unknown)


def test_target_refusals_are_limited_per_address_and_nothing_secret_is_logged(wg, setup):
    user = setup.user.username
    marker = f"flood-{uuid4()}"
    for n in range(40):
        r = post(wg, user, PASSWORD, f"{marker}-{n}", source="127.0.0.3")
        assert r.status_code == 403
    entries = logs(wg)
    refused = [e for e in entries if log_value(e, "_type") == TYPE_REFUSED]
    flood = [e for e in refused if (log_value(e, "target_name") or "").startswith(marker)]
    assert 1 <= len(flood) <= 5, f"{len(flood)} rows for 40 refusals"
    # a correct login after the flood still works (refusals never block the address)
    assert post(wg, user, PASSWORD, setup.target.name, source="127.0.0.3").status_code == 200
    # no password, in any entry
    for entry in entries:
        text = str(entry.values) + str(getattr(entry, "message", ""))
        assert PASSWORD not in text and WRONG_PASSWORD not in text


def test_control_characters_in_a_target_name_cannot_forge_log_lines(wg, setup):
    # a percent-escaped newline in the path
    token = base64.b64encode(f"{setup.user.username}:{PASSWORD}".encode()).decode()
    with requests.Session() as session:
        session.mount("https://", FromAddress("127.0.0.4"))
        session.post(
            f"https://127.0.0.1:{wg.winrm_port}/evil%0aINFO%20forged/wsman",
            data=IDENTIFY_BODY.encode(),
            headers={"Content-Type": SOAP_CT, "Authorization": f"Basic {token}"},
            verify=False,
            timeout=30,
        )
    entries = of_type(logs(wg, setup.user.username), TYPE_REFUSED)
    names = [log_value(e, "target_name") or "" for e in entries]
    assert any(n.startswith("evil") for n in names), names
    assert all("\n" not in n for n in names), names


def test_a_login_refused_for_a_locked_account_is_audited(processes: ProcessManager, winrm_server_module):
    wg = processes.start_wg(winrm=True)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(
                login_protection_enabled=True,
                lp_ip_max_attempts=1000,
                lp_ip_time_window_seconds=600,
                lp_ip_base_block_duration_seconds=300,
                lp_ip_block_duration_multiplier=2.0,
                lp_ip_max_block_duration_seconds=3600,
                lp_ip_cooldown_reset_seconds=3600,
                lp_user_max_attempts=3,
                lp_user_time_window_seconds=600,
                lp_user_auto_unlock=True,
                lp_user_lockout_duration_seconds=300,
            )
        )
        setup = create_winrm_setup(api, winrm_server_module, password=PASSWORD)
    for _ in range(4):
        post(wg, setup.user.username, WRONG_PASSWORD, setup.target.name, source="127.0.0.5")
    # even the right password is refused now (the account is locked), with the
    # usual 401 and the reason in the log
    answer = post(wg, setup.user.username, PASSWORD, setup.target.name, source="127.0.0.5")
    assert answer.status_code == 401
    entries = logs(wg, setup.user.username) + logs(wg)
    reasons = [log_value(e, "reason") or "" for e in of_type(entries, TYPE_FAILED)]
    assert any(r.startswith("login refused") and "locked" in r for r in reasons), reasons


def test_a_client_that_offers_only_ntlm_leaves_a_reason_in_the_audit_log(kerberos_wg):
    wg, http_port = kerberos_wg, kerberos_wg.winrm_http_port
    ntlm = base64.b64encode(b"NTLMSSP\x00\x01\x00\x00\x00\x07\x82\x08\xa2" + b"\x00" * 16).decode()
    for _ in range(12):
        r = requests.post(
            f"http://127.0.0.1:{http_port}/anything/wsman",
            headers={"Authorization": f"Negotiate {ntlm}"},
            timeout=20,
        )
        # the client is told what to do, whatever the audit log says
        assert r.status_code == 401 and "does not accept NTLM" in r.text
    entries = logs(wg)
    failed = of_type(entries, TYPE_FAILED, credentials="kerberos")
    assert 1 <= len(failed) <= 6, len(failed)
    assert "offered only NTLM" in log_value(failed[0], "reason")
    assert "no HTTP/ SPN" in log_value(failed[0], "reason")
