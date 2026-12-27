"""Approval gates on the WinRM listener: the administrator gate on the target
(`require_approval`) and the user's own web approval (a credential policy of
password plus `WebUserApproval`). Both hold the connection, not the command,
until someone answers, then the held request goes through."""

import threading
import time

import requests

from .api_client import admin_client, sdk
from .approval_util import assert_no_pending_approval, wait_for_pending_approval
from .winrm_client import create_winrm_setup, warpgate_client


def start_in_thread(fn):
    result = {}

    def run():
        try:
            result["value"] = fn()
        except Exception as e:  # noqa: BLE001
            result["error"] = e

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return t, result


def login(wg, setup):
    return warpgate_client(
        wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )


def test_admin_approval_holds_then_releases(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server, require_approval=True)
        thread, result = start_in_thread(
            lambda: login(winrm_wg, setup).run_cmd("echo", ["approved"])
        )
        approval = wait_for_pending_approval(
            api, setup.target.name, setup.user.username
        )
        assert approval.protocol == "WinRM"
        # Held: nothing reached the target and the client is still waiting.
        time.sleep(2)
        assert thread.is_alive(), "request was let through without approval"
        assert winrm_server.requests() == []

        api.approve_session(
            approval.id,
            sdk.ApproveSessionRequest(
                scope=sdk.ApprovalScope.ONCE, target=approval.target
            ),
        )
        thread.join(30)
        assert "error" not in result, result.get("error")
        assert (result["value"].rc, result["value"].stdout) == (0, b"approved\r\n")


def test_admin_approval_one_question_for_a_whole_shell(winrm_wg, winrm_server):
    """A shell lifecycle is several connections: one question, one release."""
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server, require_approval=True)
        threads = [
            start_in_thread(lambda: login(winrm_wg, setup).run_cmd("echo", ["x"]))
            for _ in range(2)
        ]
        approval = wait_for_pending_approval(
            api, setup.target.name, setup.user.username
        )
        time.sleep(2)
        held = [
            a
            for a in api.get_session_approvals()
            if a.target == setup.target.name and a.username == setup.user.username
        ]
        assert len(held) == 1, f"expected one question, got {len(held)}"
        api.approve_session(
            approval.id,
            sdk.ApproveSessionRequest(
                scope=sdk.ApprovalScope.ONCE, target=approval.target
            ),
        )
        for t, result in threads:
            t.join(30)
            assert "error" not in result, result.get("error")
            assert result["value"].rc == 0


def test_admin_rejection_stops_the_client(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server, require_approval=True)
        thread, result = start_in_thread(
            lambda: login(winrm_wg, setup).run_cmd("echo", ["no"])
        )
        approval = wait_for_pending_approval(
            api, setup.target.name, setup.user.username
        )
        api.reject_session(
            approval.id, sdk.RejectSessionRequest(target=approval.target)
        )
        thread.join(30)
        assert "error" in result, "a rejected client must not get a result"
        assert winrm_server.requests() == []


def test_ungated_target_is_not_held(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        assert login(winrm_wg, setup).run_cmd("echo", ["free"]).rc == 0
        assert_no_pending_approval(api, setup.target.name, setup.user.username, 1)


def test_web_user_approval_holds_then_releases(winrm_wg, winrm_server):
    base = f"https://localhost:{winrm_wg.http_port}"
    with admin_client(base) as api:
        setup = create_winrm_setup(api, winrm_server)
        api.update_user(
            setup.user.id,
            sdk.UserDataRequest(
                username=setup.user.username,
                credential_policy=sdk.UserRequireCredentialsPolicy(
                    winrm=[
                        sdk.CredentialKind.PASSWORD,
                        sdk.CredentialKind.WEBUSERAPPROVAL,
                    ]
                ),
            ),
        )
    thread, result = start_in_thread(
        lambda: login(winrm_wg, setup).run_cmd("echo", ["web"])
    )
    with requests.Session() as web:
        web.verify = False
        r = web.post(
            f"{base}/@warpgate/api/auth/login",
            json={"username": setup.user.username, "password": setup.password},
        )
        assert r.status_code == 201, r.text
        auth_id = None
        deadline = time.time() + 20
        while time.time() < deadline and auth_id is None:
            pending = [
                s
                for s in web.get(f"{base}/@warpgate/api/auth/web-auth-requests").json()
                if s["protocol"] == "WinRM"
            ]
            if pending:
                assert pending[0]["state"] == "WebUserApprovalNeeded"
                auth_id = pending[0]["id"]
            time.sleep(0.25)
        assert auth_id, "the WinRM login never became a pending web approval"
        assert thread.is_alive(), "request was let through without web approval"
        assert winrm_server.requests() == []
        r = web.post(
            f"{base}/@warpgate/api/auth/state/{auth_id}/approve",
            json={"scope": "Once"},
        )
        assert r.status_code == 200, r.text
    thread.join(30)
    assert "error" not in result, result.get("error")
    assert result["value"].rc == 0
