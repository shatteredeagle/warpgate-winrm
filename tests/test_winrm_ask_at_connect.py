"""WinRM targets whose Windows password is supplied by the user at connect time ("Ask at
connect"): `PUT /<target>/warpgate/credential` over the TLS listener, then an ordinary WS-Man
client. Warpgate keeps the password in memory only; the fake target (`winrm_fake_server`) logs
every Authorization header it receives, so the tests see exactly what Warpgate sent upstream.

A canary password with `:`, quotes, `%`, a backslash and non-ASCII characters is used where the
secret must not leak."""

import base64
import hashlib
import ssl
import os
import shutil
import subprocess
import json
import time
import uuid
from pathlib import Path

import pytest
import requests
from winrm.exceptions import WinRMError

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_client import (
    AUDIT_CREDENTIAL_SUPPLIED,
    AUDIT_CREDENTIAL_USED,
    AUDIT_CREDENTIAL_WIPED,
    AUDIT_REQUEST_BLOCKED,
    AUDIT_SHELL_CLEANUP,
    WIPE_EXPLICIT,
    WIPE_KILL,
    WIPE_TARGET_REFUSED,
    WIPE_TTL,
    WinRMSetup,
    audit_entries,
    basic_header,
    live_session,
    log_value,
    wait_for,
    wait_for_audit_event,
    wait_for_status_other_than,
    warpgate_client,
)
from .winrm_conftest import start_winrm_server

# Special characters on purpose: JSON escaping, Basic's colon split, percent coding, UTF-8
CANARY_PREFIX = 'Cn:"q\'u%41\\é✓<>'

NO_CREDENTIAL = "Connect-WarpgateSession"


def canary() -> str:
    return CANARY_PREFIX + uuid.uuid4().hex


@pytest.fixture
def canary_server(processes: ProcessManager):
    """A fake target whose password is a fresh canary."""
    server = start_winrm_server(processes, password=canary())
    return server


def server_cert_sha256(server):
    der = ssl.PEM_cert_to_DER_cert(Path(server.cert_path).read_text())
    return hashlib.sha256(der).hexdigest()


def ask_target_request(name, server, *, ttl_minutes=None, username=""):
    """An ask-at-connect target on the fake server. `username` empty: the user names the account
    when supplying."""
    auth = sdk.WinRmTargetAuth(
        sdk.WinRmTargetAuthWinRmTargetAskAuth(
            kind="AskAtConnect",
            protocol=sdk.WinRmAskProtocol.BASIC,
            ttl_minutes=ttl_minutes,
        )
    )
    options = sdk.TargetOptions(
        sdk.TargetOptionsTargetWinRmOptions(
            kind="WinRm",
            host="127.0.0.1",
            port=server.port,
            username=username,
            auth=auth,
            tls=sdk.TargetWinRmOptionsTls(
                mode=sdk.TlsMode.PREFERRED,
                verify=False,
                # ask at connect needs a checked certificate: pin the fake server's self-signed one
                pinned_sha256=[server_cert_sha256(server)],
            ),
            allow_wmi=False,
        )
    )
    return sdk.TargetDataRequest(
        name=name,
        require_approval=False,
        ticket_requests_disabled=False,
        ticket_require_approval=False,
        options=options,
    )


def make_user(api, role, password="123"):
    user = api.create_user(sdk.CreateUserRequest(username=f"ask-user-{uuid.uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.create_password_credential(
        user.id, sdk.NewPasswordCredential(password=password)
    )
    return user


def ask_setup(api, server, **target_kwargs) -> WinRMSetup:
    """A role, a user with a Warpgate password and an ask-at-connect target both belong to."""
    role = api.create_role(sdk.RoleDataRequest(name=f"ask-role-{uuid.uuid4()}"))
    user = make_user(api, role)
    target = api.create_target(
        ask_target_request(f"ask-{uuid.uuid4()}", server, **target_kwargs)
    )
    api.add_target_role(target.id, role.id)
    return WinRMSetup(api, user, "123", target, role)


def credential_url(wg, target, scheme="https", port=None) -> str:
    return f"{scheme}://127.0.0.1:{port or wg.winrm_port}/{target.name}/warpgate/credential"


def supply(wg, setup, password, *, user=None, account="winuser", body=None, **kw):
    """The wrapper's request: PUT with the Warpgate login as Basic."""
    user = user or setup.user
    payload = body if body is not None else {"username": account, "password": password}
    return requests.put(
        credential_url(wg, setup.target),
        json=payload,
        auth=(user.username, setup.password),
        verify=False,
        timeout=30,
        **kw,
    )


def status(wg, setup, user=None):
    r = requests.get(
        credential_url(wg, setup.target),
        auth=((user or setup.user).username, setup.password),
        verify=False,
        timeout=30,
    )
    assert r.status_code == 200, r.text
    return r


def drop(wg, setup, user=None):
    return requests.delete(
        credential_url(wg, setup.target),
        auth=((user or setup.user).username, setup.password),
        verify=False,
        timeout=30,
    )


def client_for(wg, setup, user=None):
    """A WS-Man client that picks the target in the URL path, like the wrapper's PSSession."""
    return warpgate_client(
        wg,
        (user or setup.user).username,
        setup.password,
        path=f"/{setup.target.name}/wsman",
    )


def run_ps(client, script="1"):
    return client.pypsrp_script(script)


def fault_text(exc) -> str:
    return str(exc) + repr(getattr(exc, "response", ""))


def target_requests(server):
    """The shell requests the target saw (everything but the control channel)."""
    return [r for r in server.requests() if r.get("path") != "/__control"]


def authorization_of(request):
    """The Authorization header of a logged request (the case of the name is the sender's)."""
    for name, value in request["headers"].items():
        if name.lower() == "authorization":
            return value
    return None


def authorization_values(server):
    return {
        authorization_of(r) for r in target_requests(server) if r.get("auth") == "ok"
    }


def basic(server, password=None):
    return basic_header(server.username, password or server.password)


# -- 1. supply, then a client works ------------------------------------------------------------


def test_supply_then_a_command_runs_with_the_supplied_password(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        r = supply(winrm_wg, setup, canary_server.password)
        assert r.status_code == 200, r.text
        held = r.json()
        assert held["held"] is True and held["account"] == "winuser"
        assert held["replaced"] is False
        # the verification at supply: one Identify, answered 200 for the right password
        assert "Identify" in canary_server.actions()

        out = run_ps(client_for(winrm_wg, setup), "1")
        assert out[0] is not None
        # the supplied password was the Authorization of every request that reached the target
        assert authorization_values(canary_server) == {basic(canary_server)}
        assert len(target_requests(canary_server)) >= 4

        entry = wait_for_audit_event(api, setup.user.username, AUDIT_CREDENTIAL_SUPPLIED)
        assert log_value(entry, "account") == "winuser"


# -- 2. nothing supplied -----------------------------------------------------------------------


def test_without_a_credential_the_fault_names_the_wrapper(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        before = len(target_requests(canary_server))
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup))
        assert NO_CREDENTIAL in fault_text(fault.value)
        assert setup.target.name in fault_text(fault.value)
        # an HTTP 500 SOAP fault, not a 401 that makes PowerShell ask again
        assert "401" not in str(fault.value)
        assert len(target_requests(canary_server)) == before
        assert status(winrm_wg, setup).json() == {"held": False}


# -- 3. wrong password at supply ---------------------------------------------------------------


def test_a_wrong_password_is_refused_at_supply_and_nothing_is_stored(
    winrm_wg, canary_server
):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        wrong = canary()
        r = supply(winrm_wg, setup, wrong)
        assert r.status_code == 403, r.text
        body = r.json()
        assert body["code"] == "target_refused" and body["error"] == "target_refused"
        assert body["message"]
        assert wrong not in r.text
        assert status(winrm_wg, setup).json() == {"held": False}
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup))
        assert NO_CREDENTIAL in fault_text(fault.value)
        # the target saw the wrong password once (the verification) and never a shell request
        assert not any(
            (a or "").endswith("/Create") for a in canary_server.actions()
        )
        rows = audit_entries(api, setup.user.username, AUDIT_CREDENTIAL_SUPPLIED)
        assert rows == []


# -- 4. the target refuses mid-session ---------------------------------------------------------


def test_a_refusal_by_the_target_mid_session_wipes_the_credential(
    winrm_wg, canary_server
):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200
        client = client_for(winrm_wg, setup)
        run_ps(client)

        # the account's password changes on the target
        canary_server.control(password=canary())
        with pytest.raises(Exception) as fault:
            run_ps(client)
        text = fault_text(fault.value)
        assert "refused" in text.lower()
        assert canary_server.password not in text
        wait_for(
            lambda: not status(winrm_wg, setup).json()["held"], "the credential to be wiped"
        )
        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CREDENTIAL_WIPED, reason=WIPE_TARGET_REFUSED
        )
        assert entry

        # whatever the target accepts now, nothing more is sent for this credential
        canary_server.control(password=canary_server.password)
        seen = len(target_requests(canary_server))
        for _ in range(2):
            with pytest.raises(Exception) as again:
                run_ps(client_for(winrm_wg, setup))
            assert NO_CREDENTIAL in fault_text(again.value)
        assert len(target_requests(canary_server)) == seen


# -- 5. DELETE ---------------------------------------------------------------------------------


def test_delete_wipes_the_credential(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200
        run_ps(client_for(winrm_wg, setup))

        r = drop(winrm_wg, setup)
        assert r.status_code == 200 and r.json() == {"held": False, "wiped": True}
        assert status(winrm_wg, setup).json() == {"held": False}
        seen = len(target_requests(canary_server))
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup))
        assert NO_CREDENTIAL in fault_text(fault.value)
        assert len(target_requests(canary_server)) == seen
        # wiping nothing is not an error
        again = drop(winrm_wg, setup)
        assert again.status_code == 200 and again.json() == {"held": False, "wiped": False}
        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CREDENTIAL_WIPED, reason=WIPE_EXPLICIT
        )
        assert entry
        # other methods: 405 with the allowed list
        other = requests.post(
            credential_url(winrm_wg, setup.target),
            auth=(setup.user.username, setup.password),
            verify=False,
            timeout=30,
        )
        assert other.status_code == 405 and "PUT" in other.headers["Allow"]


# -- 6. GET never shows the value --------------------------------------------------------------


def test_status_never_returns_the_value(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server, ttl_minutes=30)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200
        r = status(winrm_wg, setup)
        body = r.json()
        assert set(body) == {"held", "account", "supplied_at", "expires_at"}
        assert body["held"] is True and body["account"] == "winuser"
        assert canary_server.password not in r.text
        assert "password" not in r.text.lower()
        # the PUT answer does not carry it either
        again = supply(winrm_wg, setup, canary_server.password)
        assert canary_server.password not in again.text and "password" not in again.text
        # the body takes exactly username and password
        extra = supply(
            winrm_wg,
            setup,
            None,
            body={"username": "winuser", "password": "x", "ttl_minutes": 5},
        )
        assert extra.status_code == 400 and extra.json()["code"] == "bad_body"


# -- 7. second supply replaces -----------------------------------------------------------------


def test_a_second_supply_replaces_the_password(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        first = canary_server.password
        assert supply(winrm_wg, setup, first).status_code == 200
        run_ps(client_for(winrm_wg, setup))

        second = canary()
        canary_server.control(password=second)
        r = supply(winrm_wg, setup, second)
        assert r.status_code == 200 and r.json()["replaced"] is True
        run_ps(client_for(winrm_wg, setup))
        last = [
            q for q in target_requests(canary_server) if q.get("auth") == "ok"
        ][-1]
        assert authorization_of(last) == basic(canary_server, second)


# -- 8. Disconnect refused ---------------------------------------------------------------------


def test_disconnect_is_refused_and_the_shell_stays_attached(winrm_wg, canary_server):
    from .winrm_cluster import SHELL_NS, wsman_call

    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200
        client = client_for(winrm_wg, setup)
        p = client.pywinrm_protocol()
        shell_id = p.open_shell()
        r = wsman_call(client, "Disconnect", shell_id)
        assert r.status_code == 500, r.text
        assert "Disconnect" in r.text or "disconnect" in r.text
        assert NO_CREDENTIAL not in r.text or "Warpgate" in r.text
        # the target never saw it and the shell is still usable
        assert not any((a or "").endswith("/Disconnect") for a in canary_server.actions())
        assert shell_id.upper() in canary_server.shell_ids()
        assert canary_server.control()["disconnected"] == []
        command = p.run_command(shell_id, "echo", ["still-here"])
        out, _, rc = p.get_command_output(shell_id, command)
        assert rc == 0 and b"still-here" in out
        p.cleanup_command(shell_id, command)
        p.close_shell(shell_id)
        rows = audit_entries(api, setup.user.username, AUDIT_REQUEST_BLOCKED)
        assert rows


def test_a_refused_disconnect_ends_the_pending_receive_of_the_shell(
    winrm_wg, canary_server
):
    """Windows PowerShell 5.1 keeps `Disconnect-PSSession` in `Disconnecting` until its own
    outstanding Receive has come back: a real server ends it with a fault ("the stream is
    currently disconnected", code 2150859230) when it disconnects the shell, so the refusal does
    too, at once and not when the target's long poll runs out."""
    import threading

    from .winrm_cluster import wsman_call

    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200
        client = client_for(winrm_wg, setup)
        p = client.pywinrm_protocol()
        shell_id = p.open_shell()
        command_id = p.run_command(shell_id, "slowcmd", [])
        canary_server.control(receive_delay=60)
        answer = {}

        def poll():
            t0 = time.monotonic()
            try:
                answer["response"] = wsman_call(
                    client,
                    "Receive",
                    shell_id,
                    f'<rsp:Receive><rsp:DesiredStream CommandId="{command_id}">'
                    "stdout stderr</rsp:DesiredStream></rsp:Receive>",
                    timeout=50,
                )
            except Exception as error:  # noqa: BLE001
                answer["error"] = error
            answer["seconds"] = time.monotonic() - t0

        thread = threading.Thread(target=poll)
        thread.start()
        # the target logs a Receive when it answers: give the request time to reach the poll
        time.sleep(2)
        r = wsman_call(client, "Disconnect", shell_id)
        assert r.status_code == 500, r.text
        thread.join(15)
        assert not thread.is_alive(), "the pending Receive was not ended"
        assert "error" not in answer, answer
        assert answer["seconds"] < 10, answer
        assert answer["response"].status_code == 500
        assert "2150859230" in answer["response"].text, answer["response"].text
        assert "w:TimedOut" not in answer["response"].text
        # the shell is usable and the target never saw a Disconnect
        canary_server.control(receive_delay=0)
        assert not any((a or "").endswith("/Disconnect") for a in canary_server.actions())
        assert shell_id.upper() in canary_server.shell_ids()
        command = p.run_command(shell_id, "echo", ["still-here"])
        out, _, rc = p.get_command_output(shell_id, command)
        assert rc == 0 and b"still-here" in out
        p.close_shell(shell_id)


# -- 9. session end: cleanup first, then the wipe ----------------------------------------------


@pytest.mark.slow
def test_a_killed_session_cleans_the_shell_before_the_credential_is_wiped(
    winrm_wg, canary_server
):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200
        client = client_for(winrm_wg, setup)
        p = client.pywinrm_protocol()
        shell_id = p.open_shell()
        command = p.run_command(shell_id, "echo", ["x"])
        p.get_command_output(shell_id, command)
        assert shell_id.upper() in canary_server.shell_ids()

        api.close_session(live_session(api, setup.user.username).id)

        wait_for(
            lambda: canary_server.delete_count(shell_id) > 0,
            "the Delete of the shell on the target",
            timeout=60,
        )
        deletes = [
            r
            for r in target_requests(canary_server)
            if (r.get("action") or "").endswith("/Delete")
        ]
        # the cleanup ran with the supplied password (the wipe waits for it)
        assert authorization_of(deletes[0]) == basic(canary_server)
        assert shell_id.upper() not in canary_server.shell_ids()
        wiped = wait_for_audit_event(
            api, setup.user.username, AUDIT_CREDENTIAL_WIPED, timeout=60
        )
        assert log_value(wiped, "reason") == WIPE_KILL
        cleanup = wait_for_audit_event(
            api, setup.user.username, AUDIT_SHELL_CLEANUP, shell_id=shell_id.upper()
        )
        assert log_value(cleanup, "outcome") == "ok"
        # the target saw the Delete before the wipe was audited
        assert deletes[0]["ts"] <= wiped.timestamp.timestamp() + 1

        # supplied, used and wiped, in that order
        supplied = wait_for_audit_event(api, setup.user.username, AUDIT_CREDENTIAL_SUPPLIED)
        used = wait_for_audit_event(api, setup.user.username, AUDIT_CREDENTIAL_USED)
        assert supplied.timestamp <= used.timestamp <= wiped.timestamp
        # a killed session leaves a short refusal window for its user
        held = wait_for_status_other_than(
            lambda: requests.get(
                credential_url(winrm_wg, setup.target),
                auth=(setup.user.username, setup.password),
                verify=False,
                timeout=30,
            ),
            503,
        )
        assert held.json() == {"held": False}
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup))
        assert NO_CREDENTIAL in fault_text(fault.value)


# -- 10. kill-switch ---------------------------------------------------------------------------


def test_the_kill_switch_refuses_new_supplies(processes: ProcessManager, canary_server):
    wg = processes.start_wg(
        winrm=True, config_patch={"winrm": {"ask_at_connect_enabled": False}}
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(
                login_protection_enabled=False, lp_ip_max_attempts=1_000_000
            )
        )
        setup = ask_setup(api, canary_server)
        r = supply(wg, setup, canary_server.password)
        assert r.status_code == 403 and r.json()["code"] == "disabled", r.text
        assert canary_server.password not in r.text
        # status still answers
        assert status(wg, setup).json() == {"held": False}
        with pytest.raises(Exception) as fault:
            run_ps(client_for(wg, setup))
        assert "Warpgate" in fault_text(fault.value)
        assert not target_requests(canary_server)


# -- 11. two users -----------------------------------------------------------------------------


def test_each_warpgate_user_has_a_cell_of_their_own(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        other = make_user(api, setup.role)
        assert supply(winrm_wg, setup, canary_server.password).status_code == 200

        # the other user has no cell: a request faults and nothing reaches the target
        seen = len(target_requests(canary_server))
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup, other))
        assert NO_CREDENTIAL in fault_text(fault.value)
        assert len(target_requests(canary_server)) == seen
        assert status(winrm_wg, setup, other).json() == {"held": False}
        assert status(winrm_wg, setup).json()["held"] is True

        # each supplies their own and wipes their own
        assert supply(winrm_wg, setup, canary_server.password, user=other).status_code == 200
        run_ps(client_for(winrm_wg, setup, other))
        run_ps(client_for(winrm_wg, setup))
        assert drop(winrm_wg, setup).json()["wiped"] is True
        assert status(winrm_wg, setup, other).json()["held"] is True
        run_ps(client_for(winrm_wg, setup, other))
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup))
        assert NO_CREDENTIAL in fault_text(fault.value)


# -- 12. plain HTTP ----------------------------------------------------------------------------


def test_the_plain_http_listener_refuses_the_supply(processes: ProcessManager, canary_server):
    http_port = alloc_port()
    wg = processes.start_wg(
        winrm=True, config_patch={"winrm": {"http_listen": f"127.0.0.1:{http_port}"}}
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    wait_port(http_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(
                login_protection_enabled=False, lp_ip_max_attempts=1_000_000
            )
        )
        setup = ask_setup(api, canary_server)
        r = requests.put(
            credential_url(wg, setup.target, scheme="http", port=http_port),
            json={"username": "winuser", "password": canary_server.password},
            auth=(setup.user.username, setup.password),
            timeout=30,
        )
        assert r.status_code == 403 and r.json()["code"] == "tls_required", r.text
        assert canary_server.password not in r.text
        assert not target_requests(canary_server)
        assert status(wg, setup).json() == {"held": False}


# -- 13. TTL -----------------------------------------------------------------------------------


@pytest.mark.slow
def test_the_time_limit_wipes_the_credential(winrm_wg, canary_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server, ttl_minutes=1)
        r = supply(winrm_wg, setup, canary_server.password)
        assert r.status_code == 200
        run_ps(client_for(winrm_wg, setup))
        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CREDENTIAL_WIPED, reason=WIPE_TTL, timeout=150
        )
        assert entry
        seen = len(target_requests(canary_server))
        with pytest.raises(Exception) as fault:
            run_ps(client_for(winrm_wg, setup))
        assert NO_CREDENTIAL in fault_text(fault.value)
        assert "expired" in fault_text(fault.value) or "not held" in fault_text(fault.value) or "no Windows credential" in fault_text(fault.value)
        assert len(target_requests(canary_server)) == seen


# -- 14. canary --------------------------------------------------------------------------------


def secret_forms(secret: str):
    """The password as it could appear: plain, JSON-escaped, percent-coded, base64 (alone and as
    the Basic credentials)."""
    raw = secret.encode()
    forms = {
        "plain": secret,
        "json": json.dumps(secret)[1:-1],
        "json-ascii": json.dumps(secret, ensure_ascii=True)[1:-1],
        "tail": secret[len(CANARY_PREFIX) :],
    }
    for offset in range(3):
        padded = b"x" * offset + b"winuser:" + raw
        encoded = base64.b64encode(padded).decode()
        # a base64 window that does not depend on the neighbouring bytes
        forms[f"b64+{offset}"] = encoded[8:-4]
        forms[f"b64raw+{offset}"] = base64.b64encode(b"y" * offset + raw).decode()[8:-4]
    return forms


def scan_tree(root, forms) -> list:
    found = []
    needles = {name: value.encode() for name, value in forms.items()}
    for path in root.rglob("*"):
        if not path.is_file():
            continue
        try:
            data = path.read_bytes()
        except OSError:
            continue
        for name, needle in needles.items():
            if needle in data:
                found.append((str(path), name))
    return found


@pytest.mark.slow
def test_the_password_appears_nowhere_it_should_not(winrm_wg_alone, canary_server):
    wg = winrm_wg_alone
    secret = canary_server.password
    forms = secret_forms(secret)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        wrong = canary()
        answers = [supply(wg, setup, wrong)]
        answers.append(supply(wg, setup, secret, body={"username": "winuser", "password": secret, "x": 1}))
        answers.append(supply(wg, setup, secret))
        client = client_for(wg, setup)
        run_ps(client)
        answers.append(status(wg, setup))
        # a replacement, a target refusal and an explicit wipe: every path that handles the value
        assert supply(wg, setup, secret).status_code == 200
        canary_server.control(password=canary())
        with pytest.raises(Exception) as fault:
            run_ps(client)
        answers_text = [a.text for a in answers] + [fault_text(fault.value)]
        canary_server.control(password=secret)
        assert supply(wg, setup, secret).status_code == 200
        explicit = drop(wg, setup)
        assert explicit.status_code == 200
        answers_text.append(explicit.text)
        assert supply(wg, setup, secret).status_code == 200
        shell = client.pywinrm_protocol()
        shell_id = shell.open_shell()
        api.close_session(live_session(api, setup.user.username).id)
        wait_for(lambda: canary_server.delete_count(shell_id) > 0, "the cleanup", timeout=60)
        wait_for_audit_event(
            api, setup.user.username, AUDIT_CREDENTIAL_WIPED, reason=WIPE_KILL, timeout=60
        )

        # HTTP answers
        for text in answers_text:
            for name, form in forms.items():
                assert form not in text, f"{name} in an answer"
        # the gateway's own log
        log = wg.log_path.read_text(errors="replace")
        assert log, "the gateway log is empty: the test cannot see it"
        for name, form in forms.items():
            assert form not in log, f"{name} in the gateway log"
        # audit rows (the whole admin view of them), sessions and recordings metadata
        entries = api.get_logs(sdk.GetLogsRequest(username=setup.user.username, limit=500))
        dump = json.dumps([e.to_dict() for e in entries], default=str)
        assert AUDIT_CREDENTIAL_SUPPLIED in dump
        for name, form in forms.items():
            assert form not in dump, f"{name} in an audit row"
        for session in api.get_sessions(username=setup.user.username).items:
            meta = json.dumps(session.to_dict(), default=str)
            recordings = json.dumps(
                [r.to_dict() for r in api.get_session_recordings(session.id)], default=str
            )
            for name, form in forms.items():
                assert form not in meta + recordings, f"{name} in session or recording data"
        # and on the gateway's disk: database, recordings, config
        assert scan_tree(wg.config_path.parent, forms) == []

    # the target saw it only as the Basic header it expects, never in a body
    for r in target_requests(canary_server):
        without_auth = json.dumps(
            {k: v for k, v in r.items() if k != "headers"}
            | {
                "headers": {
                    k: v for k, v in r["headers"].items() if k.lower() != "authorization"
                }
            }
        )
        assert secret not in without_auth and forms["json"] not in without_auth
    assert basic(canary_server, secret) in authorization_values(canary_server)


# -- 15. cluster -------------------------------------------------------------------------------


def test_a_cluster_of_two_nodes_refuses_the_supply(winrm_cluster):
    with winrm_cluster.api() as api:
        setup = winrm_cluster.setup(api)
        # the cluster fixture builds a stored-password target: make an ask target on the same server
        target = api.create_target(
            ask_target_request(f"ask-{uuid.uuid4()}", winrm_cluster.server)
        )
        api.add_target_role(target.id, setup.role.id)
        ask = WinRMSetup(api, setup.user, setup.password, target, setup.role)
        for node in winrm_cluster.nodes:
            r = supply(node, ask, winrm_cluster.server.password)
            assert r.status_code == 409, r.text
            body = r.json()
            assert body["code"] == "cluster_mode"
            assert "several" in body["message"] or "node" in body["message"]
            assert winrm_cluster.server.password not in r.text
        assert not target_requests(winrm_cluster.server)


# -- the wrapper (docs/winrm/Connect-WarpgateSession.ps1) ---------------------------------------

WRAPPER = Path(__file__).resolve().parent.parent / "docs" / "winrm" / "Connect-WarpgateSession.ps1"


def pwsh():
    """PowerShell 7 (`WARPGATE_TEST_PWSH` or `pwsh` on the path), or a skip. On Linux it cannot open
    a WSMan PSSession, so the tests replace New-PSSession where they need one to succeed."""
    exe = os.environ.get("WARPGATE_TEST_PWSH") or shutil.which("pwsh")
    if not exe:
        pytest.skip("no PowerShell 7 (set WARPGATE_TEST_PWSH)")
    return exe


def run_wrapper(wg, setup, script, secret, tmp_path, **env):
    """Runs `script` in PowerShell 7 with the wrapper loaded, `$wg` the Warpgate login and
    `$target` the target. Returns (output, transcript)."""
    transcript = tmp_path / f"{uuid.uuid4()}.transcript"
    prelude = f"""
$ErrorActionPreference = 'Continue'
Start-Transcript -Path '{transcript}' | Out-Null
. '{WRAPPER}'
$wg = [pscredential]::new($env:WG_USER, (ConvertTo-SecureString $env:WG_PASS -AsPlainText -Force))
$target = '{setup.target.name}'
$common = @{{ Server = '127.0.0.1'; Port = {wg.winrm_port}; SkipCertificateCheck = $true }}
"""
    done = subprocess.run(
        [pwsh(), "-NoProfile", "-NonInteractive", "-Command", prelude + script + "\nStop-Transcript | Out-Null"],
        capture_output=True,
        text=True,
        timeout=180,
        env={
            **os.environ,
            "DOTNET_SYSTEM_GLOBALIZATION_INVARIANT": "1",
            "WG_USER": setup.user.username,
            "WG_PASS": setup.password,
            "CANARY": secret,
            **env,
        },
    )
    out = done.stdout + done.stderr
    text = transcript.read_text(errors="replace") if transcript.exists() else ""
    return out, text


STUB_SESSION = """
function New-PSSession { [CmdletBinding()] param($ComputerName, $Port, [switch]$UseSSL, $Authentication, $Credential,
    $ApplicationName, $SessionOption) [pscustomobject]@{ InstanceId = [guid]::NewGuid(); App = $ApplicationName; Port = $Port; Auth = $Authentication } }
"""


def no_secret(secret, *texts):
    forms = secret_forms(secret)
    for text in texts:
        for name, form in forms.items():
            assert form not in text, f"{name} in the wrapper's output"


def test_wrapper_supplies_prints_errors_and_leaves_no_secret(
    winrm_wg, canary_server, tmp_path
):
    secret = canary_server.password
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        script = STUB_SESSION + """
$s = Connect-WarpgateSession -Target $target -TargetUserName winuser -TargetPasswordScript { $env:CANARY } -WarpgateCredential $wg @common -Verbose -Debug:$false
"SESSION app=$($s.App) auth=$($s.Auth)"
$st = Get-WarpgateCredentialStatus -Target $target -WarpgateCredential $wg @common
"HELD $($st.Held) $($st.Account)"
# a wrong password: the server's message, once
$bad = [pscredential]::new('winuser', (ConvertTo-SecureString 'not-the-password' -AsPlainText -Force))
$r = Connect-WarpgateSession -Target $target -TargetCredential $bad -WarpgateCredential $wg @common 2>&1
"ERR $r"
# a target that does not exist
$r = Connect-WarpgateSession -Target no-such-target -TargetCredential $bad -WarpgateCredential $wg @common 2>&1
"ERR2 $r"
Disconnect-WarpgateSession -Target $target -WarpgateCredential $wg @common -Verbose
$st = Get-WarpgateCredentialStatus -Target $target -WarpgateCredential $wg @common
"HELD-AFTER $($st.Held)"
"""
        out, transcript = run_wrapper(winrm_wg, setup, script, secret, tmp_path)
        assert f"SESSION app={setup.target.name}/wsman auth=Basic" in out, out
        assert "HELD True winuser" in out, out
        assert "Warpgate refused (403 target_refused)" in out, out
        assert "Warpgate refused (403 target_not_allowed)" in out, out
        assert "HELD-AFTER False" in out, out
        assert "not-the-password" not in out
        no_secret(secret, out, transcript)
        # the target saw the password as the Basic credentials, and in no request body
        assert basic(canary_server) in authorization_values(canary_server)
        entry = wait_for_audit_event(api, setup.user.username, AUDIT_CREDENTIAL_SUPPLIED)
        assert log_value(entry, "account") == "winuser"


def test_wrapper_takes_the_password_back_when_the_session_cannot_be_opened(
    winrm_wg, canary_server, tmp_path
):
    secret = canary_server.password
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        script = """
function New-PSSession { throw 'the session could not be opened (stub)' }
$cred = [pscredential]::new('winuser', (ConvertTo-SecureString $env:CANARY -AsPlainText -Force))
$r = Connect-WarpgateSession -Target $target -TargetCredential $cred -WarpgateCredential $wg @common 2>&1
"ERR $r"
$st = Get-WarpgateCredentialStatus -Target $target -WarpgateCredential $wg @common
"HELD-AFTER $($st.Held)"
"""
        out, transcript = run_wrapper(winrm_wg, setup, script, secret, tmp_path)
        assert "the password was accepted but the session could not be opened" in out.lower(), out
        assert "HELD-AFTER False" in out, out
        no_secret(secret, out, transcript)
        wait_for_audit_event(
            api, setup.user.username, AUDIT_CREDENTIAL_WIPED, reason=WIPE_EXPLICIT
        )


def test_wrapper_says_what_went_wrong_without_the_server(winrm_wg, canary_server, tmp_path):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = ask_setup(api, canary_server)
        script = """
$cred = [pscredential]::new('winuser', (ConvertTo-SecureString 'x' -AsPlainText -Force))
$r = Connect-WarpgateSession -Target $target -TargetCredential $cred -WarpgateCredential $wg -Server 127.0.0.1 -Port 1 -SkipCertificateCheck 2>&1
"ERR $r"
# no -SkipCertificateCheck: the self-signed certificate is refused and nothing is sent
$r = Connect-WarpgateSession -Target $target -TargetCredential $cred -WarpgateCredential $wg -Server 127.0.0.1 -Port %d 2>&1
"ERR2 $r"
""" % winrm_wg.winrm_port
        out, _ = run_wrapper(winrm_wg, setup, script, canary_server.password, tmp_path)
        assert "Could not reach Warpgate" in out, out
        assert out.count("Could not reach Warpgate") == 2, out
