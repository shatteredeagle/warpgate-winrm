"""Self-tests of the fake WS-Man target (`winrm_fake_server`).

These prove the fake works with the two reference clients (pywinrm and pypsrp),
Basic over HTTPS, so the Warpgate-in-front tests can swap Warpgate in for it.
They do not need Warpgate and always run.
"""

import json
import time

import pytest


from .winrm_client import WinRMClient, basic_header  # noqa: E402


@pytest.fixture
def client(winrm_server):
    return WinRMClient(
        "127.0.0.1", winrm_server.port, winrm_server.username, winrm_server.password
    )


def test_identify(client):
    r = client.identify()
    assert r.status_code == 200
    assert "IdentifyResponse" in r.text


def test_unauthenticated_gets_basic_challenge(winrm_server, client):
    r = client.post(auth=None)
    assert r.status_code == 401
    assert r.headers["WWW-Authenticate"] == 'Basic realm="WSMAN"'
    r = client.post(auth=(winrm_server.username, "wrong"))
    assert r.status_code == 401


def test_pywinrm_protocol_shell_lifecycle(winrm_server, client):
    res = client.run_cmd("echo", ["hello"])
    assert res.rc == 0
    assert res.stdout == b"hello\r\n"
    assert winrm_server.actions() == [
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create",
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Command",
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive",
        "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Signal",
        "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete",
    ]


def test_pywinrm_session_run_cmd(client):
    r = client.run_cmd_session("ipconfig", ["/all"])
    assert r.status_code == 0
    assert r.std_out == b"hello\r\n"
    assert r.std_err == b""


def test_exit_code_and_stderr(client):
    res = client.run_cmd("exit", ["7"])
    assert res.rc == 7
    res = client.run_cmd("fail")
    assert (res.rc, res.stderr) == (1, b"fake failure\r\n")


def test_pywinrm_wrong_password(winrm_server):
    import winrm

    bad = WinRMClient("127.0.0.1", winrm_server.port, winrm_server.username, "nope")
    with pytest.raises(winrm.exceptions.InvalidCredentialsError):
        bad.run_cmd("echo", ["x"])


def test_pypsrp_execute_cmd(client):
    stdout, stderr, rc = client.pypsrp_execute_cmd("echo from-pypsrp")
    assert (stdout, stderr, rc) == ("from-pypsrp\r\n", "", 0)


def test_pypsrp_runspace_pool_and_pipeline(winrm_server, client):
    assert client.pypsrp_script("Get-Date") == ["hello"]
    resources = {
        r["resource_uri"] for r in winrm_server.requests() if r.get("resource_uri")
    }
    assert "http://schemas.microsoft.com/powershell/Microsoft.PowerShell" in resources


def test_request_log_has_headers_and_body(winrm_server, client):
    client.run_cmd("echo", ["logged"])
    reqs = winrm_server.requests()
    create = reqs[0]
    assert create["method"] == "POST"
    assert create["headers"]["Authorization"] == basic_header(
        winrm_server.username, winrm_server.password
    )
    assert "ShellId" not in create["body"] and "rsp:Shell" in create["body"]
    cmd = next(r for r in reqs if r["action"].endswith("/Command"))
    assert "logged" in cmd["body"]
    assert all(json.dumps(r) for r in reqs)


def test_fault_response(winrm_server, client):
    import winrm

    winrm_server.control(
        faults={
            "/Command": {
                "subcode": "w:InternalError",
                "reason": "boom",
                "wsman_code": "2150858770",
            }
        }
    )
    with pytest.raises((winrm.exceptions.WinRMError, winrm.exceptions.WSManFaultError)):
        client.run_cmd("echo", ["x"])
    fault_req = next(r for r in winrm_server.requests() if r.get("fault"))
    assert fault_req["status"] == 500


def test_slow_receive(winrm_server, client):
    winrm_server.control(receive_delay=1.5)
    t0 = time.monotonic()
    res = client.run_cmd("echo", ["slow"])
    assert time.monotonic() - t0 >= 1.5
    assert res.stdout == b"slow\r\n"
    r = next(r for r in winrm_server.requests() if r["action"].endswith("/Receive"))
    assert r["done_ts"] - r["ts"] >= 1.5


def test_shell_table_counts_creates_and_deletes(winrm_server, client):
    import winrm

    p = client.pywinrm_protocol()
    shell_id = p.open_shell()
    assert shell_id.upper() in winrm_server.shell_ids()
    assert winrm_server.created_shells() == [shell_id.upper()]
    p.close_shell(shell_id)
    assert shell_id.upper() not in winrm_server.shell_ids()
    assert winrm_server.delete_count(shell_id) == 1
    # a second Delete is a fault on the target and is not counted
    with pytest.raises((winrm.exceptions.WinRMError, winrm.exceptions.WSManFaultError)):
        p.close_shell(shell_id)
    assert winrm_server.delete_count(shell_id) == 1


def test_dropped_action_closes_the_connection(winrm_server, client):
    import winrm

    winrm_server.control(drop=["/Command"])
    with pytest.raises(Exception):
        client.run_cmd("echo", ["x"])
    drops = [r for r in winrm_server.requests() if r.get("dropped")]
    assert drops and drops[0]["action"].endswith("/Command")
    winrm_server.control(drop=[])
    assert client.run_cmd("echo", ["back"]).stdout == b"back\r\n"
