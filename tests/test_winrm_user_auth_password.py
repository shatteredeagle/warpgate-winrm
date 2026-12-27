from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .winrm_client import (
    create_winrm_setup,
    warpgate_client,
    winrm_sessions,
)


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def test_password_user_target_runs_command(winrm_wg, winrm_server, setup):
    """Basic with `user:target` as the username and the user's password."""
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    res = client.run_cmd("echo", ["hello"])
    assert (res.rc, res.stdout) == (0, b"hello\r\n")
    # The target leg used the target's stored credentials, not the user's.
    first = next(r for r in winrm_server.requests() if r.get("auth") == "ok")
    assert "authorization" in {k.lower() for k in first["headers"]}
    assert len(winrm_sessions(setup.api, setup.user.username)) == 1


def test_wrong_password_rejected(winrm_wg, winrm_server, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", "wrong"
    )
    r = client.identify()
    assert r.status_code == 401
    assert 'Basic realm="WSMAN"' in r.headers["WWW-Authenticate"]
    # Nothing reached the target.
    assert winrm_server.requests() == []


def test_unknown_target_rejected(winrm_wg, winrm_server, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:no-such-target-{uuid4()}", setup.password
    )
    # Authenticated, so 403 (a wrong password would be 401 whatever the target).
    assert client.identify().status_code == 403
    assert winrm_server.requests() == []


def test_missing_credentials_get_a_basic_challenge(winrm_wg):
    r = warpgate_client(winrm_wg, "x", "y").post(auth=None)
    assert r.status_code == 401
    assert 'Basic realm="WSMAN"' in r.headers["WWW-Authenticate"]


def test_user_without_role_for_target_rejected(winrm_wg, winrm_server, setup):
    other = setup.api.create_user(sdk.CreateUserRequest(username=f"other-{uuid4()}"))
    setup.api.create_password_credential(
        other.id, sdk.NewPasswordCredential(password="123")
    )
    client = warpgate_client(winrm_wg, f"{other.username}:{setup.target.name}", "123")
    assert client.identify().status_code == 403
    assert winrm_server.requests() == []


def test_pypsrp_password(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    out, err, rc = client.pypsrp_execute_cmd("echo hi")
    assert (out, rc) == ("hi\r\n", 0)


def test_a_basic_login_in_use_stops_working_within_seconds_of_a_password_change(
    winrm_wg, winrm_server, setup
):
    """The login of a connection that is already open is checked again every few seconds: a
    changed password ends it with a 401 on the next request, it does not wait for a new
    connection."""
    import time

    import requests

    from .winrm_client import IDENTIFY_BODY, SOAP_CT, basic_header

    username = f"{setup.user.username}:{setup.target.name}"
    with requests.Session() as session:
        session.headers.update(
            {"Content-Type": SOAP_CT, "Authorization": basic_header(username, setup.password)}
        )
        url = f"https://127.0.0.1:{winrm_wg.winrm_port}/wsman"

        def identify():
            return session.post(url, data=IDENTIFY_BODY.encode(), verify=False, timeout=30)

        assert identify().status_code == 200
        for credential in setup.api.get_password_credentials(setup.user.id):
            setup.api.delete_password_credential(setup.user.id, credential.id)
        setup.api.create_password_credential(
            setup.user.id, sdk.NewPasswordCredential(password="changed-password")
        )
        changed = time.monotonic()
        statuses = []
        while time.monotonic() - changed < 20:
            statuses.append(identify().status_code)
            if statuses[-1] == 401:
                break
            time.sleep(0.5)
        elapsed = time.monotonic() - changed
        assert statuses[-1] == 401, statuses
        # the check is every 5 s; the bound leaves room for a slow machine
        assert elapsed < 12, elapsed
    # the new password works on a new connection
    assert (
        warpgate_client(winrm_wg, username, "changed-password").identify().status_code == 200
    )
