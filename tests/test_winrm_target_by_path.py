"""Target selection through the URL path, `/<target>/wsman`, like Kubernetes."""

from uuid import uuid4

import pytest

from .api_client import admin_client
from .winrm_client import (
    create_winrm_setup,
    warpgate_client,
)


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def test_target_in_path_plain_username(winrm_wg, winrm_server, setup):
    client = warpgate_client(
        winrm_wg,
        setup.user.username,
        setup.password,
        path=f"/{setup.target.name}/wsman",
    )
    res = client.run_cmd("echo", ["by-path"])
    assert (res.rc, res.stdout) == (0, b"by-path\r\n")
    # Warpgate forwards to the target's own /wsman, not the client's path.
    paths = {r["path"] for r in winrm_server.requests()}
    assert paths == {"/wsman"}


def test_target_in_path_pypsrp(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg,
        setup.user.username,
        setup.password,
        path=f"/{setup.target.name}/wsman",
    )
    assert client.pypsrp_script("Get-Date") == ["hello"]


def test_unknown_target_in_path(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg, setup.user.username, setup.password, path=f"/nope-{uuid4()}/wsman"
    )
    # Authenticated, but no such target: 403, not another 401 (which would send
    # a Basic client round again with the same credentials).
    assert client.identify().status_code == 403


def test_unknown_target_in_path_wrong_password_is_401(winrm_wg, setup):
    """A wrong password must not reveal whether the target exists."""
    unknown = warpgate_client(
        winrm_wg, setup.user.username, "wrong", path=f"/nope-{uuid4()}/wsman"
    )
    known = warpgate_client(
        winrm_wg, setup.user.username, "wrong", path=f"/{setup.target.name}/wsman"
    )
    assert unknown.identify().status_code == 401
    assert known.identify().status_code == 401


def test_bare_wsman_without_target_is_rejected(winrm_wg, setup):
    """No `user:target`, no path: Warpgate cannot know the target (403, not a
    challenge: the same credentials would fail again)."""
    client = warpgate_client(winrm_wg, setup.user.username, setup.password)
    assert client.identify().status_code == 403


def test_user_target_username_wins_over_missing_path(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    assert client.identify().status_code == 200
