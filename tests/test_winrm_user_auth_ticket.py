from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .winrm_client import (
    create_winrm_setup,
    wait_for_status_other_than,
    warpgate_client,
    winrm_sessions,
)


@pytest.fixture
def ticket_setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        # No password: only the ticket grants access.
        user = api.create_user(
            sdk.CreateUserRequest(username=f"winrm-ticket-{uuid4()}")
        )
        setup = create_winrm_setup(api, winrm_server)
        yield api, user, setup.target


def ticket(api, user, target, **kwargs):
    return api.create_ticket(
        sdk.CreateTicketRequest(
            username=user.username, target_name=target.name, **kwargs
        )
    )


def test_ticket_as_username(winrm_wg, winrm_server, ticket_setup):
    api, user, target = ticket_setup
    secret = ticket(api, user, target).secret
    # As for RDP and SSH: `ticket-<secret>` is the username, the password is unused.
    client = warpgate_client(winrm_wg, f"ticket-{secret}", "x")
    res = client.run_cmd("echo", ["hello"])
    assert (res.rc, res.stdout) == (0, b"hello\r\n")
    assert len(winrm_sessions(api, user.username)) == 1


def test_ticket_as_password(winrm_wg, ticket_setup):
    """`ticket-<secret>` may also come as the Basic password, with any username."""
    api, user, target = ticket_setup
    secret = ticket(api, user, target).secret
    client = warpgate_client(winrm_wg, "whoever", f"ticket-{secret}")
    res = client.run_cmd("echo", ["pw-form"])
    assert (res.rc, res.stdout) == (0, b"pw-form\r\n")
    sessions = winrm_sessions(api, user.username)
    assert len(sessions) == 1


def test_ticket_with_pypsrp(winrm_wg, ticket_setup):
    api, user, target = ticket_setup
    secret = ticket(api, user, target).secret
    out, err, rc = warpgate_client(
        winrm_wg, f"ticket-{secret}", "x"
    ).pypsrp_execute_cmd("echo t")
    assert (out, rc) == ("t\r\n", 0)


def test_invalid_ticket_rejected(winrm_wg, winrm_server):
    client = warpgate_client(winrm_wg, f"ticket-{uuid4()}", "x")
    assert client.identify().status_code == 401
    assert winrm_server.requests() == []


def test_single_use_ticket_is_one_session_not_one_request(
    winrm_wg, winrm_server, ticket_setup
):
    """A shell lifecycle is many HTTP requests but spends the ticket once."""
    api, user, target = ticket_setup
    secret = ticket(api, user, target, number_of_uses=1).secret
    client = warpgate_client(winrm_wg, f"ticket-{secret}", "x")
    assert client.run_cmd("echo", ["a"]).rc == 0
    # The ticket is spent, but the client reconnects between commands: a new
    # connection from the same address joins the live session (60 s grace)
    # instead of needing another use.
    assert client.identify().status_code == 200
    assert len(winrm_sessions(api, user.username)) == 1
    # Once the session is gone the spent ticket is worth nothing.
    for s in winrm_sessions(api, user.username):
        api.close_session(s.id)
    # a login in the seconds after a kill is refused as "just ended" (503) ...
    assert client.identify().status_code == 503
    # ... and afterwards the spent ticket is worth nothing
    assert wait_for_status_other_than(client.identify, 503).status_code == 401


def test_ticket_for_other_target_in_path_rejected(winrm_wg, ticket_setup, winrm_server):
    api, user, target = ticket_setup
    other = create_winrm_setup(api, winrm_server).target
    secret = ticket(api, user, target).secret
    client = warpgate_client(
        winrm_wg, f"ticket-{secret}", "x", path=f"/{other.name}/wsman"
    )
    assert client.identify().status_code == 403
    assert winrm_server.requests() == []
