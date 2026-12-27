"""Credential policy for WinRM: password required; tickets bypass the policy.

WinRM cannot prompt for an OTP (no interactive channel), so like MySQL,
Postgres and Kubernetes it must not offer an OTP factor.
"""

import pytest

from .api_client import admin_client, sdk
from .winrm_client import (
    create_winrm_setup,
    warpgate_client,
)


def set_policy(api, user, **policy):
    api.update_user(
        user.id,
        sdk.UserDataRequest(
            username=user.username,
            credential_policy=sdk.UserRequireCredentialsPolicy(**policy),
        ),
    )


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def login(wg, setup):
    return warpgate_client(
        wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )


def test_password_required_allows_password(winrm_wg, setup):
    set_policy(setup.api, setup.user, winrm=[sdk.CredentialKind.PASSWORD])
    assert login(winrm_wg, setup).run_cmd("echo", ["ok"]).rc == 0


def test_ticket_ignores_the_credential_policy(winrm_wg, setup):
    """A ticket is its own proof (there is no `Ticket` credential kind), so a
    policy the password cannot satisfy over WinRM does not stop it."""
    set_policy(
        setup.api,
        setup.user,
        winrm=[sdk.CredentialKind.PASSWORD, sdk.CredentialKind.TOTP],
    )
    secret = setup.api.create_ticket(
        sdk.CreateTicketRequest(
            username=setup.user.username, target_name=setup.target.name
        )
    ).secret
    assert (
        warpgate_client(winrm_wg, f"ticket-{secret}", "x").run_cmd("echo", ["ok"]).rc
        == 0
    )


def test_password_plus_otp_policy_cannot_be_satisfied(winrm_wg, setup):
    """A policy needing an OTP on top of the password can never succeed over WinRM."""
    set_policy(
        setup.api,
        setup.user,
        winrm=[sdk.CredentialKind.PASSWORD, sdk.CredentialKind.TOTP],
    )
    assert login(winrm_wg, setup).identify().status_code == 401
