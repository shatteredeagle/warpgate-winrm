from uuid import uuid4

import requests

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess
from .test_api import _create_user_with_role


def _session(url: str, username: str) -> requests.Session:
    session = requests.Session()
    session.verify = False
    session.post(
        f"{url}/@warpgate/api/auth/login",
        json={"username": username, "password": "123"},
    ).raise_for_status()
    return session


def test_own_credentials_list_only_own_kerberos_principals(shared_wg: WarpgateProcess):
    url = f"https://localhost:{shared_wg.http_port}"
    with admin_client(url) as api:
        alice = _create_user_with_role(api, None)
        bob = _create_user_with_role(api, None)
        unbound = api.create_kerberos_credential(
            alice.id, sdk.NewKerberosCredential(principal=f"alice-{uuid4()}@EXAMPLE.TEST")
        )
        bound = api.create_kerberos_credential(
            alice.id,
            sdk.NewKerberosCredential(
                principal=f"alice2-{uuid4()}@EXAMPLE.TEST",
                bound_sid="S-1-5-21-1-2-3-1105",
            ),
        )
        api.create_kerberos_credential(
            bob.id, sdk.NewKerberosCredential(principal=f"bob-{uuid4()}@EXAMPLE.TEST")
        )

    response = _session(url, alice.username).get(f"{url}/@warpgate/api/profile/credentials")
    response.raise_for_status()
    listed = response.json()["kerberos"]

    assert {c["id"]: c for c in listed} == {
        unbound.id: {"id": unbound.id, "principal": unbound.principal, "sid_bound": False},
        bound.id: {"id": bound.id, "principal": bound.principal, "sid_bound": True},
    }
    assert "S-1-5-21" not in response.text

    bob_response = _session(url, bob.username).get(f"{url}/@warpgate/api/profile/credentials")
    bob_listed = bob_response.json()["kerberos"]
    assert len(bob_listed) == 1
    assert bob_listed[0]["principal"].startswith("bob-")
