"""A Kerberos credential bound to an account SID (from the PAC of the ticket).

No Kerberos infrastructure is needed. The service key is made here, and the
logins are made without a KDC by the `mint_pac_token` example of
`warpgate-winrm-gss` (feature `test-util`; built on first use, or the file named
by `WARPGATE_TEST_MINT_PAC_TOKEN`): a service ticket sealed with the service
key, with a PAC that names the SID the test chooses. Whatever the KDC
would have said about who the user is, the test says, so that a recreated
account (same name, new SID) can be played.

The refusals are read from the HTTP answer and the `UserAuthenticationFailed1`
audit events.
"""

import os
import subprocess
import time
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .util import alloc_port, wait_port
from .winrm_client import (
    winrm_auth,
    IDENTIFY_BODY,
    SOAP_CT,
    login_failure_reasons,
    wait_for_login_failure,
    log_value,
)
from .winrm_keytab import write_keytab
from .winrm_logtext import BIND_THE_SID, wait_for_log
from .winrm_lab import LAB_REALM, LAB_SPN_HOST, dc, lab_keytab, lab_mint_binary, lab_only, mint_pac_token_binary


HOST = LAB_SPN_HOST
REALM = LAB_REALM
DOMAIN = "S-1-5-21-1111111111-2222222222-3333333333"
ALICE_RID = 1105
RECREATED_RID = 1301
MISMATCH = "belongs to another account"


@pytest.fixture(scope="module")
def mint():
    exe = mint_pac_token_binary()
    key = os.urandom(32)

    def run(user, rid, pac="signed", domain=DOMAIN, mutual=True):
        out = subprocess.run(
            [
                str(exe), key.hex(), HOST, user, REALM, domain, str(rid), f"pac={pac}",
                *([] if mutual else ["mutual=off"]),
            ],  # fmt: skip
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()

    run.key = key
    return run


def start(processes, mint, tmp_path, **kerberos):
    keytab = tmp_path / "winrm.keytab"
    write_keytab(keytab, host=HOST, realm=REALM, key=mint.key)
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "http_listen": f"127.0.0.1:{alloc_port()}",
                "kerberos": {"keytab_path": str(keytab), **kerberos},
            }
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    # the plain-HTTP port is the one in the config
    import yaml

    config = yaml.safe_load(wg.config_path.read_text())
    wg.plain_port = int(config["winrm"]["http_listen"].rsplit(":", 1)[1])
    wait_port(wg.plain_port, for_process=wg.process, recv=False)
    return wg


def login(wg, header):
    return requests.post(
        f"http://127.0.0.1:{wg.plain_port}/some-target/wsman",
        data=IDENTIFY_BODY.encode(),
        headers={"Content-Type": SOAP_CT, "Authorization": header},
        timeout=20,
    )


def credential_event(api, user, event_type, timeout=30, **fields):
    """The audit entry of `event_type` about `user` (the entry names the acting admin as its
    username, so it is found by search) whose values match `fields`."""
    deadline = time.time() + timeout
    while True:
        entries = api.get_logs(sdk.GetLogsRequest(search=user.username, limit=200))
        for entry in entries:
            if log_value(entry, "_type") == event_type and all(
                log_value(entry, k) == v for k, v in fields.items()
            ):
                return entry
        if time.time() > deadline:
            raise AssertionError(f"no {event_type} entry for {user.username} with {fields}")
        time.sleep(1)



def new_user(api, name=None):
    return api.create_user(sdk.CreateUserRequest(username=name or f"sid-{uuid4()}"))


@pytest.fixture
def wg(processes, mint, tmp_path):
    return start(processes, mint, tmp_path)


def test_an_unbound_credential_works_by_name_and_hints_at_the_sid(wg, mint):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        api.create_kerberos_credential(
            user.id, sdk.NewKerberosCredential(principal=f"alice@{REALM}")
        )
    r = login(wg, mint("alice", ALICE_RID))
    assert MISMATCH not in r.text
    wait_for_log(wg, f"{BIND_THE_SID} {DOMAIN}-{ALICE_RID}", timeout=20)


def test_a_login_that_does_not_ask_for_mutual_authentication_is_refused(wg, mint):
    """Every WinRM client asks for mutual authentication. A ticket without it is refused even
    when it is otherwise valid and the user exists, and the refusal says why."""
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        api.create_kerberos_credential(
            user.id, sdk.NewKerberosCredential(principal=f"alice@{REALM}")
        )
        accepted = login(wg, mint("alice", ALICE_RID))
        assert accepted.status_code != 401, accepted.text
        refused = login(wg, mint("alice", ALICE_RID, mutual=False))
        assert refused.status_code == 401
        wait_for_login_failure(wg, "mutual")


def test_a_bound_credential_takes_its_own_account_and_refuses_a_recreated_one(wg, mint):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        credential = api.create_kerberos_credential(
            user.id,
            sdk.NewKerberosCredential(
                principal=f"alice@{REALM}", bound_sid=f" {DOMAIN}-{ALICE_RID} "
            ),
        )
        assert credential.bound_sid == f"{DOMAIN}-{ALICE_RID}"

        # the same account
        r = login(wg, mint("alice", ALICE_RID))
        assert MISMATCH not in r.text, r.text
        assert login_failure_reasons(wg) == []

        # alice was deleted and created again: same name, new SID
        r = login(wg, mint("alice", RECREATED_RID))
        assert r.status_code == 403
        assert MISMATCH in r.text
        wait_for_login_failure(
            wg,
            f"the ticket is for the account with SID {DOMAIN}-{RECREATED_RID}",
            f"this credential is bound to {DOMAIN}-{ALICE_RID}",
        )
        # another domain with the same RID is another account too
        r = login(wg, mint("alice", ALICE_RID, domain="S-1-5-21-1-2-3"))
        assert r.status_code == 403 and MISMATCH in r.text

        # the admin rebinds it to the new account
        api.update_kerberos_credential(
            user.id,
            credential.id,
            sdk.UpdateKerberosCredential(
                principal=f"alice@{REALM}", bound_sid=f"{DOMAIN}-{RECREATED_RID}"
            ),
        )
        assert MISMATCH not in login(wg, mint("alice", RECREATED_RID)).text
        assert MISMATCH in login(wg, mint("alice", ALICE_RID)).text


def test_a_deleted_credential_stops_a_connection_that_never_logs_in_again(wg, mint):
    """A client that keeps one connection and never logs in again on it (Windows
    logs in again only now and then) is held to the same rules: the credential is
    looked up again periodically, and a deleted one ends the connection."""
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"revoke-role-{uuid4()}"))
        user = new_user(api)
        api.add_user_role(user.id, role.id)
        credential = api.create_kerberos_credential(
            user.id, sdk.NewKerberosCredential(principal=f"alice@{REALM}")
        )
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"revoke-{uuid4()}",
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetWinRmOptions(
                        kind="WinRm",
                        host="127.0.0.1",
                        port=1,
                        username="x",
                        auth=winrm_auth("x"),
                        tls=sdk.TargetWinRmOptionsTls(
                            mode=sdk.TlsMode.PREFERRED, verify=False
                        ),
                    )
                ),
            )
        )
        api.add_target_role(target.id, role.id)
        url = f"http://127.0.0.1:{wg.plain_port}/{target.name}/wsman"
        headers = {"Content-Type": SOAP_CT}
        with requests.Session() as connection:
            # the login carries no message; the connection is logged in afterwards
            r = connection.post(
                url,
                data=b"",
                headers={**headers, "Authorization": mint("alice", ALICE_RID)},
                timeout=20,
            )
            assert r.status_code == 200, (r.status_code, r.text)
            assert connection.post(url, data=b"", headers=headers, timeout=20).status_code == 200

            api.delete_kerberos_credential(user.id, credential.id)
            # the lookup is repeated periodically: poll until a request is refused
            deadline = time.time() + 30
            while True:
                r = connection.post(url, data=b"", headers=headers, timeout=20)
                if r.status_code != 200 or time.time() > deadline:
                    break
                time.sleep(0.5)
            assert r.status_code == 403, (r.status_code, r.text)
        wait_for_login_failure(wg, "the Kerberos credential for this principal was removed")


def test_an_update_without_bound_sid_keeps_the_binding(wg):
    """A script that changes only the principal keeps the credential bound."""
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        sid = f"{DOMAIN}-{ALICE_RID}"
        credential = api.create_kerberos_credential(
            user.id,
            sdk.NewKerberosCredential(principal=f"alice@{REALM}", bound_sid=sid),
        )
        # the field is absent: the binding stays
        updated = api.update_kerberos_credential(
            user.id,
            credential.id,
            sdk.UpdateKerberosCredential(principal=f"alice2@{REALM}"),
        )
        assert updated.principal == f"alice2@{REALM}"
        assert updated.bound_sid == sid
        assert api.get_kerberos_credentials(user.id)[0].bound_sid == sid
        # another SID replaces it
        other = f"{DOMAIN}-{RECREATED_RID}"
        updated = api.update_kerberos_credential(
            user.id,
            credential.id,
            sdk.UpdateKerberosCredential(principal=f"alice2@{REALM}", bound_sid=other),
        )
        assert updated.bound_sid == other
        # an explicit empty value removes it
        updated = api.update_kerberos_credential(
            user.id,
            credential.id,
            sdk.UpdateKerberosCredential(principal=f"alice2@{REALM}", bound_sid=""),
        )
        assert updated.bound_sid is None
    # the audit rows carry the SIDs as fields, and the credential name is the principal
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        created = credential_event(api, user, "CredentialCreated1", bound_sid=sid)
        assert log_value(created, "credential_name") == f"alice@{REALM}"
        assert log_value(created, "previous_bound_sid") is None
        changed = credential_event(
            api, user, "CredentialUpdated1", bound_sid=other, previous_bound_sid=sid
        )
        assert log_value(changed, "credential_name") == f"alice2@{REALM}"
        removed = credential_event(api, user, "CredentialUpdated1", previous_bound_sid=other)
        assert log_value(removed, "bound_sid") is None


def test_a_bound_credential_refuses_tickets_without_a_usable_pac(wg, mint):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        api.create_kerberos_credential(
            user.id,
            sdk.NewKerberosCredential(
                principal=f"alice@{REALM}", bound_sid=f"{DOMAIN}-{ALICE_RID}"
            ),
        )
    # no PAC at all (an MIT or Heimdal KDC)
    r = login(wg, mint("alice", ALICE_RID, pac="none"))
    assert r.status_code == 403 and MISMATCH in r.text
    wait_for_login_failure(wg, "carries no PAC")
    # a PAC for another user than the ticket's
    r = login(wg, mint("alice", ALICE_RID, pac="other-user"))
    assert r.status_code == 403 and MISMATCH in r.text
    wait_for_login_failure(wg, "the PAC is for mallory but the ticket is for alice")


def test_a_pac_that_the_service_key_did_not_sign_refuses_the_ticket(wg, mint):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        # not even an unbound credential is let through on a forged PAC
        api.create_kerberos_credential(
            user.id, sdk.NewKerberosCredential(principal=f"alice@{REALM}")
        )
    r = login(wg, mint("alice", ALICE_RID, pac="forged"))
    assert r.status_code == 401
    wait_for_login_failure(wg, "carries a PAC that is refused", "does not match")


def test_require_pac_off_accepts_a_bound_credential_by_name(
    processes, mint, tmp_path
):
    wg = start(processes, mint, tmp_path, require_pac=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        api.create_kerberos_credential(
            user.id,
            sdk.NewKerberosCredential(
                principal=f"alice@{REALM}", bound_sid=f"{DOMAIN}-{ALICE_RID}"
            ),
        )
    r = login(wg, mint("alice", ALICE_RID, pac="none"))
    assert MISMATCH not in r.text
    # a PAC that names another SID is still refused
    r = login(wg, mint("alice", RECREATED_RID))
    assert r.status_code == 403 and MISMATCH in r.text


def test_bind_on_next_login_stores_the_sid_once(wg, mint):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        credential = api.create_kerberos_credential(
            user.id,
            sdk.NewKerberosCredential(
                principal=f"alice@{REALM}", bind_on_next_login=True
            ),
        )
        assert credential.bound_sid is None and credential.bind_on_next_login

        # a ticket without a PAC cannot bind: the flag stays
        login(wg, mint("alice", ALICE_RID, pac="none"))
        assert api.get_kerberos_credentials(user.id)[0].bound_sid is None

        r = login(wg, mint("alice", ALICE_RID))
        assert MISMATCH not in r.text
        bound = api.get_kerberos_credentials(user.id)[0]
        assert bound.bound_sid == f"{DOMAIN}-{ALICE_RID}"
        assert not bound.bind_on_next_login

        # from now on another account of that name is refused
        r = login(wg, mint("alice", RECREATED_RID))
        assert r.status_code == 403 and MISMATCH in r.text
        assert api.get_kerberos_credentials(user.id)[0].bound_sid == bound.bound_sid


def test_an_auto_mapped_credential_is_bound_to_the_sid_it_was_mapped_from(
    processes, mint, tmp_path
):
    wg = start(processes, mint, tmp_path)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(sdk.ParameterUpdate(winrm_auto_map_username=True))
        user = new_user(api, f"mapped{uuid4().hex[:8]}")
        login(wg, mint(user.username, ALICE_RID))
        credentials = api.get_kerberos_credentials(user.id)
        assert [c.bound_sid for c in credentials] == [f"{DOMAIN}-{ALICE_RID}"]
        # the account is recreated: the credential does not follow
        r = login(wg, mint(user.username, RECREATED_RID))
        assert r.status_code == 403 and MISMATCH in r.text


def test_a_malformed_sid_is_refused_by_the_api(wg):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        for bad in ["alice", "S-1-5", "S-2-5-21-1-2", "S-1-5-21-x"]:
            with pytest.raises(sdk.ApiException) as error:
                api.create_kerberos_credential(
                    user.id,
                    sdk.NewKerberosCredential(principal=f"alice@{REALM}", bound_sid=bad),
                )
            assert error.value.status == 400, bad


def test_a_malformed_sid_is_refused_on_update_too(wg):
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        user = new_user(api)
        credential = api.create_kerberos_credential(
            user.id,
            sdk.NewKerberosCredential(
                principal=f"alice@{REALM}", bound_sid=f"{DOMAIN}-{ALICE_RID}"
            ),
        )
        with pytest.raises(sdk.ApiException) as error:
            api.update_kerberos_credential(
                user.id,
                credential.id,
                sdk.UpdateKerberosCredential(
                    principal=f"alice@{REALM}", bound_sid="S-1-5-21-x"
                ),
            )
        assert error.value.status == 400
        assert (
            api.get_kerberos_credentials(user.id)[0].bound_sid
            == f"{DOMAIN}-{ALICE_RID}"
        )


# -- the lab: a real KDC and a real recreated account ---------------------------

def lab_mint(user: str, password: str) -> str:
    out = subprocess.run(
        [str(lab_mint_binary()), "kerberos", "1"],
        capture_output=True,
        text=True,
        timeout=180,
        check=True,
        env={**os.environ, "LAB_MINT_USER": user, "LAB_MINT_PW": password},
    )
    return out.stdout.strip().splitlines()[0]


@lab_only
def test_lab_a_recreated_ad_account_has_another_sid_and_is_refused(processes):
    """A throwaway account is created in AD, the credential is bound to its SID
    (from the real KDC's PAC), the account is deleted and created again under
    the same name: the new account is refused. The account is removed at the end."""
    name = f"sidtest{uuid4().hex[:6]}"
    password = f"Lab-{uuid4().hex[:12]}-Aa1!"
    create = (
        f"New-ADUser -Name {name} -SamAccountName {name} -UserPrincipalName {name}@{REALM.lower()} "
        f"-AccountPassword (ConvertTo-SecureString '{password}' -AsPlainText -Force) -Enabled $true; "
        f"(Get-ADUser {name}).SID.Value"
    )
    remove = f"Remove-ADUser -Identity {name} -Confirm:$false"
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "http_listen": f"127.0.0.1:{alloc_port()}",
                "kerberos": {"keytab_path": lab_keytab()},
            }
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    import yaml

    wg.plain_port = int(
        yaml.safe_load(wg.config_path.read_text())["winrm"]["http_listen"].rsplit(":", 1)[1]
    )
    wait_port(wg.plain_port, for_process=wg.process, recv=False)
    try:
        first = dc(create, timeout=600).stdout.strip().splitlines()[-1]
        assert first.startswith("S-1-5-21-"), first
        with admin_client(f"https://localhost:{wg.http_port}") as api:
            user = new_user(api)
            api.create_kerberos_credential(
                user.id,
                sdk.NewKerberosCredential(principal=f"{name}@{REALM}", bound_sid=first),
            )
            r = login(wg, lab_mint(name, password))
            assert MISMATCH not in r.text, r.text

            dc(remove, timeout=600)
            second = dc(create, timeout=600).stdout.strip().splitlines()[-1]
            assert second.startswith("S-1-5-21-") and second != first
            r = login(wg, lab_mint(name, password))
            assert r.status_code == 403 and MISMATCH in r.text
            wait_for_login_failure(
                wg,
                f"the ticket is for the account with SID {second}",
                f"this credential is bound to {first}",
            )
    finally:
        dc(remove, timeout=600)
