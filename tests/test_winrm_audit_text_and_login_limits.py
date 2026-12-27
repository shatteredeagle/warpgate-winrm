"""Command text in the audit log, the per-target NTLM fallback option, the
failed-login limits of the Kerberos listener and, with the lab
(`WARPGATE_TEST_WINRM_LAB=1`), the binding of a Kerberos login to its listener:
a login made for the plain-HTTP listener is refused on the TLS listener, a
login bound to the listener's certificate is accepted, automatic user mapping
never maps an administrator, and a Negotiate target does not fall back to NTLM
unless the option says so."""

import base64
import ssl
import struct
import subprocess
import time
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_lab import (
    DC_HTTP_PORT,
    DC_HTTPS_PORT,
    LAB_DC_HOST,
    LAB_REALM,
    lab_creds,
    lab_dc_setup,
    lab_keytab,
    lab_mint_binary,
    lab_only,
)
from .winrm_client import (
    winrm_auth,
    AUDIT_COMMAND_STARTED,
    IDENTIFY_BODY,
    SOAP_CT,
    create_winrm_setup,
    log_value,
    wait_for_audit_event,
    warpgate_client,
)


# -- command text in the audit log -------------------------------------------------

SECRET = "fake-secret-for-redaction-check"
SCRIPT = f"$p = ConvertTo-SecureString '{SECRET}' -AsPlainText -Force; Get-Date"


@pytest.fixture(scope="module", params=["redacted", "full", "off", "default"])
def audit_wg(request, processes: ProcessManager):
    wg = processes.start_wg(winrm=True)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(login_protection_enabled=False, lp_ip_max_attempts=1_000_000)
        )
        if request.param != "default":
            api.update_parameters(
                sdk.ParameterUpdate(winrm_command_text=sdk.WinRmCommandText(request.param.capitalize()))
            )
    wg.command_text = request.param
    return wg


def test_command_text_follows_the_audit_setting(audit_wg, winrm_server):
    with admin_client(f"https://localhost:{audit_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            audit_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        assert client.pypsrp_script(SCRIPT) == ["hello"]
        command = wait_for_audit_event(
            api, setup.user.username, AUDIT_COMMAND_STARTED, kind="powershell"
        )
        text = log_value(command, "command")
        mode = audit_wg.command_text
        if mode == "full":
            assert SECRET in text, text
        elif mode == "off":
            assert SECRET not in text and "Get-Date" not in text, text
            assert "not logged" in text, text
        else:  # redacted, and the default
            assert SECRET not in text, text
            assert "ConvertTo-SecureString" in text and "[redacted]" in text, text
            assert "Get-Date" in text, text
        if mode == "off":
            # nothing identifies text that is not logged
            assert log_value(command, "command_length") is None
            assert log_value(command, "command_sha256") is None
        else:
            # the length and hash describe the text as it is logged (a redacted row does not
            # carry the hash of what it redacted)
            assert int(log_value(command, "command_length")) >= len("Get-Date")
            assert len(log_value(command, "command_sha256")) == 64


# -- the NTLM fallback option round-trips --------------------------------------------


def test_the_ntlm_fallback_option_round_trips(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        for value in (False, True):
            target = api.create_target(
                sdk.TargetDataRequest(
                    name=f"fallback-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(
                        sdk.TargetOptionsTargetWinRmOptions(
                            kind="WinRm",
                            host="127.0.0.1",
                            port=winrm_server.port,
                            username="u",
                            auth=winrm_auth(
                                "p",
                                negotiate=True,
                                kdc_url="tcp://127.0.0.1:1",
                                allow_ntlm_fallback=value,
                            ),
                            tls=sdk.TargetWinRmOptionsTls(mode=sdk.TlsMode.PREFERRED, verify=False),
                        )
                    ),
                )
            )
            stored = api.get_target(target.id).options.actual_instance
            assert stored.auth.actual_instance.allow_ntlm_fallback == value


# -- failed Kerberos logins are limited --------------------------------------------


def garbage_token(n: int) -> str:
    # not NTLM, not a valid token: the acceptor refuses it
    return "Negotiate " + base64.b64encode(b"\x60\x03\x06\x01\x05" + struct.pack(">I", n)).decode()


def test_failed_kerberos_logins_are_limited_and_audit_is_bounded(kerberos_wg):
    statuses = []
    for n in range(60):
        r = requests.post(
            f"http://127.0.0.1:{kerberos_wg.winrm_http_port}/dc/wsman",
            data=IDENTIFY_BODY.encode(),
            headers={"Content-Type": SOAP_CT, "Authorization": garbage_token(n)},
            timeout=20,
        )
        statuses.append(r.status_code)
    assert statuses[0] == 401
    # the connection is not kept after a failed login, and past 30 failures
    # an address is told to wait
    assert 429 in statuses, statuses
    assert statuses.index(429) <= 31, statuses
    with admin_client(f"https://localhost:{kerberos_wg.http_port}") as api:
        time.sleep(2)
        entries = api.get_logs(sdk.GetLogsRequest(limit=1000))
        failed = [e for e in entries if log_value(e, "_type") == "UserAuthenticationFailed1"]
        assert 1 <= len(failed) <= 6, f"{len(failed)} audit rows for 60 failed logins"


def test_a_failed_login_closes_the_connection(kerberos_wg):
    with requests.Session() as session:
        r = session.post(
            f"http://127.0.0.1:{kerberos_wg.winrm_http_port}/dc/wsman",
            data=IDENTIFY_BODY.encode(),
            headers={"Content-Type": SOAP_CT, "Authorization": garbage_token(1000)},
            timeout=20,
        )
        assert r.status_code in (401, 429)
        assert r.headers.get("Connection", "").lower() == "close"


# -- real Kerberos, lab -----------------------------------------------------------


def mint(scheme: str, count: int = 1, digest_hex: str | None = None) -> list[str]:
    args = [str(lab_mint_binary()), scheme, str(count)] + ([digest_hex] if digest_hex else [])
    out = subprocess.run(args, capture_output=True, text=True, timeout=120, check=True)
    return out.stdout.strip().splitlines()


def listener_digest(port: int) -> str:
    """tls-server-end-point (RFC 5929) of the certificate on `port`: the hash of
    its signature algorithm, SHA-256 for MD5 and SHA-1."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes

    pem = ssl.get_server_certificate(("127.0.0.1", port))
    certificate = x509.load_pem_x509_certificate(pem.encode())
    algorithm = certificate.signature_hash_algorithm
    if isinstance(algorithm, (hashes.MD5, hashes.SHA1)) or algorithm is None:
        algorithm = hashes.SHA256()
    return certificate.fingerprint(algorithm).hex()


@pytest.fixture(scope="module", params=["auto", "required"])
def lab_wg(request, processes: ProcessManager):
    http_port = alloc_port()
    tls_port = alloc_port()
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "listen": f"127.0.0.1:{tls_port}",
                "http_listen": f"127.0.0.1:{http_port}",
                "kerberos": {
                    "keytab_path": lab_keytab(),
                    "tls_channel_binding": request.param,
                },
            }
        },
    )
    wg.winrm_port = tls_port
    wg.winrm_http_port = http_port
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(sdk.ParameterUpdate(winrm_auto_map_username=True))
    wait_port(tls_port, for_process=wg.process, recv=False)
    wait_port(http_port, for_process=wg.process, recv=False)
    return wg


@pytest.fixture(scope="module")
def lab_setup(lab_wg):
    with admin_client(f"https://localhost:{lab_wg.http_port}") as api:
        yield lab_dc_setup(api)


def post(port, tls, target, authorization, body=IDENTIFY_BODY):
    return requests.post(
        f"{'https' if tls else 'http'}://127.0.0.1:{port}/{target.name}/wsman",
        data=body.encode(),
        headers={"Content-Type": SOAP_CT, "Authorization": authorization},
        verify=False,
        timeout=60,
    )


@lab_only
@pytest.mark.parametrize("scheme", ["negotiate", "kerberos"])
def test_a_login_made_for_plain_http_is_not_accepted_on_tls(lab_wg, lab_setup, scheme):
    """The relay: an AP-REQ as it travels in cleartext to the 5985 listener
    (no channel binding) is presented to the 5986 listener."""
    # The first login without a binding on a connection gets a new challenge
    # (pywinrm binds on its second try, see below), nothing is accepted; a
    # second one on the same connection is refused.
    url = f"https://127.0.0.1:{lab_wg.winrm_port}/{lab_setup.target.name}/wsman"
    headers = {"Content-Type": SOAP_CT}
    with requests.Session() as client:
        (first,) = mint(scheme)
        r = client.post(url, data=IDENTIFY_BODY.encode(), headers={**headers, "Authorization": first}, verify=False, timeout=60)
        assert r.status_code == 401, (r.status_code, r.text[:200])
        assert "not bound" in r.text
        assert "negotiate" in r.headers.get("www-authenticate", "").lower()
        (second,) = mint(scheme)
        r = client.post(url, data=IDENTIFY_BODY.encode(), headers={**headers, "Authorization": second}, verify=False, timeout=60)
        assert r.status_code == 403, (r.status_code, r.text[:200])
        assert "not bound" in r.text


@lab_only
@pytest.mark.parametrize("scheme", ["negotiate", "kerberos"])
def test_a_login_bound_to_the_certificate_is_accepted_on_tls(lab_wg, lab_setup, scheme):
    (header,) = mint(scheme, 1, listener_digest(lab_wg.winrm_port))
    r = post(lab_wg.winrm_port, True, lab_setup.target, header)
    assert r.status_code == 200, (r.status_code, r.text[:200])
    assert "IdentifyResponse" in r.text


@lab_only
def test_a_login_bound_to_another_certificate_is_refused(lab_wg, lab_setup):
    (header,) = mint("negotiate", 1, "00" * 32)
    r = post(lab_wg.winrm_port, True, lab_setup.target, header)
    assert r.status_code == 403, (r.status_code, r.text[:200])


@lab_only
def test_the_plain_listener_still_takes_a_login_without_binding(lab_wg, lab_setup):
    (header,) = mint("negotiate")
    r = requests.post(
        f"http://127.0.0.1:{lab_wg.winrm_http_port}/{lab_setup.target.name}/wsman",
        headers={"Authorization": header, "Content-Length": "0"},
        timeout=60,
    )
    assert r.status_code == 200, (r.status_code, r.text[:200])
    assert "WWW-Authenticate" in r.headers


@lab_only
def test_the_same_login_cannot_be_used_twice(lab_wg, lab_setup):
    (header,) = mint("negotiate", 1, listener_digest(lab_wg.winrm_port))
    first = post(lab_wg.winrm_port, True, lab_setup.target, header)
    assert first.status_code == 200
    second = post(lab_wg.winrm_port, True, lab_setup.target, header)
    assert second.status_code == 401


# -- automatic user mapping never maps an administrator ---------------------------------


@pytest.fixture(scope="module")
def auto_map_wg(processes: ProcessManager):
    http_port = alloc_port()
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "http_listen": f"127.0.0.1:{http_port}",
                "kerberos": {"keytab_path": lab_keytab()},
            }
        },
    )
    wg.winrm_http_port = http_port
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(http_port, for_process=wg.process, recv=False)
    return wg


@lab_only
def test_auto_map_does_not_map_an_administrator(auto_map_wg):
    from .test_api import make_limited_admin_role_payload

    with admin_client(f"https://localhost:{auto_map_wg.http_port}") as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"krb-role-{uuid4()}"))
        # the Kerberos principal alice@EXAMPLE.TEST has the user part "alice"
        user = api.create_user(sdk.CreateUserRequest(username="alice"))
        api.add_user_role(user.id, role.id)
        target = api.create_target(
            sdk.TargetDataRequest(
                name=f"t-{uuid4()}",
                ticket_requests_disabled=False,
                ticket_require_approval=False,
                require_approval=False,
                options=sdk.TargetOptions(
                    sdk.TargetOptionsTargetWinRmOptions(
                        kind="WinRm",
                        host="127.0.0.1",
                        port=DC_HTTPS_PORT,
                        username="x",
                        auth=winrm_auth("x"),
                        tls=sdk.TargetWinRmOptionsTls(mode=sdk.TlsMode.PREFERRED, verify=False),
                    )
                ),
            )
        )
        api.add_target_role(target.id, role.id)

        admin_role = api.create_admin_role(
            sdk.AdminRoleDataRequest(
                **{**make_limited_admin_role_payload(name=f"adm-{uuid4()}"), "users_edit": True}
            )
        )
        api.add_user_admin_role(user.id, admin_role.id)

        def attempt():
            (header,) = mint("negotiate")
            return requests.post(
                f"http://127.0.0.1:{auto_map_wg.winrm_http_port}/{target.name}/wsman",
                headers={"Authorization": header, "Content-Length": "0"},
                timeout=60,
            )

        assert attempt().status_code == 403
        assert api.get_kerberos_credentials(user.id) == []

        # without the administrator role the same principal is mapped
        api.delete_user_admin_role(user.id, admin_role.id)
        assert attempt().status_code == 200
        credentials = api.get_kerberos_credentials(user.id)
        assert [c.principal for c in credentials] == ["alice@EXAMPLE.TEST"]
        event = wait_for_audit_event(api, "alice", "CredentialCreated1")
        assert log_value(event, "via") == "auto-map"


# -- target leg: no silent NTLM downgrade -------------------------------------------


@lab_only
def test_a_kerberos_target_does_not_fall_back_to_ntlm_unless_allowed(winrm_wg):
    """DC over plain HTTP with a KDC that does not answer. Kerberos
    cannot work, NTLM would; the target only gets NTLM when it says so."""
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        role = api.create_role(sdk.RoleDataRequest(name=f"fb-role-{uuid4()}"))
        user = api.create_user(sdk.CreateUserRequest(username=f"fb-user-{uuid4()}"))
        api.add_user_role(user.id, role.id)
        api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))

        def target(allow):
            created = api.create_target(
                sdk.TargetDataRequest(
                    name=f"fb-{uuid4()}",
                    require_approval=False,
                    ticket_requests_disabled=False,
                    ticket_require_approval=False,
                    options=sdk.TargetOptions(
                        sdk.TargetOptionsTargetWinRmOptions(
                            kind="WinRm",
                            host="127.0.0.1",
                            port=DC_HTTP_PORT,
                            username=f"Administrator@{LAB_REALM.lower()}",
                            auth=winrm_auth(
                                lab_creds()["ADMIN_PW"],
                                negotiate=True,
                                kdc_url="tcp://127.0.0.1:1",
                                spn_host=LAB_DC_HOST,
                                allow_ntlm_fallback=allow,
                            ),
                            tls=sdk.TargetWinRmOptionsTls(mode=sdk.TlsMode.DISABLED, verify=False),
                        )
                    ),
                )
            )
            api.add_target_role(created.id, role.id)
            return created

        def identify(t):
            client = warpgate_client(winrm_wg, f"{user.username}:{t.name}", "123")
            return client.post(IDENTIFY_BODY)

        refused = target(None)
        assert identify(refused).status_code == 502
        event = wait_for_audit_event(api, user.username, "WinRmTargetAuthentication1")
        assert log_value(event, "mechanism") is None
        assert log_value(event, "ntlm_fallback") == "false"
        assert log_value(event, "failure")

        allowed = target(True)
        r = identify(allowed)
        assert r.status_code == 200, (r.status_code, r.text[:200])
        event = wait_for_audit_event(
            api, user.username, "WinRmTargetAuthentication1", ntlm_fallback="true"
        )
        assert log_value(event, "mechanism") == "NTLM"
