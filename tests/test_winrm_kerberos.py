"""Kerberos/Negotiate for WinRM clients: the plain-HTTP listener (5985), the
Kerberos credential kind, NTLM refusal and hostile input.

Tests in the first half need no Kerberos infrastructure: the keytab is made
here with a random AES key, so tickets cannot be produced, but everything that
happens before a ticket is accepted can be checked. The second half drives
real Windows PowerShell on a test domain controller and runs only with
`WARPGATE_TEST_WINRM_LAB=1` (see README-winrm.md).
"""

import base64
import os
from uuid import uuid4

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_lab import (
    DC_HTTP_PORT,
    KDC_URL,
    LAB_DC_HOST,
    LAB_REALM,
    dc,
    lab_address_of_host,
    lab_creds,
    lab_dc_setup,
    lab_keytab,
    lab_only,
)
from .winrm_client import (
    winrm_auth,
    AUDIT_COMMAND_STARTED,
    AUDIT_RESPONSE_REFUSED,
    IDENTIFY_BODY,
    SOAP_CT,
    audit_values,
    basic_header,
    create_winrm_setup,
    log_value,
    wait_for_audit_event,
)
from .winrm_logtext import (
    UPSTREAM_REQUEST_FAILED,
    lines_with,
    log_mark,
)


# DER of OID 1.3.6.1.4.1.311.2.2.10 (NTLMSSP) inside a SPNEGO-looking token
OID_NTLM = bytes.fromhex("060a2b06010401823702020a")


def post_http(wg, headers=None, body=IDENTIFY_BODY, path="/dc/wsman"):
    h = {"Content-Type": SOAP_CT}
    h.update(headers or {})
    data = body.encode() if isinstance(body, str) else body
    return requests.post(
        f"http://127.0.0.1:{wg.winrm_http_port}{path}", data=data, headers=h, timeout=20
    )


def post_tls(wg, headers=None, body=IDENTIFY_BODY, path="/dc/wsman"):
    h = {"Content-Type": SOAP_CT}
    h.update(headers or {})
    return requests.post(
        f"https://127.0.0.1:{wg.winrm_port}{path}",
        data=body.encode(),
        headers=h,
        verify=False,
        timeout=20,
    )


def challenges(response):
    raw = response.raw.headers.getlist("WWW-Authenticate")
    return [c.split()[0] for c in raw]


def test_plain_http_offers_only_negotiate_and_kerberos(kerberos_wg):
    r = post_http(kerberos_wg)
    assert r.status_code == 401
    assert challenges(r) == ["Negotiate", "Kerberos"]
    # the TLS listener also offers Basic
    r = post_tls(kerberos_wg)
    assert r.status_code == 401
    assert challenges(r) == ["Negotiate", "Kerberos", "Basic"]


def test_basic_is_refused_on_plain_http_with_a_clear_message(kerberos_wg):
    r = post_http(
        kerberos_wg, {"Authorization": basic_header("someone:dc", "whatever")}
    )
    assert r.status_code == 403
    assert "plain HTTP" in r.text and "Negotiate" in r.text
    assert "Basic" not in challenges(r)


def test_plaintext_requests_are_not_served_over_plain_http(kerberos_wg):
    r = post_http(kerberos_wg)
    assert r.status_code == 401


def test_ntlm_gets_a_plain_text_refusal(kerberos_wg):
    ntlm_negotiate = b"NTLMSSP\x00\x01\x00\x00\x00\x07\x82\x08\xa2" + b"\x00" * 16
    spnego_ntlm = b"\x60\x20\x06\x06\x2b\x06\x01\x05\x05\x02" + OID_NTLM
    for scheme, token in [
        ("Negotiate", ntlm_negotiate),
        ("Negotiate", spnego_ntlm),
        ("Kerberos", ntlm_negotiate),
        ("Kerberos", spnego_ntlm),
    ]:
        for post in (post_http, post_tls):
            r = post(
                kerberos_wg,
                {"Authorization": f"{scheme} {base64.b64encode(token).decode()}"},
            )
            assert r.status_code == 401
            assert "NTLM" in r.text and "Kerberos" in r.text
            # no relay: nothing about a target, no challenge that continues NTLM
            assert not any(
                c.lower().startswith("negotiate ")
                for c in r.raw.headers.getlist("WWW-Authenticate")
            )


@pytest.mark.parametrize(
    "token",
    [
        b"",
        b"\x00",
        b"\x60\x03\x06\x01\x05",
        b"\x6e\x00",
        b"\x6e\x82\xff\xff\x30",
        bytes((i * 37 + 11) % 256 for i in range(50)),
        b"\xa0" * 300,
        b"\x60\x82\x00\x10\x06\x06\x2b\x06\x01\x05\x05\x02\xa0\x82\x00\x00",
        os.urandom(2000),
    ],
)
def test_garbage_tokens_are_refused_without_harm(kerberos_wg, token):
    for scheme in ("Negotiate", "Kerberos"):
        for post in (post_http, post_tls):
            r = post(
                kerberos_wg,
                {"Authorization": f"{scheme} {base64.b64encode(token).decode()}"},
            )
            # 429 once an address has had 30 failed logins in a minute
            assert r.status_code in (401, 429), (scheme, token[:8], r.text)
    # still alive and still answering
    assert post_http(kerberos_wg).status_code == 401
    assert kerberos_wg.process.poll() is None


def test_malformed_authorization_headers(kerberos_wg):
    for value in [
        "Negotiate !!!notbase64",
        "Negotiate",
        "Kerberos ",
        "Bearer abc",
        "Negotiate " + "A" * 100_000,
    ]:
        r = post_http(kerberos_wg, {"Authorization": value})
        assert r.status_code in (400, 401, 429, 431), value
    assert kerberos_wg.process.poll() is None


def test_basic_still_works_on_tls_next_to_negotiate(kerberos_wg, winrm_server):
    with admin_client(f"https://localhost:{kerberos_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        r = post_tls(
            kerberos_wg,
            {"Authorization": basic_header(setup.user.username, setup.password)},
            path=f"/{setup.target.name}/wsman",
        )
        assert r.status_code == 200, r.text


def test_kerberos_credential_api_and_policy_kind(kerberos_wg):
    with admin_client(f"https://localhost:{kerberos_wg.http_port}") as api:
        user = api.create_user(sdk.CreateUserRequest(username=f"krb-{uuid4()}"))
        other = api.create_user(sdk.CreateUserRequest(username=f"krb-{uuid4()}"))
        created = api.create_kerberos_credential(
            user.id, sdk.NewKerberosCredential(principal="Alice@EXAMPLE.TEST")
        )
        assert created.principal == "Alice@EXAMPLE.TEST"
        assert [c.id for c in api.get_kerberos_credentials(user.id)] == [created.id]
        # one principal names one user, whatever the case of the user part
        with pytest.raises(sdk.ApiException) as error:
            api.create_kerberos_credential(
                other.id, sdk.NewKerberosCredential(principal="alice@EXAMPLE.TEST")
            )
        assert error.value.status == 409
        # and the same holds when the realm differs in case
        with pytest.raises(sdk.ApiException) as error:
            api.create_kerberos_credential(
                other.id, sdk.NewKerberosCredential(principal="alice@example.test")
            )
        assert error.value.status == 409
        with pytest.raises(sdk.ApiException) as error:
            api.create_kerberos_credential(
                user.id, sdk.NewKerberosCredential(principal="no-realm")
            )
        assert error.value.status == 400
        # a principal is ASCII: a look-alike never shares a key with the plain name
        for lookalike in ("alic\u00e9@EXAMPLE.TEST", "alice@EXAMPLE.TE\u017fT", "\uff41lice@EXAMPLE.TEST"):
            with pytest.raises(sdk.ApiException) as error:
                api.create_kerberos_credential(
                    user.id, sdk.NewKerberosCredential(principal=lookalike)
                )
            assert error.value.status == 400, lookalike
        updated = api.update_kerberos_credential(
            user.id, created.id, sdk.UpdateKerberosCredential(principal="bob@EXAMPLE.TEST")
        )
        assert updated.principal == "bob@EXAMPLE.TEST"
        # the policy accepts the new kind for WinRM
        api.update_user(
            user.id,
            sdk.UserDataRequest(
                username=user.username,
                credential_policy=sdk.UserRequireCredentialsPolicy(
                    winrm=[sdk.CredentialKind.KERBEROSPRINCIPAL]
                ),
            ),
        )
        policy = api.get_user(user.id).credential_policy
        assert policy.winrm == [sdk.CredentialKind.KERBEROSPRINCIPAL]
        api.delete_kerberos_credential(user.id, created.id)
        assert api.get_kerberos_credentials(user.id) == []


def test_a_kerberos_credential_is_only_reachable_through_its_own_user(kerberos_wg):
    with admin_client(f"https://localhost:{kerberos_wg.http_port}") as api:
        owner = api.create_user(sdk.CreateUserRequest(username=f"krb-{uuid4()}"))
        other = api.create_user(sdk.CreateUserRequest(username=f"krb-{uuid4()}"))
        credential = api.create_kerberos_credential(
            owner.id, sdk.NewKerberosCredential(principal=f"owner-{uuid4()}@EXAMPLE.TEST")
        )
        with pytest.raises(sdk.ApiException) as error:
            api.delete_kerberos_credential(other.id, credential.id)
        assert error.value.status == 404
        with pytest.raises(sdk.ApiException) as error:
            api.update_kerberos_credential(
                other.id,
                credential.id,
                sdk.UpdateKerberosCredential(principal="taken@EXAMPLE.TEST"),
            )
        assert error.value.status == 404
        assert [c.id for c in api.get_kerberos_credentials(owner.id)] == [credential.id]


# -- real Windows ------------------------------------------------------------


@pytest.fixture(scope="module")
def lab_wg(processes: ProcessManager, tmp_path_factory):
    http_port = alloc_port()
    tls_port = alloc_port()
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "listen": f"127.0.0.1:{tls_port}",
                "http_listen": f"127.0.0.1:{http_port}",
                "kerberos": {"keytab_path": lab_keytab()},
            }
        },
    )
    wg.winrm_port = tls_port
    wg.winrm_http_port = http_port
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(tls_port, for_process=wg.process, recv=False)
    wait_port(http_port, for_process=wg.process, recv=False)
    return wg


@pytest.fixture(scope="module")
def lab_setup(lab_wg):
    with admin_client(f"https://localhost:{lab_wg.http_port}") as api:
        yield lab_dc_setup(api)


def windows(lab_wg, target, auth, body, port_kind="http", user="EXAMPLE\\alice"):
    env = lab_creds()
    port = lab_wg.winrm_http_port if port_kind == "http" else lab_wg.winrm_port
    opt = (
        "-SessionOption (New-PSSessionOption -SkipCACheck -SkipCNCheck -SkipRevocationCheck)"
        if port_kind == "tls"
        else ""
    )
    script = f"""
$ErrorActionPreference = 'Stop'
$c = New-Object System.Management.Automation.PSCredential('{user}', (ConvertTo-SecureString '{env['ALICE_PW']}' -AsPlainText -Force))
$uri = '{'https' if port_kind == 'tls' else 'http'}://warpgate.example.test:{port}/{target.name}/wsman'
{body.replace('@@AUTH@@', auth).replace('@@CONN@@', f"-ConnectionUri $uri {opt} -Credential $c -Authentication {auth}")}
"""
    return dc(script)


@lab_only
@pytest.mark.parametrize("auth", ["Kerberos", "Negotiate"])
@pytest.mark.parametrize("port_kind", ["http", "tls"])
def test_windows_invoke_command(lab_wg, lab_setup, auth, port_kind):
    r = windows(
        lab_wg,
        lab_setup.target,
        auth,
        "Invoke-Command @@CONN@@ -ScriptBlock { 'WG-OK-' + (1+1) }",
        port_kind,
    )
    assert "WG-OK-2" in r.stdout, (r.stdout, r.stderr[-2000:])


@pytest.fixture(scope="module", params=["ntlm", "kerberos"])
def sealed_target(request, lab_setup):
    """DC's plain HTTP listener: every message to it is sealed."""
    env = lab_creds()
    extra = {}
    if request.param == "kerberos":
        extra = dict(kdc_url=KDC_URL, spn_host=LAB_DC_HOST)
    target = lab_setup.api.create_target(
        sdk.TargetDataRequest(
            name=f"dc-sealed-{request.param}-{uuid4()}",
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetWinRmOptions(
                    kind="WinRm",
                    host="127.0.0.1",
                    port=DC_HTTP_PORT,
                    username="Administrator",
                    domain=LAB_REALM.lower(),
                    auth=winrm_auth(env["ADMIN_PW"], negotiate=True, **extra),
                    tls=sdk.TargetWinRmOptionsTls(mode=sdk.TlsMode.DISABLED, verify=False),
                )
            ),
        )
    )
    lab_setup.api.add_target_role(target.id, lab_setup.role.id)
    return target


@lab_only
@pytest.mark.parametrize("auth", ["Kerberos", "Negotiate"])
def test_a_long_command_on_a_sealed_target_is_not_interrupted(
    lab_wg, lab_setup, sealed_target, auth
):
    """Keepalive messages in a long Receive answer reach the client as they
    come, and the Cancel for an abandoned Receive neither logs a warning nor
    answers 502 nor opens a new connection to the target."""
    before = log_mark(lab_wg)
    r = windows(
        lab_wg,
        sealed_target,
        auth,
        "$w = @(); $r = Invoke-Command @@CONN@@ -WarningVariable w -WarningAction SilentlyContinue -ScriptBlock { Start-Sleep 75; 'slept' }; "
        "\"R=$r W=$($w.Count) $($w -join ' ')\"",
    )
    assert "R=slept W=0" in r.stdout, (r.stdout, r.stderr[-2000:])
    noisy = lines_with(lab_wg, UPSTREAM_REQUEST_FAILED, after=before)
    assert noisy == [], noisy[:3]


@lab_only
@pytest.mark.parametrize("auth", ["Kerberos", "Negotiate"])
def test_windows_test_wsman(lab_wg, lab_setup, auth):
    env = lab_creds()
    script = f"""
$c = New-Object System.Management.Automation.PSCredential('EXAMPLE\\alice', (ConvertTo-SecureString '{env['ALICE_PW']}' -AsPlainText -Force))
Test-WSMan -ComputerName warpgate.example.test -Port {lab_wg.winrm_http_port} -ApplicationName '{lab_setup.target.name}/wsman' -Authentication {auth} -Credential $c | Out-String
"""
    r = dc(script)
    assert "ProductVendor" in r.stdout, (r.stdout, r.stderr[-2000:])


@lab_only
def test_windows_user_without_credential_is_refused(lab_wg, lab_setup):
    api = lab_setup.api
    for c in api.get_kerberos_credentials(lab_setup.user.id):
        api.delete_kerberos_credential(lab_setup.user.id, c.id)
    try:
        r = windows(
            lab_wg,
            lab_setup.target,
            "Kerberos",
            "Invoke-Command @@CONN@@ -ScriptBlock { 'SHOULD-NOT-RUN' }",
        )
        assert "SHOULD-NOT-RUN" not in r.stdout
        assert "403" in (r.stdout + r.stderr), (r.stdout, r.stderr[-1500:])
    finally:
        api.create_kerberos_credential(
            lab_setup.user.id, sdk.NewKerberosCredential(principal="alice@EXAMPLE.TEST")
        )


@lab_only
def test_windows_ntlm_fallback_by_ip_is_refused(lab_wg, lab_setup):
    env = lab_creds()
    script = f"""
$c = New-Object System.Management.Automation.PSCredential('EXAMPLE\\alice', (ConvertTo-SecureString '{env['ALICE_PW']}' -AsPlainText -Force))
$old = (Get-Item WSMan:\\localhost\\Client\\TrustedHosts).Value
Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value '{lab_address_of_host()}' -Force
try {{
  Invoke-Command -ConnectionUri 'http://{lab_address_of_host()}:{lab_wg.winrm_http_port}/{lab_setup.target.name}/wsman' -Credential $c -Authentication Negotiate -ScriptBlock {{ 'SHOULD-NOT-RUN' }} -ErrorAction Stop
}} catch {{ 'ERR: ' + $_.Exception.Message }} finally {{
  Set-Item WSMan:\\localhost\\Client\\TrustedHosts -Value $old -Force
}}
"""
    r = dc(script)
    assert "SHOULD-NOT-RUN" not in r.stdout
    assert "Access is denied" in r.stdout + r.stderr, (r.stdout, r.stderr[-1000:])


@lab_only
def test_windows_deleted_credential_refuses_the_next_login_of_a_live_session(
    lab_wg, lab_setup
):
    """The credential is deleted while a PowerShell session is open: the session's next
    login (Windows logs in again on almost every request) is refused and audited."""
    import threading

    api = lab_setup.api
    env = lab_creds()
    script = f"""
$c = New-Object System.Management.Automation.PSCredential('EXAMPLE\\alice', (ConvertTo-SecureString '{env['ALICE_PW']}' -AsPlainText -Force))
$uri = 'http://warpgate.example.test:{lab_wg.winrm_http_port}/{lab_setup.target.name}/wsman'
$s = New-PSSession -ConnectionUri $uri -Credential $c -Authentication Kerberos
Invoke-Command -Session $s -ScriptBlock {{ 'FIRST-' + 'OK' }}
Start-Sleep 20
try {{ Invoke-Command -Session $s -ScriptBlock {{ 'SECOND-' + 'RAN' }} -ErrorAction Stop }} catch {{ 'REFUSED' }}
"""
    out = {}
    thread = threading.Thread(target=lambda: out.update(r=dc(script)))
    thread.start()
    wait_for_audit_event(api, lab_setup.user.username, AUDIT_COMMAND_STARTED, timeout=60)
    for c in api.get_kerberos_credentials(lab_setup.user.id):
        api.delete_kerberos_credential(lab_setup.user.id, c.id)
    try:
        thread.join(200)
        r = out["r"]
        assert "FIRST-OK" in r.stdout, (r.stdout, r.stderr[-1500:])
        assert "SECOND-RAN" not in r.stdout, r.stdout
        event = wait_for_audit_event(
            api, "alice@EXAMPLE.TEST", "UserAuthenticationFailed1", timeout=30, credentials="kerberos"
        )
        # the login of the live connection says the credential was removed; Windows' new
        # connections after it find no user for the principal at all
        reason = (log_value(event, "reason") or "").lower()
        assert "credential" in reason or "no warpgate user has this kerberos principal" in reason
    finally:
        api.create_kerberos_credential(
            lab_setup.user.id, sdk.NewKerberosCredential(principal="alice@EXAMPLE.TEST")
        )


@lab_only
@pytest.mark.parametrize("auth", ["Kerberos", "Negotiate"])
def test_a_long_command_on_a_sealed_target_over_the_tls_listener(
    lab_wg, lab_setup, sealed_target, auth
):
    """The keepalive a sealed target sends in a long answer reaches a client of
    the TLS listener ahead of the answer as a document of its own, as a Windows
    target sends it over HTTPS, and the client reads the answer when the command
    ends."""
    before = log_mark(lab_wg)
    r = windows(
        lab_wg,
        sealed_target,
        auth,
        "$w = @(); $sw = [Diagnostics.Stopwatch]::StartNew(); "
        "$r = Invoke-Command @@CONN@@ -WarningVariable w -WarningAction SilentlyContinue -ScriptBlock { Start-Sleep 60; 'slept' }; "
        "\"R=$r W=$($w.Count) T=$([int]$sw.Elapsed.TotalSeconds) $($w -join ' ')\"",
        "tls",
    )
    assert "R=slept W=0" in r.stdout, (r.stdout, r.stderr[-2000:])
    seconds = int(r.stdout.split("T=")[1].split()[0])
    assert seconds < 90, r.stdout
    noisy = lines_with(lab_wg, UPSTREAM_REQUEST_FAILED, after=before)
    assert noisy == [], noisy[:3]


@lab_only
def test_a_large_answer_behind_the_plain_listener_is_audited_whole(lab_wg, lab_setup):
    """A command that prints 25000 lines is audited and recorded as one
    answer: every line is recorded and no chunk is reported as not audited."""
    import json
    import re

    mark = uuid4().hex[:8]
    r = windows(
        lab_wg,
        lab_setup.target,
        "Kerberos",
        f"$r = Invoke-Command @@CONN@@ -ScriptBlock {{ 1..25000 | ForEach-Object {{ \"row $_ M{mark}\" }} }}; \"got $($r.Count)\"",
        "http",
    )
    assert "got 25000" in r.stdout, (r.stdout, r.stderr[-2000:])
    assert audit_values(lab_wg, AUDIT_RESPONSE_REFUSED, "_type") == []

    base = f"https://localhost:{lab_wg.http_port}/@warpgate/admin/api"
    headers = {"X-Warpgate-Token": "token-value"}
    sessions = requests.get(
        f"{base}/sessions", params={"limit": 20}, headers=headers, verify=False
    ).json()
    sessions = sessions if isinstance(sessions, list) else sessions["items"]
    rows = 0
    for session in sessions:
        recordings = requests.get(
            f"{base}/sessions/{session['id']}/recordings", headers=headers, verify=False
        ).json()
        for recording in recordings:
            if recording["kind"] != "Terminal":
                continue
            data = requests.get(
                f"{base}/recordings/{recording['id']}/data", headers=headers, verify=False
            ).text
            text = ""
            for line in data.splitlines():
                try:
                    item = json.loads(line)
                except ValueError:
                    continue
                if isinstance(item.get("data"), str):
                    try:
                        text += base64.b64decode(item["data"]).decode(errors="replace")
                    except ValueError:
                        pass
            rows += len(re.findall(rf"row \d+ M{mark}", text))
    assert rows == 25000, rows
