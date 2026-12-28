"""Warpgate authenticating to the WinRM target with Negotiate (Kerberos or
NTLM) instead of Basic.

Tests that need only the fake Basic-only WS-Man target run everywhere: the
admin API carries the options, a Negotiate target does not fall back to Basic,
and Basic over plain HTTP is refused.

Lab tests run the whole path (pywinrm / pypsrp, Warpgate, real Windows) and need
`WARPGATE_TEST_WINRM_LAB=1` (see README-winrm.md). The target `dc.example.test`
does not resolve from the test host, so the targets connect to 127.0.0.1 and
carry `spn_host`.
"""

from uuid import uuid4

import pytest

from .api_client import admin_client, sdk
from .winrm_client import make_setup, warpgate_client, winrm_auth
from .winrm_lab import (
    DC_HTTP_PORT,
    DC_HTTPS_PORT,
    KDC_URL,
    LAB_DC_HOST,
    LAB_DC_NAME,
    LAB_REALM,
    lab_creds,
    lab_only,
    lab_reachable,
)


@pytest.fixture
def api(winrm_wg):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield api


# -- everywhere ---------------------------------------------------------------


def test_the_target_options_round_trip(api, winrm_server):
    user, target = make_setup(
        api,
        port=winrm_server.port,
        password="p",
        negotiate=True,
        tls_mode=sdk.TlsMode.REQUIRED,
        kdc_url="tcp://127.0.0.1:1088",
        spn_host="dc.example.test",
        domain="example.test",
    )
    options = api.get_target(target.id).options.actual_instance
    auth = options.auth.actual_instance
    assert auth.kind == "Negotiate"
    assert auth.kdc_url == "tcp://127.0.0.1:1088"
    assert auth.spn_host == "dc.example.test"
    assert auth.allow_ntlm_fallback is False

    # A target that names no options besides Basic's is a Basic target
    legacy = api.create_target(
        sdk.TargetDataRequest(
            name=f"winrm-legacy-{uuid4()}",
            require_approval=False,
            ticket_requests_disabled=False,
            ticket_require_approval=False,
            options=sdk.TargetOptions(
                sdk.TargetOptionsTargetWinRmOptions(
                    kind="WinRm",
                    host="127.0.0.1",
                    port=winrm_server.port,
                    username="u",
                    auth=winrm_auth("p"),
                    tls=sdk.TargetWinRmOptionsTls(mode=sdk.TlsMode.REQUIRED, verify=False),
                )
            ),
        )
    )
    assert api.get_target(legacy.id).options.actual_instance.auth.actual_instance.kind == "Basic"


def test_a_negotiate_target_never_falls_back_to_basic(winrm_wg, winrm_server, api):
    """The fake target only speaks Basic. A Negotiate target must not answer
    its Basic challenge with the stored password."""
    user, target = make_setup(
        api,
        port=winrm_server.port,
        password=winrm_server.password,
        username=winrm_server.username,
        negotiate=True,
        tls_mode=sdk.TlsMode.REQUIRED,
    )
    client = warpgate_client(winrm_wg, f"{user.username}:{target.name}", "123")
    r = client.identify()
    assert r.status_code == 502
    # Warpgate did reach the target and was challenged: without a request here the loops below
    # would pass for any failure before the connection
    requests_seen = winrm_server.requests()
    assert any(r.get("auth") == "rejected" for r in requests_seen), requests_seen
    for request in requests_seen:
        auth = {k.lower(): v for k, v in request.get("headers", {}).items()}.get(
            "authorization", ""
        )
        assert not auth.lower().startswith("basic"), request
    assert not any(r.get("auth") == "ok" for r in winrm_server.requests())


def test_basic_over_plain_http_is_refused_when_the_target_is_saved(
    winrm_server, api
):
    """Basic would send the stored password unprotected: the target is not saved."""
    with pytest.raises(sdk.ApiException) as error:
        make_setup(
            api,
            port=winrm_server.port,
            password=winrm_server.password,
            username=winrm_server.username,
            negotiate=False,
            tls_mode=sdk.TlsMode.DISABLED,
        )
    assert error.value.status == 400
    assert winrm_server.requests() == []


# -- the lab -------------------------------------------------------------------

LAB_CASES = [
    pytest.param((DC_HTTP_PORT, sdk.TlsMode.DISABLED, False), id="http-ntlm"),
    pytest.param((DC_HTTP_PORT, sdk.TlsMode.DISABLED, True), id="http-kerberos"),
    pytest.param((DC_HTTPS_PORT, sdk.TlsMode.REQUIRED, False), id="https-ntlm"),
    pytest.param((DC_HTTPS_PORT, sdk.TlsMode.REQUIRED, True), id="https-kerberos"),
]


@pytest.fixture
def lab_target(request, api):
    port, tls_mode, kerberos = request.param
    assert lab_reachable(port), f"the lab is not forwarding 127.0.0.1:{port}"
    return make_setup(
        api,
        port=port,
        password=lab_creds()["ADMIN_PW"],
        username="Administrator",
        domain=LAB_REALM.lower(),
        negotiate=True,
        tls_mode=tls_mode,
        kdc_url=KDC_URL if kerberos else None,
        spn_host=LAB_DC_HOST,
    )


@lab_only
@pytest.mark.parametrize("lab_target", LAB_CASES, indirect=True)
def test_pywinrm_runs_a_command_on_the_domain_controller(winrm_wg, lab_target):
    user, target = lab_target
    client = warpgate_client(winrm_wg, f"{user.username}:{target.name}", "123")
    res = client.run_cmd("hostname")
    assert (res.rc, res.stdout.strip()) == (0, LAB_DC_NAME.encode())
    res = client.run_cmd("cmd", ["/c", "echo", "negotiate-works"])
    assert (res.rc, res.stdout.strip()) == (0, b"negotiate-works")


@lab_only
@pytest.mark.parametrize("lab_target", LAB_CASES, indirect=True)
def test_pypsrp_runs_powershell_on_the_domain_controller(winrm_wg, lab_target):
    user, target = lab_target
    client = warpgate_client(winrm_wg, f"{user.username}:{target.name}", "123")
    output = client.pypsrp_script(
        "$env:COMPUTERNAME; (1..3 | ForEach-Object { $_ * 2 }) -join ','"
    )
    assert [str(o) for o in output] == [LAB_DC_NAME, "2,4,6"]
