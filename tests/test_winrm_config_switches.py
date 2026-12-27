"""WinRM switches added with the configuration work: the global
`record_winrm_bodies` parameter, certificate pinning with the admin
"check certificate" call, and refusing WMI/CIM unless the target allows it."""

import hashlib
import json
import ssl
import time

import pytest
import requests
from winrm.exceptions import WinRMTransportError

from .api_client import admin_client, sdk
from .winrm_client import (
    ndjson,
    wait_for,
    wait_for_recording,
    create_winrm_setup,
    log_value,
    wait_for_audit_event,
    warpgate_client,
    winrm_sessions,
    winrm_target_request,
)


WMI_RESOURCE = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Service"
WMI_ENUMERATE = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">'
    "<s:Header>"
    "<a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>"
    f"<w:ResourceURI>{WMI_RESOURCE}</w:ResourceURI>"
    "<a:MessageID>uuid:11111111-2222-3333-4444-555555555555</a:MessageID>"
    "</s:Header><s:Body/></s:Envelope>"
)


SHELL_RESOURCE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"


def target_log(winrm_server):
    return [json.loads(line) for line in winrm_server.log_path.read_text().splitlines()]


def blocked_entries(setup):
    entries = setup.api.get_logs(
        sdk.GetLogsRequest(username=setup.user.username, limit=200)
    )
    return [e for e in entries if log_value(e, "_type") == "WinRmRequestBlocked1"]


def fingerprint(cert_path) -> str:
    der = ssl.PEM_cert_to_DER_cert(open(cert_path).read())
    return hashlib.sha256(der).hexdigest()


def colon(sha: str) -> str:
    return ":".join(sha[i : i + 2] for i in range(0, 64, 2)).upper()


def client_for(winrm_wg, setup):
    return warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )


@pytest.fixture
def admin(winrm_wg):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield api


# -- record_winrm_bodies ------------------------------------------------------


def recorded_lines(winrm_wg, setup):
    session = winrm_sessions(setup.api, setup.user.username)[0]
    recording = wait_for_recording(setup, session)
    base = f"https://localhost:{winrm_wg.http_port}/@warpgate/admin/api/recordings/{recording.id}"
    headers = {"X-Warpgate-Token": "token-value"}
    deadline = time.time() + 30
    while time.time() < deadline:
        index = requests.get(f"{base}/index", headers=headers, verify=False)
        if index.status_code == 200 and len(ndjson(index)) >= 4:
            break
        time.sleep(0.5)
    index = ndjson(index)
    raw = requests.get(f"{base}/data", headers=headers, verify=False).content
    data = [json.loads(raw[i["offset"] : i["offset"] + i["length"]]) for i in index]
    return index, data


def test_bodies_are_recorded_by_default(winrm_wg, winrm_server, admin):
    setup = create_winrm_setup(admin, winrm_server)
    assert client_for(winrm_wg, setup).run_cmd("echo", ["body-marker"]).rc == 0
    _index, data = recorded_lines(winrm_wg, setup)
    assert any("body-marker" in line["request_xml"] for line in data)


def test_bodies_can_be_switched_off_globally(winrm_wg, winrm_server, admin):
    assert admin.get_parameters().record_winrm_bodies is True
    admin.update_parameters(sdk.ParameterUpdate(record_winrm_bodies=False))
    try:
        assert admin.get_parameters().record_winrm_bodies is False
        setup = create_winrm_setup(admin, winrm_server)
        assert client_for(winrm_wg, setup).run_cmd("echo", ["secret-marker"]).rc == 0
        index, data = recorded_lines(winrm_wg, setup)
        # the timeline stays: time, action, resource, ids and status
        assert any((line["action"] or "").endswith("/Command") for line in index)
        assert all(line["http_status"] == 200 for line in index)
        assert any(line["shell_id"] for line in data)
        # the content does not
        assert all(line["request_xml"] == "" and line["response_xml"] == "" for line in data)
        assert "secret-marker" not in json.dumps(data)
    finally:
        admin.update_parameters(sdk.ParameterUpdate(record_winrm_bodies=True))


# -- certificate check and pinning ---------------------------------------------


def test_check_certificate_reports_the_target_certificate(winrm_server, admin):
    result = admin.check_tls_certificate(
        sdk.CheckTlsCertificateRequest(host="127.0.0.1", port=winrm_server.port)
    )
    assert result.sha256 == colon(fingerprint(winrm_server.cert_path))
    assert result.chain_length == 1
    assert result.subject and result.issuer and result.not_before < result.not_after


def test_check_certificate_failures_are_reported(admin):
    with pytest.raises(sdk.ApiException) as error:
        admin.check_tls_certificate(
            sdk.CheckTlsCertificateRequest(host="127.0.0.1", port=1)
        )
    assert error.value.status == 502


def test_a_pinned_certificate_is_accepted_without_a_ca(
    winrm_wg, winrm_server, admin
):
    pin = colon(fingerprint(winrm_server.cert_path))
    # verification is on and nothing trusts the fake server's certificate
    unpinned = create_winrm_setup(admin, winrm_server, tls_verify=True)
    with pytest.raises(WinRMTransportError) as refused:
        client_for(winrm_wg, unpinned).run_cmd("echo", ["x"])
    assert refused.value.code == 502
    pinned = create_winrm_setup(admin, winrm_server, tls_verify=True, pinned_sha256=pin)
    assert client_for(winrm_wg, pinned).run_cmd("echo", ["pinned"]).rc == 0


def test_another_certificate_is_refused_and_audited(winrm_wg, winrm_server, admin):
    other = "00:" * 31 + "00"
    setup = create_winrm_setup(admin, winrm_server, tls_verify=True, pinned_sha256=other)
    with pytest.raises(WinRMTransportError) as refused:
        client_for(winrm_wg, setup).run_cmd("echo", ["x"])
    assert refused.value.code == 502
    event = wait_for_audit_event(
        setup.api, setup.user.username, "WinRmCertificateMismatch1"
    )
    assert log_value(event, "presented_sha256") == colon(
        fingerprint(winrm_server.cert_path)
    )
    assert log_value(event, "pinned_sha256") == other.upper()


def test_a_malformed_pin_is_rejected_by_the_api(winrm_server, admin):
    with pytest.raises(sdk.ApiException) as error:
        create_winrm_setup(admin, winrm_server, pinned_sha256="not-a-fingerprint")
    assert error.value.status == 400


# -- WMI/CIM --------------------------------------------------------------------


def test_wmi_is_refused_by_default(winrm_wg, winrm_server, admin):
    setup = create_winrm_setup(admin, winrm_server)
    response = client_for(winrm_wg, setup).post(WMI_ENUMERATE)
    assert response.status_code == 500
    assert "AccessDenied" in response.text
    assert "WMI/CIM" in response.text
    blocked = wait_for_audit_event(setup.api, setup.user.username, "WinRmRequestBlocked1")
    assert log_value(blocked, "action").endswith("/Enumerate")
    # the target never saw it
    assert not any(WMI_RESOURCE in json.dumps(entry) for entry in target_log(winrm_server))


def test_wmi_is_forwarded_and_audited_when_the_target_allows_it(
    winrm_wg, winrm_server, admin
):
    setup = create_winrm_setup(admin, winrm_server, allow_wmi=True)
    response = client_for(winrm_wg, setup).post(WMI_ENUMERATE)
    # forwarded: the fake target answers a fault of its own, Warpgate's refusal
    # text is absent
    assert "Warpgate refused" not in response.text
    event = wait_for_audit_event(
        setup.api, setup.user.username, "WinRmNonShellRequestAllowed1"
    )
    assert log_value(event, "resource_uri") == WMI_RESOURCE
    assert any(WMI_RESOURCE in json.dumps(entry) for entry in target_log(winrm_server))
    # shells are still not listable: refused by Warpgate and never forwarded
    listing = WMI_ENUMERATE.replace(WMI_RESOURCE, SHELL_RESOURCE)
    refused = client_for(winrm_wg, setup).post(listing)
    assert refused.status_code == 500
    assert "Warpgate refused" in refused.text
    blocked = wait_for_audit_event(setup.api, setup.user.username, "WinRmRequestBlocked1")
    assert log_value(blocked, "action").endswith("/Enumerate")
    # compare the resource the target was asked for: the fake's answers name the shell
    # namespace in every envelope
    assert not any(
        (entry.get("resource_uri") or "").startswith(SHELL_RESOURCE)
        for entry in target_log(winrm_server)
    )


def test_an_edit_of_allow_wmi_applies_to_the_next_request_of_an_open_session(
    winrm_wg, winrm_server, admin
):
    """The options are read again for the next request, not only when the
    correlated session starts."""
    setup = create_winrm_setup(admin, winrm_server)
    client = client_for(winrm_wg, setup)
    assert client.post(WMI_ENUMERATE).status_code == 500  # refused, session open
    admin.update_target(
        setup.target.id,
        winrm_target_request(setup.target.name, winrm_server, allow_wmi=True),
    )
    # the target is read at most once a second per session
    wait_for(
        lambda: "Warpgate refused"
        not in client_for(winrm_wg, setup).post(WMI_ENUMERATE).text,
        "the edit to apply",
    )
    wait_for_audit_event(setup.api, setup.user.username, "WinRmNonShellRequestAllowed1")
    forwarded = sum(WMI_RESOURCE in json.dumps(e) for e in target_log(winrm_server))
    blocked_before = len(blocked_entries(setup))
    admin.update_target(
        setup.target.id,
        winrm_target_request(setup.target.name, winrm_server, allow_wmi=False),
    )
    # the refusal text, not just any 500: the fake target answers 500 as well
    wait_for(
        lambda: "Warpgate refused"
        in client_for(winrm_wg, setup).post(WMI_ENUMERATE).text,
        "the revocation to apply",
    )
    # the refused request never reached the target, and a block was audited
    refused_at = sum(WMI_RESOURCE in json.dumps(e) for e in target_log(winrm_server))
    client_for(winrm_wg, setup).post(WMI_ENUMERATE)
    assert (
        sum(WMI_RESOURCE in json.dumps(e) for e in target_log(winrm_server))
        == refused_at
    )
    assert refused_at >= forwarded
    # the refusal is audited again: one more block row than before the edit
    wait_for(
        lambda: len(blocked_entries(setup)) > blocked_before, "the block to be audited"
    )
