"""Hardening of the WinRM proxy: shells
belong to the user who created them, what cannot be audited is not forwarded,
and long or padded commands are still audited."""

import pytest
import requests
from winrm.exceptions import WSManFaultError

from .api_client import admin_client, sdk
from .winrm_client import (
    SOAP_CT,
    audit_entries,
    create_winrm_setup,
    live_session,
    log_value,
    wait_for,
    wait_for_audit_event,
    warpgate_client,
    winrm_sessions,
)


BLOCKED = "WinRmRequestBlocked1"
UNKNOWN = "WinRmUnknownRequest1"
STARTED = "WinRmCommandStarted1"
INPUT_SENT = "WinRmInputSent1"

SHELL_URI = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"

ENVELOPE = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" '
    'xmlns:r="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    "<s:Header>{header}</s:Header><s:Body>{body}</s:Body></s:Envelope>"
)


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def second_user(setup, name):
    """Another user of the same target (and so of the same Windows account)."""
    user = setup.api.create_user(sdk.CreateUserRequest(username=name))
    setup.api.add_user_role(user.id, setup.role.id)
    setup.api.create_password_credential(
        user.id, sdk.NewPasswordCredential(password=setup.password)
    )
    return user


def client_for(winrm_wg, setup, user):
    return warpgate_client(
        winrm_wg, f"{user.username}:{setup.target.name}", setup.password
    )


def test_another_user_cannot_use_a_shell(winrm_wg, setup):
    alice = client_for(winrm_wg, setup, setup.user)
    bob_user = second_user(setup, f"{setup.user.username}-bob")
    bob = client_for(winrm_wg, setup, bob_user)

    pa = alice.pywinrm_protocol()
    shell_id = pa.open_shell()
    command_id = pa.run_command(shell_id, "echo", ["alice-output"])

    pb = bob.pywinrm_protocol()
    with pytest.raises(WSManFaultError):
        pb.get_command_output(shell_id, command_id)
    with pytest.raises(WSManFaultError):
        pb.send_command_input(shell_id, command_id, b"injected\r\n")
    with pytest.raises(WSManFaultError):
        pb.close_shell(shell_id)

    blocked = wait_for_audit_event(setup.api, bob_user.username, BLOCKED)
    assert log_value(blocked, "shell_id").upper() == shell_id.upper()

    # Alice's shell is untouched and still hers
    out, _err, rc = pa.get_command_output(shell_id, command_id)
    assert rc == 0 and b"alice-output" in out
    pa.cleanup_command(shell_id, command_id)
    pa.close_shell(shell_id)


def test_the_same_user_may_come_back_with_another_connection(winrm_wg, setup):
    first = client_for(winrm_wg, setup, setup.user).pywinrm_protocol()
    shell_id = first.open_shell()
    command_id = first.run_command(shell_id, "echo", ["again"])
    # a new connection of the same user and target, as PowerShell opens them
    second = client_for(winrm_wg, setup, setup.user).pywinrm_protocol()
    out, _err, rc = second.get_command_output(shell_id, command_id)
    assert rc == 0 and b"again" in out
    second.close_shell(shell_id)


def test_input_is_audited_with_sizes_only(winrm_wg, setup):
    p = client_for(winrm_wg, setup, setup.user).pywinrm_protocol()
    shell_id = p.open_shell()
    command_id = p.run_command(shell_id, "more")
    p.send_command_input(shell_id, command_id, b"secret-input\r\n")
    event = wait_for_audit_event(setup.api, setup.user.username, INPUT_SENT)
    assert int(log_value(event, "encoded_bytes")) > 0
    assert "stdin" in log_value(event, "streams")
    assert "secret-input" not in str(event.values)
    p.close_shell(shell_id)


def test_listing_shells_is_refused(winrm_wg, setup):
    client = client_for(winrm_wg, setup, setup.user)
    body = ENVELOPE.format(
        header=(
            "<a:Action>http://schemas.xmlsoap.org/ws/2004/09/enumeration/Enumerate</a:Action>"
            f"<w:ResourceURI>{SHELL_URI}</w:ResourceURI>"
            "<a:MessageID>uuid:11111111-2222-3333-4444-555555555555</a:MessageID>"
        ),
        body="",
    )
    response = client.post(body)
    assert response.status_code == 500
    assert "InvalidSelectors" in response.text
    wait_for_audit_event(setup.api, setup.user.username, BLOCKED)


def test_requests_that_cannot_be_audited_are_refused(winrm_wg, setup):
    client = client_for(winrm_wg, setup, setup.user)
    action = "<a:Action>{}/Command</a:Action>".format(SHELL_URI)
    doctype = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]>' + ENVELOPE.format(
        header=action, body=""
    )
    duplicate = ENVELOPE.format(
        header=action + action,
        body="<r:CommandLine><r:Command>x</r:Command></r:CommandLine>",
    )
    two_commands = ENVELOPE.format(
        header=action,
        body="<r:CommandLine><r:Command>good</r:Command>"
        "<r:Command>evil</r:Command></r:CommandLine>",
    )
    utf16 = ENVELOPE.format(header=action, body="").encode("utf-16-le")
    for name, body in [
        ("DOCTYPE", doctype),
        ("duplicate Action", duplicate),
        ("duplicate Command", two_commands),
        ("UTF-16 without BOM", utf16),
    ]:
        response = requests.post(
            client.url,
            data=body if isinstance(body, bytes) else body.encode(),
            headers={"Content-Type": SOAP_CT},
            auth=(client.username, client.password),
            verify=False,
            timeout=30,
        )
        assert response.status_code == 400, name
    unknown = wait_for_audit_event(setup.api, setup.user.username, UNKNOWN)
    assert log_value(unknown, "response_status") == "400"


def test_content_type_and_size_are_enforced(winrm_wg, setup):
    client = client_for(winrm_wg, setup, setup.user)
    auth = (client.username, client.password)
    identify = ENVELOPE.format(header="", body="")

    def post(data, content_type=SOAP_CT, **headers):
        return requests.post(
            client.url,
            data=data,
            headers={"Content-Type": content_type, **headers},
            auth=auth,
            verify=False,
            timeout=30,
        )

    assert post(identify, "text/xml").status_code == 415
    # UTF-16 is converted, not refused (winrm.cmd and Test-WSMan send it); other charsets are
    assert post(identify, "application/soap+xml;charset=ISO-8859-1").status_code == 415
    assert post(identify, **{"Content-Encoding": "gzip"}).status_code == 415
    # over the fixed request limit (1 MiB)
    assert post(b" " * (1024 * 1024 + 1024)).status_code == 413


def test_a_padded_command_is_audited_and_flagged(winrm_wg, setup):
    p = client_for(winrm_wg, setup, setup.user).pywinrm_protocol()
    shell_id = p.open_shell()
    padded = "a" + " " * 5000 + "padded-marker"
    command_id = p.run_command(shell_id, "echo", [padded])
    p.get_command_output(shell_id, command_id)
    event = wait_for_audit_event(setup.api, setup.user.username, STARTED)
    assert "padded-marker" in log_value(event, "command")
    assert log_value(event, "command_truncated") == "true"
    assert len(log_value(event, "body_sha256")) == 64
    p.close_shell(shell_id)


def post_raw(client, body):
    return requests.post(
        client.url,
        data=body.encode(),
        headers={"Content-Type": SOAP_CT},
        auth=(client.username, client.password),
        verify=False,
        timeout=30,
    )


def unknown_rows(setup):
    return audit_entries(setup.api, setup.user.username, UNKNOWN)


def wait_for_rows(setup, event_type, count, timeout=20):
    """Audit rows are written asynchronously: waits until `count` of `event_type` exist."""
    wait_for(
        lambda: len(audit_entries(setup.api, setup.user.username, event_type)) >= count,
        f"{count} {event_type} audit rows",
        timeout=timeout,
    )
    return audit_entries(setup.api, setup.user.username, event_type)


def test_a_request_with_an_unknown_or_missing_action_is_refused(winrm_wg, winrm_server, setup):
    client = client_for(winrm_wg, setup, setup.user)
    protocol = client.pywinrm_protocol()
    shell_id = protocol.open_shell()
    session = live_session(setup.api, setup.user.username)
    known = len(winrm_server.requests())
    bodies = {
        "unknown action": ENVELOPE.format(
            header=(
                f"<a:Action>{SHELL_URI}/Frobnicate</a:Action>"
                f"<w:ResourceURI>{SHELL_URI}/cmd</w:ResourceURI>"
                f'<w:SelectorSet><w:Selector Name="ShellId">{shell_id}</w:Selector></w:SelectorSet>'
            ),
            body="",
        ),
        "no action": ENVELOPE.format(
            header=(
                f"<w:ResourceURI>{SHELL_URI}/cmd</w:ResourceURI>"
                f'<w:SelectorSet><w:Selector Name="ShellId">{shell_id}</w:Selector></w:SelectorSet>'
            ),
            body="",
        ),
        "no resource": ENVELOPE.format(
            header=f"<a:Action>{SHELL_URI}/Receive</a:Action>", body=""
        ),
    }
    for name, body in bodies.items():
        response = post_raw(client, body)
        assert response.status_code == 400, name
    rows = wait_for_rows(setup, UNKNOWN, len(bodies))
    assert {log_value(r, "response_status") for r in rows} == {"400"}
    # each row says why
    assert all(log_value(r, "reason") for r in rows), [r.values for r in rows]
    # the refusal is not a block of the shell and not a kill: no row of that kind, the session
    # goes on, the shell is usable
    assert not audit_entries(setup.api, setup.user.username, BLOCKED)
    assert [
        s for s in winrm_sessions(setup.api, setup.user.username) if s.ended is None
    ] == [session]
    assert len(winrm_server.requests()) == known, "a refused request reached the target"
    command_id = protocol.run_command(shell_id, "echo", ["still-here"])
    out, _err, rc = protocol.get_command_output(shell_id, command_id)
    assert rc == 0 and b"still-here" in out
    protocol.close_shell(shell_id)


def test_an_empty_repeat_of_a_header_or_command_is_refused(winrm_wg, winrm_server, setup):
    """An empty second Action (or Command) must not erase the first one: the request is
    refused and nothing reaches the target."""
    client = client_for(winrm_wg, setup, setup.user)
    protocol = client.pywinrm_protocol()
    shell_id = protocol.open_shell()
    known = len(winrm_server.requests())
    header = (
        f"<a:Action>{SHELL_URI}/Command</a:Action>{{repeat}}"
        f"<w:ResourceURI>{SHELL_URI}/cmd</w:ResourceURI>"
        f'<w:SelectorSet><w:Selector Name="ShellId">{shell_id}</w:Selector></w:SelectorSet>'
    )
    cases = {
        "empty Action": ENVELOPE.format(
            header=header.format(repeat="<a:Action/>"),
            body="<r:CommandLine><r:Command>whoami</r:Command></r:CommandLine>",
        ),
        "empty Action with text": ENVELOPE.format(
            header=header.format(repeat="<a:Action></a:Action>"),
            body="<r:CommandLine><r:Command>whoami</r:Command></r:CommandLine>",
        ),
        "empty Command": ENVELOPE.format(
            header=header.format(repeat=""),
            body="<r:CommandLine><r:Command>whoami</r:Command><r:Command/></r:CommandLine>",
        ),
        "empty first Command": ENVELOPE.format(
            header=header.format(repeat=""),
            body="<r:CommandLine><r:Command/><r:Command>whoami</r:Command></r:CommandLine>",
        ),
    }
    for name, body in cases.items():
        assert post_raw(client, body).status_code == 400, name
    rows = wait_for_rows(setup, UNKNOWN, len(cases))
    assert {log_value(r, "response_status") for r in rows} == {"400"}
    assert not audit_entries(setup.api, setup.user.username, STARTED)
    assert len(winrm_server.requests()) == known, "a refused request reached the target"
    protocol.close_shell(shell_id)


def powershell_command(shell_id, arguments):
    return ENVELOPE.format(
        header=(
            f"<a:Action>{SHELL_URI}/Command</a:Action>"
            "<w:ResourceURI>http://schemas.microsoft.com/powershell/Microsoft.PowerShell"
            "</w:ResourceURI>"
            f'<w:SelectorSet><w:Selector Name="ShellId">{shell_id}</w:Selector></w:SelectorSet>'
        ),
        body=(
            '<r:CommandLine CommandId="11111111-2222-3333-4444-555555555555">'
            f"<r:Command>Invoke-Expression</r:Command><r:Arguments>{arguments}</r:Arguments>"
            "</r:CommandLine>"
        ),
    )


def test_undecodable_powershell_data_is_refused_and_the_shell_stays_usable(
    winrm_wg, winrm_server, setup
):
    from pypsrp.powershell import PowerShell, RunspacePool

    client = client_for(winrm_wg, setup, setup.user)
    with RunspacePool(client.pypsrp_wsman()) as pool:
        (shell_id,) = (s.upper() for s in winrm_server.control()["shells"])
        known = len(requests_to(winrm_server, "/Command"))
        # not base64: what the target would run cannot be read
        for attempt in (1, 2):
            response = post_raw(client, powershell_command(shell_id, "@@not-base64@@"))
            assert response.status_code == 500, attempt
            assert "InternalError" in response.text
            # the client is not told why; the audit row is
            rows = wait_for_rows(setup, BLOCKED, attempt)
            assert len(rows) == attempt, "every refusal is audited, not the first only"
        reasons = {log_value(r, "reason") for r in rows}
        assert reasons == {
            "a PowerShell payload of the request is not valid base64, it cannot be audited"
        }, reasons
        assert {log_value(r, "shell_id").upper() for r in rows} == {shell_id}
        assert len(requests_to(winrm_server, "/Command")) == known
        # the decoder of the shell was reset: a pipeline of the same shell is audited normally
        ps = PowerShell(pool)
        ps.add_script("Get-Date")
        assert [str(o) for o in ps.invoke()] == ["hello"]
    command = wait_for_audit_event(
        setup.api, setup.user.username, STARTED, kind="powershell"
    )
    assert "Get-Date" in log_value(command, "command")
    assert [
        s for s in winrm_sessions(setup.api, setup.user.username) if s.ended is None
    ]


def requests_to(server, suffix):
    return [r for r in server.requests() if (r.get("action") or "").endswith(suffix)]
