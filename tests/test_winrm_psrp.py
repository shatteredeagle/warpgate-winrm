"""PowerShell remoting decoded for audit and replay (WinRM through Warpgate).

The fake target speaks real PSRP when pypsrp is installed, so these tests need no Windows
host: a pypsrp pipeline must produce a PowerShell command audit event with the script text,
a pipeline state event, and a Terminal recording that holds `PS> <script>` and the output.
"""

import base64
import json
import time

import pytest
import requests

from .api_client import admin_client, sdk
from .winrm_client import (
    AUDIT_COMMAND_ACCEPTED,
    AUDIT_COMMAND_STARTED,
    AUDIT_REQUEST_BLOCKED,
    create_winrm_setup,
    log_value,
    wait_for_audit_event,
    warpgate_client,
    winrm_sessions,
)


AUDIT_PS_STATE = "WinRmPowerShellPipelineState1"


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def _terminal_text(winrm_wg, api, session):
    deadline = time.time() + 30
    headers = {"X-Warpgate-Token": "token-value"}
    while time.time() < deadline:
        recordings = [
            r
            for r in api.get_session_recordings(session.id)
            if r.kind == sdk.RecordingKind.TERMINAL
        ]
        if recordings:
            base = f"https://localhost:{winrm_wg.http_port}/@warpgate/admin/api/recordings/{recordings[0].id}"
            r = requests.get(f"{base}/data", headers=headers, verify=False)
            if r.status_code == 200 and r.content:
                out = b""
                for line in r.text.splitlines():
                    item = json.loads(line)
                    if "data" in item and item.get("stream", "Output") != "Input":
                        out += base64.b64decode(item["data"])
                text = out.decode("utf-8", "replace")
                if "PS> " in text:
                    return recordings[0], text
        time.sleep(0.5)
    raise AssertionError("no terminal recording with a PowerShell prompt")


def test_pypsrp_pipeline_is_audited_and_replayable(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    assert client.pypsrp_script("Get-Date") == ["hello"]

    command = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_COMMAND_STARTED, kind="powershell"
    )
    assert "Get-Date" in log_value(command, "command")
    assert log_value(command, "command_truncated") == "false"
    assert len(log_value(command, "command_sha256")) == 64
    assert log_value(command, "command_length") == str(len("Get-Date"))
    # a command that is complete in its request is one row
    assert log_value(command, "continuation") == "false"
    # the client chose the command id, so the target's answer adds no row
    assert log_value(command, "command_id")
    assert not [
        e
        for e in setup.api.get_logs(sdk.GetLogsRequest(username=setup.user.username, limit=200))
        if log_value(e, "_type") == AUDIT_COMMAND_ACCEPTED
    ]

    state = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_PS_STATE, state="Completed"
    )
    assert log_value(state, "error_records") == "0"

    session = winrm_sessions(setup.api, setup.user.username)[0]
    recording, text = _terminal_text(winrm_wg, setup.api, session)
    assert "Get-Date" in text
    assert "hello" in text
    meta = json.loads(recording.metadata)
    assert meta["type"] == "winrm-powershell"
    assert meta["resource_uri"].lower().startswith(
        "http://schemas.microsoft.com/powershell/"
    )
    # the raw exchange recording is still there
    kinds = {r.kind for r in setup.api.get_session_recordings(session.id)}
    assert sdk.RecordingKind.WINRM in kinds


def test_command_metadata_request_is_audited_as_get_command_not_refused(winrm_wg, setup):
    """Enter-PSSession and Import-PSSession send GET_COMMAND_METADATA in a Command: the
    audit reads it as the Get-Command it runs, the request is not refused."""
    from pypsrp.powershell import RunspacePool

    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    with RunspacePool(client.pypsrp_wsman()) as pool:
        try:
            # the fake target answers with its canned pipeline output, which pypsrp may
            # not accept as metadata: what is checked is the audit of the request
            pool.get_command_metadata(["Out-Default", "Exit-PSSession"])
        except Exception:  # noqa: BLE001
            pass
    command = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_COMMAND_STARTED, kind="powershell"
    )
    assert log_value(command, "command").startswith(
        "Get-Command -Name Out-Default,Exit-PSSession"
    )
    entries = setup.api.get_logs(
        sdk.GetLogsRequest(username=setup.user.username, limit=200)
    )
    assert not [e for e in entries if log_value(e, "_type") == AUDIT_REQUEST_BLOCKED]


def test_cmd_shell_has_no_terminal_recording(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    assert client.run_cmd("echo", ["plain"]).rc == 0
    session = winrm_sessions(setup.api, setup.user.username)[0]
    time.sleep(2)
    kinds = {r.kind for r in setup.api.get_session_recordings(session.id)}
    assert sdk.RecordingKind.TERMINAL not in kinds
