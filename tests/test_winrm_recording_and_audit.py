import json
import re
import time

import pytest
import requests

from .api_client import admin_client, sdk
from .winrm_client import (
    AUDIT_COMMAND_FINISHED,
    AUDIT_COMMAND_ACCEPTED,
    AUDIT_COMMAND_STARTED,
    AUDIT_RECORDING_FAILED,
    AUDIT_RESPONSE_REFUSED,
    AUDIT_SHELL_CLEANUP,
    AUDIT_SHELL_OPENED,
    CLEANUP_TRIGGER_RECORDING_FAILED,
    audit_entries,
    create_winrm_setup,
    log_value,
    ndjson,
    wait_for_audit_event,
    wait_for_recording,
    warpgate_client,
    wait_for,
    winrm_sessions,
)


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def run(winrm_wg, setup, command="echo", args=("hello",)):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    return client.run_cmd(command, list(args))


def test_session_and_recording_exist(winrm_wg, setup):
    assert run(winrm_wg, setup).rc == 0
    sessions = winrm_sessions(setup.api, setup.user.username)
    assert len(sessions) == 1
    session = sessions[0]
    assert session.target_sessions[0].target.name == setup.target.name

    deadline = time.time() + 30
    recordings = []
    while time.time() < deadline and not recordings:
        recordings = [
            r
            for r in setup.api.get_session_recordings(session.id)
            if r.kind == sdk.RecordingKind.WINRM
        ]
        time.sleep(0.5)
    assert recordings, "no recording of kind winrm"
    # The recording holds the exchanges, including the command line and output.
    data = setup.api.get_recording_with_http_info(recordings[0].id)
    assert data.status_code == 200


def test_audit_log_has_winrm_events(winrm_wg, setup):
    run(winrm_wg, setup, "echo", ["audited"])
    wait_for_audit_event(setup.api, setup.user.username, AUDIT_SHELL_OPENED)
    started = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_COMMAND_STARTED
    )
    assert "audited" in (log_value(started, "command") or "")
    # the client left the choice of the command id to the target, which names it in its answer
    assert log_value(started, "command_id") is None
    accepted = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_COMMAND_ACCEPTED
    )
    assert log_value(accepted, "command_id")
    assert log_value(accepted, "kind") == "cmd"
    finished = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_COMMAND_FINISHED
    )
    assert log_value(finished, "exit_code") == "0"


def test_exit_code_is_audited(winrm_wg, setup):
    run(winrm_wg, setup, "exit", ["7"])
    finished = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_COMMAND_FINISHED
    )
    assert log_value(finished, "exit_code") == "7"


def test_powershell_session_is_one_session(winrm_wg, setup):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    assert client.pypsrp_script("Get-Date") == ["hello"]
    assert len(winrm_sessions(setup.api, setup.user.username)) == 1


def test_recording_content_round_trip(winrm_wg, setup):
    """The index and data files are written to storage and read back by the
    admin API with the field names the viewer relies on."""
    assert run(winrm_wg, setup, "echo", ["recorded-marker"]).rc == 0
    session = winrm_sessions(setup.api, setup.user.username)[0]
    recording = wait_for_recording(setup, session)
    assert recording.metadata == '{"type":"winrm"}' or json.loads(
        recording.metadata
    ) == {"type": "winrm"}

    base = f"https://localhost:{winrm_wg.http_port}/@warpgate/admin/api/recordings/{recording.id}"
    headers = {"X-Warpgate-Token": "token-value"}
    index = None
    deadline = time.time() + 30
    while time.time() < deadline:
        r = requests.get(f"{base}/index", headers=headers, verify=False)
        if r.status_code == 200:
            index = ndjson(r)
            # Create, Command, Receive..., Signal, Delete
            if len(index) >= 4:
                break
        time.sleep(0.5)
    assert index, "no index lines"
    for line in index:
        assert {
            "time",
            "action",
            "resource_uri",
            "shell_id",
            "command_id",
            "http_status",
            "fault",
            "offset",
            "length",
        } <= set(line), line
    actions = [line["action"] or "" for line in index]
    assert any(a.endswith("/shell/Create") or a.endswith("/Create") for a in actions)
    assert any(a.endswith("/Command") for a in actions)
    assert any(a.endswith("/Receive") for a in actions)
    assert all(line["http_status"] == 200 for line in index)

    # Each index line names the byte range of one data line.
    data_resp = requests.get(f"{base}/data", headers=headers, verify=False)
    assert data_resp.status_code == 200
    raw = data_resp.content
    seen_marker = False
    for line in index:
        chunk = raw[line["offset"] : line["offset"] + line["length"]]
        data = json.loads(chunk)
        for key in (
            "time",
            "action",
            "resource_uri",
            "shell_id",
            "command_id",
            "request_xml",
            "response_xml",
            "http_status",
            "fault",
            "request_truncated",
            "response_truncated",
        ):
            assert key in data, (key, data.keys())
        assert data["time"] == line["time"]
        assert data["action"] == line["action"]
        seen_marker |= "recorded-marker" in (data["request_xml"] or "")
    assert seen_marker, "the command line is not in any recorded request"

    # A range request, as the viewer makes it, answers 206 with exactly the line.
    first = index[0]
    ranged = requests.get(
        f"{base}/data",
        headers={
            **headers,
            "Range": f"bytes={first['offset']}-{first['offset'] + first['length'] - 1}",
        },
        verify=False,
    )
    assert ranged.status_code == 206
    assert json.loads(ranged.text)["action"] == first["action"]


CREATE_BODY = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd">'
    "<s:Header>"
    "<a:To>https://x/wsman</a:To>"
    '<w:ResourceURI s:mustUnderstand="true">'
    "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>"
    "<a:ReplyTo><a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous"
    "</a:Address></a:ReplyTo>"
    '<a:Action s:mustUnderstand="true">'
    "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create</a:Action>"
    "<a:MessageID>uuid:00000000-0000-0000-0000-000000000042</a:MessageID>"
    "</s:Header><s:Body>"
    '<rsp:Shell xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    "<rsp:InputStreams>stdin</rsp:InputStreams>"
    "<rsp:OutputStreams>stdout stderr</rsp:OutputStreams></rsp:Shell>"
    "</s:Body></s:Envelope>"
)


def test_target_fault_passes_through_unchanged_and_is_audited(
    winrm_wg, winrm_server, setup
):
    winrm_server.control(
        faults={
            "/Create": {
                "subcode": "w:AccessDenied",
                "reason": "denied-by-target",
                "wsman_code": "5",
            }
        }
    )
    direct = requests.post(
        f"https://127.0.0.1:{winrm_server.port}/wsman",
        data=CREATE_BODY.encode(),
        headers={"Content-Type": "application/soap+xml;charset=UTF-8"},
        auth=(winrm_server.username, winrm_server.password),
        verify=False,
    )
    assert direct.status_code == 500
    via = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    ).post(CREATE_BODY)
    assert via.status_code == 500

    # Byte-identical except the target's own random reply MessageID.
    def normalised(content):
        return re.sub(rb"<a:MessageID>[^<]*</a:MessageID>", b"<a:MessageID/>", content)

    assert normalised(via.content) == normalised(direct.content)
    assert b"denied-by-target" in via.content
    assert via.headers["Content-Type"] == direct.headers["Content-Type"]

    rejected = wait_for_audit_event(
        setup.api, setup.user.username, "WinRmRequestRejected1"
    )
    assert log_value(rejected, "status") == "500"
    assert "AccessDenied" in (log_value(rejected, "fault") or "")
    assert log_value(rejected, "action").endswith("/Create")


def test_client_library_sees_the_target_fault(winrm_wg, winrm_server, setup):
    import winrm

    winrm_server.control(
        faults={"/Create": {"subcode": "w:AccessDenied", "reason": "denied-by-target"}}
    )
    with pytest.raises(
        (winrm.exceptions.WSManFaultError, winrm.exceptions.WinRMError)
    ) as e:
        run(winrm_wg, setup)
    assert "denied-by-target" in str(e.value) or "AccessDenied" in str(e.value)
    wait_for_audit_event(setup.api, setup.user.username, "WinRmRequestRejected1")


def break_recording_and_open_a_powershell_shell(winrm_wg, winrm_server, setup):
    """The recording folder of the session stops accepting new recordings while the session is
    open (what a full or failing volume does), then a PowerShell shell is opened: it needs a
    recording of its own. Returns the session that was open."""
    import os
    import stat

    from pypsrp.powershell import RunspacePool

    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    recordings = winrm_wg.config_path.parent / "recordings"
    before = set(recordings.glob("*")) if recordings.exists() else set()
    # a command first: the session and its exchange recording exist
    assert client.run_cmd("echo", ["before"]).rc == 0
    # a shell that stays open: the end of the session closes it, and that cleanup names the cause
    client.pywinrm_protocol().open_shell()
    session = winrm_sessions(setup.api, setup.user.username)[0]
    # the folder is named by the session and made while the first request is answered
    (folder,) = wait_for(
        lambda: set(recordings.glob("*")) - before if recordings.exists() else None,
        f"the recording folder of the session below {recordings}",
    )
    original = stat.S_IMODE(folder.stat().st_mode)
    try:
        os.chmod(folder, 0o500)
        if os.access(folder, os.W_OK):
            pytest.skip("the folder is writable whatever its mode (running as root)")
        try:
            with RunspacePool(client.pypsrp_wsman()):
                pass
        except Exception:  # noqa: BLE001
            pass  # the client is refused or cut off: that is the effect under test
        wait_for(
            lambda: [
                s
                for s in winrm_sessions(setup.api, setup.user.username)
                if s.id == session.id and s.ended is not None
            ],
            "the session to be ended",
        )
    finally:
        os.chmod(folder, original)
    return session


def test_a_recording_that_cannot_be_written_ends_the_session(winrm_wg, winrm_server, setup):
    break_recording_and_open_a_powershell_shell(winrm_wg, winrm_server, setup)
    # the answer that could not be recorded was not given out, and the shell it made is closed
    refused = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_RESPONSE_REFUSED, reason="recording"
    )
    assert log_value(refused, "action").endswith("/Create")
    cleanup = wait_for_audit_event(setup.api, setup.user.username, AUDIT_SHELL_CLEANUP)
    assert log_value(cleanup, "outcome") == "ok"
    wait_for(
        lambda: not winrm_server.shell_ids(),
        "the shells to be closed on the target (the refused answer's and the open one)",
    )


def test_a_recording_failure_is_audited_once_with_its_own_event_and_trigger(
    winrm_wg, winrm_server, setup
):
    break_recording_and_open_a_powershell_shell(winrm_wg, winrm_server, setup)
    entry = wait_for_audit_event(setup.api, setup.user.username, AUDIT_RECORDING_FAILED)
    assert log_value(entry, "target_name") == setup.target.name
    cleanup = wait_for_audit_event(
        setup.api,
        setup.user.username,
        AUDIT_SHELL_CLEANUP,
        trigger=CLEANUP_TRIGGER_RECORDING_FAILED,
    )
    assert log_value(cleanup, "outcome") == "ok"
    # the shell the refused answer made is undone as a commit failure, as documented
    wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_SHELL_CLEANUP, trigger="commit_failed"
    )
    assert (
        len(audit_entries(setup.api, setup.user.username, AUDIT_RECORDING_FAILED)) == 1
    )
