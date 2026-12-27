"""What the relay does with the target's answer: the Keepalive documents of the target, and an
answer that is too large to audit."""

import contextlib

import pytest
import requests

from .api_client import admin_client
from .winrm_client import (
    create_winrm_setup,
    log_value,
    ndjson,
    wait_for_audit_event,
    wait_for_recording,
    warpgate_client,
    winrm_sessions,
)
from .winrm_fake_server import KEEPALIVE_DOCUMENT

AUDIT_RESPONSE_REFUSED = "WinRmResponseRefused1"


@pytest.fixture
def setup(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        yield create_winrm_setup(api, winrm_server)


def start_command(winrm_wg, setup, command="echo", args=("hi",)):
    client = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    protocol = client.pywinrm_protocol()
    shell = protocol.open_shell()
    return protocol, shell, protocol.run_command(shell, command, list(args))


def receive_bytes(protocol, shell, command):
    """What the gateway answered to one `Receive`, as it came (a client that does not read two
    documents in one answer fails on it, and that is not what is looked at)."""
    seen = []
    send = protocol.send_message

    def capture(message):
        answer = send(message)
        seen.append(answer)
        return answer

    protocol.send_message = capture
    with contextlib.suppress(Exception):
        protocol.get_command_output_raw(shell, command)
    protocol.send_message = send
    return seen[-1] if seen else b""


def test_the_keepalive_of_the_target_reaches_the_client_before_the_answer(
    winrm_wg, winrm_server, setup
):
    winrm_server.control(keepalive=True, receive_delay=0.5)
    protocol, shell, command = start_command(winrm_wg, setup)
    answer = receive_bytes(protocol, shell, command)

    # the target's document, byte for byte, and the answer after it
    assert answer.startswith(KEEPALIVE_DOCUMENT), answer[:200]
    rest = answer[len(KEEPALIVE_DOCUMENT) :]
    assert rest.startswith(b"<") and b"ReceiveResponse" in rest, rest[:200]
    assert b"CommandState/Done" in rest

    # the recording says so: the count in the index, the document in the data line
    session = winrm_sessions(setup.api, setup.user.username)[0]
    recording = wait_for_recording(setup, session)
    base = f"https://localhost:{winrm_wg.http_port}/@warpgate/admin/api/recordings/{recording.id}"
    headers = {"X-Warpgate-Token": "token-value"}
    index = ndjson(requests.get(f"{base}/index", headers=headers, verify=False))
    receives = [line for line in index if (line["action"] or "").endswith("/Receive")]
    assert receives and receives[-1].get("keepalives_forwarded") == 1, receives


def test_an_answer_that_is_too_large_to_audit_is_refused_with_a_fault_and_the_shell_lives(
    winrm_wg, winrm_server, setup
):
    winrm_server.control(receive_padding=4_000_000)
    protocol, shell, command = start_command(winrm_wg, setup)
    with pytest.raises(Exception) as error:
        protocol.get_command_output(shell, command)
    assert "Warpgate" in str(error.value) or "500" in str(error.value), error.value

    refused = wait_for_audit_event(
        setup.api, setup.user.username, AUDIT_RESPONSE_REFUSED, reason="over_cap"
    )
    assert log_value(refused, "before_headers") == "true"
    assert log_value(refused, "shell_kind") == "cmd"

    # the shell is not marked unusable: the next answer is a normal one
    winrm_server.control(receive_padding=0)
    command = protocol.run_command(shell, "echo", ["again"])
    out, _, status = protocol.get_command_output(shell, command)
    assert (status, out.strip()) == (0, b"again")
