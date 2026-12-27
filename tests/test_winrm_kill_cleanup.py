"""After an admin kills a WinRM session Warpgate closes the shells the session
left on the target (`Signal terminate`, `Delete`, over a fresh connection) and
audits each one as `WinRmShellCleanup1` (Config > WinRM)."""

import threading
import time

import pytest
from winrm.exceptions import WSManFaultError

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import wait_port
from .winrm_client import (
    CLEANUP_ATTEMPTS,
    audit_entries,
    create_winrm_setup,
    log_value,
    wait_for_audit_event,
    warpgate_client,
    live_session,
    wait_for,
    wait_for_status_other_than,
)


AUDIT_CLEANUP = "WinRmShellCleanup1"


def requests_of(server, action, shell_id=None):
    out = []
    for r in server.requests():
        if not (r.get("action") or "").endswith(action):
            continue
        shell = (r.get("selectors") or {}).get("ShellId")
        if shell_id is None or (shell or "").upper() == shell_id.upper():
            out.append(r)
    return out


def start_inflight_receive(winrm_server, client):
    """A shell with a command whose Receive is a long poll on the target."""
    winrm_server.control(receive_delay=60)
    thread, result = client.start_receive_in_thread()
    assert result["started"].wait(10)
    # the target logs a long poll only when it answers: wait for the Command
    # before it, then give the Receive time to be forwarded
    wait_for(
        lambda: any(a.endswith("/Command") for a in winrm_server.actions()),
        "the command to reach the target",
    )
    time.sleep(2)
    return thread, result


def test_kill_signals_and_deletes_the_pywinrm_shell(winrm_wg, winrm_server):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        thread, result = start_inflight_receive(winrm_server, client)
        shell_id = result["shell_id"]
        assert shell_id.upper() in {s.upper() for s in winrm_server.control()["shells"]}
        # nothing has cleaned up yet
        assert not requests_of(winrm_server, "/Delete", shell_id)

        t0 = time.monotonic()
        api.close_session(live_session(api, setup.user.username).id)
        thread.join(10)
        # the kill itself is not delayed by the cleanup
        assert not thread.is_alive() and time.monotonic() - t0 < 10
        assert "error" in result

        # the target got a Signal terminate for the command, then the Delete
        wait_for(
            lambda: requests_of(winrm_server, "/Delete", shell_id),
            "the Delete on the target",
        )
        signals = requests_of(winrm_server, "/Signal", shell_id)
        assert signals, "no Signal terminate before the Delete"
        assert "signal/terminate" in signals[0]["body"]
        assert signals[0]["ts"] <= requests_of(winrm_server, "/Delete", shell_id)[0]["ts"]
        assert shell_id.upper() not in {s.upper() for s in winrm_server.control()["shells"]}

        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id.upper()
        )
        assert log_value(entry, "outcome") == "ok"
        assert log_value(entry, "trigger") == "kill"
        assert log_value(entry, "commands") == "1"


def test_kill_deletes_the_powershell_shell(winrm_wg, winrm_server):
    from pypsrp.powershell import PowerShell, RunspacePool

    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        pool = RunspacePool(client.pypsrp_wsman())
        pool.open()
        # the target's own id of the shell (not the runspace pool id)
        (shell_id,) = (s.upper() for s in winrm_server.control()["shells"])
        winrm_server.control(receive_delay=60)
        ps = PowerShell(pool)
        ps.add_script("Start-Sleep 300")
        result = {}


        def run():
            try:
                result["output"] = ps.invoke()
            except Exception as e:  # noqa: BLE001
                result["error"] = e

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        wait_for(
            lambda: requests_of(winrm_server, "/Command"),
            "the pipeline to start on the target",
        )
        time.sleep(2)
        assert shell_id in {s.upper() for s in winrm_server.control()["shells"]}

        api.close_session(live_session(api, setup.user.username).id)
        thread.join(15)
        wait_for(
            lambda: requests_of(winrm_server, "/Delete", shell_id),
            "the Delete of the PowerShell shell",
        )
        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id
        )
        assert log_value(entry, "outcome") == "ok"
        assert "powershell" in log_value(entry, "resource_uri").lower()
        assert shell_id not in {s.upper() for s in winrm_server.control()["shells"]}


def refused_through_warpgate(setup, winrm_wg, winrm_server, shell_id, command_id):
    """The shell of a killed session is not reachable through Warpgate: the refusal is the
    unknown-shell fault, and nothing reaches the target for it."""
    again = warpgate_client(
        winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
    )
    wait_for_status_other_than(again.identify, 503)  # the refusal window after a kill
    receives = len(requests_of(winrm_server, "/Receive", shell_id))
    with pytest.raises(WSManFaultError) as fault:
        again.pywinrm_protocol().get_command_output(shell_id, command_id)
    assert fault.value.code == 500
    assert "InvalidSelectors" in (fault.value.fault_subcode or ""), fault.value.response
    assert len(requests_of(winrm_server, "/Receive", shell_id)) == receives


def test_a_failed_cleanup_keeps_the_shell_and_a_later_try_closes_it(
    winrm_wg, winrm_server
):
    """Windows' account password changes while the session is open. The kill is not delayed, the
    failed close is not reported (the shell is still there), and when the password is right again
    the next try deletes the shell and audits it as ok."""
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        thread, result = start_inflight_receive(winrm_server, client)
        shell_id = result["shell_id"]
        winrm_server.control(password="rotated-elsewhere")
        rejected = sum(1 for r in winrm_server.requests() if r.get("auth") == "rejected")
        api.close_session(live_session(api, setup.user.username).id)
        thread.join(10)
        assert not thread.is_alive()

        # the first try reached the target and was refused
        wait_for(
            lambda: sum(1 for r in winrm_server.requests() if r.get("auth") == "rejected")
            > rejected,
            "the first cleanup try to be refused by the target",
        )
        assert not requests_of(winrm_server, "/Delete", shell_id)
        # a failed try is not the end of the shell: nothing is reported yet
        assert not audit_entries(
            api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id.upper()
        )
        refused_through_warpgate(
            setup, winrm_wg, winrm_server, shell_id, result["command_id"]
        )

        winrm_server.control(password=winrm_server.password)
        wait_for(
            lambda: requests_of(winrm_server, "/Delete", shell_id),
            "a later try to delete the shell",
            timeout=240,
        )
        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id.upper()
        )
        assert log_value(entry, "outcome") == "ok"
        assert shell_id.upper() not in winrm_server.shell_ids()


@pytest.mark.slow
def test_a_target_that_keeps_refusing_the_close_is_given_up_after_four_tries(
    winrm_wg, winrm_server
):
    """Only an answer that refuses the close counts as a try (a target that is down or does not
    accept the login says nothing about the shell, its row is kept until it expires)."""
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        thread, result = start_inflight_receive(winrm_server, client)
        shell_id = result["shell_id"]
        # the target answers every Delete with a fault from now on
        winrm_server.control(
            faults={
                "/Delete": {
                    "code": "s:Receiver",
                    "subcode": "w:InternalError",
                    "reason": "the shell cannot be closed",
                }
            }
        )
        api.close_session(live_session(api, setup.user.username).id)
        thread.join(10)
        assert not thread.is_alive()
        # one report, after the last try: a kept claim is taken over after two minutes, so the
        # tries are about two minutes and ten seconds apart
        entry = wait_for_audit_event(
            api,
            setup.user.username,
            AUDIT_CLEANUP,
            shell_id=shell_id.upper(),
            timeout=600,
        )
        assert log_value(entry, "outcome") == "abandoned"
        assert f"{CLEANUP_ATTEMPTS} tries" in log_value(entry, "detail")
        assert shell_id.upper() in winrm_server.shell_ids()
        assert (
            len(
                audit_entries(
                    api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id.upper()
                )
            )
            == 1
        )


def start(processes: ProcessManager, patch, **parameters):
    wg = processes.start_wg(winrm=True, config_patch={"winrm": patch})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(
                login_protection_enabled=False, lp_ip_max_attempts=1_000_000, **parameters
            )
        )
    return wg


def test_cleanup_can_be_turned_off(processes, winrm_server):
    wg = start(processes, {}, winrm_cleanup_shells_on_kill=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(wg, f"{setup.user.username}:{setup.target.name}", setup.password)
        thread, result = start_inflight_receive(winrm_server, client)
        api.close_session(live_session(api, setup.user.username).id)
        thread.join(10)
        time.sleep(5)
        assert not requests_of(winrm_server, "/Delete", result["shell_id"])
        assert result["shell_id"].upper() in {s.upper() for s in winrm_server.control()["shells"]}


def test_expiry_cleans_up_only_when_asked(processes, winrm_server):
    wg = start(processes, {}, winrm_cleanup_shells_on_expiry=True)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(wg, f"{setup.user.username}:{setup.target.name}", setup.password)
        protocol = client.pywinrm_protocol()
        shell_id = protocol.open_shell()
        # a session that nobody uses for a minute ends by itself (checked every 10 s)
        protocol.transport.session.close()
        wait_for(
            lambda: requests_of(winrm_server, "/Delete", shell_id),
            "the cleanup of the idle session",
            timeout=100,
        )
        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id.upper()
        )
        assert log_value(entry, "trigger") == "expiry"
        assert log_value(entry, "outcome") == "ok"


def _create_and_leave(client):
    """Sends a Create the target is too slow to answer: the client gives up after two seconds
    and its connection is closed."""
    import winrm

    protocol = winrm.Protocol(
        endpoint=client.url,
        transport="basic",
        username=client.username,
        password=client.password,
        server_cert_validation="ignore",
        message_encryption="never",
        read_timeout_sec=2,
        operation_timeout_sec=1,
    )
    with pytest.raises(Exception):
        protocol.open_shell()


def test_a_create_that_the_client_left_in_flight_has_its_shell_deleted(
    winrm_wg, winrm_server
):
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        before = set(winrm_server.created_shells())
        # the target makes the shell at once and answers 6 s later
        winrm_server.control(create_delay=6)
        try:
            _create_and_leave(client)
            wait_for(
                lambda: set(winrm_server.created_shells()) - before,
                "the target to make the shell",
            )
            (shell_id,) = set(winrm_server.created_shells()) - before
            # the client is gone before the answer: the shell is deleted as soon as it arrives
            wait_for(
                lambda: winrm_server.delete_count(shell_id) == 1,
                "the Delete of the shell the client left behind",
                timeout=30,
            )
        finally:
            winrm_server.control(create_delay=0)
        assert shell_id not in winrm_server.shell_ids()

        entry = wait_for_audit_event(
            api, setup.user.username, AUDIT_CLEANUP, shell_id=shell_id
        )
        assert log_value(entry, "outcome") == "ok"
        assert log_value(entry, "trigger") == "client_gone"
