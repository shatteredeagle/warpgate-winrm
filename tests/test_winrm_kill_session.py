"""An admin closing the session aborts an in-flight long-poll Receive."""

import time



from .api_client import admin_client
from .winrm_client import (
    create_winrm_setup,
    log_value,
    wait_for,
    wait_for_audit_event,
    wait_for_status_other_than,
    warpgate_client,
    winrm_sessions,
)


def test_kill_session_aborts_inflight_receive(winrm_wg_alone, winrm_server):
    # Own gateway: the refusal this test waits for in the audit log is written at
    # most five times per client address and minute, and the shared one has seen
    # every other WinRM test's refusals from 127.0.0.1.
    winrm_wg = winrm_wg_alone
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        # The target holds each Receive for a minute: a long poll.
        winrm_server.control(receive_delay=60)
        thread, result = client.start_receive_in_thread()
        assert result["started"].wait(10)

        deadline = time.time() + 15
        sessions = []
        while time.time() < deadline and not sessions:
            sessions = [
                s for s in winrm_sessions(api, setup.user.username) if s.ended is None
            ]
            time.sleep(0.2)
        assert sessions, "no live WinRM session while Receive is in flight"
        # Make sure Warpgate has forwarded the Receive to the target.
        deadline = time.time() + 15
        while time.time() < deadline and not any(
            a.endswith("/Receive") for a in winrm_server.actions()
        ):
            time.sleep(0.2)

        t0 = time.monotonic()
        api.close_session(sessions[0].id)
        thread.join(10)
        assert not thread.is_alive(), "client Receive was not aborted by the kill"
        assert time.monotonic() - t0 < 10
        assert "error" in result, "Receive unexpectedly succeeded"
        # a closed connection, not a 401: PowerShell takes a 401 for refused credentials
        assert "401" not in str(result["error"]), result["error"]

        ended = [
            s for s in winrm_sessions(api, setup.user.username) if s.ended is not None
        ]
        assert ended
        # A login in the next seconds would start the same session again, so it is
        # refused with a 503 (not a 401); after that, killing a session does not ban the user.
        refused = client.identify()
        assert refused.status_code == 503, refused.status_code
        assert "Retry-After" in refused.headers
        # the audit log says so with its own event, not as a refused target
        entry = wait_for_audit_event(api, setup.user.username, "WinRmSessionEndedRefused1")
        assert log_value(entry, "target_name") == setup.target.name
        assert wait_for_status_other_than(client.identify, 503).status_code == 200
        live = [s for s in winrm_sessions(api, setup.user.username) if s.ended is None]
        assert live and live[0].id != sessions[0].id


def test_target_connection_is_dropped_on_kill(winrm_wg, winrm_server):
    """After the kill the upstream leg of the session is closed (the target sees the in-flight
    Receive abandoned) and gets no further requests but the cleanup's."""
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )
        winrm_server.control(receive_delay=60)
        thread, result = client.start_receive_in_thread()
        assert result["started"].wait(10), "the Receive did not start"
        wait_for(
            lambda: any(a.endswith("/Command") for a in winrm_server.actions()),
            "the command to reach the target",
        )
        # the target logs a long poll only when it answers or is left; it is in flight once the
        # Command it belongs to has been answered and the poll has had time to arrive
        time.sleep(2)
        n = len(winrm_server.requests())
        sessions = [
            s for s in winrm_sessions(api, setup.user.username) if s.ended is None
        ]
        assert sessions
        api.close_session(sessions[0].id)
        thread.join(10)
        assert not thread.is_alive()
        # the fake notices the client leaving a long poll and logs it: the leg was closed
        # long before the 60 s the poll would have taken
        wait_for(
            lambda: any(
                r.get("client_gone") and (r.get("action") or "").endswith("/Receive")
                for r in winrm_server.requests()[n:]
            ),
            "the target to see the Receive abandoned",
            timeout=15,
        )
        later = winrm_server.requests()[n:]
        # nothing else goes upstream; the only new requests are the cleanup of the shell
        # (Config > WinRM)
        others = {
            (r.get("action") or "").rsplit("/", 1)[-1]
            for r in later
            if not r.get("client_gone")
        }
        assert others <= {"Signal", "Delete"}, later
