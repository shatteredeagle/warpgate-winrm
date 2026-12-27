"""Lab: killing a PowerShell session through Warpgate removes its shell and
`wsmprovhost.exe` on the real domain controller, and leaves a shell that was
detached with Disconnect (needs the lab, see README-winrm.md)."""

import threading
import time

import pytest

from .api_client import admin_client, sdk
from .winrm_client import (
    live_session,
    log_value,
    make_setup,
    wait_for,
    wait_for_audit_event,
    warpgate_client,
)
from .winrm_lab import (
    DC_HTTP_PORT,
    DC_HTTPS_PORT,
    KDC_URL,
    LAB_DC_HOST,
    LAB_REALM,
    dc as run_on_dc,
    lab_creds,
    lab_only,
    lab_reachable,
)


def dc(script):
    return run_on_dc(script, timeout=240).stdout.strip()


def ps_shells():
    """ShellIds of the PowerShell shells on DC (not the harness's own)."""
    out = dc(
        "Get-WSManInstance -ResourceURI shell -Enumerate | "
        "Where-Object { $_.ResourceUri -like '*powershell*' } | % { $_.ShellId }"
    )
    return {line.strip().upper() for line in out.splitlines() if line.strip()}


def sleepers():
    return int(dc("(Get-Process wsmprovhost -ErrorAction SilentlyContinue | measure).Count") or 0)


CASES = [
    pytest.param((DC_HTTPS_PORT, sdk.TlsMode.REQUIRED, False, None), id="https-basic"),
    pytest.param(
        (DC_HTTP_PORT, sdk.TlsMode.DISABLED, True, KDC_URL),
        id="http-kerberos-sealed",
    ),
]


@lab_only
@pytest.mark.parametrize("case", CASES)
def test_kill_removes_the_shell_on_dc_and_keeps_a_detached_one(winrm_wg, case):
    from pypsrp.powershell import PowerShell, RunspacePool

    port, tls_mode, negotiate, kdc = case
    assert lab_reachable(port), f"the lab is not forwarding 127.0.0.1:{port}"
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        user, target = make_setup(
            api,
            port=port,
            password=lab_creds()["ADMIN_PW"],
            username="Administrator",
            domain=LAB_REALM.lower(),
            negotiate=negotiate,
            tls_mode=tls_mode,
            kdc_url=kdc,
            spn_host=LAB_DC_HOST if negotiate else None,
        )
        client = warpgate_client(winrm_wg, f"{user.username}:{target.name}", "123")

        # a shell that is detached with Disconnect before the kill
        keep = RunspacePool(client.pypsrp_wsman())
        keep.open()
        keeper = PowerShell(keep)
        keeper.add_script("Start-Sleep 300")
        keeper.begin_invoke()
        wait_for(lambda: keep.id.upper() in ps_shells(), "the shell to exist", timeout=60)
        keep.disconnect()
        # the session that runs Start-Sleep 300 and is killed
        pool = RunspacePool(client.pypsrp_wsman())
        pool.open()
        victim = PowerShell(pool)
        victim.add_script("Start-Sleep 300")
        result = {}

        def run():
            try:
                victim.invoke()
            except Exception as e:  # noqa: BLE001
                result["error"] = e

        thread = threading.Thread(target=run, daemon=True)
        thread.start()
        mine = {keep.id.upper(), pool.id.upper()}
        wait_for(lambda: mine <= ps_shells(), "both shells to exist", timeout=60)
        assert sleepers() >= 2

        t0 = time.monotonic()
        api.close_session(live_session(api, user.username).id)
        thread.join(15)
        wait_for(lambda: pool.id.upper() not in ps_shells(), "the shell to go", timeout=60)
        print("cleanup took", time.monotonic() - t0)
        left = mine & ps_shells()
        assert left == {keep.id.upper()}
        # the one that is left is the detached one: its wsmprovhost still runs
        assert sleepers() >= 1
        entry = wait_for_audit_event(api, user.username, "WinRmShellCleanup1")
        assert log_value(entry, "outcome") == "ok"
        assert log_value(entry, "shell_id") == pool.id.upper()
        # tidy up the detached shell on DC
        for shell in left:
            dc(f"Remove-WSManInstance -ResourceURI shell -SelectorSet @{{ShellId='{shell}'}}")
