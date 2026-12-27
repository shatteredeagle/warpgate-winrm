"""Lifetimes of WinRM sessions (`session_max_age`) and the pre-auth connection floor of the
WinRM listeners, with the fake WS-Man target. The connection caps are fixed; they are tested
with small injected limits in the correlator unit tests."""

import time
from concurrent.futures import ThreadPoolExecutor

import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import wait_port
from .winrm_client import (
    IDENTIFY_BODY,
    SOAP_CT,
    create_winrm_setup,
    warpgate_client,
    winrm_sessions,
)


def start(processes: ProcessManager, patch):
    wg = processes.start_wg(winrm=True, config_patch={"winrm": patch})
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(login_protection_enabled=False, lp_ip_max_attempts=1_000_000)
        )
    return wg


def test_a_session_past_session_max_age_keeps_its_connections_and_takes_no_new_ones(
    processes, winrm_server
):
    wg = start(processes, {"session_max_age": "2s"})
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(wg, f"{setup.user.username}:{setup.target.name}", setup.password)
        keep = requests.Session()

        def post():
            return keep.post(
                client.url,
                data=IDENTIFY_BODY.encode(),
                auth=(client.username, client.password),
                verify=False,
                headers={"Content-Type": SOAP_CT},
            )

        assert post().status_code == 200
        (first,) = {s.id for s in winrm_sessions(api, setup.user.username)}
        time.sleep(3)
        # past the maximum age a new connection gets a session of its own ...
        assert client.identify().status_code == 200
        ids = {s.id for s in winrm_sessions(api, setup.user.username)}
        assert len(ids) == 2, "a session older than session_max_age was joined again"
        # ... and the connection that was open before is neither cut nor refused
        time.sleep(12)  # past a round of the vacuum
        assert post().status_code == 200
        assert first in {s.id for s in winrm_sessions(api, setup.user.username)}
        assert api.get_session(first).ended is None
        keep.close()


def test_many_connections_at_once_from_one_address_are_all_served(winrm_wg, winrm_server):
    # the global login protection allows 32 unauthenticated connections per address;
    # the WinRM listener allows at least 256
    with admin_client(f"https://localhost:{winrm_wg.http_port}") as api:
        original = api.get_parameters().lp_preauth_max_connections_per_source
        api.update_parameters(sdk.ParameterUpdate(lp_preauth_max_connections_per_source=32))
        setup = create_winrm_setup(api, winrm_server)
        client = warpgate_client(
            winrm_wg, f"{setup.user.username}:{setup.target.name}", setup.password
        )

        def one(_):
            try:
                return client.identify().status_code
            except requests.RequestException as error:
                return repr(error)

        try:
            with ThreadPoolExecutor(max_workers=100) as pool:
                results = list(pool.map(one, range(100)))
        finally:
            api.update_parameters(
                sdk.ParameterUpdate(lp_preauth_max_connections_per_source=original)
            )
        assert results.count(200) == 100, results
