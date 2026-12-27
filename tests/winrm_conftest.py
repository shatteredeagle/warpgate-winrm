"""Fixtures of the WinRM tests: the fake WS-Man target, a Warpgate with the
WinRM listener, and one with a Kerberos keytab. Loaded by `conftest.py`."""

import json
import os
import sys
import uuid
from dataclasses import dataclass
from pathlib import Path

import pytest
import requests

from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import alloc_port, port_owners, wait_port
from .winrm_keytab import write_keytab


@dataclass
class WinRMServer:
    """A running fake WS-Man target (see `winrm_fake_server`)."""

    port: int
    username: str
    password: str
    log_path: Path
    cert_path: Path

    @property
    def url(self) -> str:
        return f"https://127.0.0.1:{self.port}/wsman"

    def requests(self) -> list:
        """Every request the server has received so far, oldest first."""
        return [
            json.loads(line)
            for line in self.log_path.read_text().splitlines()
            if line.strip()
        ]

    def actions(self) -> list:
        """The WS-Man Action (or "Identify") of each authorized request."""
        return [r["action"] for r in self.requests() if r.get("action")]

    def shell_ids(self) -> set:
        """Ids (upper case) of the shells that exist on the target now."""
        return {s.upper() for s in self.control()["shells"]}

    def created_shells(self) -> list:
        """Ids (upper case) of every shell created since the target started."""
        return [s.upper() for s in self.control()["created"]]

    def delete_count(self, shell_id: str) -> int:
        """How many `Delete` requests the target has accepted for the shell."""
        deleted = {k.upper(): v for k, v in self.control()["deleted"].items()}
        return deleted.get(shell_id.upper(), 0)

    def control(self, **patch) -> dict:
        """Changes behaviour at run time: receive_delay, faults, command_output,
        password, drop (actions answered by closing the connection).
        `control()` alone only reads the state: the `shells` that exist, the ids
        `created` and how often each was `deleted`."""
        r = requests.post(
            f"{self.url.rsplit('/', 1)[0]}/__control",
            json=patch,
            verify=False,
            timeout=10,
        )
        r.raise_for_status()
        return r.json()


def start_winrm_server(
    processes: ProcessManager,
    username="winuser",
    password="fake-winrm-password",
    receive_delay=0.0,
) -> WinRMServer:
    """Starts the fake WS-Man target (`winrm_fake_server.py`): HTTPS with a
    self-signed certificate, Basic auth, no message encryption, and every
    request logged to a JSON-lines file."""
    data_dir = processes.ctx.tmpdir / f"winrm-server-{uuid.uuid4()}"
    data_dir.mkdir(parents=True)
    port = alloc_port()
    log_path = data_dir / "requests.jsonl"
    log_path.touch()
    p = processes.start(
        [
            sys.executable,
            str(Path(__file__).parent / "winrm_fake_server.py"),
            "--host",
            "127.0.0.1",
            "--port",
            str(port),
            "--username",
            username,
            "--password",
            password,
            "--cert-dir",
            str(data_dir),
            "--log",
            str(log_path),
            "--receive-delay",
            str(receive_delay),
        ]
    )
    port_owners[port] = p
    wait_port(port, for_process=p, recv=False)
    return WinRMServer(
        port=port,
        username=username,
        password=password,
        log_path=log_path,
        cert_path=data_dir / "winrm.crt.pem",
    )


@pytest.fixture
def winrm_server(processes: ProcessManager):
    """A fresh fake WS-Man target per test (Basic `winuser`:`fake-winrm-password`)."""
    return start_winrm_server(processes)


@pytest.fixture(scope="session")
def winrm_wg(processes: ProcessManager):
    """A Warpgate with the WinRM listener enabled, shared by the WinRM tests."""
    wg = processes.start_wg(winrm=True)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(
                login_protection_enabled=False,
                lp_ip_max_attempts=1_000_000,
            )
        )
    yield wg


@pytest.fixture
def winrm_wg_alone(processes: ProcessManager):
    """A Warpgate of this test's own, for a test that waits for an audit event
    the gateway caps per client address and minute (refused targets, ended
    sessions: `KERBEROS_AUDITED_FAILURES_PER_MINUTE`). On the shared `winrm_wg`
    every test connects from 127.0.0.1, so what earlier tests refused in the
    same minute decides whether that event is written at all."""
    wg = processes.start_wg(winrm=True)
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.update_parameters(
            sdk.ParameterUpdate(
                login_protection_enabled=False,
                lp_ip_max_attempts=1_000_000,
            )
        )
    yield wg


@pytest.fixture(scope="module")
def kerberos_wg(processes: ProcessManager, tmp_path_factory):
    """A Warpgate with the plain-HTTP listener and a keytab with a random key:
    tickets cannot be made for it, but everything that happens before a ticket
    is accepted can be checked. `winrm_http_port` is the plain listener."""
    keytab = tmp_path_factory.mktemp("krb") / "winrm.keytab"
    write_keytab(keytab)
    http_port = alloc_port()
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "http_listen": f"127.0.0.1:{http_port}",
                "kerberos": {"keytab_path": str(keytab)},
            }
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(wg.winrm_port, for_process=wg.process, recv=False)
    wait_port(http_port, for_process=wg.process, recv=False)
    wg.winrm_http_port = http_port
    return wg


# Databases the cluster tests run on: `sqlite,postgres` by default, `mysql` can
# be added.
CLUSTER_DBS = [
    d
    for d in os.getenv("WARPGATE_TEST_CLUSTER_DBS", "sqlite,postgres").split(",")
    if d
]


@pytest.fixture(params=CLUSTER_DBS)
def cluster_db(request):
    """The kind of database a cluster test runs on."""
    return request.param


@pytest.fixture
def winrm_cluster(cluster_db, processes: ProcessManager, winrm_server):
    """Two Warpgate nodes on one database (`sqlite` shared file, `postgres` or
    `mysql` container) with the WinRM listener, and a fake target shared by
    both. See `winrm_cluster.py`."""
    from .winrm_cluster import running_cluster

    with running_cluster(processes, winrm_server, cluster_db) as cluster:
        yield cluster
