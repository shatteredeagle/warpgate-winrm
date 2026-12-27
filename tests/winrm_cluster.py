"""Two Warpgate nodes on one database with the WinRM listener enabled and a
WinRM target that is the fake WS-Man server (`winrm_fake_server.py`).

The fake target is a process of its own: its shell table outlives either node,
so a test sees what the target holds while a node is stopped or killed.

The database is a shared SQLite file by default; `postgres` (container
`wgtest-cluster-pg-*`) and `mysql` (container `wgtest-cluster-mysql-*`) are
selected through the `winrm_cluster` fixture's parameter. The default set is
`sqlite,postgres`; `WARPGATE_TEST_CLUSTER_DBS` lists others, for example
`sqlite,postgres,mysql`.
"""

import contextlib
import os
import subprocess
import time
import uuid
from dataclasses import dataclass, field
from typing import Optional

import pytest

from .api_client import admin_client, sdk
from .conftest import WarpgateProcess, binary_path, cargo_root
from .util import open_wg_sqlite_db, wait_port
from .winrm_client import WinRMSetup, create_winrm_setup, warpgate_client
from .winrm_conftest import CLUSTER_DBS, WinRMServer  # noqa: F401

def binary_missing_reason() -> Optional[str]:
    """Why the nodes cannot start, or None."""
    binary = cargo_root / binary_path
    if not binary.exists():
        return f"no warpgate binary at {binary}"
    return None


_driver_checked: dict = {}


def require_database_driver(kind: str):
    """Fails the test, with the build command, when the built `warpgate` was
    compiled without the driver for `kind` (a plain `cargo build -p warpgate`
    has `sqlite` only; `tests/run.sh` builds with `--all-features`).

    `unattended-setup` against a database nobody listens on fails at once:
    with "no supporting driver" when the driver is missing, with a connection
    error when it is there."""
    if kind == "sqlite" or _driver_checked.get(kind):
        return
    import tempfile

    with tempfile.TemporaryDirectory() as tmp:
        done = subprocess.run(
            [
                str(cargo_root / binary_path),
                "--config", f"{tmp}/probe.yaml",
                "unattended-setup",
                "--data-path", tmp,
                "--external-host", "probe",
                "--http-port", "1", "--ssh-port", "2", "--mysql-port", "3",
                "--postgres-port", "4", "--kubernetes-port", "5",
                "--database-url", f"{kind}://u:p@127.0.0.1:1/db",
            ],  # fmt: skip
            capture_output=True,
            text=True,
            env={"WARPGATE_ADMIN_PASSWORD": "probe", "PATH": os.environ["PATH"]},
            timeout=60,
        )
    if "no supporting driver" in done.stdout + done.stderr:
        pytest.fail(
            f"{cargo_root / binary_path} has no {kind} driver: build it with "
            f"`cargo build -p warpgate --features {kind}` (or `--all-features`)",
            pytrace=False,
        )
    _driver_checked[kind] = True


@dataclass
class Database:
    kind: str
    url: Optional[str] = None  # None: the sqlite file `start_wg` creates
    container: Optional[str] = None

    def stop(self):
        if self.container:
            subprocess.run(
                ["docker", "rm", "-f", self.container],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )


def _docker_ok() -> bool:
    return (
        subprocess.run(
            ["docker", "info"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL
        ).returncode
        == 0
    )


def skip_or_fail(reason: str):
    """Skips the test; fails it when `WARPGATE_REQUIRE_DB_TESTS` says the database tests must
    run (CI), so a missing Docker does not turn them into silent skips."""
    if os.environ.get("WARPGATE_REQUIRE_DB_TESTS", "") not in ("", "0"):
        pytest.fail(f"{reason} (WARPGATE_REQUIRE_DB_TESTS is set)")
    pytest.skip(reason)


def start_database(kind: str) -> Database:
    """The shared database of a cluster. Skips the test when the container
    engine or image is not available."""
    if kind == "sqlite":
        return Database("sqlite")
    from .util import alloc_port

    require_database_driver(kind)
    if not _docker_ok():
        skip_or_fail(f"{kind} cluster database needs a running Docker")
    port = alloc_port()
    name = f"wgtest-cluster-{'pg' if kind == 'postgres' else kind}-{uuid.uuid4().hex[:8]}"
    if kind == "postgres":
        cmd = [
            "docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:5432",
            "-e", "POSTGRES_USER=user", "-e", "POSTGRES_PASSWORD=123",
            "-e", "POSTGRES_DB=db", "postgres:16-alpine",
        ]  # fmt: skip
        ready = ["pg_isready", "-h", "localhost", "-U", "user"]
        url = f"postgres://user:123@127.0.0.1:{port}/db"
    elif kind == "mysql":
        cmd = [
            "docker", "run", "-d", "--rm", "--name", name, "-p", f"127.0.0.1:{port}:3306",
            "-e", "MYSQL_ROOT_PASSWORD=123", "-e", "MYSQL_USER=user",
            "-e", "MYSQL_PASSWORD=123", "-e", "MYSQL_DATABASE=db", "mysql:8.0",
        ]  # fmt: skip
        ready = ["mysql", "-uuser", "-p123", "-h127.0.0.1", "-e", "select 1", "db"]
        url = f"mysql://user:123@127.0.0.1:{port}/db"
    else:
        raise ValueError(f"unknown cluster database {kind}")
    started = subprocess.run(cmd, capture_output=True, text=True)
    if started.returncode != 0:
        skip_or_fail(f"cannot start {kind}: {started.stderr.strip()[:200]}")
    db = Database(kind, url, name)
    deadline = time.monotonic() + 90
    while time.monotonic() < deadline:
        probe = subprocess.run(
            ["docker", "exec", name, *ready],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        if probe.returncode == 0:
            # the image restarts the server once after initialising
            time.sleep(3 if kind == "mysql" else 0)
            return db
        time.sleep(1)
    db.stop()
    raise AssertionError(f"{kind} did not become ready")


@dataclass
class WinRMCluster:
    """Nodes `a` and `b` on one database; `server` is the shared target."""

    a: WarpgateProcess
    b: WarpgateProcess
    server: WinRMServer
    database: Database
    processes: object
    _clients: list = field(default_factory=list)

    @property
    def nodes(self):
        return [self.a, self.b]

    def api(self, node: Optional[WarpgateProcess] = None):
        """Admin API client of a node (default: node a); both see one database."""
        return admin_client(f"https://localhost:{(node or self.a).http_port}")

    def setup(self, api, **target_kwargs) -> WinRMSetup:
        """A role, a user with a password, and a target on the fake server."""
        return create_winrm_setup(api, self.server, **target_kwargs)

    def client(self, node: WarpgateProcess, setup: WinRMSetup, user=None):
        user = user or setup.user
        return warpgate_client(
            node, f"{user.username}:{setup.target.name}", setup.password
        )

    def another_user(self, setup: WinRMSetup, name: str):
        """Another user of the same target (and so of the same Windows account)."""
        user = setup.api.create_user(sdk.CreateUserRequest(username=name))
        setup.api.add_user_role(user.id, setup.role.id)
        setup.api.create_password_credential(
            user.id, sdk.NewPasswordCredential(password=setup.password)
        )
        return user

    # -- database access, for what the admin API does not show ---------------

    def sql(self, query: str, params=()) -> list:
        """Rows of a read query on the shared database."""
        if self.database.kind == "sqlite":
            with open_wg_sqlite_db(self.a.config_path) as db:
                return db.execute(query, params).fetchall()
        assert not params, "parameters are for sqlite only"
        engine = {
            "postgres": ["psql", "-U", "user", "-d", "db", "-At", "-F", "|", "-c"],
            "mysql": ["mysql", "-uuser", "-p123", "db", "-N", "-B", "-e"],
        }[self.database.kind]
        out = subprocess.run(
            ["docker", "exec", self.database.container, *engine, query],
            capture_output=True,
            text=True,
            check=True,
        ).stdout
        return [tuple(line.split("|" if self.database.kind == "postgres" else "\t"))
                for line in out.splitlines() if line]

    def exec_sql(self, statement: str):
        """A write statement on the shared database (fault injection): a
        script for sqlite, SQL for `psql` on postgres."""
        if self.database.kind == "postgres":
            subprocess.run(
                [
                    "docker", "exec", self.database.container, "psql", "-U", "user",
                    "-d", "db", "-v", "ON_ERROR_STOP=1", "-c", statement,
                ],
                check=True,
                capture_output=True,
            )  # fmt: skip
            return
        assert self.database.kind == "sqlite", "fault injection: sqlite and postgres"
        with open_wg_sqlite_db(self.a.config_path) as db:
            db.executescript(statement)

    def live_user_sessions(self, username: Optional[str] = None) -> list:
        """(session id, node id) of each open WinRM user session."""
        with self.api() as api:
            sessions = [
                s
                for s in api.get_sessions(username=username).items
                if s.protocol == "WinRM" and s.ended is None
            ]
        return [(str(s.id), s) for s in sessions]

    def shell_rows(self) -> list:
        """Rows of the shell table (needs the cluster state tables)."""
        return self.sql("SELECT * FROM winrm_shells")


def start_cluster(processes, server: WinRMServer, kind="sqlite", config_patch=None):
    reason = binary_missing_reason()
    if reason:
        pytest.skip(reason)
    database = start_database(kind)
    try:
        a = processes.start_wg(
            winrm=True, database_url=database.url, config_patch=config_patch
        )
        wait_port(a.http_port, for_process=a.process, recv=False)
        wait_port(a.winrm_port, for_process=a.process, recv=False)
        b = processes.start_wg(share_with=a)
        wait_port(b.http_port, for_process=b.process, recv=False)
        wait_port(b.winrm_port, for_process=b.process, recv=False)
        cluster = WinRMCluster(a, b, server, database, processes)
        with cluster.api() as api:
            api.update_parameters(
                sdk.ParameterUpdate(
                    login_protection_enabled=False, lp_ip_max_attempts=1_000_000
                )
            )
    except BaseException:
        database.stop()
        raise
    return cluster


@contextlib.contextmanager
def running_cluster(processes, server, kind="sqlite", config_patch=None):
    cluster = start_cluster(processes, server, kind, config_patch)
    try:
        yield cluster
    finally:
        cluster.database.stop()


# -- helpers for the scenarios ---------------------------------------------

SHELL_NS = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell"
RES_PS = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"

_ENVELOPE = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" '
    'xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">'
    "<s:Header>"
    "<a:To>https://127.0.0.1/wsman</a:To>"
    "<w:ResourceURI s:mustUnderstand=\"true\">{resource}</w:ResourceURI>"
    "<a:ReplyTo><a:Address s:mustUnderstand=\"true\">http://schemas.xmlsoap.org/"
    "ws/2004/08/addressing/role/anonymous</a:Address></a:ReplyTo>"
    "<a:Action s:mustUnderstand=\"true\">{action}</a:Action>"
    "<a:MessageID>uuid:{message_id}</a:MessageID>"
    "<w:SelectorSet><w:Selector Name=\"ShellId\">{shell_id}</w:Selector></w:SelectorSet>"
    "</s:Header><s:Body>{body}</s:Body></s:Envelope>"
)


def wsman_call(client, action: str, shell_id: str, body="", resource=None, **kw):
    """One raw shell request (`action`: `Disconnect`, `Reconnect`, `Send`, ...)
    through `client` (a `WinRMClient`); returns the HTTP response. `kw` goes to
    `requests` (for example `timeout`)."""
    envelope = _ENVELOPE.format(
        resource=resource or f"{SHELL_NS}/cmd",
        action=f"{SHELL_NS}/{action}",
        message_id=str(uuid.uuid4()).upper(),
        shell_id=shell_id,
        body=body,
    )
    return client.post(envelope, **kw)


def psrp_fragment(object_id: int, fragment_id: int, data: bytes, *, start, end):
    """One PSRP fragment: object id, fragment id, flags (start 1, end 2), length."""
    flags = (1 if start else 0) | (2 if end else 0)
    return (
        object_id.to_bytes(8, "big")
        + fragment_id.to_bytes(8, "big")
        + bytes([flags])
        + len(data).to_bytes(4, "big")
        + data
    )


def send_body(command_id: str, data: bytes, stream="stdin") -> str:
    import base64

    return (
        f'<rsp:Send><rsp:Stream Name="{stream}" CommandId="{command_id}">'
        f"{base64.b64encode(data).decode()}</rsp:Stream></rsp:Send>"
    )


def requests_of(server: WinRMServer, action: str, shell_id: Optional[str] = None):
    """Logged requests of the target whose Action ends with `action`."""
    out = []
    for r in server.requests():
        if not (r.get("action") or "").endswith(action):
            continue
        shell = (r.get("selectors") or {}).get("ShellId")
        if shell_id is None or (shell or "").upper() == shell_id.upper():
            out.append(r)
    return out


def start_inflight_receive(server: WinRMServer, client):
    """A shell with a command whose Receive is a long poll on the target.
    Returns (thread, result); `result["shell_id"]` is the shell."""
    from .winrm_client import wait_for

    server.control(receive_delay=60)
    thread, result = client.start_receive_in_thread()
    assert result["started"].wait(10)
    wait_for(
        lambda: any(a.endswith("/Command") for a in server.actions()),
        "the command to reach the target",
    )
    time.sleep(2)
    return thread, result


def hard_kill(node: WarpgateProcess):
    """SIGKILL of the node and its children, so it never runs its shutdown."""
    from .test_cluster_failover import _hard_kill

    _hard_kill(node)


def expire_node(cluster: "WinRMCluster", node_id: str):
    """Moves the node's heartbeat into the year 2000, past any timeout."""
    if cluster.database.kind == "sqlite":
        from .test_cluster_failover import _expire_heartbeat

        # the node id is text or bytes in the file, as for the session ids
        for form in _sqlite_uuid_forms(node_id):
            _expire_heartbeat(cluster.a.config_path, form)
        return
    assert cluster.database.kind == "postgres"
    subprocess.run(
        [
            "docker", "exec", cluster.database.container, "psql", "-U", "user",
            "-d", "db", "-c",
            f"UPDATE nodes SET last_seen = '2000-01-01' WHERE id = '{node_id}'",
        ],
        check=True,
        capture_output=True,
    )  # fmt: skip


def _sqlite_uuid_forms(value: str):
    """A uuid as sqlite may store it: text or 16 bytes (the column type depends
    on the entity)."""
    return (value, uuid.UUID(value).bytes)


def session_node_id(cluster: "WinRMCluster", session_id: str) -> str:
    """The node that owns a user session, as a uuid string."""
    if cluster.database.kind == "sqlite":
        rows = cluster.sql(
            "SELECT node_id FROM user_sessions WHERE id = ? OR id = ?",
            _sqlite_uuid_forms(session_id),
        )
        node = rows[0][0]
        return str(uuid.UUID(bytes=node)) if isinstance(node, bytes) else str(node)
    return str(cluster.sql(f"SELECT node_id FROM user_sessions WHERE id = '{session_id}'")[0][0])
