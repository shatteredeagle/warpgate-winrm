"""WinRM client helpers for the E2E tests: pywinrm and pypsrp wrapped behind one
small interface, plus the target/user setup the WinRM tests share.

The same `WinRMClient` talks to the fake WS-Man server directly
(`winrm_fake_server`) or to Warpgate's WinRM listener, so a test written
against the fake can be pointed at Warpgate by swapping host, port and
credentials. Basic over HTTPS, no message-level encryption, certificate
validation off (Warpgate and the fake both use self-signed certificates).

Username forms Warpgate is expected to accept (same conventions as the other
protocols): `user:target` with the user's password, `ticket-<secret>` with any
password, or a plain `user` when the target is in the URL path
(`/<target>/wsman`, like Kubernetes).
"""

import base64
import json
import threading
import time
from dataclasses import dataclass, field
from typing import Optional
from uuid import uuid4

import requests

from .api_client import admin_client, sdk

SOAP_CT = "application/soap+xml;charset=UTF-8"

IDENTIFY_BODY = (
    '<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    'xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">'
    "<s:Header/><s:Body><wsmid:Identify/></s:Body></s:Envelope>"
)


@dataclass
class CmdResult:
    rc: int
    stdout: bytes
    stderr: bytes


@dataclass
class WinRMClient:
    host: str
    port: int
    username: str
    password: str
    path: str = "/wsman"
    extra: dict = field(default_factory=dict)

    @property
    def url(self) -> str:
        return f"https://{self.host}:{self.port}{self.path}"

    # -- raw HTTP, for protocol-level assertions --------------------------

    def post(self, body: str = IDENTIFY_BODY, auth: Optional[tuple] = "default", **kw):
        if auth == "default":
            auth = (self.username, self.password)
        return requests.post(
            self.url,
            data=body.encode(),
            headers={"Content-Type": SOAP_CT},
            auth=auth,
            verify=False,
            timeout=kw.pop("timeout", 30),
            **kw,
        )

    def identify(self) -> requests.Response:
        return self.post(IDENTIFY_BODY)

    # -- pywinrm -----------------------------------------------------------

    def pywinrm_protocol(self, **kw):
        import winrm

        return winrm.Protocol(
            endpoint=self.url,
            transport="basic",
            username=self.username,
            password=self.password,
            server_cert_validation="ignore",
            message_encryption="never",
            **kw,
        )

    def run_cmd(self, command: str, args=()) -> CmdResult:
        """WinRS command via pywinrm's low-level Protocol (shell lifecycle)."""
        p = self.pywinrm_protocol()
        shell_id = p.open_shell()
        try:
            command_id = p.run_command(shell_id, command, list(args))
            out, err, rc = p.get_command_output(shell_id, command_id)
            p.cleanup_command(shell_id, command_id)
            return CmdResult(rc, out, err)
        finally:
            p.close_shell(shell_id)

    def run_cmd_session(self, command: str, args=()):
        """The same through pywinrm's high-level `Session.run_cmd`."""
        import winrm

        s = winrm.Session(
            self.url,
            auth=(self.username, self.password),
            transport="basic",
            server_cert_validation="ignore",
            message_encryption="never",
        )
        return s.run_cmd(command, list(args))

    # -- pypsrp --------------------------------------------------------------

    def pypsrp_wsman(self, **kw):
        from pypsrp.wsman import WSMan

        return WSMan(
            self.host,
            port=self.port,
            path=self.path.lstrip("/"),
            ssl=True,
            auth="basic",
            username=self.username,
            password=self.password,
            cert_validation=False,
            encryption="never",
            **kw,
        )

    def pypsrp_execute_cmd(self, command: str):
        from pypsrp.client import Client

        c = Client(
            self.host,
            port=self.port,
            path=self.path.lstrip("/"),
            ssl=True,
            auth="basic",
            username=self.username,
            password=self.password,
            cert_validation=False,
            encryption="never",
        )
        return c.execute_cmd(command)  # (stdout, stderr, rc)

    def pypsrp_script(self, script: str):
        from pypsrp.powershell import PowerShell, RunspacePool

        with RunspacePool(self.pypsrp_wsman()) as pool:
            ps = PowerShell(pool)
            ps.add_script(script)
            return ps.invoke()

    # -- long poll ------------------------------------------------------------

    def start_receive_in_thread(self):
        """Opens a shell, starts a command and issues the Receive on a thread,
        returning (thread, result_dict). `result` gets `value` or `error` when
        the call ends. `started` is set when the thread starts, just before the
        Receive is sent; wait for the Receive to reach the target to be sure."""
        p = self.pywinrm_protocol(read_timeout_sec=60, operation_timeout_sec=50)
        shell_id = p.open_shell()
        command_id = p.run_command(shell_id, "slowcmd", [])
        result: dict = {
            "started": threading.Event(),
            "shell_id": shell_id,
            "command_id": command_id,
        }

        def run():
            result["started"].set()
            try:
                result["value"] = p.get_command_output(shell_id, command_id)
            except Exception as e:  # noqa: BLE001
                result["error"] = e

        t = threading.Thread(target=run, daemon=True)
        t.start()
        return t, result


# -- Warpgate-side setup (intended admin API interface for WinRM targets) ----


def winrm_auth(
    password,
    *,
    negotiate=False,
    kdc_url=None,
    spn_host=None,
    allow_ntlm_fallback=False,
):
    """The auth block of a WinRM target: Basic, or Negotiate with its options."""
    if not negotiate:
        assert kdc_url is None and spn_host is None and not allow_ntlm_fallback
        return sdk.WinRmTargetAuth(
            sdk.WinRmTargetAuthWinRmTargetBasicAuth(kind="Basic", password=password)
        )
    return sdk.WinRmTargetAuth(
        sdk.WinRmTargetAuthWinRmTargetNegotiateAuth(
            kind="Negotiate",
            password=password,
            kdc_url=kdc_url,
            spn_host=spn_host,
            allow_ntlm_fallback=allow_ntlm_fallback,
        )
    )


def winrm_target_request(
    name: str,
    server,
    require_approval=False,
    tls_verify=False,
    pinned_sha256=None,
    allow_wmi=False,
    **kwargs,
):
    """A target pointing Warpgate at the fake WS-Man server."""
    options = sdk.TargetOptions(
        sdk.TargetOptionsTargetWinRmOptions(
            kind="WinRm",
            host="127.0.0.1",
            port=server.port,
            username=server.username,
            auth=winrm_auth(server.password),
            tls=sdk.TargetWinRmOptionsTls(
                mode=sdk.TlsMode.PREFERRED,
                verify=tls_verify,
                pinned_sha256=[pinned_sha256]
                if isinstance(pinned_sha256, str)
                else pinned_sha256,
            ),
            allow_wmi=allow_wmi,
        )
    )
    return sdk.TargetDataRequest(
        name=name,
        require_approval=require_approval,
        ticket_requests_disabled=False,
        ticket_require_approval=False,
        options=options,
        **kwargs,
    )


@dataclass
class WinRMSetup:
    api: object
    user: object
    password: str
    target: object
    role: object


def create_winrm_setup(api, server, *, password="123", **target_kwargs) -> WinRMSetup:
    """A role, a user with a password and a WinRM target both belong to."""
    role = api.create_role(sdk.RoleDataRequest(name=f"winrm-role-{uuid4()}"))
    user = api.create_user(sdk.CreateUserRequest(username=f"winrm-user-{uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.create_password_credential(
        user.id, sdk.NewPasswordCredential(password=password)
    )
    target = api.create_target(
        winrm_target_request(f"winrm-{uuid4()}", server, **target_kwargs)
    )
    api.add_target_role(target.id, role.id)
    return WinRMSetup(api, user, password, target, role)


def warpgate_client(wg, username, password, path="/wsman") -> WinRMClient:
    return WinRMClient("127.0.0.1", wg.winrm_port, username, password, path=path)


def basic_header(username: str, password: str) -> str:
    return "Basic " + base64.b64encode(f"{username}:{password}".encode()).decode()


def winrm_sessions(api, username):
    return [
        s for s in api.get_sessions(username=username).items if s.protocol == "WinRM"
    ]


# Audit event types (warpgate-core/src/logging/events.rs): variant name plus a
# version suffix. The command text is the `command` value.
AUDIT_SHELL_OPENED = "WinRmShellOpened1"
AUDIT_COMMAND_STARTED = "WinRmCommandStarted1"
AUDIT_COMMAND_ACCEPTED = "WinRmCommandAccepted1"
AUDIT_COMMAND_FINISHED = "WinRmCommandFinished1"
AUDIT_RESPONSE_REFUSED = "WinRmResponseRefused1"
AUDIT_AUDIT_FAILED = "WinRmAuditFailed1"
AUDIT_RECORDING_FAILED = "WinRmRecordingFailed1"
AUDIT_REQUEST_BLOCKED = "WinRmRequestBlocked1"
AUDIT_UNKNOWN_REQUEST = "WinRmUnknownRequest1"
AUDIT_NON_SHELL_ALLOWED = "WinRmNonShellRequestAllowed1"
AUDIT_CLIENT_LEFT = "WinRmClientLeft1"
AUDIT_SHELL_CLEANUP = "WinRmShellCleanup1"
AUDIT_CREDENTIAL_SUPPLIED = "WinRmCredentialSupplied1"
AUDIT_CREDENTIAL_USED = "WinRmCredentialUsed1"
AUDIT_CREDENTIAL_WIPED = "WinRmCredentialWiped1"
AUDIT_CREDENTIAL_REFUSED = "WinRmCredentialRefused1"
AUDIT_SESSION_ENDED_REFUSED = "WinRmSessionEndedRefused1"
AUDIT_LOGIN_FAILED = "UserAuthenticationFailed1"
AUDIT_CREDENTIAL_CREATED = "CredentialCreated1"
AUDIT_CREDENTIAL_UPDATED = "CredentialUpdated1"


# What the `trigger` of a WinRmShellCleanup1 entry says brought the cleanup about.
CLEANUP_TRIGGER_KILL = "kill"
# the session was ended because its recording or its audit failed; the setting for kills
# governs these like a kill
CLEANUP_TRIGGER_RECORDING_FAILED = "recording_failed"
CLEANUP_TRIGGER_AUDIT_FAILED = "audit_failed"
CLEANUP_TRIGGER_EXPIRY = "expiry"
CLEANUP_TRIGGER_SHUTDOWN = "shutdown"
CLEANUP_TRIGGER_NODE_LOST = "node_lost"
CLEANUP_TRIGGER_USER_DELETED = "user_deleted"
CLEANUP_TRIGGER_TAKEOVER = "takeover"
# a shell Warpgate made for a client that could not be given the answer
CLEANUP_TRIGGER_COMMIT_FAILED = "commit_failed"
CLEANUP_TRIGGER_CLIENT_GONE = "client_gone"
# what `outcome` of a WinRmShellCleanup1 entry can be; only "ok" means the shell is gone
CLEANUP_OUTCOME_OK = "ok"
CLEANUP_OUTCOMES_NOT_CLOSED = ("failed", "timeout", "abandoned", "unreached", "impossible")
# nothing was tried: the shell's account was supplied by the user and is gone; its `detail` is
CLEANUP_OUTCOME_IMPOSSIBLE = "impossible"
CLEANUP_IMPOSSIBLE_DETAIL = "cleanup impossible: credential gone"
# `reason` of a WinRmCredentialWiped1 entry
WIPE_SESSION_END = "session_end"
WIPE_KILL = "kill"
WIPE_STOP = "stop"
WIPE_TTL = "ttl"
WIPE_EXPLICIT = "explicit"
WIPE_TARGET_REFUSED = "target_refused"
WIPE_CLUSTER = "cluster"
WIPE_UNCLAIMED = "unclaimed"
# a shell that could not be closed stays in the table and is tried again; the cleanup is
# reported as "abandoned" after this many tries; a kept claim is taken over after two minutes, so
# the last one is about seven minutes after the kill
CLEANUP_ATTEMPTS = 4


def log_value(entry, key):
    raw = (entry.values or {}).get(key)
    if raw is None:
        return None
    return str(raw).strip('"')


def wait_for_audit_event(api, username, event_type, timeout=30, **fields):
    """The first audit entry of `event_type` for `username` matching `fields`."""
    deadline = time.time() + timeout
    while True:
        entries = api.get_logs(sdk.GetLogsRequest(username=username, limit=200))
        for entry in entries:
            if log_value(entry, "_type") == event_type and all(
                log_value(entry, k) == v for k, v in fields.items()
            ):
                return entry
        if time.time() > deadline:
            seen = sorted({log_value(e, "_type") for e in entries} - {None})
            raise AssertionError(
                f"no {event_type} audit entry for {username} within {timeout}s; saw {seen}"
            )
        time.sleep(1)


def audit_entries(api, username, event_type, **fields):
    """Every audit entry of `event_type` for `username` matching `fields` right now."""
    entries = api.get_logs(sdk.GetLogsRequest(username=username, limit=200))
    return [
        e
        for e in entries
        if log_value(e, "_type") == event_type
        and all(log_value(e, k) == v for k, v in fields.items())
    ]


def audit_values(wg, event_type, key, limit=500):
    """The `key` value of every audit entry of `event_type`, newest first."""
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        entries = api.get_logs(sdk.GetLogsRequest(limit=limit))
    return [log_value(e, key) for e in entries if log_value(e, "_type") == event_type]


def login_failure_reasons(wg):
    return audit_values(wg, AUDIT_LOGIN_FAILED, "reason")


def wait_for_login_failure(wg, *parts, timeout=30):
    """The reason of the first failed-login audit entry that contains every one
    of `parts`."""
    deadline = time.time() + timeout
    while True:
        reasons = login_failure_reasons(wg)
        for reason in reasons:
            if reason and all(part in reason for part in parts):
                return reason
        if time.time() > deadline:
            raise AssertionError(
                f"no failed login with {parts} within {timeout}s; saw {reasons}"
            )
        time.sleep(0.5)


def live_session(api, username, timeout=15):
    deadline = time.time() + timeout
    while time.time() < deadline:
        sessions = [s for s in winrm_sessions(api, username) if s.ended is None]
        if sessions:
            return sessions[0]
        time.sleep(0.2)
    raise AssertionError("no live WinRM session")


def wait_for(condition, what, timeout=20):
    deadline = time.time() + timeout
    while time.time() < deadline:
        value = condition()
        if value:
            return value
        time.sleep(0.2)
    raise AssertionError(f"timed out waiting for {what}")


def wait_for_status_other_than(call, status, timeout=120):
    """Calls `call()` until its response has another status than `status`
    (a refusal window ending); returns that response."""
    deadline = time.time() + timeout
    while True:
        response = call()
        if response.status_code != status:
            return response
        if time.time() > deadline:
            raise AssertionError(f"still {status} after {timeout}s")
        time.sleep(0.5)


def wait_for_recording(setup, session):
    deadline = time.time() + 30
    while time.time() < deadline:
        recordings = [
            r
            for r in setup.api.get_session_recordings(session.id)
            if r.kind == sdk.RecordingKind.WINRM
        ]
        if recordings:
            return recordings[0]
        time.sleep(0.5)
    raise AssertionError("no recording of kind winrm")


def ndjson(response):
    return [json.loads(line) for line in response.text.splitlines() if line]


def target_request(
    name,
    *,
    port,
    password,
    negotiate=False,
    tls_mode,
    kdc_url=None,
    spn_host=None,
    allow_ntlm_fallback=False,
    **options,
):
    return sdk.TargetDataRequest(
        name=name,
        require_approval=False,
        ticket_requests_disabled=False,
        ticket_require_approval=False,
        options=sdk.TargetOptions(
            sdk.TargetOptionsTargetWinRmOptions(
                kind="WinRm",
                host="127.0.0.1",
                port=port,
                username=options.pop("username", "winuser"),
                auth=winrm_auth(
                    password,
                    negotiate=negotiate,
                    kdc_url=kdc_url,
                    spn_host=spn_host,
                    allow_ntlm_fallback=allow_ntlm_fallback,
                ),
                tls=sdk.TargetWinRmOptionsTls(mode=tls_mode, verify=False),
                **options,
            )
        ),
    )


def make_setup(api, **kw):
    """A user and a role, with the target `kw` describes."""
    role = api.create_role(sdk.RoleDataRequest(name=f"winrm-role-{uuid4()}"))
    user = api.create_user(sdk.CreateUserRequest(username=f"winrm-user-{uuid4()}"))
    api.add_user_role(user.id, role.id)
    api.create_password_credential(user.id, sdk.NewPasswordCredential(password="123"))
    target = api.create_target(target_request(f"winrm-{uuid4()}", **kw))
    api.add_target_role(target.id, role.id)
    return user, target
