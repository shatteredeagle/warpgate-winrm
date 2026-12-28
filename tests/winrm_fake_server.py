"""A small fake WS-Management (WinRM) server for the e2e tests.

HTTPS (self-signed certificate generated here), HTTP/1.1 keep-alive, Basic
auth with configurable credentials, no message-level encryption. It speaks
enough WS-Man for:

* Identify (`wsmid:Identify`, authenticated like Windows)
* WinRS cmd shells: Create / Command / Receive / Send / Signal / Disconnect /
  Reconnect / Delete
* PowerShell sessions (resource URI `.../powershell/Microsoft.PowerShell`):
  Create returns a ShellId. When `pypsrp` is importable the server really
  speaks the PSRP handshake (SessionCapability, RunspacePoolState Opened) and
  answers a pipeline with one output string; otherwise the PSRP payload is
  opaque and just echoed.

Targets whose Windows password is supplied at connect time (`test_winrm_ask_at_connect.py`) use
the same server: Warpgate's check of the supplied password is an Identify with Basic, answered 200
for the current `password` and 401 (logged as `auth: rejected`) for any other. The logged
`Authorization` header of each request is what the tests compare with what the user supplied; a
rotation of `password` through `/__control` is a target that changes the account's password.

Every request is appended to a JSON-lines file (`log_path`) with its headers,
body and what the server answered, so tests can assert on what a proxy
forwarded. Run standalone with `python -m tests.winrm_fake_server --help`
(from the `tests/` directory) or import `FakeWsManServer` in-process.

Behaviour switches, settable at start-up and at run time (POST /__control with
a JSON body, no auth, answered 200 with the resulting state):

* `receive_delay`: seconds each Receive sleeps before answering (long poll); a client that
  leaves meanwhile ends the wait and the log entry carries `client_gone: true`
* `create_delay`: seconds each Create sleeps before answering, after the shell exists
  (a target that is slow to answer: the client can leave while it works)
* `keepalive`: every Receive is answered in chunks, a Keepalive document first (what a Windows
  target sends over HTTPS while it holds a long poll) and the answer after `receive_delay`
* `receive_padding`: bytes of output a command Receive adds to its answer (a large answer)
* `faults`: {action-suffix: {"code": ..., "subcode": ..., "reason": ...}}; a
  request whose Action ends with the key gets a SOAP fault (HTTP 500)
* `command_output`: text the `echo`-less default command prints (default
  "hello")
* `password`: the password Basic auth accepts from now on (a rotation)
* `drop`: [action-suffix, ...]; a request whose Action ends with one of them is
  read and then the connection is closed without an answer
The control answer also lists the `shells` that exist, with their commands, the
ids of every shell `created` since start-up and how often each was `deleted`.
"""

import argparse
import base64
import datetime
import json
import ipaddress
import re
import select
import socket
import ssl
import sys
import threading
import time
import uuid
import xml.etree.ElementTree as ET
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Optional

NS = {
    "s": "http://www.w3.org/2003/05/soap-envelope",
    "a": "http://schemas.xmlsoap.org/ws/2004/08/addressing",
    "w": "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd",
    "p": "http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd",
    "rsp": "http://schemas.microsoft.com/wbem/wsman/1/windows/shell",
    "wsmid": "http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd",
}

ACT_CREATE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Create"
ACT_DELETE = "http://schemas.xmlsoap.org/ws/2004/09/transfer/Delete"
ACT_BASE = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/"
RES_CMD = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd"
RES_PS = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell"
STATE_DONE = ACT_BASE + "CommandState/Done"
STATE_RUNNING = ACT_BASE + "CommandState/Running"

ENVELOPE = (
    '<s:Envelope xml:lang="en-US" xmlns:s="{s}" xmlns:a="{a}" xmlns:w="{w}" '
    'xmlns:p="{p}" xmlns:rsp="{rsp}">{header}<s:Body>{body}</s:Body></s:Envelope>'
)


def generate_self_signed_cert(directory: Path, cn: str = "localhost", names=None):
    """Write a self-signed cert/key pair (PEM) into `directory`. `names`: DNS
    names for the subject alternative names (default: localhost and 127.0.0.1)."""
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID

    directory.mkdir(parents=True, exist_ok=True)
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - datetime.timedelta(days=1))
        .not_valid_after(now + datetime.timedelta(days=30))
        .add_extension(
            x509.SubjectAlternativeName(
                [x509.DNSName(n) for n in names]
                if names
                else [
                    x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                ]
            ),
            critical=False,
        )
        .sign(key, hashes.SHA256())
    )
    cert_path, key_path = directory / "winrm.crt.pem", directory / "winrm.key.pem"
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.TraditionalOpenSSL,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


class _Shell:
    def __init__(self, shell_id: str, resource_uri: str):
        self.id = shell_id
        self.resource_uri = resource_uri
        self.commands: dict = {}
        self.disconnected = False
        self.psrp = None  # PSRP state, only for the PowerShell resource
        self.pending: list = []  # PSRP payloads to hand out on next Receive


class FakeWsManServer:
    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 0,
        username: str = "winuser",
        password: str = "fake-winrm-password",
        certfile: Optional[Path] = None,
        keyfile: Optional[Path] = None,
        log_path: Optional[Path] = None,
        receive_delay: float = 0.0,
        create_delay: float = 0.0,
        faults: Optional[dict] = None,
        command_output: str = "hello",
        use_tls: bool = True,
        keepalive: bool = False,
        receive_padding: int = 0,
    ):
        self.username = username
        self.password = password
        self.log_path = Path(log_path) if log_path else None
        self.receive_delay = receive_delay
        self.create_delay = create_delay
        self.keepalive = keepalive
        self.receive_padding = receive_padding
        self.faults = faults or {}
        self.command_output = command_output
        self.shells: dict = {}
        self.drop: list = []
        self.created: list = []
        self.deleted: dict = {}
        self._log_lock = threading.Lock()
        self._state_lock = threading.Lock()
        self.stopping = threading.Event()
        # the connection of the request a thread is serving (a long poll watches it)
        self._serving = threading.local()
        outer = self

        class Handler(_Handler):
            server_ref = outer

        self.httpd = ThreadingHTTPServer((host, port), Handler)
        self.httpd.daemon_threads = True
        if use_tls:
            assert certfile and keyfile, "TLS needs certfile and keyfile"
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(str(certfile), str(keyfile))
            self.httpd.socket = ctx.wrap_socket(self.httpd.socket, server_side=True)
        self.port = self.httpd.server_address[1]
        self.host = host
        self.use_tls = use_tls
        self._thread: Optional[threading.Thread] = None

    @property
    def url(self) -> str:
        return f"{'https' if self.use_tls else 'http'}://{self.host}:{self.port}/wsman"

    def start(self):
        self._thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self):
        self.stopping.set()
        self.httpd.shutdown()
        self.httpd.server_close()

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    def control(self, patch: dict) -> dict:
        with self._state_lock:
            if "receive_delay" in patch:
                self.receive_delay = float(patch["receive_delay"])
            if "create_delay" in patch:
                self.create_delay = float(patch["create_delay"])
            if "keepalive" in patch:
                self.keepalive = bool(patch["keepalive"])
            if "receive_padding" in patch:
                self.receive_padding = int(patch["receive_padding"])
            if "faults" in patch:
                self.faults = patch["faults"] or {}
            if "command_output" in patch:
                self.command_output = patch["command_output"]
            if "password" in patch:
                self.password = patch["password"]
            if "drop" in patch:
                self.drop = list(patch["drop"] or [])
            return {
                "receive_delay": self.receive_delay,
                "create_delay": self.create_delay,
                "keepalive": self.keepalive,
                "receive_padding": self.receive_padding,
                "faults": self.faults,
                "command_output": self.command_output,
                "drop": self.drop,
                "created": list(self.created),
                "deleted": dict(self.deleted),
                # shells that exist now, with the commands running in them
                "disconnected": sorted(
                    i for i, sh in list(self.shells.items()) if sh.disconnected
                ),
                "shells": {
                    shell_id: sorted(shell.commands)
                    for shell_id, shell in list(self.shells.items())
                },
            }

    def log(self, entry: dict):
        if not self.log_path:
            return
        with self._log_lock, self.log_path.open("a") as f:
            f.write(json.dumps(entry) + "\n")

    # -- request dispatch -------------------------------------------------

    def handle(self, doc: ET.Element) -> tuple:
        """Returns (http_status, body_xml_str, info_dict)."""
        body = doc.find("s:Body", NS)
        if body is not None and body.find("wsmid:Identify", NS) is not None:
            if "Identify" in self.drop:
                return 0, "", {"action": "Identify", "dropped": True}
            return 200, self._identify(), {"action": "Identify"}

        hdr = doc.find("s:Header", NS)
        action = _text(hdr, "a:Action")
        resource = _text(hdr, "w:ResourceURI")
        message_id = _text(hdr, "a:MessageID")
        selectors = {
            s.get("Name"): s.text
            for s in (
                hdr.findall("w:SelectorSet/w:Selector", NS) if hdr is not None else []
            )
        }
        info = {
            "action": action,
            "resource_uri": resource,
            "message_id": message_id,
            "selectors": selectors,
        }

        if action and any(action.endswith(suffix) for suffix in self.drop):
            return 0, "", {**info, "dropped": True}

        for suffix, fault in list(self.faults.items()):
            if action and action.endswith(suffix):
                return 500, self._fault(message_id, fault), {**info, "fault": fault}

        if action == ACT_CREATE:
            return 200, self._create(doc, message_id, resource), info
        shell = self.shells.get(selectors.get("ShellId", ""))
        if shell is None:
            fault = {
                "code": "s:Sender",
                "subcode": "w:InvalidSelectors",
                "reason": "The shell does not exist (fake server)",
                "wsman_code": "2150858843",
            }
            return 500, self._fault(message_id, fault), {**info, "fault": fault}
        if action == ACT_DELETE:
            self.shells.pop(shell.id, None)
            self.deleted[shell.id] = self.deleted.get(shell.id, 0) + 1
            return (
                200,
                self._env(ACT_DELETE + "Response", message_id, ""),
                info,
            )
        short = action.removeprefix(ACT_BASE) if action else ""
        handler = {
            "Command": self._command,
            "Receive": self._receive,
            "Send": self._send,
            "Signal": self._signal,
            "Disconnect": self._disconnect,
            "Reconnect": self._reconnect,
        }.get(short)
        if handler is None:
            fault = {
                "code": "s:Sender",
                "subcode": "w:ActionNotSupported",
                "reason": f"Unsupported action {action}",
            }
            return 500, self._fault(message_id, fault), {**info, "fault": fault}
        self._serving.client_gone = False
        status, xml = handler(doc, shell, message_id)
        if self._serving.client_gone:
            info = {**info, "client_gone": True}
        return status, xml, info

    # -- envelope helpers ---------------------------------------------------

    def _env(self, action: str, relates_to: Optional[str], body: str) -> str:
        header = (
            "<s:Header>"
            f"<a:Action>{action}</a:Action>"
            "<a:MessageID>uuid:%s</a:MessageID>"
            "<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>"
            + (f"<a:RelatesTo>{relates_to}</a:RelatesTo>" if relates_to else "")
            + "</s:Header>"
        ) % str(uuid.uuid4()).upper()
        return ENVELOPE.format(header=header, body=body, **NS)

    def _fault(self, relates_to, fault: dict) -> str:
        code = fault.get("code", "s:Receiver")
        subcode = fault.get("subcode", "w:InternalError")
        reason = fault.get("reason", "Fake server fault")
        wsman_code = fault.get("wsman_code", "2150858770")
        body = (
            "<s:Fault>"
            f"<s:Code><s:Value>{code}</s:Value><s:Subcode><s:Value>{subcode}</s:Value></s:Subcode></s:Code>"
            f'<s:Reason><s:Text xml:lang="en-US">{reason}</s:Text></s:Reason>'
            "<s:Detail>"
            f'<f:WSManFault xmlns:f="http://schemas.microsoft.com/wbem/wsman/1/wsmanfault" Code="{wsman_code}" Machine="fake">'
            f"<f:Message>{reason}</f:Message></f:WSManFault></s:Detail></s:Fault>"
        )
        return self._env(
            "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault", relates_to, body
        )

    def _identify(self) -> str:
        return (
            '<s:Envelope xmlns:s="%(s)s" xmlns:wsmid="%(wsmid)s"><s:Header/><s:Body>'
            "<wsmid:IdentifyResponse>"
            "<wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion>"
            "<wsmid:ProductVendor>Warpgate Fake WS-Man</wsmid:ProductVendor>"
            "<wsmid:ProductVersion>OS: 0.0.0 SP: 0.0 Stack: 3.0</wsmid:ProductVersion>"
            "</wsmid:IdentifyResponse></s:Body></s:Envelope>"
        ) % NS

    # -- WinRS / PSRP actions -----------------------------------------------

    def _create(self, doc, message_id, resource):
        shell_id = str(uuid.uuid4()).upper()
        shell = _Shell(shell_id, resource or RES_CMD)
        self.shells[shell_id] = shell
        self.created.append(shell_id)
        if resource == RES_PS:
            self._psrp_create(doc, shell)
        end = time.monotonic() + self.create_delay
        while time.monotonic() < end and not self.stopping.is_set():
            time.sleep(min(0.1, end - time.monotonic()))
        body = (
            '<x:ResourceCreated xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer">'
            "<a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>"
            "<a:ReferenceParameters>"
            f"<w:ResourceURI>{shell.resource_uri}</w:ResourceURI>"
            f'<w:SelectorSet><w:Selector Name="ShellId">{shell_id}</w:Selector></w:SelectorSet>'
            "</a:ReferenceParameters></x:ResourceCreated>"
            f"<rsp:Shell><rsp:ShellId>{shell_id}</rsp:ShellId>"
            f"<rsp:ResourceUri>{shell.resource_uri}</rsp:ResourceUri>"
            "<rsp:Owner>fake\\winuser</rsp:Owner>"
            "<rsp:ClientIP>127.0.0.1</rsp:ClientIP>"
            "<rsp:IdleTimeOut>PT7200.000S</rsp:IdleTimeOut>"
            "<rsp:InputStreams>stdin</rsp:InputStreams>"
            "<rsp:OutputStreams>stdout stderr</rsp:OutputStreams>"
            "</rsp:Shell>"
        )
        return self._env(ACT_CREATE + "Response", message_id, body)

    def _command(self, doc, shell, message_id):
        # a server answers the id the client chose for the command, when it chose one
        line_el = doc.find(".//rsp:CommandLine", NS)
        command_id = (
            line_el.get("CommandId") if line_el is not None else None
        ) or str(uuid.uuid4())
        command_id = command_id.upper()
        cmd_el = doc.find(".//rsp:CommandLine/rsp:Command", NS)
        args = [
            a.text or "" for a in doc.findall(".//rsp:CommandLine/rsp:Arguments", NS)
        ]
        command = (cmd_el.text or "") if cmd_el is not None else ""
        shell.commands[command_id] = {
            "line": " ".join([command, *args]).strip(),
            "sent": False,
        }
        if shell.resource_uri == RES_PS:
            self._psrp_command(doc, shell, command_id, args)
        body = f"<rsp:CommandResponse><rsp:CommandId>{command_id}</rsp:CommandId></rsp:CommandResponse>"
        return 200, self._env(ACT_BASE + "CommandResponse", message_id, body)

    def _send(self, doc, shell, message_id):
        if shell.resource_uri == RES_PS:
            for st in doc.findall(".//rsp:Send/rsp:Stream", NS):
                self._psrp_input(
                    shell, st.get("CommandId"), base64.b64decode(st.text or "")
                )
        return 200, self._env(
            ACT_BASE + "SendResponse", message_id, "<rsp:SendResponse/>"
        )

    def _signal(self, doc, shell, message_id):
        sig = doc.find(".//rsp:Signal", NS)
        cid = sig.get("CommandId") if sig is not None else None
        if cid:
            shell.commands.pop(cid, None)
        return 200, self._env(
            ACT_BASE + "SignalResponse", message_id, "<rsp:SignalResponse/>"
        )

    def _disconnect(self, doc, shell, message_id):
        shell.disconnected = True
        return 200, self._env(
            ACT_BASE + "DisconnectResponse", message_id, "<rsp:DisconnectResponse/>"
        )

    def _reconnect(self, doc, shell, message_id):
        shell.disconnected = False
        return 200, self._env(
            ACT_BASE + "ReconnectResponse", message_id, "<rsp:ReconnectResponse/>"
        )

    def _receive(self, doc, shell, message_id):
        delay = self.receive_delay
        conn = getattr(self._serving, "connection", None)
        if delay:
            # Sleep in slices so shutdown is not delayed. The client sends nothing while it
            # waits for the answer, so a readable connection is the client leaving (its close
            # or its reset): the poll is abandoned and the log entry says so.
            end = time.monotonic() + delay
            while time.monotonic() < end and not self.stopping.is_set():
                if conn is not None and select.select([conn], [], [], 0)[0]:
                    self._serving.client_gone = True
                    return 0, ""
                time.sleep(min(0.1, end - time.monotonic()))
        ds = doc.find(".//rsp:Receive/rsp:DesiredStream", NS)
        cid = ds.get("CommandId") if ds is not None else None
        if shell.resource_uri == RES_PS:
            return self._psrp_receive(shell, cid, message_id)
        cmd = shell.commands.get(cid or "")
        if cmd is None:
            fault = {
                "code": "s:Sender",
                "subcode": "w:InvalidSelectors",
                "reason": "Unknown CommandId",
            }
            return 500, self._fault(message_id, fault)
        out, err, rc = self._run(cmd["line"])
        if self.receive_padding:
            out += b"x" * self.receive_padding
        cmd["sent"] = True
        streams = ""
        if out:
            streams += (
                f'<rsp:Stream Name="stdout" CommandId="{cid}">{_b64(out)}</rsp:Stream>'
            )
            streams += (
                f'<rsp:Stream Name="stdout" CommandId="{cid}" End="true"></rsp:Stream>'
            )
        if err:
            streams += (
                f'<rsp:Stream Name="stderr" CommandId="{cid}">{_b64(err)}</rsp:Stream>'
            )
            streams += (
                f'<rsp:Stream Name="stderr" CommandId="{cid}" End="true"></rsp:Stream>'
            )
        body = (
            f"<rsp:ReceiveResponse>{streams}"
            f'<rsp:CommandState CommandId="{cid}" State="{STATE_DONE}">'
            f"<rsp:ExitCode>{rc}</rsp:ExitCode></rsp:CommandState></rsp:ReceiveResponse>"
        )
        return 200, self._env(ACT_BASE + "ReceiveResponse", message_id, body)

    def _run(self, line: str):
        m = re.match(r"(?i)^(?:cmd(?:\.exe)?\s+/c\s+)?echo\s+(.*)$", line)
        if m:
            return (m.group(1) + "\r\n").encode(), b"", 0
        m = re.match(r"(?i)^exit\s+(\d+)$", line)
        if m:
            return b"", b"", int(m.group(1))
        if re.match(r"(?i)^fail\b", line):
            return b"", b"fake failure\r\n", 1
        return (self.command_output + "\r\n").encode(), b"", 0

    # -- PSRP (needs pypsrp; otherwise opaque) ----------------------------

    def _psrp_available(self):
        try:
            import pypsrp.powershell  # noqa: F401

            return True
        except ImportError:
            return False

    def _psrp_create(self, doc, shell):
        shell.pending = []
        if not self._psrp_available():
            return
        from pypsrp.complex_objects import RunspacePoolState
        from pypsrp.messages import (
            ApplicationPrivateData,
            RunspacePoolStateMessage,
            SessionCapability,
        )
        from pypsrp.powershell import Fragmenter
        from pypsrp.serializer import Serializer

        ser = Serializer()
        frag = Fragmenter(32768, ser)
        shell.psrp = {
            "ser": ser,
            "in": Fragmenter(32768, ser),
            "out": frag,
            "rpid": None,
        }
        ct = doc.find(".//{http://schemas.microsoft.com/powershell}creationXml")
        if ct is not None and ct.text:
            # Only the runspace pool id is needed; read it from the first
            # fragment's message header (the full InitRunspacePool message
            # does not round-trip through the pypsrp deserializer).
            raw = base64.b64decode(ct.text)
            if len(raw) >= 21 + 40:
                shell.psrp["rpid"] = str(uuid.UUID(bytes_le=raw[21 + 8 : 21 + 24]))
        rpid = shell.psrp["rpid"] or str(uuid.uuid4())
        shell.psrp["rpid"] = rpid
        out = frag.fragment_multiple(
            [
                SessionCapability("2.3", "2.0", "1.1.0.1"),
                ApplicationPrivateData({}),
                RunspacePoolStateMessage(RunspacePoolState.OPENED),
            ],
            rpid,
        )
        # fragment() builds server-bound messages; pypsrp expects client-bound
        # ones, so rewrite the destination of each packed message.
        shell.pending.append((None, _to_client(b"".join(out))))

    def _psrp_command(self, doc, shell, command_id, args):
        if not shell.psrp:
            return
        from pypsrp.messages import PipelineState

        frag = shell.psrp["out"]
        from pypsrp.complex_objects import PSInvocationState

        outs = frag.fragment_multiple(
            [
                _PsOutStr(self.command_output),
                PipelineState(PSInvocationState.COMPLETED),
            ],
            shell.psrp["rpid"],
            command_id,
        )
        shell.pending.append((command_id, _to_client(b"".join(outs))))

    def _psrp_input(self, shell, cid, data):
        pass  # accept and discard (init data, pipeline input)

    def _psrp_receive(self, shell, cid, message_id):
        payload = b""
        done = False
        for i, (target, data) in enumerate(list(shell.pending)):
            if target == cid:
                payload += data
                shell.pending.remove((target, data))
        if cid is not None:
            done = bool(payload)
        stream = (
            f'<rsp:Stream Name="stdout" CommandId="{cid}">{_b64(payload)}</rsp:Stream>'
            if cid
            else f'<rsp:Stream Name="stdout">{_b64(payload)}</rsp:Stream>'
        )
        if not payload:
            stream = ""
        state = ""
        if done:
            state = (
                f'<rsp:CommandState CommandId="{cid}" State="{STATE_DONE}">'
                "<rsp:ExitCode>0</rsp:ExitCode></rsp:CommandState>"
            )
        body = f"<rsp:ReceiveResponse>{stream}{state}</rsp:ReceiveResponse>"
        return 200, self._env(ACT_BASE + "ReceiveResponse", message_id, body)


class _PsOutStr(str):
    """A string that carries the PSRP PIPELINE_OUTPUT message type (pypsrp's
    Message.pack serializes `.data` directly and reads MESSAGE_TYPE from it)."""

    MESSAGE_TYPE = 0x00041004


def _to_client(data: bytes) -> bytes:
    """Rewrite the PSRP Destination field of each message in a fragment stream."""
    import struct

    out = bytearray()
    off = 0
    while off < len(data):
        obj, frag_id, flags, length = struct.unpack_from(">QQBI", data, off)
        hdr_end = off + 21
        payload = bytearray(data[hdr_end : hdr_end + length])
        if flags & 1:  # start fragment: message header follows
            payload[0:4] = struct.pack("<I", 1)
        out += data[off:hdr_end] + bytes(payload)
        off = hdr_end + length
    return bytes(out)


def _text(parent, path):
    if parent is None:
        return None
    el = parent.find(path, NS)
    return el.text.strip() if el is not None and el.text else None


# The Keepalive document of a Windows target, as captured (ids apart)
KEEPALIVE_DOCUMENT = (
    b'<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" '
    b'xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" '
    b'xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" '
    b'xmlns:p="http://schemas.microsoft.com/wbem/wsman/1/wsman.xsd"><s:Header>'
    b"<a:To>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:To>"
    b'<w:ResourceURI s:mustUnderstand="true">'
    b"http://schemas.microsoft.com/wbem/wsman/1/wsman/FullDuplex</w:ResourceURI>"
    b'<a:Action s:mustUnderstand="true">'
    b"http://schemas.microsoft.com/wbem/wsman/1/wsman/Keepalive</a:Action>"
    b"<a:MessageID>uuid:D616ABAE-47ED-4676-9039-5D9155251CF5</a:MessageID>"
    b"<p:OperationID>uuid:uuid:BBB31699-7F15-48E0-8DC4-1D9E4B80C6EB</p:OperationID>"
    b"</s:Header><s:Body></s:Body></s:Envelope>"
)


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_ref: FakeWsManServer

    def log_message(self, fmt, *args):  # quiet
        pass

    def _send(
        self,
        status,
        body: bytes,
        headers=None,
        content_type="application/soap+xml;charset=UTF-8",
    ):
        self.send_response(status)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _chunk(self, data: bytes):
        self.wfile.write(f"{len(data):x}\r\n".encode() + data + b"\r\n")
        self.wfile.flush()

    def _authorized(self) -> bool:
        h = self.headers.get("Authorization", "")
        if not h.lower().startswith("basic "):
            return False
        try:
            user, _, pw = base64.b64decode(h[6:]).decode().partition(":")
        except Exception:
            return False
        s = self.server_ref
        return user == s.username and pw == s.password

    def do_POST(self):
        s = self.server_ref
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b""
        entry = {
            "ts": time.time(),
            "method": "POST",
            "path": self.path,
            "headers": dict(self.headers.items()),
            "body": raw.decode("utf-8", "replace"),
        }
        if self.path == "/__control":
            state = s.control(json.loads(raw or b"{}"))
            self._send(200, json.dumps(state).encode(), content_type="application/json")
            return

        status, resp, info = 200, "", {}
        challenge = {"WWW-Authenticate": 'Basic realm="WSMAN"'}
        if not self._authorized():
            # Real Windows does not serve even an unauthenticated Identify.
            status, resp, info = 401, "", {"auth": "rejected"}
            entry.update(status=status, **info)
            s.log(entry)
            self._send(401, b"", challenge, content_type="text/plain")
            return
        if self.path.split("?")[0] not in ("/wsman", "/wsman/") and not re.match(
            r"^/[^/]+/wsman/?$", self.path.split("?")[0]
        ):
            entry.update(status=404)
            s.log(entry)
            self._send(404, b"", content_type="text/plain")
            return
        info["auth"] = "ok"
        chunked = False
        if s.keepalive and b"windows/shell/Receive" in raw:
            # a long poll: the target's Keepalive first, the answer when it has one
            self.send_response(200)
            self.send_header("Content-Type", "application/soap+xml;charset=UTF-8")
            self.send_header("Transfer-Encoding", "chunked")
            self.end_headers()
            self._chunk(KEEPALIVE_DOCUMENT)
            chunked = True
        try:
            doc = ET.fromstring(raw)
            s._serving.connection = self.connection
            status, resp, more = s.handle(doc)
            info.update(more)
        except ET.ParseError as e:
            status = 400
            resp = ""
            info["error"] = f"bad xml: {e}"
        info["response_body"] = resp
        entry.update(status=status, **info)
        entry["done_ts"] = time.time()
        s.log(entry)
        if status == 0:
            # a dropped request: no answer, the connection ends
            self.close_connection = True
            try:
                self.connection.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            return
        try:
            if chunked:
                self._chunk(resp.encode())
                self.wfile.write(b"0\r\n\r\n")
            else:
                self._send(status, resp.encode())
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self):
        self._send(405, b"", content_type="text/plain")


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=0)
    ap.add_argument("--username", default="winuser")
    ap.add_argument("--password", default="fake-winrm-password")
    ap.add_argument(
        "--cert-dir",
        type=Path,
        required=True,
        help="directory to write the generated self-signed cert into",
    )
    ap.add_argument("--log", type=Path, required=True)
    ap.add_argument("--receive-delay", type=float, default=0.0)
    ap.add_argument("--plain", action="store_true", help="HTTP instead of HTTPS")
    ap.add_argument(
        "--ready-file", type=Path, help="written with the port once listening"
    )
    ap.add_argument(
        "--drop",
        action="append",
        default=[],
        help="action suffix whose requests are read and then dropped (`Identify` too)",
    )
    args = ap.parse_args(argv)

    cert = key = None
    if not args.plain:
        cert, key = generate_self_signed_cert(args.cert_dir)
    srv = FakeWsManServer(
        host=args.host,
        port=args.port,
        username=args.username,
        password=args.password,
        certfile=cert,
        keyfile=key,
        log_path=args.log,
        receive_delay=args.receive_delay,
        use_tls=not args.plain,
    )
    srv.drop = list(args.drop)
    srv.start()
    print(f"listening {srv.url}", flush=True)
    if args.ready_file:
        args.ready_file.write_text(str(srv.port))
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.stop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
