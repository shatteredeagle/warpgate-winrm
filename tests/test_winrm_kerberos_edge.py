"""Kerberos edge cases against real Windows (lab only).

Needs the WinRM lab (see README-winrm.md) and extra accounts and keytabs in the
directory named by `WARPGATE_TEST_KRB_EDGE_DIR`:

- `multi.keytab`: `HTTP/warpgate.example.test` and `HTTP/wg2.example.test`
- `rc4.keytab`: AES key of `HTTP/wg-rc4.example.test`, an account that only supports RC4
- `rot1.keytab`: `HTTP/wg-rot.example.test`, kvno as exported; `rot2.keytab`: after a password change

Each test starts its own Warpgate at the default log level and checks the
failed-login audit events and the log lines written next to them.
"""

import os
import shutil
import subprocess
import time
from pathlib import Path
from uuid import uuid4

import base64
import re
import zlib
import pytest
import requests

from .api_client import admin_client
from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_client import login_failure_reasons
from .winrm_keytab import write_keytab
from .winrm_logtext import KERBEROS_LOGIN_REFUSED, lines_with, log_text
from .winrm_lab import (
    dc,
    lab_address_of_host,
    lab_creds,
    lab_dc_setup,
    lab_mint_binary,
    lab_only,
)

edge_only = lab_only


def edge_dir() -> Path:
    value = os.getenv("WARPGATE_TEST_KRB_EDGE_DIR")
    if not value or not Path(value).is_dir():
        pytest.fail("WARPGATE_TEST_KRB_EDGE_DIR must name the directory of the edge-case keytabs")
    return Path(value)


def run_job_on_dc(script: str, timeout: int) -> str:
    """Runs `script` as a hidden background process on DC and polls its output
    file until it prints `### DONE` (or `timeout` seconds pass). A DC call is
    cut off after about 200 s, and the test VM is slow when the machine is busy."""
    job = uuid4().hex[:8]
    # compressed, so that the call stays below the command line limit
    packed = base64.b64encode(zlib.compress(script.encode(), 9)[2:-4]).decode()
    start = f"""
New-Item -ItemType Directory -Force C:\\kt-edge | Out-Null
$b = [Convert]::FromBase64String('{packed}')
$d = New-Object IO.Compression.DeflateStream((New-Object IO.MemoryStream(,$b)), [IO.Compression.CompressionMode]::Decompress)
(New-Object IO.StreamReader($d, [Text.Encoding]::UTF8)).ReadToEnd() | Set-Content C:\\kt-edge\\{job}.ps1 -Encoding UTF8
Start-Process powershell -WindowStyle Hidden -ArgumentList '-NoProfile','-File','C:\\kt-edge\\{job}.ps1' -RedirectStandardOutput C:\\kt-edge\\{job}.out -RedirectStandardError C:\\kt-edge\\{job}.err
"""
    for _ in range(5):
        try:
            if dc(start, timeout=280).returncode == 0:
                break
        except subprocess.TimeoutExpired:
            pass
    else:
        raise AssertionError("could not start the job on DC")
    deadline = time.time() + timeout
    out = ""
    while time.time() < deadline:
        time.sleep(20)
        try:
            out = dc(f"Get-Content C:\\kt-edge\\{job}.out -Raw -ErrorAction SilentlyContinue", timeout=280).stdout
        except subprocess.TimeoutExpired:
            continue
        if "### DONE" in out:
            break
    dc(f"Remove-Item C:\\kt-edge\\{job}.* -Force -ErrorAction SilentlyContinue", timeout=280)
    return out


def parse_job_output(out: str) -> dict:
    """`### label` lines split a job's output into `{label: text}`."""
    results, label = {}, None
    for line in out.splitlines():
        if line.startswith("### "):
            label = line[4:].strip()
            results[label] = ""
        elif label:
            results[label] += line.strip() + "\n"
    return results


class Edge:
    def __init__(self, wg, port, log, keytab):
        self.wg, self.port, self.log, self.keytab = wg, port, log, keytab

    def attempt_ps(self, label, host, auth):
        return f"""
klist purge | Out-Null
'### {label}'
try {{ Invoke-Command -ConnectionUri 'http://{host}:{self.port}/{self.target}/wsman' -Credential $c -Authentication {auth} -SessionOption $o -ScriptBlock {{ 'WG-OK-' + (1+1) }} -ErrorAction Stop }} catch {{ 'CLIENT-ERROR: ' + ($_.Exception.Message -replace '\\s+',' ') }}
"""

    def windows_script(self, body, user="EXAMPLE\\alice", prelude=""):
        env = lab_creds()
        return f"""
$c = New-Object System.Management.Automation.PSCredential('{user}', (ConvertTo-SecureString '{env['ALICE_PW']}' -AsPlainText -Force))
$o = New-PSSessionOption -OpenTimeout 120000 -OperationTimeout 120000
{prelude}
{body}
'### DONE'
"""

    def windows_many(self, attempts, timeout=1500):
        """Runs `attempts`, a list of `(label, host, authentication)`, as one
        background job on the domain controller and returns `{label: output}`.
        Each attempt starts from an empty ticket cache."""
        body = "".join(self.attempt_ps(*attempt) for attempt in attempts)
        return parse_job_output(run_job_on_dc(self.windows_script(body), timeout))

    def mint(self, spn, scheme="negotiate"):
        """A fresh login (an `Authorization` value) for alice and `spn`, made
        against the lab KDC the way a client would."""
        out = subprocess.run(
            [str(lab_mint_binary()), scheme, "1"],
            env={**os.environ, "LAB_MINT_SPN": spn},
            capture_output=True,
            text=True,
            timeout=120,
        )
        assert out.returncode == 0, out.stderr[-500:]
        return out.stdout.strip().splitlines()[-1]

    def login(self, authorization):
        """Presents `authorization` on the plain listener with no body, as the
        first request of a login; returns the response."""
        return requests.post(
            f"http://127.0.0.1:{self.port}/{self.target}/wsman",
            headers={"Authorization": authorization},
            timeout=60,
        )

    def reload(self):
        """Waits for the poll that notices a changed keytab file (every 10 s)."""
        time.sleep(14)


@pytest.fixture
def edge(processes: ProcessManager, tmp_path):
    def start(keytab_name):
        keytab = tmp_path / "winrm.keytab"
        shutil.copy(edge_dir() / keytab_name, keytab)
        keytab.chmod(0o600)
        port = alloc_port()
        log = tmp_path / f"wg-{uuid4()}.log"
        # the default log level, not the test suite's --debug
        with open(log, "wb") as stderr:
            wg = processes.start_wg(
                winrm=True,
                stderr=stderr,
                stdout=subprocess.DEVNULL,
                env={"RUST_LOG": "audit=info,warpgate=info"},
                config_patch={
                    "winrm": {
                        "http_listen": f"127.0.0.1:{port}",
                        "kerberos": {"keytab_path": str(keytab)},
                    }
                },
            )
        wait_port(wg.http_port, for_process=wg.process, recv=False)
        wait_port(port, for_process=wg.process, recv=False)
        with admin_client(f"https://localhost:{wg.http_port}") as api:
            target = lab_dc_setup(api).target
        e = Edge(wg, port, log, keytab)
        e.target = target.name
        return e

    return start



def fake_keytab(path: Path, principal: str, kvno: int, realm="EXAMPLE.TEST") -> None:
    """A keytab with a random AES256 key for `principal` (`HTTP/host`) at `kvno`."""
    service_class, host = principal.split("/")
    write_keytab(path, kvno=kvno, host=host, realm=realm, classes=(service_class,))


def refused_reasons(edge):
    """What the gateway wrote for refused Kerberos logins, oldest first:
    `(audit reasons, warning lines)`."""
    audits = list(reversed(login_failure_reasons(edge.wg)))
    warns = [
        line
        for line in lines_with(edge.log, KERBEROS_LOGIN_REFUSED)
        if "WARN" in line
    ]
    return audits, warns


@edge_only
def test_a_keytab_with_two_service_names_opens_the_ticket_of_each(edge):
    e = edge("multi.keytab")
    assert "wg2.example.test" in log_text(e.log) and "warpgate.example.test" in log_text(e.log)
    for spn in ("HTTP/warpgate.example.test", "HTTP/wg2.example.test"):
        r = e.login(e.mint(spn))
        assert r.status_code == 200 and r.headers.get("WWW-Authenticate"), (spn, r.status_code, r.text)
    assert not refused_reasons(e)[0]


@edge_only
def test_a_ticket_for_a_service_the_keytab_lacks_names_the_service(edge):
    e = edge("multi.keytab")
    # replace the keytab by one that has only the first name, then reload
    shutil.copy(edge_dir() / "warpgate-only.keytab", e.keytab)
    e.reload()
    r = e.login(e.mint("HTTP/wg2.example.test"))
    assert r.status_code == 401
    audits, warns = refused_reasons(e)
    assert any("HTTP/wg2.example.test@EXAMPLE.TEST" in a and "not in the keytab" in a for a in audits), audits
    assert warns, "nothing at warn level"
    # nothing of the key or the token in the log
    assert "Negotiate Y" not in log_text(e.log)


@edge_only
def test_a_ticket_of_another_key_version_names_both_versions(edge):
    e = edge("multi.keytab")
    # the account's password "changed": same name, newer key version, other key
    fake_keytab(e.keytab, "HTTP/wg-rot.example.test", kvno=4)
    e.reload()
    r = e.login(e.mint("HTTP/wg-rot.example.test"))
    assert r.status_code == 401
    audits, _ = refused_reasons(e)
    assert any("key version 3" in a and "holds version 4" in a for a in audits), audits


@edge_only
def test_a_key_that_does_not_fit_is_a_wrong_key_not_a_version_problem(edge):
    e = edge("multi.keytab")
    fake_keytab(e.keytab, "HTTP/wg-rot.example.test", kvno=3)
    e.reload()
    r = e.login(e.mint("HTTP/wg-rot.example.test"))
    assert r.status_code == 401
    audits, _ = refused_reasons(e)
    assert any("does not open the ticket" in a for a in audits), audits


SKEW = """
$t0 = Get-Date
$sw = [Diagnostics.Stopwatch]::StartNew()
function Set-Skew($minutes) {{ Set-Date ($t0.AddSeconds($sw.Elapsed.TotalSeconds).AddMinutes($minutes)) | Out-Null }}
try {{
  Set-Skew 10
  {ahead}
  Set-Skew 0
  Set-Skew -10
  {behind}
}} finally {{ Set-Skew 0 }}
"""


def client_errors(results: dict) -> dict:
    return {label: " ".join(out.split()) for label, out in results.items() if label != "DONE"}


@edge_only
def test_windows_connects_by_either_name_of_a_two_name_keytab(edge):
    e = edge("multi.keytab")
    results = e.windows_many(
        [
            ("warpgate", "warpgate.example.test", "Kerberos"),
            ("wg2", "wg2.example.test", "Kerberos"),
            ("wg2-negotiate", "wg2.example.test", "Negotiate"),
        ]
    )
    out = client_errors(results)
    assert all(text.startswith("WG-OK-2") for text in out.values()), out
    assert not refused_reasons(e)[0]


@edge_only
def test_an_rc4_only_account_gets_a_clear_log_line_and_no_access(edge):
    """The account supports RC4 only, so the KDC makes RC4 tickets for it. The
    keytab has an AES key for the name, but AES is the only thing accepted."""
    e = edge("all.keytab")
    results = e.windows_many(
        [
            ("rc4-kerberos", "wg-rc4.example.test", "Kerberos"),
            ("rc4-negotiate", "wg-rc4.example.test", "Negotiate"),
        ]
    )
    out = client_errors(results)
    # a plain refusal on the client, never a login
    assert all("Access is denied" in text and "WG-OK" not in text for text in out.values()), out
    audits, warns = refused_reasons(e)
    assert audits and all("encrypted with RC4-HMAC (etype 23) and only AES is accepted" in a for a in audits), audits
    assert "msDS-SupportedEncryptionTypes" in audits[0]
    assert warns, "nothing at warn level"
    assert "panicked" not in log_text(e.log)


@edge_only
def test_a_name_without_an_spn_fails_on_the_client_before_warpgate_sees_it(edge):
    e = edge("all.keytab")
    results = e.windows_many(
        [
            ("kerberos", "wg-nospn.example.test", "Kerberos"),
            ("negotiate", "wg-nospn.example.test", "Negotiate"),
            ("by-ip", lab_address_of_host(), "Negotiate"),
        ]
    )
    out = client_errors(results)
    assert "unknown to Kerberos" in out["kerberos"] and "HTTP/wg-nospn.example.test" in out["kerberos"], out
    assert "0x8009030e" in out["negotiate"] and "0x8009030e" in out["by-ip"], out
    # nothing arrived, so nothing is in the audit log
    assert not refused_reasons(e)[0]


@edge_only
def test_clock_skew_ahead_and_behind_are_told_apart(edge):
    """DC's clock is moved 10 minutes each way for the length of one login
    (and put back, also on failure); the KDC and the client move with it, so
    only Warpgate sees the difference."""
    e = edge("multi.keytab")
    body = SKEW.format(
        ahead=e.attempt_ps("ahead", "warpgate.example.test", "Kerberos"),
        behind=e.attempt_ps("behind", "warpgate.example.test", "Kerberos"),
    )
    results = parse_job_output(run_job_on_dc(e.windows_script(body), 1500))
    out = client_errors(results)
    print("SKEW-CLIENT", out)
    assert "WG-OK" not in out["ahead"] and "WG-OK" not in out["behind"], out
    audits, _ = refused_reasons(e)
    print("SKEW-AUDITS", audits)
    assert any(re.search(r"is [56]\d\d s ahead of this server's clock", a) for a in audits), audits
    assert any(re.search(r"is [56]\d\d s behind this server's clock", a) for a in audits), audits
    # the clock is back: the login is accepted again (what the client sees
    # after that depends on the target leg, so only the Kerberos part is checked)
    refused_before = len(audits)
    again = client_errors(e.windows_many([("after", "warpgate.example.test", "Kerberos")]))
    print("SKEW-AFTER", again)
    assert "Access is denied" not in again["after"], again
    assert len(refused_refusals := refused_reasons(e)[0]) == refused_before, refused_refusals


def edge_secret(name: str) -> str:
    for line in (edge_dir() / "pw.env").read_text().splitlines():
        if line.startswith(f"{name}="):
            return line.split("=", 1)[1].strip()
    raise KeyError(name)


@edge_only
def test_rotating_the_service_password_and_reloading_keeps_new_logins_working(edge, tmp_path):
    """After a key version change and a keytab reload, new logins work and a
    ticket made before the change is refused with a reason naming both versions."""
    e = edge("rot1.keytab")
    before = e.login(e.mint("HTTP/wg-rot.example.test"))
    assert before.status_code == 200, before.text
    # a ticket from before the change, not yet presented
    old_ticket = e.mint("HTTP/wg-rot.example.test")

    password = edge_secret("ROT_PW2")
    job = f"""
$o = & ktpass.exe /princ HTTP/wg-rot.example.test@EXAMPLE.TEST /mapuser EXAMPLE\\svc-wg-rot /pass {password} /ptype KRB5_NT_PRINCIPAL /crypto AES256-SHA1 /out C:\\kt-edge\\rot2.keytab /mapop set 2>&1
'### KEYTAB'
[Convert]::ToBase64String([IO.File]::ReadAllBytes('C:\\kt-edge\\rot2.keytab'))
'### DONE'
"""
    out = parse_job_output(run_job_on_dc(job, 900))
    new = base64.b64decode(out["KEYTAB"].strip())
    e.keytab.write_bytes(new)
    e.keytab.chmod(0o600)
    e.reload()
    text = log_text(e.log)
    assert re.search(r'keytab loaded keys=\[\("HTTP/wg-rot.example.test@EXAMPLE.TEST", 4, 18\)\]', text), text[-1500:]

    refused = e.login(old_ticket)
    assert refused.status_code == 401
    audits, warns = refused_reasons(e)
    assert any("key version 3" in a and "holds version 4" in a and "klist purge" in a for a in audits), audits
    assert warns
    # a ticket asked for after the change is made with the new key
    assert e.login(e.mint("HTTP/wg-rot.example.test")).status_code == 200
