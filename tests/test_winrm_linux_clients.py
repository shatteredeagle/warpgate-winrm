"""Stock Linux Kerberos clients through Warpgate: pywinrm (pykerberos) and pypsrp
(pyspnego + gssapi), unpatched, against the plain (sealed) and the TLS listener.

pywinrm's `transport="kerberos"` and pypsrp's `auth="kerberos"` send a raw
Kerberos GSS token under `Authorization: Negotiate`; pypsrp's `auth="negotiate"`
sends SPNEGO. The acceptor routes by the token, so all of them work.

Lab only: it needs a real KDC, the domain controller as target and a Python
environment with `gssapi`. Besides the lab variables of README-winrm.md it
needs:

* `WARPGATE_TEST_LINUX_VENV`: a venv with pywinrm, pykerberos, pypsrp and gssapi
  (`pip install pywinrm pykerberos pypsrp gssapi`; needs the krb5 headers).
* `krb5.conf` in the lab directory, naming the KDC.

`warpgate.example.test` must resolve to 127.0.0.1 for the clients: a user and mount
namespace (`unshare -rm`) bind-mounts a hosts file over /etc/hosts. pywinrm
sends its first token before it knows the server certificate, so that login
carries no channel binding; with `auto` (the default with a plain listener)
Warpgate answers with a new 401 challenge and pywinrm logs in again with the
binding.
"""

import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from .api_client import admin_client
from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_lab import (
    LAB_DC_NAME,
    LAB_REALM,
    LAB_SPN_HOST,
    lab_creds,
    lab_dc_setup,
    lab_dir,
    lab_keytab,
    lab_only,
)

HOST = LAB_SPN_HOST

pytestmark = lab_only

CLIENT_SCRIPT = r"""
import json, sys
client, auth, tls, port, target, send_cbt = sys.argv[1:7]
tls = tls == "tls"
out = {}
try:
    if client == "pywinrm":
        import winrm
        url = f"{'https' if tls else 'http'}://warpgate.example.test:{port}/{target}/wsman"
        # stock pywinrm: Session() drops the path, Protocol() keeps it
        from winrm.protocol import Protocol
        p = Protocol(endpoint=url, transport="kerberos", username=None, password=None,
                     server_cert_validation="ignore", read_timeout_sec=200, operation_timeout_sec=180,
                     kerberos_delegation=False, send_cbt=send_cbt == "1")
        shell = p.open_shell()
        cmd = p.run_command(shell, "hostname")
        stdout, stderr, code = p.get_command_output(shell, cmd)
        p.cleanup_command(shell, cmd)
        p.close_shell(shell)
        out = {"ok": code == 0, "out": stdout.decode().strip()}
    else:
        from pypsrp.wsman import WSMan
        from pypsrp.powershell import PowerShell, RunspacePool
        with WSMan("warpgate.example.test", ssl=tls, port=int(port), path=f"{target}/wsman", auth=auth,
                   cert_validation=False, username=None, password=None, negotiate_service="HTTP",
                   read_timeout=200, operation_timeout=180, connection_timeout=30, negotiate_send_cbt=send_cbt == "1") as w, RunspacePool(w) as pool:
            ps = PowerShell(pool)
            ps.add_script("$env:COMPUTERNAME")
            res = ps.invoke()
            out = {"ok": not ps.had_errors, "out": " ".join(str(o) for o in res)}
except Exception as e:
    out = {"ok": False, "err": type(e).__name__ + ": " + " ".join(str(e).split())[:400]}
print("RESULT " + json.dumps(out))
"""


@pytest.fixture(scope="module")
def linux_env(tmp_path_factory):
    venv = os.getenv("WARPGATE_TEST_LINUX_VENV")
    if not venv:
        pytest.fail("WARPGATE_TEST_LINUX_VENV is not set: see the top of this file")
    py = Path(venv) / "bin" / "python"
    assert py.exists(), f"no venv at {venv}"
    imports = subprocess.run(
        [str(py), "-c", "import gssapi, winrm, pypsrp, kerberos"], capture_output=True
    )
    assert imports.returncode == 0, "the venv lacks gssapi, pykerberos, pywinrm or pypsrp"
    assert shutil.which("kinit") and shutil.which("unshare"), "kinit and unshare are needed"
    d = tmp_path_factory.mktemp("linux-clients")
    hosts = d / "hosts"
    # one name per line: with "localhost <name>" on one line the resolver canonicalizes to localhost
    hosts.write_text(f"127.0.0.1 localhost\n127.0.0.1 {HOST}\n")
    script = d / "client.py"
    script.write_text(CLIENT_SCRIPT)
    ccache = d / "ccache"
    env = {
        **os.environ,
        "KRB5_CONFIG": str(lab_dir() / "krb5.conf"),
        "KRB5CCNAME": f"FILE:{ccache}",
    }
    kinit = subprocess.run(
        ["kinit", f"alice@{LAB_REALM}"],
        input=lab_creds()["ALICE_PW"] + "\n",
        text=True,
        capture_output=True,
        env=env,
    )
    assert kinit.returncode == 0, f"no ticket for alice@{LAB_REALM}: is the lab KDC up?"
    return type("E", (), dict(py=py, hosts=hosts, script=script, env=env))


def _warpgate(processes, channel_binding):
    http_port = alloc_port()
    tls_port = alloc_port()
    kerberos = {"keytab_path": lab_keytab()}
    if channel_binding:
        kerberos["tls_channel_binding"] = channel_binding
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "listen": f"127.0.0.1:{tls_port}",
                "http_listen": f"127.0.0.1:{http_port}",
                "kerberos": kerberos,
            }
        },
    )
    wg.winrm_port = tls_port
    wg.winrm_http_port = http_port
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(tls_port, for_process=wg.process, recv=False)
    wait_port(http_port, for_process=wg.process, recv=False)
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        target = lab_dc_setup(api).target
    wg.target_name = target.name
    return wg


@pytest.fixture(scope="module")
def wg_auto(processes: ProcessManager):
    return _warpgate(processes, None)


@pytest.fixture(scope="module")
def wg_when_present(processes: ProcessManager):
    return _warpgate(processes, "when_present")


def run_client(linux_env, wg, client, auth, listener, send_cbt=True):
    port = wg.winrm_port if listener == "tls" else wg.winrm_http_port
    argv = [
        "unshare", "-rm", "bash", "-c",
        'mount --bind "$0" /etc/hosts && exec "$@"', str(linux_env.hosts),
        str(linux_env.py), str(linux_env.script), client, auth, listener, str(port), wg.target_name, "1" if send_cbt else "0",
    ]  # fmt: skip
    r = subprocess.run(
        argv, env=linux_env.env, capture_output=True, text=True, timeout=400
    )
    lines = [x for x in r.stdout.splitlines() if x.startswith("RESULT ")]
    assert lines, (r.stdout[-1500:], r.stderr[-1500:])
    return json.loads(lines[-1][len("RESULT "):])


def check(result):
    assert result["ok"], result
    assert result["out"].strip().upper() == LAB_DC_NAME.upper(), result


# Stock clients, no shims. pywinrm's first token has no channel binding; the
# 401 retry makes it bind on the second try, so the default `auto` is enough.
def test_pywinrm_kerberos_plain(linux_env, wg_auto):
    check(run_client(linux_env, wg_auto, "pywinrm", "kerberos", "plain"))


def test_pywinrm_kerberos_tls_auto(linux_env, wg_auto):
    check(run_client(linux_env, wg_auto, "pywinrm", "kerberos", "tls"))


def test_pywinrm_kerberos_tls_when_present_without_cbt(linux_env, wg_when_present):
    check(run_client(linux_env, wg_when_present, "pywinrm", "kerberos", "tls", send_cbt=False))


@pytest.mark.parametrize("auth", ["kerberos", "negotiate"])
def test_pypsrp_plain(linux_env, wg_auto, auth):
    check(run_client(linux_env, wg_auto, "pypsrp", auth, "plain"))


@pytest.mark.parametrize("auth", ["kerberos", "negotiate"])
def test_pypsrp_tls_with_channel_binding(linux_env, wg_auto, auth):
    check(run_client(linux_env, wg_auto, "pypsrp", auth, "tls"))


def test_pywinrm_without_channel_binding_is_refused_on_tls_auto(linux_env, wg_auto):
    r = run_client(linux_env, wg_auto, "pywinrm", "kerberos", "tls", send_cbt=False)
    assert not r["ok"]
    assert "403" in r["err"], r
