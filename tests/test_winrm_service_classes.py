"""The service class of the ticket: a Windows 11 WinRM client asks the KDC for
`HOST/<name>` where older clients ask for `HTTP/<name>`.

Real tickets are minted at the lab KDC for a chosen SPN (the `lab_mint` example, with
`LAB_MINT_SPN`) and presented to a Warpgate whose keytab holds the keys of one
or both classes. Needs the lab, with both `HTTP/warpgate.example.test` and
`HOST/warpgate.example.test` registered on svc-warpgate (the lab keytab has only the
first, the second entry is made here from the same key, as AD shares one key
between the SPNs of an account). Needs the lab (see README-winrm.md).
"""

import os
import subprocess
from pathlib import Path

import pytest
import requests

from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_client import (
    IDENTIFY_BODY,
    SOAP_CT,
    login_failure_reasons,
    wait_for_login_failure,
)
from .winrm_lab import lab_dir, lab_mint_binary, lab_only
from .winrm_logtext import KEYTAB_HOST_FROM_HTTP, log_text


pytestmark = lab_only


def keytab_with_host(source: Path, destination: Path) -> None:
    """The lab keytab (one HTTP/ entry) plus a HOST/ entry with the same key."""
    data = source.read_bytes()
    assert data[:2] == b"\x05\x02"
    size = int.from_bytes(data[2:6], "big", signed=True)
    record = data[6 : 6 + size]
    marker = b"\x00\x04HTTP"
    at = record.index(marker)
    host = record[:at] + b"\x00\x04HOST" + record[at + len(marker) :]
    destination.write_bytes(
        data[:2] + data[2 : 6 + size] + len(host).to_bytes(4, "big") + host
    )
    destination.chmod(0o600)


def start(processes: ProcessManager, tmp_path, both: bool):
    keytab = tmp_path / "winrm.keytab"
    if both:
        keytab_with_host(lab_dir() / "warpgate.keytab", keytab)
    else:
        keytab.write_bytes((lab_dir() / "warpgate.keytab").read_bytes())
        keytab.chmod(0o600)
    port = alloc_port()
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "http_listen": f"127.0.0.1:{port}",
                "kerberos": {"keytab_path": str(keytab)},
            }
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    wait_port(port, for_process=wg.process, recv=False)
    wg.plain_port = port
    return wg


def mint(spn: str) -> str:
    out = subprocess.run(
        [str(lab_mint_binary()), "kerberos", "1"],
        capture_output=True,
        text=True,
        timeout=180,
        check=True,
        env={**os.environ, "LAB_MINT_SPN": spn},
    )
    return out.stdout.strip().splitlines()[0]


def login(wg, header):
    return requests.post(
        f"http://127.0.0.1:{wg.plain_port}/some-target/wsman",
        data=IDENTIFY_BODY.encode(),
        headers={"Content-Type": SOAP_CT, "Authorization": header},
        timeout=30,
    )


@pytest.mark.parametrize("spn", ["HTTP/warpgate.example.test", "HOST/warpgate.example.test"])
def test_a_keytab_with_both_classes_accepts_a_ticket_of_either(processes, tmp_path, spn):
    wg = start(processes, tmp_path, both=True)
    response = login(wg, mint(spn))
    # the ticket was opened: the account has no Warpgate user here, which is
    # the next, separate refusal
    wait_for_login_failure(wg, "no Warpgate user has this Kerberos principal")
    assert not any("unknown service" in r for r in login_failure_reasons(wg))
    assert "unknown service" not in response.text, (response.status_code, response.text)


def test_a_win11_style_host_ticket_is_opened_with_the_http_key_of_an_http_only_keytab(
    processes, tmp_path
):
    wg = start(processes, tmp_path, both=False)
    login(wg, mint("HOST/warpgate.example.test"))
    wait_for_login_failure(wg, "no Warpgate user has this Kerberos principal")
    assert not any("unknown service" in r for r in login_failure_reasons(wg))
    # the startup log says that the HOST/ name borrows the HTTP/ key
    assert KEYTAB_HOST_FROM_HTTP in log_text(wg)
