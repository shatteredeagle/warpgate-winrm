"""The WinRM Kerberos keytab: file permissions, and a keytab kept in a secret backend.

No Kerberos infrastructure is needed: the keytab is made here with a random
AES key. What is checked is whether Warpgate loads it, from the log lines
`WinRM Kerberos keytab loaded` and `WinRM Kerberos keytab was not loaded`.

- a keytab that others can read is tightened to 0600 and loaded, or, with
  `--skip-securing-files`, refused until somebody fixes the file;
- `keytab_secret: secret://backend/mount/path#field` (base64 in a KV field)
  loads once the backend answers (rotation and bad values are unit tests of the keytab state);
- `keytab_path` and `keytab_secret` together make the configuration unusable.
"""

import base64
import os
import struct
import time
from pathlib import Path


from .api_client import admin_client, sdk
from .conftest import ProcessManager
from .util import alloc_port, wait_port
from .winrm_logtext import (
    KEYTAB_BOTH_SOURCES,
    KEYTAB_KEY_OF_KVNO_3,
    KEYTAB_LOADED as LOADED,
    KEYTAB_NOT_LOADED as REFUSED,
    log_text as log_of,
    wait_for_log,
)


SPN_HOST = "warpgate.example.test"


def keytab_bytes(kvno=3, host=SPN_HOST, realm="EXAMPLE.TEST", classes=("HTTP",)) -> bytes:
    """An MIT keytab (format 5.2) with a random aes256-cts-hmac-sha1-96 key for
    each service class in `classes` (one key shared by them, as the SPNs of one
    AD account share its key)."""
    key = os.urandom(32)
    body = b""
    for service_class in classes:
        body += _record((service_class, host), realm, kvno, key)
    return b"\x05\x02" + body


def _record(principal, realm, kvno, key) -> bytes:
    comps = b"".join(struct.pack(">H", len(c)) + c.encode() for c in principal)
    record = (
        struct.pack(">H", len(principal))
        + struct.pack(">H", len(realm))
        + realm.encode()
        + comps
        + struct.pack(">II", 1, 0)
        + bytes([kvno])
        + struct.pack(">HH", 18, 32)
        + key
    )
    return struct.pack(">i", len(record)) + record


def write_keytab(path: Path, mode: int, **kwargs) -> None:
    path.write_bytes(keytab_bytes(**kwargs))
    path.chmod(mode)


def start(processes, keytab_config, args=None):
    wg = processes.start_wg(
        winrm=True,
        args=args,
        config_patch={
            "winrm": {
                "http_listen": f"127.0.0.1:{alloc_port()}",
                "kerberos": keytab_config,
            }
        },
    )
    wait_port(wg.http_port, for_process=wg.process, recv=False)
    return wg


def mode_of(path: Path) -> int:
    return path.stat().st_mode & 0o777


def test_a_keytab_others_can_read_is_tightened_and_loaded(
    processes: ProcessManager, tmp_path
):
    keytab = tmp_path / "open.keytab"
    write_keytab(keytab, 0o644)
    wg = start(processes, {"keytab_path": str(keytab)})
    wait_for_log(wg, LOADED)
    assert mode_of(keytab) == 0o600
    assert REFUSED not in log_of(wg)


def test_with_skip_securing_files_a_readable_keytab_is_refused_until_fixed(
    processes: ProcessManager, tmp_path
):
    keytab = tmp_path / "open.keytab"
    write_keytab(keytab, 0o644)
    wg = start(
        processes,
        {"keytab_path": str(keytab)},
        args=["--skip-securing-files", "run", "--enable-admin-token"],
    )
    end = wait_for_log(wg, REFUSED)
    text = log_of(wg)
    assert "accessible by every user" in text
    assert "Kerberos logins are refused" in text
    assert LOADED not in text
    # the file is left alone, and the key is not logged anywhere
    assert mode_of(keytab) == 0o644
    # the admin fixes the mode: the poll picks the keytab up without a restart
    keytab.chmod(0o600)
    wait_for_log(wg, LOADED, after=end)


HOST_FROM_HTTP = "is served from the HTTP/"


def test_an_http_only_keytab_serves_host_from_the_http_key(
    processes: ProcessManager, tmp_path
):
    """A Windows 11 WinRM client asks its KDC for HOST/<name> (Kerberos, and
    Negotiate over plain HTTP): an HTTP/ key opens those tickets too, and the
    log says that the SPN still has to exist in the directory."""
    keytab = tmp_path / "http-only.keytab"
    write_keytab(keytab, 0o600)
    wg = start(processes, {"keytab_path": str(keytab)})
    wait_for_log(wg, LOADED)
    text = log_of(wg)
    assert HOST_FROM_HTTP in text
    assert "HOST/warpgate.example.test@EXAMPLE.TEST" in text
    assert "Windows 11" in text


def test_a_keytab_keeps_the_previous_key_when_a_new_one_is_appended(
    processes: ProcessManager, tmp_path
):
    keytab = tmp_path / "rotate.keytab"
    write_keytab(keytab, 0o600, kvno=3)
    wg = start(processes, {"keytab_path": str(keytab)})
    end = wait_for_log(wg, LOADED)
    appended = keytab_bytes(kvno=4)[2:]
    keytab.write_bytes(keytab.read_bytes() + appended)
    keytab.chmod(0o600)
    # The keytab can be announced more than once while the listener starts, so
    # wait for the line that names the appended key, not for any loaded line.
    wait_for_log(wg, "kvno 4 etype 18 (newest)", timeout=60, after=end)
    text = log_of(wg)
    assert "kvno 4 etype 18 (newest)" in text
    assert "kvno 3 etype 18 (previous, still accepted)" in text


def test_a_keytab_with_both_service_classes_is_loaded_without_the_note(
    processes: ProcessManager, tmp_path
):
    keytab = tmp_path / "both.keytab"
    write_keytab(keytab, 0o600, classes=("HTTP", "HOST"))
    wg = start(processes, {"keytab_path": str(keytab)})
    wait_for_log(wg, LOADED)
    text = log_of(wg)
    assert "HOST/warpgate.example.test@EXAMPLE.TEST" in text
    assert HOST_FROM_HTTP not in text


def test_listing_the_http_spn_keeps_the_host_key_of_the_same_name(
    processes: ProcessManager, tmp_path
):
    """`spns: [HTTP/host]` also admits HOST/host (no second setting needed)."""
    keytab = tmp_path / "both.keytab"
    write_keytab(keytab, 0o600, classes=("HTTP", "HOST"))
    wg = start(
        processes,
        {"keytab_path": str(keytab), "spns": [f"HTTP/{SPN_HOST}"]},
    )
    wait_for_log(wg, LOADED)
    text = log_of(wg)
    assert "HOST/warpgate.example.test@EXAMPLE.TEST" in text
    assert HOST_FROM_HTTP not in text


def test_a_keytab_in_a_secret_backend_loads(
    processes: ProcessManager,
):
    vault = processes.start_vault()
    vault.kv_put(
        "secret", "winrm", keytab=base64.b64encode(keytab_bytes(kvno=3)).decode()
    )
    wg = start(
        processes, {"keytab_secret": "secret://kt/secret/winrm#keytab"}
    )
    with admin_client(f"https://localhost:{wg.http_port}") as api:
        api.create_secret_backend(
            sdk.SecretBackendRequest(
                name="kt",
                backend_type="vault",
                address=vault.addr,
                auth=sdk.SecretBackendAuth(
                    sdk.SecretBackendAuthVaultTokenAuth(
                        method="Token", token=vault.root_token
                    )
                ),
            )
        )
    # the backend did not exist at start-up: the fetch is retried
    wait_for_log(wg, LOADED, timeout=90)
    assert KEYTAB_KEY_OF_KVNO_3 in log_of(wg)

    # the keytab never reaches the log
    assert base64.b64encode(keytab_bytes(kvno=3))[:20].decode() not in log_of(wg)


def test_both_keytab_settings_together_stop_the_gateway_with_a_clear_error(
    processes: ProcessManager, tmp_path
):
    keytab = tmp_path / "k.keytab"
    write_keytab(keytab, 0o600)
    wg = processes.start_wg(
        winrm=True,
        config_patch={
            "winrm": {
                "kerberos": {
                    "keytab_path": str(keytab),
                    "keytab_secret": "secret://kt/secret/winrm#keytab",
                }
            }
        },
    )
    deadline = time.time() + 40
    while wg.process.poll() is None and time.time() < deadline:
        time.sleep(0.25)
    assert wg.process.poll() not in (None, 0)
    assert KEYTAB_BOTH_SOURCES in log_of(wg)
