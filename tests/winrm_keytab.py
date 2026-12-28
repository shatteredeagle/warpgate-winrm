"""MIT keytab files (format 5.2) for the WinRM tests."""

import os
import struct
from pathlib import Path

DEFAULT_HOST = "warpgate.example.test"
DEFAULT_REALM = "EXAMPLE.TEST"
AES256_CTS_HMAC_SHA1_96 = 18


def keytab_record(principal, realm, kvno, key: bytes) -> bytes:
    """One keytab entry, with its length prefix."""
    components = b"".join(struct.pack(">H", len(c)) + c.encode() for c in principal)
    record = (
        struct.pack(">HH", len(principal), len(realm))
        + realm.encode()
        + components
        + struct.pack(">II", 1, 0)
        + bytes([kvno % 256])
        + struct.pack(">HH", AES256_CTS_HMAC_SHA1_96, len(key))
        + key
        + struct.pack(">I", kvno)
    )
    return struct.pack(">i", len(record)) + record


def keytab_bytes(
    kvno=3,
    host=DEFAULT_HOST,
    realm=DEFAULT_REALM,
    classes=("HTTP",),
    key: bytes | None = None,
) -> bytes:
    """A keytab with one entry per service class in `classes` (`HTTP/host`,
    `HOST/host`, ...), all sharing `key` (random by default), as the SPNs of
    one AD account share its key."""
    key = key if key is not None else os.urandom(32)
    body = b"".join(keytab_record((c, host), realm, kvno, key) for c in classes)
    return b"\x05\x02" + body


def write_keytab(path: Path, mode: int = 0o600, **kwargs) -> None:
    path.write_bytes(keytab_bytes(**kwargs))
    path.chmod(mode)
