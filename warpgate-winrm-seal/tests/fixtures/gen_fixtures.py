#!/usr/bin/env python3
"""Generate reference sealed bodies with pypsrp and pywinrm using a mock GSS.

Mock GSS (must match src/mock.rs): token = b"MOCKTOK!" + u64le(seq), seq counts
wrap calls from 0, ciphertext = every byte XOR 0x5a, no padding.

Usage: python gen_fixtures.py <outdir>      (writes <name>.plain/.ct/.body)
Run with an environment that has pypsrp 0.10.0 and pywinrm 0.5.0 installed.
"""
import struct
import sys
from pathlib import Path
from types import SimpleNamespace

from pypsrp.encryption import WinRMEncryption
from winrm.encryption import Encryption


class MockCtx:
    def __init__(self):
        self.seq = 0

    def _tok(self):
        t = b"MOCKTOK!" + struct.pack("<Q", self.seq)
        self.seq += 1
        return t

    # pypsrp: wrap_winrm(msg) -> (header, wrapped, padding)
    def wrap_winrm(self, msg):
        return self._tok(), bytes(b ^ 0x5A for b in msg), 0


class MockPywinrmAuth:
    """pywinrm kerberos path: session.auth.wrap_winrm(host, msg) -> (sealed, signature)."""

    def __init__(self):
        self.ctx = MockCtx()

    def wrap_winrm(self, host, msg):
        h, w, _ = self.ctx.wrap_winrm(msg)
        return w, h


def envelope(n_pad):
    body = "<s:Envelope xmlns:s=\"http://www.w3.org/2003/05/soap-envelope\"><s:Header><a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/Receive</a:Action></s:Header><s:Body>"
    body += "café ☃ \U0001F600 " + "x" * n_pad + "</s:Body></s:Envelope>"
    return body.encode("utf-8")


PROTOS = {
    "spnego": WinRMEncryption.SPNEGO,
    "kerberos": WinRMEncryption.KERBEROS,
    "credssp": WinRMEncryption.CREDSSP,
}


def main(out):
    out = Path(out)
    out.mkdir(parents=True, exist_ok=True)
    cases = {
        "spnego_small": ("spnego", envelope(100)),
        "kerberos_small": ("kerberos", envelope(100)),
        "credssp_small": ("credssp", envelope(100)),
        "spnego_empty": ("spnego", b""),
        "spnego_large": ("spnego", envelope(40000)),  # single pair, > 16 KiB
        "credssp_multi": ("credssp", envelope(40000)),  # 3 chunks
        "credssp_exact16k": ("credssp", (envelope(0) + b"y" * 16384)[:16384]),  # boundary: not chunked
        "credssp_16k_plus1": ("credssp", (envelope(0) + b"y" * 16385)[:16385]),  # 2 chunks
    }
    for name, (proto, plain) in cases.items():
        enc = WinRMEncryption(MockCtx(), PROTOS[proto])
        ct, body = enc.wrap_message(plain)
        ct_full = '%s;protocol="%s";boundary="Encrypted Boundary"' % (ct, PROTOS[proto])
        (out / f"{name}.plain").write_bytes(plain)
        (out / f"{name}.ct").write_text(ct_full)
        (out / f"{name}.body").write_bytes(body)
        # unwrap round trip through pypsrp with a mock unwrap
        class U:
            seq = 0

            def unwrap_winrm(self, header, data):
                assert header == b"MOCKTOK!" + struct.pack("<Q", U.seq), header
                U.seq += 1
                return bytes(b ^ 0x5A for b in data)

        assert WinRMEncryption(U(), PROTOS[proto]).unwrap_message(body, "Encrypted Boundary") == plain

    # pywinrm builder (only the pieces a mock can drive): must equal pypsrp spnego/kerberos output.
    for name, proto in (("spnego_small", "kerberos"), ("spnego_large", "kerberos"), ("spnego_empty", "kerberos")):
        plain = (out / f"{name}.plain").read_bytes()
        session = SimpleNamespace(auth=MockPywinrmAuth())
        e = Encryption(session, proto)
        body = e._encrypt_message(plain, "host") + e.MIME_BOUNDARY + b"--\r\n"
        (out / f"pywinrm_{name}.body").write_bytes(body)
        assert body == (out / f"{name}.body").read_bytes(), name
    print("ok", sorted(p.name for p in out.iterdir())[:3], "...")


if __name__ == "__main__":
    main(sys.argv[1])
