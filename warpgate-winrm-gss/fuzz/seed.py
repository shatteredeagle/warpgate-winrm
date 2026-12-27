#!/usr/bin/env python3
"""Seeds corpus/ (run with `python3 -I seed.py [file-of-Authorization-header-lines ...]`).

Every argument is a text file with `Negotiate <b64>` / `Kerberos <b64>` lines, such as the output
of `cargo run -p warpgate-winrm-gss --example lab_mint -- negotiate 6` (needs the lab KDC). A
keytab given as $FUZZ_KEYTAB_SEED is copied into corpus/keytab. Without arguments only the
handwritten seeds are written.
"""
import base64, os, pathlib, struct, sys

here = pathlib.Path(__file__).resolve().parent
dirs = {n: here / "corpus" / n for n in ("keytab", "accept", "small", "pac")}
for d in dirs.values():
    d.mkdir(parents=True, exist_ok=True)


def keytab(realm=b"EXAMPLE.TEST", comps=(b"HTTP", b"warpgate.example.test"), kvno=3, etype=18, key=bytes(range(32))):
    rec = struct.pack(">H", len(comps)) + struct.pack(">H", len(realm)) + realm
    for c in comps:
        rec += struct.pack(">H", len(c)) + c
    rec += struct.pack(">II", 1, 0) + bytes([kvno]) + struct.pack(">HH", etype, len(key)) + key
    rec += struct.pack(">I", kvno)
    return b"\x05\x02" + struct.pack(">i", len(rec)) + rec


(dirs["keytab"] / "aes256").write_bytes(keytab())
(dirs["keytab"] / "aes128").write_bytes(keytab(etype=17, key=bytes(16)))
(dirs["keytab"] / "rc4").write_bytes(keytab(etype=23, key=bytes(16)))
(dirs["keytab"] / "hole").write_bytes(b"\x05\x02" + struct.pack(">i", -8) + bytes(8) + keytab()[2:])
if os.environ.get("FUZZ_KEYTAB_SEED"):
    (dirs["keytab"] / "lab").write_bytes(pathlib.Path(os.environ["FUZZ_KEYTAB_SEED"]).read_bytes())

# a PAC laid out like a Windows KDC one, and cuts of it
real_pac = (here.parent / "tests" / "fixtures" / "lab-alice.pac").read_bytes()
(dirs["pac"] / "lab-alice").write_bytes(real_pac)
for cut in (8, 24, 100, 400):
    (dirs["pac"] / f"cut{cut}").write_bytes(real_pac[:cut])
(dirs["pac"] / "sid").write_bytes(bytes([1, 5, 0, 0, 0, 0, 0, 5]) + struct.pack("<IIIII", 21, 1, 2, 3, 1103))

ntlm = b"NTLMSSP\0\x01\0\0\0\x07\x82\x08\xa2" + bytes(16)
(dirs["accept"] / "ntlm").write_bytes(bytes([0, 0]) + ntlm)
(dirs["small"] / "ntlm").write_bytes(ntlm)
(dirs["small"] / "wrap").write_bytes(bytes([5, 4, 2, 0xFF, 0, 0, 0, 0]) + struct.pack(">Q", 7))

n = 0
for arg in sys.argv[1:]:
    for line in pathlib.Path(arg).read_text().splitlines():
        scheme, _, b64 = line.strip().partition(" ")
        if not b64:
            continue
        token = base64.b64decode(b64)
        flag = 0 if scheme.lower() == "negotiate" else 1
        for split in (0, 255):
            (dirs["accept"] / f"login{n}.{split}").write_bytes(bytes([flag, split]) + token)
        (dirs["small"] / f"login{n}").write_bytes(token)
        n += 1
print(n, "tokens")
