#!/usr/bin/env python3
"""Seeds corpus/ from tests/fixtures (run with `python3 -I seed.py`)."""
import pathlib

here = pathlib.Path(__file__).resolve().parent
fixtures = here.parent / "tests" / "fixtures"
pb = here / "corpus" / "parse_body"
ct = here / "corpus" / "content_type"
pb.mkdir(parents=True, exist_ok=True)
ct.mkdir(parents=True, exist_ok=True)
boundary = b"Encrypted Boundary"
for f in sorted(fixtures.glob("*.body")):
    body = f.read_bytes()
    for proto in (0, 1, 2):
        (pb / f"{f.stem}.{proto}").write_bytes(bytes([proto, len(boundary)]) + boundary + body)
for f in sorted(fixtures.glob("*.ct")):
    (ct / f.stem).write_bytes(f.read_bytes().strip())
for i, v in enumerate([
    b'multipart/encrypted;protocol="application/HTTP-SPNEGO-session-encrypted";boundary="Encrypted Boundary"',
    b"multipart/x-multi-encrypted; protocol=application/HTTP-CredSSP-session-encrypted; boundary=x",
]):
    (ct / f"extra{i}").write_bytes(v)
