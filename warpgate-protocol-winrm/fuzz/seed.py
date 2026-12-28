#!/usr/bin/env python3
"""Seeds corpus/ with handwritten inputs (run with `python3 -I seed.py`)."""
import base64, pathlib

here = pathlib.Path(__file__).resolve().parent
auth = here / "corpus" / "auth"
redact = here / "corpus" / "redact"
auth.mkdir(parents=True, exist_ok=True)
redact.mkdir(parents=True, exist_ok=True)
creds = [b"alice:srv:pass:word", b"alice#srv:pw", b"alice:pw", b"ticket-abc:x", b"u:ticket-abc", b":x", b"a:b:c:d:e"]
for i, c in enumerate(creds):
    (auth / f"raw{i}").write_bytes(bytes([i & 1]) + c)
    (auth / f"basic{i}").write_bytes(bytes([1]) + b"Basic " + base64.b64encode(c))
for i, p in enumerate([b"/wsman", b"/srv/wsman", b"/a%2Fb/wsman", b"/%00/wsman", b"//wsman", b"/srv/wsman/"]):
    (auth / f"path{i}").write_bytes(bytes([0]) + p)
scripts = [
    b"$p = ConvertTo-SecureString 'hunter2' -AsPlainText -Force; New-Object PSCredential('a',$p)",
    b"'secret' | ConvertTo-SecureString",
    b"Invoke-WebRequest -Headers @{Authorization='Bearer abcdefghijklmnop'} http://x -Password 'p w' -Token abc",
    b"net use \\\\host P@ssw0rd /user:bob; net user bob Secret1",
    b"$apiKey = \"abc`\"def\"; client_secret: xyz; AKIAABCDEFGHIJKLMNOP ghp_" + b"a" * 36 + b" eyJhbGciOiJI.eyJzdWIiOiIx.sig",
    b"-credential 'x' -ConnectionString 'Server=a;Password=b'",
]
for i, s in enumerate(scripts):
    (redact / f"s{i}").write_bytes(s)
# adversarial shapes
(redact / "quotes").write_bytes(b"'" * 5000)
(redact / "dquote").write_bytes(b'"' * 3000 + b"`" * 3000)
(redact / "ctss").write_bytes(b"ConvertTo-SecureString " * 800)
(redact / "pwd").write_bytes(b"-password " * 800)
(redact / "name").write_bytes(b"password=" * 800)
(redact / "pipe").write_bytes(b"'a' | " * 800)

# audited answers: the fixtures of the soap crate, which the audit reads as it does a target's
answers = here / "corpus" / "answer"
answers.mkdir(parents=True, exist_ok=True)
for f in sorted((here.parent.parent / "warpgate-winrm-soap" / "tests" / "fixtures").glob("*_resp*.xml")):
    (answers / f.stem).write_bytes(bytes([64, 0]) + f.read_bytes()[:200_000])
# relay: [head] then ops (0..2 data with a length, 3 Keepalive, 4 fault, 5 large, 6 end, 7 failure)
relay = here / "corpus" / "relay"
relay.mkdir(parents=True, exist_ok=True)
for name, ops in {
    "fault": [4, 6],
    "keepalive-fault": [3, 3, 4, 6],
    "two-faults": [4, 4, 6],
    "split": [0, 5, b"<s:Envelope", 6],
    "failure": [4, 7],
    "large": [5, 9, 6],
    "empty": [6],
}.items():
    raw = bytearray()
    for op in ops:
        raw += op if isinstance(op, bytes) else bytes([op])
    for head in (0, 1, 0x22, 0x41, 0x20, 0x80, 0x81):
        (relay / f"{name}-{head}").write_bytes(bytes([head]) + bytes(raw))
sealed = here / "corpus" / "sealed_framing"
sealed.mkdir(parents=True, exist_ok=True)
(sealed / "one").write_bytes(bytes([0, 10]) + b"x" * 30 + bytes([7]))
(sealed / "three").write_bytes(bytes([2, 3, 0, 5]) + b"y" * 24 + bytes([1, 2, 3]))
(sealed / "bytewise").write_bytes(bytes([1, 4, 4]) + b"z" * 24 + bytes([0]))
