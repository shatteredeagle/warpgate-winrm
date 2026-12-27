#!/usr/bin/env python3
"""Seeds corpus/ from tests/fixtures (run with `python3 -I seed.py`)."""
import base64, pathlib

here = pathlib.Path(__file__).resolve().parent
fixtures = here.parent / "tests" / "fixtures"
env = here / "corpus" / "envelope"
ps = here / "corpus" / "powershell"
clamp = here / "corpus" / "clamp"
clamp.mkdir(parents=True, exist_ok=True)
env.mkdir(parents=True, exist_ok=True)
ps.mkdir(parents=True, exist_ok=True)
for f in sorted(fixtures.glob("*.xml")):
    data = f.read_bytes()
    for mode in (0, 1, 2, 7, 14):
        (env / f"{f.stem}.{mode}").write_bytes(bytes([mode]) + data)
    for limit in (1000, 153600):
        (clamp / f"{f.stem}.{limit}").write_bytes(limit.to_bytes(4, "little") + data)
script = base64.b64encode("Get-Process | Out-String".encode("utf-16-le")).decode()
for i, text in enumerate([
    f"powershell -NoProfile -EncodedCommand {script}",
    f"cmd /c powershell.exe -enc {script}",
    f"C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe -e {script}",
    f'"pwsh" -ec "{script}"',
]):
    (ps / f"cmd{i}").write_bytes(text.encode())
(ps / "args").write_bytes(b"powershell\0-NoProfile\0-EncodedCommand\0" + script.encode())
