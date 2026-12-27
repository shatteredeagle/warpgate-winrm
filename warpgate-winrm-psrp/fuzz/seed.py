#!/usr/bin/env python3
"""Seeds corpus/ from the JSON-lines traffic fixtures (run with `python3 -I seed.py`)."""
import base64, json, pathlib

here = pathlib.Path(__file__).resolve().parent
fixtures = here.parent / "tests" / "fixtures"
dirs = {n: here / "corpus" / n for n in ("session", "fragment", "clixml", "xpress")}
for d in dirs.values():
    d.mkdir(parents=True, exist_ok=True)
n = 0
for f in sorted(fixtures.glob("*.jsonl")):
    for i, line in enumerate(f.read_text().splitlines()):
        if not line.strip():
            continue
        v = json.loads(line)
        raw = base64.b64decode(v["b64"])[:200_000]
        name = f"{f.stem}.{i}"
        flags = (8 if v["kind"] == "plain" else 0)
        (dirs["session"] / name).write_bytes(bytes([flags, 2, 64]) + raw)
        (dirs["fragment"] / name).write_bytes(bytes([255, 0]) + raw)
        (dirs["fragment"] / (name + ".small")).write_bytes(bytes([7, 0]) + raw)
        (dirs["xpress"] / name).write_bytes(bytes([255]) + raw)
        for marker in (b"\xef\xbb\xbf<", b"<Obj"):
            at = raw.find(marker)
            if at >= 0:
                (dirs["clixml"] / name).write_bytes(bytes([0]) + raw[at:])
                break
        n += 1
print(n, "payloads")
