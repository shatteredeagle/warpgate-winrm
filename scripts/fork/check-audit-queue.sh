#!/usr/bin/env bash
# Check that nothing uses upstream's audit-log writer. The fork's fail-closed audit queue lives
# in warpgate-core/src/logging/audit_queue.rs; logging/database.rs is upstream's file with a
# one-line hook (the tracing layer pushes to audit_queue::push_entry). Upstream's own
# install_database_logger / flush_database_logger are still in database.rs but would bypass the
# queue (no bound, no retry, no drain on shutdown), so only the fork's re-exports of the same
# names (warpgate_core::logging::install_database_logger) may be called.
# Run it after every rebase onto upstream. CI: .github/workflows/winrm-ci.yml.
set -euo pipefail
cd "$(dirname "$0")/.."/..
exec python3 -I - <<'PY'
import pathlib, re, sys

HOOK_FILE = pathlib.Path("warpgate-core/src/logging/database.rs")
ALLOWED = {HOOK_FILE, pathlib.Path("warpgate-core/src/logging/audit_queue.rs")}
# `database::install_database_logger`, also inside a use list (`database::{Foo, flush_database_logger}`)
bad = re.compile(r"\bdatabase::\s*(?:\{[^}]*?)?\b(?:install|flush)_database_logger\b", re.S)

problems = []
for path in sorted(pathlib.Path(".").rglob("*.rs")):
    if any(part in ("target", "node_modules", ".git") or part.startswith("target-") for part in path.parts):
        continue
    if path in ALLOWED:
        continue
    text = path.read_text(encoding="utf-8", errors="replace")
    for m in bad.finditer(text):
        line = text.count("\n", 0, m.start()) + 1
        problems.append(f"{path}:{line}: uses upstream's {re.search(r'(?:install|flush)_database_logger', m.group(0)).group(0)} (use the fork's warpgate_core::logging one)")

hook = HOOK_FILE.read_text(encoding="utf-8")
if len(re.findall(r"\baudit_queue::push_entry\(", hook)) != 1:
    problems.append(f"{HOOK_FILE}: expected exactly one audit_queue::push_entry(..) hook (lost in a rebase?)")

if problems:
    print("\n".join(problems))
    sys.exit("the audit queue guard failed: see docs/fork/REBASE.md")
print("nothing calls upstream's audit logger; database.rs has its hook")
PY
