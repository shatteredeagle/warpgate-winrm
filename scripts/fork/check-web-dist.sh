#!/usr/bin/env bash
# Check that the web bundle in warpgate-web/dist (embedded in the binary) was built
# from the checked-in admin API schema. A copied or old dist makes the admin UI fail
# with "No variant of <Union> exists with 'kind=...'" against a current server
# (v0.32.0-winrm.2 shipped a dist from before WinRmTargetAuth had its kinds).
# Run it before every hand-made release build; `just npm run build` rebuilds the dist.
set -euo pipefail
cd "$(dirname "$0")/../.."
exec python3 -I - warpgate-web/src/admin/lib/openapi-schema.json warpgate-web/dist <<'PY'
import glob, json, re, sys

schema_path, dist = sys.argv[1], sys.argv[2]
schemas = json.load(open(schema_path))["components"]["schemas"]
bundle = "".join(open(f, encoding="utf-8").read() for f in glob.glob(f"{dist}/assets/*.js"))
if not bundle:
    sys.exit(f"{dist}/assets has no JavaScript: build the web app first (just npm run build)")
bad = 0
for name, schema in sorted(schemas.items()):
    mapping = schema.get("discriminator", {}).get("mapping")
    if not mapping:
        continue
    # typescript-fetch: switch (x.kind) { case `Kind`: ...; default: throw Error(`No variant of Name ...
    # (the minifier keeps the quoted strings); every generated converter of a union lists all kinds
    wanted = set(mapping)
    for m in re.finditer(r"No variant of " + re.escape(name) + r"\b", bundle):
        window = bundle[max(0, m.start() - 200 * (len(wanted) + 1)) : m.start()]
        cut = window.rfind("switch(")
        if cut < 0:
            # a union with a single kind is minified to `function f(e,t){...if(e.kind===`Kind`)...}`
            cut = max(window.rfind("function "), 0)
        window = window[cut:]
        have = set(re.findall(r"(?:case[ ]?|kind===)[`'\"](\w+)[`'\"]", window))
        if have != wanted:
            bad += 1
            print(f"{name}: bundle knows {sorted(have)}, schema has {sorted(wanted)}")
            break
if bad:
    sys.exit("the web dist is stale: rebuild it (just openapi && just npm run build)")
print("web dist matches the admin schema")
PY
