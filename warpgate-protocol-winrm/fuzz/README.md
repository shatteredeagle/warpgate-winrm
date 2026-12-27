# Fuzzing `warpgate-protocol-winrm`

Fuzz targets for Basic Authorization header, the audit of an answer held as chunks, `user:target:password` / `user#target` selector, path routing, PowerShell command redaction. This is a package of its own (empty `[workspace]` table), not a member
of the Warpgate workspace, so `cargo check --workspace` does not see it. Requires the repo
nightly and `cargo install cargo-fuzz`.

## Targets

- `auth`: `[mode] bytes`: `parse_basic` on the bytes as a header, on `Basic base64(bytes)`, `interpret` with and without a path target, `parse_route`.
- `answer`: `[split, status] body`: an answer to a PowerShell `Receive`, audited whole and in pieces of `split + 1` bytes, twice (the second time as a repeat): the pieces make no difference to the effects, the metadata, the terminal text or whether the answer is refused.
- `relay`: arbitrary item sequences from the target through the relay, with a failing audit, recording and state; one audit per answer, nothing released before it, permits and slots conserved.
- `sealed_framing`: a body of several sealed messages cut into arbitrary pieces gives the same messages as the body read whole.
- `redact`: `redact` and `present` on the bytes and on 32 copies of them, with a relative wall-clock check (no catastrophic backtracking, no quadratic blowup; run it with `--sanitizer none`) and a bound on output growth.

This crate exposes the parsers through a `#[doc(hidden)] pub mod fuzzing` (re-exports only). The fuzz build pulls the whole Warpgate dependency tree and takes several minutes the first time.

## Run

```sh
cd warpgate-protocol-winrm/fuzz
cp ../../Cargo.lock .   # same dependency versions as the workspace (gitignored)
python3 -I seed.py                      # seed corpus/ from the fixtures
export CARGO_TARGET_DIR=/path/outside/the/repo/target
cargo fuzz run auth -- -max_total_time=900 -rss_limit_mb=2048 -timeout=10 -max_len=65536
```

`cargo fuzz list` shows all targets. Crashes land in `artifacts/<target>/`: minimise with
`cargo fuzz tmin <target> <file>`, then add a regression test and keep the input under
`tests/fixtures/fuzz-regressions/`. `corpus/`, `artifacts/` and `Cargo.lock` are not committed.

To smoke-test a package, run each target from `cargo fuzz list` for a short time, e.g. `cargo fuzz run <target> -- -max_total_time=30`.
