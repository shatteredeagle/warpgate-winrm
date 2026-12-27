# Fuzzing `warpgate-winrm-soap`

Fuzz targets for parse_envelope + classify, split_documents, parse_envelope_chunks, clamp_max_envelope_size, parse_operation_timeout, decode_powershell_command. This is a package of its own (empty `[workspace]` table), not a member
of the Warpgate workspace, so `cargo check --workspace` does not see it. Requires the repo
nightly and `cargo install cargo-fuzz`.

## Targets

- `envelope`: `[mode] xml`: mode picks default, tight or generous `Limits` and the chunk sizes; `parse_envelope`, `classify`, `split_documents` (pieces are contiguous and bounded), `parse_operation_timeout`, `is_keepalive_message` (a document it accepts is at most 1,024 bytes, parses, classifies as the Keepalive action with an empty body, is accepted however it is cut, and is refused with one byte added or removed), and `parse_envelope_chunks` (with and without a sink) must equal `parse_envelope` however the input is cut.
- `clamp`: `[limit: u32 le] xml`; `clamp_max_envelope_size` keeps every other fact of a request and leaves a number at most the limit.
- `powershell`: NUL-separated command line and arguments of a WinRS command; `decode_powershell_command` with several caps.

## Run

```sh
cd warpgate-winrm-soap/fuzz
cp ../../Cargo.lock .   # same dependency versions as the workspace (gitignored)
python3 -I seed.py                      # seed corpus/ from the fixtures
export CARGO_TARGET_DIR=/path/outside/the/repo/target
cargo fuzz run envelope -- -max_total_time=900 -rss_limit_mb=2048 -timeout=10 -max_len=65536
```

`cargo fuzz list` shows all targets. Crashes land in `artifacts/<target>/`: minimise with
`cargo fuzz tmin <target> <file>`, then add a regression test and keep the input under
`tests/fixtures/fuzz-regressions/`. `corpus/`, `artifacts/` and `Cargo.lock` are not committed.

To smoke-test a package, run each target from `cargo fuzz list` for a short time, e.g. `cargo fuzz run <target> -- -max_total_time=30`.
