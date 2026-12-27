# Fuzzing `warpgate-winrm-seal`

Fuzz targets for multipart/encrypted body and Content-Type parsing, unseal with the mock context. This is a package of its own (empty `[workspace]` table), not a member
of the Warpgate workspace, so `cargo check --workspace` does not see it. Requires the repo
nightly and `cargo install cargo-fuzz`.

## Targets

- `parse_body`: `[protocol, boundary length] boundary body`: `parse_body` under default and tight limits, then `unseal_body` with `MockSealContext`.
- `content_type`: Content-Type header value: `EncryptedContentType::parse`, `is_encrypted_content_type`, `unseal_body`.

## Run

```sh
cd warpgate-winrm-seal/fuzz
cp ../../Cargo.lock .   # same dependency versions as the workspace (gitignored)
python3 -I seed.py                      # seed corpus/ from the fixtures
export CARGO_TARGET_DIR=/path/outside/the/repo/target
cargo fuzz run parse_body -- -max_total_time=900 -rss_limit_mb=2048 -timeout=10 -max_len=65536
```

`cargo fuzz list` shows all targets. Crashes land in `artifacts/<target>/`: minimise with
`cargo fuzz tmin <target> <file>`, then add a regression test and keep the input under
`tests/fixtures/fuzz-regressions/`. `corpus/`, `artifacts/` and `Cargo.lock` are not committed.

To smoke-test a package, run each target from `cargo fuzz list` for a short time, e.g. `cargo fuzz run <target> -- -max_total_time=30`.
