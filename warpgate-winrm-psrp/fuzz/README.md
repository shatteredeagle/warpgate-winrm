# Fuzzing `warpgate-winrm-psrp`

Fuzz targets for PSRP decoders: sessions, fragments, messages, CLIXML, Xpress. This is a package of its own (empty `[workspace]` table), not a member
of the Warpgate workspace, so `cargo check --workspace` does not see it. Requires the repo
nightly and `cargo install cargo-fuzz`.

## Targets

- `session`: `[flags, compression, split] payload`: `Session::feed_base64` and `feed_bytes` for both directions.
- `fragment`: `[chunk, tight] bytes`: `FragmentDecoder::push` in chunks, then `decode_body` of every message.
- `clixml`: `[mode] xml`: `clixml::parse`, `decode_escapes`, value rendering, host call and pipeline decoders.
- `seen`: `[capacity] records` of `[object id, type, pipeline, len] text`: server messages sent twice through `Session`; a decoded message must be dropped the second time, whatever the capacity of the ring.
- `xpress`: `[cap] bytes`: `decompress_stream`, `decompress_into`, `looks_like_block_stream`; the output must stay under the cap.

## Run

```sh
cd warpgate-winrm-psrp/fuzz
cp ../../Cargo.lock .   # same dependency versions as the workspace (gitignored)
python3 -I seed.py                      # seed corpus/ from the fixtures
export CARGO_TARGET_DIR=/path/outside/the/repo/target
cargo fuzz run session -- -max_total_time=900 -rss_limit_mb=2048 -timeout=10 -max_len=65536
```

`cargo fuzz list` shows all targets. Crashes land in `artifacts/<target>/`: minimise with
`cargo fuzz tmin <target> <file>`, then add a regression test and keep the input under
`tests/fixtures/fuzz-regressions/`. `corpus/`, `artifacts/` and `Cargo.lock` are not committed.

To smoke-test a package, run each target from `cargo fuzz list` for a short time, e.g. `cargo fuzz run <target> -- -max_total_time=30`.
