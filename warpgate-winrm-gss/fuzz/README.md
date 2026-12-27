# Fuzzing `warpgate-winrm-gss`

Fuzz targets for keytab parser, acceptor entry points with garbage tokens, wrap token and header parsers. This is a package of its own (empty `[workspace]` table), not a member
of the Warpgate workspace, so `cargo check --workspace` does not see it. Requires the repo
nightly and `cargo install cargo-fuzz`.

## Targets

- `keytab`: `keytab::parse`, `parse_aes`, `KerberosAcceptor::from_keytab_bytes` and its accessors.
- `accept`: `[scheme, split] token`: `AcceptorContext::accept` over one or two legs (SPNEGO and raw krb5), the Authorization header parser, and the guarantees of an unestablished context. A panic caught inside `accept` is counted and printed, not treated as a crash.
- `pac`: `pac::parse`, `verify_server_signature`, `examine` (AES256 and AES128 keys) and `Sid` parsing on arbitrary bytes; seeded with a PAC laid out like a Windows KDC one (`../tests/fixtures/lab-alice.pac`) and cuts of it.
- `small`: `classify_token`, `WrapHeader::parse`, `SequenceGuard`, `channel_binding_hash`, `tls_server_end_point_data`, the Authorization header round trip.

The `accept` target runs against a synthetic service key. Set `FUZZ_KEYTAB=/path/to/real.keytab` to use a real one (the lab keytab), so that tokens minted against the lab KDC decrypt; `seed.py` takes files of `Negotiate <b64>` lines from `cargo run -p warpgate-winrm-gss --example lab_mint`.

## Run

```sh
cd warpgate-winrm-gss/fuzz
cp ../../Cargo.lock .   # same dependency versions as the workspace (gitignored)
python3 -I seed.py                      # seed corpus/ from the fixtures
export CARGO_TARGET_DIR=/path/outside/the/repo/target
cargo fuzz run keytab -- -max_total_time=900 -rss_limit_mb=2048 -timeout=10 -max_len=65536
```

`cargo fuzz list` shows all targets. Crashes land in `artifacts/<target>/`: minimise with
`cargo fuzz tmin <target> <file>`, then add a regression test and keep the input under
`tests/fixtures/fuzz-regressions/`. `corpus/`, `artifacts/` and `Cargo.lock` are not committed.

To smoke-test a package, run each target from `cargo fuzz list` for a short time, e.g. `cargo fuzz run <target> -- -max_total_time=30`.

The `accept` target counts panics caught inside the acceptor's calls into sspi: the acceptor and the target-leg client wrap those calls in `catch_unwind`, which works only while the release profile keeps `panic = "unwind"`.
