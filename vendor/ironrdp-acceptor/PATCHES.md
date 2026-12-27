Base: ironrdp-acceptor 0.12.0 (crates.io, sha256 a7c8b98cc598454ed194c9ad46892ec66d1cf084f7bf35d563de3dadb5e682ae)

## Port to `sspi` 0.24

The published 0.12.0 targets `sspi` 0.23. Against 0.24 it needs two source changes:
`AuthIdentity::password` is a `SecretString` (read with `expose_secret()`, new direct
`secrecy` 0.10 dependency), and `NegotiateConfig` is `#[non_exhaustive]` (built with
`NegotiateConfig::new`). `warpgate.patch` reproduces the change.

Drop the fork once an `ironrdp-acceptor` release targets `sspi` 0.24. Re-apply the
`warnings = { level = "allow", priority = 1 }` lint tweak by hand if you add it.
