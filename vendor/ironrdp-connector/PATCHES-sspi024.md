Base: ironrdp-connector 0.12.0 (crates.io, sha256 0c7dc2114dd834136536b8381219fd192ceeda66039b9c7f391a468e3d046271)

## Port to `sspi` 0.24

Kept apart from `PATCHES.md` and `warpgate.patch`, which describe the credential-less CredSSP
change and are replaced whenever upstream Warpgate re-vendors this crate.
`fork-sspi024.patch` applies on top of the published 0.12.0 with `warpgate.patch` and the lint
tweak of `PATCHES.md` already in place.

Besides the credential-less CredSSP knob, `src/credssp.rs` is ported to `sspi` 0.24 and
`picky` 7.0.0-rc.31 / `picky-asn1-x509` 0.16 (`Cargo.toml` requirements bumped): `KerberosConfig`
is `#[non_exhaustive]` and built with `sspi::KerberosConfig::new(KdcResolution::KdcUrl(..), ..)`,
`NegotiateConfig::new(..)` replaces the struct literal, `SmartCardIdentity` gains `ca_cert`
(`None`), and the emulated card PIN is a `SecretSlice<u8>` (`.into()`).

Drop this patch once an `ironrdp-connector` release targets `sspi` 0.24.
