Base: picky-krb 0.13.3 (crates.io, sha256 4ecfbcdb82e815ca88758119a2fca5b5ff651e5dd3885eef35c88dcf713435c7)

## No panic on malformed `ApplicationTag0` content

`ApplicationTag0::<T>::deserialize` (`src/gss_api.rs`) ended with
`T::deserialize(&mut deserializer).unwrap()`. Any malformed GSS/SPNEGO token from the
peer (for example a raw Kerberos token in `Authorization: Negotiate`, 50 random bytes,
or `60 03 06 01 05`) therefore panicked before authentication. The fork returns the
error through serde instead (`map_err(<D::Error as de::Error>::custom)?`). See
`warpgate.patch`. Worth sending upstream to Devolutions/picky-rs; drop the fork once a
release carries it.

## Why the picky / sspi / winscard forks are gone

sspi 0.24.0, picky 7.0.0-rc.31 and winscard 0.5 depend on the stable `rsa` 0.10, so the
old `rsa`/`pkcs1` pin relaxation (formerly vendor/picky, vendor/sspi, vendor/winscard) is no
longer needed and the crates.io releases are used. `vendor/ironrdp-connector` only has
its `picky`/`picky-asn1-x509`/`sspi` requirements bumped (rc.31 / 0.16 / 0.24).
