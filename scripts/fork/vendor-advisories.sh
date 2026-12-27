#!/usr/bin/env bash
# cargo-deny and cargo-audit skip packages whose source is a path, so an advisory against a
# vendored crate (vendor/*, [patch.crates-io]) is never reported for the workspace. This checks the
# published releases the vendored crates were forked from instead. Needs network access to fetch the
# advisory database and the crate index.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir "$work/src"
echo 'fn main() {}' >"$work/src/main.rs"
{
    printf '[package]\nname = "vendored-advisories"\nversion = "0.0.0"\nedition = "2021"\n\n[dependencies]\n'
    for notes in "$root"/vendor/*/PATCHES.md; do
        # `Base: <crate> <version> (...)` or `Fork of `<crate>` <version>.`
        sed -nE '1{s/^Base: ([^ ]+) ([^ ]+) .*/\1 \2/p;s/^Fork of `([^`]+)` ([0-9][^ ]*)\.$/\1 \2/p}' "$notes"
    done | sort -u | while read -r name version; do
        printf '%s = "=%s"\n' "$name" "$version"
    done
    printf '\n[workspace]\n'
} >"$work/Cargo.toml"
cp "$root/deny.toml" "$work/deny.toml"
cargo deny --manifest-path "$work/Cargo.toml" check advisories
