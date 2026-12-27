#!/usr/bin/env bash
# Proves, or regenerates, the patch files of the vendored crates that are forks of a crates.io
# release. The pristine release is downloaded from static.crates.io (cargo does not fetch a crate
# that [patch.crates-io] replaces with a path) and checked against the SHA-256 recorded on the
# first line of vendor/<crate>/PATCHES.md (PATCHES-sspi024.md for ironrdp-connector, whose
# PATCHES.md and warpgate.patch belong to upstream Warpgate):
#
#   Base: <crate> <version> (crates.io, sha256 <64 hex digits>)
#
#   scripts/fork/vendor-rederive.sh check [crate...]   patches applied to the release == vendored tree
#   scripts/fork/vendor-rederive.sh write [crate...]   regenerate warpgate.patch (and fork-sspi024.patch)
#
# Without arguments every vendored crate with such a line is handled.
set -euo pipefail

root=$(git rev-parse --show-toplevel)
mode=${1:-check}
shift || true
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

excludes=(-x warpgate.patch -x fork-sspi024.patch -x PATCHES.md -x PATCHES-sspi024.md
          -x .cargo_vcs_info.json -x .cargo-ok -x Cargo.lock -x Cargo.toml.orig)

# ironrdp-connector's published Cargo.toml plus the lint tweak that its PATCHES.md describes
# (kept out of warpgate.patch, which is source only)
lint_tweak() {
    sed -i 's/^\[lints.rust\]$/&\nwarnings = { level = "allow", priority = 1 }/' "$1/Cargo.toml"
}

strip_stamps() { sed -E 's/^(---|\+\+\+) ([^[:space:]]+)[[:space:]].*$/\1 \2/'; }

crates=("$@")
if [ ${#crates[@]} -eq 0 ]; then
    for f in "$root"/vendor/*/PATCHES.md "$root"/vendor/*/PATCHES-sspi024.md; do
        [ -f "$f" ] && head -1 "$f" | grep -q '^Base: ' && crates+=("$(basename "$(dirname "$f")")")
    done
fi

status=0
for crate in "${crates[@]}"; do
    dir=$root/vendor/$crate
    notes=$dir/PATCHES.md
    [ -f "$dir/PATCHES-sspi024.md" ] && notes=$dir/PATCHES-sspi024.md
    line=$(head -1 "$notes")
    [[ $line =~ ^Base:\ ([^ ]+)\ ([^ ]+)\ \(crates.io,\ sha256\ ([0-9a-f]{64})\)$ ]] || { echo "$crate: no Base line in ${notes#"$root"/}" >&2; exit 1; }
    version=${BASH_REMATCH[2]}
    sha=${BASH_REMATCH[3]}
    crate_file=$work/$crate-$version.crate
    curl -fsSL -o "$crate_file" "https://static.crates.io/crates/$crate/$crate-$version.crate"
    echo "$sha  $crate_file" | sha256sum -c --quiet - || { echo "$crate: SHA-256 of $crate-$version differs from PATCHES.md" >&2; exit 1; }
    rm -rf "$work/a" "$work/b" && mkdir "$work/a" "$work/b"
    tar xzf "$crate_file" -C "$work/a" --strip-components=1
    (cd "$work/a" && rm -f Cargo.lock Cargo.toml.orig .cargo_vcs_info.json .cargo-ok)
    cp -r "$work/a/." "$work/b/"

    patches=("$dir/warpgate.patch")
    [ -f "$dir/fork-sspi024.patch" ] && patches+=("$dir/fork-sspi024.patch")

    if [ "$mode" = write ]; then
        # what the vendored crate holds, without the files that describe the fork
        rm -rf "$work/cur" && cp -r "$dir" "$work/cur"
        (cd "$work/cur" && rm -rf warpgate.patch fork-sspi024.patch PATCHES.md PATCHES-sspi024.md .cargo_vcs_info.json .cargo-ok Cargo.lock Cargo.toml.orig)
        out=$dir/warpgate.patch
        if [ "$crate" = ironrdp-connector ]; then
            # upstream Warpgate's patch stays as it is; our port goes in its own file
            patch -s -p1 -d "$work/b" <"$dir/warpgate.patch"
            lint_tweak "$work/b"
            rm -rf "$work/a" && mv "$work/b" "$work/a"
            out=$dir/fork-sspi024.patch
        fi
        rm -rf "$work/new" && mv "$work/cur" "$work/new"
        (cd "$work" && diff -ruN a new | strip_stamps | sed -E 's#^(diff -ruN a/[^ ]*) new/#\1 b/#; s#^--- a/#--- a/#; s#^\+\+\+ new/#+++ b/#') >"$out" || true
        echo "$crate: wrote ${out#"$root"/}"
        continue
    fi

    for p in "${patches[@]}"; do patch -s -p1 -d "$work/b" <"$p"; done
    [ "$crate" = ironrdp-connector ] && lint_tweak "$work/b"
    if diff -r "${excludes[@]}" "$work/b" "$dir" >"$work/diff.txt"; then
        echo "$crate: ok ($version)"
    else
        echo "$crate: vendored tree differs from $crate-$version plus its patches" >&2
        head -40 "$work/diff.txt" >&2
        status=1
    fi
done
exit $status
