#!/usr/bin/env bash
# Checks the vendored crates under vendor/.
#
#   scripts/fork/check-vendor.sh [--rederive] [--advisories] [--all] [-h|--help]
#
# Without options only static checks run (no network): every vendor/<crate> has a PATCHES.md whose
# first line names its base; a crate with a `Base:` line has warpgate.patch (and its second patch
# file where PATCHES-sspi024.md exists); no patch or notes file carries a home directory path; every
# [patch.crates-io] path in the root Cargo.toml exists.
#   --rederive    also run vendor-rederive.sh check: downloads each pristine .crate from
#                 static.crates.io and proves pristine + patches == vendored tree (network)
#   --advisories  also run vendor-advisories.sh: cargo-deny against the upstream releases the
#                 vendored crates came from (network, needs cargo-deny)
#   --all         both
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
rederive=0 advisories=0
for a in "$@"; do
    case $a in
        -h|--help) usage; exit 0 ;;
        --rederive) rederive=1 ;;
        --advisories) advisories=1 ;;
        --all) rederive=1 advisories=1 ;;
        *) echo "unknown option: $a" >&2; usage >&2; exit 2 ;;
    esac
done
root=$(git rev-parse --show-toplevel)
cd "$root"
fail=0
err() { echo "FAIL: $*" >&2; fail=1; }

n=0 based=0
for dir in vendor/*/; do
    crate=$(basename "$dir"); n=$((n + 1))
    notes=$dir/PATCHES.md
    [ -f "$notes" ] || { err "$crate: no PATCHES.md"; continue; }
    first=$(head -1 "$notes")
    if [[ $first =~ ^Base:\  ]]; then
        based=$((based + 1))
        [[ $first =~ ^Base:\ [^\ ]+\ [^\ ]+\ \(crates.io,\ sha256\ [0-9a-f]{64}\)$ ]] || err "$crate: malformed Base line"
        [ -f "$dir/warpgate.patch" ] || err "$crate: Base line but no warpgate.patch"
    elif [[ $first =~ ^Base:|^Fork\ of\ |^Snapshot\ of\  ]]; then :
    else
        # ironrdp-connector keeps upstream Warpgate's PATCHES.md and a second notes file for ours
        [ -f "$dir/PATCHES-sspi024.md" ] || err "$crate: PATCHES.md first line is neither Base:, Fork of nor Snapshot of"
    fi
    if [ -f "$dir/PATCHES-sspi024.md" ]; then
        head -1 "$dir/PATCHES-sspi024.md" | grep -q '^Base: ' || err "$crate: PATCHES-sspi024.md has no Base line"
        [ -f "$dir/fork-sspi024.patch" ] || err "$crate: PATCHES-sspi024.md but no fork-sspi024.patch"
        based=$((based + 1))
    fi
    for f in "$dir"/PATCHES*.md "$dir"/*.patch; do
        [ -f "$f" ] || continue
        if grep -n -E '/home/[a-z]|/Users/[a-z]' "$f" >/dev/null; then err "${f}: contains a home directory path"; fi
    done
done
# [patch.crates-io] paths exist
while read -r p; do
    [ -e "$p" ] || err "[patch.crates-io] path $p does not exist"
done < <(awk '/^\[patch\.crates-io\]/{s=1;next} /^\[/{s=0} s' Cargo.toml | grep -oE 'path *= *"[^"]+"' | sed -E 's/.*"([^"]+)"/\1/')
echo "vendor: $n crates, $based with a pinned crates.io base"

[ $rederive -eq 1 ] && { scripts/fork/vendor-rederive.sh check || fail=1; }
[ $advisories -eq 1 ] && { scripts/fork/vendor-advisories.sh || fail=1; }
[ $fail -eq 0 ] && echo "check-vendor: ok"
exit $fail
