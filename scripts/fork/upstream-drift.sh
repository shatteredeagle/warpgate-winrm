#!/usr/bin/env bash
# How far upstream has moved away from the files the fork touches. Read-only: no ref, index or
# work tree changes (the trial merge writes only unreferenced objects, switch it off with --no-trial).
#
#   scripts/fork/upstream-drift.sh [options] [UPSTREAM_REF]
#
# UPSTREAM_REF is the upstream release tag or branch to move to (default: upstream/main).
# The common base is the merge-base of the fork head and UPSTREAM_REF, or --base.
#
# Prints: commits on both sides; how many files the fork adds, modifies and deletes against the base
# and how many files upstream changed; the files both sides changed (conflict candidates) with the
# churn of each side, worst first; the files a trial merge reports as conflicting; new upstream
# migrations; vendor trees, manifests, workflows and generated files upstream touched.
#
# Options:
#   --fork REV      the fork head (default: HEAD)
#   --base REV      common base (default: merge-base of --fork and UPSTREAM_REF)
#   --fetch         `git fetch --tags upstream` first (the only network access; upstream must be a remote)
#   --top N         show N shared files (default 30; 0 = all)
#   --no-trial      skip the `git merge-tree` trial merge
#   -h, --help
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
fork=HEAD base='' fetch=0 top=30 trial=1 up=upstream/main
while [ $# -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --fork) fork=$2; shift ;;
        --base) base=$2; shift ;;
        --fetch) fetch=1 ;;
        --top) top=$2; shift ;;
        --no-trial) trial=0 ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) up=$1 ;;
    esac
    shift
done
cd "$(git rev-parse --show-toplevel)"
if [ $fetch -eq 1 ]; then
    git remote get-url upstream >/dev/null 2>&1 || { echo "no remote 'upstream' (scripts/fork/enable-rerere.sh adds it)" >&2; exit 2; }
    git fetch --tags upstream
fi
git rev-parse --verify -q "$up^{commit}" >/dev/null || { echo "unknown revision: $up (try --fetch)" >&2; exit 2; }
git rev-parse --verify -q "$fork^{commit}" >/dev/null || { echo "unknown revision: $fork" >&2; exit 2; }
[ -n "$base" ] || base=$(git merge-base "$fork" "$up")
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

git diff --name-status --no-renames "$base" "$fork" >"$work/fork.status"
git diff --name-only --no-renames "$base" "$up" | sort >"$work/up.files"
awk '$1=="A"{print $2}' "$work/fork.status" | sort >"$work/fork.added"
awk '$1=="M"{print $2}' "$work/fork.status" | sort >"$work/fork.modified"
awk '$1=="D"{print $2}' "$work/fork.status" | sort >"$work/fork.deleted"
cat "$work/fork.modified" "$work/fork.deleted" | sort >"$work/fork.existing"   # files that exist upstream and that we changed
comm -12 "$work/fork.existing" "$work/up.files" >"$work/shared"
# a file the fork adds and upstream also added is a conflict too
comm -12 "$work/fork.added" "$work/up.files" >"$work/both-added"

c() { wc -l <"$1" | tr -d ' '; }
echo "fork     $(git rev-parse --short "$fork")   upstream $(git rev-parse --short "$up") ($up)   base $(git rev-parse --short "$base")"
echo "commits  fork ahead of base: $(git rev-list --count "$base..$fork")   upstream ahead of base: $(git rev-list --count "$base..$up")"
echo "fork     files vs base: $(c "$work/fork.added") added, $(c "$work/fork.modified") modified, $(c "$work/fork.deleted") deleted"
echo "upstream files changed since base: $(c "$work/up.files")"
echo "shared   files both sides changed: $(c "$work/shared") ($(c "$work/both-added") added on both sides)"

# churn per shared file: lines changed by each side
git diff --numstat --no-renames "$base" "$fork" | awk '{print $3"\t"($1=="-"?0:$1)+($2=="-"?0:$2)}' | sort >"$work/fork.churn"
git diff --numstat --no-renames "$base" "$up"   | awk '{print $3"\t"($1=="-"?0:$1)+($2=="-"?0:$2)}' | sort >"$work/up.churn"
cat "$work/shared" "$work/both-added" | sort -u >"$work/shared.all"
if [ -s "$work/shared.all" ]; then
    join -t $'\t' "$work/shared.all" "$work/up.churn" | join -t $'\t' - "$work/fork.churn" \
        | awk -F'\t' '{printf "%d\t%d\t%d\t%s\n", $2*$3, $2, $3, $1}' | sort -t$'\t' -k1,1nr -k4 >"$work/ranked"
    echo
    echo "Shared files, by upstream churn x fork churn (upstream lines, fork lines):"
    if [ "$top" -eq 0 ]; then cat "$work/ranked"; else head -n "$top" "$work/ranked"; fi | awk -F'\t' '{printf "  %7d %7d  %s\n", $2, $3, $4}'
    [ "$top" -eq 0 ] || [ "$(c "$work/ranked")" -le "$top" ] || echo "  ... $(( $(c "$work/ranked") - top )) more (--top 0 for all)"
fi

if [ $trial -eq 1 ]; then
    echo
    if out=$(git merge-tree --write-tree --name-only --no-messages "$fork" "$up" 2>/dev/null); then
        echo "Trial merge fork + upstream: clean"
    else
        # first line is the tree id, then conflicted paths up to the blank line
        echo "$out" | sed '1d;/^$/,$d' | sort -u >"$work/conflicts"
        echo "Trial merge fork + upstream: $(c "$work/conflicts") conflicting file(s) (a patch-stack rebase conflicts on a subset, once per commit that touches them):"
        sed 's/^/  /' "$work/conflicts"
    fi
fi

echo
echo "Upstream migrations added since base:"
git diff --name-status --no-renames "$base" "$up" -- warpgate-db-migrations/src | awk '$1=="A"{print "  " $2}' | sort
echo "Fork migrations (not in upstream):"
comm -13 <(git ls-tree --name-only "$up" warpgate-db-migrations/src/ | sort) <(git ls-tree --name-only "$fork" warpgate-db-migrations/src/ | sort) | grep -E '/m[0-9]{5}_' | sed 's/^/  /' || true

echo
echo "Areas upstream changed that need a hand check:"
for area in vendor Cargo.toml Cargo.lock deny.toml .github docker helm config-schema.json gitops-schema.json \
            warpgate-web/src/admin/lib/openapi-schema.json warpgate-web/src/gateway/lib/openapi-schema.json bumpver.toml justfile; do
    k=$(grep -c -E "^${area//./\\.}(/|$)" "$work/up.files" || true)
    [ "$k" -eq 0 ] || printf '  %-55s %d file(s)\n' "$area" "$k"
done
echo "Vendor trees upstream touched that the fork also changed:"
{ grep -E '^vendor/' "$work/up.files" || true; } | cut -d/ -f1-2 | sort | uniq -c | while read -r n d; do
    if grep -q "^$d/" "$work/fork.existing" "$work/fork.added" 2>/dev/null; then echo "  $d ($n upstream file(s), fork edits)"; fi
done
true
