#!/usr/bin/env bash
# One-time setup of a clone for carrying the fork across upstream releases.
# Sets repository-local git config only (nothing is committed, nothing is fetched or pushed):
#   rerere.enabled / rerere.autoupdate   remember and re-apply conflict resolutions
#   merge.conflictstyle zdiff3           conflict hunks with the common ancestor
#   rebase.updateRefs, rebase.autosquash fixups and stacked branches follow a rebase
#   pull.ff only                         never create a merge commit by pulling
# the `regen` merge driver for generated schemas (keeps the side being rebased onto; the file is then
# regenerated, never text-merged) wired to those files in .git/info/attributes (not committed), and
# the `upstream` remote (read-only: push URL is `no_push`) when it does not exist yet.
#
# Usage: scripts/fork/enable-rerere.sh [--check] [--no-remote] [--no-driver] [-h|--help]
#   --check       only report the current values, change nothing (exit 1 if any differ)
#   --no-remote   do not touch remotes
#   --no-driver   do not set up the regen merge driver
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
check=0 remote=1 driver=1
for a in "$@"; do
    case $a in
        -h|--help) usage; exit 0 ;;
        --check) check=1 ;;
        --no-remote) remote=0 ;;
        --no-driver) driver=0 ;;
        *) echo "unknown option: $a" >&2; usage >&2; exit 2 ;;
    esac
done
cd "$(git rev-parse --show-toplevel)"

want=(rerere.enabled=true rerere.autoupdate=true merge.conflictstyle=zdiff3
      rebase.updateRefs=true rebase.autosquash=true pull.ff=only)
bad=0
for kv in "${want[@]}"; do
    k=${kv%%=*} v=${kv#*=}
    cur=$(git config --local --get "$k" || true)
    if [ "$cur" = "$v" ]; then
        echo "ok    $k = $v"
    elif [ $check -eq 1 ]; then
        echo "DIFF  $k = ${cur:-<unset>} (want $v)"; bad=1
    else
        git config --local "$k" "$v"
        echo "set   $k = $v"
    fi
done

if [ $driver -eq 1 ]; then
    attrs=$(git rev-parse --git-path info/attributes)
    # Cargo.lock is not here: it cannot be regenerated per commit without cargo, resolve it with `cargo metadata`
    patterns=('config-schema.json merge=regen' 'gitops-schema.json merge=regen' '*openapi-schema.json merge=regen')
    cur=$(git config --local --get merge.regen.driver || true)
    if [ "$cur" = true ]; then echo "ok    merge.regen.driver = true"
    elif [ $check -eq 1 ]; then echo "DIFF  merge.regen.driver = ${cur:-<unset>}"; bad=1
    else git config --local merge.regen.driver true; git config --local merge.regen.name 'generated file: keep the base side, regenerate afterwards'; echo "set   merge.regen.driver = true"; fi
    for line in "${patterns[@]}"; do
        if grep -qxF "$line" "$attrs" 2>/dev/null; then echo "ok    attributes: $line"
        elif [ $check -eq 1 ]; then echo "DIFF  attributes missing: $line"; bad=1
        else mkdir -p "$(dirname "$attrs")"; echo "$line" >>"$attrs"; echo "set   attributes: $line"; fi
    done
fi

if [ $remote -eq 1 ]; then
    if ! git remote get-url upstream >/dev/null 2>&1; then
        if [ $check -eq 1 ]; then echo "DIFF  remote upstream missing"; bad=1
        else
            git remote add upstream https://github.com/warp-tech/warpgate
            echo "set   remote upstream"
        fi
    fi
    if git remote get-url upstream >/dev/null 2>&1; then
        push=$(git remote get-url --push upstream)
        if [ "$push" = no_push ]; then echo "ok    upstream push URL = no_push"
        elif [ $check -eq 1 ]; then echo "DIFF  upstream push URL = $push (want no_push)"; bad=1
        else git remote set-url --push upstream no_push; echo "set   upstream push URL = no_push"; fi
    fi
    # origin is GitHub's read-only upstream clone in this repository: say so when it can push
    if git remote get-url origin >/dev/null 2>&1; then
        echo "note  origin -> $(git remote get-url --push origin) (never push here; the fork is the 'fork' remote)"
    fi
fi
exit $bad
