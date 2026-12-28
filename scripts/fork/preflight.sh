#!/usr/bin/env bash
# Pre-flight before moving the fork or pushing it. Read-only, no network.
#
#   scripts/fork/preflight.sh [--push REMOTE...] [-h|--help]
#
# Checks: the tree is clean; `upstream` exists and cannot be pushed to; `origin`, when it points at
# github.com, is treated as read-only; the fork remote (FORK_REMOTE, default `fork`) exists; rerere is on;
# remote.pushDefault and the pushRemote of the current branch (when set) name the fork remote.
#
# With --push REMOTE (repeatable) it exits 1 unless REMOTE is the fork remote (`$FORK_REMOTE`, default `fork`), so a push
# command can be guarded:   scripts/fork/preflight.sh --push fork && git push fork <ref>
# Anything else (origin, upstream, a URL, a GitHub remote under another name) is refused.
set -euo pipefail
fork=${FORK_REMOTE:-fork}

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
targets=()
while [ $# -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --push) targets+=("$2"); shift ;;
        *) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
    esac
    shift
done
cd "$(git rev-parse --show-toplevel)"
fail=0
err() { echo "REFUSE: $*" >&2; fail=1; }
ok() { echo "ok      $*"; }
is_github() { [[ $1 == *github.com* ]]; }

for t in "${targets[@]}"; do
    if [ "$t" != "$fork" ]; then err "push target '$t': only the remote '$fork' may be pushed to"; continue; fi
done

if [ -n "$(git status --porcelain)" ]; then err "work tree is not clean"; else ok "work tree clean"; fi

if git remote get-url upstream >/dev/null 2>&1; then
    p=$(git remote get-url --push upstream)
    if [ "$p" = no_push ]; then ok "upstream is fetch-only"; else err "upstream push URL is $p (run scripts/fork/enable-rerere.sh)"; fi
else
    echo "warn    no remote 'upstream' (scripts/fork/enable-rerere.sh adds it)"
fi
if git remote get-url origin >/dev/null 2>&1; then
    p=$(git remote get-url --push origin)
    if is_github "$p"; then ok "origin is GitHub ($p): never a push target"; else echo "note    origin -> $p"; fi
fi
if f=$(git remote get-url --push "$fork" 2>/dev/null); then
    ok "$fork -> $f"
else
    err "no remote '$fork'"
fi
[ "$(git config --get rerere.enabled || true)" = true ] && ok "rerere enabled" || echo "warn    rerere is off (scripts/fork/enable-rerere.sh)"

pd=$(git config --get remote.pushDefault || true)
if [ -n "$pd" ] && [ "$pd" != "$fork" ]; then err "remote.pushDefault = $pd"; fi
br=$(git symbolic-ref -q --short HEAD || true)
if [ -n "$br" ]; then
    pr=$(git config --get "branch.$br.pushRemote" || true)
    if [ -n "$pr" ] && [ "$pr" != "$fork" ]; then err "branch.$br.pushRemote = $pr"; fi
    mr=$(git config --get "branch.$br.remote" || true)
    if [ -n "$mr" ] && [ "$mr" != "$fork" ] && [ -z "$pr$pd" ]; then
        echo "warn    branch $br tracks '$mr': a bare 'git push' would go there. Always name the remote: git push $fork ..."
    fi
fi
[ $fail -eq 0 ] && echo "preflight: ok"
exit $fail
