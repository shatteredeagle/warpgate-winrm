#!/usr/bin/env bash
# Fork migration guard. Run in CI and after every upstream merge:
#   scripts/fork/check-migrations.sh [UPSTREAM_REF]      (default: upstream/main)
#
# 1. every m<NNNNN>_<name>.rs file is declared (`mod`) and registered
#    (`Box::new(...)`) in warpgate-db-migrations/src/lib.rs, and vice versa;
# 2. fork-only migrations (not in UPSTREAM_REF) are registered last, in order,
#    and numbered above upstream's highest, so a fresh database applies them in
#    the order an old one did (upstream itself has legacy out-of-order and
#    duplicate numbers below m00040, those are left alone);
# 3. full names are unique;
# 4. no fork-only migration shares a number with an upstream one (the collision
#    that an upstream merge creates silently: different names, same number);
#    Released ones are exempt from 2 and 4 (they are pinned, see 5).
# 5. every name in docs/fork/released-migrations.txt (migrations that shipped in
#    a fork release, so they sit in somebody's seaql_migrations table) still
#    exists unchanged. Never rename those, see docs/fork/REBASE.md.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
UP=${1:-upstream/main}
DIR=warpgate-db-migrations/src
LIB=$DIR/lib.rs
RELEASED=docs/fork/released-migrations.txt
fail=0
err() { echo "FAIL: $*" >&2; fail=1; }

files=$(cd "$DIR" && ls | sed -n 's/^\(m[0-9]\{5\}_.*\)\.rs$/\1/p' | sort)
mods=$(sed -n 's/^mod \(m[0-9]\{5\}_[A-Za-z0-9_]*\);.*/\1/p' "$LIB" | sort)
reg=$(sed -n 's/^ *Box::new(\(m[0-9]\{5\}_[A-Za-z0-9_]*\)::Migration),.*/\1/p' "$LIB")

[[ $files == "$mods" ]] || err "files and 'mod' lines differ: $(diff <(echo "$files") <(echo "$mods") | tr '\n' ' ')"
[[ $files == "$(echo "$reg" | sort)" ]] || err "files and Migrator::migrations() entries differ: $(diff <(echo "$files") <(echo "$reg" | sort) | tr '\n' ' ')"
[[ -z $(echo "$reg" | sort | uniq -d) ]] || err "a migration is registered twice: $(echo "$reg" | sort | uniq -d | tr '\n' ' ')"

if git rev-parse --verify -q "$UP" >/dev/null; then
    up_files=$(git ls-tree --name-only "$UP" "$DIR/" | sed -n "s#^$DIR/\(m[0-9]\{5\}_.*\)\.rs\$#\1#p" | sort)
    fork_only=$(comm -23 <(echo "$files") <(echo "$up_files"))
    # Released ones are pinned by name and exempt from the position checks
    # (they cannot be renamed); review by hand that upstream's new migration
    # does not depend on them.
    if [[ -f $RELEASED ]]; then
        fork_only=$(comm -23 <(echo "$fork_only") <(grep -v '^#' "$RELEASED" | sort))
    fi
    up_max=$(echo "$up_files" | tail -1 | cut -c2-6)
    seen_fork=
    while read -r name; do
        if echo "$fork_only" | grep -qx "$name"; then
            seen_fork=1
            (( 10#${name:1:5} > 10#$up_max )) || err "fork migration $name is not numbered above upstream's last (m$up_max): renumber it (docs/fork/REBASE.md, 'Migration numbers')"
        elif [[ -n $seen_fork ]]; then
            err "upstream migration $name is registered after a fork migration: keep fork migrations last in Migrator::migrations()"
        fi
    done <<<"$reg"
    for name in $fork_only; do
        clash=$(echo "$up_files" | grep "^${name:0:6}" || true)
        [[ -z $clash ]] || err "fork migration $name has the number of upstream's $clash"
    done
    echo "fork-only migrations vs $UP: $(echo $fork_only)"
else
    echo "WARN: $UP not found, skipped the upstream checks (git fetch upstream)" >&2
fi

if [[ -f $RELEASED ]]; then
    while read -r name; do
        [[ -z $name || $name == \#* ]] && continue
        echo "$files" | grep -qx "$name" || err "released migration $name is gone or was renamed"
    done <"$RELEASED"
fi

(( fail == 0 )) && echo "migrations OK: $(echo "$files" | wc -l) files"
exit $fail
