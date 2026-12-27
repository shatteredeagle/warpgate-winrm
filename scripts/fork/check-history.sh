#!/usr/bin/env bash
# Checks every commit of a range, one by one. Never changes any ref or the current work tree.
#
#   scripts/fork/check-history.sh [options] [RANGE]
#
# RANGE is a git revision range (default: <merge-base of HEAD and upstream/main>..HEAD).
#
# Per commit, in order:
#   author     author and committer identity must not match --identity-forbid, and every commit
#              must carry a trailer matching --trailer (skipped with --no-trailer)
#   forbidden  `git grep -i -I -E <--forbidden>` over the commit's tree (default: the regex in
#              $FORK_FORBIDDEN_RE or in the untracked file .fork-forbidden-re; with neither, nothing is
#              checked). Skipped from --fork-from on: the fork layer is where the fork may name itself
#   build      `cargo check --workspace --locked --all-targets` (or --cargo-cmd) in a scratch
#              work tree checked out at that commit (skipped with --no-build)
#
# Options:
#   --fork-from REV      first commit of the fork layer; that commit and every later one in RANGE skip the
#                        forbidden-string check (default: none, every commit is checked)
#   --forbidden REGEX    extended regex for the forbidden-string check
#   --exclude PATHSPEC   path excluded from the forbidden-string check (repeatable), e.g. docs/fork.
#                        Two upstream files that name Forgejo as a GitOps webhook source are always excluded
#                        (gitops_webhook.rs, GitopsSettings.svelte): the check could not pass on upstream otherwise
#   --identity-forbid RE extended regex the author/committer name+email must not match
#                        (default: $FORK_IDENTITY_RE or the untracked file
#                        .fork-identity-re; with neither, the identity check is skipped)
#   --trailer REGEX      required line in every commit message (default: ^Co-Authored-By: )
#   --no-trailer         do not require a trailer
#   --no-build           author and forbidden checks only (fast)
#   --cargo-cmd CMD      command run per commit instead of the cargo check (run through bash -c)
#   --target-dir DIR     CARGO_TARGET_DIR shared by all commits (default: <scratch>/target, deleted at the end;
#                        pass a directory to reuse the incremental cache)
#   --here               build in the current work tree (must be clean; it is switched per commit with a detached
#                        checkout and put back afterwards) instead of a scratch work tree
#   --keep-going         check all commits even after a failure (default: stop at the first failing commit)
#   -h, --help
#
# Exit status 0 only when every commit passed.
set -euo pipefail

usage() { sed -n '2,/^set -euo/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; }
# Patterns that identify the maintainer's private setup are not stored in the tree: pass them in the
# environment or keep them in untracked files at the repository root.
root=$(git rev-parse --show-toplevel)
forbidden=${FORK_FORBIDDEN_RE:-$(cat "$root/.fork-forbidden-re" 2>/dev/null || true)}
identity=${FORK_IDENTITY_RE:-$(cat "$root/.fork-identity-re" 2>/dev/null || true)}
trailer='^Co-Authored-By: '
fork_from='' build=1 here=0 keep=0 cargo_cmd='' target_dir='' range=''
excludes=(
    ':(exclude)warpgate-protocol-http/src/api/gitops_webhook.rs'
    ':(exclude)warpgate-web/src/admin/config/GitopsSettings.svelte'
)
while [ $# -gt 0 ]; do
    case $1 in
        -h|--help) usage; exit 0 ;;
        --fork-from) fork_from=$2; shift ;;
        --forbidden) forbidden=$2; shift ;;
        --exclude) excludes+=(":(exclude)$2"); shift ;;
        --identity-forbid) identity=$2; shift ;;
        --trailer) trailer=$2; shift ;;
        --no-trailer) trailer='' ;;
        --no-build) build=0 ;;
        --cargo-cmd) cargo_cmd=$2; shift ;;
        --target-dir) target_dir=$2; shift ;;
        --here) here=1 ;;
        --keep-going) keep=1 ;;
        -*) echo "unknown option: $1" >&2; usage >&2; exit 2 ;;
        *) range=$1 ;;
    esac
    shift
done
cd "$(git rev-parse --show-toplevel)"
if [ -z "$range" ]; then
    git rev-parse --verify -q upstream/main >/dev/null || { echo "no RANGE given and no upstream/main to derive one from" >&2; exit 2; }
    range="$(git merge-base HEAD upstream/main)..HEAD"
fi
mapfile -t commits < <(git rev-list --reverse "$range")
[ ${#commits[@]} -gt 0 ] || { echo "no commits in $range" >&2; exit 2; }

# commits at or after the fork layer start
declare -A in_fork=()
if [ -n "$fork_from" ]; then
    fork_sha=$(git rev-parse --verify "$fork_from^{commit}")
    seen=0
    for c in "${commits[@]}"; do [ "$c" = "$fork_sha" ] && seen=1; [ $seen -eq 1 ] && in_fork[$c]=1; done
    [ $seen -eq 1 ] || { echo "--fork-from $fork_from is not in $range" >&2; exit 2; }
fi

scratch=$(mktemp -d)
wt=''
orig=''
cleanup() {
    if [ $here -eq 1 ] && [ -n "$orig" ]; then git checkout -q "$orig" 2>/dev/null || true; fi
    if [ -n "$wt" ]; then git worktree remove --force "$wt" 2>/dev/null || true; git worktree prune; fi
    rm -rf "$scratch"
}
trap cleanup EXIT

if [ $build -eq 1 ]; then
    if [ $here -eq 1 ]; then
        [ -z "$(git status --porcelain)" ] || { echo "--here needs a clean work tree" >&2; exit 2; }
        orig=$(git symbolic-ref -q --short HEAD || git rev-parse HEAD)
        wt=''; dir=$PWD
    else
        wt=$scratch/wt
        git worktree add -q --detach "$wt" "${commits[0]}"
        dir=$wt
    fi
    export CARGO_TARGET_DIR=${target_dir:-$scratch/target}
    [ -n "$cargo_cmd" ] || cargo_cmd='mkdir -p warpgate-web/dist && cargo check --workspace --locked --all-targets'
fi

total=${#commits[@]} bad=0 n=0
fail_author=0 fail_forbidden=0 fail_build=0
echo "range $range: $total commits"
[ -z "$fork_from" ] || echo "fork layer from $(git rev-parse --short "$fork_sha")"
for c in "${commits[@]}"; do
    n=$((n + 1))
    short=$(git rev-parse --short=8 "$c")
    subj=$(git log -1 --format=%s "$c")
    problems=()

    ident=$(git log -1 --format='%an <%ae>%n%cn <%ce>' "$c")
    if [ -n "$identity" ] && grep -q -i -E "$identity" <<<"$ident"; then problems+=("identity: $(grep -i -E "$identity" <<<"$ident" | sort -u | paste -sd'; ')"); fail_author=$((fail_author + 1)); fi
    if [ -n "$trailer" ] && ! git log -1 --format=%B "$c" | grep -q -E "$trailer"; then problems+=("no trailer matching $trailer"); fail_author=$((fail_author + 1)); fi

    if [ -n "$forbidden" ] && [ -z "${in_fork[$c]:-}" ]; then
        hits=$(git grep -i -I -l -E "$forbidden" "$c" -- . "${excludes[@]}" 2>/dev/null | sed "s/^[0-9a-f]*://" || true)
        if [ -n "$hits" ]; then
            problems+=("forbidden string in $(wc -l <<<"$hits") file(s): $(head -3 <<<"$hits" | paste -sd, -)$(if [ "$(wc -l <<<"$hits")" -gt 3 ]; then echo ', ...'; fi)")
            fail_forbidden=$((fail_forbidden + 1))
        fi
    fi

    if [ $build -eq 1 ] && { [ ${#problems[@]} -eq 0 ] || [ $keep -eq 1 ]; }; then
        git -C "$dir" checkout -q --detach "$c"
        if ! (cd "$dir" && bash -c "$cargo_cmd") >"$scratch/build.log" 2>&1; then
            problems+=("build failed: $(grep -m1 -E '^error' "$scratch/build.log" || tail -1 "$scratch/build.log")")
            fail_build=$((fail_build + 1))
        fi
    fi

    if [ ${#problems[@]} -eq 0 ]; then
        printf '[%d/%d] ok    %s %s\n' "$n" "$total" "$short" "$subj"
    else
        bad=$((bad + 1))
        printf '[%d/%d] FAIL  %s %s\n' "$n" "$total" "$short" "$subj"
        printf '        %s\n' "${problems[@]}"
        [ $keep -eq 1 ] || break
    fi
done
echo "checked $n of $total commits: $bad failing (identity/trailer $fail_author, forbidden $fail_forbidden, build $fail_build)"
[ $bad -eq 0 ]
