# Following upstream

The fork keeps its changes in new crates and a small number of edits to upstream files, so that moving to a new upstream release is a rebase or merge with few conflicts.

1. Add the upstream remote once: `scripts/fork/enable-rerere.sh` adds `upstream`, makes it fetch-only and turns on `git rerere`, so repeated conflict resolutions are remembered.
2. `git fetch upstream --tags`, then create a branch from the new upstream tag and replay the fork's commits on it (`git rebase --onto <new-tag> <old-tag> <fork-branch>`), or merge the tag into the fork branch.
3. Migrations: the fork's migrations are numbered above upstream's last one. A migration that has been released is never renamed (`docs/fork/released-migrations.txt`). If upstream added migrations meanwhile, renumber only unreleased fork migrations. `scripts/fork/check-migrations.sh` checks both rules.
4. Vendored crates under `vendor/` carry a `PATCHES.md` and a `warpgate.patch`; re-apply or drop the patch when the vendored version changes (`scripts/fork/check-vendor.sh`).
5. Regenerate the OpenAPI schemas and the web SDK when the API changed, and run the checks in `.github/workflows/winrm-ci.yml` locally before pushing.
6. `scripts/fork/preflight.sh` verifies that the work tree is clean and that only the fork remote (`FORK_REMOTE`, default `fork`) is a push target.

## Migration numbers

Fork migrations use numbers above upstream's highest. After a rebase onto a release that adds migrations, renumber fork migrations that have not been released, and keep the released ones as they are.

## Releases

Tag `v<upstream version>-winrm.<n>` on the fork branch. The release workflow builds the image, pushes it to GHCR and creates the GitHub Release; see [GITHUB-CI.md](GITHUB-CI.md). `scripts/fork/build-image.sh` does the same by hand.
