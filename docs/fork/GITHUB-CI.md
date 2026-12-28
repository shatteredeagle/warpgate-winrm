# GitHub CI for the public fork

1. `.github/workflows/winrm-ci.yml` runs on every push and pull request: rustfmt, cranky, the web lint and build, the migration guard, the schema files, the SQLite tests and the PostgreSQL and MySQL tests.
2. `.github/workflows/winrm-release.yml` runs on a tag `v*-winrm.*` (fetch-depth 0, so `git describe` reads the tag): one image build from `docker/Dockerfile`, pushed to `ghcr.io/shatteredeagle/warpgate-winrm` as `<version>` and `latest`.
3. The same job takes the Linux x86_64 binary out of that image, pushes the Helm chart to `oci://ghcr.io/shatteredeagle/helm-charts/warpgate` (version `<chart>-winrm.N`), and creates the GitHub Release with the binary, its `.sha256` and the chart `.tgz`.
4. Only `GITHUB_TOKEN` is used, with `contents: read` by default and `contents: write` / `packages: write` on the release job. Third-party actions are pinned to exact versions already used by upstream.
5. Every upstream workflow (docker, helm-publish, build, test, clippy, codeql, scorecard, triage and label bots) has `if: github.repository == 'warp-tech/warpgate'` on each job, so on the fork they are skipped and nothing publishes under upstream's names. This is the one deliberate edit to upstream's `.github/workflows`; expect a trivial conflict on those lines at a merge.
6. Setup: enable Actions, allow workflow write permission for `GITHUB_TOKEN` (or rely on the job-level grants), and after the first release set the ghcr packages `warpgate-winrm` and `helm-charts/warpgate` to public and link them to the repository. 
