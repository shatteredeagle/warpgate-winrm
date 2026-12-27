#!/usr/bin/env bash
# Local build and publish of the fork's image and Helm chart to a container
# registry (the same steps as .github/workflows/winrm-release.yml, for machines
# where you want to build by hand).
#
#   scripts/fork/build-image.sh [--push] [--chart] [--no-image] [--tag TAG] [--extra-tag T]...
#
# Without --push nothing leaves the machine: the image is built and tagged
# locally and the chart is only linted and packaged. With --push it logs in
# and pushes. The image build is heavy (a full release build in Docker, tens of
# minutes and several GB), so use a machine with enough cores and disk.
#
# Settings come from the environment (nothing is written to disk by this
# script; docker login --password-stdin, helm registry login likewise):
#   REGISTRY        registry host (default: ghcr.io)
#   OWNER           registry namespace, the GitHub user or organisation (required)
#   REGISTRY_USER   registry user name (default: $OWNER)
#   REGISTRY_TOKEN  access token with permission to write packages (required for --push)
#
# TAG defaults to the nearest fork tag (`git describe --tags --match 'v[0-9]*-winrm.*'`), e.g. v0.32.0-winrm.1;
# the image tag drops the leading v. The chart version is read from
# helm/warpgate/Chart.yaml and gets the tag's -winrm.N suffix when packaged
# (0.3.0 and v0.32.0-winrm.2 give chart 0.3.0-winrm.2); appVersion is the
# release version (the image tag), so the chart's default image is this
# release. A pushed chart version cannot be overwritten in a sane way.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

REGISTRY=${REGISTRY:-ghcr.io}
OWNER=${OWNER:?set OWNER to the registry namespace (GitHub user or organisation)}
IMAGE=$REGISTRY/$OWNER/warpgate-winrm
# Build-time identity of this distribution (the Dockerfile takes these build args)
export WARPGATE_IMAGE=$IMAGE
export WARPGATE_RAW_URL_TAG=https://raw.githubusercontent.com/$OWNER/warpgate-winrm/{tag}/{path}
export WARPGATE_RAW_URL_BRANCH=https://raw.githubusercontent.com/$OWNER/warpgate-winrm/main/{path}
OCI_REPO=oci://$REGISTRY/$OWNER/helm-charts   # helm push appends the chart name: .../helm-charts/warpgate
CHART=helm/warpgate

push=0 chart=0 image=1 tag= extra=()
while (( $# )); do
    case $1 in
        --push) push=1 ;;
        --chart) chart=1 ;;
        --no-image) image=0; chart=1 ;;
        --tag) tag=${2:?--tag needs a value}; shift ;;
        --extra-tag) extra+=("${2:?--extra-tag needs a value}"); shift ;;
        -h|--help) sed -n '2,/^set -e/p' "$0" | sed '$d;s/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown argument: $1" >&2; exit 2 ;;
    esac
    shift
done

if [[ -z $tag ]]; then
    tag=$(git describe --tags --match 'v[0-9]*-winrm.*' --abbrev=0)
fi
version=${tag#v}
[[ $tag == v* ]] || { echo "tag must start with v: $tag" >&2; exit 2; }

if (( push )); then
    : "${REGISTRY_TOKEN:?set REGISTRY_TOKEN (token that can write packages)}"
    user=${REGISTRY_USER:-$OWNER}
fi

if (( image )); then
    # The build copies .git/ so that `git describe` inside the image reports
    # the real version. Refuse a dirty tree for a pushed image.
    if (( push )) && [[ -n $(git status --porcelain --untracked-files=no) ]]; then
        echo "working tree is dirty; the image would report -modified" >&2
        exit 1
    fi
    # Build from a throwaway clone: in a git worktree .git is a file, which the
    # Dockerfile's `COPY .git/` cannot use. The clone keeps tags and history,
    # so `git describe` inside the image reports <tag>-<n>-g<sha>.
    ctx=$(mktemp -d "${BUILD_CTX_PARENT:-${TMPDIR:-/tmp}}/wgimg-ctx.XXXXXX")
    cleanup_ctx() { rm -rf "$ctx"; }
    trap cleanup_ctx EXIT
    sha=$(git rev-parse --short=8 HEAD)
    git clone --quiet --no-hardlinks "$PWD" "$ctx/src"
    git -C "$ctx/src" checkout --quiet --detach "$(git rev-parse HEAD)"
    # Tags: short sha plus --extra-tag values, never :latest. The release tag
    # (<version>) only when HEAD is exactly on the git tag.
    tags=("$sha" "${extra[@]}")
    if [[ $(git rev-parse "$tag^{commit}") == "$(git rev-parse HEAD)" ]]; then tags+=("$version"); fi
    targs=(); for t in "${tags[@]}"; do targs+=(-t "$IMAGE:$t"); done
    nice -n 19 docker build -f docker/Dockerfile "${targs[@]}" \
        --build-arg WARPGATE_IMAGE --build-arg WARPGATE_RAW_URL_TAG --build-arg WARPGATE_RAW_URL_BRANCH \
        --label "org.opencontainers.image.version=$version" \
        --label "org.opencontainers.image.revision=$(git rev-parse HEAD)" \
        "$ctx/src"
    if (( push )); then
        printf '%s' "$REGISTRY_TOKEN" | docker login "$REGISTRY" -u "$user" --password-stdin
        for t in "${tags[@]}"; do docker push "$IMAGE:$t"; done
    fi
fi

if (( chart )); then
    helm lint "$CHART" --strict
    helm lint "$CHART" --strict -f helm/ci/winrm-values.yaml
    out=$(mktemp -d)
    base=$(sed -n 's/^version: *//p' "$CHART/Chart.yaml")
    chart_version=$base
    [[ $version != *-winrm.* ]] || chart_version=$base-winrm.${version##*-winrm.}
    trap 'rm -rf "$out"; [[ -z ${ctx:-} ]] || rm -rf "$ctx"' EXIT
    helm package "$CHART" --version "$chart_version" --app-version "$version" --destination "$out"
    if (( push )); then
        printf '%s' "$REGISTRY_TOKEN" | helm registry login "$REGISTRY" -u "$user" --password-stdin
        helm push "$out"/warpgate-*.tgz "$OCI_REPO"
        helm show chart "$OCI_REPO/warpgate" --version "$chart_version"
    fi
fi
