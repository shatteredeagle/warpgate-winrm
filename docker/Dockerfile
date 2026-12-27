# syntax=docker/dockerfile:1.3-labs
# hadolint global ignore=DL3008
FROM rust:1.100.0-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS build

ENV DEBIAN_FRONTEND=noninteractive

SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN curl -fsSL https://deb.nodesource.com/setup_24.x | bash - \
    && apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates-java nodejs default-jre-headless \
    && rm -rf /var/lib/apt/lists/* \
    && cargo install --locked just@1.4.0 cargo-auditable@0.7.8

COPY . /opt/warpgate

# Needed to correctly embed the version number and the dirty state flag.
# The generators below (npm ci / openapi) rewrite some tracked files under
# warpgate-web/; they are listed in the build log and reverted before the cargo
# build so `git describe --dirty` does not report `-modified` (the web build
# output is untracked and survives the checkout). The build fails if a
# generator touches anything outside warpgate-web/.
COPY .git/ /opt/warpgate/.git/

# for rust-embed determinism
ENV SOURCE_DATE_EPOCH=0

ARG WARPGATE_IMAGE
ARG WARPGATE_RAW_URL_TAG
ARG WARPGATE_RAW_URL_BRANCH
# These are not ENV: an ENV from an unset ARG is an empty string, which
# option_env! reads as a value and so hides upstream's defaults. They are
# exported below only when non-empty.

WORKDIR /opt/warpgate

RUN just npm ci \
    && just openapi \
    && just npm run build \
    && git status --short --untracked-files=no \
    && { ! git status --short --untracked-files=no | grep -v ' warpgate-web/' \
         || { echo "the generators rewrote files outside warpgate-web/" >&2; exit 1; }; } \
    && git checkout -- warpgate-web \
    && for v in WARPGATE_IMAGE WARPGATE_RAW_URL_TAG WARPGATE_RAW_URL_BRANCH; do \
         if [ -n "${!v:-}" ]; then export "$v"; else unset "$v"; fi; \
       done \
    && cargo auditable build --features mysql,postgres,rdp-openssl-tls --release

ARG USER_ID=1000
RUN adduser warpgate --disabled-password --gecos "" --uid ${USER_ID} --home /data --shell /usr/sbin/nologin \
    && mkdir -p /data \
    && chown -R ${USER_ID}:${USER_ID} /data

FROM gcr.io/distroless/cc-debian13
LABEL maintainer="shatteredeagle"
LABEL org.opencontainers.image.source="https://github.com/shatteredeagle/warpgate-winrm"
LABEL org.opencontainers.image.description="Warpgate with native WinRM support (unofficial fork)"
LABEL org.opencontainers.image.licenses="Apache-2.0"

COPY --from=build /etc/passwd /etc/passwd
COPY --from=build /etc/group /etc/group
COPY --from=build --chown=warpgate:warpgate /data /data
COPY --from=build /opt/warpgate/target/release/warpgate /usr/local/bin/warpgate

VOLUME /data

ENV WARPGATE_CONFIG=/data/warpgate.yaml

HEALTHCHECK CMD ["/usr/local/bin/warpgate", "healthcheck"]

ENV DOCKER=1
USER warpgate
ENTRYPOINT ["/usr/local/bin/warpgate"]
CMD ["run"]
