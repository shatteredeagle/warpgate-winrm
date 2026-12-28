#!/usr/bin/env bash
# Builds every libFuzzer target of the WinRM crates and runs each one briefly.
#
#   scripts/fork/fuzz-smoke.sh [SECONDS_PER_TARGET]     (default 20)
#
# Needs the repo's nightly toolchain and `cargo install cargo-fuzz`. Corpora and
# artifacts stay inside the (git-ignored) fuzz directories; set CARGO_TARGET_DIR
# to build outside the repo.
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"

seconds=${1:-20}
crates=(warpgate-protocol-winrm warpgate-winrm-gss warpgate-winrm-psrp warpgate-winrm-seal warpgate-winrm-soap)

for crate in "${crates[@]}"; do
    (
        cd "$crate/fuzz"
        cp ../../Cargo.lock .
        python3 -I seed.py
        # cargo-fuzz's own RUSTFLAGS replace the ones from .cargo/config.toml
        export RUSTFLAGS="--cfg tokio_unstable"
        for target in $(cargo fuzz list); do
            # `redact` checks wall-clock ratios, which the sanitizer distorts
            sanitizer=address
            [[ $target != redact ]] || sanitizer=none
            echo "== $crate: $target ($sanitizer)"
            cargo fuzz build --sanitizer "$sanitizer" "$target"
            cargo fuzz run --sanitizer "$sanitizer" "$target" -- \
                -max_total_time="$seconds" -rss_limit_mb=2048 -timeout=10 -max_len=65536
        done
    )
done
