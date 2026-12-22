#!/usr/bin/env bash
# Usage: bash scripts/test-sdk-native-consumer.sh GIT_DIR SDK_COMMIT [BASELINE_COMMIT]
# Requires Linux, a Rust toolchain and the locked registry dependencies cached locally.
set -euo pipefail
umask 077

if [[ $# -lt 2 || $# -gt 3 ]]; then
    echo "usage: $0 GIT_DIR SDK_COMMIT [BASELINE_COMMIT]" >&2
    exit 2
fi
repo=$(realpath "$1")
sdk=$2
baseline=${3:-8938e991288438ab0ac7ffc91da05c003b9f923c}
for rev in "$sdk" "$baseline"; do
    if [[ ! "$rev" =~ ^[0-9a-f]{40}$ ]]; then
        echo "expected a full commit ID: $rev" >&2
        exit 2
    fi
    git --git-dir="$repo" cat-file -e "$rev^{commit}"
done

fixture=$(realpath "$(dirname "$0")/../tests/native-sdk-consumer")
scratch=$(mktemp -d /tmp/vpn-sdk.XXXXXXXX)
if [[ ${SDK_CONSUMER_KEEP_SCRATCH:-0} == 1 ]]; then
    printf 'Scratch workspace: %s\n' "$scratch"
else
    trap 'rm -rf -- "$scratch"' EXIT
fi
target=$(realpath -m "${CARGO_TARGET_DIR:-$scratch/target}")
export CARGO_NET_OFFLINE=true
# The two archives can contain different patches under identical crate names
# and versions. Never let Cargo reuse a baseline transport in the SDK build.
export CARGO_TARGET_DIR="$target/sdk-$sdk"
new="$CARGO_TARGET_DIR/debug/extraction-acceptance"
old="$target/baseline-$baseline/debug/examples/extraction_acceptance"

mkdir -p "$scratch/consumer/sdk" "$scratch/baseline/examples"
git --git-dir="$repo" archive "$sdk" | tar -x -C "$scratch/consumer/sdk"
git --git-dir="$repo" archive "$baseline" | tar -x -C "$scratch/baseline"
cp -R "$fixture/src" "$fixture/Cargo.toml" "$scratch/consumer/"
cp "$fixture/src/main.rs" "$scratch/baseline/examples/extraction_acceptance.rs"
cp "$scratch/consumer/sdk/Cargo.lock" "$scratch/consumer/Cargo.lock"

printf 'SDK commit: %s\nBaseline commit: %s\n' "$sdk" "$baseline"
(
    cd "$scratch/baseline"
    export CARGO_TARGET_DIR="$target/baseline-$baseline"
    cargo test --offline --locked --test protocol_spec
    cargo rustc --offline --locked --example extraction_acceptance -- \
        --check-cfg 'cfg(feature, values("live-offer"))'
)
(
    cd "$scratch/consumer/sdk"
    cargo test --offline --locked --test protocol_spec
)
(
    cd "$scratch/consumer"
    cargo build --offline
)
mkdir "$scratch/live"
(
    cd "$scratch/live"
    timeout 90s "$new" exercise "$new" "$new" live
)
for direction in current-invites baseline-invites; do
    for route in direct relay; do
        inviter=$new joiner=$old
        if [[ "$direction" == baseline-invites ]]; then
            inviter=$old joiner=$new
        fi
        mkdir "$scratch/$direction-$route"
        (
            cd "$scratch/$direction-$route"
            printf '%s / %s\n' "$direction" "$route"
            timeout 90s "$new" exercise "$inviter" "$joiner" "$route"
        )
    done
done
