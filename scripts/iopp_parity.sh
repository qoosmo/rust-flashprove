#!/usr/bin/env bash
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
upstream=$(cd "${1:?usage: bash scripts/iopp_parity.sh PINNED_FLASH_PROVE_CHECKOUT}" && pwd)
pin=9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
if [[ $(git -C "$upstream" rev-parse HEAD) != "$pin" ]] ||
   [[ -n $(git -C "$upstream" status --porcelain --untracked-files=no -- blocks) ]]; then
    echo "Expected clean upstream blocks at $pin" >&2
    exit 2
fi

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
platform_flags=()
if [[ $(uname -s) == Darwin ]]; then
    cat > "$tmp/getrandom.h" <<'HEADER'
#include <sys/types.h>
#include <stdlib.h>
static inline ssize_t getrandom(void *out, size_t count, unsigned int) {
    arc4random_buf(out, count);
    return static_cast<ssize_t>(count);
}
HEADER
    platform_flags=(-isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -include "$tmp/getrandom.h")
fi
"${CXX:-g++}" ${platform_flags[@]+"${platform_flags[@]}"} -O2 -std=c++17 -pthread \
    -I"$upstream/blocks" -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 \
    "$repo/scripts/iopp_parity.cpp" -o "$tmp/verify"

cd "$repo"
for mode in standalone rider; do
    "$tmp/verify" context "$tmp/context" "$mode"
    FLASH_IOPP_CONTEXT="$tmp/context" FLASH_IOPP_PROOF="$tmp/proof" FLASH_IOPP_MODE="$mode" \
        cargo test --locked -p flashprove-prover --lib writes_proof_for_pinned_cpp -- --ignored
    "$tmp/verify" verify "$tmp/proof" "$mode"
    echo "$mode: pinned C++ accepted the Rust proof"
    cp "$tmp/proof" "$tmp/appended"
    printf '\0' >> "$tmp/appended"
    if "$tmp/verify" verify "$tmp/appended" "$mode"; then
        echo "$mode: accepted a proof with a trailing byte" >&2
        exit 1
    else
        status=$?
        [[ "$status" -eq 1 ]]
    fi
    echo "$mode: pinned C++ rejected a trailing byte"
done
