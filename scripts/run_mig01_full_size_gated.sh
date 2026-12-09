#!/usr/bin/env bash
set -euo pipefail
ROOT="$(git rev-parse --show-toplevel)"
UPSTREAM="$(cd "$1" && pwd)"
PIN=9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
OUT="$ROOT/reports/migration/mig01-gated-$(date +%Y%m%d-%H%M%S)"
mkdir -p "$OUT"
trap 'echo "Evidence: $OUT"' EXIT
git -C "$UPSTREAM" cat-file -e "$PIN^{commit}"
git -C "$UPSTREAM" diff --quiet "$PIN" -- examples/accepted-proof examples/accepted-proof-clipped-gap examples/full-size examples/full-size-clipped-gap
echo "=== 01: BUILD RUST AUDIT ==="
cd "$ROOT"
cargo build -p flashprove-walk --bin mig01_inference_replay --release --locked --offline
for profile in full-size full-size-clipped-gap; do
  status=0
  FP_MIG01_GATED_TRACE=1 FP_MIG01_QUIET_GEOMETRY=1 \
    target/release/mig01_inference_replay "$UPSTREAM/examples/$profile" audit \
    > "$OUT/$profile-rust.log" 2>&1 || status=$?
  grep -E '^MODEL_GATED_|^MIG01_INFERENCE_REPLAY_ERROR' "$OUT/$profile-rust.log" | grep -v '^MODEL_GATED_TABLE_POINT' || true
  grep -Fx 'MODEL_GATED_STATE_OK products=2 endpoint_bindings=4 equations=6 next_slot=2656 next_round=1197' "$OUT/$profile-rust.log"
  echo "GATED_RECONSTRUCTION=$profile PASS audit_exit=$status"
done
echo "=== 02: BUILD PINNED C++ ORACLE ==="
mkdir -p "$OUT/cpp"
git -C "$UPSTREAM" archive "$PIN" verifier/src blocks prover | tar -xf - -C "$OUT/cpp"
python3 scripts/compare_full_size_gated.py instrument "$OUT/cpp"
CXX_BIN="$(command -v g++-15)"
FIX="$(mktemp -d "${TMPDIR:-/tmp}/fp-gated-link.XXXXXX")"
trap 'rm -rf "$FIX"; echo "Evidence: $OUT"' EXIT
SDK="$(xcrun --sdk macosx --show-sdk-path)"
ln -s "$(xcrun --find ld)" "$FIX/ld"
(
  cd "$OUT/cpp/verifier/src"
  export LC_ALL=C
  digest=$( (shasum -a 256 * ../../prover/*/plan_rounds.h ../../prover/hiding/token_plan.h
    cd ../../blocks
    find . -type f -name '*.h' ! -path '*/tests/*' | sort | xargs shasum -a 256
  ) | shasum -a 256 | cut -c1-64)
  "$CXX_BIN" -B"$FIX/" -isysroot "$SDK" -O1 -fno-ipa-modref -std=c++17 -pthread \
    -I. -I../../blocks -I../../prover -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 -DDIGEST_WORDS=8 \
    "-DVF_SOURCE_DIGEST=\"$digest\"" -o "$OUT/cp_verify_gated" cp_verify.cpp
)
echo "=== 03: EXACT DIFFERENTIAL ==="
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ "$profile" == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  status=0
  "$OUT/cp_verify_gated" "$p/config" "$p/ivk" "$p/example.req" "$p/example.y" "$p/example.proof" \
    "${args[@]}" > "$OUT/$profile-cpp.log" 2>&1 || status=$?
  if [[ "$status" != 0 ]]; then cat "$OUT/$profile-cpp.log"; exit "$status"; fi
  if [[ "$profile" == full-size ]]; then
    grep -Fx 'YES' "$OUT/$profile-cpp.log"
  else
    grep -Fx 'WITHIN LIMITS: clipped-gap C=25856 theta=512 cap=1 s=15 sh=8' "$OUT/$profile-cpp.log"
  fi
  python3 scripts/compare_full_size_gated.py compare "$OUT/$profile-rust.log" "$OUT/$profile-cpp.log" 26 24 | tee "$OUT/$profile-diff.log"
done
echo "=== 04: WORKSPACE REGRESSION ==="
cargo test --workspace --release --locked --offline > "$OUT/workspace.log" 2>&1
grep 'test result:' "$OUT/workspace.log"
echo "MIG01_GATED_DIFFERENTIAL=2/2"
echo "MIG01_GATED_WORKSPACE=PASS"
echo "MIG01_GATED_PUBLIC_REGRESSION=PENDING"
