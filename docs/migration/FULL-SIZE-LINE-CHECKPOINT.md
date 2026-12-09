# MIG-01 full-size LINE checkpoint — 2026-12-09

The implementation is commit `f71541c` on `checkpoint/mig01-full-size-inference-algebra-20261208`. The stable replay checkpoint and its broader handoff remain at `268e6ca` on `migration/d9a-psc`.

The first feed-forward LINE forms now derive gating, query and key splits, expert width, and feature-block weights from the model policy and tensor plan. The first full-size layer group reconstructs 118 forms across 34 segment names on both pinned policies. Its token and norm reduction reaches slot 2,460 and round 1,111 on both policies. The next failure is `STACK: G0 transcript boundary` because `model_stack::run` still requires the small-model cursor. The expected public-verifier behavior for full size is still `NOT CHECKED`.

On the exact full-size proof, an independent trace of pinned C++ matched all 118 constants and term counts and all 144,156 nonzero coefficients at their logical U3 indices. This validates the reconstructed LINE forms at that proof's challenge point. Global inference algebra, physical REQ binding and public full-size acceptance remain open. The Rust workspace passed 815 tests with five ignored. The two small-model public CLI fixtures returned `YES` and `WITHIN LIMITS`.

## Reproduce

From the Rust checkpoint with `upstream` set to the absolute path of the pinned FlashProve checkout (`9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`):

```bash
cargo test --workspace --release --locked --offline
cargo build -p flashprove-walk --bin mig01_inference_replay --release --locked --offline
for profile in full-size full-size-clipped-gap; do
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay \
    "$upstream/examples/$profile" audit > "$profile-line.log" 2>&1 || status=$?
  test "$status" = 1 || exit 1
  grep -E '^MODEL_LINES_OK|^MODEL_TOKEN_STATE_OK|^MIG01_INFERENCE_REPLAY_ERROR' "$profile-line.log"
done
```

For coefficient comparison, run these commands in Bash from the Rust checkout. Use disposable sources because the diagnostic adds trace code. The commands use GCC 15 on macOS. The instrumented executables are for comparison only.

```bash
set -eo pipefail
out="$(mktemp -d "${TMPDIR:-/tmp}/flashprove-line.XXXXXX")"
git worktree add --detach "$out/rust" f71541c
mkdir -p "$out/cpp"
git -C "$upstream" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c verifier/src blocks prover |
  tar -xf - -C "$out/cpp"
python3 scripts/compare_full_size_line.py instrument "$out/rust" "$out/cpp"
(
  cd "$out/rust"
  cargo build -p flashprove-walk --bin mig01_inference_replay --release --locked --offline
)
(
  cd "$out/cpp/verifier/src"
  export LC_ALL=C
  digest=$( (shasum -a 256 * ../../prover/*/plan_rounds.h ../../prover/hiding/token_plan.h
    cd ../../blocks
    find . -type f -name '*.h' ! -path '*/tests/*' | sort | xargs shasum -a 256
  ) | shasum -a 256 | cut -c1-64)
  "${CXX:-g++-15}" -O1 -fno-ipa-modref -std=c++17 -pthread -I. -I../../blocks -I../../prover \
    -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 -DDIGEST_WORDS=8 \
    "-DVF_SOURCE_DIGEST=\"$digest\"" -o "$out/cp_verify_line" cp_verify.cpp
)
p="$upstream/examples/full-size"
"$out/cp_verify_line" "$p/config" "$p/ivk" "$p/example.req" "$p/example.y" "$p/example.proof" \
  -id "$(cat "$p/ID.txt")" -q > "$out/cpp.log" 2>&1
grep -Fx 'YES' "$out/cpp.log"
status=0
FP_MIG01_QUIET_GEOMETRY=1 "$out/rust/target/release/mig01_inference_replay" "$p" audit \
  > "$out/rust.log" 2>&1 || status=$?
test "$status" = 1
grep -F 'STACK: G0 transcript boundary' "$out/rust.log"
python3 scripts/compare_full_size_line.py compare "$out/rust.log" "$out/cpp.log"
```

Resume by replacing the fixed stack geometry with the native layer plan. Compare stack challenges, endpoints and coefficients with C++ before extending panel placement and the following settlement.
