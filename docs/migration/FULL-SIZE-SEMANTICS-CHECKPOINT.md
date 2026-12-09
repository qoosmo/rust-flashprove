# MIG-01 first full-size SEMANTICS checkpoint

The norm stream now uses the policy's feature-block size and separates its active width from the padded width used in the challenge table. The token and selector bindings use the policy's expert count. The full-size group has 128 experts and a 266-value second token endpoint.

Both pinned full-size audits reconstructed 439 equations. The pinned C++ trace matched all 6,235 comparison records per profile, including every constant, logical U3 coefficient and hidden-slot coefficient in those equations. The next stop is `MERGE: initial state mismatch` at round 1,197 and slot 2,656. Weight merging, physical REQ settlement and full-size public acceptance remain open.

The workspace regression passed 815 tests with zero failures and five ignored. Strict workspace Clippy remains open.

## Differential reproduction

Use a FlashProve checkout at `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c` and set `upstream` to its absolute path. These Bash commands use GCC 15 on macOS and instrument a disposable C++ source tree.

```bash
set -eo pipefail
out="$(mktemp -d)"
mkdir -p "$out/cpp"
git -C "$upstream" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c verifier/src blocks prover |
  tar -xf - -C "$out/cpp"
python3 scripts/compare_full_size_semantics.py instrument "$out/cpp"
(
  cd "$out/cpp/verifier/src"
  export LC_ALL=C
  digest=$( (shasum -a 256 * ../../prover/*/plan_rounds.h ../../prover/hiding/token_plan.h
    cd ../../blocks
    find . -type f -name '*.h' ! -path '*/tests/*' | sort | xargs shasum -a 256
  ) | shasum -a 256 | cut -c1-64)
  "${CXX:-g++-15}" -O1 -fno-ipa-modref -std=c++17 -pthread \
    -I. -I../../blocks -I../../prover -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 \
    -DDIGEST_WORDS=8 "-DVF_SOURCE_DIGEST=\"$digest\"" -o "$out/cp_verify_sem" cp_verify.cpp
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$upstream/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  "$out/cp_verify_sem" "$p/config" "$p/ivk" "$p/example.req" "$p/example.y" "$p/example.proof" \
    "${args[@]}" > "$out/$profile-cpp.log" 2>&1
  status=0
  FP_MIG01_SEMANTICS_TRACE=1 FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay \
    "$p" audit > "$out/$profile-rust.log" 2>&1 || status=$?
  test "$status" = 1
  grep '^MODEL_SEMANTICS_OK' "$out/$profile-rust.log"
  grep -F 'MERGE: initial state mismatch' "$out/$profile-rust.log"
  python3 scripts/compare_full_size_semantics.py compare "$out/$profile-rust.log" "$out/$profile-cpp.log"
done
```
