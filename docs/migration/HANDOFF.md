# FlashProve MIG-01 handoff — 2026-12-08

## Resume point

- Validated branch: `migration/d9a-psc`. Tested implementation commit: `a6ea5a1ef08aae1875a9cef84e58a52416f4146b`. The branch head contains this handoff and the roadmap update. Run `git log -1 --format='%H %s'` to identify the checkout.
- Unfinished algebra branch: `checkpoint/mig01-full-size-inference-algebra-20261208` at `a732fcf726f4f934ba09ce495910b45110a6d562`. It starts from the validated implementation commit. Its changes have research-checkpoint status.
- Upstream C++ and fixture pin: `anthropics/FlashProve@9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`.
- Public verification stays on the validated small-model H821 geometry. The full-size exact and clipped-gap public Rust commands return exit 5, `NOT CHECKED: unsupported profile: model geometry outside validated H821 fixture shape`.

## Completed and validated

The earlier KEY/LINK receipts, negative controls and native inference geometry results are recorded in [MIG-01-COMPLETE-KEY.md](MIG-01-COMPLETE-KEY.md) and [MIG-01-FULL-SIZE-INFERENCE-GEOMETRY.md](MIG-01-FULL-SIZE-INFERENCE-GEOMETRY.md).

The replay milestone derives the weight layout, request context, inference parameters and opening schedule from native policy data. It authenticates KEY and LINK, derives the FIRST statement, replays FIRST, SHARED and SECOND through the end of the proof, and verifies each Merkle opening. Terminal REQ now shares LINK's policy parser. In `stages link`, the first integer is the first stage's `k`. Each stage occupies four integers. Treating that first integer as a stage count happened to work on the small fixture and rejected the full-size five-stage policy.

| Pinned profile | Opening plan (openings / rounds) | Rust replay bytes through EOF | Rust opening mutation | Upstream C++ verdict | C++ final-byte mutation | Rust public verdict |
| --- | ---: | ---: | --- | --- | --- | --- |
| accepted-proof | 35 / 20 | 4,145,300 | WrongRoot | YES | NO: proof-refused | YES |
| accepted-proof-clipped-gap | 35 / 20 | 4,151,892 | WrongRoot | WITHIN LIMITS | NO: proof-refused | WITHIN LIMITS |
| full-size | 101 / 46 | 18,779,540 | WrongRoot | YES | NO: proof-refused | NOT CHECKED |
| full-size-clipped-gap | 101 / 46 | 18,762,484 | WrongRoot | WITHIN LIMITS | NO: proof-refused | NOT CHECKED |

All four fixture hash inventories passed. Replay negatives independently flip the final byte of the last authenticated opening and fail with `WrongRoot`. The C++ negative run flips the final byte of each proof and reports that an opening does not lead to its root. These are eight rejection observations across two implementations. The broader malformed-input corpus remains open.

For all four profiles, the independent C++ trace matched the FIRST statement byte-for-byte, all three serialized parameter files byte-for-byte, and every scheduled opening including shapes and root sources. Both full-size modes use parameter files of 5,462,480 / 8,989 / 3,309 bytes. The two small-model differential runs also completed the Rust algebra audit and each rejected all eight native-statement mutations. The two full-size differential diagnostics established wire equality before stopping in the intermediate research audit at the then-fixed-width KL decoder. The final WIP audit was rerun separately and advanced to the LINE boundary below. The reproduction commands use separate upstream verdict and trace binaries.

The validated workspace suite executed 814 tests with zero failures and five ignored. The ignored tests have independent fixture prerequisites. The two public small-model checks exercised the CLI and the real authorization path. The WIP snapshot separately executed 815 tests with zero failures and five ignored. An earlier WIP run overlapped a rebuild of the same target directory and failed at the doctest linker after the unit tests passed. The committed WIP rerun used an unchanged source tree and passed the doctest stage.

## Preserved algebra work and known failures

- The stable replay binary's `audit` mode reaches the first full-size feed-forward lookup and stops at `PRODUCT: unsupported feed-forward geometry`. The small implementation assumed equal key-point and table-point widths. The full-size geometry has 30 key variables and 19 table variables plus five multiplicity variables.
- The WIP branch traversed the full-size product trees (30 key levels, 19 table levels, 80 equations and next round 996), reconstructed three pending multiplicity-plane claims (65,536 rows, 256 columns, 768 entries), and passed public padding reconstruction. It uses the geometry from the native policy and forest.
- The next observed failure was `KL: invalid byte length`. The reference scale parser expected eight layers and 464 bytes. The pinned full-size scale file has 48 layers and 2,784 bytes. The WIP layer-count decoder advanced the run to `LINE: gate width`, where `model_line.rs` requires 1,024 gate entries and the full-size policy supplies 16,384.
- Policy-derived token and norm dimensions are preserved on the WIP branch. Full-size execution has yet to reach those functions because LINE is earlier. The Rust public full-size guard stays closed. Reconstructed affine equations remain pending until the verifier discharges them against authenticated arrays and masks.

## Reproduce the checkpoint

Run from a clean clone of the indicated branch with Rust stable and the locked Cargo dependencies available. Bash commands below use the original upstream fixtures from the verified upstream checkout.

```bash
git clone --branch migration/d9a-psc https://github.com/qoosmo/rust-flashprove.git rust-flashprove-checkpoint
git clone https://github.com/anthropics/FlashProve.git FlashProve-pinned
git -C FlashProve-pinned checkout --detach 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
upstream="$(cd FlashProve-pinned && pwd -P)"
cd rust-flashprove-checkpoint
set -eo pipefail
out="$(mktemp -d "${TMPDIR:-/tmp}/flashprove-checkpoint.XXXXXX")"
fixtures="$upstream/examples"
profiles=(accepted-proof accepted-proof-clipped-gap full-size full-size-clipped-gap)
for n in "${profiles[@]}"; do
  (cd "$fixtures/$n" && shasum -a 256 -c SHA256SUMS) > "$out/hashes-$n.log"
done
cargo test --workspace --release --locked --offline > "$out/workspace.log" 2>&1
awk '/^test result:/ { p+=$4; f+=$6; i+=$8 }
     END { print p, "passed,", f, "failed,", i, "ignored"; exit !(p==814 && f==0 && i==5) }' "$out/workspace.log"
cargo build -p flashprove-cli -p flashprove-walk --release --locked --offline \
  --bin flashprove --bin mig01_inference_replay --bin native_inference_check
cargo build -p flashprove-verifier --example mig01_fixture --release --locked --offline
for n in "${profiles[@]}"; do
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay "$fixtures/$n" replay \
    > "$out/replay-$n.log" 2>&1
  grep -E '^INFERENCE_(NATIVE_PLAN|KEY_LINK|TRANSCRIPT_MERKLE|REPLAY_NEGATIVE)=' "$out/replay-$n.log"
  grep -Eq '^INFERENCE_REPLAY_NEGATIVE=PASS .*WrongRoot' "$out/replay-$n.log"

  p="$fixtures/$n"
  read -r config leaf < <(target/release/examples/mig01_fixture auth-pinned "$p")
  id="$(tr -d '\r\n' < "$p/ID.txt")"
  args=("$p/ivk/key.bin" "$p/ivk/leaf/0.bin" "$p/example.proof" "$p/example.req" "$p/example.y"
        "$p/config/policy.txt" "$p/config/layout.txt" "$p/config/KL.bin" "$id" "$config" "$leaf" 0)
  cmd=(target/release/flashprove verify)
  policy=()
  case "$n" in
    accepted-proof-clipped-gap) policy=(clipped-gap,9244130,323343,1,16,8) ;;
    full-size-clipped-gap) policy=(clipped-gap,25856,512,1,15,8) ;;
  esac
  if [[ ${#policy[@]} -ne 0 ]]; then cmd=(target/release/flashprove verify-clipped); fi
  status=0
  "${cmd[@]}" "${args[@]}" "${policy[@]}" > "$out/public-$n.log" 2>&1 || status=$?
  case "$n" in
    accepted-proof) [[ $status == 0 && $(tail -1 "$out/public-$n.log") == YES ]] ;;
    accepted-proof-clipped-gap) [[ $status == 0 ]]; grep -Fx 'WITHIN LIMITS: clipped-gap C=9244130 theta=323343 cap=1 s=16 sh=8' "$out/public-$n.log" ;;
    full-size*) [[ $status == 5 ]]; grep -Fx 'NOT CHECKED: unsupported profile: model geometry outside validated H821 fixture shape' "$out/public-$n.log" ;;
  esac
done
echo "$out"
```

If the Cargo cache is empty, run `cargo fetch --locked` before the offline commands. To reproduce the WIP failure in that branch, fetch it, check it out in a separate worktree, then run the following with `fixtures` and `out` from above.

```bash
git fetch origin checkpoint/mig01-full-size-inference-algebra-20261208
git worktree add --detach ../flashprove-algebra a732fcf726f4f934ba09ce495910b45110a6d562
(
  cd ../flashprove-algebra
  cargo build -p flashprove-walk --bin mig01_inference_replay --release --locked --offline
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay "$fixtures/full-size" audit \
    > "$out/wip-algebra-full-size.log" 2>&1 || status=$?
  [[ $status == 1 ]]
  grep -E 'LKP_PRODUCT_LEVELS_OK|LKP_U3_CLAIMS_OK|MIG01_INFERENCE_REPLAY_ERROR' "$out/wip-algebra-full-size.log"
)
```

### Independent C++ verdicts and transcript comparison

The upstream build script requires Linux-style tooling. For the macOS GCC 15 reproduction used here, the following function builds the same pinned C++ source with the listed portable flags. The trace build uses a disposable copy instrumented with the existing diagnostic scripts. Use the clean build for independent verdicts.

```bash
repo="$PWD"
export LC_ALL=C
cxx="${CXX:-/opt/homebrew/bin/g++-15}"
build_cpp() (
  cd "$1/verifier/src"
  digest=$( (shasum -a 256 * ../../prover/*/plan_rounds.h ../../prover/hiding/token_plan.h
    cd ../../blocks
    find . -type f -name '*.h' ! -path '*/tests/*' | sort | xargs shasum -a 256
  ) | shasum -a 256 | cut -c1-64)
  flags=()
  if [[ $3 == -O2 ]]; then
    flags=(-DSERVING_BUILD=1 -fstack-protector-strong -ftrivial-auto-var-init=zero)
  fi
  "$cxx" "$3" -fno-ipa-modref -D_GLIBCXX_ASSERTIONS -std=c++17 -pthread \
    -I. -I../../blocks -I../../prover -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 \
    "${flags[@]}" -DDIGEST_WORDS=8 "-DVF_SOURCE_DIGEST=\"$digest\"" -o "$2" cp_verify.cpp
)
build_cpp "$upstream" "$out/cp_verify" -O2
git -C "$upstream" worktree add --detach "$out/instrumented" 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
python3 scripts/instrument_upstream_openings.py "$out/instrumented"
python3 scripts/instrument_upstream_all_chains.py "$out/instrumented"
build_cpp "$out/instrumented" "$out/cp_verify_trace" -O1

for n in "${profiles[@]}"; do
  p="$fixtures/$n"
  policy=()
  case "$n" in
    accepted-proof-clipped-gap) policy=(-policy clipped-gap,9244130,323343,1,16,8) ;;
    full-size-clipped-gap) policy=(-policy clipped-gap,25856,512,1,15,8) ;;
  esac
  id="$(tr -d '\r\n' < "$p/ID.txt")"
  args=("$p/config" "$p/ivk" "$p/example.req" "$p/example.y")
  "$out/cp_verify" "${args[@]}" "$p/example.proof" -id "$id" -q "${policy[@]}" \
    > "$out/cpp-$n.log" 2>&1
  tail -1 "$out/cpp-$n.log"
  python3 - "$p/example.proof" "$out/tampered-$n.proof" <<'PY'
from pathlib import Path
import sys
proof = bytearray(Path(sys.argv[1]).read_bytes())
proof[-1] ^= 1
Path(sys.argv[2]).write_bytes(proof)
PY
  if "$out/cp_verify" "${args[@]}" "$out/tampered-$n.proof" -id "$id" -q "${policy[@]}" \
      > "$out/cpp-tampered-$n.log" 2>&1; then exit 1; fi
  grep -Fx 'NO: proof-refused' "$out/cpp-tampered-$n.log"
  RUSTFLASH_CHAINS_LOG="$out/chain-$n" RUSTFLASH_OPENINGS_LOG="$out/opening-$n" \
    "$out/cp_verify_trace" "${args[@]}" "$p/example.proof" -id "$id" -q "${policy[@]}" \
    > "$out/cpp-trace-$n.log" 2>&1
  chain="$(grep -l -m 1 '^chain label=46524d01 ' "$out"/chain-"$n".*)"
  opening="$out/opening-$n.${chain##*.}"
  query="$out/query-$n"
  python3 scripts/extract_proof_inputs.py "$chain" "$opening" "$p/example.proof" "$query"
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 "$repo/target/release/native_inference_check" \
    "$p/ivk/key.bin" "$p/ivk/leaf/0.bin" "$p/example.proof" "$p/example.req" "$p/example.y" \
    "$p/config/policy.txt" "$p/config/layout.txt" "$p/config/KL.bin" "$query" "$query/proof.schedule" "$id" \
    > "$out/differential-$n.log" 2>&1 || status=$?
  grep -Fx 'E2E_FIRST_STATEMENT_BYTE_EXACT=PASS' "$out/differential-$n.log"
  grep -Fx 'E2E_ALL_PARAMETERS_BYTE_EXACT=PASS' "$out/differential-$n.log"
  grep -Fx 'E2E_COMPLETE_SCHEDULE_EXACT=PASS' "$out/differential-$n.log"
  case "$n" in
    full-size*) [[ $status != 0 ]]; grep -F 'PRODUCT: unsupported feed-forward geometry' "$out/differential-$n.log" ;;
    *) [[ $status == 0 ]] ;;
  esac
done
```

## Next work, in dependency order

1. Resume on the WIP branch and generalize the first layer's LINE gate and feature reads from the authenticated model plan. Compare the full-size POINT/LINE/stack coefficients with the pinned C++ source before broadening any public verifier entry.
2. Run the pending token/norm geometry at the real full-size cursor. Generalize the feed-forward stack, panel placement, endpoints and physical REQ settlement. Carry authenticated shapes and borrowed masks through the 12 layer groups, 12 attention groups and output head. The small verifier currently sequences two layer groups, two attention groups and one head.
3. Complete full-size inference algebraic discharge across FIRST/REQ and SHARED/SECOND LIN. Match pending matrix claims, index provenance, FOLDEQ and terminal equations. Independently close the H/U3/ZZ physical-equivalence evidence. A transcript or schedule match establishes neither those equations nor a public inference verdict.
4. Run the pinned exact and clipped-gap corpus plus the toy, rejected and malformed corpus against Rust and the independent C++ oracle. Enable full-size public verification only after both positive and negative evaluations pass with equivalent authorization and fail-closed handling.
5. Keep the mathematical refinement obligations in [D9-C6.26-MIGRATION-SETTLEMENT.md](../D9-C6.26-MIGRATION-SETTLEMENT.md) open. They include canonical field encoding, transcript and commitments, local algebraic and native-construction equivalence, and their composition with trusted authorization. The present evidence is scoped execution on pinned inputs. Later migration stages remain as listed in [GLOBAL-INVENTORY.md](GLOBAL-INVENTORY.md).
