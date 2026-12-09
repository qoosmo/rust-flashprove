# FlashProve Rust migration handoff

Resume verifier work from branch `checkpoint/mig01-full-size-inference-algebra-20261208`. The validated verifier implementation is `2015df9c8a4fd4e45df6577eabee08beaef624d5`. The stable small-model branch is `migration/d9a-psc` at `268e6ca`. The parallel G0 implementation is preserved at `50f61f5` on `checkpoint/mig01-parallel-g0-20261209`.

Resume CPU prover work from `migration/mig02-merkle-generation` at `864a50bf8aa0da1907ad1873ff7deab4e413df91`. Its five targeted tests, targeted Clippy and the pinned C++ salt vector passed. The milestones cover CPU row encoding, oracle assembly and openings, and OS-generated per-leaf salts. [Leaf salts and reproduction](https://github.com/qoosmo/rust-flashprove/blob/864a50bf8aa0da1907ad1873ff7deab4e413df91/docs/migration/MIG-02-CPU-LEAF-SALTS.md)

## Verifier evidence

The release workspace passed 815 tests, with zero failures and five ignored. The authorized CLI differential passed 22/22, including both genuine small profiles and all 20 rejection cases. See the [rejection harness](AUTHORIZED-REJECTION-DIFFERENTIAL.md). The full-size research branch has pinned C++ comparisons for [LINE](FULL-SIZE-LINE-CHECKPOINT.md), [STACK](FULL-SIZE-STACK-CHECKPOINT.md), [GATED](FULL-SIZE-GATED-CHECKPOINT.md), and [SEMANTICS](FULL-SIZE-SEMANTICS-CHECKPOINT.md). Subsequent commits extend G0 physical requests and carry the first relation into A0. Both full-size audits admitted the carried relation at round 1983, then reached score reconstruction at round 3004. The value reduction now reads dimensions from policy geometry and reconstructs all three SC3 passes with 120 endpoints, reaching slot 2285 and round 3056. For each fixture, the public affine constants, first endpoint slots, variable counts and pair counts for E, VPM and VPD matched pinned C++. The comparison covers those four fields per pass.

The maxima replay now reconstructs the attainment SC3, selected-key SCD and index Booleanity SC3. Both profiles reach slot 2884, with 79 equations and next round 3129. Both audits exit 1 with `A0 READS: initial inventory`. The next code path still expects the small fixture's slot 1929 and round 2558 and uses static read dimensions. Endpoint ties and physical settlement remain open. Public full-size verification remains open.

On the parallel G0 branch, both full-size audits admitted a 17-term physical request with 4,059 mask coefficients, ran FOLD and reconstructed 3,285 code-switch symbols across 219 draws. Both stopped at `G1 CS: unexpected reference boundary` because that branch still enforced the small reference rounds 1665 and 1666. The integration branch takes the continuation from policy-shaped state.

At `588bb3d`, the authorized CLI differential was 20/22. The unaltered exact small control reproducibly hit `G1 WEIGHT: incorrect group accepted` because relative weight-merge geometry let a G1 view validate for group 2. The clipped-gap control failed in the parallel baseline run and passed in the serial baseline run. The checkpoint restores the supported group boundary. Strict workspace Clippy at the current checkpoint still exits 101 on blank lines after documentation comments in `flashprove-iop/src/relation.rs`.

## Reproduction

Run on the verifier branch with a FlashProve checkout at `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c` and its built C++ verifier. [Pinned C++ build instructions](https://github.com/qoosmo/rust-flashprove/blob/268e6caddb0519b0023b6e75f7399e9d1ddd2339/docs/migration/HANDOFF.md)

```bash
export UPSTREAM=/absolute/path/to/FlashProve
export CP_VERIFY=/absolute/path/to/cp_verify
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay \
    "$UPSTREAM/examples/$profile" audit > "$profile-audit.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'A0_SCORE_STATE planes=4 scores=2 slots=2011 next_round=3004' "$profile-audit.log"
  grep -F 'A0_VALUE_HANDOFF sumchecks=3 endpoints=120 slots=2285 next_round=3056' "$profile-audit.log"
  grep -F 'A0_MAX_STATE slots=2884 equations=79 next_round=3129' "$profile-audit.log"
  grep -F 'A0 READS: initial inventory' "$profile-audit.log"
done
cargo test --workspace --release --offline --locked
cargo build --release --locked --offline \
  -p flashprove-cli -p flashprove-verifier --bin flashprove --example mig01_fixture
python3 scripts/authorized_rejection_differential.py \
  --upstream "$UPSTREAM" --cpp "$CP_VERIFY" --rust target/release/flashprove \
  --fixture-helper target/release/examples/mig01_fixture --jobs 4
```

To reproduce the strict lint check, run `cargo clippy --workspace --all-targets --release --offline --locked -- -D warnings`.

For the C++ value comparison, instrument the pinned `vf_sumcheck_attention.h` in a separate checkout. In `sc3Row`, after assigning `o.rowU`, print the name, `o.r.size()`, `o.nb`, `o.sEnd` and the three `eC(F.publicPart(o.rowU), i)` limbs. Build using the pinned C++ build instructions above, then point `CP_VERIFY_TRACE` at the instrumented binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  "$CP_VERIFY_TRACE" "$p/config" "$p/ivk" "$p/example.req" "$p/example.y" \
    "$p/example.proof" "${args[@]}" > "$profile-cpp.log" 2>&1
  grep '^A0_VALUE_SC3' "$profile-audit.log"
done
```

Compare the first `e`, `VPM` and `VPD` records to the Rust `A0_VALUE_SC3` lines. On both profiles their variable counts are 13, 16 and 13, their pair counts are all 20, and their first endpoint slots are 2070, 2163 and 2245.

## Next implementation steps

1. Derive A0 functional-read points and coefficient inventories from the authenticated state and policy, including score matrix width, tile offsets and embedding width. Finish A0 equations and physical settlement. Compare full-size carried equations and opening bindings against pinned C++.
2. Replay the remaining layer and attention groups, then the output head and terminal IOPP, BATT and LIN checks. Discharge every pending relation in transcript order.
3. Validate both full-size profiles through the public authorized verifier. Expand the differential corpus and clear CI failures before closing MIG-01.
4. Complete the shared CPU prover's field masks and tails, session randomness and draw order, then sumcheck and protocol integration. Native model commitment and native inference generation depend on that engine.
5. Complete GPU parity on supported hardware and run final interoperability checks. See the [global migration inventory](GLOBAL-INVENTORY.md).
