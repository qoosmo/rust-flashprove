# FlashProve Rust migration handoff

Resume verifier work from branch `checkpoint/mig01-full-size-inference-algebra-20261208`. The validated verifier implementation is `60c0b2374b2bd29176eaaefab1956d8dbc66bd50`. The stable small-model branch is `migration/d9a-psc` at `268e6ca`. The parallel G0 implementation is preserved at `50f61f5` on `checkpoint/mig01-parallel-g0-20261209`.

Resume CPU prover work from `migration/mig02-merkle-generation` at `864a50bf8aa0da1907ad1873ff7deab4e413df91`. Its five targeted tests, targeted Clippy and the pinned C++ salt vector passed. The milestones cover CPU row encoding, oracle assembly and openings, and OS-generated per-leaf salts. [Leaf salts and reproduction](https://github.com/qoosmo/rust-flashprove/blob/864a50bf8aa0da1907ad1873ff7deab4e413df91/docs/migration/MIG-02-CPU-LEAF-SALTS.md)

## Verifier evidence

The release workspace passed 815 tests, with zero failures and five ignored, before and after the group check fix. After the fix, the authorized CLI differential passed 22/22, including both genuine small profiles and all 20 rejection cases. See the [rejection harness](AUTHORIZED-REJECTION-DIFFERENTIAL.md). The full-size research branch has pinned C++ comparisons for [LINE](FULL-SIZE-LINE-CHECKPOINT.md), [STACK](FULL-SIZE-STACK-CHECKPOINT.md), [GATED](FULL-SIZE-GATED-CHECKPOINT.md), and [SEMANTICS](FULL-SIZE-SEMANTICS-CHECKPOINT.md). Subsequent commits extend G0 physical requests and carry the first relation into A0. Both full-size audits admitted the carried relation at round 1983, reached the A0 lookup at round 2916 and reduced four leaf calls through round 2966. Score reconstruction then reached four planes, two score passes, slot 2011 and next round 3004. Both exited 1 with `A0 VALUES: unsupported geometry`. The value reduction checks the small reference dimensions, including `lt=6`, `lb=4` and `lnt=2`. The full-size fixtures use `lt=10`, `lb=6` and `lnt=4`. Its later cursor and slot checks also use small reference constants. Public full-size verification remains open.

On the parallel G0 branch, both full-size audits admitted a 17-term physical request with 4,059 mask coefficients, ran FOLD and reconstructed 3,285 code-switch symbols across 219 draws. Both stopped at `G1 CS: unexpected reference boundary` because that branch still enforced the small reference rounds 1665 and 1666. The integration branch takes the continuation from policy-shaped state.

At `588bb3d`, the authorized CLI differential was 20/22. The unaltered exact small control reproducibly hit `G1 WEIGHT: incorrect group accepted` because relative weight-merge geometry let a G1 view validate for group 2. The clipped-gap control failed in the parallel baseline run and passed in the serial baseline run. The checkpoint restores the supported group boundary. Strict workspace Clippy at `588bb3d` exited 101 on blank lines after documentation comments in `flashprove-iop/src/relation.rs`.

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
  grep -F 'A0 VALUES: unsupported geometry' "$profile-audit.log"
done
cargo test --workspace --release --offline --locked
cargo build --release --locked --offline \
  -p flashprove-cli -p flashprove-verifier --bin flashprove --example mig01_fixture
python3 scripts/authorized_rejection_differential.py \
  --upstream "$UPSTREAM" --cpp "$CP_VERIFY" --rust target/release/flashprove \
  --fixture-helper target/release/examples/mig01_fixture --jobs 4
```

To reproduce the strict lint check, run `cargo clippy --workspace --all-targets --release --offline --locked -- -D warnings`.

## Next implementation steps

1. Generalize the A0 value output, numerator and denominator SC3 passes. Derive their cursor and slot inventories from the authenticated transcript and policy. Finish A0 equations and physical settlement using policy-dependent geometry. Compare full-size carried equations and opening bindings against pinned C++.
2. Replay the remaining layer and attention groups, then the output head and terminal IOPP, BATT and LIN checks. Discharge every pending relation in transcript order.
3. Validate both full-size profiles through the public authorized verifier. Expand the differential corpus and clear CI failures before closing MIG-01.
4. Complete the shared CPU prover's field masks and tails, session randomness and draw order, then sumcheck and protocol integration. Native model commitment and native inference generation depend on that engine.
5. Complete GPU parity on supported hardware and run final interoperability checks. See the [global migration inventory](GLOBAL-INVENTORY.md).
