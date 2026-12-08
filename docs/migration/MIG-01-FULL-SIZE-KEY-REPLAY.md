# MIG-01 — Dynamic KEY native construction and transcript/Merkle replay

Upstream pin 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c. Existing implementation baseline fbff75f. Reuse weight-layout builder (vf_weights_layout.h), WF partition and multiplicity geometry (blocks/frame/wf_units.h, wf_frame.h and blocks/iop/wf.h), LIN sizing (blocks/frame/lin_frame.h), native parameter serialization, and the existing chain/Merkle verifier. Parameter construction now uses the policy-derived layout without applying the inference-specific small-model geometry gate; the original reference_layout wrapper remains unchanged for its other callers. The unrelated fixed inference sizing assertion is removed from the ONCE KEY constructor. Stage counts and Merkle tree identities are derived from canonical plans rather than fixed fixture counts. Existing one-row input-mask, shared split and masks-ahead/ride constraints are preserved. No change to the algebraic KEY verifier or public acceptance API.

The ignored test derives parameters and all opening schedules from policy/layout/scales, checks the independently fingerprinted public ID, verifies three complete hash chains and openings and rejects a corrupted proof. This is **transcript and Merkle replay**, not full algebraic KEY verification. It creates no TestedTable or other authentication receipt. It does not establish full-size WF lookup, BAT, BATT or LIN algebraic discharge. The two small global verifications continue using the real authenticated API. The existing LINK conditional corpus remains a separate validated milestone. Full-size inference, independent C++ execution and total migration remain open.

## Numerical rounding correction

The failed R1 attempt stopped at `JOHNSON_SLACK_ENCLOSED n=32768 k=284 m_lo=202 m_hi=203` followed by an undetermined closeness bound. The exact same-rate provenance resolves the directed-rounding rule in the upstream `codes.h::at_distance` and `real.h::Bound`: for dyadic code rates, the quotient is exactly the driver's m in real arithmetic, but the reference upper endpoint is strictly greater than m unless both the square root and division by m are dyadic. In the bounded equal-rate domain the dyadic case is exactly representable at the upstream 192-bit precision. The candidate search and independent interval certificate now use the same reference-compatible integer. The certificate checks that it lies within the outward binary64 enclosure; unknown-rate/provenance cases retain the conservative enclosure and unresolved decisions still fail closed. No numerical target, query minimality or adjacent Johnson rejection requirement is removed. This is not a complete port of upstream 192-bit arithmetic.

Independent preparatory C++ oracle using pinned `blocks/numbers/real.h` (blob 340901b3b29d434ebec37da1311b8764e120afb2) matched the integer rule on 682 equal-rate cases, including the exact reported 202/203 boundary. This is a test of the rounding rule, not end-to-end C++ verifier equivalence. The Rust known-answer and interval tests are run by this script.

## Mixed SEND correction (R3)

R2 resolved the reported Johnson rounding boundary and reached first LIN SEND. Upstream `blocks/frame/lin_frame.h::lin_sized` gives W a pad mask row when its main rows have insufficient free places. `blocks/iop/send.h::Send::cube` uses max(main_bits, mask_bits)+1 for a mixed message; the fresh fold mask (`blocks/iop/fold.h::fold_mask_notice`) has zero answers and shares W's leaf class. The existing SEND planner now accepts mixed W using the generalized cube helper, without changing sample count, root count, algebraic verifier, or authentication. The full-size W example has main bits 18, mask bits 8, mixed cube bits 19. A regression also covers mask-dominant and single-part messages and invalid shapes.

## Evidence
```text
WORKSPACE_TESTS_PASSED=813
WORKSPACE_TESTS_FAILED=0
REFERENCE_JOHNSON_ROUNDING_REGRESSION=PASS
MIXED_LIN_SEND_CUBE=PASS
KEY_WF_GEOMETRY rows=3076096 column_bits=18 pending=24 masks=85 main_rows=2 own_mask_rows=9 index_mask_rows=1
KEY_NATIVE_PLAN_BYTES once=2015666 shared=8989 second=3309 openings=24 rounds=19
MIG01_KEY_TRANSCRIPT_MERKLE_PASS=full-size
MIG01_KEY_REPLAY_NEGATIVE_PASS=full-size reason=SECOND: Opening { chain: 1279872514, round: 30, tree: 10, offset: 3277912, error: WrongRoot }
KEY_WF_GEOMETRY rows=3076096 column_bits=18 pending=24 masks=85 main_rows=2 own_mask_rows=9 index_mask_rows=1
KEY_NATIVE_PLAN_BYTES once=2015666 shared=8989 second=3309 openings=24 rounds=19
MIG01_KEY_TRANSCRIPT_MERKLE_PASS=full-size-clipped-gap
MIG01_KEY_REPLAY_NEGATIVE_PASS=full-size-clipped-gap reason=SECOND: Opening { chain: 1279872514, round: 30, tree: 10, offset: 3280944, error: WrongRoot }
KEY_WF_GEOMETRY rows=59392 column_bits=11 pending=8 masks=39 main_rows=1 own_mask_rows=7 index_mask_rows=1
KEY_NATIVE_PLAN_BYTES once=434476 shared=5806 second=1839 openings=19 rounds=14
MIG01_KEY_TRANSCRIPT_MERKLE_PASS=accepted-proof
MIG01_KEY_REPLAY_NEGATIVE_PASS=accepted-proof reason=SECOND: Opening { chain: 1279872514, round: 16, tree: 8, offset: 1080032, error: WrongRoot }
KEY_WF_GEOMETRY rows=59392 column_bits=11 pending=8 masks=39 main_rows=1 own_mask_rows=7 index_mask_rows=1
KEY_NATIVE_PLAN_BYTES once=434476 shared=5806 second=1839 openings=19 rounds=14
MIG01_KEY_TRANSCRIPT_MERKLE_PASS=accepted-proof-clipped-gap
MIG01_KEY_REPLAY_NEGATIVE_PASS=accepted-proof-clipped-gap reason=SECOND: Opening { chain: 1279872514, round: 16, tree: 8, offset: 1078656, error: WrongRoot }
KEY_TRANSCRIPT_MERKLE_POSITIVES=4/4
KEY_REPLAY_NEGATIVES=4/4
SMALL_GLOBAL_REGRESSION=2/2
FULL_SIZE_KEY_ALGEBRAIC_AUTHENTICATION=OPEN
```
