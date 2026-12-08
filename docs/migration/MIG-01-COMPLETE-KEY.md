# MIG-01 — Complete KEY and LINK authentication on the pinned corpus

Baseline 5d29fa15e8efddf85645a23e41fc07aced55576e; upstream pin 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c. Sources: blocks/iop/batt.h (batt_verify, batt_masks), blocks/iop/lin.h (lin_first_rows, lin_eval_row, lin_fold_row, lin_dot_row, lin_adopt, lin_second_tests_verify_on_shape), blocks/iop/{fold,cs,base_case}.h. The existing WF discharge, native parameter generation, and KEY/LINK schedules remain the implementation. BATT aggregates sparse row contributions using the original field arithmetic and the actual policy-derived claim/column counts. Inherited index masks are mapped by their allocated IDs; fresh masks are allocated once. Shared and second LIN proximity loops use the bound shape's stage inventory. The second chain checks the original root/run and projected draw lists, and terminal BASE validates both the masked linear equation and codeword encodings. No reference relation coefficients or proof-generation bytes are used to construct the checks.

The corpus requires real `verify_key` receipts and `verify_leaf` against those receipts, not conditional anchor construction. The negative controls mutate a KEY byte for each fixture and a full-size BATT residual after authenticated replay; test-only injection cannot construct a public receipt. The supported geometry guard still limits KEY to the two pinned model shapes. The public full-size inference acceptance gate is unchanged. Full-size inference, independent C++ oracle, the wider malformed corpus, general numerical equivalence and formal verification remain open.

## Local evidence
```text
WORKSPACE_TESTS_PASSED=813
WORKSPACE_TESTS_FAILED=0
KEY_BATT_LIN_FIRST=PASS claims=24 fresh_masks=37 total_masks=85
KEY_LIN_SHARED=PASS
KEY_LIN_SECOND=PASS
MIG01_KEY_AND_LINK_AUTHENTICATED=full-size
KEY_BATT_LIN_FIRST=PASS claims=24 fresh_masks=37 total_masks=85
KEY_LIN_SHARED=PASS
MIG01_KEY_BATT_ALGEBRA_NEGATIVE=full-size reason=LIN FINAL: BASE linear authentication failed
KEY_BATT_LIN_FIRST=PASS claims=24 fresh_masks=37 total_masks=85
KEY_LIN_SHARED=PASS
MIG01_COMPLETE_KEY_NEGATIVE=full-size reason=KEY second replay: Opening { chain: 1279872514, round: 30, tree: 10, offset: 3277912, error: WrongRoot }
KEY_BATT_LIN_FIRST=PASS claims=24 fresh_masks=37 total_masks=85
KEY_LIN_SHARED=PASS
KEY_LIN_SECOND=PASS
MIG01_KEY_AND_LINK_AUTHENTICATED=full-size-clipped-gap
KEY_BATT_LIN_FIRST=PASS claims=24 fresh_masks=37 total_masks=85
KEY_LIN_SHARED=PASS
MIG01_COMPLETE_KEY_NEGATIVE=full-size-clipped-gap reason=KEY second replay: Opening { chain: 1279872514, round: 30, tree: 10, offset: 3280944, error: WrongRoot }
KEY_BATT_LIN_FIRST=PASS claims=8 fresh_masks=23 total_masks=39
KEY_LIN_SHARED=PASS
KEY_LIN_SECOND=PASS
MIG01_KEY_AND_LINK_AUTHENTICATED=accepted-proof
KEY_BATT_LIN_FIRST=PASS claims=8 fresh_masks=23 total_masks=39
KEY_LIN_SHARED=PASS
MIG01_COMPLETE_KEY_NEGATIVE=accepted-proof reason=KEY second replay: Opening { chain: 1279872514, round: 16, tree: 8, offset: 1080032, error: WrongRoot }
KEY_BATT_LIN_FIRST=PASS claims=8 fresh_masks=23 total_masks=39
KEY_LIN_SHARED=PASS
KEY_LIN_SECOND=PASS
MIG01_KEY_AND_LINK_AUTHENTICATED=accepted-proof-clipped-gap
KEY_BATT_LIN_FIRST=PASS claims=8 fresh_masks=23 total_masks=39
KEY_LIN_SHARED=PASS
MIG01_COMPLETE_KEY_NEGATIVE=accepted-proof-clipped-gap reason=KEY second replay: Opening { chain: 1279872514, round: 16, tree: 8, offset: 1078656, error: WrongRoot }
KEY_AND_LINK_AUTHENTICATED=4/4
KEY_BYTE_NEGATIVES=4/4
KEY_BATT_ALGEBRA_NEGATIVE=PASS
SMALL_GLOBAL_REGRESSION=2/2
FULL_SIZE_INFERENCE=OPEN
```
