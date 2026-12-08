# MIG-01 — Dynamic WF algebraic discharge (KEY prefix)

Baseline eff021776018d18a1acfdbd0b957cebc743d5fb9; upstream pin 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c. Reuses native KEY parameter construction and opening schedule, lookup tie/product/leaf reductions, WF multiplicity block placement, SEND shape/pad, PSC mask ledger and generic IOPP FOLD/CS/BASE. Sources: blocks/iop/wf.h (wf_planes_at, wf_pending_row, wf_rows_verify, wf_verify), blocks/iop/lkp.h, blocks/iop/send.h and blocks/iop/fold.h. Derives lookup widths, parts, BAT inventory, stage codes, row and mask dimensions from canonical inputs. Replaces the duplicated flat multiplicity layout with model.blocks and checks physical mask addresses against the existing ledger. The generic lookup leaves reducer now admits the actual plane dimension instead of assuming five.

The ignored test exercises the existing algebraic KEY prefix through WF BASE using each fingerprinted fixture and the actual ONCE transcript/Merkle replay. It retains all pending matrix points and affine targets, without expanding dense matrix vectors in WF-only mode. The production wrapper always executes the full KEY path; its existing small-model BATT/LIN suffix remains the supported geometry. Only cfg(test) can return at the WF boundary or inject a changed BAT target. Two algebraic negative controls alter the computed target after authenticated transcript replay and require the terminal masked linear relation to reject. These are independent of the previous byte corruption tests; no acceptance receipt is created by this isolated path.

Full-size BATT, SHARED/SECOND LIN algebraic discharge and public global acceptance remain open. This is not a claim of full KEY or full verifier migration. The independent C++ execution and general numerical equivalence remain separate obligations.

## Local evidence
```text
WORKSPACE_TESTS_PASSED=813
WORKSPACE_TESTS_FAILED=0
KEY_WF_LOOKUP_COUNTS levels=873 equations=974 masks=34885 endpoints=24 ordinary_rows=980
KEY_WF_ALGEBRAIC_DISCHARGE=PASS stages=4 pending_matrix_claims=24 index_masks_open=207
MIG01_WF_ALGEBRA_PASS=full-size
KEY_WF_LOOKUP_COUNTS levels=873 equations=974 masks=34885 endpoints=24 ordinary_rows=980
MIG01_WF_ALGEBRA_NEGATIVE_PASS=full-size reason=BASE: masked linear relation mismatch
KEY_WF_LOOKUP_COUNTS levels=873 equations=974 masks=34885 endpoints=24 ordinary_rows=980
KEY_WF_ALGEBRAIC_DISCHARGE=PASS stages=4 pending_matrix_claims=24 index_masks_open=207
MIG01_WF_ALGEBRA_PASS=full-size-clipped-gap
KEY_WF_LOOKUP_COUNTS levels=217 equations=278 masks=6573 endpoints=8 ordinary_rows=284
KEY_WF_ALGEBRAIC_DISCHARGE=PASS stages=4 pending_matrix_claims=8 index_masks_open=239
MIG01_WF_ALGEBRA_PASS=accepted-proof
KEY_WF_LOOKUP_COUNTS levels=217 equations=278 masks=6573 endpoints=8 ordinary_rows=284
MIG01_WF_ALGEBRA_NEGATIVE_PASS=accepted-proof reason=BASE: masked linear relation mismatch
KEY_WF_LOOKUP_COUNTS levels=217 equations=278 masks=6573 endpoints=8 ordinary_rows=284
KEY_WF_ALGEBRAIC_DISCHARGE=PASS stages=4 pending_matrix_claims=8 index_masks_open=239
MIG01_WF_ALGEBRA_PASS=accepted-proof-clipped-gap
WF_ALGEBRAIC_POSITIVES=4/4
WF_ALGEBRAIC_NEGATIVES=2/2
SMALL_GLOBAL_REGRESSION=2/2
FULL_SIZE_KEY_BATT_LIN=OPEN
```
