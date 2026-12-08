# MIG-01 — Dynamic LINK verification

Upstream pin 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c. Source correspondence: `blocks/frame/link_frame.h::link_sized,link_plan`, `blocks/iop/link.h::LinkShape,link_message,steps_verify,test_verify`, `blocks/iop/iopp.h`, `blocks/iop/fold.h`, `blocks/iop/cs.h`. Existing TableGeometry, sizing, IOPP, Merkle, BAT, FOLD, CS and BASE code is reused. No independent second verifier. The public global gate remains unchanged. The native LINK opening schedule now uses generated round positions and the sized stage inventory, not small-model constants. The algebraic replay consumes dynamically sized stages and verifies exact proof consumption and mask lifecycle. Redundant LINK replay inside BAT relation construction is removed. The shared Johnson certificate encloses both counts when the binary64 quotient crosses a single integer boundary; all original security decision gates remain mandatory. Upstream uses an upper-end ceiling in codes.h::at_distance. This change is not a full port of the upstream 192-bit numerical implementation.

The ignored library test isolates the conditional LINK relation on independently fingerprinted reference anchors. It uses a private test-only constructor of TestedTable; no KEY authentication is established by that test and no global acceptance receipt is issued. This test helper is excluded from production builds. Global small-model regression runs the real public API with KEY verification. The two full-size inference fixtures remain globally unsupported. C++ execution, general equivalence, full-size KEY, full-size REQ/LIN, independent H comparison, and the complete negative corpus remain open. No new proof generation or formal theorem is claimed.

## Evidence
```text
WORKSPACE_TESTS_PASSED=810
WORKSPACE_TESTS_FAILED=0
MIG01_LINK_CONDITIONAL_PASS=full-size
MIG01_LINK_NEGATIVE_PASS=full-size reason=Opening { chain: 1280199425, round: 41, tree: 4, offset: 2928192, error: WrongRoot }
MIG01_LINK_CONDITIONAL_PASS=full-size-clipped-gap
MIG01_LINK_NEGATIVE_PASS=full-size-clipped-gap reason=Opening { chain: 1280199425, round: 41, tree: 4, offset: 2928600, error: WrongRoot }
MIG01_LINK_CONDITIONAL_PASS=accepted-proof
MIG01_LINK_NEGATIVE_PASS=accepted-proof reason=Opening { chain: 1280199425, round: 24, tree: 2, offset: 512688, error: WrongRoot }
MIG01_LINK_CONDITIONAL_PASS=accepted-proof-clipped-gap
MIG01_LINK_NEGATIVE_PASS=accepted-proof-clipped-gap reason=Opening { chain: 1280199425, round: 24, tree: 2, offset: 513072, error: WrongRoot }
JOHNSON_BOUNDARY_REGRESSION=PASS
JOHNSON_SLACK_ENCLOSED n=16384 k=551 m_lo=348 m_hi=349
JOHNSON_SLACK_ENCLOSED n=16384 k=551 m_lo=349 m_hi=350
LINK_CONDITIONAL_POSITIVES=4/4
LINK_NEGATIVE_CONTROLS=4/4
SMALL_GLOBAL_REGRESSION=2/2
FULL_SIZE_GLOBAL_ACCEPTANCE=OPEN
```
