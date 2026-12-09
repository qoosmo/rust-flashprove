# MIG-01 full-size first-layer STACK checkpoint

Baseline `b752e98ebe1035617ef62a2b72754b8b03faddae`. Independent upstream oracle `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`. The same policy-derived layer inventory drives STACK's variable width, panel padding and coefficient reconstruction. Four-layer routed topology is retained; other topologies remain outside this implementation. The exact full-size first group has 23 variables, 6,537,738 allocated cells, 49 fresh hiding coefficients and 37 shown ends. No proof-supplied width or reference trace enters the Rust calculation.

The differential compares the first layer's batching challenge, epsilon, running claim, stack point, shown values, As/Bs, all logical U3 and hidden-slot coefficients and constants of the residual and both affine endpoint rows. The two Rust endpoint rows use the negative of the C++ F.lin orientation. Comparison is diagnostic, not an input to verification. These equations are pending physical REQ settlement, not a public verification verdict.

The next algebraic implementation is GATED (two product reductions and four endpoint bindings), currently stopped at `GATED: G0 transcript boundary`. Full-size public acceptance remains closed. Stable branch `migration/d9a-psc` is unchanged. CI remediation and full differential rejection coverage remain open.

## Execution evidence
```text
PROFILE=full-size
MODEL_STACK_PSC_OK vars=23 ends=37 first_end=2509 next_slot=2546 next_round=1138
MODEL_PANEL_LAYOUT count=18 cells=6537738 domain=8388608 weight_claims=32
MODEL_STACK_SUMMAND_OK panels=18 weights=32 w_d=16
MODEL_PANEL_BINDINGS_OK a_panels=15 b_panels=5 virtual_panels=3 a_terms=184320 b_terms=24192
MIG01_INFERENCE_REPLAY_ERROR: inference algebra: GATED: G0 transcript boundary
STACK_COMPARE Alin_array=184320
STACK_COMPARE Alin_constant=1
STACK_COMPARE Alin_slot=1
STACK_COMPARE As=1
STACK_COMPARE Blin_array=24192
STACK_COMPARE Blin_constant=1
STACK_COMPARE Blin_slot=1
STACK_COMPARE Bs=1
STACK_COMPARE batching=1
STACK_COMPARE end=37
STACK_COMPARE epsilon=1
STACK_COMPARE point=23
STACK_COMPARE row_array=124654
STACK_COMPARE row_constant=1
STACK_COMPARE row_slot=74
STACK_COMPARE running=1
STACK_COMPARE target=1
STACK_CPP_DIFFERENTIAL=PASS values=333311 bits=23 ends=37
PROFILE=full-size-clipped-gap
MODEL_STACK_PSC_OK vars=23 ends=37 first_end=2509 next_slot=2546 next_round=1138
MODEL_PANEL_LAYOUT count=18 cells=6537738 domain=8388608 weight_claims=32
MODEL_STACK_SUMMAND_OK panels=18 weights=32 w_d=16
MODEL_PANEL_BINDINGS_OK a_panels=15 b_panels=5 virtual_panels=3 a_terms=184320 b_terms=24192
MIG01_INFERENCE_REPLAY_ERROR: inference algebra: GATED: G0 transcript boundary
STACK_COMPARE Alin_array=184320
STACK_COMPARE Alin_constant=1
STACK_COMPARE Alin_slot=1
STACK_COMPARE As=1
STACK_COMPARE Blin_array=24192
STACK_COMPARE Blin_constant=1
STACK_COMPARE Blin_slot=1
STACK_COMPARE Bs=1
STACK_COMPARE batching=1
STACK_COMPARE end=37
STACK_COMPARE epsilon=1
STACK_COMPARE point=23
STACK_COMPARE row_array=124654
STACK_COMPARE row_constant=1
STACK_COMPARE row_slot=74
STACK_COMPARE running=1
STACK_COMPARE target=1
STACK_CPP_DIFFERENTIAL=PASS values=333311 bits=23 ends=37
WORKSPACE_TESTS_PASSED=815
WORKSPACE_TESTS_FAILED=0
WORKSPACE_TESTS_IGNORED=5
SMALL_GLOBAL_REGRESSION=2/2
FULL_SIZE_PUBLIC_FAIL_CLOSED=2/2
```
