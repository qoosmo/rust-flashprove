# MIG-01 — Native inference model geometry and callback construction

Baseline 583e23e4d101b2ebe180004f2b937771416ea3e7, upstream 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c. KEY/LINK remain the authenticated implementations from the baseline. The new construction reuses model tensor declarations, native public lookup forests, smallness Plan and functional reads, callback and frame planners, with dimensions derived from the policy and KL scales. Source correspondence: verifier/src/vf_layers_plan.inc, vf_attention_check.h, vf_output_head_plan.inc, vf_segments.inc, blocks/frame/req_frame.h. Physical layout is checked against independently derived logical dimensions and canonical pad exclusion. The old small array inventory remains an independent regression oracle. No proof messages or pre-exported parameter files serve as semantic geometry inputs.

Supported profiles remain the two pinned model families, exact/clipped. The parameter probe is a construction test only; successful serialization is not transcript equality or proof verification. The full-size production acceptance guard remains unchanged. Full-size inference replay, physical comparison, algebraic discharge, and independent C++ differential verdicts remain open.

## Local evidence
```text
WORKSPACE_TESTS_PASSED=813
WORKSPACE_TESTS_FAILED=0
FIXTURE=full-size
INFERENCE_LAYOUT=PASS segments=25 arrays=227 bytes=399910
INFERENCE_LAYOUT_NEGATIVE=PASS
INFERENCE_CALLBACKS=PASS groups=25 moments=75
FIXTURE=full-size-clipped-gap
INFERENCE_LAYOUT=PASS segments=25 arrays=227 bytes=399910
INFERENCE_LAYOUT_NEGATIVE=PASS
INFERENCE_CALLBACKS=PASS groups=25 moments=75
FIXTURE=accepted-proof
INFERENCE_LAYOUT=PASS segments=5 arrays=44 bytes=53736
INFERENCE_LAYOUT_NEGATIVE=PASS
INFERENCE_CALLBACKS=PASS groups=5 moments=15
FIXTURE=accepted-proof-clipped-gap
INFERENCE_LAYOUT=PASS segments=5 arrays=44 bytes=53736
INFERENCE_LAYOUT_NEGATIVE=PASS
INFERENCE_CALLBACKS=PASS groups=5 moments=15
PARAMETER_PROBE=full-size OPEN
PARAMETER_PROBE=full-size-clipped-gap OPEN
SMALL_GLOBAL_REGRESSION=2/2
FULL_SIZE_INFERENCE=OPEN
```
