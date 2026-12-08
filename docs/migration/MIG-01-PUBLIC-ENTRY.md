# MIG-01 — Public entry and context construction (partial gate)

Reuses `flashprove-walk::native_global_verify::verify` through the public verifier crate. No duplicate cryptographic verifier. The legacy three-file call stays fail closed. The authorized exact-match CLI requires trusted model ID, configuration digest, leaf root and copy. The test-only fixture helper derives these only from hash-checked pinned test fixtures; it is not a production provisioning method.

The public CLI admits only the tested small H821 model geometry and exact-match policy; unsupported profiles return NOT CHECKED, never YES. The research CLI deliberately does not implement upstream's full rejection taxonomy. Public lookup-table digest validation, resource bounds, and general soundness remain open. `YES` here means research acceptance of the admitted exact-match proof; not production certification.

Shared request decoding now reuses the existing `flashprove-format::Request` parser with explicit context. The original 64-token API is preserved. The model-header constructor has a separate context-aware research path for lt=6/10; the verifier-facing constructor remains at lt=6. The four pinned positive fixtures exercise request decoding and candidate header construction; observed header outcomes are recorded below. C++ byte equivalence for newly added contexts has NOT been established.

Remaining full-size blockers identified at b702293: model_embedding::bind_statement and downstream stream geometry; native_link_public (fixed round inventory, stage count, FOLDEQ table v=8); native_key_schedule (fixed LIN and opening inventories); native_first_composition (five links, three pending rows); native_request_schedule (fixed LIN and REQ topology, 35 openings). Full-size profile has lt=10, L=48, table v=11 and longer IOPP stage lists. Clipped-gap requires explicit authorized policy and original result semantics (`WITHIN LIMITS`, not exact `YES`). The original toy false-file and mutation corpus still need equivalent verdict comparison, including the previous independent H/U3/ZZ discrepancy. Do not close MIG-01 from this partial gate.

## Local validation evidence

```text
WORKSPACE_TESTS_PASSED=804
WORKSPACE_TESTS_FAILED=0
REQUEST_DECODING_FIXTURES=4/4
HEADER_CANDIDATE_CONSTRUCTIONS=4/4
accepted-proof REQUEST_DECODED context=64 r=60 e=64
accepted-proof HEADER_CONSTRUCTED bytes=708 context=64
accepted-proof-clipped-gap REQUEST_DECODED context=64 r=15 e=47
accepted-proof-clipped-gap HEADER_CONSTRUCTED bytes=708 context=64
full-size REQUEST_DECODED context=1024 r=23 e=1024
full-size HEADER_CONSTRUCTED bytes=708 context=1024
full-size-clipped-gap REQUEST_DECODED context=1024 r=23 e=1024
full-size-clipped-gap HEADER_CONSTRUCTED bytes=708 context=1024
PUBLIC_CLI_H821=PASS
PUBLIC_CLI_NEGATIVES=6/6
UNSUPPORTED_POSITIVE_FIXTURES=3/3 (NOT CHECKED)
CPP_POSITIVE_ORACLE=NOT_RUN
MIG-01=OPEN
```
