# MIG-01 — Small-model named clipped-gap verification

Upstream source: pinned 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c, verifier/src/vf_common.h (`acceptancePolicyIsExactMatch`, `policyEmpty`, `aboveClip`, `PolicyNamed`) and verifier/src/cp_verify.cpp (`cpPolicyHeld`, `cpCovered`). The small clipped fixture changes only C, theta, cap in policy.txt relative to accepted-proof. The existing `head_lookup.rs` HeadCoverage and policy equations B2/B3/B4/Z and global KEY/LINK/REQ API are reused, not rewritten.

The caller explicitly names the expected clipped policy independently of the proof, and independently authorizes model ID, configuration, leaf root and copy. No clipped acceptance is reported as YES; the typed receipt distinguishes the covered request tokens from an actual next-token claim. The small fixture covers tokens 16..47, does not cover the next token, and has above-clip bound 1. The bound is not an observed count of clipped tokens.

Scope: small-model H821 named clipped-gap with checked request tokens, step table, shift 8. Next-token-only clipped calls, full-size geometry, broader upstream input-policy validation, the full rejection corpus, general equivalence and production security remain open. No claims of formal soundness. Authorization used in the fixture test is taken from previously fingerprinted reference test data only; actual deployment requires independent provisioning.

## Evidence from this run
```text
WORKSPACE_TESTS_PASSED=808
WORKSPACE_TESTS_FAILED=0
EXACT_MATCH_REGRESSION=PASS
CLIPPED_GAP_CRYPTOGRAPHIC_FIXTURE=PASS
CLIPPED_NEGATIVE_CONTROLS=7/7
CPP_POSITIVE_ORACLE=NOT_RUN
```
