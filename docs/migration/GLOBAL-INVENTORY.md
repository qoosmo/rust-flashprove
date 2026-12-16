# MIG-00 — Global migration and reuse inventory

## Scope and evidence

Target: replace the original executable functionality of FlashProve 0.16.0 with Rust-controlled implementations of commitment generation, inference proving, verification, CPU/GPU execution and application-facing tooling. Lean is retained as the original mathematical reference rather than rewritten. CUDA/BLAS vendor dependencies must be explicit; strict Rust-only kernels versus Rust-controlled CUDA is an unresolved implementation decision. Python tooling is inventoried for retain/adapt/port rather than silently omitted. New formal proofs and optimization beyond functional parity are separate programs.

- [Pinned upstream](https://github.com/anthropics/FlashProve/tree/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c): `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`.
- [Rust baseline](https://github.com/qoosmo/rust-flashprove/tree/2d676e84ece4379e23e67a10206bd9df138b9942): `2d676e84ece4379e23e67a10206bd9df138b9942`; tested implementation 913eb40.
- [Existing Proof Atlas](https://github.com/qoosmo/proof-atlas/tree/5f480d9f0ff514e31f6bb574abb0e9fc67152cd8/cases/flashprove): `5f480d9f0ff514e31f6bb574abb0e9fc67152cd8`; same upstream revision; 1609 mapped regions, 788 edges. All 997 inventory blob hashes matched upstream. Static map is not proof of exhaustive reachability.
- Selected upstream ledger: 1111 paths, including all 427 non-test C/C++/CUDA source files in blocks, prover, verifier and weight_sums. Rust reuse ledger: 234 source, script and workflow paths. 91 file-specific candidate mappings; other candidates are group-level search hints, not validated symbol equivalence.
- Both recursive Git trees returned non-truncated. All referenced Rust paths exist. No new Rust build or test was run for this documentation-only inventory.
- File coverage is not implementation coverage. No defensible completion percentage yet; previous 30–35% estimate was not measured. A percentage requires operation-level gates and an agreed denominator.

## Recovered work: preserve and reuse

Clean [D9-C6.26 settlement](https://github.com/qoosmo/rust-flashprove/blob/2d676e84ece4379e23e67a10206bd9df138b9942/docs/D9-C6.26-MIGRATION-SETTLEMENT.md): 799 workspace tests, native KEY/LINK/REQ for one H821 fixture, all three native parameter serializations (905,477 bytes), initial statement and 35 opening schedule entries exact, 8 inference and 24 global negative cases, 20.708 s full global verify. These are observations from the recorded clean fixture run, not proof of general equivalence. Preserve that baseline.

| Existing module | Reuse contract |
|---|---|
| flashprove-field | Fp/Ext3 and canonical bytes; do not assume GPU transforms. |
| flashprove-transcript | H821 hashes, first-query records, transcript and public challenges; not private coin generation. |
| flashprove-merkle | leaf_digest, vertex, position list, opening verification and parsing; tree building and opening writing must be assessed separately. |
| flashprove-iop | Codes, tensors, MLE, Statement, TreeBook, SEND/BAT/FOLD/CS/FOLDEQ/PSC/LIN, lookup and range relations. Reuse mathematical operators; verifier reductions are not prover message generation. |
| flashprove-walk | Native sizing, code inventory, shapes, parameter/statement/schedule construction, KEY/LINK/REQ and global authorization. Reuse canonical constructors where generation semantics match. |
| native_global_verify.rs | Actual global API, validated on reference fixture. |
| flashprove-verifier and flashprove-cli | Both still fail closed at public verify command. Wire actual global API; do not create another verifier. |
| scripts and CI | Keep existing differential harnesses, byte comparators, mutation tests, source instrumentation and clean baseline. |
| Proof Atlas | Reuse canonical map, source inventory, commitment and online prover maps, encoding, coins and GPU maps. Retrieve existing region IDs and exact source before coding; do not redo static atlas. |

## Major gates, in dependency order

| Gate | Implementation | Acceptance requirement |
|---|---|---|
| MIG-01 | **In progress.** Authenticated replay and public acceptance on all four pinned profiles. Earlier full-size checks covered STACK, panel bindings, GATED and the [C++-matched SEMANTICS equations](FULL-SIZE-SEMANTICS-CHECKPOINT.md). The research branch extends physical REQ and G0 carry through A0 digit replay, ZZ/BZ binding construction and settlement sizing, plus U3 projections, endpoint bindings and full-size A0 physical equation admission, BAT, FOLD and code-switch carry into G1, and C++-matched G1 product, leaf and public padding-join, LINE, token, STACK, GATED and SEMANTICS reconstruction. Both full-size G1 non-embedding merges match pinned C++ through round 5076. The G1 inventory and policy-sized gamma are compared against pinned C++ on both fixtures. Both full-size G1 pending LIN admissions match pinned C++ on row span, column point, target and mask binding. Both G1 smallness receptions match pinned C++ on every trit and all nine matrix geometries through round 5081. The full-size G1 digit forest matches pinned C++ through round 5827 on both fixtures. Both G1 smallness claim inventories and ZZ/BZ bindings match pinned C++ through round 5828. Both fixtures match pinned C++ on G1 functional reads and matrix ties at round 5828, with full U3 coverage. Both full-size G1 ordered settlements match pinned C++ on the affine and U3 batch at round 5828. Both full-size G1 physical REQ equations match pinned C++ on all 17 normalized array terms. Both full-size G1 live REQ admissions match pinned C++ at round 5828. G1 BAT matches pinned C++ on ordered input targets, challenge, output target and masks, and main and kept form evaluations. Both full-size G1 FOLD replays match pinned C++ on polynomials, final target, carried mask coefficients and form evaluations. Both full-size G1 code switches match pinned C++ on draws, opened symbols and A1 admission. Both full-size A1 lookup forests match pinned C++ through the root ties and key and table product levels. Both A1 leaf reductions match pinned C++ on the leaf and multiplicity-bit coefficients through round 6824. Both A1 score reductions match pinned C++ on FM and FD through round 6861. Both A1 value handoffs match pinned C++ on E, VPM and VPD through round 6913. Both A1 maxima reductions match pinned C++ through round 6986. All 909,312 A1 functional-read coefficients match pinned C++ on each fixture. A1 smallness matches pinned C++ on five matrix geometries and every received trit through round 6991. The A1 digit forest matches pinned C++ through round 7707. Both A1 ZZ/BZ bindings and the settlement inventory match pinned C++ through round 7708. The full-size A1 physical request and live admission match pinned C++ across both fixtures at round 7708. A1 BAT matches pinned C++ on its ordered inputs and output relation at round 7708. A1 FOLD matches pinned C++ through round 7717. The A1 code switch matches both pinned C++ traces and admits G2 at round 7719. G2 lookup and multiplicity planes match pinned C++ through round 8765. The G2 public padding join matches both pinned C++ fixtures at round 8765. G2 LINE, token, STACK, GATED and all 439 SEMANTICS equations match pinned C++ through round 8911. Both G2 weight merges, ordered factors and pending LIN match pinned C++ through round 8933. G2 smallness, functional reads, ordered and physical settlement, live admission, FOLD and code switch match pinned C++. Both full-size fixtures enter A2 at round 9697 and its lookup matches through round 10630. A2 leaf, score, value and maxima match pinned C++ through round 10843. A2 physical settlement, live admission, FOLD and code switch match both pinned C++ fixtures. G3 is admitted at round 11576. All 24 body groups replay on both full-size fixtures. The final A11 FOLD, head code switch and head lookup product trees match pinned C++. The head leaves and all three U3 plane claims match pinned C++ through round 47370 on both fixtures. Head normalization matches pinned C++ through round 47452 and all eight smallness matrices and 2,649,984 trits per fixture match through round 47457. Both full-size head digit forests and all four ZZ/BZ bindings match pinned C++ through round 48203. The functional weights, four endpoints and 22 ledger equations match pinned C++ on both fixtures. The head policy equations, lookup join, 93 projected reads and eight matrix ties match pinned C++ through round 48225. The ordered batch of all 297 head claims matches pinned C++. Both full-size fixtures match on physical head REQ, live admission, BAT and FOLD through round 48236. The head pending LIN coefficients and external mask binding match pinned C++. Terminal localization matches pinned C++ at round 48237 on both fixtures. Both full-size fixtures discharge terminal IOPP through BASE at round 48270, then reconstruct BATT at round 48271 from all 13 live claims. The 83 BATT field elements and all three request-chain lengths match pinned C++ on each fixture. Final LIN checks 88 BASE encodings and settles 36 groups per fixture. The public Rust exact and clipped-gap verdicts match pinned C++. The original 20 full-size rejection cases and the 22 added boundary cases match pinned C++. Both full-size public controls pass. The extended small exact corpus passes 80/80, including 79 rejections and its positive control. G0–G11 match 55,228,444 normalized physical factor coefficients per fixture. A3–A11 match 2,388,213,720 logical physical cells and 37,710 mask coefficients per fixture. A2 BAT matches 3,295 ordered targets and 8,192 masks per fixture. The release workspace passed 816 tests with five ignored, and formatting and strict Clippy pass. See the [handoff](HANDOFF.md). | Extend the corpus to the remaining mutation scenarios and additional request shapes, then run it in CI before closing MIG-01. See [STACK checkpoint](FULL-SIZE-STACK-CHECKPOINT.md) and [small-model rejection differential](AUTHORIZED-REJECTION-DIFFERENTIAL.md). |
| MIG-02 | **CPU encoding, commitments and private coefficient preparation validated.** Rust builds oracle commitments, serializes openings and [encodes Goldilocks rows](https://github.com/qoosmo/rust-flashprove/blob/a11848600af9a9bf7c899f52a591a75672382b14/docs/migration/MIG-02-CPU-ROW-ENCODING.md) against pinned C++ vectors. Encoded-row assembly and [OS leaf salts](https://github.com/qoosmo/rust-flashprove/blob/864a50bf8aa0da1907ad1873ff7deab4e413df91/docs/migration/MIG-02-CPU-LEAF-SALTS.md) passed pinned checks. | [Field coins, encoding tails and SEND masks](https://github.com/qoosmo/rust-flashprove/blob/63d88ed16cd5269946cfc3565f74edb54ffd1177/docs/migration/MIG-02-CPU-FIELD-COINS.md) and [SEND sample pad placement](https://github.com/qoosmo/rust-flashprove/blob/9d424b902179b9369e3f2422f36f3e1f9b224acb/docs/migration/MIG-02-CPU-SEND-PADS.md) match pinned C++ vectors. The CPU batch commits tables, registers oracle IDs, and writes standalone and compound SEND boundaries. Pinned C++ matches compound SEND, file-only LOC openings, and quadratic FOLD for one main product with fresh and existing mask and kept-row terms. LOC routing, group FOLD message and tail assembly, and indexed field and byte streams now match pinned vectors. The no-kept CS carry and admission rows, adopted opening bytes and counters, standalone fresh FOLD commitment, and single-oracle indexed SEND readback now match pinned C++. The compound no-kept switch passes Rust replay and rollback. Indexed standalone FOLD matches pinned C++ and live single-oracle SEND verifies draw provenance. Indexed standalone group FOLD lowers structured claims. Indexed mask-only compound SEND, kept-oracle CS preparation and admission, and BASE payload and zero-work openings are validated within their respective scopes. Compound kept switches and indexed BASE mask commitments are validated. Registered BASE and standalone IOPP stage adapters have pinned component parity and Rust replay coverage. The planned multi-stage IOPP driver for groups without kept members and masks carried by CS passes pinned C++ verification of Rust-generated three-stage proofs. Fifty-five prover tests pass. [Multi-stage IOPP checkpoint](https://github.com/qoosmo/rust-flashprove/blob/656045abb6b6009aa7ba0c299519f837938d82fb/docs/migration/MIG-02-CPU-IOPP-STAGES.md). [IOPP stage checkpoint](https://github.com/qoosmo/rust-flashprove/blob/b4fbee2a9cd24cceb9f12ae292e7e4c1edd245da/docs/migration/MIG-02-CPU-IOPP-STAGES.md). [Checkpoint and reproduction commands](https://github.com/qoosmo/rust-flashprove/blob/5eebda41e53bd658c23ff35e5f279a12229009ea/docs/migration/MIG-02-CPU-KEPT-SWITCH-GROUP-FOLD-BASE.md). The no-kept CS handoff batches destination claims with a checked row count. Mixed SEND private draw integration and proof frame wiring remain open. [Compound switch checkpoint](https://github.com/qoosmo/rust-flashprove/blob/b69dba76dc01e7eeec5dc15920da270fd85c131f/docs/migration/MIG-02-CPU-COMPOUND-SWITCH-READBACK.md). [Checkpoint and reproduction commands](https://github.com/qoosmo/rust-flashprove/blob/aa79f4b5daba15b6aeaf1c631a8a585fedc1992d/docs/migration/MIG-02-CPU-CARRY-ADOPTION-MASKS.md). [Checkpoint and reproduction commands](https://github.com/qoosmo/rust-flashprove/blob/3b0bacf2443411469df2d918a4888c17a3c7f22c/docs/migration/MIG-02-CPU-LOC-CARRY-FOLD-WITNESS.md). [CPU compound SEND and masked FOLD checkpoint](https://github.com/qoosmo/rust-flashprove/blob/6bed4ed896b70a9c8cc2618c5d2db034aea3b926/docs/migration/MIG-02-CPU-COMPOUND-SEND-FOLD.md). See the [CPU oracle checkpoint](https://github.com/qoosmo/rust-flashprove/blob/fffe928284760be1051aeeee116ae75832f4b51f/docs/migration/MIG-02-CPU-ORACLE-COMMITMENT.md). |
| MIG-03 | cp_commit native | Reuse configuration/layout/KEY/LINK plans and verifier. Load and check weights, encode/mask tables, create anchor and leaves, emit KEY/LINK proofs and published ID. Both C++ and Rust accept newly generated commitment. |
| MIG-04 | cp_prove native | Reuse plans, shapes, public relations and CPU engine. Generate forward values/witnesses, masked PSC, lookup/range/IOPP/LIN, weight openings and proof bytes. Both C++ and Rust accept freshly produced proofs across supported requests and model configurations. |
| MIG-05 | GPU backend and full-size parity | CPU reference differential; device encode/evaluate/fold/tree, field, GEMM, attention, weight streaming, memory/stream/event lifetimes. End-to-end validation on NVIDIA H100-compatible environment. Mac alone cannot validate CUDA. |
| MIG-06 | Full integration and settlement | Commit/prove/verify CLI, serving, file lifecycle, batching, calibration and weight sums, original suite and full interoperability. No unresolved in-scope operations. |

MIG-01 and MIG-02 can be worked in parallel while keeping the baseline. MIG-03 and MIG-04 depend on shared generation engine. MIG-05 can begin independently but cannot close without hardware. GPU backend choice does not excuse missing protocol logic.

## Source packages

| ID | Source prefix | Role | Provisional disposition |
|---|---|---|---|
| B01 | `blocks/field/` | Field and MLE arithmetic | REUSE_REVIEW |
| B02 | `blocks/code/` | Code geometry, cosets and encoding | PARTIAL_REUSE |
| B03 | `blocks/hash/` | Domain hashes and work | REUSE_REVIEW |
| B04 | `blocks/chain/` | Transcript and session | REUSE_REVIEW |
| B05 | `blocks/tree/` | Merkle trees and openings | PARTIAL_REUSE |
| B06 | `blocks/coins/` | Private coins and masks | PRIVATE_GENERATION_OPEN |
| B07 | `blocks/engine/` | CPU proving engine | GENERATION_OPEN |
| B08 | `blocks/iop/` | Shared protocol algebra | PARTIAL_REUSE |
| B09 | `blocks/frame/` | Protocol frames and construction | PARTIAL_REUSE |
| B10 | `blocks/numbers/` | Code allocation and security sizing | REUSE_REVIEW |
| B11 | `blocks/toy/` | CPU toy proof generation and tests | PORT_TEST_OR_GENERATOR |
| V01 | `verifier/src/` | Model verifier and acceptance | FIXTURE_PATH_VALIDATED_ONLY |
| C01 | `prover/weights_commitment/` | GGUF, integer conversion and range checks | GENERATION_OPEN |
| C02 | `prover/hash_commitment/` | Committer, anchor and leaf, masks and weight opening | GENERATION_OPEN |
| P01 | `prover/prover/` | Forward pass, witnesses, batching, service | GENERATION_OPEN |
| P02 | `prover/attn/` | Attention forward and proof emission | GENERATION_OPEN |
| P03 | `prover/head/` | Head normalization, logits and proof emission | GENERATION_OPEN |
| P04 | `prover/hiding/` | Private masks, sumcheck and lookup generation | GENERATION_OPEN |
| P05 | `prover/weights_blocks/` | Quantized storage, decoding and weight evaluation | GENERATION_OPEN |
| P06 | `prover/common/` | Shared host/GPU utilities and key lifecycle | PARTIAL_REUSE |
| P07 | `prover/second_writing/` | Independent private random streams | PRIVATE_GENERATION_OPEN |
| P08 | `prover/longrow/` | Long-row coin reference | PRIVATE_GENERATION_OPEN |
| G01 | `prover/engine/` | GPU engine, memory, encoding, folds and trees | GPU_BACKEND_OPEN |
| G02 | `prover/field/` | GPU field and transforms | GPU_BACKEND_OPEN |
| A01 | `weight_sums/` | Weight statistics | PORT_OR_ADAPT |
| A02 | `driver/` | Service driver | PORT_OR_ADAPT |
| A03 | `integrations/` | Middleware and vLLM | PORT_OR_ADAPT |
| A04 | `scales/` | Calibration and policy tables | PORT_OR_ADAPT |
| A05 | `tools/` | Auditors, parser and Lean adapters | PORT_OR_ADAPT |
| A06 | `examples/` | Reference fixtures and end-to-end routes | KEEP_REFERENCE_OR_ADAPT |
| A07 | `tests/` | Upstream tests and oracles | PORT_TEST_OR_KEEP_ORACLE |
| A08 | `toy/` | Toy models and masks | PORT_TEST_OR_KEEP_ORACLE |

A00 is ancillary build/suite/support. Every file has one primary package; shared use by multiple executables is expected. FILE_CANDIDATE means a specific module to inspect, not a port-complete claim. GROUP_CANDIDATE is only a reuse search hint. GENERATION_OPEN means no validated generation path demonstrated, not that zero code can be reused.

## No-double-work execution contract

1. Use the atlas region IDs in the upstream ledger and the pinned Atlas source to recover prior mappings, guards, and dependency edges. Resolve missing compile reachability with original build variants.
2. Inspect candidate Rust functions and tests. At symbol level record REUSE_UNCHANGED, ADAPT, IMPLEMENT_MISSING, RETAIN_DEPENDENCY, NOT_APPLICABLE or UNRESOLVED. One source file can contain both existing verifier logic and missing prover logic.
3. Preserve existing native constructors; separate public challenge reconstruction from secret randomness and witness generation. Never reimplement a validated operation merely to place it in a new crate.
4. Implement one consolidated major gate; local tests for changed functions, independent differential tests and global regression at gate closure. Record actual commit, test, supported domain and remaining limitations.
5. Final migration closure requires all in-scope operations resolved and workflows passing. Do not mark proof soundness, formal equivalence, side-channel safety or performance parity from fixture evidence.

## Interoperability

| Generator | Original C++ verifier | Rust verifier |
|---|---|---|
| Original C++/CUDA | Reference | One H821 positive fixture and Rust rejection tests; broader parity open |
| Rust CPU | Open | Open |
| Rust GPU | Open | Open |

## Whole upstream tree by root

| Root | Blob count | Treatment |
|---|---:|---|
| `.clang-format` | 1 | Repository, build, license or ancillary asset |
| `.gitignore` | 1 | Repository, build, license or ancillary asset |
| `AGENTS.md` | 1 | Repository, build, license or ancillary asset |
| `LICENSE` | 1 | Repository, build, license or ancillary asset |
| `NOTICE` | 1 | Repository, build, license or ancillary asset |
| `PUBLISHED-WORKS.md` | 1 | Repository, build, license or ancillary asset |
| `README.md` | 1 | Repository, build, license or ancillary asset |
| `SECURITY.md` | 1 | Repository, build, license or ancillary asset |
| `SUITE.md` | 1 | Repository, build, license or ancillary asset |
| `THIRD_PARTY.md` | 1 | Repository, build, license or ancillary asset |
| `VERSION` | 1 | Repository, build, license or ancillary asset |
| `blocks` | 275 | Ledger tracked |
| `docs` | 39 | Retain reference |
| `driver` | 5 | Ledger tracked |
| `examples` | 86 | Ledger tracked |
| `guide` | 9 | Retain reference |
| `integrations` | 108 | Ledger tracked |
| `lean` | 29654 | Retain pinned Lean formal reference |
| `licenses` | 47 | Retain reference |
| `paper` | 2 | Retain reference |
| `prover` | 440 | Ledger tracked |
| `requirements.in` | 1 | Repository, build, license or ancillary asset |
| `requirements.txt` | 1 | Repository, build, license or ancillary asset |
| `run_suite.py` | 1 | Repository, build, license or ancillary asset |
| `run_suite_test.py` | 1 | Repository, build, license or ancillary asset |
| `scales` | 17 | Ledger tracked |
| `tests` | 21 | Ledger tracked |
| `tools` | 38 | Ledger tracked |
| `toy` | 3 | Ledger tracked |
| `verifier` | 104 | Ledger tracked |
| `weight_sums` | 10 | Ledger tracked |

Core source counts: blocks=104, prover=293, verifier=29, weight_sums=1. These are file counts, not a completion percentage.

## Artifacts and next operation

- [UPSTREAM-LEDGER.tsv](UPSTREAM-LEDGER.tsv): source hashes, atlas region IDs, work packages, provisional dispositions, candidate Rust paths, evidence requirements.
- [RUST-REUSE.tsv](RUST-REUSE.tsv): source and test reuse ledger with reverse mappings.
- [INVENTORY-BASELINE.json](INVENTORY-BASELINE.json): reproducible pins and counts.
- [Proof Atlas canonical map](https://github.com/qoosmo/proof-atlas/blob/5f480d9f0ff514e31f6bb574abb0e9fc67152cd8/cases/flashprove/map.json), [source inventory](https://github.com/qoosmo/proof-atlas/blob/5f480d9f0ff514e31f6bb574abb0e9fc67152cd8/cases/flashprove/source-inventory.json), [commit map](https://github.com/qoosmo/proof-atlas/blob/5f480d9f0ff514e31f6bb574abb0e9fc67152cd8/cases/flashprove/commit-human-map.md), [online prover map](https://github.com/qoosmo/proof-atlas/blob/5f480d9f0ff514e31f6bb574abb0e9fc67152cd8/cases/flashprove/online-prover-human-map.md), [GPU map](https://github.com/qoosmo/proof-atlas/blob/5f480d9f0ff514e31f6bb574abb0e9fc67152cd8/cases/flashprove/h5-gpu-execution-map.md). Retained in place.

Continue MIG-01 with position-derived full-size mutations and additional request shapes. In parallel, connect native IOPP and mixed SEND draw provenance in a small proof frame. Verify it with Rust and C++ before scaling up. MIG-03 through MIG-06 remain open. The [formalization inventory](FORMALIZATION-INVENTORY.md) tracks Lean replay and Rust refinement separately.
