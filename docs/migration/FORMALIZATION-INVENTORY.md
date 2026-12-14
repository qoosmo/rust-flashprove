# FlashProve formalization inventory

The pinned upstream Lean library already contains a protocol model, honest
prover definitions, a verifier, and proofs about those objects. The remaining
formal work for the Rust migration is to connect Rust execution and I/O to
that model and to define which deployment properties the proof must cover.
Treat this work as a separate track from the implementation migration.

## Baseline and validation

| Measure | Result |
| --- | --- |
| Upstream source | `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c` |
| Rust checkpoint inspected | `90623de202aebec5b4f70907118bbcfdb3684d7e` |
| Tracked upstream Lean source files | 29,563 under `lean/` |
| Tracked Rust-repository Lean source files | 0 |
| Local Lean toolchain | Lean 4.29.1 and Lake 5.0 on Darwin arm64 |
| Source tree and words checks | Passed on 29,550 library files and 13 separate asking files |
| Import reachability rerun | Stopped during transitive traversal on this host. No local verdict. |
| Stored full-size configurations | 90 source comparisons passed, including 11 comparisons against example files |
| Stored-configuration checker controls | 153 changes produced the expected outcomes |
| Kernel replay at this checkout | Pending |
| Rust-to-Lean execution refinement | Open |

The local upstream Lean and Lean-verifier tool tracked sources matched
the pinned commit. The tracked file count includes source-only checks. The stored-configuration
check compares Lean source with the two stored policy, layout and scale
file sets. Its evidence is limited to source-level consistency.

The upstream full replay reported **29,549 compiled modules and 592,112
audited declarations** at the pre-addition source digest. Upstream compiled
and audited the added executable-correspondence module separately, including
its four theorems. A fresh replay should record the module and declaration counts at its own source digest. This host had no `lean/.lake` dependency or build cache. The
upstream executable-verifier recipe targets Linux x86-64, and its documented
build and runtime resource requirements make it a separate validation job.

[Lean library](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/lean/README.md),
[recorded proof checks](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/lean/CHECK-RESULTS.md),
[checking instructions](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/lean/CHECKING.md),
[Lean executable verifier](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/tools/lean-verify/README.md).

## Existing proofs and coverage boundaries

| Claim | Pinned anchor | Scope |
| --- | --- | --- |
| Exact-match soundness | `VerifierAndGoals.AtTheName.sound_of_verify_at`, `Johnson/Goal/Skeleton/SoundOfVerifyAt.lean` | Lean verifier under the theorem's public-setup, in-scope and random-oracle hypotheses |
| Soundness and binding, completeness, zero knowledge and reply limits | `sound`, `soundAndBinding`, `completeOnCanServe`, `zeroKnowledgeOnCanServe`, `refusedHandsOutNoProof`, `repliesFit` | Six fields of the compiled Lean protocol at exact match. Completeness and zero knowledge apply to the named honest provers under the stated serving conditions. |
| Clipped-gap soundness | `soundUnderPolicy_of_verify_at`, `Johnson/Goal/Skeleton/SoundOfVerifyPolicy.lean` | The accepted output meets the stated policy, at the extractor's weights, within the theorem's hypotheses and error bound |
| Executable Lean verdict | `verdictOf_eq_leanVerifier`, `AtFullSide/Face/ExecutableVerifierIsLeanVerifier.lean` | Correspondence for admitted inputs and public setup. The runner supplies parsed input and evaluates the concrete hash instantiation. |

The executable correspondence reaches a Lean function. Its invocation
has an external parser and an execution toolchain in the trusted base.
The compiled protocol's random-oracle theorem and the BLAKE2b executable
instantiation are separate claims. The theorem statements bound a protocol
experiment. The fixture results independently exercise implementations.

Rust's `verify_authorized` and `verify_authorized_clipped` enter the
native verifier through `crates/flashprove-verifier/src/authorized.rs`.
The native verifier's trusted authorization and KEY, LINK and request
checks are represented by `crates/flashprove-walk/src/native_global_verify.rs`.
The Rust checkpoint records successful C++ fixture differential coverage.
A Rust acceptance-refinement theorem, a Rust honest-prover realization
theorem, and implementation-side leakage arguments are open.

[theorem statements and hypotheses](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/lean/THEOREM.md),
[limits](https://github.com/anthropics/FlashProve/blob/9e2bdd8ff5bf9c62f18263d7dac189b0400b260c/lean/LIMITS.md),
[migration checkpoint](HANDOFF.md).

## Dependency order

1. Pin the supported Rust geometries, H821 byte format, policy modes,
   authorization input and externally visible claim for each public
   verifier entry point. Record which hypotheses of the Lean exact-match
   and clipped-gap theorems these inputs must establish.
2. Reproduce the pinned proof audit on a suitable build host. Record the
   module counts, source digest, theorem statements and axiom allowlist.
   Run the Linux x86-64 Lean verifier's stored exact and clipped-gap cases
   as executable reference controls. Keep the Rust, C++ and Lean verdict
   evidence tied to the same fixture and public-file hashes.
3. Define a Rust-to-Lean abstraction relation for decoded field elements,
   canonical serialization, transcript draw order, Merkle openings and
   authenticated public inputs. Prove local preservation across the
   parser and KEY, LINK and request composition. Connect the results to
   native public acceptance for both policy modes. For soundness transfer,
   the goal is that every Rust acceptance yields the corresponding Lean
   acceptance under an explicit translation and stated hypotheses.
   Same-byte acceptance parity is an additional interoperability property.
4. Connect native commitment and inference proof generation to the
   specified honest provers. Verify witness semantics, coin consumption,
   probability model and output bytes. This depends on the corresponding
   MIG-02 through MIG-04 implementations, and GPU equivalence depends
   on the CPU reference plus the device backend.
5. Scope implementation zero knowledge separately. Define the observable
   behavior and list assumptions about randomness, batching, repeated
   commitments, serialization, timing and side channels. State and prove
   any deployment guarantees that the selected endpoint requires.

Steps 1 and 2 can proceed alongside implementation. The numeric scope
for future progress reporting should count closed proof obligations
against a reviewed list, rather than files, declarations or fixtures.

## Reproduce the reference checks

Run the source checks from the pinned upstream checkout:

```bash
cd "$UPSTREAM/lean"
test "$(git rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
git diff --exit-code HEAD -- . ../tools/lean-verify
git ls-tree -r --name-only HEAD -- . | awk '/\.lean$/ {n++} END {print n}'
lake --version
python3 -B scripts/check.py --digest
python3 -B scripts/check.py --only tree,words
# Run the transitive import check when resuming the full proof audit.
python3 -B scripts/check.py --only imports
python3 -B scripts/check_stored_examples.py . ../examples
python3 -B scripts/check_stored_examples.py . ../examples --self-test
```

For a fresh kernel replay, provision the package cache with
`lake exe cache get` and run `python3 -B scripts/check.py` on a suitably
sized build host following the pinned checking instructions. On Linux
x86-64, follow the pinned Lean verifier build instructions, then compare
both full-size profiles:

```bash
cd "$UPSTREAM"
for profile in full-size full-size-clipped-gap; do
    fixture="examples/$profile"
    tools/lean-verify/lean_verify.sh "$fixture/config" "$fixture/ivk" \
        "$fixture/example.req" "$fixture/example.y" "$fixture/example.proof" \
        "$fixture/ID.txt"
done
```
