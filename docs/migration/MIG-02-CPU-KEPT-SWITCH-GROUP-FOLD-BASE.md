# MIG-02 CPU kept transfers, group FOLD, compound SEND and BASE

Kept-oracle code-switch preparation copies the retained table into the new
code, clears its new SEND pads, and places the old padding and tails in the
carrying table. Pinned C++ matches 38 output coefficients. Transactional
Rust admission preserves the old sample target and redirects its pad to
the carrying table. The earlier checkpoint covered these operations apart from compound emission.

The standalone group FOLD driver accepts structured claims from the
admitted layout, lowers them over the actual columns, and evaluates kept
terms separately. The indexed driver checks the original claim before
emitting bytes and checks the fresh mask at both FOLD transcript boundaries.
Rust replay checks the final claim using the carried old and fresh masks,
main coefficients and kept terms. Pinned fixtures cover FOLD components.

The indexed compound SEND route draws masks, pads and tails in separate
draft-order phases. Pinned C++ matches seven streams, 120 mask limbs and
30 tail limbs. In the live Rust two-tree case the commitment openings
match direct evaluation. A corrupt tail in the second oracle blocks
answers and sample admission for both. This route covers mask-only
compound SEND.

BASE writes the masking target, draws lambda, and serializes the masked
messages followed by their tails. The 144-byte payload matches pinned
C++ field and transcript arithmetic. Rust also tests the composite
zero-work positions round and Merkle openings, including retry after a
missing commitment. The caller supplies already committed and checked
mask rows. Proof-of-work and complete IOPP frame orchestration remain open.

## Reproduce

Use the upstream revision check and platform compiler setup in
[MIG-02 CPU carry, tree adoption and mask preparation](MIG-02-CPU-CARRY-ADOPTION-MASKS.md).

```bash
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_cs_drafts_oracle.cpp -o "$out/cs"
"$out/cs" kept | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-cs-kept.txt
"$out/cs" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-cs-drafts.txt
"${CXX:-g++-15}" "${send_flags[@]}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 \
  -I"$upstream/blocks" crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-send-batch.cpp \
  -o "$out/send-batch"
"$out/send-batch" | sed 's/ *$//' | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-send-batch.txt
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_base_payload_oracle.cpp -o "$out/base"
"$out/base" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-base-payload.txt
cargo test --workspace --release --locked --offline
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

The workspace release suite passed 864 tests with zero failures and five
ignored. The prover passed 46 tests. Touched-file formatting and strict
prover Clippy passed.

## Compound kept switches and indexed BASE masks

`switch_with_kept` sends the carrying and replacement oracles as one batch,
records their identities in registration order, opens the old trees and
admits the carry atomically. Rust replay covers shared and separate trees,
two answers on one replacement, pad redirection and late failure retry.
C++ parity remains at the component level.

`IndexedBaseMask` draws the main and mask rows, encoding tails and salts
in pinned CPU order. Pinned C++ matches five draw records, the 32-byte
root and the 416-byte opening. Readback checks the held rows before
passing them to the BASE writer. Frame-level mask registration and
one-time spending, work-bearing positions and full IOPP remain open.

```bash
"${CXX:-g++-15}" "${send_flags[@]}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 \
  -I"$upstream/blocks" crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-base-mask.cpp \
  -o "$out/base-mask"
"$out/base-mask" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-base-mask.txt
```

The workspace release suite now passes 866 tests with zero failures and
five ignored. All 48 prover tests, touched-file formatting and targeted
strict Clippy passed.
