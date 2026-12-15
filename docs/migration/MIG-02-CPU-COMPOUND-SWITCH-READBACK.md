# MIG-02 compound switch and indexed mask readback

The no-kept switch driver composes a single carrying oracle's SEND with
a CS or LOC positions round, projected old Merkle openings, and
destination-group admission. CS draws the batching challenge and
returns it to the caller. The driver stages the statement, transcript,
tree registry, proof bytes, and opening counts. A late failure leaves
those resources unchanged. The Rust composition test replays the
rounds and verifies the file-only openings. The pinned C++ vectors
from the earlier checkpoints still cover the individual components.
The composed driver takes position count and work settings from its
caller. Kept-oracle transfers, other oracles in the same SEND, and proof frame wiring remain open.

The indexed standalone FOLD path makes seven coefficient draws, one
encoding-tail draw, and one leaf-salt draw for the test geometry.
Pinned C++ matches all nine stream records, 33 field limbs, the root,
and the serialized opening. The commitment checks readback first.
The integrated FOLD driver still needs readback at the sum and first
round boundaries.

The live indexed SEND route keeps the draw receipt and the same held
mask and tail used for commitment and sampling. It checks readback
before answer emission, including when the answers close with a
positions round. This route supports a single mask-only oracle.
Compound batch draw ordering and frame integration remain open.

## Reproduce

Run the pinned revision and compiler setup in
[MIG-02 CPU carry, tree adoption and mask preparation](MIG-02-CPU-CARRY-ADOPTION-MASKS.md).
It defines `upstream`, `out`, and the Darwin compiler flags in `send_flags`.

```bash
"${CXX:-g++-15}" "${send_flags[@]}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 \
  -I"$upstream/blocks" crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-fold-mask.cpp \
  -o "$out/indexed-fold"
"$out/indexed-fold" | sed 's/ *$//' | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-fold-mask.txt
cargo test --release --locked --offline -p flashprove-prover
cargo test --workspace --release --locked --offline
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

The workspace release suite passed 856 tests with zero failures and five
ignored. All 38 prover tests and strict targeted Clippy passed. The
integrated CS composition was replayed in Rust. Pinned C++ parity for
that composition remains at the component level.

## CS batching handoff

`CommittedSwitch::batch` begins the destination run, checks the planned
row count against the ordered claims, and applies BAT with the challenge
drawn during CS. A wrong count leaves the run open for retry. LOC has no
batching challenge. The composition test independently evaluates the
batched target and checks rejection and retry behavior. All 38 prover
release tests and targeted strict Clippy passed. The new batching
handoff has Rust composition coverage. The existing pinned C++ vectors
cover the switch drafts and input claims.

```bash
cargo test --release --locked --offline -p flashprove-prover
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

## Indexed standalone FOLD transcript

`IndexedFoldRun` checks the committed hiding coefficients and tail before
writing the root and hiding sum. It repeats readback on the held polynomial
and tail before the first quadratic round. The Rust integration test
rejects a mismatched receipt without emitting bytes, then runs a valid
three-round FOLD without consuming private draws. All 39 prover release
tests and targeted strict Clippy pass. The C++ indexed fixture covers
the inputs and commitment. Full group FOLD frame wiring remains open.
