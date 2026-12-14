# MIG-02 compound SEND and masked product FOLD

`CommittedSend::write_positions_round` writes the SEND seed roots,
evaluates the shared sample seeds, and closes the answers as the
caller's CS or LOC positions round. The caller supplies the work target
and nonce width from the plan, and a maximum nonce for the search. When
the round requires work, the writer appends the accepted little-endian
nonce immediately after the answer bytes. It returns the post-round
draw for the caller's positions and later challenges.

The pinned C++ comparison covers a salted chain, the 32-byte committed
root, both cubic answers, an eight-bit work target, a two-byte nonce,
the final digest, three position draws and the following field
challenge. The rejected nonce search leaves the chain, proof bytes,
and sample state unchanged, and the same inputs can be retried.

The caller still constructs the CS or LOC opening inventory, emits
the Merkle openings, and settles the carried claims. Proof-file
framing and native commitment and inference proof generation remain
open.

## Reproduce SEND

```bash
upstream="$HOME/Downloads/FlashProve"
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
git -C "$upstream" diff --exit-code HEAD -- blocks
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_send_transcript_oracle.cpp -o "$out/oracle"
"$out/oracle" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-send-transcript.txt
"$out/oracle" positions | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-send-positions.txt
cargo test --release --locked --offline -p flashprove-prover
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

## Masked product FOLD

`FoldHidingPolynomial` uses the pinned mask coefficient order and computes
the hiding polynomial's Boolean cube sum. `MaskedProductSumcheck::write_start`
writes the fresh mask root when it has yet to be sent, writes the hiding
sum, and draws the standalone epsilon challenge. The caller supplies the
fresh root. The sumcheck emits quadratic coefficients for
`U + epsilon * left * right` and returns the two final evaluations and
the final hiding polynomial value.

Pinned C++ matches ten extension-field values across three rounds: the
hiding sum, three pairs of round coefficients, and three next claims.
Rust also checks the equations against direct cube evaluation and tests
both epsilon message layouts and rollback on invalid input.

```bash
# Reuse upstream and out from the SEND commands above.
"${CXX:-g++-15}" -std=c++17 -O2 -DBLK_FIELD=2 -I"$upstream/blocks" \
  crates/flashprove-prover/tests/fixtures/mig02-cpp-masked-product.cpp -o "$out/masked-product"
"$out/masked-product" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-masked-product.txt
rustfmt --edition 2021 --check crates/flashprove-prover/src/{send,sumcheck}.rs
cargo test --workspace --release --locked --offline
```

The workspace release suite passed 838 tests with zero failures and five
ignored. The prover suite passed 20 tests. Targeted formatting and strict
prover Clippy with `--no-deps` passed. Strict Clippy including dependencies
still reports two existing doc-comment lint errors in
`flashprove-iop/src/relation.rs`.

## Existing mask rows and kept rows

`MaskedProductSumcheck::with_existing_rows` adds the prior mask columns and
kept-row inner-product sum to the quadratic kernel. The kernel folds the old
mask on its own low bits and accumulates the remaining challenge factors
for its endpoint. It also tracks the kept-row scale. Pinned C++ matches
23 extension-field values for three main bits and one old-mask bit,
covering the transition between the two domains. Group-level mask gathering,
witness-tail folding, fresh-mask commitments and frame assembly remain open.

```bash
# Reuse upstream and out from the SEND commands above.
"${CXX:-g++-15}" -std=c++17 -O2 -DBLK_FIELD=2 -I"$upstream/blocks" \
  crates/flashprove-prover/tests/fixtures/mig02-cpp-fold-existing-rows.cpp -o "$out/fold-existing"
"$out/fold-existing" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-fold-existing-rows.txt
cargo test --locked --offline -p flashprove-prover --lib sumcheck::
```

## File-only LOC openings

`OpeningLedger::append` takes an already drawn position list and the live
commitments for one tree book. It appends whole-tree openings in ascending
tree order, projects shorter lists, and charges distinct positions per
list to each tree's cumulative hiding budget. A rejected request leaves
the proof bytes and ledger unchanged. The two-tree case matches all
696 opening bytes from pinned C++ and authenticates in Rust. The Rust
tests also cover rejection of partial trees, incompatible commitments,
and budget violations. Opening symbol routing, carried relations,
cross-chain adoption and mask draw-ledger readback remain open.

```bash
# Reuse upstream and out from the SEND commands above.
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_loc_opening_oracle.cpp -o "$out/loc-opening"
"$out/loc-opening" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-loc-opening.txt
cargo test --release --locked --offline -p flashprove-prover --test loc_openings
```

With existing rows and LOC openings included, the workspace release suite
passed 843 tests with zero failures and five ignored. The prover suite
passed 25 tests. Strict prover Clippy with `--no-deps` and formatting for
the touched Rust files passed. Workspace-wide formatting and strict
Clippy still report existing issues outside these changes.
