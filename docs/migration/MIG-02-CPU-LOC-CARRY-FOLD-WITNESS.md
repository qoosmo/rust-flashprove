# MIG-02 LOC symbol routing and FOLD witnesses

The CPU opener recovers tree parts from the authenticated file-only suffix
and routes them in oracle request order at each distinct original position.
It projects each position onto the tree's domain, then folds the main and
mask symbols in the order consumed by CS and LOC. Kept main rows retain
member order. Pinned C++ `TreeBook::sort_out` and `single_rows_symbols`
match 30 extension-field symbols across raw routing and folded output,
including short-list reuse, kept rows, and both old and fresh mask symbols.

Group FOLD witness assembly uses the admitted layout offsets to gather
main and old-mask messages and tails, and builds the fresh-mask table
from the hiding polynomial. It folds all six message and tail outputs
using caller-supplied challenges and a fresh tail. Kept main rows remain
in their original oracles. A C++ fixture uses the pinned FOLD primitives
with explicit sparse placement and compares 72 extension-field values
at mask depths zero, one, and three.

## Indexed randomness

The CPU provider derives a ChaCha20 stream context from a caller-supplied
process key and context. It numbers field and byte draws, replays checked
ranges without consuming a draw, and compares held values while skipping
explicit offsets. Rust matches 18 pinned known-answer entries, including
four Goldilocks rejection cases, and tests interleaved numbering, type and
range checks, and mismatch counts. The caller still owns process-key
lifecycle and context uniqueness.

## Reproduce

```bash
upstream="$HOME/Downloads/FlashProve"
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
git -C "$upstream" diff --exit-code HEAD -- blocks
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_loc_opening_oracle.cpp -o "$out/loc"
"$out/loc" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-loc-opening.txt
"$out/loc" carry | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-loc-carry.txt
"${CXX:-g++-15}" -std=c++17 -O2 -DBLK_FIELD=2 -I"$upstream/blocks" \
  crates/flashprove-prover/tests/fixtures/mig02-cpp-fold-witness.cpp -o "$out/fold"
"$out/fold" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-fold-witness.txt
cmp "$upstream/blocks/coins/tests/coin_values.txt" \
  crates/flashprove-prover/tests/fixtures/mig02-cpp-numbered-coins.txt
cargo test --workspace --release --locked --offline
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

The workspace release suite passed 847 tests with zero failures and five
ignored. The prover passed 29 tests. Formatting for touched Rust files and
strict prover Clippy with `--no-deps` passed.

## Remaining integration

Bind the folded symbols to native CS draft generation and admit the
next group. Integrate shared opening counters for cross-chain adoption.
Bind the assembled FOLD witnesses to fresh-mask commitments, coefficient
forms and proof frames. Wire indexed private draws and mask readback into
SEND and FOLD before proof emission.
