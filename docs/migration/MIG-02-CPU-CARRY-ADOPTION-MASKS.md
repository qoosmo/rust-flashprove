# MIG-02 CPU carry, tree adoption and mask preparation

The opening ledger can adopt a whole sampled tree from another chain.
It preserves the original commitment and tree number for hashing and
shares the cumulative opening counts with the source. Single-list masks
cannot be adopted. Rust and pinned C++ match the 256-byte opening of a
tree adopted under a different local number. The Rust test charges two
short position lists across both chains and rejects a third from either
chain without appending bytes.

A standalone fresh FOLD mask can now be turned into a native CPU oracle
commitment. Rust matches a pinned C++ 32-byte root and the 432-byte
opening at two distinct positions. The commitment and hiding sum feed
the standalone epsilon round. Compound packing and numbered FOLD
provenance remain open.

Indexed SEND draws a single cubic mask table, per-sample pads and its
encoding tail. Readback replays the numbered draws against the held
coefficients. Pinned C++ matches 72 mask limbs, 18 tail limbs, and all
four draw records. Rust rejects independent changes to mask, tail,
pad and registered shape without drawing another stream. Live SEND
must invoke the check on the held tables before emitting answers.
Compound SEND still needs batch-wide draw ordering.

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
"$out/loc" adopt | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-loc-adopt.txt
"${CXX:-g++-15}" -std=c++17 -O2 -DBLK_FIELD=2 -I"$upstream/blocks" \
  crates/flashprove-prover/tests/fixtures/mig02-cpp-fold-commitment.cpp -o "$out/fold"
"$out/fold" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-fold-commitment.txt
```

For indexed SEND, use the following compiler invocation. On Darwin,
the pinned C++ headers require a compatibility definition for
`getrandom`. The deterministic oracle uses fixed process key bytes.

```bash
send_flags=()
if [ "$(uname -s)" = Darwin ]; then
  cat > "$out/getrandom.h" <<'HEADER'
#include <stdlib.h>
#include <sys/types.h>
static inline ssize_t getrandom(void *data, size_t bytes, unsigned flags) {
  if (flags != 0) return -1;
  arc4random_buf(data, bytes);
  return (ssize_t)bytes;
}
HEADER
  send_flags=(-isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -include "$out/getrandom.h")
fi
"${CXX:-g++-15}" "${send_flags[@]}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 \
  -I"$upstream/blocks" crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-send-mask.cpp \
  -o "$out/send-mask"
"$out/send-mask" | sed 's/ *$//' | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-indexed-send-mask.txt
cargo test --workspace --release --locked --offline
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

## Code switching without kept oracles

The CPU carry draft places the main witness and the ordered mask messages
and encoding tails in the new cuts, for both rest-in-main and rest-in-mask
layouts. The uniform room path fills unused coefficient slots while
preserving SEND pad positions. Admission joins the sampled carrying
oracle and adds the ordered claim and generator rows to a candidate
statement. It retains duplicate draws in generator order and commits the
statement only if every row is accepted.

Both layouts match 1,818 extension-field values from pinned C++
`switch_drafts` and `switch_rows`, covering table entries, row targets,
and coefficients. Rust additionally covers rejection before sampled SEND.
Kept-oracle transfer and native SEND/LOC/CS composition remain open.

```bash
# Reuse upstream and out from the opening commands above.
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_cs_drafts_oracle.cpp -o "$out/cs"
"$out/cs" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-cs-drafts.txt
cargo test --release --locked --offline -p flashprove-prover --test cs_carry
```

The workspace release suite passed 853 tests with zero failures and five
ignored. All 35 prover tests passed. Formatting for touched Rust files
and strict prover Clippy with `--no-deps` passed.
