# MIG-02 CPU SEND answer checkpoint

`PreparedSendTable::prepare` fills private pad components before commitment
and holds a shared borrow of the resulting CPU messages. Its `row_batch`
view uses those same messages for the existing oracle encoding path.
`answer_send` validates the table geometry and transcript seed inventory,
evaluates each native SEND sample form, and admits the result into the
live `PscSession`. A failed round leaves sample state unchanged. A
prepared pad can be used once, including across sessions.

Six extension-field answers match pinned C++ across four oracle messages.
The vector covers base main, cubic main, cubic mask, a mixed main/mask
message, different code depths, two answer counts and padding beyond the
last real row. The test also checks the session's recorded targets and
rejects reuse across sessions. The release prover suite passed ten tests,
and strict Clippy passed for the prover crate.

The integrated `commit_send` path uses the live tree book's grouping,
draws encoding tails and leaf salts, commits the exact prepared messages,
and registers their oracle IDs only after successful commitment. Its
returned handle carries the commitments and the messages for answering.
The integration test checks a mixed tree opening, sample and mask-ledger
admission, and rollback when commitment fails. The prover suite now
passes eleven tests.

The calling layer will write the roots and answers and derive the SEND
seeds in the active transcript. Indexed randomness, pad readback across
engine transfers, and CPU sumcheck message generation remain open.

## Reproduce

```bash
upstream="$HOME/Downloads/FlashProve"
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
git -C "$upstream" diff --exit-code HEAD -- blocks
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_send_answer_oracle.cpp -o "$out/oracle"
"$out/oracle" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-send-answers.txt
cargo test --release --locked --offline -p flashprove-prover
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```
