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

The calling layer associates prepared messages with the committed roots
and derives SEND seeds from the transcript. It still needs to write the
answer round and integrate indexed randomness and pad readback across
engine transfers. CPU sumcheck message generation remains open.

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
