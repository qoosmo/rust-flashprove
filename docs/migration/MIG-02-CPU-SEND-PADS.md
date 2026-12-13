# MIG-02 CPU SEND sample pads checkpoint

Before oracle commitment, `flashprove_prover::send::fill_send_sample_pads`
fills reserved positions in the CPU mask table, or in the main table for an
oracle without masks. Every sample receives three uniform Goldilocks
components. A base-field table stores those components in three consecutive
entries. A cubic table stores them in one entry. Only the last real row
changes.

The helper checks the code and complete table inventory, refuses to
overwrite occupied pad positions, and waits for the complete private draw
before writing any entries. The caller still chooses the correct table
and supplies the sampled oracle's answer count. SEND state integration,
answer calculation, and pad readback across engine transfers remain open.

The deterministic vector matches all 168 coefficients of the three
upstream tables. It covers base main, cubic main, and cubic mask placement
on three real rows. The OS-backed mixed oracle test now uses filled pads
and verifies its opening.

## Reproduce

Set `upstream` to the pinned upstream checkout.

```bash
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_send_pad_oracle.cpp -o "$out/oracle"
"$out/oracle" > "$out/mig02-cpp-send-pads.txt"
cmp "$out/mig02-cpp-send-pads.txt" crates/flashprove-prover/tests/fixtures/mig02-cpp-send-pads.txt
cargo test --release --locked --offline -p flashprove-prover
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```
