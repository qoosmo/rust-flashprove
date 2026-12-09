# MIG-02 CPU encoded oracle assembly checkpoint

The `flashprove-prover` crate joins the base-field row encoder and the oracle commitment builder. It accepts base or cubic main tables and cubic mask tables, each with its caller-supplied encoding tails. It encodes each field component and writes the column inventory directly. Each column contains main symbols in part and row order, followed by mask symbols at the corresponding short position. Caller-supplied salts are then bound to the complete inventory.

The pinned upstream `EngineCpu::commit` and `EngineCpu::open` independently generated the expected roots and openings. Rust matched both 32-byte roots and both serialized openings (440 bytes for a mixed two-part oracle and 192 bytes for a mask-only oracle). Rust decoded and verified both opening files. The mixed case includes positions 0 and 4, which have distinct main symbols and identical mask symbols because the mask depth is two.

The crate covers CPU row encoding, column assembly, and Merkle commitment and opening. Production private randomness, commitment lifecycle and protocol proof generation remain open. The implementation retains complete columns in memory.

## Reproduce

Set `upstream` to an upstream checkout at `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`. From this Rust checkout:

```bash
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_assembly_oracle.cpp -o "$out/oracle"
"$out/oracle" > "$out/mig02-cpp-assembly.txt"
cmp "$out/mig02-cpp-assembly.txt" crates/flashprove-prover/tests/fixtures/mig02-cpp-assembly.txt
cargo test --release --locked --offline -p flashprove-prover
```
