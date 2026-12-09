# MIG-02 CPU oracle commitment checkpoint

Rust can now hash a complete H821 oracle column inventory, compute its Merkle root, and serialize an opening in the upstream wire format. The implementation reuses the existing leaf hash, vertex hash, and opening walk. The previous test tree API remains available.

The pinned upstream C++ prover's `OracleTree` and `write_opening` independently produced the expected 32-byte root and 512-byte opening for an eight-leaf tree. The case includes salt alignment across a hash block, unsorted draws, and a repeated draw. Rust matched both values byte-for-byte, read and verified the opening, and rejected a corrupted sibling digest. Shape and position-list mismatch checks also passed.

The caller supplies canonical field columns and leaf salts. This checkpoint covers CPU Merkle construction and opening serialization. Private coins, row encoding, oracle lifecycle orchestration, commitment and inference proving remain open.

## Reproduce

Use FlashProve upstream revision `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`. From this Rust checkout:

```bash
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_merkle_oracle.cpp -o "$out/oracle"
"$out/oracle" > "$out/mig02-cpp-merkle.txt"
cmp "$out/mig02-cpp-merkle.txt" crates/flashprove-merkle/tests/fixtures/mig02-cpp-merkle.txt
cargo test --release --locked --offline -p flashprove-merkle
```
