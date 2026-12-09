# MIG-02 CPU row encoding checkpoint

Rust can now transform a Goldilocks message row and its supplied tail into an H821 Reed–Solomon codeword in FlashProve position order. The implementation uses the existing validated code geometry and evaluation points. It applies the upstream butterfly ordering in place in the caller's output buffer. It computes twiddles on demand.

Pinned C++ and Rust matched all 100 field symbols, or 800 wire bytes, on four rows covering a constant codeword, a dimension that requires coefficient padding, a full-width dimension, and a wider domain. The Rust tests also evaluated every symbol independently with Horner's rule and checked that invalid input is rejected before writing the output.

This checkpoint implements base-field row encoding. Shared transform tables, batch encoding and oracle assembly, private randomness, and generation of whole proofs remain open.

## Reproduce

Set `upstream` to an upstream checkout at `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`. From this Rust checkout:

```bash
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_encode_oracle.cpp -o "$out/oracle"
"$out/oracle" > "$out/mig02-cpp-encode.txt"
cmp "$out/mig02-cpp-encode.txt" crates/flashprove-iop/tests/fixtures/mig02-cpp-encode.txt
cargo test --release --locked --offline -p flashprove-iop
```
