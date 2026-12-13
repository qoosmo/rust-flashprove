# MIG-02 CPU field coins checkpoint

The CPU prover can draw Goldilocks elements directly from operating-system
entropy. Each little-endian candidate is admitted only below the field
modulus. The draw replaces rejected candidates with fresh entropy and
returns errors without exposing a partial inventory.

The row tail helper draws base-field or cubic components in the order used
by the encoded oracle. The SEND mask helper draws a cubic table in the same
order and zeros the reserved sample pads on its last real row. The sample
answer path still needs to fill those pads. Indexed session streams and
their draw ledger, transcript writers, and sumcheck generation remain open.

The deterministic fixture exercises both rejected field boundary values and
all 36 components of an upstream three-row SEND mask with two reserved pads.
An OS-backed test commits and opens a mixed oracle using generated tails,
mask coefficients, and leaf salts. The Rust verifier checks its opening.

## Reproduce

Set `upstream` to an upstream checkout at the pinned revision.

```bash
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_mask_oracle.cpp -o "$out/oracle"
"$out/oracle" > "$out/mig02-cpp-masks.txt"
cmp "$out/mig02-cpp-masks.txt" crates/flashprove-prover/tests/fixtures/mig02-cpp-masks.txt
cargo test --release --locked --offline -p flashprove-prover
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```
