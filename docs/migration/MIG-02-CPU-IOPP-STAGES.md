# MIG-02 CPU IOPP stage adapters

Registered BASE binds a standalone commitment or a previously sent mask
to the live statement and tree book. It checks numbered draws before
emission and spends the mask once. The standalone root and masking
target share the lambda message. The positions round hashes only the
masked rows and tails, and appends the bounded work nonce before the
file-only openings. BASE and SEND use the same nonce search. The BASE
transaction publishes mask spending, opening counters, transcript and
proof only after all checks succeed.

The IOPP adapters connect an active batched group to standalone indexed
FOLD, register and spend its fresh mask, and return the structured
SingleRows carry and private witness. The terminal adapter converts a
final one-row carrying group into the registered BASE input. The full
IOPP driver still needs planned multi-stage orchestration, including
the masks-ride case where the next mask shares the previous CS message.

## Reproduce

```bash
upstream=/path/to/pinned/FlashProve
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
git -C "$upstream" diff --exit-code HEAD -- blocks
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_base_payload_oracle.cpp -o "$out/base"
"$out/base" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-base-payload.txt
"$out/base" root | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-registered-base-payload.txt
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_send_transcript_oracle.cpp -o "$out/send"
"$out/send" positions | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-send-positions.txt
cargo test --workspace --release --locked --offline
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```

Pinned C++ matches the 176-byte registered BASE lambda message and
masked payload. Rust covers both registration paths, nonce replay,
one-time mask spending, and late failure rollback. The BAT-to-FOLD test
checks the emitted span and the carried witness equation. Terminal row
selection and BASE emission have separate Rust coverage.

The workspace release suite passed 870 tests with zero failures and five
ignored. All 52 prover tests, touched-file formatting and strict targeted
Clippy passed.
