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
final one-row carrying group into the registered BASE input. The multi-stage driver below uses these adapters for standalone and
riding masks.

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

## Multi-stage CPU driver

The driver runs the planned initial BAT, each FOLD and CS, and terminal
BASE. Each CS retains the actual encoded tails and SEND pads for the
next stage. With mask riding enabled, a later FOLD or BASE mask enters
with the preceding CS. The driver tracks the oracle's part within its
sealed tree, including when it shares the carrying oracle's tree. The
next stage spends the rider and uses the same root without writing it a
second time.

The Rust three-stage test runs both plans through 11 rounds. Standalone
masks use six trees including the original tree, and riding masks use
four. The driver accepts a first group without kept members and builds
the first FOLD mask directly. It publishes completed stages as each
transaction succeeds.

The pinned C++ reference test exercises its seven IOPP shapes over three
seeds each, including three mask-riding shapes. It also rejected all
14,024 single-byte mutations in its standalone case. Build and run it
from the pinned checkout's `blocks` directory. Use the platform compiler
flags documented in [CPU carry and mask preparation](MIG-02-CPU-CARRY-ADOPTION-MASKS.md).

```bash
cd "$upstream/blocks"
"${CXX:-g++-15}" "${send_flags[@]}" -O2 -std=c++17 -pthread -I. \
  -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 iop/tests/iopp_test.cpp -o "$out/iopp-test"
"$out/iopp-test"
```

The cross-language test constructs a real SEND prelude and a three-stage
proof in Rust. The pinned C++ verifier accepts the standalone and riding
proofs and rejects an extra trailing byte in each. Run it from the Rust
checkout with the pinned source directory as its argument.

```bash
CXX=g++-15 bash scripts/iopp_parity.sh ../FlashProve-pinned
```

The final workspace release suite passed 873 tests with zero failures
and six ignored. The 55 prover tests and targeted strict Clippy passed.
The ignored cross-language fixture was run separately in both modes.
