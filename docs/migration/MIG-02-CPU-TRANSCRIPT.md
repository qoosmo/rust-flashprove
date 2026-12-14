# MIG-02 CPU SEND transcript and product sumcheck

`CommittedSend::write_own_rounds` writes the committed roots as the
SEND seed message and derives the shared sample seeds from the resulting
H821 transcript. It evaluates and serializes the answers as canonical
24-byte cubic elements, then closes the standalone SEND answer round.
It updates the chain, proof buffer and live sample state after both rounds
and sample admission succeed.

The deterministic comparison uses a fixed salted chain and a prepared
base-field table. The root, 48 answer bytes and final digest match pinned
C++. The root serves as the reference program's input, and the reference
derives both answers independently from it and the private test table.
The Rust test checks repeated sample rejection and proof and chain
preservation after that rejection.

The CPU product sumcheck computes the constant and quadratic coefficients
for successive low-bit variables of two multilinear tables. It can write
each coefficient pair as an algebraic round, draw the challenge from the
transcript and bind it. Direct polynomial evaluations and verifier replay
check the round coefficients, transcript and final relation. The prover
release suite passed 15 tests, and strict prover Clippy passed.

Compound SEND rounds that share a message with CS or another protocol
step remain open. Weighted and masked sumchecks, full prover frame
wiring, and native commitment and inference proof generation remain open.

## Reproduce

```bash
upstream="$HOME/Downloads/FlashProve"
test "$(git -C "$upstream" rev-parse HEAD)" = 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
git -C "$upstream" diff --exit-code HEAD -- blocks
out="$(mktemp -d)"
"${CXX:-g++-15}" -std=c++17 -O2 -pthread -DBLK_FIELD=2 -DDIGEST_WORDS=8 \
  -I"$upstream/blocks" scripts/mig02_send_transcript_oracle.cpp -o "$out/oracle"
"$out/oracle" | cmp - crates/flashprove-prover/tests/fixtures/mig02-cpp-send-transcript.txt
cargo test --release --locked --offline -p flashprove-prover
cargo clippy --locked --offline -p flashprove-prover --all-targets --no-deps -- -D warnings
```
