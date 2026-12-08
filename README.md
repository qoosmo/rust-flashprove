# RustFlashProve

**Independent Rust implementation of FlashProve's verifier interface — work in progress.**

This project studies the gap between Anthropic's formally specified protocol / Lean verifiers
and its optimized C++ verifier. It begins with strict, auditable parsing and reference
arithmetic, then proceeds to transcript and commitment checks and differential validation.

> **Current safety status:** Autonomous research verification is available for the tested H821 exact-match geometry through `flashprove verify KEY LINK PROOF REQUEST REPLY POLICY LAYOUT SCALES MODEL_ID CONFIG_DIGEST LEAF_ROOT COPY`. Authorization values must come from a trusted application. Unsupported profiles and errors return no verdict. The old three-file verify call remains fail closed. This is not a production security claim. See [global migration inventory](docs/migration/GLOBAL-INVENTORY.md). The implementation descriptions below document the historical bootstrap baseline, not current coverage.

Upstream: [anthropics/FlashProve](https://github.com/anthropics/FlashProve)
(pinned at `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`, FlashProve 0.16.0).
Independent repository; no Anthropic affiliation.

## What's implemented

- `flashprove-field`: Goldilocks `Fp` (modulus `2^64 - 2^32 + 1`) and cubic `Ext3 = Fp[X]/(X^3-2)`.
  Straightforward reference arithmetic, not optimized or constant-time.
- `flashprove-transcript`: H821 BLAKE2b domain hashes, first queries, Fiat–Shamir
  rounds, proof-of-work and challenge draws. Tested against upstream published vectors
  and the original C++ Chain implementation on a deterministic transcript.
  The Linux differential harness also reconstructs **all 8,037 first-chain
  transcript messages and states** on upstream's accepted proof, with work
  nonces and strict mutation tests. It checks the first three real sampled
  challenges separately. The first-query serialization and proof read offsets
  currently come from C++ diagnostics, not independent Rust plan formation.
- `flashprove-format`: bounded, checked byte cursor, canonical field decoding, strict `H821`
  proof/key/leaf headers, typed proof envelope (opaque unverified body), request and next-token
  files (little-endian `u32`), initial policy version check.
- `flashprove-verifier`: deliberately fail-closed entry point (unimplemented cryptographic checks).
- `flashprove-cli`: inspection-only commands, plus explicitly unsupported `verify` command.
- Two **exact upstream binary regression fixtures**, recovered from the pinned release.

The binary proof file **has no length prefix**. Only the twelve-byte header is parsed by the public CLI at this
stage. A separate **test-only trace-guided differential** replays all 8,037
first-chain transcript rounds from the accepted fixture but skips 2,679,688
bytes of file-only records. No complete proof-body parser exists yet.

## Commands

Prerequisite: Rust stable (>= 1.82).

```sh
cargo fmt --all  # normalize bootstrap sources, then check
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo run -p flashprove-cli -- inspect-request \
  tests/vectors/upstream-example.req tests/vectors/upstream-example.y
cargo run -p flashprove-cli -- inspect-proof path/to/example.proof
```

Expected output of the request inspection includes `T=64 r=60 e=64 next_token=199` and
`NOT VERIFIED`. To use upstream's full reference verifier, see its own README: it needs
five file paths plus an independently trusted commitment ID (`-id`). This Rust tool does not
replace that check.

## Structure

```text
crates/
  flashprove-field/       Reference arithmetic + canonical encodings
  flashprove-format/      Checked reads, headers, request + token files
  flashprove-transcript/  Byte-exact H821 hash chain and challenge sampler
  flashprove-verifier/    Fail-closed verifier API; no proof acceptance
  flashprove-cli/         Inspection tool

tests/vectors/            Pinned upstream small binary fixtures
upstream/                 Exact upstream revision

docs/ARCHITECTURE.md      Trust boundaries and scope
docs/TRANSCRIPT.md        C++/Rust transcript compatibility evidence

docs/VERIFIER_MAP.md      Grounded upstream mapping

docs/MILESTONE.md         Evidence, limitations, next stages
scripts/RUN.sh            Run formatting, linting, tests
scripts/PUBLISH_TO_GITHUB.sh   Opt-in publication from a local machine with gh
```

## Research roadmap

```text
Actual upstream H821 bytes → typed Rust file inputs (in progress)
    ↓
Reference transcript + all 8,037 first-chain states (tested; two other chains open)
    ↓
Merkle/opening/lookup/IOP checks → complete Rust verifier (open)
    ↓
Common valid + hostile corpus against C++ (open)
    ↓
Compare to the right Lean executable / formal spec (open)
    ↓
Prove selected correspondence lemmas (open)
```

See [docs/MILESTONE.md](docs/MILESTONE.md),
[docs/TRANSCRIPT.md](docs/TRANSCRIPT.md) and
[docs/PUBLIC_INPUT_AUDIT.md](docs/PUBLIC_INPUT_AUDIT.md) for exact
verified vs. planned functionality and limitations.

## Attribution and status

Apache-2.0, see [`LICENSE`](LICENSE), [`NOTICE`](NOTICE), and
[`upstream/UPSTREAM.md`](upstream/UPSTREAM.md). The protocol/format and test fixtures originate
from Anthropic's open source research artifact. Rust crate source was written independently.
No production readiness, soundness claim, equivalence proof, or security audit is implied.
