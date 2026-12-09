# Authorized rejection differential for the small H821 profiles

The harness runs the two default pinned upstream rejection tables against the C++ verifier and Rust's public authorized CLI. Each table includes an unmodified positive control. The C++ run must match the rejection reason specified in the table. For Rust, the run must reach the authorized entry point and return a verifier error. The Rust CLI currently uses exit 5 and `NOT CHECKED` for those errors. A missing file, unsupported profile, panic, or unexpected acceptance fails the differential.

The harness checks the upstream mutation helper and tables against the pinned Git objects, and it checks fixture SHA-256 hashes before reading test authorization. The expected Rust configuration and leaf digests come from the genuine pinned fixture and stay fixed across mutations. Both binaries receive the same inputs, including the same changed commitment ID for the ID test.

This check covers the two currently supported public small-model profiles. It exercises the ten default single-input mutations per profile. The upstream 79-row extended table and public full-size verification remain open.

## Reproduce

From the Rust checkout, point `UPSTREAM` at FlashProve revision `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c` and `CP_VERIFY` at its clean built C++ verifier. See [HANDOFF.md on the stable branch](https://github.com/qoosmo/rust-flashprove/blob/268e6caddb0519b0023b6e75f7399e9d1ddd2339/docs/migration/HANDOFF.md) for the pinned C++ build.

```bash
cargo build --release --locked --offline \
  -p flashprove-cli -p flashprove-verifier --bin flashprove --example mig01_fixture
python3 scripts/authorized_rejection_differential.py \
  --upstream "$UPSTREAM" --cpp "$CP_VERIFY" \
  --rust target/release/flashprove \
  --fixture-helper target/release/examples/mig01_fixture --jobs 4
```
