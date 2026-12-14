# Authorized rejection differential for H821 profiles

The harness runs the two default pinned upstream rejection tables against the C++ verifier and Rust's public authorized CLI. Each table includes an unmodified positive control. The C++ run must match the rejection reason specified in the table. For Rust, the run must reach the authorized entry point and return a verifier error. The Rust CLI currently uses exit 5 and `NOT CHECKED` for those errors. A missing file, unsupported profile, panic, or unexpected acceptance fails the differential.

The harness checks the upstream mutation helper and tables against the pinned Git objects, and it checks fixture SHA-256 hashes before reading test authorization. The expected Rust configuration and leaf digests come from the genuine pinned fixture and stay fixed across mutations. Both binaries receive the same inputs, including the same changed commitment ID for the ID test.

The default invocation covers the two small-model profiles. Use `--full-size` for the full-size exact and clipped-gap profiles. Both full-size requests authenticate a next token, so their ten mutations use the pinned table with the next-token case. The 79-row extended upstream table embeds exact offsets and byte preconditions for the small exact fixture. The [full-size boundary differential](FULL-SIZE-BOUNDARY-DIFFERENTIAL.md) adds portable header and length cases plus geometry-derived range cases.

On both full-size profiles, Rust and pinned C++ agreed on all ten rejections.

| Mutation | Pinned C++ outcome | Rust rejection boundary |
| --- | --- | --- |
| Bit changed in proof | `proof-refused` | Inference Merkle root |
| Last proof byte removed | `proof-refused` | Final LIN opening length |
| Byte appended to proof | `proof-refused` | Inference EOF |
| Bit changed in KEY | `key-refused` | KEY shared-chain Merkle root |
| Bit changed in LINK leaf | `entry-refused` | LINK Merkle root |
| Prompt token changed | `proof-refused` | Request transcript work |
| Checked reply token changed | `proof-refused` | Request transcript work |
| Next token changed | `reply-differs` | Authenticated reply binding |
| Fixed-point scale changed | `model-statement` | Authorized configuration digest |
| Commitment ID changed | `model-statement` | Published model identity |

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

Repeat with `--full-size` and use `--jobs 1` or `--jobs 2` on a
memory-constrained host. Use `--profile full-size-clipped-gap` or
`--profile full-size` to run one full-size profile. The
`--rejections-only` option skips the positive control when the public
verdict is captured by a coefficient comparison run.

## Extended exact-fixture corpus

The pinned `every_kind_of_item.tsv` table uses byte offsets and expected
original bytes specific to `accepted-proof`. The harness's `--extended`
mode selects that fixture and checks the table against the pinned Git
object before the upstream helper generates any altered copies. The
harness keeps fixture authorization fixed for every mutation.

The complete run passed **80/80** against pinned C++. The genuine small
exact proof passed, and all 79 mutations produced the expected refusal.
The initial run exposed an internal panic on K08. The KEY path unwrapped
an error from its binding-tree parser when the supplied slot lay outside
the tree. The verifier now propagates that error as a typed KEY rejection.
The short admission and range slice also passed **11/11**.

```bash
python3 scripts/authorized_rejection_differential.py \
  --extended --rejections-only \
  --case K16 --case K21 --case E09 --case E20 --case P19 --case P20 \
  --case P21 --case R03 --case R04 --case Y02 --case Y03 \
  --upstream "$UPSTREAM" --cpp "$CP_VERIFY" \
  --rust target/release/flashprove \
  --fixture-helper target/release/examples/mig01_fixture --jobs 3
```

Run the entire pinned table with its positive control by omitting
`--rejections-only` and the `--case` arguments. The full-size base corpus uses the fixture-independent mutation table. Add `--full-size-boundaries` in a separate run to exercise the additional admission and range cases.
