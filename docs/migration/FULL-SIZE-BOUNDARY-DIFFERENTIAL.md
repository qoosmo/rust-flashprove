# Full-size boundary rejection differential

`--full-size-boundaries` extends the pinned Rust and C++ comparison to eleven additional cases on each full-size fixture. It checks that the fixture inputs, upstream mutation helper, and source table match the pinned revision before using the fixture's trusted authorization. Validation used Rust verifier checkpoint `977811e` and the pinned C++ build with the terminal tracing patch.

| Cases | Boundary |
| --- | --- |
| K16, K21 | KEY tag and version |
| E09, E20 | LINK leaf tag and version |
| P19, P20, P21 | Unauthorized proof copy, proof version, proof tag |
| R03, R04 | Context window and request vocabulary |
| Y02, Y03 | Reply vocabulary and exact reply length |

Eight rows retain their pinned mutation and original-byte checks. For R03, R04, and Y02, the script derives context size from the request length and vocabulary size from the policy. The upstream helper verifies the original bytes before applying the generated replacements. This keeps the same boundary intent across both full-size fixtures. The remaining byte-specific extended cases still use the small exact fixture.

## Results

Both verifiers refused all **22/22** inputs, with **11/11** for each profile. C++ matched the pinned expected outcome for each case. Rust returned ordinary input, authorization, KEY, LINK, inference, or policy rejections. In both profiles, R04 failed request embedding validation and Y02 failed the client-bound reply token check.

This slice covers rejection parity. The positive controls and ten baseline rejections per fixture are recorded separately in the [rejection guide](AUTHORIZED-REJECTION-DIFFERENTIAL.md).

## Reproduce

Use the pinned upstream checkout and C++ verifier from the [rejection guide](AUTHORIZED-REJECTION-DIFFERENTIAL.md). The `--rejections-only` run compares the additional corruptions. Omit it to include the positive controls.

```bash
cargo build --release --locked --offline \
  -p flashprove-cli -p flashprove-verifier --bin flashprove --example mig01_fixture
FP_MIG01_QUIET_GEOMETRY=1 python3 scripts/authorized_rejection_differential.py \
  --full-size-boundaries --rejections-only --jobs 3 \
  --upstream "$UPSTREAM" --cpp "$CP_VERIFY" \
  --rust target/release/flashprove \
  --fixture-helper target/release/examples/mig01_fixture
```

Use `--profile` to select one full-size fixture and repeated `--case` flags to select individual cases.
