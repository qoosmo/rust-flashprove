# MIG-01 full-size GATED checkpoint

The GATED implementation on `checkpoint/mig01-full-size-inference-algebra-20261208` passed the pinned C++ comparison on both full-size profiles. Each comparison matched 5,343 records covering both products, challenge points, endpoint slots and affine coefficients. Rust reconstructed two products, four endpoint bindings and six equations on each profile. The continuation reached slot 2,656 and round 1,197.

The next refusal on both profiles is `SEMANTICS: G0 transcript boundary`. Resume from that policy-dependent boundary before weight merging and physical REQ settlement. Full-size public verification remains gated.

The shared branch workspace suite passed 815 tests, with zero failures and five ignored. See the [small-model differential harness](AUTHORIZED-REJECTION-DIFFERENTIAL.md) for the two honest controls and twenty mutations. Strict workspace Clippy remains open.

To rerun the GATED diagnostics from this branch on macOS with GCC 15:

```bash
bash scripts/run_mig01_full_size_gated.sh /absolute/path/to/pinned/FlashProve
```

The runner uses upstream commit `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c`. Expect `GATED_CPP_DIFFERENTIAL=PASS values=5343` for each profile and `MIG01_GATED_DIFFERENTIAL=2/2`. The research audit's later refusal documents where the Rust algebra currently stops.
