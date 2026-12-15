# FlashProve Rust migration handoff

Resume verifier work from branch `checkpoint/mig01-full-size-inference-algebra-20261208`. The current validated verifier implementation is `c4689d777f9f569ff3a31aa3cf336e6c3888e67a`. The branch tip includes this handoff and the roadmap update. The pre-validation snapshot remains at `ad1ff89` on `checkpoint/mig01-terminal-iopp-wip-20261214`. The stable small-model branch is `migration/d9a-psc` at `268e6ca`. The parallel G0 implementation is preserved at `50f61f5` on `checkpoint/mig01-parallel-g0-20261209`.

Resume CPU prover work from `migration/mig02-merkle-generation` at `b69dba76dc01e7eeec5dc15920da270fd85c131f`. The no-kept single-oracle switch composes SEND, CS or LOC, openings and group admission with rollback. Rust replays the composition and earlier C++ vectors validate the components. Indexed standalone FOLD matches nine draw records, 33 limbs, the root and the opening. The live single-oracle indexed SEND check rejects mask, tail and pad corruption before answers. The workspace release suite passed 856 tests with zero failures and five ignored. All 38 prover tests and targeted strict Clippy passed. The no-kept CS path now batches the destination claims and checks the planned row count. All 38 prover release tests passed on this follow-up. Standalone indexed FOLD now checks provenance before the hiding sum and first round. All 39 prover release tests and targeted strict Clippy passed on this checkpoint. Next, extend the switch to kept-oracle transfers and integrate compound SEND ordering and group FOLD readback. Then generate a small native proof and check it with both verifiers. [Compound switch checkpoint](https://github.com/qoosmo/rust-flashprove/blob/b69dba76dc01e7eeec5dc15920da270fd85c131f/docs/migration/MIG-02-CPU-COMPOUND-SWITCH-READBACK.md).

The extended small exact corpus passed 80/80 with pinned C++. Eleven new full-size boundary cases passed on each of the exact and clipped-gap fixtures, bringing the verified full-size rejection count to 42 across the two corpora. [Reproduction](FULL-SIZE-BOUNDARY-DIFFERENTIAL.md). The KEY binding parser now returns a typed rejection for an out-of-range binding slot. The [rejection guide](AUTHORIZED-REJECTION-DIFFERENTIAL.md) records the root cause and reproduction command. Workspace release tests passed 816 with five ignored. Formatting and strict Clippy passed.

The [formalization inventory](FORMALIZATION-INVENTORY.md) maps the pinned Lean theorem coverage and the Rust refinement obligations. It records reproducible stored-configuration checks and the dependency order for the formal track.


Both full-size Rust replays cover all 24 body request groups and reach
round 46287 with 12 pending LIN obligations and three retained rows. On
both fixtures, the terminal A11 FOLD matches pinned C++ on seven
polynomials, 16,384 mask coefficients, eight coefficient probes, and
four carried form evaluations. Rust binds the reply to the client token.
The head code switch matches 219 draws, 1,314 symbols, all 1,316 carried
rows and four destination oracles at round 46290. The head lookup through
its product trees matches 55 point coordinates, 81 affine rows and
1,895 nonzero coefficients per fixture. Rust then reaches round 47370 with 1,995 slots and 82 forest equations. Pinned C++
matches 103 point coordinates, all 85 forest and plane equations, 1,993
nonzero slot coefficients and all 1,152 U3 coefficients per full-size
fixture. The head U3 has 61,680 columns, with 384 columns per plane claim.
The isolated release suite passed 815 tests with zero failures and five
ignored. A concurrent build in the first test run replaced an rlib before
rustdoc could open it. The isolated run completed the doc tests.

Head normalization matches pinned C++ on both fixtures at round 47452.
All 92 point and batching coordinates, four affine equations and 156
nonzero coefficients agree. The handoff carries 2,168 slots and 86
equations. Smallness reception matches all eight matrix geometries and
all 2,649,984 received trits per fixture at round 47457. Rust also
checks that the 21 functional tables cover the live U3 span and align
with the three plane offsets. Both small audit fixtures pass through
their terminal LIN checks. On the final implementation, the isolated
release workspace passed 815 tests with zero failures and five ignored.
The serial authorized CLI differential passed 22/22. Workspace formatting
still reports differences, and strict Clippy stops on two blank lines
after doc comments in `crates/flashprove-iop/src/relation.rs`. Both full-size fixtures continue through the digit
forest and ZZ/BZ bindings at round 48203. Per fixture, 75 coordinates,
70 equations and 1,330 forest coefficients match pinned C++. All four
bindings match on five terms, 352 row weights, 776,192 column weights and
33 affine coefficients. The isolated release suite passed 815 tests with
zero failures and five ignored. Both fixtures also match all 761,856 functional weights across 21 U3 tables,
with 61,680 entries and 1,000 charged positions. All 93 projected reads and eight matrix ties match pinned C++ at round
48225, covering 2,652,174 coefficients and all 61,680 U3 entries per
fixture. All four endpoints and 22 ledger equations match
pinned C++, with 999 U3 coefficients and 33 slot coefficients per fixture.
All four acceptance-policy forms match 9,498 U3 coefficients, and
the lookup join matches 29,628 U3 and four slot coefficients on each
fixture. Rust replayed the head weight merge to round 48225 and retained
the external LIN functional over rows [3065840, 3076080) with outgoing
slot 3569. An independent differential for the weight factors, pending
LIN coefficients and mask binding remains open. The current isolated
release suite passed 815 tests with zero failures and five ignored.
An earlier run exposed a stale assertion that rejected relocated policy
tables. Its replacement checks the relocated coefficients exactly.
The ordered head batch matches pinned C++ on all 297 claims, all 3,570
mask coefficients, all 61,680 U3 coefficients, and five scalar checks.
The physical request matches pinned C++ across 11 arrays and 16 terms,
covering 536,004,181 logical cells per fixture. The initial full-size
attempt reached a fixed ZZ capacity inherited from the reference shape.
Assembly now uses the policy-derived 770,048-column ZZ span. Both later
SENDs and the admitted equation match the C++ row and mask ledger at
round 48226. BAT matches 1,322 ordered inputs, 8,192 mask coefficients
and two form evaluations. FOLD matches all eight polynomials, 16,384
mask coefficients, four coefficient probes and two form evaluations.
The resulting relation reaches the terminal localization seed at
round 48236.

The head's pending LIN claim matches pinned C++ on all 10,240 row
coefficients, all 18 column coordinates, the beta and target, and the
external mask oracle 4 at index 12. The current isolated workspace
release run passed 815 tests with no failures and five ignored.
Both small-fixture inference audits passed, and the serial CLI
differential passed 22/22 on the terminal LOC implementation. Terminal LOC at round 48237
matches pinned C++ on 219 position draws and 657 opened symbols per
fixture. At the localization checkpoint, both full-size audits stopped
at terminal IOPP admission. See the terminal replay section below for
subsequent results.


## Verifier evidence

The release workspace passed 815 tests, with zero failures and five ignored. The authorized CLI differential passed 22/22, including both genuine small profiles and all 20 rejection cases. See the [rejection harness](AUTHORIZED-REJECTION-DIFFERENTIAL.md). The full-size research branch has pinned C++ comparisons for [LINE](FULL-SIZE-LINE-CHECKPOINT.md), [STACK](FULL-SIZE-STACK-CHECKPOINT.md), [GATED](FULL-SIZE-GATED-CHECKPOINT.md), and [SEMANTICS](FULL-SIZE-SEMANTICS-CHECKPOINT.md). Subsequent commits extend G0 physical requests and carry the first relation into A0. Both full-size audits admitted the carried relation at round 1983, then reached score reconstruction at round 3004. The value reduction now reads dimensions from policy geometry and reconstructs all three SC3 passes with 120 endpoints, reaching slot 2285 and round 3056. For each fixture, the public affine constants, first endpoint slots, variable counts and pair counts for E, VPM and VPD matched pinned C++. The comparison covers those four fields per pass.

The maxima replay now reconstructs the attainment SC3, selected-key SCD and index Booleanity SC3. Both profiles reach slot 2884, with 79 equations and next round 3129. Both profiles then reconstruct 24 functional-read families. All 909,312 extension-field coefficients per profile match pinned C++ byte-for-byte. Rust allocates 60,640 entries across 80 reads without gaps or overlap, receives the two commitments, and reconstructs 1,311,744 smallness trits.

From round 3134, both profiles replay the digit forest with 26 key levels and 11 table levels. This adds 69 equations and 1,306 slots, then constructs the four ZZ/BZ bindings. The settlement plan contains 767 claims, including five matrix ties and 80 functional reads. Both profiles reach slot 4190 and next round 3850. The total claim count, slot count and matrix count match the first attention group from both pinned C++ runs.

Both full-size audits now reconstruct U3 projections from the 24 tables and 60,640 allocated entries. On each profile, all 16 record-plane rows and their 11,520 nonzero U3 coefficients match pinned C++ at the same hidden slot and scalar index. The audits also exercised 5,600 byte projections and 1,120 feature-block projections on each profile.

The exact differential matched all eight physical arrays, all 4,190 mask coefficients and the target on each full-size fixture. The rank-basis comparison verified equality over 265,357,080 logical coefficient positions per profile without sampling.

Both full-size audits construct all 609 ordinary A0 equations, including the lookup join and three multiplicity relations, then batch 767 claims into 13 physical terms. The lookup join includes the unused forest trees' zero-key contribution. The live REQ layout admits all 13 terms on both profiles and consumes 4,190 mask coefficients, leaving 4,001. Both profiles now replay BAT at round 3851 with 3,295 input relations and seven FOLD steps. The code switch starts at round 3860. Its 219 authenticated positions yield six symbols each, including three rows of the retained oracle. The next feed-forward group admits 1,316 relations and resumes at round 3862.

Pinned C++ matched the BAT challenge and all 3,295 input targets, the BAT target, each FOLD round target and the final folded target, all 219 positions and 1,314 symbols, and all 1,316 destination row targets on each fixture. Full destination row coefficient parity and full-size public verification remain open.

Both full-size profiles complete G1's 30 key-product and 19 table-product levels at slot 1834 and round 4855. The leaf and multiplicity reductions finish at slot 1930 and next round 4908. The live layout has 407,226 U3 entries and the forest accounts for 847,800,320 real keys.

On each profile, pinned C++ matched 102 point coordinates, 84 affine constants, 1,928 nonzero hidden-slot coefficients and 768 U3 coefficients, including the three multiplicity relations. The G1 padding join now uses the policy's layer and token widths, including ten token bits on the two full-size profiles. Pinned C++ matched all 34 segment records, 209,991 weighted column positions, eight call padding weights, 16 tree padding counts and the public affine start on each fixture.

Both full-size audits now run G1 STACK using the policy's 23-bit domain. They reconstruct 18 panels, 37 endpoints, and both panel endpoint forms. On each fixture, pinned C++ matched 118 LINE constants and term counts, 144,156 LINE coefficients, 614 token records, and 333,311 STACK records. The STACK comparison includes the sumcheck row and both panel endpoint forms.

Both full-size profiles now enter G1 GATED at round 4995 with policy-derived geometry and the live forest width. Pinned C++ matched 5,343 records per profile across the 26-variable H1 and 24-variable H2 products, including input and output points, terminal slots, both product rows and all four endpoint affine forms. The continuation reaches slot 2656 and round 5054.

G1 SEMANTICS now uses the shared ledger inventory and derives the expert-dependent token read count from the policy-backed tensor plan. With 128 experts the two fixtures produce 439 equations, including 266 token reads. Pinned C++ matched 6,235 records per fixture across all 439 affine constants, 486 hidden-slot coefficients and 5,310 U3 coefficients.

G1 non-embedding weight merge starts at round 5054. It derives the 32 claim slots `2514..2546` from the live STACK state and the 18-coordinate point from the policy layout. Pinned C++ matched all 156 records per fixture, including the claim slots, point, batching coefficients, outgoing claim and 70 affine coefficients. Both fixtures reach round 5076 with outgoing slot 2694 and next slot 2695.

At round 5076, G1 uses the policy layout's 3,076,096 gamma rows and recomputes gamma from all 32 ordered claims. The C++ differential compares the ordered claim slots and unit IDs, 1,706 factor and reduced-scalar values, and 253,780 nonzero gamma entries per fixture. Matching the row count and every nonzero index and value identifies the zero rows as well.

At round 5076, G1 admits the pending LIN functional over policy-derived rows `253780..507560` within the 3,076,096-row matrix. The span comes from the lowest and highest live G1 units. The G0 span also covers the embedding unit and can overlap the G1 span. The 18-coordinate column point is in low-bit-first order. The merge target from scalar slot 2694 binds to index-mask oracle 4, entry 1, with the merge beta as its coefficient. The Rust request allocates the G0 and G1 entries from the sampled index-mask ledger in order and preserves them for LIN BATT. Pinned C++ and Rust compare the span, matrix size, column point, source scalar slot, mask identity, target and beta in 21 records per fixture.

G1 smallness reception starts at round 5076 and reads the 256-column b-plane width from the live model plan. Both fixtures match pinned C++ on all nine ordered matrices, their dimensions and offsets, and every one of the 3,083,008 ternary coefficients drawn at round 5078. The plan totals 499,712 rows and 24,086 columns with 128 combinations. Reception reaches round 5081 at slot 2695. The comparison hashes of the encoded trits are `6e19504f74d8977c9c64da66fcd62267c548c2ad033e1302993cbf18f26fcfa0` for full-size and `a26dc0c44c916baf1d8cfa817f3908597adab33a0913da65e291271d65b40079` for full-size clipped-gap.

G1 digit-forest replay starts at round 5081 and slot 2695. The live smallness plan supplies 63,963,136 keys per call. Each call pads to 67,108,864 keys, with 3,145,728 padding entries. The handoff derives its inventory from the plan and cursor and advances to round 5827 and slot 4058. The pinned C++ differential covers both shift challenges, the padding factor, the leaves scalar, all 75 point coordinates, 70 affine constants and 1,330 nonzero hidden-slot coefficients per fixture. The next checkpoint validates the ZZ/BZ bindings.

At round 5827 the G1 claim inventory is derived from the live model, smallness plan and forest cursor. The border has 400 columns. Both fixtures match pinned C++ on the total of 801 claims, including 183 functional reads. Rust derives 535 ordinary claims, 70 digit-forest claims, four bindings and nine matrix ties. The binding comparison checks four affine equations, 33 hidden-slot coefficients and five rank-one terms, including all 352 row weights and 1,005,568 scaled column weights per fixture. The functional-read checkpoint below validates the matrix tie coefficients and functional reads.

At round 5828 and slot 4058, G1 admits 183 functional-read equations from the live model and checks that they cover all 407,226 U3 addresses exactly once. The lookup-dependent row weights use the suffix of the live 26-coordinate tree point. The initial differential exposed a fixed depth of 24, which selected the wrong coordinates for 114 functional reads. Both fixtures match pinned C++ on all 4,939,968 fully batched coefficients per fixture, including both ZZ planes, the affine constants, every addressed U3 coefficient, the shared combination weights, and the packed row and symbol factors for all nine matrix ties.

The G1 ordered settlement at round 5828 derives its 801 claims, 4,058 slots and 407,226-entry U3 batch from the live ledger, cursor and model layout. Slot 2694 remains reserved for LIN. Both full-size fixtures match pinned C++ on the raw constant, materialization shift, settled constant, REQ target, batching challenge, all 4,058 mask coefficients and all 407,226 logical U3 coefficients. Rust also checks 117,062 zero-padding coefficients in the 524,288-column U3 placement.

At round 5828, the G1 physical REQ assembler checks array dimensions against the live request layout and matrix plan. It assembles 17 rank-one terms on 12 arrays and preserves G0's inherited M7 identity. Both full-size fixtures match pinned C++ on all 4,602,337 row and column factor coefficients per fixture. The comparison fixes each term's scale by normalizing its first row weight to one and incorporating the scale into its columns. The equation preserves all 4,058 mask slots, with slot 2694 free.

Full-size G1 starts at round 3862. The admission code scans the live interval up to the BAT boundary at round 5828 and pairs its SEND rounds with the request layout's later moments. Both fixtures receive one root and one sample answer at each of rounds 5076 and 5079. The admitted equation adds one row to the 1,316 carried rows and maps its 17 forms to the live oracles. Oracle 16 supplies the full 4,058-entry mask prefix, leaving 4,133 of 8,191 entries available. Slot 2694 retains its zero coefficient. Both fixtures match pinned C++ on the SEND bindings, admitted form and tensor inventory, target and every mask coefficient. Rust emits individual mask units and C++ emits one contiguous run covering the same indices.

At round 5828, G1 BAT derives the group layout and ordered row inventory from the live admitted statement. Both fixtures match pinned C++ on the challenge, layout, all 1,324 ordered input kinds and targets, the output target and all 8,192 mask coefficients. The main form and each of the two kept forms match at two deterministic multilinear evaluation points. Main and kept form coverage is evaluation-based. The complete factor comparison for the input REQ equation is recorded above.

G1 FOLD starts at round 5829 and derives k=8 and h=0 from the live BAT layout. Both fixtures match pinned C++ on the initial claim, all eight quadratic polynomials, the FOLD challenges and intermediate targets, and the final target. At round 5838 the carried relation retains two oracles covering 12 rows, together with two complete 8,192-entry mask rows. Both mask rows match coefficient for coefficient. The main form and the two kept forms agree at four coefficient indices and two multilinear evaluation points each.

G1 code switch uses the live FOLD cursor and retained layout at rounds 5838 and 5839. Both full-size fixtures match pinned C++ on all 219 position draws, all 3,285 reconstructed symbols from authenticated openings, all 3,288 admitted row kinds and targets, and the five destination oracle IDs, shapes and placements. A1 starts at round 5840 with carrying oracle 22, fresh mask oracle 26, and 8,191 local mask entries on oracle 25.

A1 enters the lookup at round 5840 using its live request-group cursor, the policy segment descriptor and the mask capacity of the bound oracle. Both full-size fixtures match pinned C++ on the four-call, 11-tree forest, its challenges and padding factor, all 52 final point coordinates, 78 affine constants and 1,716 nonzero hidden-slot coefficients. The product replay reaches round 6773 and slot 1720.

A1 leaf reduction derives its transcript, slot and equation increments from the live forest and preserves the admitted request state and pending G1 LIN. Both full-size fixtures match pinned C++ at round 6824 with 1,812 slots, 79 equations and multiplicity-bit slot 1811. Exact comparisons cover 46 point coordinates, the leaf scale, four affine constants, 94 nonzero hidden-slot coefficients, 49,152 row factors and 1,536 column factors across the leaf, bit and count forms. The plane claims and key join still require settlement.

The A1 score handoff uses the live leaf cursor and policy-sized FM and FD reductions from round 6824. Both full-size fixtures match pinned C++ through round 6861, slot 2011 and 79 accumulated equations. Per fixture the comparison covers 31 challenge coordinates, 80 shown endpoints, 40 ordered pair weights, all 32 tile weights (31 nonzero), two affine constants and 101 nonzero hidden-slot coefficients. The record-plane and Q/K endpoint ties remain pending.

The A1 value handoff uses the live score cursor and policy-derived slot counts. Both full-size fixtures match pinned C++ on E, VPM and VPD through round 6913, slot 2285 and 79 accumulated equations. The exact comparison covers 42 challenge coordinates, 120 shown endpoints, three affine constants and 138 nonzero hidden-slot coefficients per fixture. The array ties remain pending.

The full-size A1 maxima handoff derives its slot and round advances from the live value cursor and policy. Both fixtures match pinned C++ on attainment, selected-key reduction, and index-bit Booleanity through round 6986 and slot 2884. The comparison covers 60 challenge coordinates, 284 shown endpoints, three affine constants and 335 nonzero hidden-slot coefficients per fixture. The A1 audit preserves the live request session and pending G1 LIN.

A1 admits the functional inventory checked by the policy-sized read kernel. All 909,312 coefficients across 24 ordered families match pinned C++ on each full-size fixture. Both verifiers produce the same full-size functional trace for each respective fixture. The workspace passed 815 tests with zero failures and five ignored.

A1 smallness checks the live U3 and ZZ dimensions against the policy-derived allocation and plan. Both full-size fixtures match pinned C++ on all five matrix geometries and 1,311,744 received trits through round 6991. Both allocate 60,640 U3 entries across 80 reads. The exact and clipped-gap trit trace digests are respectively `3d94b3c9f09a38abcaa14e948004a58229a27e3db365200dc4aaccfcde98b78f` and `f27c6516fc96c94ff320f503132db6d1c411972c2fb2e90b4c2eb928ecbb6cbf`.

The A1 digit forest derives its handoff from the live smallness cursor and checks the policy-sized BZ layout. Both full-size fixtures match pinned C++ through round 7707 and slot 4190, including 74 point coordinates, 69 equation constants, and 1,273 nonzero coefficients per fixture. Both small-fixture audits passed.

A1 admits the live ordered settlement inventory through round 7708. Both full-size fixtures match pinned C++ on all four unbatched ZZ/BZ equations, their five terms, 352 row weights, 448,512 column weights and 33 nonzero hidden-slot coefficients. The plan matches on five matrices, 80 functional reads, 767 total claims and 1,536 Qa columns. Rust reconstructs 609 ordinary claims, slot 4190 and 148 accumulated equations. Both small-fixture audits passed.

A1 derives the outstanding endpoint and multiplicity claims from the live claim plan. Both full-size physical request equations match pinned C++ on all eight arrays, all 4,190 mask coefficients and the target. The exact rank-basis comparison proves equality across 265,357,080 logical coefficient positions per fixture. A1 then admits both later SEND moments and the 13-form relation at round 7708. The live admission matches pinned C++ on SEND placements, the target, form ranks and all 4,190 mask commitments used. The Rust row count increases from 3,288 to 3,289 and 4,001 mask coefficients remain. Both small fixtures passed end to end. The workspace passed 815 tests with zero failures and five ignored.

A1 BAT derives its geometry and row order from the live admitted group at round 7708. Both fixtures match pinned C++ on all 3,295 ordered input targets and their row kinds, the batching challenge, the target, all 8,192 mask coefficients, and four main and kept form evaluations. The handoff reaches FOLD at round 7709. Both small fixtures passed.

A1 FOLD derives the live cursor and layout from BAT. Both full-size fixtures match pinned C++ on seven fold polynomials and challenges, 16,384 carried mask coefficients, eight form coefficient probes, four form evaluations, and the final target. The folded relation reaches round 7717 with a retained oracle containing three rows. Both small fixtures still pass the REPLY and output-head path.

The full-size A1 code switch consumes the FOLD carry at rounds 7717 and 7718. Both fixtures match pinned C++ on all 219 positions, 1,314 opened symbols, 1,316 admitted rows and six destination oracles. The next layer group admits at round 7719 with carrying oracle 29 and fresh mask oracle 34. Both small fixtures still pass end to end.

G2 derives its lookup mask capacity from the live bound oracle and checks the group against the policy layer schedule. The root ties, product tree and multiplicity planes reach round 8765 and slot 1930 with 81 equations on both fixtures. Both match pinned C++ on 102 point coordinates, 84 affine constants, 1,928 nonzero hidden-slot coefficients and 768 U3 coefficients.

Both full-size G2 public padding joins match pinned C++ at round 8765. The comparison covers 209,991 column positions and weights, 34 segments, eight call padding factors, all 16 padded-tree counts, the affine constants and both terminal hidden slots.

G2 LINE, token and STACK match pinned C++ on both full-size fixtures. The comparison covers 118 LINE forms, 144,156 nonzero LINE coefficients, 614 token records and 333,311 STACK records per fixture. STACK hands off 18 panels and 37 endpoints at round 8852. GATED then matches on 5,343 records and SEMANTICS matches on all 439 equations and 6,235 records per fixture. The G2 arithmetic cursor reaches round 8911 and slot 2656.

G2 weight merge, ordered factors and pending LIN match pinned C++ on both full-size fixtures. The merge covers 156 records and 70 affine coefficients. The factors include 32 claims, 1,706 entries and 253,780 nonzero gamma coefficients in a 3,076,096-row vector. The pending LIN covers rows 507560 through 761339 and reserves index-mask oracle 4 at index 2. The next round is 8933.

G2 smallness, digit forest, functional reads, ordered settlement and the physical request match pinned C++ on both fixtures. Per fixture the comparison covers nine matrices, all 3,083,008 trits, 70 digit equations, 183 functional reads, 407,226 U3 entries, 801 ordered claims and 4,602,337 normalized physical factor coefficients across 17 terms. The physical request admits at round 9685. The eight FOLD polynomials and 16,384 mask factors match pinned C++, and the code switch matches 219 draws, 3,285 symbols and 3,288 admitted rows. A2 enters at round 9697.

A2 lookup reaches round 10630 with 78 equations and 1,720 slots on both fixtures. All 52 point coordinates and 1,716 nonzero hidden-slot coefficients match pinned C++. Both A2 leaf, score, value and maxima reductions match pinned C++ through round 10843. The final arithmetic state has 2,884 slots and 79 equations. Both fixtures also match pinned C++ at A2 physical settlement across eight normalized arrays, 4,190 masks and 265,357,080 logical cells per fixture. At round 11565, admission matches both SENDs, 13 forms and 3,288 carried rows. The seven FOLD polynomials, output mask coefficients, and carried evaluations match, followed by 219 code-switch draws and 1,314 opened symbols. G3 is admitted at round 11576 with 1,316 retained rows. At the A2 checkpoint both full-size audits exited 1 at `G3 LOOKUP: replay pending`. An independent comparison of every A2 BAT input remains open. The first release suite found one obsolete assertion in the diagnostic namespace test, which expected A2 and A3 labels to be rejected. The fixture-independent test now checks the namespace for later groups. The rerun passed 815 tests with zero failures and five ignored. The release workspace passed 815 tests with zero failures and five ignored, both small audits passed, and the authorized differential passed 22/22. Existing workspace formatting and strict Clippy failures remain.

The isolated release workspace passed 815 tests with zero failures and five ignored. Both small-fixture audits reached LIN BATT with all three pending rows and exited successfully. The authorized CLI differential passed 22/22. Existing formatting differences and the two strict Clippy errors for blank lines after doc comments in `flashprove-iop/src/relation.rs` remain.

On the parallel G0 branch, both full-size audits admitted a 17-term physical request with 4,059 mask coefficients, ran FOLD and reconstructed 3,285 code-switch symbols across 219 draws. Both stopped at `G1 CS: unexpected reference boundary` because that branch still enforced the small reference rounds 1665 and 1666. The integration branch takes the continuation from policy-shaped state.

At `588bb3d`, the authorized CLI differential was 20/22. The unaltered exact small control reproducibly hit `G1 WEIGHT: incorrect group accepted` because relative weight-merge geometry let a G1 view validate for group 2. The clipped-gap control failed in the parallel baseline run and passed in the serial baseline run. The checkpoint restores the supported group boundary. Strict workspace Clippy at the current checkpoint still exits 101 on blank lines after documentation comments in `flashprove-iop/src/relation.rs`.

## Reproduction

Run on the verifier branch with a FlashProve checkout at `9e2bdd8ff5bf9c62f18263d7dac189b0400b260c` and its built C++ verifier. [Pinned C++ build instructions](https://github.com/qoosmo/rust-flashprove/blob/268e6caddb0519b0023b6e75f7399e9d1ddd2339/docs/migration/HANDOFF.md)

```bash
export UPSTREAM=/absolute/path/to/FlashProve
export CP_VERIFY=/absolute/path/to/cp_verify
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay \
    "$UPSTREAM/examples/$profile" audit > "$profile-audit.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'A0_SCORE_STATE planes=4 scores=2 slots=2011 next_round=3004' "$profile-audit.log"
  grep -F 'A0_VALUE_HANDOFF sumchecks=3 endpoints=120 slots=2285 next_round=3056' "$profile-audit.log"
  grep -F 'A0_MAX_STATE slots=2884 equations=79 next_round=3129' "$profile-audit.log"
  grep -F 'A0_U3_ALLOCATED functions=24 entries=60640 reads=80 gaps=0 overlaps=0' "$profile-audit.log"
  grep -F 'A0_SMALL_HANDOFF entries=60640 reads=80 slots=2884 next_round=3134' "$profile-audit.log"
  grep -F 'A0_DIGIT_STATE key_bits=26 leaf_bits=16 slots=4190 equations=148 next_round=3850' "$profile-audit.log"
  grep -F 'A0_SETTLEMENT_STATE claims=767 ties=5 reads=80' "$profile-audit.log"
  grep -F 'A0_U3_KERNEL tables=24 entries=60640 plane_rows=16 short_checks=5600 long_checks=1120' "$profile-audit.log"
  grep -F 'A0_ORDINARY_CLAIMS_CONSTRUCTED=609' "$profile-audit.log"
  grep -F 'A0_REQ_ADMISSION=PASS' "$profile-audit.log"
  grep -F 'A0_BAT_HANDOFF group=1 carrying=7 fresh=11 next_round=3851' "$profile-audit.log"
  grep -F 'A0_BAT_INVENTORY carried=1 old_samples=2 req=1 send_samples=6 generators=3285 total=3295' "$profile-audit.log"
  grep -F 'GROUP2_CS_ROWS plain=2 old_samples=1 generators=1314 total=1316' "$profile-audit.log"
  grep -F 'GROUP2_START_HANDOFF group=2 carrying=14 fresh=19 next_round=3862' "$profile-audit.log"
  grep -F 'G1_PRODUCT_HANDOFF group=2 key_bits=30 table_bits=24 slots=1834 equations=80 next_round=4855' "$profile-audit.log"
  grep -F 'G1_PLANE_HANDOFF group=2 slots=1930 equations=81 bit_slot=1929 u3_length=407226 next_round=4908' "$profile-audit.log"
  grep -F 'G1_MODEL_JOIN_INVENTORY calls=8 segments=34 model_terms=124654 array_terms=124654 mask_terms=2 next_round=4908' "$profile-audit.log"
  grep -F 'G1_TOKEN_HANDOFF group=2 slots=2460 equations=83 next_round=4968' "$profile-audit.log"
  grep -F 'G1_STACK_INVENTORY panels=18 ends=37 weights=32 array_terms=124654 mask_terms=74 next_slot=2546 next_round=4995' "$profile-audit.log"
  grep -F 'G1_GATED_HANDOFF group=2 slots=2656 equations=83 gated_rows=6 next_round=5054' "$profile-audit.log"
  grep -F 'G1_SEMANTICS_HANDOFF equations=439 slots=2656 next_round=5054' "$profile-audit.log"
  grep -F 'G1_WEIGHT_MERGE_HANDOFF claims=32 lk=18 outgoing_slot=2694 local_masks=70 next_slot=2695 next_round=5076' "$profile-audit.log"
  grep -F 'G1_WEIGHT_GAMMA_RECOMPUTED=PASS' "$profile-audit.log"
  grep -F 'LIN_PENDING_G1_LIVE=PASS' "$profile-audit.log"
  grep -F 'G1_SMALLNESS_HANDOFF matrices=9 rows=499712 columns=24086 trits=3083008 first_slot=2695 next_round=5081' "$profile-audit.log"
  grep -F 'G1_DIGIT_FOREST_HANDOFF group=2 first_slot=2695 forest_slots=1363 next_slot=4058 first_equation=83 forest_equations=70 equations=153 next_round=5827' "$profile-audit.log"
  grep -F 'FF_SMALLNESS_CLAIMS model_group=1 round=5827 next_round=5828 slots=4058 claims=801 bindings=4 terms=5 ties=9' "$profile-audit.log"
  grep -F 'G1_U3_READ_COVERAGE=PASS' "$profile-audit.log"
  grep -F 'G1_ORDERED_HANDOFF group=2 claims=801 slots=4058 nonzero_masks=4057 outgoing=2694 u3=407226 partial_terms=1 next_round=5828' "$profile-audit.log"
  grep -F 'G1_REQ_EQUATION_NATIVE=PASS' "$profile-audit.log"
  grep -F 'G1_REQ_ADMISSION_NATIVE=PASS' "$profile-audit.log"
  grep -F 'G1_FOLD_HANDOFF group=2 fresh_mask=19 next_round=5829 k=8 kept=2 masks=8192' "$profile-audit.log"
  grep -F 'G1_CS_HANDOFF group=2 fresh=19 kept=2 kept_rows=12 next_round=5838' "$profile-audit.log"
  grep -F 'GROUP3_START_HANDOFF group=3 carrying=22 fresh=26 rows=3288 next_round=5840' "$profile-audit.log"
  grep -F 'A1_LOOKUP_HANDOFF group=3 model_group=1 slots=1720 equations=78 next_round=6773 key_bits=29 table_bits=23' "$profile-audit.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-audit.log"
done
cargo test --workspace --release --offline --locked
cargo build --release --locked --offline \
  -p flashprove-cli -p flashprove-verifier --bin flashprove --example mig01_fixture
python3 scripts/authorized_rejection_differential.py \
  --upstream "$UPSTREAM" --cpp "$CP_VERIFY" --rust target/release/flashprove \
  --fixture-helper target/release/examples/mig01_fixture --jobs 4
```

To reproduce the strict lint check, run `cargo clippy --workspace --all-targets --release --offline --locked -- -D warnings`.

For the C++ value comparison, instrument the pinned `vf_sumcheck_attention.h` in a separate checkout. In `sc3Row`, after assigning `o.rowU`, print the name, `o.r.size()`, `o.nb`, `o.sEnd` and the three `eC(F.publicPart(o.rowU), i)` limbs. Build using the pinned C++ build instructions above, then point `CP_VERIFY_TRACE` at the instrumented binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  "$CP_VERIFY_TRACE" "$p/config" "$p/ivk" "$p/example.req" "$p/example.y" \
    "$p/example.proof" "${args[@]}" > "$profile-cpp.log" 2>&1
  grep '^A0_VALUE_SC3' "$profile-audit.log"
done
```

Compare the first `e`, `VPM` and `VPD` records to the Rust `A0_VALUE_SC3` lines. On both profiles their variable counts are 13, 16 and 13, their pair counts are all 20, and their first endpoint slots are 2070, 2163 and 2245.

## Functional-read differential

In a separate pinned C++ checkout, add a trace before `seam.tl.closeFuns(fun)` in `vf_attention_check.h`. On its first invocation, write each `fn.phi` in `fun` order to a binary file, using three little-endian 64-bit integers per element from `eC(value, 0..2)`. The native little-endian build used here wrote the integers with `fwrite`. Build and run both profiles using the C++ commands above with the instrumented binary. Call the trace files `full-size-cpp.bin` and `full-size-clipped-gap-cpp.bin`.

```bash
for profile in full-size full-size-clipped-gap; do
  FP_MIG01_QUIET_GEOMETRY=1 RUSTFLASH_A0_FUNCTIONAL_DUMP=1 \
    target/release/mig01_inference_replay "$UPSTREAM/examples/$profile" audit \
    > "$profile-phi.log" 2>&1 || test "$?" -eq 1
  python3 - "$profile-phi.log" > "$profile-rust.bin" <<'PYCODE'
import re
import struct
import sys

with open(sys.argv[1]) as trace:
    for line in trace:
        if line.startswith("A0_PHI "):
            limbs = [int(x) for x in re.findall(r"Fp\((\d+)\)", line)]
            sys.stdout.buffer.write(struct.pack("<QQQ", *limbs))
PYCODE
  test "$(wc -c < "$profile-rust.bin")" -eq 21823488
  cmp "$profile-rust.bin" "$profile-cpp.bin"
done
```

The exact and clipped-gap traces have SHA-256 digests `5f3995ee7320f7eb2e6fbf911fce1a57287a578cef2c22c946c1180bd3111c9d` and `c2bafc3e46c4bfbf7f7526424d17b2ce9b9eeace981065c6fb4374f30e420b2a`, respectively.

For the digit and settlement count comparison, instrument the pinned C++ `vf_attention_check.h` after the `internal-a-claim-count` check. Print `nMsg`, `nLin` and `seam.tl.mats.size()`, then build and run both profiles as above. The first attention group must report `4190 767 5`; compare those numbers to the Rust `A0_DIGIT_STATE` and `A0_SETTLEMENT_STATE` lines.

For the U3 differential, rerun the Rust audit with `FP_MIG01_A0_U3_TRACE=1`. Instrument the pinned C++ `linPlanes` closure in `vf_attention_check.h` just before `F.lin(f)`. For the first 16 rows, emit the slot `pc.s0 + x` and each U3 term with scalar index `t.row * F.trees[iU3].K + t.idx` and the three canonical coefficient limbs. Build and run both profiles with the C++ commands above. Compare `(slot, index, coefficient)` to the Rust `A0_U3_TRACE` records after combining repeated terms in Goldilocks and removing zero coefficients. Each profile must match 16 distinct slots and 11,520 nonzero terms.

## A0 physical equation differential

In a separate C++ checkout at the pinned revision, apply `scripts/a0_physical_cpp_trace.patch` from this Rust repo using `git apply`. Build it as above and set `CP_VERIFY_PHYSICAL` to the resulting binary. On macOS, the GCC build used `-isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/` to select the active SDK and linker.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_A0_PHYSICAL_TRACE=1 "$CP_VERIFY_PHYSICAL" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a0-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 RUSTFLASH_A0_DUMP=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a0-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_a0_physical_exact.py --full-size \
    "$profile-a0-rust.log" "$profile-a0-cpp.log"
done
```

## A0 BAT, FOLD and carry differential

Apply `scripts/a0_carry_cpp_trace.patch` to a separate pinned C++ checkout and build using the same instructions and active SDK flags as above. Set `CP_VERIFY_CARRY` to that instrumented binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_A0_CARRY_TRACE=1 "$CP_VERIFY_CARRY" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-carry-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_A0_CARRY_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-carry-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_a0_carry.py "$profile-carry-rust.log" "$profile-carry-cpp.log"
done
```

## G1 forest and leaf differential

Apply `scripts/g1_forest_cpp_trace.patch` to a separate pinned C++ checkout and build using the same instructions and SDK flags as above. Set `CP_VERIFY_G1_FOREST` to the instrumented binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G1_FOREST_TRACE=1 "$CP_VERIFY_G1_FOREST" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G1_FOREST_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_g1_forest.py "$profile-g1-rust.log" "$profile-g1-cpp.log"
done
```

## G1 public padding join differential

Apply `scripts/g1_join_cpp_trace.patch` to a separate checkout of pinned C++ and build with the instructions above. Set `CP_VERIFY_G1_JOIN` to the instrumented binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G1_JOIN_TRACE=1 "$CP_VERIFY_G1_JOIN" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-join-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G1_JOIN_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-join-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_g1_padding_join.py "$profile-g1-join-rust.log" "$profile-g1-join-cpp.log"
done
```

## G1 LINE, token and STACK differential

Apply `scripts/g1_stack_cpp_trace.patch` to a separate pinned C++ checkout, build as above, and set `CP_VERIFY_G1_STACK` to the resulting binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G1_STACK_TRACE=1 "$CP_VERIFY_G1_STACK" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-stack-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_STACK_TRACE=1 FP_MIG01_G1_STACK_TRACE=1 \
    target/release/mig01_inference_replay "$p" audit \
    > "$profile-g1-stack-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_full_size_line.py compare "$profile-g1-stack-rust.log" "$profile-g1-stack-cpp.log" --g1
  python3 scripts/compare_full_size_stack.py compare "$profile-g1-stack-rust.log" "$profile-g1-stack-cpp.log" 23 --g1
done
```

## G1 gated-product differential

In a separate checkout of pinned C++, run `python3 scripts/compare_full_size_gated.py instrument "$TRACE_UPSTREAM" --g1` from this Rust checkout. Build that C++ checkout as above and set `CP_VERIFY_G1_GATED` to the resulting binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_GATED_TRACE=1 "$CP_VERIFY_G1_GATED" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-gated-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_GATED_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-gated-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_full_size_gated.py compare \
    "$profile-g1-gated-rust.log" "$profile-g1-gated-cpp.log" 26 24 --g1
done
```

## G1 SEMANTICS differential

In a separate checkout of pinned C++, run `python3 scripts/compare_full_size_semantics.py instrument "$TRACE_UPSTREAM" --g1` from this Rust checkout. Build that checkout as above and set `CP_VERIFY_G1_SEMANTICS` to the resulting binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  "$CP_VERIFY_G1_SEMANTICS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-semantics-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_SEMANTICS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-semantics-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_full_size_semantics.py compare \
    "$profile-g1-semantics-rust.log" "$profile-g1-semantics-cpp.log" --g1
done
```

## G1 non-embedding weight merge differential

Apply the diagnostic patch in a separate checkout at the pinned upstream revision, then build that checkout as above. Set `CP_VERIFY_G1_MERGE` to the resulting verifier binary.

```bash
git -C "$TRACE_UPSTREAM" apply "$PWD/scripts/g1_merge_cpp_trace.patch"
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_MERGE_TRACE=1 "$CP_VERIFY_G1_MERGE" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-merge-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_MERGE_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-merge-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-merge-rust.log"
  python3 scripts/compare_g1_weight_merge.py \
    "$profile-g1-merge-rust.log" "$profile-g1-merge-cpp.log"
done
cargo test --workspace --release --offline --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --release --offline --locked -- -D warnings
```

## G1 weight-factor differential

The comparison uses the pinned C++ source plus only the factor trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
FACTOR_TRACE_PATCH="$PWD/scripts/g1_factors_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$FACTOR_TRACE_PATCH")
export CP_VERIFY_G1_FACTORS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_FACTORS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_FACTORS_TRACE=1 "$CP_VERIFY_G1_FACTORS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-factors-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_FACTORS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-factors-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-factors-rust.log"
  python3 scripts/compare_g1_weight_factors.py \
    "$profile-g1-factors-rust.log" "$profile-g1-factors-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 pending LIN differential

The comparison uses the pinned C++ source plus only the pending LIN trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
LIN_TRACE_PATCH="$PWD/scripts/g1_pending_lin_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$LIN_TRACE_PATCH")
export CP_VERIFY_G1_LIN="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_LIN"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_PENDING_LIN_TRACE=1 "$CP_VERIFY_G1_LIN" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-pending-lin-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_PENDING_LIN_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-pending-lin-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-pending-lin-rust.log"
  python3 scripts/compare_g1_pending_lin.py \
    "$profile-g1-pending-lin-rust.log" "$profile-g1-pending-lin-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 smallness reception differential

The comparison uses the pinned C++ source plus only the smallness trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
SMALLNESS_TRACE_PATCH="$PWD/scripts/g1_smallness_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$SMALLNESS_TRACE_PATCH")
export CP_VERIFY_G1_SMALLNESS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_SMALLNESS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_SMALLNESS_TRACE=1 "$CP_VERIFY_G1_SMALLNESS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-smallness-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_SMALLNESS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-smallness-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-smallness-rust.log"
  python3 scripts/compare_g1_smallness.py \
    "$profile-g1-smallness-rust.log" "$profile-g1-smallness-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 digit-forest differential

The comparison uses the pinned C++ source plus only the digit-forest trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
DIGIT_TRACE_PATCH="$PWD/scripts/g1_digit_forest_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$DIGIT_TRACE_PATCH")
export CP_VERIFY_G1_DIGIT="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_DIGIT"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_DIGIT_FOREST_TRACE=1 "$CP_VERIFY_G1_DIGIT" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-digit-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_DIGIT_FOREST_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-digit-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-digit-rust.log"
  python3 scripts/compare_g1_digit_forest.py \
    "$profile-g1-digit-rust.log" "$profile-g1-digit-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 smallness claim and ZZ/BZ differential

The comparison uses the pinned C++ source plus only the digit-binding trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
DIGIT_BINDING_TRACE_PATCH="$PWD/scripts/g1_digit_bindings_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$DIGIT_BINDING_TRACE_PATCH")
export CP_VERIFY_G1_BINDINGS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_BINDINGS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_DIGIT_BINDINGS_TRACE=1 "$CP_VERIFY_G1_BINDINGS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-bindings-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_DIGIT_BINDINGS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-bindings-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-bindings-rust.log"
  python3 scripts/compare_g1_digit_bindings.py \
    "$profile-g1-bindings-rust.log" "$profile-g1-bindings-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 functional reads and matrix ties differential

The comparison uses the pinned C++ source plus only the functional-read trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
FUNCTIONAL_READ_TRACE_PATCH="$PWD/scripts/g1_functional_reads_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$FUNCTIONAL_READ_TRACE_PATCH")
export CP_VERIFY_G1_READS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_READS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_FUNCTIONAL_READ_TRACE=1 "$CP_VERIFY_G1_READS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-reads-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_FUNCTIONAL_READ_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-reads-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-reads-rust.log"
  python3 scripts/compare_g1_functional_reads.py \
    "$profile-g1-reads-rust.log" "$profile-g1-reads-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 ordered settlement differential

The comparison uses the pinned C++ source plus only the ordered settlement trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
ORDERED_TRACE_PATCH="$PWD/scripts/g1_ordered_settlement_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$ORDERED_TRACE_PATCH")
export CP_VERIFY_G1_ORDERED="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_ORDERED"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_ORDERED_SETTLEMENT_TRACE=1 "$CP_VERIFY_G1_ORDERED" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-ordered-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_ORDERED_SETTLEMENT_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-ordered-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-ordered-rust.log"
  python3 scripts/compare_g1_ordered_settlement.py \
    "$profile-g1-ordered-rust.log" "$profile-g1-ordered-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 physical REQ differential

The comparison uses the pinned C++ source plus only the physical REQ trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
PHYSICAL_TRACE_PATCH="$PWD/scripts/g1_physical_req_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$PHYSICAL_TRACE_PATCH")
export CP_VERIFY_G1_PHYSICAL="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_PHYSICAL"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_PHYSICAL_REQ_TRACE=1 "$CP_VERIFY_G1_PHYSICAL" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-physical-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_PHYSICAL_REQ_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-physical-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-physical-rust.log"
  python3 scripts/compare_g1_physical_req.py \
    "$profile-g1-physical-rust.log" "$profile-g1-physical-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 live REQ admission differential

The comparison uses the pinned C++ source plus only the live REQ admission trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
ADMISSION_TRACE_PATCH="$PWD/scripts/g1_req_admission_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$ADMISSION_TRACE_PATCH")
export CP_VERIFY_G1_ADMISSION="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_ADMISSION"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_REQ_ADMISSION_TRACE=1 "$CP_VERIFY_G1_ADMISSION" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-admit-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_REQ_ADMISSION_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-admit-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-admit-rust.log"
  python3 scripts/compare_g1_req_admission.py \
    "$profile-g1-admit-rust.log" "$profile-g1-admit-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 BAT differential

The comparison uses the pinned C++ source plus only the BAT trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
BAT_TRACE_PATCH="$PWD/scripts/g1_bat_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$BAT_TRACE_PATCH")
export CP_VERIFY_G1_BAT="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_BAT"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G1_BAT_TRACE=1 "$CP_VERIFY_G1_BAT" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-bat-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G1_BAT_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-bat-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-bat-rust.log"
  python3 scripts/compare_g1_bat.py \
    "$profile-g1-bat-rust.log" "$profile-g1-bat-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 FOLD differential

The comparison uses the pinned C++ source plus only the FOLD trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
FOLD_TRACE_PATCH="$PWD/scripts/g1_fold_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$FOLD_TRACE_PATCH")
export CP_VERIFY_G1_FOLD="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_FOLD"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G1_FOLD_TRACE=1 "$CP_VERIFY_G1_FOLD" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-fold-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G1_FOLD_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-fold-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-fold-rust.log"
  python3 scripts/compare_g1_fold.py \
    "$profile-g1-fold-rust.log" "$profile-g1-fold-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G1 code switch and A1 admission differential

The comparison uses the pinned C++ source plus only the code-switch trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
CS_TRACE_PATCH="$PWD/scripts/g1_cs_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$CS_TRACE_PATCH")
export CP_VERIFY_G1_CS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G1_CS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G1_CS_TRACE=1 "$CP_VERIFY_G1_CS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g1-cs-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G1_CS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g1-cs-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g1-cs-rust.log"
  python3 scripts/compare_g1_cs.py \
    "$profile-g1-cs-rust.log" "$profile-g1-cs-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 lookup forest differential

The comparison uses the pinned C++ source plus only the lookup forest trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_LOOKUP_TRACE_PATCH="$PWD/scripts/a1_lookup_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_LOOKUP_TRACE_PATCH")
export CP_VERIFY_A1_LOOKUP="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_LOOKUP"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_LOOKUP_TRACE=1 "$CP_VERIFY_A1_LOOKUP" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-lookup-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_LOOKUP_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-lookup-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-lookup-rust.log"
  python3 scripts/compare_a1_lookup.py \
    "$profile-a1-lookup-rust.log" "$profile-a1-lookup-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 leaf reduction differential

The comparison uses the pinned C++ source plus only the leaf reduction trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_LEAF_TRACE_PATCH="$PWD/scripts/a1_leaf_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_LEAF_TRACE_PATCH")
export CP_VERIFY_A1_LEAF="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_LEAF"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_LEAF_TRACE=1 "$CP_VERIFY_A1_LEAF" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-leaf-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_LEAF_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-leaf-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-leaf-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-leaf-cpp.log" ;;
  esac
  grep -F 'A1_LEAF_HANDOFF group=3 slots=1812 equations=79 next_round=6824 calls=4' "$profile-a1-leaf-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-leaf-rust.log"
  python3 scripts/compare_a1_leaf.py \
    "$profile-a1-leaf-rust.log" "$profile-a1-leaf-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 score differential

The comparison uses the pinned C++ source plus only the score trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_SCORE_TRACE_PATCH="$PWD/scripts/a1_score_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_SCORE_TRACE_PATCH")
export CP_VERIFY_A1_SCORE="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_SCORE"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_SCORE_TRACE=1 "$CP_VERIFY_A1_SCORE" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-score-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_SCORE_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-score-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-score-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-score-cpp.log" ;;
  esac
  grep -F 'A1_SCORE_STATE slots=2011 equations=79 next_round=6861' "$profile-a1-score-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-score-rust.log"
  python3 scripts/compare_a1_score.py \
    "$profile-a1-score-rust.log" "$profile-a1-score-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 values differential

The comparison uses the pinned C++ source plus only the values trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_VALUES_TRACE_PATCH="$PWD/scripts/a1_values_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_VALUES_TRACE_PATCH")
export CP_VERIFY_A1_VALUES="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_VALUES"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_VALUES_TRACE=1 "$CP_VERIFY_A1_VALUES" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-values-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_VALUES_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-values-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-values-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-values-cpp.log" ;;
  esac
  grep -F 'A1_VALUE_STATE slots=2285 equations=79 next_round=6913' "$profile-a1-values-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-values-rust.log"
  python3 scripts/compare_a1_values.py \
    "$profile-a1-values-rust.log" "$profile-a1-values-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 maxima differential

The comparison uses the pinned C++ source plus only the maxima trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_MAXIMA_TRACE_PATCH="$PWD/scripts/a1_maxima_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_MAXIMA_TRACE_PATCH")
export CP_VERIFY_A1_MAXIMA="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_MAXIMA"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_MAXIMA_TRACE=1 "$CP_VERIFY_A1_MAXIMA" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-maxima-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_MAXIMA_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-maxima-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-maxima-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-maxima-cpp.log" ;;
  esac
  grep -F 'A1_ARITHMETIC_HANDOFF group=3 model_group=1 slots=2884 equations=79 next_round=6986' "$profile-a1-maxima-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-maxima-rust.log"
  python3 scripts/compare_a1_maxima.py \
    "$profile-a1-maxima-rust.log" "$profile-a1-maxima-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 functional-read differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_READS_TRACE_PATCH="$PWD/scripts/a1_reads_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_READS_TRACE_PATCH")
export CP_VERIFY_A1_READS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_READS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_READS_TRACE="$profile-a1-reads-cpp.bin" "$CP_VERIFY_A1_READS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-reads-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 RUSTFLASH_A1_FUNCTIONAL_DUMP=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-reads-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-reads-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-reads-cpp.log" ;;
  esac
  grep -F 'A1_READ_HANDOFF families=24 coefficients=909312' "$profile-a1-reads-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-reads-rust.log"
  python3 scripts/compare_a1_reads.py \
    "$profile-a1-reads-rust.log" "$profile-a1-reads-cpp.bin"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 smallness differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_SMALLNESS_TRACE_PATCH="$PWD/scripts/a1_smallness_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_SMALLNESS_TRACE_PATCH")
export CP_VERIFY_A1_SMALLNESS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_SMALLNESS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_SMALLNESS_TRACE=1 "$CP_VERIFY_A1_SMALLNESS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-smallness-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_SMALLNESS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-smallness-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-smallness-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-smallness-cpp.log" ;;
  esac
  grep -F 'A1_SMALL_STATE matrices=5 trits=1311744 entries=60640 reads=80 next_round=6991' "$profile-a1-smallness-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-smallness-rust.log"
  python3 scripts/compare_a1_smallness.py \
    "$profile-a1-smallness-rust.log" "$profile-a1-smallness-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 digit forest differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_DIGITS_TRACE_PATCH="$PWD/scripts/a1_digit_forest_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_DIGITS_TRACE_PATCH")
export CP_VERIFY_A1_DIGITS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_DIGITS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_DIGIT_FOREST_TRACE=1 "$CP_VERIFY_A1_DIGITS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-digits-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_DIGIT_FOREST_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-digits-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-digits-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-digits-cpp.log" ;;
  esac
  grep -F 'A1_DIGIT_STATE key_bits=26 leaf_bits=16 slots=4190 equations=148 next_round=7707' "$profile-a1-digits-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-digits-rust.log"
  python3 scripts/compare_a1_digit_forest.py \
    "$profile-a1-digits-rust.log" "$profile-a1-digits-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 digit bindings and settlement differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_BINDINGS_TRACE_PATCH="$PWD/scripts/a1_digit_bindings_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_BINDINGS_TRACE_PATCH")
export CP_VERIFY_A1_BINDINGS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_BINDINGS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_DIGIT_BINDINGS_TRACE=1 "$CP_VERIFY_A1_BINDINGS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-bindings-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_DIGIT_BINDINGS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-bindings-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-bindings-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-bindings-cpp.log" ;;
  esac
  grep -F 'A1_SETTLEMENT_STATE group=3 ordinary=609 claims=767 ties=5 reads=80 slots=4190 equations=148 next_round=7708' "$profile-a1-bindings-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-bindings-rust.log"
  python3 scripts/compare_a1_digit_bindings.py \
    "$profile-a1-bindings-rust.log" "$profile-a1-bindings-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 physical request differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_PHYSICAL_TRACE_PATCH="$PWD/scripts/a1_physical_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_PHYSICAL_TRACE_PATCH")
export CP_VERIFY_A1_PHYSICAL="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_PHYSICAL"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_A1_PHYSICAL_TRACE=1 "$CP_VERIFY_A1_PHYSICAL" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-physical-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 RUSTFLASH_A1_DUMP=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-physical-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-physical-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-physical-cpp.log" ;;
  esac
  grep -F 'A1_PHYSICAL_ASSEMBLY_NATIVE=PASS' "$profile-a1-physical-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-physical-rust.log"
  python3 scripts/compare_a0_physical_exact.py --a1 \
    "$profile-a1-physical-rust.log" "$profile-a1-physical-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 live request admission differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_ADMIT_TRACE_PATCH="$PWD/scripts/a1_req_admission_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_ADMIT_TRACE_PATCH")
export CP_VERIFY_A1_ADMIT="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_ADMIT"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_REQ_ADMISSION_TRACE=1 "$CP_VERIFY_A1_ADMIT" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-admit-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_REQ_ADMISSION_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-admit-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-admit-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-admit-cpp.log" ;;
  esac
  grep -F 'A1_LIVE_REQ_ADMISSION_NATIVE=PASS' "$profile-a1-admit-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-admit-rust.log"
  python3 scripts/compare_a1_req_admission.py \
    "$profile-a1-admit-rust.log" "$profile-a1-admit-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 BAT differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_BAT_TRACE_PATCH="$PWD/scripts/a1_bat_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_BAT_TRACE_PATCH")
export CP_VERIFY_A1_BAT="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_BAT"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_BAT_TRACE=1 "$CP_VERIFY_A1_BAT" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-bat-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_BAT_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-bat-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-bat-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-bat-cpp.log" ;;
  esac
  grep -F 'A1_LIVE_BAT_NATIVE=PASS' "$profile-a1-bat-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-bat-rust.log"
  python3 scripts/compare_a1_bat.py \
    "$profile-a1-bat-rust.log" "$profile-a1-bat-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 FOLD differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_FOLD_TRACE_PATCH="$PWD/scripts/a1_fold_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_FOLD_TRACE_PATCH")
export CP_VERIFY_A1_FOLD="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_FOLD"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_FOLD_TRACE=1 "$CP_VERIFY_A1_FOLD" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-fold-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_FOLD_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-fold-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-fold-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-fold-cpp.log" ;;
  esac
  grep -F 'A1_LIVE_FOLD_NATIVE=PASS' "$profile-a1-fold-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-fold-rust.log"
  python3 scripts/compare_a1_fold.py \
    "$profile-a1-fold-rust.log" "$profile-a1-fold-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A1 code switch differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A1_CS_TRACE_PATCH="$PWD/scripts/a1_cs_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A1_CS_TRACE_PATCH")
export CP_VERIFY_A1_CS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A1_CS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A1_CS_TRACE=1 "$CP_VERIFY_A1_CS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a1-cs-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A1_CS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a1-cs-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-a1-cs-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-a1-cs-cpp.log" ;;
  esac
  grep -F 'GROUP4_START_HANDOFF group=4 carrying=29 fresh=34 rows=1316 next_round=7719' "$profile-a1-cs-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a1-cs-rust.log"
  python3 scripts/compare_a1_cs.py \
    "$profile-a1-cs-rust.log" "$profile-a1-cs-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G2 lookup forest differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
G2_FOREST_TRACE_PATCH="$PWD/scripts/g2_forest_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$G2_FOREST_TRACE_PATCH")
export CP_VERIFY_G2_FOREST="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G2_FOREST"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G2_FOREST_TRACE=1 "$CP_VERIFY_G2_FOREST" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g2-forest-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G2_FOREST_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g2-forest-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-g2-forest-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-g2-forest-cpp.log" ;;
  esac
  grep -F 'G2_PLANE_HANDOFF group=4 slots=1930 equations=81 bit_slot=1929 u3_length=407226 next_round=8765' "$profile-g2-forest-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g2-forest-rust.log"
  python3 scripts/compare_g2_forest.py \
    "$profile-g2-forest-rust.log" "$profile-g2-forest-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G2 public padding join differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
G2_JOIN_TRACE_PATCH="$PWD/scripts/g2_join_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$G2_JOIN_TRACE_PATCH")
export CP_VERIFY_G2_JOIN="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G2_JOIN"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G2_JOIN_TRACE=1 "$CP_VERIFY_G2_JOIN" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g2-join-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_G2_JOIN_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g2-join-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-g2-join-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-g2-join-cpp.log" ;;
  esac
  grep -F 'G2_PUBLIC_JOIN_HANDOFF group=4 calls=8 segments=34 next_round=8765' "$profile-g2-join-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g2-join-rust.log"
  python3 scripts/compare_g2_padding_join.py \
    "$profile-g2-join-rust.log" "$profile-g2-join-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G2 LINE, token and STACK differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
G2_STACK_TRACE_PATCH="$PWD/scripts/g2_stack_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$G2_STACK_TRACE_PATCH")
export CP_VERIFY_G2_STACK="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G2_STACK"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_G2_STACK_TRACE=1 "$CP_VERIFY_G2_STACK" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g2-stack-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_STACK_TRACE=1 FP_MIG01_G2_STACK_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g2-stack-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-g2-stack-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-g2-stack-cpp.log" ;;
  esac
  grep -F 'G2_STACK_HANDOFF group=4 panels=18 ends=37 next_slot=2546 next_round=8852' "$profile-g2-stack-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g2-stack-rust.log"
  python3 scripts/compare_full_size_line.py compare \
    "$profile-g2-stack-rust.log" "$profile-g2-stack-cpp.log" --g2
  python3 scripts/compare_full_size_stack.py compare \
    "$profile-g2-stack-rust.log" "$profile-g2-stack-cpp.log" 23 --g2
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G2 GATED and SEMANTICS differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
python3 scripts/compare_full_size_gated.py instrument "$TRACE_UPSTREAM" --g2
python3 scripts/compare_full_size_semantics.py instrument "$TRACE_UPSTREAM" --g2
export CP_VERIFY_G2_SEMANTICS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G2_SEMANTICS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_GATED_TRACE=1 "$CP_VERIFY_G2_SEMANTICS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g2-semantics-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_GATED_TRACE=1 FP_MIG01_SEMANTICS_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g2-semantics-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-g2-semantics-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-g2-semantics-cpp.log" ;;
  esac
  grep -F 'G2_SEMANTICS_HANDOFF equations=439 slots=2656 next_round=8911' "$profile-g2-semantics-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g2-semantics-rust.log"
  python3 scripts/compare_full_size_gated.py compare \
    "$profile-g2-semantics-rust.log" "$profile-g2-semantics-cpp.log" 26 24 --g2
  python3 scripts/compare_full_size_semantics.py compare \
    "$profile-g2-semantics-rust.log" "$profile-g2-semantics-cpp.log" --g2
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G2 weights and pending LIN differential

The comparison uses the pinned C++ source plus only the reads trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
for patch in g2_merge_cpp_trace.patch g2_factors_cpp_trace.patch g2_pending_lin_cpp_trace.patch; do
  git -C "$TRACE_UPSTREAM" apply "$PWD/scripts/$patch"
done
export CP_VERIFY_G2_WEIGHTS="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_G2_WEIGHTS"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_MERGE_TRACE=1 FP_MIG01_FACTORS_TRACE=1 FP_MIG01_PENDING_LIN_TRACE=1 "$CP_VERIFY_G2_WEIGHTS" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-g2-weights-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_MERGE_TRACE=1 FP_MIG01_FACTORS_TRACE=1 FP_MIG01_PENDING_LIN_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-g2-weights-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  case "$profile" in
    full-size) grep -Fx 'YES' "$profile-g2-weights-cpp.log" ;;
    full-size-clipped-gap) grep -F 'WITHIN LIMITS:' "$profile-g2-weights-cpp.log" ;;
  esac
  grep -F 'G2_SEMANTICS_HANDOFF equations=439 slots=2656 next_round=8911' "$profile-g2-weights-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-g2-weights-rust.log"
  for compare in compare_g2_weight_merge.py compare_g2_weight_factors.py compare_g2_pending_lin.py; do
    python3 "scripts/$compare" "$profile-g2-weights-rust.log" "$profile-g2-weights-cpp.log"
  done
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## G2 smallness and physical settlement differential

Build pinned C++ as in the G2 weight section, applying these patches instead.

```bash
for patch in g2_smallness_cpp_trace.patch g2_digit_forest_cpp_trace.patch \
  g2_functional_reads_cpp_trace.patch g2_ordered_settlement_cpp_trace.patch \
  g2_physical_req_cpp_trace.patch; do
  git -C "$TRACE_UPSTREAM" apply "$PWD/scripts/$patch"
done
```

Set `CP_VERIFY_G2_SETTLEMENT` to the instrumented binary. The Rust comparator streams the detailed read coefficients and saves the remaining records in compressed form.

```bash
set -o pipefail
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  cpp="$profile-g2-settlement-cpp.log.gz"
  rust="$profile-g2-settlement-rust.log.gz"
  FP_MIG01_SMALLNESS_TRACE=1 FP_MIG01_DIGIT_FOREST_TRACE=1 \
    FP_MIG01_FUNCTIONAL_READ_TRACE=1 FP_MIG01_ORDERED_SETTLEMENT_TRACE=1 \
    FP_MIG01_PHYSICAL_REQ_TRACE=1 "$CP_VERIFY_G2_SETTLEMENT" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" 2>&1 | gzip -1 > "$cpp"
  (
    status=0
    FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_SMALLNESS_TRACE=1 FP_MIG01_DIGIT_FOREST_TRACE=1 \
      FP_MIG01_FUNCTIONAL_READ_TRACE=1 FP_MIG01_ORDERED_SETTLEMENT_TRACE=1 \
      FP_MIG01_PHYSICAL_REQ_TRACE=1 target/release/mig01_inference_replay "$p" audit 2>&1 || status=$?
    echo "AUDIT_EXIT=$status"
  ) | python3 scripts/compare_g2_functional_reads.py - "$cpp" --stream-remainder "$rust"
  gzip -dc "$rust" | awk '/^G2_DIGIT_TRACE_/' > "$profile-g2-digit-rust.log"
  gzip -dc "$cpp" | awk '/^G2_DIGIT_TRACE_/' > "$profile-g2-digit-cpp.log"
  python3 scripts/compare_g2_digit_forest.py "$profile-g2-digit-rust.log" "$profile-g2-digit-cpp.log"
  for stage in smallness ordered_settlement physical_req; do
    python3 "scripts/compare_g2_$stage.py" "$rust" "$cpp"
  done
done
```

## G2 live admission, FOLD and code-switch differential

Build pinned C++ as above with `g2_req_admission_cpp_trace.patch`, `g2_fold_cpp_trace.patch` and `g2_cs_cpp_trace.patch`. Set `CP_VERIFY_G2_CARRY` to that binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_REQ_ADMISSION_TRACE=1 FP_MIG01_G2_FOLD_TRACE=1 FP_MIG01_G2_CS_TRACE=1 \
    "$CP_VERIFY_G2_CARRY" "$p/config" "$p/ivk" "$p/example.req" "$p/example.y" \
    "$p/example.proof" "${args[@]}" > "$profile-g2-carry-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_REQ_ADMISSION_TRACE=1 \
    FP_MIG01_G2_FOLD_TRACE=1 FP_MIG01_G2_CS_TRACE=1 \
    target/release/mig01_inference_replay "$p" audit > "$profile-g2-carry-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'GROUP5_START_HANDOFF group=5 carrying=37 fresh=41 rows=3288 next_round=9697' "$profile-g2-carry-rust.log"
  for stage in req_admission fold cs; do
    python3 "scripts/compare_g2_$stage.py" "$profile-g2-carry-rust.log" "$profile-g2-carry-cpp.log"
  done
done
```

## A2 lookup forest differential

The comparison uses the pinned C++ source plus only the lookup forest trace patch. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
A2_LOOKUP_TRACE_PATCH="$PWD/scripts/a2_lookup_cpp_trace.patch"
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
(cd "$TRACE_UPSTREAM" && git apply "$A2_LOOKUP_TRACE_PATCH")
export CP_VERIFY_A2_LOOKUP="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A2_LOOKUP"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A2_LOOKUP_TRACE=1 "$CP_VERIFY_A2_LOOKUP" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a2-lookup-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A2_LOOKUP_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a2-lookup-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'A2_LOOKUP_HANDOFF group=5 slots=1720 equations=78 next_round=10630' "$profile-a2-lookup-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a2-lookup-rust.log"
  python3 scripts/compare_a2_lookup.py \
    "$profile-a2-lookup-rust.log" "$profile-a2-lookup-cpp.log"
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## A2 leaf through maxima differential

The comparison uses the pinned C++ source plus only the leaf, score, value and maxima trace patches. These commands reproduce the macOS GCC 15 build. The source digest is the pinned build's digest.

```bash
TRACE_UPSTREAM=$(mktemp -d)
git -C "$UPSTREAM" archive 9e2bdd8ff5bf9c62f18263d7dac189b0400b260c | tar -x -C "$TRACE_UPSTREAM"
for stage in leaf score values maxima; do
  git -C "$TRACE_UPSTREAM" apply "$PWD/scripts/a2_${stage}_cpp_trace.patch"
done
export CP_VERIFY_A2_ARITHMETIC="$TRACE_UPSTREAM/cp_verify"
(
  cd "$TRACE_UPSTREAM/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover -DBLK_FIELD=2 \
    -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$CP_VERIFY_A2_ARITHMETIC"
)
cargo build -p flashprove-walk --bin mig01_inference_replay --release --offline --locked
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_A2_LEAF_TRACE=1 FP_MIG01_A2_SCORE_TRACE=1 FP_MIG01_A2_VALUES_TRACE=1 FP_MIG01_A2_MAXIMA_TRACE=1 "$CP_VERIFY_A2_ARITHMETIC" "$p/config" "$p/ivk" \
    "$p/example.req" "$p/example.y" "$p/example.proof" "${args[@]}" \
    > "$profile-a2-arithmetic-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 FP_MIG01_A2_LEAF_TRACE=1 FP_MIG01_A2_SCORE_TRACE=1 FP_MIG01_A2_VALUES_TRACE=1 FP_MIG01_A2_MAXIMA_TRACE=1 target/release/mig01_inference_replay \
    "$p" audit > "$profile-a2-arithmetic-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'A2_ARITHMETIC_HANDOFF group=5 slots=2884 equations=79 next_round=10843' "$profile-a2-arithmetic-rust.log"
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-a2-arithmetic-rust.log"
  for stage in leaf score values maxima; do
    python3 "scripts/compare_a2_$stage.py" "$profile-a2-arithmetic-rust.log" "$profile-a2-arithmetic-cpp.log"
  done
done
CARGO_TARGET_DIR="$(mktemp -d)" cargo test --workspace --release --offline --locked
```

## Next implementation steps

1. Replay A2 functional reads, smallness and complete physical settlement from round 10843. Compare the physical equation against pinned C++ before live admission and carry.
2. Replay the remaining layer and attention groups, then the output head and terminal IOPP, BATT and LIN checks. Discharge every pending relation in transcript order.
3. Validate both full-size profiles through the public authorized verifier. Expand the differential corpus and clear CI failures before closing MIG-01.
4. Complete the shared CPU prover's field masks and tails, session randomness and draw order, then sumcheck and protocol integration. Native model commitment and native inference generation depend on that engine.
5. Complete GPU parity on supported hardware and run final interoperability checks. See the [global migration inventory](GLOBAL-INVENTORY.md).

## A2 physical request and carry differential

Build the pinned C++ CLI as above, applying each of
`scripts/a2_physical_cpp_trace.patch`, `scripts/a2_req_admission_cpp_trace.patch`,
`scripts/a2_fold_cpp_trace.patch` and `scripts/a2_cs_cpp_trace.patch`
to the clean pinned checkout for its respective capture. Enable
`FP_A2_PHYSICAL_TRACE`, `FP_MIG01_REQ_ADMISSION_TRACE`,
`FP_MIG01_A2_FOLD_TRACE` or `FP_MIG01_A2_CS_TRACE` as named in each patch.
Capture both fixture audits using the authenticated audit command above.
For each fixture, compare the corresponding Rust and C++ logs.

```bash
python3 scripts/compare_a0_physical_exact.py --a2 "$rust_physical" "$cpp_physical"
python3 scripts/compare_a2_req_admission.py "$rust_carry" "$cpp_admission"
python3 scripts/compare_a2_fold.py "$rust_carry" "$cpp_fold"
python3 scripts/compare_a2_cs.py "$rust_carry" "$cpp_cs"
```

Continue with G3 and the remaining body groups, then bind the output reply,
verify the head and terminal IOPP, BATT and LIN, and run full-size public
acceptance and the expanded differential corpus.

## Full-size body and head entry reproduction

Build the Rust audit binary as above. Apply
`scripts/a11_fold_cpp_trace.patch`, `scripts/head_cs_cpp_trace.patch`,
and `scripts/head_lookup_cpp_trace.patch` to a clean snapshot of the pinned
C++ revision and build the instrumented verifier as above. Set
`CP_VERIFY_HEAD` to that binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  export FP_MIG01_A11_FOLD_TRACE=1 FP_MIG01_HEAD_CS_TRACE=1 FP_MIG01_HEAD_LOOKUP_TRACE=1
  "$CP_VERIFY_HEAD" "$p/config" "$p/ivk" "$p/example.req"     "$p/example.y" "$p/example.proof" "${args[@]}" > "$profile-head-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay "$p" audit     > "$profile-head-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'FULL_SIZE_HEAD_LOOKUP_HANDOFF next_round=47370 slots=1995 equations=82' "$profile-head-rust.log"
  python3 scripts/compare_a11_fold.py "$profile-head-rust.log" "$profile-head-cpp.log"
  python3 scripts/compare_head_cs.py "$profile-head-rust.log" "$profile-head-cpp.log"
  python3 scripts/compare_head_lookup.py "$profile-head-rust.log" "$profile-head-cpp.log"
done
```

Continue with terminal IOPP admission after LOC at round 48237. Verify
its base openings and proximity discharge, then exercise BATT and LIN
with all 13 pending claims. Finish terminal IOPP, BATT and
LIN before full-size public acceptance and expanded C++ differential
coverage.


## Full-size head leaf and plane differential

Build the Rust audit as above. Apply `scripts/head_planes_cpp_trace.patch`
to a clean snapshot of the pinned C++ revision and build the verifier
with the same flags. Set `CP_VERIFY_PLANES` to that binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  export FP_MIG01_HEAD_PLANES_TRACE=1
  "$CP_VERIFY_PLANES" "$p/config" "$p/ivk" "$p/example.req" \
    "$p/example.y" "$p/example.proof" "${args[@]}" > "$profile-head-planes-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay "$p" audit \
    > "$profile-head-planes-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_head_planes.py "$profile-head-planes-rust.log" "$profile-head-planes-cpp.log"
done
```

## Full-size head normalization and smallness differential

Apply `scripts/head_norm_cpp_trace.patch` and
`scripts/head_smallness_cpp_trace.patch` to the clean pinned verifier
source, build it as above and set `CP_VERIFY_NORM` to the resulting binary.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  export FP_MIG01_HEAD_NORM_TRACE=1 FP_MIG01_HEAD_SMALLNESS_TRACE=1
  "$CP_VERIFY_NORM" "$p/config" "$p/ivk" "$p/example.req"     "$p/example.y" "$p/example.proof" "${args[@]}" > "$profile-head-norm-cpp.log" 2>&1
  status=0
  FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay "$p" audit     > "$profile-head-norm-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  grep -F 'HEAD: full-size terminal IOPP admission replay pending' "$profile-head-norm-rust.log"
  python3 scripts/compare_head_norm.py "$profile-head-norm-rust.log" "$profile-head-norm-cpp.log"
  python3 scripts/compare_head_smallness.py "$profile-head-norm-rust.log" "$profile-head-norm-cpp.log"
done

CARGO_TARGET_DIR="$PWD/target/mig01-validation" cargo test --workspace --release --offline --locked
```

Build the CLI and fixture helper in the same isolated target directory
used for the release suite, and run the authorized controls serially.

```bash
export CARGO_TARGET_DIR="$PWD/target/mig01-validation"
cargo build --release --offline --locked -p flashprove-cli --bin flashprove
cargo build --release --offline --locked -p flashprove-verifier --example mig01_fixture
python3 scripts/authorized_rejection_differential.py --upstream "$UPSTREAM"   --cpp "$CP_VERIFY" --rust "$CARGO_TARGET_DIR/release/flashprove"   --fixture-helper "$CARGO_TARGET_DIR/release/examples/mig01_fixture" --jobs 1
```

## Full-size head digit forest and ZZ/BZ bindings

Apply `scripts/head_digit_forest_cpp_trace.patch` and
`scripts/head_digit_bindings_cpp_trace.patch` to the pinned C++ source.
Build the instrumented verifier as above and set `CP_VERIFY_DIGITS` to
its path.

```bash
for profile in full-size full-size-clipped-gap; do
  p="$UPSTREAM/examples/$profile"
  args=(-id "$(cat "$p/ID.txt")" -q)
  if [[ $profile == full-size-clipped-gap ]]; then
    args+=(-policy clipped-gap,25856,512,1,15,8)
  fi
  FP_MIG01_DIGIT_FOREST_TRACE=1 FP_MIG01_HEAD_DIGIT_BINDINGS_TRACE=1 \
    "$CP_VERIFY_DIGITS" "$p/config" "$p/ivk" "$p/example.req" \
    "$p/example.y" "$p/example.proof" "${args[@]}" > "$profile-head-digits-cpp.log" 2>&1
  status=0
  FP_MIG01_DIGIT_FOREST_TRACE=1 FP_MIG01_DIGIT_BINDINGS_TRACE=1 \
    FP_MIG01_QUIET_GEOMETRY=1 target/release/mig01_inference_replay "$p" audit \
    > "$profile-head-digits-rust.log" 2>&1 || status=$?
  test "$status" -eq 1
  python3 scripts/compare_head_digit_forest.py "$profile-head-digits-rust.log" "$profile-head-digits-cpp.log"
  python3 scripts/compare_head_digit_bindings.py "$profile-head-digits-rust.log" "$profile-head-digits-cpp.log"
done
```

## Full-size head functional weights, endpoints and ledger

Apply `scripts/head_functional_cpp_trace.patch` and
`scripts/head_endpoint_ledger_cpp_trace.patch` to clean pinned source.
Build as above and run both fixtures using the same exact/clipped
arguments as in the digit-forest reproduction. Set
`FP_MIG01_HEAD_FUNCTIONAL_TRACE=1` and
`FP_MIG01_HEAD_ENDPOINT_LEDGER_TRACE=1` for both verifiers.

```bash
python3 scripts/compare_head_functional.py "$rust_log" "$cpp_log"
python3 scripts/compare_head_endpoint_ledger.py "$rust_log" "$cpp_log"
```

## Full-size head policy, lookup join and read projections

Apply `scripts/head_endpoint_ledger_cpp_trace.patch`,
`scripts/head_policy_cpp_trace.patch` and `scripts/head_join_cpp_trace.patch`
to the clean pinned C++ source for the equation trace. Set
`FP_MIG01_HEAD_ENDPOINT_LEDGER_TRACE=1` for both verifiers and run both
fixtures using the exact/clipped commands above.

```bash
python3 scripts/compare_head_policy.py "$rust_log" "$cpp_log"
python3 scripts/compare_head_policy.py --join "$rust_log" "$cpp_log"
```

For the read projections, use `scripts/head_functional_reads_cpp_trace.patch`
on the pinned C++ source. Set `FP_MIG01_FUNCTIONAL_READ_TRACE=1` for C++
and `FP_MIG01_HEAD_READ_TRACE=1` for Rust. The comparator accepts gzip
logs.

```bash
python3 scripts/compare_head_functional_reads.py "$rust_reads_log" "$cpp_reads_log"
```

## Full-size head ordered batch

Apply `scripts/head_ordered_batch_cpp_trace.patch` to pinned C++.
Run both fixtures with `FP_MIG01_HEAD_BATCH_TRACE=1` on both verifiers,
using the pinned build and profile arguments above.

```bash
python3 scripts/compare_head_ordered_batch.py "$rust_batch_log" "$cpp_batch_log"
```

## Full-size physical request, admission, BAT, FOLD and pending LIN

Use the pinned C++ build and both profile commands above. Apply the named
patches to clean pinned C++ source before compiling each trace binary.
Apply the BAT patch before the FOLD patch when collecting both together.

| Capture | C++ patch | Environment flag for both verifiers | Comparator |
|---|---|---|---|
| Physical request | `scripts/head_physical_cpp_trace.patch` | `FP_H_PHYSICAL_TRACE=1` | `python3 scripts/compare_a0_physical_exact.py --head "$rust_log" "$cpp_log"` |
| Live admission | `scripts/head_req_admission_cpp_trace.patch` | `FP_MIG01_HEAD_REQ_TRACE=1` | `python3 scripts/compare_head_req_admission.py "$rust_log" "$cpp_log"` |
| BAT | `scripts/head_bat_cpp_trace.patch` | `FP_MIG01_HEAD_BAT_TRACE=1` | `python3 scripts/compare_head_bat.py "$rust_log" "$cpp_log"` |
| FOLD | `scripts/head_fold_cpp_trace.patch` | `FP_MIG01_HEAD_FOLD_TRACE=1` | `python3 scripts/compare_head_fold.py "$rust_log" "$cpp_log"` |
| Terminal LOC | `scripts/head_loc_cpp_trace.patch` | `FP_MIG01_HEAD_LOC_TRACE=1` | `python3 scripts/compare_head_loc.py "$rust_log" "$cpp_log"` |
| Pending LIN | `scripts/head_pending_lin_cpp_trace.patch` | `FP_MIG01_HEAD_PENDING_LIN_TRACE=1` | `python3 scripts/compare_head_pending_lin.py "$rust_log" "$cpp_log"` |

## Full-size terminal IOPP, BATT and LIN

Terminal localization at round 48237 leads into six IOPP stages, including
BASE at 48270. Both fixtures replay through BASE and reconstruct BATT
at round 48271 from 12 body claims and one head claim. Rust checks all
3,076,096 combined row coefficients and 50 mask terms per fixture.
BATT hands off to LIN at round 48291. The public verifier recognizes the
two supported H821 model geometries and derives the clipped-gap request
context from the policy. The KEY, LINK and request authorization checks
still apply. The instrumented C++ reference and Rust BATT trace match on
83 extension-field elements per fixture. These are the batch challenge,
output target, 13 ordered factors, 18 point coordinates and 50 mask
coefficients. The reference completes the first, shared and second
request chains in 48,293, 68 and 30 rounds, respectively. All nine input
files per fixture match the pinned Git blobs.

Both fixtures complete four final LIN FOLD and CS transitions, check
88 BASE encodings and settle all 36 request groups. The first, shared
and second Rust chain lengths match the C++ counts above. Both public
CLIs exit 0 and agree on the verdict.

| Profile | Public verdict | Rust wall time on the Mac |
| --- | --- | ---: |
| full-size | `YES` | 394.58 s |
| full-size-clipped-gap | `WITHIN LIMITS: clipped-gap C=25856 theta=512 cap=1 s=15 sh=8` | 397.73 s |

The exact verdict authenticates token 52599. The clipped-gap verdict
covers tokens 24 through 1023, allows at most one gap above the clip
and authenticates next token 61122. Both use authorized copy 0. The
timings are for concurrent Rust runs, with peak RSS about 2.9 GB each.
The legacy audit scope line is informational. The public exit status
and verdict follow completed LIN settlement.

The release workspace passed 816 tests with zero failures and five
ignored. The authorized small-model C++ differential passed 22/22,
including 20 negative cases. `git diff --check` passed. Workspace formatting still reports
pre-existing differences. Strict Clippy stops on two existing blank
lines after doc comments in `crates/flashprove-iop/src/relation.rs`.

The first terminal replay failed because LOC admission expected the
small model's 655 group rows. The full-size inventory is derived from
the authenticated localization draws. The first final-LIN replay failed
because its CS and BASE counts came from the small-model trace. The
full-size reduction now checks the draw counts from the native-plan
transcript walk and preserves the per-tree projection and lifecycle
checks. The public CLI initially rejected both fixtures at the
small-only geometry gate.

### Reproduction

Run the following in Bash from the Rust checkout. The reference build
uses the pinned upstream source and adds logging around the request
chains and BATT.

```bash
set -euo pipefail
RUST_REPO="$PWD"
UPSTREAM="$HOME/Downloads/FlashProve"
PIN=9e2bdd8ff5bf9c62f18263d7dac189b0400b260c
EVIDENCE="$(mktemp -d)"
CPP_SRC="$EVIDENCE/cpp-src"
mkdir "$CPP_SRC"
git -C "$UPSTREAM" archive "$PIN" -- blocks prover verifier | tar -xf - -C "$CPP_SRC"
patch -d "$CPP_SRC" -p1 < "$RUST_REPO/scripts/terminal_request_cpp_trace.patch"
(
  cd "$CPP_SRC/verifier/src"
  g++-15 -isysroot "$(xcrun --show-sdk-path)" -B /usr/bin/ -O2 -fno-ipa-modref \
    -std=c++17 -pthread -I. -I../../blocks -I../../prover \
    -DBLK_FIELD=2 -DBLK_COUNT_HASH_CALLS=1 -DSERVING_BUILD=1 -DDIGEST_WORDS=8 \
    '-DVF_SOURCE_DIGEST="b454276003ab35a2426798e75b3ab9da149d9dbb7b7f148c34996a8e76a3338e"' \
    cp_verify.cpp -o "$EVIDENCE/cp_verify"
)
export CARGO_TARGET_DIR="$RUST_REPO/target/mig01-validation"
cargo build --release --offline --locked -p flashprove-cli -p flashprove-verifier \
  --bin flashprove --example mig01_fixture
cargo test --workspace --release --offline --locked | tee "$EVIDENCE/workspace-tests.log"

for profile in full-size full-size-clipped-gap; do
  fixture="$UPSTREAM/examples/$profile"
  files=(ivk/key.bin ivk/leaf/0.bin example.proof example.req example.y \
    config/policy.txt config/layout.txt config/KL.bin)
  paths=()
  for file in ID.txt "${files[@]}"; do
    object="examples/$profile/$file"
    test "$(git -C "$UPSTREAM" hash-object --no-filters "$object")" = \
      "$(git -C "$UPSTREAM" rev-parse "$PIN:$object")"
  done
  for file in "${files[@]}"; do paths+=("$fixture/$file"); done
  auth=$("$CARGO_TARGET_DIR/release/examples/mig01_fixture" auth-pinned "$fixture")
  read -r config_digest leaf_root <<< "$auth"
  identity="$(cat "$fixture/ID.txt")"
  cpp_policy=()
  rust_policy=()
  mode=verify
  if [[ "$profile" == full-size-clipped-gap ]]; then
    mode=verify-clipped
    rust_policy=(clipped-gap,25856,512,1,15,8)
    cpp_policy=(-policy "${rust_policy[0]}")
  fi
  "$EVIDENCE/cp_verify" "$fixture/config" "$fixture/ivk" "$fixture/example.req" \
    "$fixture/example.y" "$fixture/example.proof" -id "$identity" -q \
    "${cpp_policy[@]}" > "$EVIDENCE/$profile.cpp.log" 2>&1
  FP_MIG01_QUIET_GEOMETRY=1 "$CARGO_TARGET_DIR/release/flashprove" "$mode" \
    "${paths[@]}" "$identity" "$config_digest" "$leaf_root" 0 "${rust_policy[@]}" \
    > "$EVIDENCE/$profile.rust.log" 2>&1
  python3 scripts/compare_terminal_request.py \
    "$EVIDENCE/$profile.cpp.log" "$EVIDENCE/$profile.rust.log"
done

FP_MIG01_QUIET_GEOMETRY=1 python3 scripts/authorized_rejection_differential.py \
  --upstream "$UPSTREAM" --cpp "$EVIDENCE/cp_verify" \
  --rust "$CARGO_TARGET_DIR/release/flashprove" \
  --fixture-helper "$CARGO_TARGET_DIR/release/examples/mig01_fixture" --jobs 1
```

### Remaining obligations

1. Extend end-to-end differential coverage to the full-size mutation
   tables and additional supported request profiles.
2. Complete independent coefficient comparisons wherever the verifier
   inventory records only an internal identity or an accepting fixture.
   Cover physical H/U3/ZZ settlement and prohibited policy and topology
   variations.
3. Clear the formatting and strict Clippy baseline, rerun the expanded
   corpus in CI and close MIG-01 against its published criteria.

## Full-size rejection and physical parity checkpoint

The workspace formatting commit is `23726fb`. The Clippy cleanup is
`b4e6ab6`. It preserves the Rust 1.82 minimum and keeps the existing
function signatures. Narrow lint annotations cover established
many-argument calls and fallible interval methods. The release workspace
passed 816 tests with zero failures and five ignored. Both
`cargo fmt --all -- --check` and
`cargo clippy --offline --locked --workspace --all-targets -- -D warnings`
passed.

The pinned mutation helper and tables were reused on the two full-size
fixtures after validating their stored input hashes. Both full-size
requests end at the final context position and authenticate a next
token, so both use the table that mutates a bound next token. The
small-model clipped-gap table assumes an earlier end and a zero
placeholder. All 20 full-size rejection cases agreed with pinned C++.
Both positive controls passed in the physical trace runs. The
[rejection matrix](AUTHORIZED-REJECTION-DIFFERENTIAL.md) records the
rejection boundaries case by case.

At A2 round 11565, both Rust traces match pinned C++ on the BAT
challenge, six group members, all 3,295 ordered row targets, all 8,192
mask coefficients, the output target and four form evaluations. The
form evaluations are deterministic spot checks. The earlier A2
physical comparison establishes all 265,357,080 logical cells before BAT.

| Comparison | Result per full-size fixture |
| --- | --- |
| G0 normalized physical factors | 17 terms and 4,602,737 coefficients match pinned C++ |
| G1–G11 normalized physical factors | 187 terms and 50,625,707 coefficients match pinned C++ |
| A3–A11 exact physical matrices | 72 arrays, 2,388,213,720 logical cells, 37,710 mask coefficients and nine targets match pinned C++ |
| A2 BAT | 3,295 ordered row targets, 8,192 mask coefficients, batch challenge, output target and four form evaluations match pinned C++ |
| Authorized public verdict | Rust and C++ both accept the pinned exact and clipped-gap requests |
| Authorized rejection tests | 10/10 matching refusals on each profile |

The G0–G11 count is 55,228,444 coefficients per fixture. Comparison
covers the SHA-256 of the complete normalized factor records with
dimensions and ordinal inventory. Rust G0 captures ended once the
complete diagnostics had been emitted and replay had entered G1. The
public verdicts were checked separately on both complete proofs.
The A3–A11 coefficient proof uses the deterministic row-span method
and includes all U3, BZ and ZZ cells. The previously validated A0–A2
and output head comparisons remain in the checkpoint history.

The extended upstream table uses offsets and byte preconditions specific
to the small exact fixture. A full-size version of that corpus and
differential coverage for other request shapes remain open. Check those
before making a wider verifier compatibility claim. Then rerun the
expanded corpus in CI and review the MIG-01 closure criteria.

### Reproduce

Use the same pinned reference, fixture paths, authorized CLI arguments
and compiler flags as in the preceding section. Build a separate
reference binary from a fresh pinned source export for each named
patch. The three patches below affect only tracing.

```bash
export PYTHONDONTWRITEBYTECODE=1 FP_MIG01_QUIET_GEOMETRY=1
export CARGO_TARGET_DIR="$PWD/target/mig01-validation"
cargo fmt --all -- --check
cargo clippy --offline --locked --workspace --all-targets -- -D warnings
cargo test --workspace --release --offline --locked
cargo build --release --offline --locked -p flashprove-cli -p flashprove-verifier \
  --bin flashprove --example mig01_fixture
cargo build --release --offline --locked -p flashprove-walk --bin mig01_inference_replay

python3 scripts/authorized_rejection_differential.py --full-size \
  --upstream "$UPSTREAM" --cpp "$CPP_TERMINAL" \
  --rust "$CARGO_TARGET_DIR/release/flashprove" \
  --fixture-helper "$CARGO_TARGET_DIR/release/examples/mig01_fixture" --jobs 2
```

Build each reference binary with the pinned export and compiler command
in the terminal IOPP section. Apply `scripts/a2_bat_cpp_trace.patch`,
`scripts/body_physical_cpp_trace.patch` and
`scripts/attention_physical_cpp_trace.patch` in separate exports.
Set `CPP_A2_BAT`, `CPP_BODY` and `CPP_ATTENTION` to the resulting
executables, and `CPP_TERMINAL` to the terminal trace reference.
Build `CPP_G0` separately with `scripts/g0_full_physical_cpp_trace.patch`.

```bash
set -euo pipefail
run_cpp() {
  "$1" "$fixture/config" "$fixture/ivk" "$fixture/example.req" \
    "$fixture/example.y" "$fixture/example.proof" -id "$identity" -q "${cpp_policy[@]}"
}
run_rust() {
  "$CARGO_TARGET_DIR/release/flashprove" "$mode" \
    "$fixture/ivk/key.bin" "$fixture/ivk/leaf/0.bin" "$fixture/example.proof" \
    "$fixture/example.req" "$fixture/example.y" "$fixture/config/policy.txt" \
    "$fixture/config/layout.txt" "$fixture/config/KL.bin" \
    "$identity" "$config_digest" "$leaf_root" 0 "${rust_policy[@]}"
}
attention_records() {
  awk -v prefix="$1" '
    /^A([3-9]|1[01])_PHYS_(CPP|RUST)/ || /^A([3-9]|1[01])_DIFF (mask|target) / {
      split($1, label, "_")
      print > (prefix "." label[1] ".log")
    }
    /^YES$|^WITHIN LIMITS:|^NOT CHECKED:/ {print}
  '
}
for profile in full-size full-size-clipped-gap; do
  fixture="$UPSTREAM/examples/$profile"
  identity="$(cat "$fixture/ID.txt")"
  read -r config_digest leaf_root <<< "$("$CARGO_TARGET_DIR/release/examples/mig01_fixture" auth-pinned "$fixture")"
  mode=verify
  cpp_policy=()
  rust_policy=()
  if [[ "$profile" == full-size-clipped-gap ]]; then
    mode=verify-clipped
    rust_policy=(clipped-gap,25856,512,1,15,8)
    cpp_policy=(-policy "${rust_policy[0]}")
  fi

  FP_MIG01_A2_BAT_TRACE=1 run_cpp "$CPP_A2_BAT" > "$EVIDENCE/$profile.a2.cpp.log" 2>&1
  FP_MIG01_A2_BAT_TRACE=1 "$CARGO_TARGET_DIR/release/mig01_inference_replay" \
    "$fixture" audit > "$EVIDENCE/$profile.a2.rust.log" 2>&1
  python3 scripts/compare_a1_bat.py --stage A2 \
    "$EVIDENCE/$profile.a2.rust.log" "$EVIDENCE/$profile.a2.cpp.log"

  FP_MIG01_G0_PHYSICAL_TRACE=1 run_cpp "$CPP_G0" 2>&1 | \
    python3 scripts/digest_body_physical.py --g0-only > "$EVIDENCE/$profile.g0.cpp.digest"
  FP_MIG01_G0_PHYSICAL_TRACE=1 run_rust 2>&1 | \
    python3 scripts/digest_body_physical.py --g0-only > "$EVIDENCE/$profile.g0.rust.digest"
  cmp "$EVIDENCE/$profile.g0.cpp.digest" "$EVIDENCE/$profile.g0.rust.digest"

  FP_MIG01_PHYSICAL_REQ_TRACE=1 run_cpp "$CPP_BODY" 2>&1 | \
    python3 scripts/digest_body_physical.py > "$EVIDENCE/$profile.body.cpp.digest"
  FP_MIG01_PHYSICAL_REQ_TRACE=1 run_rust 2>&1 | \
    python3 scripts/digest_body_physical.py > "$EVIDENCE/$profile.body.rust.digest"
  cmp "$EVIDENCE/$profile.body.cpp.digest" "$EVIDENCE/$profile.body.rust.digest"

  FP_MIG01_ATTENTION_PHYSICAL_TRACE=1 run_cpp "$CPP_ATTENTION" 2>&1 | \
    attention_records "$EVIDENCE/$profile.cpp"
  (
    for stage in {3..11}; do export "RUSTFLASH_A${stage}_DUMP=1"; done
    run_rust 2>&1 | attention_records "$EVIDENCE/$profile.rust"
  )
  for stage in {3..11}; do
    python3 scripts/compare_a0_physical_exact.py "--a$stage" \
      "$EVIDENCE/$profile.rust.A$stage.log" "$EVIDENCE/$profile.cpp.A$stage.log"
  done
done
```

The feed-forward manifest covers the dimensions and SHA-256 of every
normalized row and column factor, keyed by group, originating array and
term ordinal. The attention comparison uses an exact row-span basis and
checks the mask vector and target separately.
