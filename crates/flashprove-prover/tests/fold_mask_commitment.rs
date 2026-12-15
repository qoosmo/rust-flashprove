use flashprove_field::{Ext3, Fp};
use flashprove_iop::code::Code;
use flashprove_merkle::{check_opening, read_opening, OracleTreeShape, PositionList};
use flashprove_prover::fold_mask::{FreshFoldMask, FreshFoldMaskError};
use flashprove_prover::sumcheck::{MaskedProductSumcheck, ProductSumcheck};
use flashprove_transcript::{Chain, RoundKind};

const MASK_CODE: Code = Code {
    log_n: 5,
    ell: 7,
    r: 2,
};

fn shape() -> OracleTreeShape {
    OracleTreeShape {
        log_n: MASK_CODE.log_n,
        log_n_zk: MASK_CODE.log_n,
        main_symbols: vec![0],
        mask_symbols: vec![6],
        tree_number: 3,
        salt_bytes: 40,
        stored: false,
        run: [7; 32],
        parameters: [9; 32],
    }
}

fn extension(a: u64, b: u64, c: u64) -> Ext3 {
    Ext3([a, b, c].map(|limb| Fp::from_canonical(limb).unwrap()))
}

fn coefficients() -> Vec<Ext3> {
    (0..7).map(|i| extension(i + 3, i * i, 2 * i + 1)).collect()
}

fn tails() -> Vec<Ext3> {
    (0..4).map(|i| extension(i + 50, 3 * i, 7 + i)).collect()
}

fn salts() -> Vec<u8> {
    (0..(32 * 40))
        .map(|i| (i / 40 * 31 + i % 40) as u8)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn fresh_fold_mask_matches_cpp_root_and_opening_and_binds_epsilon() {
    let shape = shape();
    let fresh = FreshFoldMask::commit(
        1,
        MASK_CODE,
        shape.clone(),
        coefficients(),
        tails(),
        salts(),
    )
    .unwrap();
    let mut reference = include_str!("fixtures/mig02-cpp-fold-commitment.txt").lines();
    let (tree, hiding, retained_tail) = fresh.into_parts();
    assert_eq!(retained_tail, tails());
    let root = tree.root();
    assert_eq!(hex(&root), reference.next().unwrap());

    let positions = PositionList::from_draws(vec![31, 0, 31], shape.log_n).unwrap();
    let bytes = tree.open(&positions).unwrap();
    assert_eq!(hex(&bytes), reference.next().unwrap());
    assert!(reference.next().is_none());
    let (opening, used) = read_opening(&bytes, &shape, &positions).unwrap();
    assert_eq!(used, bytes.len());
    check_opening(&root, &shape, &positions, &opening, None).unwrap();

    let product = ProductSumcheck::new(vec![Ext3::ONE; 8], vec![Ext3::ONE; 8]).unwrap();
    let mut chain = Chain::new(17, [4; 32]).unwrap();
    let mut replay = chain.clone();
    let expected_payload = [root.as_slice(), &hiding.sum().to_le_bytes()].concat();
    replay
        .close_round(&expected_payload, RoundKind::Epsilon, 0, 0)
        .unwrap();
    let mut proof = Vec::new();
    let prover =
        MaskedProductSumcheck::write_start(product, hiding, Some(root), &mut chain, &mut proof)
            .unwrap();
    assert_eq!(proof, expected_payload);
    assert_eq!(chain.value(), replay.value());
    assert!(prover.round().is_some());
}

#[test]
fn fresh_fold_mask_generates_private_inputs_and_checks_geometry() {
    let shape = shape();
    let fresh = FreshFoldMask::generate(3, 1, MASK_CODE, shape.clone()).unwrap();
    let positions = PositionList::from_draws(vec![31, 0], shape.log_n).unwrap();
    let (tree, _, tails) = fresh.into_parts();
    assert_eq!(tails.len(), 4);
    let bytes = tree.open(&positions).unwrap();
    let (opening, used) = read_opening(&bytes, &shape, &positions).unwrap();
    assert_eq!(used, bytes.len());
    check_opening(&tree.root(), &shape, &positions, &opening, None).unwrap();

    assert!(matches!(
        FreshFoldMask::commit(
            1,
            MASK_CODE,
            shape.clone(),
            coefficients(),
            vec![Ext3::ZERO; 3],
            salts()
        ),
        Err(FreshFoldMaskError::Shape)
    ));
    assert!(matches!(
        FreshFoldMask::generate(3, 2, MASK_CODE, shape),
        Err(FreshFoldMaskError::Shape)
    ));
}

#[test]
fn indexed_fold_draws_and_readback_match_cpp() {
    use flashprove_prover::coins::{CoinContext, CoinKind, NumberedCoins};
    use flashprove_prover::fold_mask::IndexedFoldMask;
    use FreshFoldMaskError::{CoefficientsChanged, Shape, TailChanged};

    let key = std::array::from_fn(|i| i as u8);
    let context = CoinContext {
        counter: 5,
        version: 0x81902,
        object: 1,
        member: 3,
    };
    let mut coins = NumberedCoins::new(&key, context);
    assert!(matches!(
        IndexedFoldMask::draw(&mut coins, 3, 2, MASK_CODE, shape()),
        Err(Shape)
    ));
    assert!(coins.ledger().is_empty());

    let indexed = IndexedFoldMask::draw(&mut coins, 3, 1, MASK_CODE, shape()).unwrap();
    let mut held_coefficients = indexed.coefficients().to_vec();
    let mut held_tails = indexed.tails().to_vec();
    let (fresh, provenance) = indexed.commit(&mut coins).unwrap();

    let mut reference = include_str!("fixtures/mig02-cpp-indexed-fold-mask.txt").lines();
    assert_eq!(coins.ledger().len(), 9);
    for entry in coins.ledger() {
        let line = format!(
            "{} {} {}",
            entry.stream,
            u8::from(entry.kind == CoinKind::FieldElements),
            entry.count
        );
        assert_eq!(Some(line.as_str()), reference.next());
    }
    let fields = |line: &str| {
        line.split_whitespace()
            .map(|x| Fp::from_canonical(x.parse().unwrap()).unwrap())
            .collect::<Vec<_>>()
    };
    let coefficients: Vec<_> = held_coefficients.iter().flat_map(|x| x.0).collect();
    assert_eq!(coefficients, fields(reference.next().unwrap()));
    let row_major_tails: Vec<_> = [0, 2, 1, 3]
        .into_iter()
        .flat_map(|i| held_tails[i].0)
        .collect();
    assert_eq!(row_major_tails, fields(reference.next().unwrap()));

    let tree = fresh.commitment();
    assert_eq!(Some(hex(&tree.root()).as_str()), reference.next());
    let positions = PositionList::from_draws(vec![31, 0, 31], MASK_CODE.log_n).unwrap();
    let opening = tree.open(&positions).unwrap();
    assert_eq!(Some(hex(&opening).as_str()), reference.next());
    assert!(reference.next().is_none());

    provenance
        .check_readback(&coins, &held_coefficients, &held_tails)
        .unwrap();
    let last = held_coefficients.len() - 1;
    held_coefficients[last].0[1] += Fp::ONE;
    assert!(matches!(
        provenance.check_readback(&coins, &held_coefficients, &held_tails),
        Err(CoefficientsChanged)
    ));
    held_coefficients[last].0[1] -= Fp::ONE;
    held_tails[2].0[1] += Fp::ONE;
    assert!(matches!(
        provenance.check_readback(&coins, &held_coefficients, &held_tails),
        Err(TailChanged)
    ));
    held_tails.pop();
    assert!(matches!(
        provenance.check_readback(&coins, &held_coefficients, &held_tails),
        Err(Shape)
    ));
    assert_eq!(coins.ledger().len(), 9);
}

#[test]
fn indexed_fold_checks_the_committed_mask_before_emitting_rounds() {
    use flashprove_prover::coins::{CoinContext, NumberedCoins};
    use flashprove_prover::fold_mask::{IndexedFoldMask, IndexedFoldRun};

    let make_mask = |key| {
        let mut coins = NumberedCoins::new(&[key; 32], CoinContext::default());
        let (mask, receipt) = IndexedFoldMask::draw(&mut coins, 3, 1, MASK_CODE, shape())
            .unwrap()
            .commit(&mut coins)
            .unwrap();
        (coins, mask, receipt)
    };
    let product = || ProductSumcheck::new(vec![Ext3::ONE; 8], vec![Ext3::ONE; 8]).unwrap();
    let (coins, mask, receipt) = make_mask(1);
    let (_, wrong_mask, _) = make_mask(2);
    let mut chain = Chain::new(9, [7; 32]).unwrap();
    let mut proof = Vec::new();
    assert!(matches!(
        IndexedFoldRun::write_start(
            product(),
            wrong_mask,
            &receipt,
            &coins,
            &mut chain,
            &mut proof
        ),
        Err(FreshFoldMaskError::CoefficientsChanged)
    ));
    assert!(proof.is_empty());
    assert_eq!(chain.rounds(), 0);
    let root = mask.commitment().root();
    let mut run =
        IndexedFoldRun::write_start(product(), mask, &receipt, &coins, &mut chain, &mut proof)
            .unwrap();
    assert_eq!(&proof[..32], &root);
    for _ in 0..3 {
        run.write_round(&mut chain, &mut proof).unwrap();
    }
    let (sumcheck, commitment, tails) = run.into_finished().unwrap();
    assert_eq!(sumcheck.end_values().unwrap().0, [Ext3::ONE; 2]);
    assert_eq!(commitment.root(), root);
    assert_eq!(tails.len(), 4);
    assert_eq!(chain.rounds(), 4);
    assert_eq!(coins.ledger().len(), 9);
}

#[test]
fn indexed_group_fold_binds_multicolumn_claim_and_witness() {
    use flashprove_iop::fold::{fold_low, FoldVerifierRounds};
    use flashprove_iop::relation::GroupLayout;
    use flashprove_prover::coins::{CoinContext, NumberedCoins};
    use flashprove_prover::fold_mask::{write_indexed_group_fold, GroupFoldInput, IndexedFoldMask};
    use flashprove_prover::fold_witness::{FoldWitnessMember, FoldWitnessWidths, WitnessPart};

    let layout = GroupLayout {
        k: 3,
        h: 1,
        log_ell: 2,
        log_ell_zk: 3,
        members: vec![0, 1],
        kept: vec![false, true],
        main_first: vec![0, GroupLayout::NONE],
        mask_first: vec![0, 1],
    };
    let values = |count, offset| -> Vec<_> {
        (0..count)
            .map(|i| extension(offset + i, i * i + 1, 2 * i))
            .collect()
    };
    let main = values(24, 20);
    let main_tail = values(16, 50);
    let kept = values(3, 70);
    let kept_tail = values(2, 80);
    let old_mask = values(14, 90);
    let old_tail = values(4, 120);
    let select =
        |values: &[Ext3], row| -> Vec<_> { values.iter().skip(row).step_by(2).copied().collect() };
    let old_mask_a = select(&old_mask, 0);
    let old_mask_b = select(&old_mask, 1);
    let old_tail_a = select(&old_tail, 0);
    let old_tail_b = select(&old_tail, 1);
    let members = [
        FoldWitnessMember {
            main: WitnessPart {
                rows: 8,
                messages: &main,
                tails: &main_tail,
            },
            mask: WitnessPart {
                rows: 1,
                messages: &old_mask_a,
                tails: &old_tail_a,
            },
        },
        FoldWitnessMember {
            main: WitnessPart {
                rows: 1,
                messages: &kept,
                tails: &kept_tail,
            },
            mask: WitnessPart {
                rows: 1,
                messages: &old_mask_b,
                tails: &old_tail_b,
            },
        },
    ];
    let c = values(24, 140);
    let d = values(14, 180);
    let kept_value = extension(10, 8, 6);
    let inner = |left: &[Ext3], right: &[Ext3]| {
        assert_eq!(left.len(), right.len());
        left.iter()
            .zip(right)
            .fold(Ext3::ZERO, |sum, (&x, &y)| sum + x * y)
    };
    let target = inner(&c, &main) + inner(&d, &old_mask) + kept_value;
    let input = |target| GroupFoldInput {
        layout: &layout,
        members: &members,
        widths: FoldWitnessWidths {
            main: 3,
            main_tail: 2,
            mask: 7,
            mask_tail: 2,
        },
        main_coefficients: c.clone(),
        mask_coefficients: d.clone(),
        kept_value,
        target,
    };
    let mut coins = NumberedCoins::new(&[17; 32], CoinContext::default());
    let mut prepare = || {
        IndexedFoldMask::draw(&mut coins, 3, 1, MASK_CODE, shape())
            .unwrap()
            .commit(&mut coins)
            .unwrap()
    };
    let (invalid_mask, invalid_receipts) = prepare();
    let (mask, receipts) = prepare();

    let mut chain = Chain::new(19, [9; 32]).unwrap();
    let mut replay = chain.clone();
    let mut proof = vec![7];
    assert!(matches!(
        write_indexed_group_fold(
            input(target + Ext3::ONE),
            invalid_mask,
            &invalid_receipts,
            &coins,
            &mut chain,
            &mut proof
        ),
        Err(FreshFoldMaskError::TargetMismatch)
    ));
    assert_eq!(proof, [7]);
    assert_eq!(chain.value(), replay.value());

    let out = write_indexed_group_fold(
        input(target),
        mask,
        &receipts,
        &coins,
        &mut chain,
        &mut proof,
    )
    .unwrap();
    let proof = &proof[1..];
    assert_eq!(proof.len(), 56 + 3 * 48);
    assert_eq!(proof[..32], out.fresh_tree.root());
    let hiding_sum = Ext3::from_le_bytes(&proof[32..56]).unwrap();
    let epsilon = replay
        .close_round(&proof[..56], RoundKind::Epsilon, 0, 0)
        .unwrap()
        .extension()
        .unwrap();
    let mut verifier = FoldVerifierRounds::new(hiding_sum, epsilon, target);
    for (payload, &expected) in proof[56..].chunks_exact(48).zip(&out.gamma) {
        let c0 = Ext3::from_le_bytes(&payload[..24]).unwrap();
        let c2 = Ext3::from_le_bytes(&payload[24..]).unwrap();
        let challenge = replay
            .close_round(payload, RoundKind::Algebraic, 0, 0)
            .unwrap()
            .extension()
            .unwrap();
        assert_eq!(challenge, expected);
        verifier.round(c0, c2, challenge);
    }
    assert_eq!(chain.value(), replay.value());
    assert_eq!(out.witness.main, fold_low(main, &out.gamma, 3));
    assert_eq!(out.witness.main_tail, fold_low(main_tail, &out.gamma, 3));
    assert_eq!(out.witness.mask[0], fold_low(old_mask, &out.gamma, 1));
    assert_eq!(out.witness.mask_tail[0], fold_low(old_tail, &out.gamma, 1));
    assert_eq!(out.target, verifier.claim());
    assert_eq!(
        out.target,
        inner(&out.main_coefficients, &out.witness.main)
            + inner(&out.mask_coefficients[0], &out.witness.mask[0])
            + inner(&out.mask_coefficients[1], &out.witness.mask[1])
            + out.kept_factor * kept_value
    );
}

#[test]
fn structured_group_row_lowers_actual_columns_and_kept_values() {
    use flashprove_iop::relation::{GroupLayout, GroupRow, KeptForm};
    use flashprove_iop::tensor::{Form, Tensor};
    use flashprove_prover::fold_mask::GroupFoldInput;
    use flashprove_prover::fold_witness::{FoldWitnessMember, FoldWitnessWidths, WitnessPart};

    let layout = GroupLayout {
        k: 3,
        h: 1,
        log_ell: 2,
        log_ell_zk: 3,
        members: vec![3, 7],
        kept: vec![false, true],
        main_first: vec![0, GroupLayout::NONE],
        mask_first: vec![GroupLayout::NONE; 2],
    };
    let absent = WitnessPart {
        rows: 0,
        messages: &[],
        tails: &[],
    };
    let kept = [extension(3, 5, 7); 9];
    let members = [
        FoldWitnessMember {
            main: WitnessPart {
                rows: 8,
                messages: &[Ext3::ONE; 24],
                tails: &[],
            },
            mask: absent,
        },
        FoldWitnessMember {
            main: WitnessPart {
                rows: 3,
                messages: &kept,
                tails: &[],
            },
            mask: absent,
        },
    ];
    let widths = FoldWitnessWidths {
        main: 3,
        main_tail: 0,
        mask: 7,
        mask_tail: 0,
    };

    let mut c = Form::default();
    c.add(Tensor::eq(&[extension(2, 3, 4); 5], Ext3::ONE));
    c.add_entry(23, Ext3::ONE);
    c.add_entry(23, Ext3::ONE);
    c.add_entry(24, extension(101, 102, 103)); // padded column
    let mut kept_form = Form::default();
    kept_form.add_entry(10, Ext3::ONE); // row 2, column 2, padded stride 4
    kept_form.add_entry(11, extension(121, 122, 123)); // padded row
    kept_form.add_entry(12, extension(131, 132, 133)); // padded column
    let mut row = GroupRow {
        c,
        kept: vec![KeptForm {
            oracle: 7,
            c: kept_form,
        }],
        d: (0..14).map(|i| extension(i, 9, 10)).collect(),
        target: extension(11, 13, 17),
        ..GroupRow::default()
    };
    let lowered = GroupFoldInput::from_group_row(&layout, &members, widths, &row).unwrap();
    assert_eq!(
        lowered.main_coefficients,
        (0..24).map(|i| row.c.at(i)).collect::<Vec<_>>()
    );
    assert_eq!(lowered.mask_coefficients, row.d);
    assert_eq!(lowered.kept_value, kept[8]);
    assert_eq!(lowered.target, row.target);

    for invalid_oracle in [3, 99] {
        row.kept[0].oracle = invalid_oracle;
        assert!(matches!(
            GroupFoldInput::from_group_row(&layout, &members, widths, &row),
            Err(FreshFoldMaskError::Shape)
        ));
    }
    row.kept[0].oracle = 7;
    row.c.add_entry(32, Ext3::ONE);
    assert!(matches!(
        GroupFoldInput::from_group_row(&layout, &members, widths, &row),
        Err(FreshFoldMaskError::Shape)
    ));
    row.c.entries.pop();
    row.d.pop();
    assert!(matches!(
        GroupFoldInput::from_group_row(&layout, &members, widths, &row),
        Err(FreshFoldMaskError::Shape)
    ));
}
