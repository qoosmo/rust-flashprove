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
