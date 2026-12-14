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
