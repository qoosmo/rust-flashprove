use flashprove_field::Fp;
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::code::{Code, Codes};
use flashprove_iop::relation::Statement;
use flashprove_iop::shapes::OracleShape;
use flashprove_merkle::prover::OracleCommitment;
use flashprove_merkle::{check_opening, read_opening, OracleTreeShape, PositionList};
use flashprove_prover::openings::{OpeningLedger, OpeningWriteError};
use flashprove_prover::oracle::{commit_oracle, OraclePart, RowBatch, RowField};

const MAIN: Code = Code {
    log_n: 4,
    ell: 2,
    r: 6,
};
const MASK: Code = Code {
    log_n: 3,
    ell: 2,
    r: 4,
};

fn fixture(mask_answers: u32) -> (Statement, TreeBook, Vec<OracleCommitment>) {
    let mut st = Statement::new(Codes {
        base: vec![MAIN],
        mask: vec![MASK],
    });
    let mut book = TreeBook::new(0);
    let main = OracleShape {
        code: Some(0),
        main_rows: 1,
        main_deg: 1,
        mask_rows: 0,
        mask_code: None,
        answers: 1,
    };
    let mask = OracleShape {
        code: None,
        main_rows: 0,
        main_deg: 1,
        mask_rows: 1,
        mask_code: Some(0),
        answers: mask_answers,
    };
    book.enter(
        &mut st,
        &[
            OracleNotice {
                shape: main,
                leaf_class: 0,
            },
            OracleNotice {
                shape: mask,
                leaf_class: 0,
            },
            OracleNotice {
                shape: mask,
                leaf_class: 1,
            },
        ],
    )
    .unwrap();

    let words = |first: u64, n| {
        (first..first + n)
            .map(|v| Fp::from_canonical(v).unwrap())
            .collect::<Vec<_>>()
    };
    let mut commitments = Vec::new();
    for tree in 0..2 {
        let layout = book.tree(tree);
        let shape = OracleTreeShape {
            tree_number: tree,
            log_n: layout.log_n,
            log_n_zk: layout.log_n_zk,
            main_symbols: layout.main_symbols.iter().map(|&n| n as usize).collect(),
            mask_symbols: layout.mask_symbols.iter().map(|&n| n as usize).collect(),
            salt_bytes: 40,
            stored: false,
            run: [7; 32],
            parameters: [9; 32],
        };
        let salts = (0..(40 << shape.log_n))
            .map(|i| (i * 17 + 3) as u8)
            .collect();
        let main_messages = words(10, 2);
        let main_tails = words(500, 6);
        let mask_messages = words(20 + 100 * u64::from(tree), 6);
        let mask_tails = words(30 + 100 * u64::from(tree), 12);
        let mut parts = Vec::new();
        if tree == 0 {
            parts.push(OraclePart {
                main: Some(RowBatch {
                    code: MAIN,
                    field: RowField::Base,
                    rows: 1,
                    messages: &main_messages,
                    tails: &main_tails,
                }),
                mask: None,
            });
        }
        parts.push(OraclePart {
            main: None,
            mask: Some(RowBatch {
                code: MASK,
                field: RowField::Cubic,
                rows: 1,
                messages: &mask_messages,
                tails: &mask_tails,
            }),
        });
        commitments.push(commit_oracle(shape, &parts, salts).unwrap());
    }
    (st, book, commitments)
}

#[test]
fn loc_file_only_suffix_matches_cpp_and_verifies() {
    let (st, book, commitments) = fixture(0);
    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let mut ledger = OpeningLedger::default();
    let mut proof = vec![0x33];
    ledger
        .append(
            &st,
            &book,
            &[2, 1, 0],
            &at,
            |tree| commitments.get(tree as usize),
            &mut proof,
        )
        .unwrap();
    assert_eq!(proof[0], 0x33);
    let hex = proof[1..]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert_eq!(
        hex,
        include_str!("fixtures/mig02-cpp-loc-opening.txt").trim()
    );
    let mut suffix = &proof[1..];
    for commitment in &commitments {
        let shape = commitment.shape();
        let own = at.for_tree(shape.log_n).unwrap();
        let (opening, used) = read_opening(suffix, shape, &own).unwrap();
        check_opening(&commitment.root(), shape, &own, &opening, None).unwrap();
        suffix = &suffix[used..];
    }
    assert!(suffix.is_empty());
}

#[test]
fn failures_leave_the_bytes_and_every_tree_counter_untouched() {
    let (st, book, commitments) = fixture(0);
    let lookup = |tree| commitments.get(tree as usize);
    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let mut ledger = OpeningLedger::default();
    let mut proof = vec![0x33];
    assert!(matches!(
        ledger.append(&st, &book, &[0], &at, lookup, &mut proof),
        Err(OpeningWriteError::InvalidLayout(_))
    ));
    assert!(matches!(
        ledger.append(
            &st,
            &book,
            &[0, 1, 2],
            &at,
            |tree| (tree == 0).then_some(&commitments[0]),
            &mut proof
        ),
        Err(OpeningWriteError::MissingCommitment(1))
    ));
    assert!(matches!(
        ledger.append(
            &st,
            &book,
            &[0, 1, 2],
            &at,
            |tree| Some(&commitments[1 - tree as usize]),
            &mut proof
        ),
        Err(OpeningWriteError::InvalidLayout(_))
    ));
    assert_eq!(proof, [0x33]);
    ledger
        .append(&st, &book, &[0, 1, 2], &at, lookup, &mut proof)
        .unwrap();
    let before = proof.clone();
    let one = PositionList::from_draws(vec![0], 4).unwrap();
    assert!(matches!(
        ledger.append(&st, &book, &[0, 1, 2], &one, lookup, &mut proof),
        Err(OpeningWriteError::InvalidLayout(_))
    ));
    assert_eq!(proof, before);

    let mut budgeted = OpeningLedger::default();
    let over = PositionList::from_draws(vec![0, 1, 2, 3, 4], 4).unwrap();
    assert!(matches!(
        budgeted.append(&st, &book, &[0, 1], &over, lookup, &mut proof),
        Err(OpeningWriteError::HidingBudget(0))
    ));
    assert_eq!(proof, before);
    budgeted
        .append(&st, &book, &[0, 1], &at, lookup, &mut proof)
        .unwrap();
}

#[test]
fn cumulative_short_budget_counts_only_distinct_positions_in_each_list() {
    let (st, book, commitments) = fixture(1);
    let lookup = |tree| commitments.get(tree as usize);
    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let mut ledger = OpeningLedger::default();
    let mut proof = Vec::new();
    for _ in 0..2 {
        ledger
            .append(&st, &book, &[2], &at, lookup, &mut proof)
            .unwrap();
    }
    let before = proof.len();
    assert!(matches!(
        ledger.append(&st, &book, &[2], &at, lookup, &mut proof),
        Err(OpeningWriteError::HidingBudget(1))
    ));
    assert_eq!(proof.len(), before);
}

#[test]
fn routed_opening_columns_and_fold_carry_match_pinned_cpp() {
    use flashprove_field::Ext3;
    use flashprove_iop::fold::SingleRows;
    use flashprove_iop::relation::GroupLayout;
    use flashprove_prover::openings::{route_opened_symbols, single_rows_symbols};

    let (st, book, commitments) = fixture(0);
    let lookup = |tree| commitments.get(tree as usize);
    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let mut proof = Vec::new();
    OpeningLedger::default()
        .append(&st, &book, &[2, 1, 0], &at, lookup, &mut proof)
        .unwrap();
    let opened = route_opened_symbols(&st, &book, &[0, 1, 2], &at, lookup, &proof).unwrap();
    assert_eq!(opened.positions(), [0, 8, 15]);
    let mut symbols: Vec<_> = opened
        .columns()
        .iter()
        .flatten()
        .flat_map(|column| column.main.iter().chain(&column.mask).copied())
        .collect();
    for kept in [false, true] {
        let input = SingleRows {
            code: 0,
            mask_code: 0,
            layout: GroupLayout {
                k: 1,
                h: 0,
                log_ell: 1,
                log_ell_zk: 1,
                members: vec![0, 1],
                kept: vec![kept, false],
                main_first: vec![0, GroupLayout::NONE],
                mask_first: vec![GroupLayout::NONE, 0],
            },
            gamma: vec![Ext3([Fp::from_canonical(3).unwrap(), Fp::ZERO, Fp::ZERO])],
            masks: 2,
            fresh: 2,
            c: Default::default(),
            kept: Vec::new(),
            d: Vec::new(),
            target: Ext3::ZERO,
            kept_rows: u64::from(kept),
        };
        symbols.extend(single_rows_symbols(&input, &opened).unwrap());
    }
    let expected: Vec<_> = include_str!("fixtures/mig02-cpp-loc-carry.txt")
        .lines()
        .map(|line| {
            let values: Vec<_> = line
                .split_whitespace()
                .map(|word| Fp::from_canonical(word.parse().unwrap()).unwrap())
                .collect();
            Ext3(values.try_into().unwrap())
        })
        .collect();
    assert_eq!(symbols, expected);
    assert_eq!(symbols.len(), 30);

    let mut damaged = proof.clone();
    damaged[0] ^= 1;
    assert!(matches!(
        route_opened_symbols(&st, &book, &[0, 1, 2], &at, lookup, &damaged),
        Err(OpeningWriteError::Merkle(_))
    ));
    damaged = proof;
    damaged.push(0);
    assert!(matches!(
        route_opened_symbols(&st, &book, &[0, 1, 2], &at, lookup, &damaged),
        Err(OpeningWriteError::InvalidLayout(_))
    ));
}

#[test]
fn adopted_short_tree_shares_budget_under_its_new_number() {
    use flashprove_prover::openings::OpeningTree;

    let (source, source_book, commitments) = fixture(1);
    let mut target = Statement::new(source.codes().clone());
    let mut target_book = TreeBook::new(0);
    target_book
        .enter(
            &mut target,
            &[OracleNotice {
                shape: source.checked_oracle(2).unwrap().shape,
                leaf_class: 0,
            }],
        )
        .unwrap();
    let mut origin = OpeningLedger::default();
    let mut continued = OpeningLedger::default();
    continued
        .adopt(
            OpeningTree {
                statement: &target,
                book: &target_book,
                number: 0,
            },
            &mut origin,
            OpeningTree {
                statement: &source,
                book: &source_book,
                number: 1,
            },
            &commitments[1],
        )
        .unwrap();

    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let mut first = Vec::new();
    let mut second = Vec::new();
    origin
        .append(
            &source,
            &source_book,
            &[2],
            &at,
            |_| Some(&commitments[1]),
            &mut first,
        )
        .unwrap();
    continued
        .append(
            &target,
            &target_book,
            &[0],
            &at,
            |_| Some(&commitments[1]),
            &mut second,
        )
        .unwrap();
    assert_eq!(first, second);
    let hex: String = second.iter().map(|byte| format!("{byte:02x}")).collect();
    assert_eq!(hex, include_str!("fixtures/mig02-cpp-loc-adopt.txt").trim());
    let original = origin
        .route(
            &source,
            &source_book,
            &[2],
            &at,
            |_| Some(&commitments[1]),
            &first,
        )
        .unwrap();
    let adopted = continued
        .route(
            &target,
            &target_book,
            &[0],
            &at,
            |_| Some(&commitments[1]),
            &second,
        )
        .unwrap();
    assert_eq!(original.columns(), adopted.columns());
    assert_eq!(original.positions(), adopted.positions());

    let before = second.clone();
    assert!(matches!(
        continued.append(
            &target,
            &target_book,
            &[0],
            &at,
            |_| Some(&commitments[1]),
            &mut second
        ),
        Err(OpeningWriteError::HidingBudget(0))
    ));
    assert!(matches!(
        origin.append(
            &source,
            &source_book,
            &[2],
            &at,
            |_| Some(&commitments[1]),
            &mut second
        ),
        Err(OpeningWriteError::HidingBudget(1))
    ));
    assert_eq!(second, before);
}

#[test]
fn single_list_masks_cannot_be_adopted() {
    use flashprove_prover::openings::OpeningTree;

    let (st, book, commitments) = fixture(0);
    let mut origin = OpeningLedger::default();
    let mut continued = OpeningLedger::default();
    let tree = || OpeningTree {
        statement: &st,
        book: &book,
        number: 1,
    };
    assert!(matches!(
        continued.adopt(tree(), &mut origin, tree(), &commitments[1]),
        Err(OpeningWriteError::InvalidLayout(_))
    ));
}
