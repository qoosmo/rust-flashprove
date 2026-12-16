use flashprove_field::{Ext3, Fp};
use flashprove_iop::book::{OracleNotice, TreeBook};
use flashprove_iop::code::{Code, Codes};
use flashprove_iop::cs::{Cut, SwitchTarget};
use flashprove_iop::fold::SingleRows;
use flashprove_iop::relation::{GroupLayout, Part, Statement};
use flashprove_iop::send::{admit_all, seed_shape, SampleSeed};
use flashprove_iop::shapes::OracleShape;
use flashprove_merkle::prover::OracleCommitment;
use flashprove_merkle::{OracleTreeShape, PositionList};
use flashprove_prover::cs::{admit_carry, carry_draft};
use flashprove_prover::fold_witness::FoldWitness;
use flashprove_prover::openings::{route_opened_symbols, OpeningLedger};

fn fp(x: u64) -> Fp {
    Fp::from_canonical(x).unwrap()
}

fn word(x: u64) -> Ext3 {
    Ext3([fp(x), Fp::ZERO, Fp::ZERO])
}

fn old_oracles() -> (Statement, TreeBook, Vec<OracleCommitment>) {
    let mut st = Statement::new(Codes {
        base: vec![
            Code {
                log_n: 4,
                ell: 2,
                r: 6,
            },
            Code {
                log_n: 6,
                ell: 32,
                r: 4,
            },
            Code {
                log_n: 6,
                ell: 2,
                r: 4,
            },
        ],
        mask: vec![
            Code {
                log_n: 3,
                ell: 2,
                r: 4,
            },
            Code {
                log_n: 6,
                ell: 32,
                r: 4,
            },
        ],
    });
    let main = OracleShape {
        code: Some(0),
        main_rows: 1,
        main_deg: 1,
        mask_rows: 0,
        mask_code: None,
        answers: 0,
    };
    let mask = OracleShape {
        code: None,
        main_rows: 0,
        main_deg: 1,
        mask_rows: 1,
        mask_code: Some(0),
        answers: 0,
    };
    let mut book = TreeBook::new(0);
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
    let commitments = (0..2)
        .map(|tree| {
            let layout = book.tree(tree);
            let shape = OracleTreeShape {
                log_n: layout.log_n,
                log_n_zk: layout.log_n_zk,
                main_symbols: layout.main_symbols.iter().map(|&n| n as usize).collect(),
                mask_symbols: layout.mask_symbols.iter().map(|&n| n as usize).collect(),
                tree_number: tree,
                salt_bytes: 40,
                stored: false,
                run: [7; 32],
                parameters: [9; 32],
            };
            let n = 1_u64 << layout.log_n;
            let columns = (0..n)
                .flat_map(|x| {
                    let base = u64::from(tree) * 100;
                    (tree == 0).then_some(fp(10 + x)).into_iter().chain([
                        fp(base + 20 + (x & 7)),
                        fp(base + 30),
                        fp(base + 40),
                    ])
                })
                .collect();
            OracleCommitment::build(shape, columns, vec![9; n as usize * 40]).unwrap()
        })
        .collect();
    (st, book, commitments)
}

fn input() -> SingleRows {
    let mut c = flashprove_iop::tensor::Form::default();
    c.add_entry(0, word(2));
    SingleRows {
        code: 0,
        mask_code: 0,
        layout: GroupLayout {
            k: 1,
            h: 0,
            log_ell: 1,
            log_ell_zk: 1,
            members: vec![0, 1],
            kept: vec![false; 2],
            main_first: vec![0, GroupLayout::NONE],
            mask_first: vec![GroupLayout::NONE, 0],
        },
        gamma: vec![word(3)],
        masks: 2,
        fresh: 2,
        c,
        kept: Vec::new(),
        d: vec![vec![word(5), word(6)], vec![word(7), word(8)]],
        target: word(90),
        kept_rows: 0,
    }
}

#[test]
fn zero_room_drafts_and_ordered_admission_match_cpp() {
    let (mut st, book, commitments) = old_oracles();
    let lookup = |tree| commitments.get(tree as usize);
    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let mut proof = Vec::new();
    OpeningLedger::default()
        .append(&st, &book, &[0, 1, 2], &at, lookup, &mut proof)
        .unwrap();
    let opened = route_opened_symbols(&st, &book, &[0, 1, 2], &at, lookup, &proof).unwrap();
    let input = input();
    let witness = FoldWitness {
        main: (10..12).map(word).collect(),
        main_tail: (20..26).map(word).collect(),
        mask: [(30..32).map(word).collect(), (40..42).map(word).collect()],
        mask_tail: [(50..54).map(word).collect(), (60..64).map(word).collect()],
    };
    let mut actual = Vec::new();
    for mask in [false, true] {
        let shape = OracleShape {
            code: Some(1),
            main_rows: if mask { 1 } else { 2 },
            main_deg: 3,
            mask_rows: u64::from(mask),
            mask_code: mask.then_some(1),
            answers: 1,
        };
        let target = SwitchTarget {
            shape,
            main: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: Cut {
                part: if mask { Part::Mask } else { Part::Main },
                bits: 0,
                first_row: u64::from(!mask),
            },
        };
        let draft = carry_draft(&st, &input, &witness, &target, false).unwrap();
        let uniform = carry_draft(&st, &input, &witness, &target, true).unwrap();
        assert_eq!(draft.main[0..2], uniform.main[0..2]);
        assert_eq!(
            if mask {
                uniform.mask.last()
            } else {
                uniform.main.last()
            },
            Some(&Ext3::ZERO)
        );
        assert_ne!(draft, uniform);
        let carrying = st.sent(shape).unwrap();
        let group = st.new_group("carry", 1, 1).unwrap();
        assert!(admit_carry(&mut st, &input, &target, group, carrying, &at, &opened).is_err());
        assert!(st.group(group).members.is_empty());
        let (bits, _) = seed_shape(st.codes(), &[shape]);
        admit_all(
            &mut st,
            &[carrying],
            &[SampleSeed {
                z: vec![word(2); bits as usize],
                beta: word(3),
            }],
            &[word(4)],
        )
        .unwrap();
        admit_carry(&mut st, &input, &target, group, carrying, &at, &opened).unwrap();
        let rows = &st.group(group).rows;
        assert_eq!(rows.len(), 1 + at.draws().len() * 3);
        assert_eq!(rows[4].target, rows[10].target);
        let main_len = draft.main.len() as u64;
        let mask_len = draft.mask.len() as u64;
        actual.extend(draft.main);
        actual.extend(draft.mask);
        for row in rows {
            actual.push(row.target);
            actual.extend((0..main_len).map(|j| row.coefficient(carrying, Part::Main, j)));
            actual.extend((0..mask_len).map(|j| row.coefficient(carrying, Part::Mask, j)));
        }
    }
    let expected: Vec<_> = include_str!("fixtures/mig02-cpp-cs-drafts.txt")
        .lines()
        .map(|line| {
            let fields: Vec<_> = line
                .split_whitespace()
                .map(|word| fp(word.parse().unwrap()))
                .collect();
            Ext3(fields.try_into().unwrap())
        })
        .collect();
    assert_eq!(actual, expected);
}

#[test]
fn compound_switch_replays_and_rolls_back_a_late_opening_failure() {
    use flashprove_iop::psc_session::PscSession;
    use flashprove_prover::cs::{switch_no_kept, CsError, SwitchPlan, SwitchState};
    use flashprove_prover::openings::OpeningWriteError;
    use flashprove_prover::send::{PositionWork, SendCommitmentContext};
    use flashprove_transcript::{Chain, RoundKind};

    for batching in [false, true] {
        let (st, mut book, commitments) = old_oracles();
        let mut session = PscSession::new(st);
        let destination = session.new_group("switched", 1, 1).unwrap();
        let context = SendCommitmentContext {
            parameters: [9; 32],
            run: [7; 32],
            salt_bytes: 40,
        };
        let input = input();
        let witness = FoldWitness {
            main: (10..12).map(word).collect(),
            main_tail: (20..26).map(word).collect(),
            mask: [(30..32).map(word).collect(), (40..42).map(word).collect()],
            mask_tail: [(50..54).map(word).collect(), (60..64).map(word).collect()],
        };
        let target = SwitchTarget {
            shape: OracleShape {
                code: Some(1),
                main_rows: 2,
                main_deg: 3,
                mask_rows: 0,
                mask_code: None,
                answers: 1,
            },
            main: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
        };
        let plan = || SwitchPlan {
            target: &target,
            destination,
            leaf_class: 0,
            position_count: 2,
            work: PositionWork {
                bits: 0,
                nonce_bytes: 1,
                max_nonce: 0,
            },
            batching,
            commitment_context: &context,
        };
        let mut chain = Chain::new(9, [7; 32]).unwrap();
        let mut verifier = chain.clone();
        let mut openings = OpeningLedger::default();
        let mut proof = vec![0x33];
        let error = switch_no_kept(
            SwitchState {
                chain: &mut chain,
                session: &mut session,
                book: &mut book,
                openings: &mut openings,
                proof: &mut proof,
            },
            plan(),
            &input,
            &witness,
            |tree| (tree == 0).then_some(&commitments[0]),
        );
        assert!(matches!(
            error,
            Err(CsError::Opening(OpeningWriteError::MissingCommitment(1)))
        ));
        assert_eq!(chain.rounds(), 0);
        assert_eq!(chain.value(), verifier.value());
        assert_eq!(proof, [0x33]);
        assert_eq!(book.trees(), 2);
        assert!(session.statement().group(destination).members.is_empty());
        assert!(session.statement().checked_oracle(3).is_err());

        let mut invalid_destination = plan();
        invalid_destination.destination = u32::MAX;
        let error = switch_no_kept(
            SwitchState {
                chain: &mut chain,
                session: &mut session,
                book: &mut book,
                openings: &mut openings,
                proof: &mut proof,
            },
            invalid_destination,
            &input,
            &witness,
            |tree| commitments.get(tree as usize),
        );
        assert!(matches!(error, Err(CsError::Shape(_))));
        assert_eq!(proof, [0x33]);
        assert_eq!(chain.rounds(), 0);
        assert_eq!(book.trees(), 2);
        assert!(session.statement().checked_oracle(3).is_err());

        let switched = switch_no_kept(
            SwitchState {
                chain: &mut chain,
                session: &mut session,
                book: &mut book,
                openings: &mut openings,
                proof: &mut proof,
            },
            plan(),
            &input,
            &witness,
            |tree| commitments.get(tree as usize),
        )
        .unwrap();
        assert_eq!(switched.carrying, 3);
        assert_eq!(book.trees(), 3);
        assert_eq!(session.statement().group(destination).members, [3]);
        assert_eq!(session.statement().group(destination).rows.len(), 7);
        assert_eq!(&proof[1..33], &switched.commitment.root());
        assert_eq!(&proof[33..57], &switched.answers[0].to_le_bytes());
        verifier
            .close_round(&proof[1..33], RoundKind::Seed, 0, 0)
            .unwrap();
        let mut draw = verifier
            .close_round(&proof[33..57], RoundKind::Positions, 0, 0)
            .unwrap();
        let positions: Vec<_> = (0..2).map(|_| draw.position(4).unwrap()).collect();
        assert_eq!(positions, switched.positions.draws());
        assert_eq!(
            batching.then(|| draw.extension().unwrap()),
            switched.batching
        );
        assert_eq!(chain.value(), verifier.value());
        route_opened_symbols(
            session.statement(),
            &book,
            &[0, 1, 2],
            &switched.positions,
            |tree| commitments.get(tree as usize),
            &proof[57..],
        )
        .unwrap();

        let mut statement = session.statement().clone();
        let run = statement.begin_run(destination).unwrap();
        let count = run.rows.len();
        assert!(switched.batch(&mut session, count + 1).is_err());
        assert!(!session.statement().group(destination).in_run);
        if let Some(theta) = switched.batching {
            let expected_target = run
                .rows
                .iter()
                .rev()
                .fold(Ext3::ZERO, |sum, row| sum * theta + row.target);
            let (layout, row) = switched.batch(&mut session, count).unwrap();
            assert_eq!(layout.members, [switched.carrying]);
            assert_eq!(row.target, expected_target);
            assert!(session.statement().group(destination).in_run);
            assert!(switched.batch(&mut session, count).is_err());
        } else {
            assert!(switched.batch(&mut session, count).is_err());
            assert!(!session.statement().group(destination).in_run);
        }
    }
}

#[test]
fn kept_draft_matches_cpp_and_admission_preserves_old_sample() {
    use flashprove_iop::cs::KeptTransfer;
    use flashprove_prover::cs::{admit_carry_kept, prepare_carry, KeptWitness};

    let (mut st, mut book, mut commitments) = old_oracles();
    let old_shape = OracleShape {
        code: Some(0),
        main_rows: 2,
        main_deg: 3,
        mask_rows: 0,
        mask_code: None,
        answers: 1,
    };
    let old = book
        .enter(
            &mut st,
            &[OracleNotice {
                shape: old_shape,
                leaf_class: 0,
            }],
        )
        .unwrap()[0];
    let (bits, _) = seed_shape(st.codes(), &[old_shape]);
    admit_all(
        &mut st,
        &[old],
        &[SampleSeed {
            z: vec![word(2); bits as usize],
            beta: word(3),
        }],
        &[word(99)],
    )
    .unwrap();
    let old_columns = (0..16)
        .flat_map(|x| [fp(x + 1), fp(2), fp(3), fp(x + 4), fp(5), fp(6)])
        .collect();
    commitments.push(
        OracleCommitment::build(
            OracleTreeShape {
                log_n: 4,
                log_n_zk: 0,
                main_symbols: vec![6],
                mask_symbols: vec![0],
                tree_number: 2,
                salt_bytes: 40,
                stored: false,
                run: [7; 32],
                parameters: [9; 32],
            },
            old_columns,
            vec![9; 16 * 40],
        )
        .unwrap(),
    );

    let target = SwitchTarget {
        shape: OracleShape {
            code: Some(2),
            main_rows: 1,
            main_deg: 3,
            mask_rows: 1,
            mask_code: Some(1),
            answers: 1,
        },
        main: Cut {
            part: Part::Main,
            bits: 0,
            first_row: 0,
        },
        rest: Cut {
            part: Part::Mask,
            bits: 0,
            first_row: 0,
        },
    };
    let mut input = input();
    input.layout.members.push(old);
    input.layout.kept.push(true);
    input.layout.main_first.push(GroupLayout::NONE);
    input.layout.mask_first.push(GroupLayout::NONE);
    input.kept_rows = 2;
    let witness = FoldWitness {
        main: (10..12).map(word).collect(),
        main_tail: (20..26).map(word).collect(),
        mask: [(30..32).map(word).collect(), (40..42).map(word).collect()],
        mask_tail: [(50..54).map(word).collect(), (60..64).map(word).collect()],
    };
    let expected: Vec<_> = include_str!("fixtures/mig02-cpp-cs-kept.txt")
        .lines()
        .map(|line| {
            let fields: Vec<_> = line
                .split_whitespace()
                .map(|word| fp(word.parse().unwrap()))
                .collect();
            Ext3(fields.try_into().unwrap())
        })
        .collect();
    assert_eq!(expected.len(), 50);
    let old_main: Vec<_> = (0..4)
        .map(|i| Ext3([fp(100 + i), fp(110 + i), fp(120 + i)]))
        .collect();
    let kept = [KeptWitness {
        old,
        main: &old_main,
        tail: &expected[..12],
    }];
    let draft = prepare_carry(&st, &input, &witness, &target, &kept, false).unwrap();
    let actual: Vec<_> = draft
        .carrying
        .main
        .iter()
        .chain(&draft.carrying.mask)
        .chain(&draft.kept[0].main)
        .copied()
        .collect();
    assert_eq!(actual, expected[12..]);
    assert_eq!(draft.kept[0].main[3], Ext3::ZERO);
    assert_eq!(draft.carrying.mask[30], old_main[3]);

    let at = PositionList::from_draws(vec![15, 8, 0, 8], 4).unwrap();
    let oracles = [0, 1, old, 2];
    let lookup = |tree| commitments.get(tree as usize);
    let mut proof = Vec::new();
    OpeningLedger::default()
        .append(&st, &book, &oracles, &at, lookup, &mut proof)
        .unwrap();
    let opened = route_opened_symbols(&st, &book, &oracles, &at, lookup, &proof).unwrap();

    let carrying = st.sent(target.shape).unwrap();
    let replacement = st.sent(draft.kept[0].shape).unwrap();
    let (bits, _) = seed_shape(st.codes(), &[target.shape, draft.kept[0].shape]);
    admit_all(
        &mut st,
        &[carrying, replacement],
        &[SampleSeed {
            z: vec![word(2); bits as usize],
            beta: word(3),
        }],
        &[word(8), word(11)],
    )
    .unwrap();
    let group = st.new_group("kept transfer", 2, 1).unwrap();
    let transfers = [KeptTransfer {
        old,
        new: replacement,
        kept_again: true,
    }];
    assert!(
        admit_carry_kept(&mut st, &input, &target, group, carrying, &[], &at, &opened).is_err()
    );
    assert!(st.group(group).members.is_empty());
    admit_carry_kept(
        &mut st, &input, &target, group, carrying, &transfers, &at, &opened,
    )
    .unwrap();
    let admitted = st.group(group);
    assert_eq!(admitted.members, [carrying, replacement]);
    assert_eq!(admitted.rows.len(), 22);
    let old_sample = &admitted.rows[1];
    assert_eq!(old_sample.target, word(99));
    assert_eq!(old_sample.coefficient(carrying, Part::Mask, 30), word(3));
    assert_eq!(
        old_sample.coefficient(replacement, Part::Main, 3),
        Ext3::ZERO
    );
}

#[test]
fn compound_kept_switch_preserves_send_identities_across_tree_layouts() {
    use flashprove_iop::psc_session::PscSession;
    use flashprove_prover::cs::{
        switch_with_kept, CsError, KeptResend, KeptWitness, SwitchPlan, SwitchState,
    };
    use flashprove_prover::openings::OpeningWriteError;
    use flashprove_prover::send::{PositionWork, SendCommitmentContext};
    use flashprove_transcript::{Chain, RoundKind};

    for leaf_class in [0, 1] {
        let (mut st, mut book, mut commitments) = old_oracles();
        let prior = OracleShape {
            code: Some(0),
            main_rows: 1,
            main_deg: 3,
            mask_rows: 0,
            mask_code: None,
            answers: 2,
        };
        let old = book
            .enter(
                &mut st,
                &[OracleNotice {
                    shape: prior,
                    leaf_class: 0,
                }],
            )
            .unwrap()[0];
        let (bits, _) = seed_shape(st.codes(), &[prior]);
        let seeds = [
            SampleSeed {
                z: vec![word(2); bits as usize],
                beta: word(3),
            },
            SampleSeed {
                z: vec![word(4); bits as usize],
                beta: word(5),
            },
        ];
        admit_all(&mut st, &[old], &seeds, &[word(99), word(98)]).unwrap();
        commitments.push(
            OracleCommitment::build(
                OracleTreeShape {
                    log_n: 4,
                    log_n_zk: 0,
                    main_symbols: vec![3],
                    mask_symbols: vec![0],
                    tree_number: 2,
                    salt_bytes: 40,
                    stored: false,
                    run: [7; 32],
                    parameters: [9; 32],
                },
                (0..16).flat_map(|x| [fp(x + 1), fp(2), fp(3)]).collect(),
                vec![9; 16 * 40],
            )
            .unwrap(),
        );
        let mut session = PscSession::new(st);
        let destination = session.new_group("kept switch", 2, 1).unwrap();
        let context = SendCommitmentContext {
            parameters: [9; 32],
            run: [7; 32],
            salt_bytes: 40,
        };
        let mut input = input();
        input.layout.members.push(old);
        input.layout.kept.push(true);
        input.layout.main_first.push(GroupLayout::NONE);
        input.layout.mask_first.push(GroupLayout::NONE);
        input.kept_rows = 1;
        let witness = FoldWitness {
            main: (10..12).map(word).collect(),
            main_tail: (20..26).map(word).collect(),
            mask: [(30..32).map(word).collect(), (40..42).map(word).collect()],
            mask_tail: [(50..54).map(word).collect(), (60..64).map(word).collect()],
        };
        let target = SwitchTarget {
            shape: OracleShape {
                code: Some(2),
                main_rows: 1,
                main_deg: 3,
                mask_rows: 1,
                mask_code: Some(1),
                answers: 1,
            },
            main: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: Cut {
                part: Part::Mask,
                bits: 0,
                first_row: 0,
            },
        };
        let kept = [KeptResend {
            witness: KeptWitness {
                old,
                main: &[word(100), word(101)],
                tail: &[word(7); 6],
            },
            leaf_class,
            kept_again: true,
        }];
        let plan = || SwitchPlan {
            target: &target,
            destination,
            leaf_class: 0,
            position_count: 2,
            work: PositionWork {
                bits: 0,
                nonce_bytes: 1,
                max_nonce: 0,
            },
            batching: leaf_class == 0,
            commitment_context: &context,
        };
        let mut chain = Chain::new(9, [7; 32]).unwrap();
        let mut replay = chain.clone();
        let mut openings = OpeningLedger::default();
        let mut proof = vec![0x33];
        let failed = switch_with_kept(
            SwitchState {
                chain: &mut chain,
                session: &mut session,
                book: &mut book,
                openings: &mut openings,
                proof: &mut proof,
            },
            plan(),
            &input,
            &witness,
            &kept,
            |tree| (tree < 2).then(|| &commitments[tree as usize]),
        );
        assert!(matches!(
            failed,
            Err(CsError::Opening(OpeningWriteError::MissingCommitment(2)))
        ));
        assert_eq!(proof, [0x33]);
        assert_eq!(chain.rounds(), 0);
        assert_eq!(book.trees(), 3);
        assert!(session.statement().group(destination).members.is_empty());

        let output = switch_with_kept(
            SwitchState {
                chain: &mut chain,
                session: &mut session,
                book: &mut book,
                openings: &mut openings,
                proof: &mut proof,
            },
            plan(),
            &input,
            &witness,
            &kept,
            |tree| commitments.get(tree as usize),
        )
        .unwrap();
        assert_eq!(output.carrying, 4);
        assert_eq!(output.kept.len(), 1);
        let transfer = output.kept[0];
        assert_eq!(
            (transfer.old, transfer.new, transfer.kept_again),
            (3, 5, true)
        );
        assert_eq!(output.answers.len(), 3);
        assert_eq!(session.statement().oracle(4).sample_rows.len(), 1);
        assert_eq!(session.statement().oracle(5).sample_rows.len(), 2);
        let group = session.statement().group(destination);
        assert_eq!(group.members, [4, 5]);
        assert_eq!(group.rows.len(), 11);
        assert_eq!(group.rows[1].target, word(99));
        assert_eq!(group.rows[2].target, word(98));
        assert_eq!(group.rows[1].coefficient(4, Part::Mask, 24), word(3));
        assert_eq!(group.rows[2].coefficient(4, Part::Mask, 25), word(5));
        let roots: Vec<_> = output.commitments().flat_map(|tree| tree.root()).collect();
        assert_eq!(roots.len(), 32 * (leaf_class as usize + 1));
        assert_eq!(&proof[1..1 + roots.len()], &roots);
        replay.close_round(&roots, RoundKind::Seed, 0, 0).unwrap();
        let answer_start = 1 + roots.len();
        let answer_end = answer_start + 72;
        let mut draw = replay
            .close_round(&proof[answer_start..answer_end], RoundKind::Positions, 0, 0)
            .unwrap();
        assert_eq!(
            (0..2)
                .map(|_| draw.position(4).unwrap())
                .collect::<Vec<_>>(),
            output.positions.draws(),
        );
        assert_eq!(
            (leaf_class == 0).then(|| draw.extension().unwrap()),
            output.batching
        );
        assert_eq!(replay.value(), chain.value());
        route_opened_symbols(
            session.statement(),
            &book,
            &[0, 1, old, 2],
            &output.positions,
            |tree| commitments.get(tree as usize),
            &proof[answer_end..],
        )
        .unwrap();
        if leaf_class == 0 {
            assert!(output.batch(&mut session, 13).is_err());
            let (layout, _) = output.batch(&mut session, 14).unwrap();
            assert_eq!(layout.members, [4, 5]);
            assert_eq!(layout.kept, [false, true]);
        }
    }
}

#[test]
fn unsampled_sidecar_preserves_supplied_tails_and_shares_the_physical_tree() {
    use flashprove_iop::encode::encode_row;
    use flashprove_iop::psc_session::PscSession;
    use flashprove_merkle::{check_opening, read_opening};
    use flashprove_prover::cs::{switch_with_sidecars, SwitchPlan, SwitchSidecar, SwitchState};
    use flashprove_prover::oracle::{OraclePart, RowBatch, RowField};
    use flashprove_prover::send::{PositionWork, SendCommitmentContext};
    use flashprove_transcript::Chain;
    use std::sync::Arc;

    for leaf_class in [0, 1] {
        let (st, mut book, old) = old_oracles();
        let code = st.codes().mask[1];
        let mut session = PscSession::new(st);
        let group = session.new_group("sidecar switch", 1, 1).unwrap();
        let plan_target = SwitchTarget {
            shape: OracleShape {
                code: Some(1),
                main_rows: 2,
                main_deg: 3,
                mask_rows: 0,
                mask_code: None,
                answers: 1,
            },
            main: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 0,
            },
            rest: Cut {
                part: Part::Main,
                bits: 0,
                first_row: 1,
            },
        };
        let mask_shape = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 1,
            mask_code: Some(1),
            answers: 0,
        };
        let mask_messages: Vec<_> = (0..code.ell * 3).map(fp).collect();
        let mask_tails: Vec<_> = (400..400 + code.r * 3).map(fp).collect();
        let sidecars = [SwitchSidecar {
            notice: OracleNotice {
                shape: mask_shape,
                leaf_class,
            },
            parts: OraclePart {
                main: None,
                mask: Some(RowBatch {
                    code,
                    rows: 1,
                    field: RowField::Cubic,
                    messages: &mask_messages,
                    tails: &mask_tails,
                }),
            },
        }];
        let witness = FoldWitness {
            main: (10..12).map(word).collect(),
            main_tail: (20..26).map(word).collect(),
            mask: [(30..32).map(word).collect(), (40..42).map(word).collect()],
            mask_tail: [(50..54).map(word).collect(), (60..64).map(word).collect()],
        };
        let context = SendCommitmentContext {
            parameters: [9; 32],
            run: [7; 32],
            salt_bytes: 40,
        };
        let mut chain = Chain::new(9, [7; 32]).unwrap();
        let mut ledger = OpeningLedger::default();
        let mut proof = Vec::new();
        let output = switch_with_sidecars(
            SwitchState {
                chain: &mut chain,
                session: &mut session,
                book: &mut book,
                openings: &mut ledger,
                proof: &mut proof,
            },
            SwitchPlan {
                target: &plan_target,
                destination: group,
                leaf_class: 0,
                position_count: 2,
                work: PositionWork {
                    bits: 0,
                    nonce_bytes: 1,
                    max_nonce: 0,
                },
                batching: false,
                commitment_context: &context,
            },
            &input(),
            &witness,
            &[],
            &sidecars,
            |tree| old.get(tree as usize),
        )
        .unwrap();
        assert_eq!(output.carrying, 3);
        assert_eq!(output.sidecars, [4]);
        assert_eq!(output.answers.len(), 1);
        assert!(!session.statement().oracle(4).sampled);
        assert_eq!(session.statement().group(group).members, [3]);
        assert_eq!(output.commitments().count(), 1 + leaf_class as usize);
        let place = book.place(4).unwrap();
        let tree = output.share_tree(place.tree).unwrap();
        assert_eq!(Arc::ptr_eq(&tree, &output.commitment), leaf_class == 0);

        let positions = PositionList::from_draws(vec![0, 35], 6).unwrap();
        let bytes = tree.open(&positions).unwrap();
        let (opened, _) = read_opening(&bytes, tree.shape(), &positions).unwrap();
        check_opening(&tree.root(), tree.shape(), &positions, &opened, None).unwrap();
        for limb in 0..3 {
            let messages: Vec<_> = mask_messages
                .chunks_exact(3)
                .map(|word| word[limb])
                .collect();
            let tails: Vec<_> = mask_tails.chunks_exact(3).map(|word| word[limb]).collect();
            let mut word = vec![Fp::ZERO; code.n() as usize];
            encode_row(code, &messages, &tails, &mut word).unwrap();
            assert_eq!(opened.mask_column(0)[limb], word[0]);
            assert_eq!(opened.mask_column(1)[limb], word[35]);
        }
        let carrying = output.carrying_witness().main;
        assert_eq!(carrying.rows, 2);
        assert_eq!(
            [carrying.messages[0], carrying.messages[2]],
            [word(10), word(11)]
        );
        let main_code = session.statement().codes().base[1];
        let own = output.commitment.open(&positions).unwrap();
        let (own, _) = read_opening(&own, output.commitment.shape(), &positions).unwrap();
        for row in 0..2 {
            let messages: Vec<_> = carrying
                .messages
                .iter()
                .skip(row)
                .step_by(2)
                .map(|word| word.0[0])
                .collect();
            let tails: Vec<_> = carrying
                .tails
                .iter()
                .skip(row)
                .step_by(2)
                .map(|word| word.0[0])
                .collect();
            let mut word = vec![Fp::ZERO; main_code.n() as usize];
            encode_row(main_code, &messages, &tails, &mut word).unwrap();
            assert_eq!(own.main_column(1)[row * 3], word[35]);
        }
    }
}
