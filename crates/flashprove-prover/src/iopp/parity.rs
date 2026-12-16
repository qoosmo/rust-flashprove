use super::*;
use crate::fold_witness::WitnessPart;
use crate::oracle::RowField;
use crate::send::{commit_send_with_sidecars, PreparedSendTable, SendDraft};
use flashprove_field::Fp;
use flashprove_iop::{
    code::{Code, Codes},
    relation::Statement,
};
use flashprove_transcript::{first_value, run_value};

#[test]
#[ignore = "requires scripts/iopp_parity.cpp compiled against pinned FlashProve"]
fn writes_proof_for_pinned_cpp() {
    let context_file = std::env::var_os("FLASH_IOPP_CONTEXT").unwrap();
    let proof_file = std::env::var_os("FLASH_IOPP_PROOF").unwrap();
    let masks_ride = std::env::var("FLASH_IOPP_MODE").unwrap() == "rider";
    let bytes = std::fs::read(context_file).unwrap();
    let parameters = bytes[..32].try_into().unwrap();
    let binder_parameters = bytes[32..64].try_into().unwrap();
    let random_bytes = [91; 32];
    let run = run_value(17, &binder_parameters, &random_bytes).unwrap();
    let mut chain = Chain::new(
        17,
        first_value(17, &binder_parameters, &bytes[64..], Some(&run)).unwrap(),
    )
    .unwrap();
    let mut proof = random_bytes.to_vec();
    let context = SendCommitmentContext {
        parameters,
        run,
        salt_bytes: 40,
    };

    let old_mask = Code {
        log_n: 6,
        ell: 4,
        r: 4,
    };
    let old = Code { ell: 8, ..old_mask };
    let middle = Code {
        log_n: 8,
        ..old_mask
    };
    let next_mask = Code {
        ell: 32,
        ..old_mask
    };
    let last_mask = Code { ell: 128, ..middle };
    let mut session = PscSession::new(Statement::new(Codes {
        base: vec![old, middle],
        mask: vec![old_mask, next_mask, last_mask],
    }));
    let mut book = TreeBook::new(0);
    let mut main = [Fp::ONE; 48];
    let mut mask = [Fp::ZERO; 12];
    let main = PreparedSendTable::prepare(old, RowField::Cubic, 2, 0, &mut main).unwrap();
    let mask = PreparedSendTable::prepare(old_mask, RowField::Cubic, 1, 1, &mut mask).unwrap();
    let committed = commit_send_with_sidecars(
        &mut session,
        &mut book,
        &[SendDraft {
            notice: OracleNotice {
                leaf_class: 0,
                shape: OracleShape {
                    code: Some(0),
                    main_rows: 2,
                    main_deg: 3,
                    mask_rows: 1,
                    mask_code: Some(0),
                    answers: 1,
                },
            },
            main: Some(&main),
            mask: Some(&mask),
        }],
        &[],
        &context,
    )
    .unwrap();
    committed
        .write_own_rounds(&mut chain, &mut session, &mut proof)
        .unwrap();
    let group = session.new_group("initial", 0, 0).unwrap();
    session.join(group, 0, false).unwrap();

    // SEND batches store complete rows; the FOLD witness puts the row index in the low bits.
    fn witness_order(limbs: &[Fp], rows: usize) -> Vec<Ext3> {
        let width = limbs.len() / (3 * rows);
        (0..width)
            .flat_map(|column| {
                (0..rows).map(move |row| {
                    let offset = (row * width + column) * 3;
                    Ext3(limbs[offset..offset + 3].try_into().unwrap())
                })
            })
            .collect()
    }
    let [main, mask] = committed.retained_rows(0).map(Option::unwrap);
    let main_messages = witness_order(main.messages, 2);
    let main_tails = witness_order(main.tails, 2);
    let mask_messages = witness_order(mask.messages, 1);
    let mask_tails = witness_order(mask.tails, 1);
    let members = [FoldWitnessMember {
        main: WitnessPart {
            rows: 2,
            messages: &main_messages,
            tails: &main_tails,
        },
        mask: WitnessPart {
            rows: 1,
            messages: &mask_messages,
            tails: &mask_tails,
        },
    }];
    let stages = [
        IoppStage {
            code: 0,
            mask_code: 0,
            k: 1,
            h: 0,
        },
        IoppStage {
            code: 1,
            mask_code: 1,
            k: 1,
            h: 0,
        },
        IoppStage {
            code: 1,
            mask_code: 2,
            k: 0,
            h: 0,
        },
    ];
    let work = PositionWork {
        bits: 0,
        nonce_bytes: 1,
        max_nonce: 0,
    };
    let switches: Vec<_> = (0..2)
        .map(|_| IoppSwitchRound {
            position_count: 1,
            work,
            expected_next_claims: 5,
        })
        .collect();
    prove_iopp(
        IoppState {
            fold: IoppFoldState {
                session: &mut session,
                book: &mut book,
                coins: &mut NumberedCoins::new(&[11; 32], Default::default()),
                chain: &mut chain,
                proof: &mut proof,
            },
            openings: &mut OpeningLedger::default(),
            commitments: &mut IoppCommitments::default(),
        },
        IoppPlan {
            stages: &stages,
            switches: &switches,
            first_claims: 1,
            terminal_positions: 1,
            terminal_work: work,
            samples: 1,
            masks_ride,
            leaf_class: 0,
            commitment: &context,
        },
        group,
        &members,
        |number| (number == 0).then(|| &committed.trees()[0]),
    )
    .unwrap();
    session.statement().require_all_tested().unwrap();
    std::fs::write(proof_file, proof).unwrap();
}
