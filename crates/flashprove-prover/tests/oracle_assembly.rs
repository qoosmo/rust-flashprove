use flashprove_field::Fp;
use flashprove_iop::code::Code;
use flashprove_merkle::{check_opening, read_opening, OracleTreeShape, PositionList};
use flashprove_prover::oracle::{commit_oracle, AssemblyError, OraclePart, RowBatch, RowField};

fn shape(mixed: bool) -> OracleTreeShape {
    OracleTreeShape {
        log_n: if mixed { 3 } else { 2 },
        log_n_zk: 2,
        main_symbols: if mixed { vec![2, 3] } else { vec![0] },
        mask_symbols: if mixed { vec![3, 0] } else { vec![3] },
        tree_number: 3,
        salt_bytes: 40,
        stored: false,
        run: [7; 32],
        parameters: [9; 32],
    }
}

fn words(base: u64, count: u64, step: u64) -> Vec<Fp> {
    (0..count)
        .map(|i| Fp::from_canonical(base + i * step).unwrap())
        .collect()
}

fn salts(count: usize) -> Vec<u8> {
    (0..count * 40)
        .map(|i| (i / 40 * 31 + i % 40) as u8)
        .collect()
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

#[test]
fn assembled_oracles_match_upstream_cpu_engine() {
    let mut reference = include_str!("fixtures/mig02-cpp-assembly.txt").lines();
    for mixed in [true, false] {
        let shape = shape(mixed);
        let mask = RowBatch {
            code: Code {
                log_n: 2,
                ell: 2,
                r: 1,
            },
            field: RowField::Cubic,
            rows: 1,
            messages: &words(3000, 6, 13),
            tails: &words(4000, 3, 13),
        };
        let messages_0 = words(30, 6, 13);
        let tails_0 = words(9000, 2, 1);
        let mut parts = vec![OraclePart {
            main: mixed.then_some(RowBatch {
                code: Code {
                    log_n: 3,
                    ell: 3,
                    r: 1,
                },
                field: RowField::Base,
                rows: 2,
                messages: &messages_0,
                tails: &tails_0,
            }),
            mask: Some(mask),
        }];
        let messages_1 = words(300, 6, 13);
        let tails_1 = words(9002, 6, 1);
        if mixed {
            parts.push(OraclePart {
                main: Some(RowBatch {
                    code: Code {
                        log_n: 3,
                        ell: 2,
                        r: 2,
                    },
                    field: RowField::Cubic,
                    rows: 1,
                    messages: &messages_1,
                    tails: &tails_1,
                }),
                mask: None,
            });
        }
        let commitment = commit_oracle(shape.clone(), &parts, salts(1 << shape.log_n)).unwrap();
        let list = PositionList::from_draws(
            if mixed {
                vec![7, 4, 0, 4]
            } else {
                vec![3, 1, 1]
            },
            shape.log_n,
        )
        .unwrap();
        let bytes = commitment.open(&list).unwrap();
        assert_eq!(hex(&commitment.root()), reference.next().unwrap());
        assert_eq!(hex(&bytes), reference.next().unwrap());

        let (opening, consumed) = read_opening(&bytes, &shape, &list).unwrap();
        assert_eq!(consumed, bytes.len());
        check_opening(&commitment.root(), &shape, &list, &opening, None).unwrap();
        if mixed {
            assert_eq!(list.all(), &[0, 4, 7]);
            assert_eq!(opening.mask_column(0), opening.mask_column(1));
            assert_ne!(opening.main_column(0), opening.main_column(1));
        }
    }
    assert!(reference.next().is_none());
}

#[test]
fn assembly_rejects_wrong_rows_and_missing_coefficients() {
    let shape = shape(false);
    assert!(matches!(
        commit_oracle(shape.clone(), &[OraclePart::default()], salts(4)),
        Err(AssemblyError::InvalidRows("missing rows required by tree"))
    ));
    let mut part = OraclePart {
        main: None,
        mask: Some(RowBatch {
            code: Code {
                log_n: 2,
                ell: 2,
                r: 1,
            },
            field: RowField::Base,
            rows: 1,
            messages: &[Fp::ZERO; 6],
            tails: &[],
        }),
    };
    assert!(matches!(
        commit_oracle(shape.clone(), std::slice::from_ref(&part), salts(4)),
        Err(AssemblyError::InvalidRows("mask rows must be cubic"))
    ));
    part.mask.as_mut().unwrap().field = RowField::Cubic;
    assert!(matches!(
        commit_oracle(shape, &[part], salts(4)),
        Err(AssemblyError::InvalidRows(
            "coefficient inventory differs from code"
        ))
    ));
}
