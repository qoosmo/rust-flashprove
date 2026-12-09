use flashprove_field::{Fp, MODULUS};
use flashprove_iop::code::{point, Code};
use flashprove_iop::encode::{encode_row, EncodeError};

fn field(value: u64) -> Fp {
    Fp::from_canonical(value).unwrap()
}

#[test]
fn cpu_row_encoding_matches_pinned_cpp_and_polynomial_evaluation() {
    let mut cases = 0;
    for line in include_str!("fixtures/mig02-cpp-encode.txt").lines() {
        let mut fields = line.split_whitespace();
        let code = Code {
            log_n: fields.next().unwrap().parse().unwrap(),
            ell: fields.next().unwrap().parse().unwrap(),
            r: fields.next().unwrap().parse().unwrap(),
        };
        let expected = fields.next().unwrap();
        assert!(fields.next().is_none());

        let message: Vec<_> = (0..code.ell).map(|j| field(MODULUS - 1 - j * 3)).collect();
        let tail: Vec<_> = (0..code.r).map(|j| field(1000 + j * 17)).collect();
        // Deliberately fill the output to check that input contents are not used.
        let mut word = vec![Fp::ONE; code.n() as usize];
        encode_row(code, &message, &tail, &mut word).unwrap();

        let wire: String = word
            .iter()
            .flat_map(|value| value.to_le_bytes())
            .map(|byte| format!("{byte:02x}"))
            .collect();
        assert_eq!(wire, expected, "{code:?}");

        for (position, &actual) in word.iter().enumerate() {
            let x = point(code.log_n, position as u64);
            let direct = tail
                .iter()
                .chain(&message)
                .rev()
                .fold(Fp::ZERO, |value, &coefficient| value * x + coefficient);
            assert_eq!(actual, direct, "{code:?} position {position}");
        }
        cases += 1;
    }
    assert_eq!(cases, 4);
}

#[test]
fn invalid_encoder_inputs_leave_output_intact() {
    let code = Code {
        log_n: 2,
        ell: 2,
        r: 1,
    };
    let mut word = [Fp::ONE; 4];
    let message = [Fp::ZERO; 2];
    let tail = [Fp::ZERO];
    assert_eq!(
        encode_row(Code { log_n: 0, ..code }, &message, &tail, &mut word),
        Err(EncodeError::InvalidCode)
    );
    assert_eq!(
        encode_row(code, &[], &tail, &mut word),
        Err(EncodeError::WrongMessageLength)
    );
    assert_eq!(
        encode_row(code, &message, &[], &mut word),
        Err(EncodeError::WrongTailLength)
    );
    assert_eq!(
        encode_row(code, &message, &tail, &mut word[..3]),
        Err(EncodeError::WrongWordLength)
    );
    assert_eq!(word, [Fp::ONE; 4]);
}
