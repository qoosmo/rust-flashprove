//! CPU sumcheck for a product of two multilinear tables over the Boolean cube.

use flashprove_field::Ext3;
use flashprove_iop::fold::fold_low;
use flashprove_transcript::{Chain, RoundKind, TranscriptError};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductSumcheckError {
    TableLength,
    Finished,
    Transcript(TranscriptError),
    OutputSize,
}

impl fmt::Display for ProductSumcheckError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TableLength => {
                f.write_str("sumcheck tables must have the same power-of-two length")
            }
            Self::Finished => f.write_str("sumcheck has no variable left to bind"),
            Self::Transcript(error) => write!(f, "{error}"),
            Self::OutputSize => f.write_str("sumcheck: cannot reserve proof output"),
        }
    }
}

impl std::error::Error for ProductSumcheckError {}

/// The two transmitted coefficients of the quadratic round polynomial.
///
/// The verifier recovers the linear coefficient from the running sum claim
/// and the relation `q(0) + q(1) = claim`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuadraticRound {
    pub constant: Ext3,
    pub quadratic: Ext3,
}

/// Sum of the product of two multilinear extensions on a Boolean cube.
///
/// Index bit zero is the first variable bound. The tables are consumed and
/// folded in place, and a singleton represents a zero-variable cube. This
/// kernel handles a plain, unmasked sum with externally supplied challenges.
pub struct ProductSumcheck {
    left: Vec<Ext3>,
    right: Vec<Ext3>,
}

impl ProductSumcheck {
    pub fn new(left: Vec<Ext3>, right: Vec<Ext3>) -> Result<Self, ProductSumcheckError> {
        if left.len() != right.len() || !left.len().is_power_of_two() {
            return Err(ProductSumcheckError::TableLength);
        }
        Ok(Self { left, right })
    }

    /// Evaluate the current sum over the remaining Boolean variables.
    pub fn claim(&self) -> Ext3 {
        self.left
            .iter()
            .zip(&self.right)
            .fold(Ext3::ZERO, |sum, (&left, &right)| sum + left * right)
    }

    /// Compute the next polynomial without binding the variable.
    pub fn round(&self) -> Option<QuadraticRound> {
        if self.left.len() == 1 {
            return None;
        }
        let mut constant = Ext3::ZERO;
        let mut quadratic = Ext3::ZERO;
        for (left, right) in self.left.chunks_exact(2).zip(self.right.chunks_exact(2)) {
            constant += left[0] * right[0];
            quadratic += (left[1] - left[0]) * (right[1] - right[0]);
        }
        Some(QuadraticRound {
            constant,
            quadratic,
        })
    }

    /// Bind the current variable to the verifier's challenge.
    pub fn bind(&mut self, challenge: Ext3) -> Result<(), ProductSumcheckError> {
        if self.left.len() == 1 {
            return Err(ProductSumcheckError::Finished);
        }
        self.left = fold_low(std::mem::take(&mut self.left), &[challenge], 1);
        self.right = fold_low(std::mem::take(&mut self.right), &[challenge], 1);
        Ok(())
    }

    /// Emit the two coefficients and advance on the transcript challenge.
    /// The caller supplies the plan and the chain for this plain quadratic round.
    pub fn write_round(
        &mut self,
        chain: &mut Chain,
        proof: &mut Vec<u8>,
    ) -> Result<Ext3, ProductSumcheckError> {
        use ProductSumcheckError::{Finished, OutputSize, Transcript};

        let round = self.round().ok_or(Finished)?;
        let mut payload = [0; 48];
        payload[..24].copy_from_slice(&round.constant.to_le_bytes());
        payload[24..].copy_from_slice(&round.quadratic.to_le_bytes());
        let mut next = chain.clone();
        let challenge = next
            .close_round(&payload, RoundKind::Algebraic, 0, 0)
            .map_err(Transcript)?
            .extension()
            .map_err(Transcript)?;
        proof.try_reserve(payload.len()).map_err(|_| OutputSize)?;
        self.bind(challenge)?;
        proof.extend_from_slice(&payload);
        *chain = next;
        Ok(challenge)
    }

    /// The two multilinear evaluations once all variables have been bound.
    pub fn end_values(&self) -> Option<[Ext3; 2]> {
        (self.left.len() == 1).then(|| [self.left[0], self.right[0]])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;
    use flashprove_iop::fold::FoldVerifierRounds;

    fn field(n: u64) -> Ext3 {
        Ext3::from_base(Fp::from_canonical(n).unwrap())
    }

    fn extension(a: u64, b: u64, c: u64) -> Ext3 {
        Ext3([a, b, c].map(|n| Fp::from_canonical(n).unwrap()))
    }

    #[test]
    fn written_rounds_replay_to_the_direct_final_relation() {
        let left = vec![field(2), field(4), extension(1, 3, 5), field(6)];
        let right = vec![extension(2, 3, 4), field(1), field(5), field(9)];
        let mut prover = ProductSumcheck::new(left.clone(), right.clone()).unwrap();
        let mut verify = FoldVerifierRounds::new(Ext3::ZERO, Ext3::ONE, prover.claim());
        let mut chain = Chain::new(7, [11; 32]).unwrap();
        let mut replay = chain.clone();
        let mut proof = Vec::new();
        let mut point = Vec::new();

        for _ in 0..2 {
            let position = proof.len();
            let coefficients = prover.round().unwrap();
            let draw = prover.write_round(&mut chain, &mut proof).unwrap();
            let bytes = &proof[position..];
            assert_eq!(
                Ext3::from_le_bytes(&bytes[..24]).unwrap(),
                coefficients.constant
            );
            assert_eq!(
                Ext3::from_le_bytes(&bytes[24..]).unwrap(),
                coefficients.quadratic
            );
            let expected = replay
                .close_round(bytes, RoundKind::Algebraic, 0, 0)
                .unwrap()
                .extension()
                .unwrap();
            assert_eq!(draw, expected);
            verify.round(coefficients.constant, coefficients.quadratic, draw);
            point.push(draw);
        }
        assert_eq!(chain.value(), replay.value());
        let final_values = [evaluate(&left, &point), evaluate(&right, &point)];
        assert_eq!(prover.end_values(), Some(final_values));
        assert_eq!(verify.claim(), final_values[0] * final_values[1]);
        assert!(matches!(
            prover.write_round(&mut chain, &mut proof),
            Err(ProductSumcheckError::Finished)
        ));
        assert_eq!(proof.len(), 96);
        assert_eq!(chain.rounds(), 2);
    }

    // Directly evaluate the original table in the Lagrange basis. This does
    // not use the prover's pair products or the verifier's folding routine.
    fn evaluate(table: &[Ext3], point: &[Ext3]) -> Ext3 {
        table
            .iter()
            .enumerate()
            .fold(Ext3::ZERO, |sum, (index, &value)| {
                let weight =
                    point
                        .iter()
                        .enumerate()
                        .fold(Ext3::ONE, |product, (bit, &coordinate)| {
                            product
                                * if ((index >> bit) & 1) == 1 {
                                    coordinate
                                } else {
                                    Ext3::ONE - coordinate
                                }
                        });
                sum + weight * value
            })
    }

    fn direct_round(
        left: &[Ext3],
        right: &[Ext3],
        prefix: &[Ext3],
        x: Ext3,
        remaining: usize,
    ) -> Ext3 {
        let mut point = prefix.to_vec();
        point.push(x);
        (0..1 << remaining).fold(Ext3::ZERO, |sum, index| {
            point.truncate(prefix.len() + 1);
            point.extend((0..remaining).map(|bit| field((index >> bit) & 1)));
            sum + evaluate(left, &point) * evaluate(right, &point)
        })
    }

    #[test]
    fn round_coefficients_match_direct_evaluation_and_verifier() {
        let left: Vec<_> = (0..8).map(|i| extension(i * i + 5, i + 1, 2 * i)).collect();
        let right: Vec<_> = (0..8).map(|i| extension(3 * i + 1, i * i + 2, 7)).collect();
        let challenges = [field(0), extension(4, 6, 9), field(1)];
        let mut prover = ProductSumcheck::new(left.clone(), right.clone()).unwrap();
        let mut verifier = FoldVerifierRounds::new(Ext3::ZERO, Ext3::ONE, prover.claim());
        let half = Ext3::from_base(Fp::from_canonical(2).unwrap().inverse().unwrap());

        for (round, &challenge) in challenges.iter().enumerate() {
            let prefix = &challenges[..round];
            let expected = |x| direct_round(&left, &right, prefix, x, challenges.len() - round - 1);
            let (q0, q1, q2) = (expected(field(0)), expected(field(1)), expected(field(2)));
            let polynomial = prover.round().unwrap();
            assert_eq!(polynomial.constant, q0);
            assert_eq!(polynomial.quadratic, (q2 - field(2) * q1 + q0) * half);
            assert_eq!(verifier.claim(), q0 + q1);
            verifier.round(polynomial.constant, polynomial.quadratic, challenge);
            prover.bind(challenge).unwrap();
            assert_eq!(verifier.claim(), expected(challenge));
            assert_eq!(verifier.claim(), prover.claim());
        }

        assert_eq!(
            prover.end_values(),
            Some([evaluate(&left, &challenges), evaluate(&right, &challenges)])
        );
        assert_eq!(prover.round(), None);
        assert_eq!(prover.bind(field(3)), Err(ProductSumcheckError::Finished));
    }

    #[test]
    fn checks_table_lengths_and_accepts_zero_variables() {
        for (left, right) in [(0, 0), (2, 4), (3, 3)] {
            assert!(matches!(
                ProductSumcheck::new(vec![Ext3::ONE; left], vec![Ext3::ONE; right]),
                Err(ProductSumcheckError::TableLength)
            ));
        }
        let prover = ProductSumcheck::new(vec![field(2)], vec![field(3)]).unwrap();
        assert_eq!(prover.round(), None);
        assert_eq!(prover.end_values(), Some([field(2), field(3)]));
        assert_eq!(prover.claim(), field(6));
    }
}
