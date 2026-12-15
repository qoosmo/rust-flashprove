//! CPU sumcheck for a product of two multilinear tables over the Boolean cube.

use flashprove_field::Ext3;
use flashprove_iop::fold::{fold_low, fold_mask_columns};
use flashprove_transcript::{Chain, Digest, RoundKind, TranscriptError};
use std::fmt;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProductSumcheckError {
    TableLength,
    HidingShape,
    ExistingRowsShape,
    AlreadyBound,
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
            Self::HidingShape => f.write_str("FOLD hiding polynomial must have two coefficients per variable and one final constant"),
            Self::ExistingRowsShape => f.write_str("FOLD existing mask tables need equal widths and the declared row count"),
            Self::AlreadyBound => f.write_str("FOLD existing rows must be supplied before any binding"),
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
    variables: u32,
}

impl ProductSumcheck {
    pub fn new(left: Vec<Ext3>, right: Vec<Ext3>) -> Result<Self, ProductSumcheckError> {
        if left.len() != right.len() || !left.len().is_power_of_two() {
            return Err(ProductSumcheckError::TableLength);
        }
        let variables = left.len().trailing_zeros();
        Ok(Self {
            left,
            right,
            variables,
        })
    }

    pub(crate) fn from_rows(
        left: Vec<Ext3>,
        right: Vec<Ext3>,
        variables: u32,
    ) -> Result<Self, ProductSumcheckError> {
        let rows = 1_usize
            .checked_shl(variables)
            .ok_or(ProductSumcheckError::TableLength)?;
        if left.is_empty() || left.len() != right.len() || left.len() % rows != 0 {
            return Err(ProductSumcheckError::TableLength);
        }
        Ok(Self {
            left,
            right,
            variables,
        })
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
        if self.variables == 0 {
            return None;
        }
        Some(product_coefficients(&self.left, &self.right))
    }

    /// Bind the current variable to the verifier's challenge.
    pub fn bind(&mut self, challenge: Ext3) -> Result<(), ProductSumcheckError> {
        if self.variables == 0 {
            return Err(ProductSumcheckError::Finished);
        }
        self.left = fold_low(std::mem::take(&mut self.left), &[challenge], 1);
        self.right = fold_low(std::mem::take(&mut self.right), &[challenge], 1);
        self.variables -= 1;
        Ok(())
    }

    /// Emit the two coefficients and advance on the transcript challenge.
    /// The caller supplies the plan and the chain for this plain quadratic round.
    pub fn write_round(
        &mut self,
        chain: &mut Chain,
        proof: &mut Vec<u8>,
    ) -> Result<Ext3, ProductSumcheckError> {
        let round = self.round().ok_or(ProductSumcheckError::Finished)?;
        let challenge = write_quadratic_round(round, chain, proof)?;
        self.bind(challenge)?;
        Ok(challenge)
    }

    /// The two multilinear evaluations once all variables have been bound.
    pub fn end_values(&self) -> Option<[Ext3; 2]> {
        (self.variables == 0 && self.left.len() == 1).then(|| [self.left[0], self.right[0]])
    }
}

fn product_coefficients(left: &[Ext3], right: &[Ext3]) -> QuadraticRound {
    let mut constant = Ext3::ZERO;
    let mut quadratic = Ext3::ZERO;
    for (left, right) in left.chunks_exact(2).zip(right.chunks_exact(2)) {
        constant += left[0] * right[0];
        quadratic += (left[1] - left[0]) * (right[1] - right[0]);
    }
    QuadraticRound {
        constant,
        quadratic,
    }
}

fn write_quadratic_round(
    round: QuadraticRound,
    chain: &mut Chain,
    proof: &mut Vec<u8>,
) -> Result<Ext3, ProductSumcheckError> {
    use ProductSumcheckError::{OutputSize, Transcript};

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
    proof.extend_from_slice(&payload);
    *chain = next;
    Ok(challenge)
}

/// FOLD's fresh hiding polynomial U = Σ_i w_i(X_i) ∏_{j>i} X_j.
///
/// Supply the private coefficients in pinned `hp_place` order. Each early
/// variable has linear and quadratic coefficients and the final variable has
/// constant, linear and quadratic coefficients. The caller commits the fresh
/// mask and sends the Boolean sum before receiving epsilon.
pub struct FoldHidingPolynomial {
    coefficients: Vec<[Ext3; 3]>,
    after: Vec<Ext3>,
    sum: Ext3,
}

impl FoldHidingPolynomial {
    pub fn new(entries: &[Ext3]) -> Result<Self, ProductSumcheckError> {
        if entries.len() < 3 || entries.len() % 2 != 1 {
            return Err(ProductSumcheckError::HidingShape);
        }

        let (earlier, last) = entries.split_at(entries.len() - 3);
        let mut coefficients: Vec<_> = earlier
            .chunks_exact(2)
            .map(|pair| [Ext3::ZERO, pair[0], pair[1]])
            .collect();
        coefficients.push([last[0], last[1], last[2]]);

        // Summing each later polynomial over 0 and 1 contributes once
        // for each assignment of the variables that precede it.
        let mut after = vec![Ext3::ZERO; coefficients.len()];
        let mut sum = Ext3::ZERO;
        for (tail, &[constant, linear, quadratic]) in after.iter_mut().zip(&coefficients).rev() {
            *tail = sum;
            sum = sum + sum + constant + constant + linear + quadratic;
        }
        Ok(Self {
            coefficients,
            after,
            sum,
        })
    }

    pub(crate) fn ordered_coefficients(&self) -> impl ExactSizeIterator<Item = Ext3> + '_ {
        let (last, earlier) = self
            .coefficients
            .split_last()
            .expect("nonempty hiding polynomial");
        let prefix = 2 * earlier.len();
        (0..prefix + 3).map(move |index| {
            if index < prefix {
                earlier[index / 2][1 + index % 2]
            } else {
                last[index - prefix]
            }
        })
    }

    pub(crate) fn variables(&self) -> usize {
        self.coefficients.len()
    }

    pub(crate) fn witness_table(
        &self,
        mask_bits: u32,
        columns: usize,
    ) -> Result<Vec<Ext3>, crate::fold_witness::FoldWitnessError> {
        let h = mask_bits as usize;
        let k = self.variables();
        let rows = 1_usize << mask_bits;
        let mut table = crate::fold_witness::zero_table(rows, columns)?;
        for row in 0..rows {
            let base = if h < k {
                self.coefficients[h][1]
            } else {
                self.coefficients[k - 1][0]
            };
            table[row] = base;
            for index in (0..h).rev().take_while(|&index| (row >> index) & 1 != 0) {
                table[row] += self.coefficients[index][1];
                table[row + rows * (index + 1)] = self.coefficients[index][2];
            }
            let mut column = h + 1;
            for (offset, &[_, linear, quadratic]) in self.coefficients[h..].iter().enumerate() {
                if offset != 0 {
                    table[row + rows * column] = linear;
                    column += 1;
                }
                table[row + rows * column] = quadratic;
                column += 1;
            }
            if h < k {
                table[row + rows * column] = self.coefficients[k - 1][0];
            }
        }
        Ok(table)
    }

    pub fn sum(&self) -> Ext3 {
        self.sum
    }
}

struct ExistingRows {
    mask_bits: u32,
    coefficients: Vec<Ext3>,
    messages: Vec<Ext3>,
    later: Ext3,
    kept_value: Ext3,
    kept_factor: Ext3,
}

/// Existing mask rows and the kept coefficient scale at the FOLD endpoint.
pub struct FoldExistingRowsEnd<'a> {
    /// The folded mask coefficients scaled by epsilon and the later challenges.
    pub mask_coefficients: Vec<Ext3>,
    pub mask_messages: &'a [Ext3],
    pub kept_factor: Ext3,
}

/// FOLD on one main product with a fresh hiding polynomial. Challenges bind
/// low bits first. Use `with_existing_rows` to include old masks and kept rows.
pub struct MaskedProductSumcheck {
    product: ProductSumcheck,
    hiding: FoldHidingPolynomial,
    epsilon: Ext3,
    bound: usize,
    prefix: Ext3,
    existing: Option<ExistingRows>,
}

impl MaskedProductSumcheck {
    /// Start after the caller has committed the fresh mask and received epsilon.
    pub fn new(
        product: ProductSumcheck,
        hiding: FoldHidingPolynomial,
        epsilon: Ext3,
    ) -> Result<Self, ProductSumcheckError> {
        if product.variables as usize != hiding.coefficients.len() {
            return Err(ProductSumcheckError::HidingShape);
        }
        Ok(Self {
            product,
            hiding,
            epsilon,
            bound: 0,
            prefix: Ext3::ZERO,
            existing: None,
        })
    }

    /// Close a standalone FOLD epsilon round. Pass the fresh commitment root
    /// unless it was sent ahead, in which case this round carries just U's sum.
    pub fn write_start(
        product: ProductSumcheck,
        hiding: FoldHidingPolynomial,
        fresh_root: Option<Digest>,
        chain: &mut Chain,
        proof: &mut Vec<u8>,
    ) -> Result<Self, ProductSumcheckError> {
        use ProductSumcheckError::{OutputSize, Transcript};

        let mut bytes = [0; 56];
        let sum_start = if let Some(root) = fresh_root {
            bytes[..32].copy_from_slice(&root);
            32
        } else {
            0
        };
        let payload = &mut bytes[..sum_start + 24];
        payload[sum_start..].copy_from_slice(&hiding.sum().to_le_bytes());
        let mut next = chain.clone();
        let epsilon = next
            .close_round(payload, RoundKind::Epsilon, 0, 0)
            .map_err(Transcript)?
            .extension()
            .map_err(Transcript)?;
        let prover = Self::new(product, hiding, epsilon)?;
        proof.try_reserve(payload.len()).map_err(|_| OutputSize)?;
        proof.extend_from_slice(payload);
        *chain = next;
        Ok(prover)
    }

    pub(crate) fn hiding(&self) -> &FoldHidingPolynomial {
        &self.hiding
    }

    /// Supply the existing mask coefficients and messages in row-bit order,
    /// with entry `row + (column << mask_bits)`. The kept value is the sum of
    /// the inner products for all kept rows.
    pub fn with_existing_rows(
        mut self,
        mask_bits: u32,
        coefficients: Vec<Ext3>,
        messages: Vec<Ext3>,
        kept_value: Ext3,
    ) -> Result<Self, ProductSumcheckError> {
        if self.bound != 0 {
            return Err(ProductSumcheckError::AlreadyBound);
        }
        let k = self.product.variables;
        if mask_bits > k
            || coefficients.len() != messages.len()
            || coefficients.len() % (1 << mask_bits) != 0
            || ((coefficients.len() >> mask_bits) as u64) < fold_mask_columns(k, mask_bits)
        {
            return Err(ProductSumcheckError::ExistingRowsShape);
        }
        self.existing = Some(ExistingRows {
            mask_bits,
            coefficients,
            messages,
            later: Ext3::ONE,
            kept_value,
            kept_factor: Ext3::ONE,
        });
        Ok(self)
    }

    pub fn round(&self) -> Option<QuadraticRound> {
        let mut plain = self.product.round()?;
        if let Some(existing) = &self.existing {
            plain.constant += existing.kept_value * existing.kept_factor;
            if self.bound < existing.mask_bits as usize {
                let mask = product_coefficients(&existing.coefficients, &existing.messages);
                plain.constant += mask.constant;
                plain.quadratic += mask.quadratic;
            }
            // After h, the old mask contribution is proportional to X and
            // appears only in the verifier's recovered linear coefficient.
        }
        let [constant, _, quadratic] = self.hiding.coefficients[self.bound];
        // The already-bound terms contribute prefix * X, so neither
        // transmitted coefficient depends on prefix.
        Some(QuadraticRound {
            constant: self.epsilon * plain.constant + constant + self.hiding.after[self.bound],
            quadratic: self.epsilon * plain.quadratic + quadratic,
        })
    }

    pub fn bind(&mut self, challenge: Ext3) -> Result<(), ProductSumcheckError> {
        self.product.bind(challenge)?;
        let [constant, linear, quadratic] = self.hiding.coefficients[self.bound];
        self.prefix = constant + challenge * (self.prefix + linear + quadratic * challenge);
        if let Some(existing) = &mut self.existing {
            if self.bound < existing.mask_bits as usize {
                existing.coefficients =
                    fold_low(std::mem::take(&mut existing.coefficients), &[challenge], 1);
                existing.messages =
                    fold_low(std::mem::take(&mut existing.messages), &[challenge], 1);
            } else {
                existing.later *= challenge;
            }
            existing.kept_factor *= Ext3::ONE - challenge;
        }
        self.bound += 1;
        Ok(())
    }

    pub fn write_round(
        &mut self,
        chain: &mut Chain,
        proof: &mut Vec<u8>,
    ) -> Result<Ext3, ProductSumcheckError> {
        let round = self.round().ok_or(ProductSumcheckError::Finished)?;
        let challenge = write_quadratic_round(round, chain, proof)?;
        self.bind(challenge)?;
        Ok(challenge)
    }

    /// Returns the two product evaluations and U at the challenges.
    pub fn end_values(&self) -> Option<([Ext3; 2], Ext3)> {
        self.product
            .end_values()
            .map(|product| (product, self.prefix))
    }

    pub(crate) fn end_main_rows(&self) -> Option<(&[Ext3], &[Ext3])> {
        (self.product.variables == 0).then_some((&self.product.left, &self.product.right))
    }

    pub(crate) fn epsilon(&self) -> Ext3 {
        self.epsilon
    }

    /// Returns the existing rows' endpoint once all challenges are bound.
    pub fn end_existing_rows(&self) -> Option<FoldExistingRowsEnd<'_>> {
        if self.product.variables != 0 {
            return None;
        }
        let existing = self.existing.as_ref()?;
        let mask_scale = self.epsilon * existing.later;
        Some(FoldExistingRowsEnd {
            mask_coefficients: existing
                .coefficients
                .iter()
                .map(|&x| mask_scale * x)
                .collect(),
            mask_messages: &existing.messages,
            kept_factor: self.epsilon * existing.kept_factor,
        })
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
    fn masked_rounds_match_direct_hiding_polynomial_and_verifier() {
        let left: Vec<_> = (0..8).map(|i| extension(i + 1, 3, i * i)).collect();
        let right: Vec<_> = (0..8).map(|i| extension(5, i * i, i + 2)).collect();
        let coefficients: Vec<_> = (0..7).map(|i| extension(i + 5, i * i, 2)).collect();
        let epsilon = extension(3, 5, 7);
        let hiding = FoldHidingPolynomial::new(&coefficients).unwrap();
        let product = ProductSumcheck::new(left.clone(), right.clone()).unwrap();

        let u = |x: &[Ext3]| {
            let first = coefficients[0] * x[0] + coefficients[1] * x[0] * x[0];
            let second = coefficients[2] * x[1] + coefficients[3] * x[1] * x[1];
            let third = coefficients[4] + coefficients[5] * x[2] + coefficients[6] * x[2] * x[2];
            first * x[1] * x[2] + second * x[2] + third
        };
        let boolean_points = |dimensions| {
            (0..(1_u64 << dimensions)).map(move |index| {
                (0..dimensions)
                    .map(|bit| field((index >> bit) & 1))
                    .collect::<Vec<_>>()
            })
        };
        assert_eq!(
            hiding.sum(),
            boolean_points(3).fold(Ext3::ZERO, |sum, point| sum + u(&point))
        );

        let mut verifier = FoldVerifierRounds::new(hiding.sum(), epsilon, product.claim());
        let mut prover = MaskedProductSumcheck::new(product, hiding, epsilon).unwrap();
        let mut chain = Chain::new(7, [21; 32]).unwrap();
        let mut replay = chain.clone();
        let mut proof = Vec::new();
        let mut prefix = Vec::new();
        let half = Ext3::from_base(Fp::from_canonical(2).unwrap().inverse().unwrap());

        for remaining in (0..3).rev() {
            let direct = |x| {
                boolean_points(remaining).fold(Ext3::ZERO, |sum, tail| {
                    let point: Vec<_> = prefix.iter().copied().chain([x]).chain(tail).collect();
                    sum + u(&point) + epsilon * evaluate(&left, &point) * evaluate(&right, &point)
                })
            };
            let (q0, q1, q2) = (direct(field(0)), direct(field(1)), direct(field(2)));
            let coefficients = prover.round().unwrap();
            assert_eq!(coefficients.constant, q0);
            assert_eq!(coefficients.quadratic, (q2 - field(2) * q1 + q0) * half);
            assert_eq!(verifier.claim(), q0 + q1);
            let before = proof.len();
            let draw = prover.write_round(&mut chain, &mut proof).unwrap();
            let payload = &proof[before..];
            assert_eq!(Ext3::from_le_bytes(&payload[..24]).unwrap(), q0);
            assert_eq!(
                Ext3::from_le_bytes(&payload[24..]).unwrap(),
                coefficients.quadratic
            );
            assert_eq!(
                replay
                    .close_round(payload, RoundKind::Algebraic, 0, 0)
                    .unwrap()
                    .extension()
                    .unwrap(),
                draw
            );
            verifier.round(coefficients.constant, coefficients.quadratic, draw);
            assert_eq!(verifier.claim(), direct(draw));
            prefix.push(draw);
        }
        let expected = [evaluate(&left, &prefix), evaluate(&right, &prefix)];
        assert_eq!(prover.end_values(), Some((expected, u(&prefix))));
        assert_eq!(
            verifier.claim(),
            u(&prefix) + epsilon * expected[0] * expected[1]
        );
        assert_eq!(chain.value(), replay.value());
        assert_eq!(
            prover.write_round(&mut chain, &mut proof),
            Err(ProductSumcheckError::Finished)
        );
        assert_eq!(proof.len(), 3 * 48);
    }

    fn cpp_trace(trace: &str) -> impl Iterator<Item = Ext3> + '_ {
        trace.lines().map(|line| {
            let values: Vec<_> = line
                .split_whitespace()
                .map(|limb| limb.parse().unwrap())
                .collect();
            assert_eq!(values.len(), 3);
            extension(values[0], values[1], values[2])
        })
    }

    #[test]
    fn masked_product_matches_pinned_cpp_round_coefficients() {
        let left = (0..8).map(|i| extension(i + 1, 3, i * i)).collect();
        let right = (0..8).map(|i| extension(5, i * i, i + 2)).collect();
        let coefficients: Vec<_> = (0..7).map(|i| extension(i + 5, i * i, 2)).collect();
        let epsilon = extension(3, 5, 7);
        let hiding = FoldHidingPolynomial::new(&coefficients).unwrap();
        let product = ProductSumcheck::new(left, right).unwrap();
        let mut reference = cpp_trace(include_str!(
            "../tests/fixtures/mig02-cpp-masked-product.txt"
        ));
        assert_eq!(Some(hiding.sum()), reference.next());
        let mut verifier = FoldVerifierRounds::new(hiding.sum(), epsilon, product.claim());
        let mut prover = MaskedProductSumcheck::new(product, hiding, epsilon).unwrap();
        for challenge in [Ext3::ZERO, extension(4, 6, 9), Ext3::ONE] {
            let QuadraticRound {
                constant,
                quadratic,
            } = prover.round().unwrap();
            assert_eq!(Some(constant), reference.next());
            assert_eq!(Some(quadratic), reference.next());
            verifier.round(constant, quadratic, challenge);
            assert_eq!(Some(verifier.claim()), reference.next());
            prover.bind(challenge).unwrap();
        }
        assert_eq!(reference.next(), None);
        assert_eq!(prover.round(), None);
    }

    #[test]
    fn existing_rows_match_pinned_cpp_and_direct_endpoint() {
        use flashprove_iop::fold::{fold_kept_factor, fold_mask_form};

        let left = (0..8).map(|i| extension(i + 1, 3, i * i)).collect();
        let right = (0..8).map(|i| extension(5, i * i, i + 2)).collect();
        let hiding: Vec<_> = (0..7).map(|i| extension(i + 5, i * i, 2)).collect();
        let d: Vec<_> = (0..12).map(|i| extension(i + 2, 5, i * i)).collect();
        let mu: Vec<_> = (0..12).map(|i| extension(7, i * i, i + 1)).collect();
        let kept = extension(13, 7, 2);
        let epsilon = extension(3, 5, 7);
        let gamma = [extension(2, 3, 5), extension(4, 6, 9), extension(7, 11, 13)];
        let inner = |l: &[Ext3], r: &[Ext3]| {
            l.iter()
                .zip(r)
                .fold(Ext3::ZERO, |sum, (&l, &r)| sum + l * r)
        };
        let hiding = FoldHidingPolynomial::new(&hiding).unwrap();
        let product = ProductSumcheck::new(left, right).unwrap();
        let mut reference = cpp_trace(include_str!(
            "../tests/fixtures/mig02-cpp-fold-existing-rows.txt"
        ));
        assert_eq!(Some(hiding.sum()), reference.next());
        let mut verifier = FoldVerifierRounds::new(
            hiding.sum(),
            epsilon,
            product.claim() + inner(&d, &mu) + kept,
        );
        let mut prover = MaskedProductSumcheck::new(product, hiding, epsilon)
            .unwrap()
            .with_existing_rows(1, d.clone(), mu.clone(), kept)
            .unwrap();
        assert!(prover.end_existing_rows().is_none());
        for challenge in gamma {
            let QuadraticRound {
                constant,
                quadratic,
            } = prover.round().unwrap();
            assert_eq!(Some(constant), reference.next());
            assert_eq!(Some(quadratic), reference.next());
            verifier.round(constant, quadratic, challenge);
            assert_eq!(Some(verifier.claim()), reference.next());
            prover.bind(challenge).unwrap();
        }
        let existing = prover.end_existing_rows().unwrap();
        assert_eq!(
            existing.mask_coefficients,
            fold_mask_form(3, 1, d, epsilon, &gamma)
        );
        assert_eq!(existing.mask_messages, fold_low(mu, &gamma, 1));
        assert_eq!(existing.kept_factor, fold_kept_factor(epsilon, &gamma));
        for &value in existing
            .mask_coefficients
            .iter()
            .chain(existing.mask_messages)
        {
            assert_eq!(Some(value), reference.next());
        }
        assert_eq!(Some(existing.kept_factor), reference.next());
        assert_eq!(reference.next(), None);
        let ([left, right], hiding_value) = prover.end_values().unwrap();
        assert_eq!(
            verifier.claim(),
            hiding_value
                + epsilon * left * right
                + inner(&existing.mask_coefficients, existing.mask_messages)
                + kept * existing.kept_factor
        );
    }

    #[test]
    fn existing_rows_check_geometry_and_round_boundary() {
        let build = || {
            let product = ProductSumcheck::new(vec![Ext3::ONE; 8], vec![Ext3::ONE; 8]).unwrap();
            let hiding = FoldHidingPolynomial::new(&[Ext3::ONE; 7]).unwrap();
            MaskedProductSumcheck::new(product, hiding, Ext3::ONE).unwrap()
        };
        for (bits, coefficients, messages) in [(4, 32, 32), (1, 12, 14), (1, 13, 13), (1, 10, 10)] {
            assert!(matches!(
                build().with_existing_rows(
                    bits,
                    vec![Ext3::ONE; coefficients],
                    vec![Ext3::ONE; messages],
                    Ext3::ONE
                ),
                Err(ProductSumcheckError::ExistingRowsShape)
            ));
        }
        let mut running = build();
        running.bind(Ext3::ONE).unwrap();
        assert!(matches!(
            running.with_existing_rows(1, vec![Ext3::ONE; 12], vec![Ext3::ONE; 12], Ext3::ONE),
            Err(ProductSumcheckError::AlreadyBound)
        ));
    }

    #[test]
    fn masked_product_writes_standalone_epsilon_round() {
        for root in [None, Some([29; 32])] {
            let product =
                ProductSumcheck::new(vec![field(2), field(5)], vec![field(3), field(7)]).unwrap();
            let hiding = || FoldHidingPolynomial::new(&[field(2), field(3), field(5)]).unwrap();
            let mut chain = Chain::new(7, [21; 32]).unwrap();
            let mut replay = chain.clone();
            let mut proof = vec![17];
            let mut payload = root.map_or_else(Vec::new, |digest| digest.to_vec());
            payload.extend_from_slice(&hiding().sum().to_le_bytes());
            let epsilon = replay
                .close_round(&payload, RoundKind::Epsilon, 0, 0)
                .unwrap()
                .extension()
                .unwrap();
            let invalid = ProductSumcheck::new(vec![Ext3::ONE; 4], vec![Ext3::ONE; 4]).unwrap();
            let initial = *chain.value();
            assert!(matches!(
                MaskedProductSumcheck::write_start(invalid, hiding(), root, &mut chain, &mut proof),
                Err(ProductSumcheckError::HidingShape)
            ));
            assert_eq!(chain.value(), &initial);
            assert_eq!(chain.rounds(), 0);
            assert_eq!(proof, [17]);
            let actual =
                MaskedProductSumcheck::write_start(product, hiding(), root, &mut chain, &mut proof)
                    .unwrap();
            assert_eq!(actual.epsilon, epsilon);
            assert_eq!(&proof[1..], payload);
            assert_eq!(chain.value(), replay.value());
            assert_eq!(chain.rounds(), 1);
        }
    }

    #[test]
    fn masked_product_checks_the_hiding_shape() {
        for length in [0, 1, 2, 4] {
            assert!(matches!(
                FoldHidingPolynomial::new(&vec![Ext3::ZERO; length]),
                Err(ProductSumcheckError::HidingShape)
            ));
        }
        let hiding = FoldHidingPolynomial::new(&[Ext3::ONE; 3]).unwrap();
        let product = ProductSumcheck::new(vec![Ext3::ONE; 4], vec![Ext3::ONE; 4]).unwrap();
        assert!(matches!(
            MaskedProductSumcheck::new(product, hiding, Ext3::ONE),
            Err(ProductSumcheckError::HidingShape)
        ));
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
