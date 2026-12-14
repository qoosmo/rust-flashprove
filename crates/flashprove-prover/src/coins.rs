//! Operating-system entropy for private CPU oracle leaf salts and field coins.

use crate::oracle::RowField;
use flashprove_field::Fp;
use flashprove_iop::code::Code;
use flashprove_merkle::{MerkleError, OracleTreeShape};
use std::fmt;

#[derive(Debug)]
pub enum LeafSaltError {
    InvalidTree(MerkleError),
    SizeOverflow,
    Allocation,
    Entropy(getrandom::Error),
}

impl fmt::Display for LeafSaltError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTree(error) => write!(f, "invalid oracle tree: {error}"),
            Self::SizeOverflow => write!(f, "oracle salt inventory overflows platform size"),
            Self::Allocation => write!(f, "could not allocate oracle salt inventory"),
            Self::Entropy(error) => write!(f, "could not draw oracle salts from the OS: {error}"),
        }
    }
}

impl std::error::Error for LeafSaltError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::InvalidTree(error) => Some(error),
            Self::Entropy(error) => Some(error),
            _ => None,
        }
    }
}

/// Draw a fresh private salt for every physical leaf in the tree.
///
/// The returned bytes are in position order. Keep them private until revealing
/// the corresponding leaves. The OS random source supplies the entire inventory,
/// including separate salts for leaves with the same short mask position.
pub fn generate_leaf_salts(shape: &OracleTreeShape) -> Result<Vec<u8>, LeafSaltError> {
    generate_leaf_salts_from(shape, getrandom::getrandom)
}

fn generate_leaf_salts_from(
    shape: &OracleTreeShape,
    fill: impl FnOnce(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Vec<u8>, LeafSaltError> {
    shape.validate().map_err(LeafSaltError::InvalidTree)?;
    let count = 1_usize
        .checked_shl(shape.log_n)
        .and_then(|leaves| leaves.checked_mul(shape.salt_bytes))
        .ok_or(LeafSaltError::SizeOverflow)?;
    let mut salts = Vec::new();
    salts
        .try_reserve_exact(count)
        .map_err(|_| LeafSaltError::Allocation)?;
    salts.resize(count, 0);
    fill(&mut salts).map_err(LeafSaltError::Entropy)?;
    Ok(salts)
}

#[derive(Debug)]
pub enum FieldCoinError {
    InvalidShape,
    SizeOverflow,
    Allocation,
    Entropy(getrandom::Error),
}

impl fmt::Display for FieldCoinError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidShape => write!(f, "invalid field coin row shape"),
            Self::SizeOverflow => write!(f, "field coin inventory overflows platform size"),
            Self::Allocation => write!(f, "could not allocate field coin inventory"),
            Self::Entropy(error) => write!(f, "could not draw field coins from the OS: {error}"),
        }
    }
}

impl std::error::Error for FieldCoinError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Entropy(error) => Some(error),
            _ => None,
        }
    }
}

/// Draw independent, uniform Goldilocks elements from OS entropy.
pub fn generate_field_coins(count: usize) -> Result<Vec<Fp>, FieldCoinError> {
    generate_field_coins_from(count, getrandom::getrandom)
}

fn generate_field_coins_from(
    count: usize,
    mut fill: impl FnMut(&mut [u8]) -> Result<(), getrandom::Error>,
) -> Result<Vec<Fp>, FieldCoinError> {
    let mut values = Vec::new();
    values
        .try_reserve_exact(count)
        .map_err(|_| FieldCoinError::Allocation)?;
    let mut buffer = [0_u8; 4096];
    while values.len() < count {
        let words = (count - values.len()).min(buffer.len() / 8);
        let batch = &mut buffer[..words * 8];
        fill(batch).map_err(FieldCoinError::Entropy)?;
        for word in batch.chunks_exact(8) {
            let bits = u64::from_le_bytes(word.try_into().expect("eight byte chunk"));
            if let Ok(value) = Fp::from_canonical(bits) {
                values.push(value);
            }
        }
    }
    Ok(values)
}

/// Draw encoding tails in row, coefficient, component order for a CPU row batch.
pub fn generate_row_tails(
    code: Code,
    field: RowField,
    rows: usize,
) -> Result<Vec<Fp>, FieldCoinError> {
    generate_field_coins(row_coin_count(code, rows, code.r, field)?)
}

/// Draw a SEND mask table in row, coefficient, component order. The last
/// `answers` cubic entries of the last row are reserved for SEND sample pads.
pub fn generate_send_mask(
    code: Code,
    rows: usize,
    answers: u32,
) -> Result<Vec<Fp>, FieldCoinError> {
    generate_send_mask_from(code, rows, answers, generate_field_coins)
}

fn generate_send_mask_from(
    code: Code,
    rows: usize,
    answers: u32,
    draw: impl FnOnce(usize) -> Result<Vec<Fp>, FieldCoinError>,
) -> Result<Vec<Fp>, FieldCoinError> {
    if u64::from(answers) > code.ell {
        return Err(FieldCoinError::InvalidShape);
    }
    let count = row_coin_count(code, rows, code.ell, RowField::Cubic)?;
    let pad = row_coin_count(code, 1, u64::from(answers), RowField::Cubic)?;
    let mut values = draw(count)?;
    values[count - pad..].fill(Fp::ZERO);
    Ok(values)
}

pub(crate) fn row_coin_count(
    code: Code,
    rows: usize,
    width: u64,
    field: RowField,
) -> Result<usize, FieldCoinError> {
    if !code.ok() || rows == 0 {
        return Err(FieldCoinError::InvalidShape);
    }
    usize::try_from(width)
        .ok()
        .and_then(|width| rows.checked_mul(width))
        .and_then(|values| values.checked_mul(field.degree()))
        .ok_or(FieldCoinError::SizeOverflow)
}

/// The fields that distinguish proofs and messages under one process key.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CoinContext {
    pub counter: u64,
    pub version: u32,
    pub object: u32,
    pub member: u32,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CoinKind {
    FieldElements,
    Bytes,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct CoinDraw {
    pub stream: u32,
    pub kind: CoinKind,
    pub count: u64,
}

#[derive(Debug, Eq, PartialEq)]
pub enum NumberedCoinError {
    StreamLimit,
    Allocation,
    InvalidRange,
    InvalidExclusions,
    RetryLimit,
}

/// Indexed private draws with the pinned C++ stream numbering and labels.
///
/// Use a unique context for each generator under a given process key. The
/// caller owns context allocation and the enclosing key lifecycle.
pub struct NumberedCoins {
    key: [u32; 8],
    draws: Vec<CoinDraw>,
}

const FIRST_STREAM: u32 = 16384;

impl NumberedCoins {
    pub fn new(process_key: &[u8; 32], context: CoinContext) -> Self {
        let mut process = std::array::from_fn(|i| {
            u32::from_le_bytes(process_key[i * 4..(i + 1) * 4].try_into().unwrap())
        });
        let low = context.counter as u32;
        let high = (context.counter >> 32) as u32;
        let mut first = derived_coin_key(&process, [low, high, 0, 0]);
        wipe_words(&mut process);
        let mut second = derived_coin_key(&first, [0, 0, context.version, context.object]);
        wipe_words(&mut first);
        let key = derived_coin_key(&second, [context.member, 0, 0, 0]);
        wipe_words(&mut second);
        Self {
            key,
            draws: Vec::new(),
        }
    }

    pub fn ledger(&self) -> &[CoinDraw] {
        &self.draws
    }

    pub fn draw_fields(&mut self, out: &mut [Fp]) -> Result<u32, NumberedCoinError> {
        let draw = self.prepare_draw(CoinKind::FieldElements, out.len())?;
        self.draws.push(draw);
        self.fields(draw.stream, 0, out)?;
        Ok(draw.stream)
    }

    pub fn draw_bytes(&mut self, out: &mut [u8]) -> Result<u32, NumberedCoinError> {
        let draw = self.prepare_draw(CoinKind::Bytes, out.len())?;
        self.bytes(draw.stream, 0, out);
        self.draws.push(draw);
        Ok(draw.stream)
    }

    pub fn replay_fields(
        &self,
        stream: u32,
        first: u64,
        out: &mut [Fp],
    ) -> Result<(), NumberedCoinError> {
        self.check_range(stream, CoinKind::FieldElements, first, out.len())?;
        self.fields(stream, first, out)
    }

    pub fn replay_bytes(
        &self,
        stream: u32,
        first: u64,
        out: &mut [u8],
    ) -> Result<(), NumberedCoinError> {
        self.check_range(stream, CoinKind::Bytes, first, out.len())?;
        self.bytes(stream, first, out);
        Ok(())
    }

    /// Compare a held slice against its field draw without advancing the ledger.
    pub fn count_mismatches(
        &self,
        stream: u32,
        values: &[Fp],
        excluded: &[usize],
    ) -> Result<usize, NumberedCoinError> {
        self.check_range(stream, CoinKind::FieldElements, 0, values.len())?;
        if excluded.windows(2).any(|pair| pair[0] >= pair[1])
            || excluded.last().is_some_and(|&i| i >= values.len())
        {
            return Err(NumberedCoinError::InvalidExclusions);
        }
        let mut skipped = excluded.iter().peekable();
        let mut mismatches = 0;
        let mut block = [Fp::ZERO; 4];
        for (chunk, values) in values.chunks(4).enumerate() {
            let first = chunk * 4;
            self.fields(stream, first as u64, &mut block[..values.len()])?;
            for (i, (&held, &regenerated)) in values.iter().zip(&block).enumerate() {
                if skipped.peek() == Some(&&(first + i)) {
                    skipped.next();
                } else {
                    mismatches += usize::from(held != regenerated);
                }
            }
        }
        Ok(mismatches)
    }

    fn prepare_draw(
        &mut self,
        kind: CoinKind,
        count: usize,
    ) -> Result<CoinDraw, NumberedCoinError> {
        let next = self.draws.len();
        if next >= 1 << 30 {
            return Err(NumberedCoinError::StreamLimit);
        }
        self.draws
            .try_reserve(1)
            .map_err(|_| NumberedCoinError::Allocation)?;
        Ok(CoinDraw {
            stream: FIRST_STREAM + next as u32,
            kind,
            count: count as u64,
        })
    }

    fn check_range(
        &self,
        stream: u32,
        kind: CoinKind,
        first: u64,
        count: usize,
    ) -> Result<(), NumberedCoinError> {
        let draw = stream
            .checked_sub(FIRST_STREAM)
            .and_then(|i| self.draws.get(i as usize))
            .ok_or(NumberedCoinError::InvalidRange)?;
        if draw.kind != kind || first > draw.count || count as u64 > draw.count - first {
            return Err(NumberedCoinError::InvalidRange);
        }
        Ok(())
    }

    fn fields(
        &self,
        stream: u32,
        mut first: u64,
        mut out: &mut [Fp],
    ) -> Result<(), NumberedCoinError> {
        while !out.is_empty() {
            let call = first / 4;
            let lane = (first % 4) as usize;
            let mut block = self.block(stream, call, 0);
            let count = (4 - lane).min(out.len());
            let result = out[..count]
                .iter_mut()
                .enumerate()
                .try_for_each(|(j, value)| {
                    let lane = lane + j;
                    *value = admit_field(coin_word(&block, lane), |retry| {
                        let mut retry_block = self.block(stream, call, retry * 8 + lane as u32);
                        let word = coin_word(&retry_block, 0);
                        wipe_words(&mut retry_block);
                        word
                    })?;
                    Ok(())
                });
            wipe_words(&mut block);
            result?;
            first += count as u64;
            out = &mut out[count..];
        }
        Ok(())
    }

    fn bytes(&self, stream: u32, mut first: u64, mut out: &mut [u8]) {
        while !out.is_empty() {
            let mut block = self.block(stream, first / 32, 0);
            let offset = (first % 32) as usize;
            let count = (32 - offset).min(out.len());
            for (i, byte) in out[..count].iter_mut().enumerate() {
                let at = offset + i;
                *byte = (block[at / 4] >> ((at % 4) * 8)) as u8;
            }
            wipe_words(&mut block);
            first += count as u64;
            out = &mut out[count..];
        }
    }

    fn block(&self, stream: u32, call: u64, retry: u32) -> [u32; 16] {
        chacha_block(&self.key, [call as u32, stream, retry, (call >> 32) as u32])
    }
}

fn admit_field(
    mut word: u64,
    mut retry_word: impl FnMut(u32) -> u64,
) -> Result<Fp, NumberedCoinError> {
    for retry in 1..1 << 29 {
        if let Ok(value) = Fp::from_canonical(word) {
            return Ok(value);
        }
        word = retry_word(retry);
    }
    Fp::from_canonical(word).map_err(|_| NumberedCoinError::RetryLimit)
}

fn coin_word(block: &[u32; 16], lane: usize) -> u64 {
    u64::from(block[2 * lane]) | u64::from(block[2 * lane + 1]) << 32
}

impl Drop for NumberedCoins {
    fn drop(&mut self) {
        wipe_words(&mut self.key);
    }
}

fn wipe_words(words: &mut [u32]) {
    for word in words {
        // The exclusive reference guarantees a valid, aligned location.
        unsafe { std::ptr::write_volatile(word, 0) };
    }
}

fn derived_coin_key(key: &[u32; 8], label: [u32; 4]) -> [u32; 8] {
    let mut block = chacha_block(key, label);
    let result = block[..8].try_into().unwrap();
    wipe_words(&mut block);
    result
}

fn chacha_block(key: &[u32; 8], label: [u32; 4]) -> [u32; 16] {
    let mut input = [0; 16];
    input[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    input[4..12].copy_from_slice(key);
    input[12..].copy_from_slice(&label);
    let mut state = input;
    for _ in 0..10 {
        for indices in [
            [0, 4, 8, 12],
            [1, 5, 9, 13],
            [2, 6, 10, 14],
            [3, 7, 11, 15],
            [0, 5, 10, 15],
            [1, 6, 11, 12],
            [2, 7, 8, 13],
            [3, 4, 9, 14],
        ] {
            chacha_quarter_round(&mut state, indices);
        }
    }
    let output = std::array::from_fn(|i| state[i].wrapping_add(input[i]));
    wipe_words(&mut input);
    wipe_words(&mut state);
    output
}

fn chacha_quarter_round(state: &mut [u32; 16], indices: [usize; 4]) {
    let [mut a, mut b, mut c, mut d] = indices.map(|i| state[i]);
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(16);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(12);
    a = a.wrapping_add(b);
    d = (d ^ a).rotate_left(8);
    c = c.wrapping_add(d);
    b = (b ^ c).rotate_left(7);
    for (index, value) in indices.into_iter().zip([a, b, c, d]) {
        state[index] = value;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;
    use flashprove_merkle::prover::OracleCommitment;
    use flashprove_merkle::{check_opening, read_opening, PositionList};

    fn numbered_context() -> (NumberedCoins, &'static str) {
        let reference = include_str!("../tests/fixtures/mig02-cpp-numbered-coins.txt");
        let process: Vec<_> = reference
            .lines()
            .find_map(|line| line.strip_prefix("process "))
            .unwrap()
            .split_whitespace()
            .flat_map(|word| u32::from_str_radix(word, 16).unwrap().to_le_bytes())
            .collect();
        let context = CoinContext {
            counter: 5,
            version: 0x81902,
            object: 1,
            member: 3,
        };
        (
            NumberedCoins::new(&process.try_into().unwrap(), context),
            reference,
        )
    }

    #[test]
    fn numbered_coin_words_and_fields_match_pinned_cpp_vectors() {
        let (coins, reference) = numbered_context();
        let expected_key: Vec<_> = reference
            .lines()
            .find_map(|line| line.strip_prefix("context 5 81902 1 3 "))
            .unwrap()
            .split_whitespace()
            .map(|word| u32::from_str_radix(word, 16).unwrap())
            .collect();
        assert_eq!(coins.key, expected_key.as_slice());
        let mut checked = 0;
        let mut retries = 0;
        for line in reference
            .lines()
            .filter_map(|line| line.strip_prefix("coin "))
        {
            let words: Vec<_> = line
                .split_whitespace()
                .map(|word| u64::from_str_radix(word, 16).unwrap())
                .collect();
            let [stream, index, expected_word, _, expected_field, _, retry_count] =
                words.try_into().unwrap();
            assert_eq!(
                coin_word(
                    &coins.block(stream as u32, index / 4, 0),
                    (index % 4) as usize
                ),
                expected_word
            );
            let mut field = [Fp::ZERO];
            coins.fields(stream as u32, index, &mut field).unwrap();
            assert_eq!(field[0].value(), expected_field);
            checked += 1;
            retries += retry_count;
        }
        assert_eq!((checked, retries), (18, 4));
    }

    #[test]
    fn numbered_stream_replay_checks_type_bounds_and_corruption() {
        let (mut coins, _) = numbered_context();
        let mut fields = [Fp::ZERO; 10];
        let mut bytes = [0; 37];
        assert_eq!(coins.draw_fields(&mut fields), Ok(16384));
        assert_eq!(coins.draw_bytes(&mut bytes), Ok(16385));
        assert_eq!(coins.draw_fields(&mut [Fp::ZERO]), Ok(16386));
        assert_eq!(coins.draw_bytes(&mut [0; 16]), Ok(16387));
        let mut partial_fields = [Fp::ZERO; 4];
        let mut partial_bytes = [0; 9];
        coins.replay_fields(16384, 5, &mut partial_fields).unwrap();
        coins.replay_bytes(16385, 11, &mut partial_bytes).unwrap();
        assert_eq!(partial_fields, fields[5..9]);
        assert_eq!(partial_bytes, bytes[11..20]);
        assert_eq!(
            coins.replay_fields(16385, 0, &mut partial_fields),
            Err(NumberedCoinError::InvalidRange)
        );
        assert_eq!(
            coins.replay_bytes(16385, 30, &mut partial_bytes),
            Err(NumberedCoinError::InvalidRange)
        );
        assert_eq!(
            coins.replay_bytes(16388, 0, &mut partial_bytes),
            Err(NumberedCoinError::InvalidRange)
        );
        assert_eq!(coins.count_mismatches(16384, &fields, &[]), Ok(0));
        fields[0] += Fp::ONE;
        fields[9] += Fp::ONE;
        assert_eq!(coins.count_mismatches(16384, &fields, &[]), Ok(2));
        assert_eq!(coins.count_mismatches(16384, &fields, &[0]), Ok(1));
        assert_eq!(coins.count_mismatches(16384, &fields, &[0, 9]), Ok(0));
        assert_eq!(
            coins.count_mismatches(16384, &fields, &[9, 0]),
            Err(NumberedCoinError::InvalidExclusions)
        );
        assert_eq!(
            coins
                .ledger()
                .iter()
                .map(|draw| (draw.stream, draw.kind, draw.count))
                .collect::<Vec<_>>(),
            [
                (16384, CoinKind::FieldElements, 10),
                (16385, CoinKind::Bytes, 37),
                (16386, CoinKind::FieldElements, 1),
                (16387, CoinKind::Bytes, 16),
            ]
        );
    }

    fn shape() -> OracleTreeShape {
        OracleTreeShape {
            log_n: 3,
            log_n_zk: 0,
            main_symbols: vec![11],
            mask_symbols: vec![0],
            tree_number: 3,
            salt_bytes: 40,
            stored: false,
            run: [7; 32],
            parameters: [9; 32],
        }
    }

    #[test]
    fn deterministic_salt_layout_matches_cpp_oracle() {
        let shape = shape();
        let salts = generate_leaf_salts_from(&shape, |bytes| {
            assert_eq!(bytes.len(), 8 * 40);
            for (i, byte) in bytes.iter_mut().enumerate() {
                *byte = (i / 40 * 31 + i % 40) as u8;
            }
            Ok(())
        })
        .unwrap();
        let columns = (0..8)
            .flat_map(|x| (0..11).map(move |j| Fp::from_canonical(x * 1000 + j).unwrap()))
            .collect();
        let commitment = OracleCommitment::build(shape, columns, salts).unwrap();
        let list = PositionList::from_draws(vec![7, 0, 5, 5], 3).unwrap();
        let opening = commitment.open(&list).unwrap();
        let hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|byte| format!("{byte:02x}")).collect() };
        let mut reference =
            include_str!("../../flashprove-merkle/tests/fixtures/mig02-cpp-merkle.txt").lines();
        assert_eq!(hex(&commitment.root()), reference.next().unwrap());
        assert_eq!(hex(&opening), reference.next().unwrap());
    }

    #[test]
    fn entropy_failure_does_not_return_a_partial_inventory() {
        let error = generate_leaf_salts_from(&shape(), |bytes| {
            bytes[0] = 1;
            Err(getrandom::Error::UNSUPPORTED)
        });
        assert!(matches!(error, Err(LeafSaltError::Entropy(_))));

        let mut invalid = shape();
        invalid.salt_bytes = 0;
        assert!(matches!(
            generate_leaf_salts_from(&invalid, |_| panic!("invalid tree reached entropy source")),
            Err(LeafSaltError::InvalidTree(_))
        ));
    }

    #[test]
    fn os_coins_work_with_mixed_oracle_openings() {
        let mut shape = shape();
        shape.log_n_zk = 2;
        shape.salt_bytes = 64;
        shape.main_symbols = vec![2];
        shape.mask_symbols = vec![3];

        let salts = generate_leaf_salts(&shape).unwrap();
        let next = generate_leaf_salts(&shape).unwrap();
        assert_eq!(salts.len(), 8 * 64);
        assert_ne!(salts, next);
        use crate::oracle::{commit_oracle, OraclePart, RowBatch, RowField};
        use flashprove_iop::code::Code;
        let main_code = Code {
            log_n: 3,
            ell: 1,
            r: 1,
        };
        let mask_code = Code {
            log_n: 2,
            ell: 1,
            r: 1,
        };
        let main_tails = generate_row_tails(main_code, RowField::Base, 2).unwrap();
        let mask_tails = generate_row_tails(mask_code, RowField::Cubic, 1).unwrap();
        let mut mask = generate_send_mask(mask_code, 1, 1).unwrap();
        crate::send::fill_send_sample_pads(mask_code, RowField::Cubic, 1, 1, &mut mask).unwrap();
        let part = OraclePart {
            main: Some(RowBatch {
                code: main_code,
                field: RowField::Base,
                rows: 2,
                messages: &[Fp::ZERO; 2],
                tails: &main_tails,
            }),
            mask: Some(RowBatch {
                code: mask_code,
                field: RowField::Cubic,
                rows: 1,
                messages: &mask,
                tails: &mask_tails,
            }),
        };
        let commitment = commit_oracle(shape.clone(), &[part], salts).unwrap();
        let list = PositionList::from_draws(vec![0, 4], 3).unwrap();
        let bytes = commitment.open(&list).unwrap();
        let (opening, consumed) = read_opening(&bytes, &shape, &list).unwrap();
        assert_eq!(consumed, bytes.len());
        assert_eq!(opening.mask_column(0), opening.mask_column(1));
        assert_ne!(&opening.salts[..64], &opening.salts[64..]);
        check_opening(&commitment.root(), &shape, &list, &opening, None).unwrap();
    }

    fn mask_code() -> Code {
        Code {
            log_n: 3,
            ell: 4,
            r: 2,
        }
    }

    #[test]
    fn field_admission_and_send_mask_match_cpp() {
        let mut reference = include_str!("../tests/fixtures/mig02-cpp-masks.txt").lines();
        let parse = |line: &str| -> Vec<u64> {
            line.split_whitespace()
                .map(|word| word.parse().unwrap())
                .collect()
        };
        let p = flashprove_field::MODULUS;
        let mut candidates = [0, p - 1, p, u64::MAX, 9].into_iter();
        let accepted = generate_field_coins_from(3, |bytes| {
            for word in bytes.chunks_exact_mut(8) {
                word.copy_from_slice(&candidates.next().unwrap().to_le_bytes());
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(
            accepted.into_iter().map(Fp::value).collect::<Vec<_>>(),
            parse(reference.next().unwrap())
        );
        assert!(candidates.next().is_none());

        let mask = generate_send_mask_from(mask_code(), 3, 2, |count| {
            Ok((1..=count as u64)
                .map(|j| Fp::from_canonical(j).unwrap())
                .collect())
        })
        .unwrap();
        assert_eq!(
            mask.into_iter().map(Fp::value).collect::<Vec<_>>(),
            parse(reference.next().unwrap())
        );
    }

    #[test]
    fn private_row_inventory_and_errors() {
        assert_eq!(
            generate_row_tails(mask_code(), RowField::Base, 3)
                .unwrap()
                .len(),
            6
        );
        assert_eq!(
            generate_row_tails(mask_code(), RowField::Cubic, 3)
                .unwrap()
                .len(),
            18
        );
        assert!(matches!(
            generate_row_tails(mask_code(), RowField::Cubic, usize::MAX),
            Err(FieldCoinError::SizeOverflow)
        ));
        assert!(matches!(
            generate_send_mask(mask_code(), 3, 5),
            Err(FieldCoinError::InvalidShape)
        ));
        let mut draws = 0;
        assert!(matches!(
            generate_field_coins_from(513, |bytes| {
                draws += 1;
                if draws == 2 {
                    return Err(getrandom::Error::UNSUPPORTED);
                }
                bytes.fill(0);
                Ok(())
            }),
            Err(FieldCoinError::Entropy(_))
        ));
    }
}
