//! CPU preparation of private SEND sample pads before oracle commitment.

use crate::coins::{generate_field_coins, row_coin_count, FieldCoinError};
use crate::oracle::{RowBatch, RowField};
use flashprove_field::Ext3;
use flashprove_field::Fp;
use flashprove_iop::code::Code;
use flashprove_iop::{
    psc_session::PscSession,
    relation::{OracleId, Part},
    send::{self, SampleSeed},
};
use std::{cell::Cell, collections::BTreeSet, fmt};

#[derive(Debug)]
pub enum SendPadError {
    Coins(FieldCoinError),
    TableLength,
    Occupied,
}

impl fmt::Display for SendPadError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Coins(error) => write!(f, "{error}"),
            Self::TableLength => write!(f, "SEND table length differs from its code and row shape"),
            Self::Occupied => write!(f, "a reserved SEND pad is occupied"),
        }
    }
}

impl std::error::Error for SendPadError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Coins(error) => Some(error),
            _ => None,
        }
    }
}

/// Fill reserved sample pads in a CPU table before committing it. Supply the
/// mask table if the oracle has masks, or the main table otherwise. The caller
/// supplies the table in row, coefficient, component order and leaves pads empty.
/// All checks and entropy draws finish before the table is modified.
pub fn fill_send_sample_pads(
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &mut [Fp],
) -> Result<(), SendPadError> {
    fill_send_sample_pads_from(code, field, rows, answers, messages, generate_field_coins)
}

fn fill_send_sample_pads_from(
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &mut [Fp],
    draw: impl FnOnce(usize) -> Result<Vec<Fp>, FieldCoinError>,
) -> Result<(), SendPadError> {
    let count = row_coin_count(code, rows, code.ell, field).map_err(SendPadError::Coins)?;
    let pad_count = (answers as usize)
        .checked_mul(RowField::Cubic.degree())
        .ok_or(SendPadError::Coins(FieldCoinError::SizeOverflow))?;
    if messages.len() != count || pad_count > count / rows {
        return Err(SendPadError::TableLength);
    }
    if pad_count == 0 {
        return Ok(());
    }
    // Upstream's logical indices put the row in the low bits. In CPU storage,
    // these entries form a contiguous suffix of the last real row.
    let pads = &mut messages[count - pad_count..];
    if pads.iter().any(|&word| word != Fp::ZERO) {
        return Err(SendPadError::Occupied);
    }
    pads.copy_from_slice(&draw(pad_count).map_err(SendPadError::Coins)?);
    Ok(())
}

/// CPU messages whose reserved pads have been filled before commitment.
/// The shared borrow freezes the padded messages for encoding and sampling.
pub struct PreparedSendTable<'a> {
    code: Code,
    field: RowField,
    rows: usize,
    answers: u32,
    messages: &'a [Fp],
    sampled: Cell<bool>,
}

impl<'a> PreparedSendTable<'a> {
    pub fn prepare(
        code: Code,
        field: RowField,
        rows: usize,
        answers: u32,
        messages: &'a mut [Fp],
    ) -> Result<Self, SendPadError> {
        fill_send_sample_pads(code, field, rows, answers, messages)?;
        Ok(Self {
            code,
            field,
            rows,
            answers,
            messages,
            sampled: Cell::new(false),
        })
    }

    /// Encode and commit these same messages with separately generated tails.
    pub fn row_batch<'b>(&'b self, tails: &'b [Fp]) -> RowBatch<'b> {
        RowBatch {
            code: self.code,
            field: self.field,
            rows: self.rows,
            messages: self.messages,
            tails,
        }
    }

    fn dimensions(&self) -> (Code, RowField, u64, u32) {
        (self.code, self.field, self.rows as u64, self.answers)
    }

    fn value(&self, row: usize, column: usize) -> Ext3 {
        let degree = self.field.degree();
        let at = (row * self.code.ell as usize + column) * degree;
        match self.field {
            RowField::Base => Ext3([self.messages[at], Fp::ZERO, Fp::ZERO]),
            RowField::Cubic => Ext3(self.messages[at..at + 3].try_into().unwrap()),
        }
    }
}

/// The prepared tables for one SEND message in the current transcript round.
pub struct SendMessage<'a> {
    pub oracle: OracleId,
    pub main: Option<&'a PreparedSendTable<'a>>,
    pub mask: Option<&'a PreparedSendTable<'a>>,
}

impl SendMessage<'_> {
    fn table(&self, part: Part) -> &PreparedSendTable<'_> {
        match part {
            Part::Main => self.main,
            Part::Mask => self.mask,
        }
        .expect("validated SEND table")
    }
}

/// Compute the CPU answers for a SEND round and admit the same claims in the
/// live session. The caller binds each oracle to a commitment of its prepared
/// tables and supplies the seeds from the transcript after that commitment.
/// Answers are returned in oracle order, then answer-number order.
pub fn answer_send(
    session: &mut PscSession,
    messages: &[SendMessage<'_>],
    seeds: &[SampleSeed],
) -> Result<Vec<Ext3>, &'static str> {
    let statement = session.statement();
    let ids: Vec<_> = messages.iter().map(|message| message.oracle).collect();
    if ids.windows(2).any(|pair| pair[0] >= pair[1]) {
        return Err("CPU SEND: invalid oracle order");
    }

    let mut shapes = Vec::with_capacity(messages.len());
    let mut pads = BTreeSet::new();
    for message in messages {
        let oracle = statement.checked_oracle(message.oracle)?;
        if oracle.sampled {
            return Err("CPU SEND: oracle already sampled");
        }
        let shape = oracle.shape;
        let main_field = if shape.main_deg == 1 {
            RowField::Base
        } else {
            RowField::Cubic
        };
        let main = if shape.main_rows == 0 {
            None
        } else {
            let code =
                statement.codes().base[shape.code.ok_or("CPU SEND: missing main code")? as usize];
            let answers = if shape.mask_rows == 0 {
                shape.answers
            } else {
                0
            };
            Some((code, main_field, shape.main_rows, answers))
        };
        let mask = if shape.mask_rows == 0 {
            None
        } else {
            let code = statement.codes().mask
                [shape.mask_code.ok_or("CPU SEND: missing mask code")? as usize];
            Some((code, RowField::Cubic, shape.mask_rows, shape.answers))
        };
        if message.main.map(PreparedSendTable::dimensions) != main
            || message.mask.map(PreparedSendTable::dimensions) != mask
        {
            return Err("CPU SEND: prepared tables differ from the oracle shape");
        }
        if shape.answers != 0 {
            let table = message.table(if mask.is_some() {
                Part::Mask
            } else {
                Part::Main
            });
            if table.sampled.get() || !pads.insert(std::ptr::from_ref(table)) {
                return Err("CPU SEND: a prepared pad can be sampled only once");
            }
        }
        shapes.push(shape);
    }
    let (bits, count) = send::seed_shape(statement.codes(), &shapes);
    if count == 0 || seeds.len() != count as usize {
        return Err("CPU SEND: invalid seed count");
    }
    if seeds
        .iter()
        .any(|seed| seed.z.len() != bits as usize || seed.beta == Ext3::ZERO)
    {
        return Err("CPU SEND: invalid seed");
    }

    let mut answers = Vec::new();
    for (message, shape) in messages.iter().zip(shapes) {
        for (i, seed) in seeds.iter().take(shape.answers as usize).enumerate() {
            let row = send::form(statement, message.oracle, seed, i as u32)?;
            let mut value = Ext3::ZERO;
            for term in &row.terms {
                let table = message.table(term.part);
                let bits = statement.row_bits(message.oracle, term.part);
                for r in 0..table.rows {
                    for c in 0..table.code.ell as usize {
                        let index = r as u64 + ((c as u64) << bits);
                        value += term.v.at(index) * table.value(r, c);
                    }
                }
            }
            for unit in &row.units {
                let bits = statement.row_bits(message.oracle, unit.part);
                let r = unit.index & ((1_u64 << bits) - 1);
                let c = unit.index >> bits;
                value += unit.coeff * message.table(unit.part).value(r as usize, c as usize);
            }
            answers.push(value);
        }
    }
    session.admit_send(&ids, seeds, &answers)?;
    for message in messages {
        for table in [message.main, message.mask].into_iter().flatten() {
            if table.answers != 0 {
                table.sampled.set(true);
            }
        }
    }
    Ok(answers)
}

#[cfg(test)]
mod tests {
    use super::*;

    const CODE: Code = Code {
        log_n: 4,
        ell: 8,
        r: 2,
    };

    fn field(word: u64) -> Fp {
        Fp::from_canonical(word).unwrap()
    }

    #[test]
    fn answers_and_session_admission_match_pinned_cpp() {
        use flashprove_iop::{code::Codes, relation::Statement, shapes::OracleShape};

        let mask_code = Code {
            log_n: 3,
            ell: 4,
            r: 2,
        };
        let cases = [
            (RowField::Base, 3, 0, 2),
            (RowField::Cubic, 3, 0, 1),
            (RowField::Base, 0, 3, 1),
            (RowField::Base, 3, 2, 2),
        ];
        let mut session = PscSession::new(Statement::new(Codes {
            base: vec![CODE],
            mask: vec![mask_code],
        }));
        let make_table = |code: Code, field_kind: RowField, rows, answers, first| {
            let n = rows * code.ell as usize * field_kind.degree();
            let mut words: Vec<_> = (first..first + n as u64).map(field).collect();
            words[n - 3 * answers as usize..].fill(Fp::ZERO);
            fill_send_sample_pads_from(code, field_kind, rows, answers, &mut words, |count| {
                Ok((100..100 + count as u64).map(field).collect())
            })
            .unwrap();
            words
        };
        let words: Vec<_> = cases
            .iter()
            .map(|&(field, main, mask, answers)| {
                (
                    (main > 0).then(|| {
                        make_table(CODE, field, main, if mask == 0 { answers } else { 0 }, 20)
                    }),
                    (mask > 0).then(|| make_table(mask_code, RowField::Cubic, mask, answers, 60)),
                )
            })
            .collect();
        let tables: Vec<_> = cases
            .iter()
            .zip(&words)
            .map(|(&(field, main, mask, answers), (m, z))| {
                let main = m.as_ref().map(|messages| PreparedSendTable {
                    code: CODE,
                    field,
                    rows: main,
                    answers: if mask == 0 { answers } else { 0 },
                    messages,
                    sampled: Cell::new(false),
                });
                let mask = z.as_ref().map(|messages| PreparedSendTable {
                    code: mask_code,
                    field: RowField::Cubic,
                    rows: mask,
                    answers,
                    messages,
                    sampled: Cell::new(false),
                });
                (main, mask)
            })
            .collect();
        let mut shapes = Vec::new();
        let messages: Vec<_> = cases
            .iter()
            .zip(&tables)
            .map(|(&(field, main, mask, answers), (m, z))| {
                let shape = OracleShape {
                    code: (main > 0).then_some(0),
                    main_rows: main as u64,
                    main_deg: field.degree() as u64,
                    mask_rows: mask as u64,
                    mask_code: (mask > 0).then_some(0),
                    answers,
                };
                shapes.push(shape);
                SendMessage {
                    oracle: session.sent(shape).unwrap(),
                    main: m.as_ref(),
                    mask: z.as_ref(),
                }
            })
            .collect();
        let seeds: Vec<_> = (0..2)
            .map(|i| SampleSeed {
                z: (0..6)
                    .map(|j| Ext3([field(2 + i + j), field(3 + j), field(7 + i)]))
                    .collect(),
                beta: Ext3([field(11 + i), field(2), field(3)]),
            })
            .collect();
        assert!(answer_send(&mut session, &messages, &seeds[..1]).is_err());
        assert!(messages
            .iter()
            .all(|m| !session.statement().oracle(m.oracle).sampled));

        let expected: Vec<_> = include_str!("../tests/fixtures/mig02-cpp-send-answers.txt")
            .lines()
            .map(|line| {
                let words: Vec<_> = line
                    .split_whitespace()
                    .map(|word| field(word.parse().unwrap()))
                    .collect();
                Ext3(words.try_into().unwrap())
            })
            .collect();
        let answers = answer_send(&mut session, &messages, &seeds).unwrap();
        assert_eq!(answers, expected);
        let admitted: Vec<_> = messages
            .iter()
            .flat_map(|message| {
                session
                    .statement()
                    .oracle(message.oracle)
                    .sample_rows
                    .iter()
                    .map(|row| row.target)
            })
            .collect();
        assert_eq!(admitted, expected);

        let mut other = PscSession::new(Statement::new(session.statement().codes().clone()));
        for shape in shapes {
            other.sent(shape).unwrap();
        }
        assert!(answer_send(&mut other, &messages, &seeds).is_err());
    }

    #[test]
    fn pad_placement_matches_pinned_cpp() {
        let source = include_str!("../tests/fixtures/mig02-cpp-send-pads.txt");
        for (line, degree) in source
            .lines()
            .zip([RowField::Base, RowField::Cubic, RowField::Cubic])
        {
            let expected: Vec<_> = line
                .split_whitespace()
                .map(|word| field(word.parse().unwrap()))
                .collect();
            let mut table = vec![field(42); 3 * 8 * degree.degree()];
            let start = table.len() - 6;
            table[start..].fill(Fp::ZERO);
            fill_send_sample_pads_from(CODE, degree, 3, 2, &mut table, |n| {
                Ok((100..100 + n as u64).map(field).collect())
            })
            .unwrap();
            assert_eq!(table, expected);
        }
        assert_eq!(source.lines().count(), 3);
    }

    #[test]
    fn errors_and_unsampled_tables_leave_the_input_unchanged() {
        let mut table = vec![Fp::ZERO; 24];
        let original = table.clone();
        let error = fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut table, |_| {
            Err(FieldCoinError::Entropy(getrandom::Error::UNSUPPORTED))
        });
        assert!(matches!(
            error,
            Err(SendPadError::Coins(FieldCoinError::Entropy(_)))
        ));
        assert_eq!(table, original);

        table[23] = field(1);
        let original = table.clone();
        let no_draw = |_| panic!("invalid or unsampled table reached coin source");
        assert!(matches!(
            fill_send_sample_pads_from(CODE, RowField::Base, 3, 2, &mut table, no_draw),
            Err(SendPadError::Occupied)
        ));
        assert!(matches!(
            fill_send_sample_pads_from(CODE, RowField::Base, 3, 3, &mut table, no_draw),
            Err(SendPadError::TableLength)
        ));
        fill_send_sample_pads_from(CODE, RowField::Base, 3, 0, &mut table, no_draw).unwrap();
        assert_eq!(table, original);
    }
}
