//! H821 challenge sampling from an already reconstructed transcript word stream.
//! Port of blocks/chain/chain.h and blocks/base.h at upstream 9e2bdd8.
//! This module does not reconstruct or authenticate hash calls.
use crate::{Ext3, Fp};

pub const DRAW_TRIES: usize = 6;
pub const NONZERO_TRIES: usize = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DrawError {
    Exhausted,
    InvalidPositionWidth,
    InvalidWorkBits,
    UnexpectedNonce,
    WorkRejected,
}

/// The word source is fallible: a truncated diagnostic stream is not a zero draw.
pub fn draw_f(next: &mut impl FnMut() -> Result<u64, DrawError>) -> Result<Fp, DrawError> {
    for _ in 0..DRAW_TRIES {
        if let Ok(x) = Fp::from_canonical(next()?) {
            return Ok(x);
        }
    }
    Ok(Fp::ZERO)
}

pub fn draw_e(next: &mut impl FnMut() -> Result<u64, DrawError>) -> Result<Ext3, DrawError> {
    Ok(Ext3([draw_f(next)?, draw_f(next)?, draw_f(next)?]))
}

pub fn draw_e_nonzero(
    next: &mut impl FnMut() -> Result<u64, DrawError>,
) -> Result<Ext3, DrawError> {
    for _ in 0..NONZERO_TRIES {
        let x = draw_e(next)?;
        if x != Ext3::ZERO {
            return Ok(x);
        }
    }
    Ok(Ext3::ONE)
}

pub fn draw_position(
    next: &mut impl FnMut() -> Result<u64, DrawError>,
    log_n: u32,
) -> Result<u64, DrawError> {
    if log_n >= 64 {
        return Err(DrawError::InvalidPositionWidth);
    }
    Ok(next()? & ((1_u64 << log_n) - 1))
}

/// Interpret call zero only. Later hash calls must be reconstructed independently.
/// Each four-word half is a 32-byte block, in little-endian word order.
#[derive(Debug, PartialEq, Eq)]
pub struct FirstAnswer {
    pub rho: [u64; 4],
    pub initial_draw_words: Vec<u64>,
}

pub fn first_answer(
    call: [u64; 8],
    nonce: u64,
    work_bits: u32,
) -> Result<FirstAnswer, DrawError> {
    if work_bits > 64 {
        return Err(DrawError::InvalidWorkBits);
    }
    if work_bits == 0 {
        if nonce != 0 {
            return Err(DrawError::UnexpectedNonce);
        }
        Ok(FirstAnswer {
            rho: [call[0], call[1], call[2], call[3]],
            initial_draw_words: call[4..].to_vec(),
        })
    } else {
        if call[0].trailing_zeros() < work_bits {
            return Err(DrawError::WorkRejected);
        }
        Ok(FirstAnswer {
            rho: [call[4], call[5], call[6], call[7]],
            initial_draw_words: Vec::new(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MODULUS;

    fn source(words: &[u64]) -> impl FnMut() -> Result<u64, DrawError> + '_ {
        let mut iter = words.iter().copied();
        move || iter.next().ok_or(DrawError::Exhausted)
    }

    #[test]
    fn rejection_not_reduction() {
        let mut next = source(&[MODULUS, u64::MAX, 17, 18]);
        assert_eq!(draw_f(&mut next).unwrap().value(), 17);
        assert_eq!(next(), Ok(18));
    }

    #[test]
    fn six_rejections_fall_back_to_zero() {
        let mut words = vec![MODULUS; 6];
        words.push(19);
        let mut next = source(&words);
        assert_eq!(draw_f(&mut next), Ok(Fp::ZERO));
        assert_eq!(next(), Ok(19));
    }

    #[test]
    fn extension_consumes_in_order() {
        let mut next = source(&[1, MODULUS, 2, 3, 4]);
        let x = draw_e(&mut next).unwrap();
        assert_eq!(x.0.map(Fp::value), [1, 2, 3]);
        assert_eq!(next(), Ok(4));
    }

    #[test]
    fn nonzero_fallback_and_retry() {
        let mut next = source(&[0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(draw_e_nonzero(&mut next), Ok(Ext3::ONE));
        assert_eq!(next(), Ok(5));
        let mut next = source(&[0, 0, 0, 1, 2, 3]);
        assert_eq!(draw_e_nonzero(&mut next).unwrap().0.map(Fp::value), [1, 2, 3]);
    }

    #[test]
    fn exhaustion_is_error() {
        assert_eq!(draw_f(&mut source(&[MODULUS])), Err(DrawError::Exhausted));
        assert_eq!(draw_e(&mut source(&[1, 2])), Err(DrawError::Exhausted));
    }

    #[test]
    fn position_width_and_consumption() {
        let mut next = source(&[u64::MAX, 7, 9]);
        assert_eq!(draw_position(&mut next, 64), Err(DrawError::InvalidPositionWidth));
        assert_eq!(draw_position(&mut next, 63), Ok((1_u64 << 63) - 1));
        assert_eq!(draw_position(&mut next, 0), Ok(0));
        assert_eq!(next(), Ok(9));
    }

    #[test]
    fn call_zero_layout_and_work() {
        let call = [0, 1, 2, 3, 4, 5, 6, 7];
        let plain = first_answer(call, 0, 0).unwrap();
        assert_eq!(plain.rho, [0, 1, 2, 3]);
        assert_eq!(plain.initial_draw_words, vec![4, 5, 6, 7]);
        let work = first_answer(call, 23, 64).unwrap();
        assert_eq!(work.rho, [4, 5, 6, 7]);
        assert!(work.initial_draw_words.is_empty());
        assert_eq!(first_answer(call, 1, 0), Err(DrawError::UnexpectedNonce));
        assert_eq!(first_answer(call, 0, 65), Err(DrawError::InvalidWorkBits));
        let mut bad = call;
        bad[0] = 4;
        assert!(first_answer(bad, 0, 2).is_ok());
        assert_eq!(first_answer(bad, 0, 3), Err(DrawError::WorkRejected));
    }
}
