//! CPU Reed-Solomon row encoding in FlashProve wire position order.

use crate::code::{point, Code};
use flashprove_field::Fp;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EncodeError {
    InvalidCode,
    WrongMessageLength,
    WrongTailLength,
    WrongWordLength,
}

/// Encode a single Goldilocks row from its message and caller-provided tail.
///
/// Output position indexed by `x` is the polynomial evaluation at
/// `point(code.log_n, x)`, with the tail preceding the message in coefficient
/// order. The caller owns the exact-size output buffer.
pub fn encode_row(
    code: Code,
    message: &[Fp],
    tail: &[Fp],
    word: &mut [Fp],
) -> Result<(), EncodeError> {
    if !code.ok() {
        return Err(EncodeError::InvalidCode);
    }
    if message.len() as u64 != code.ell {
        return Err(EncodeError::WrongMessageLength);
    }
    if tail.len() as u64 != code.r {
        return Err(EncodeError::WrongTailLength);
    }
    if word.len() as u64 != code.n() {
        return Err(EncodeError::WrongWordLength);
    }

    let dim = message.len() + tail.len();
    let log_dim = code.log_dim();
    let block = 1_usize << log_dim;
    word[..tail.len()].copy_from_slice(tail);
    word[tail.len()..dim].copy_from_slice(message);
    word[dim..block].fill(Fp::ZERO);

    // Higher layers would multiply only zero coefficients, so their
    // butterflies simply copy this initial block to all positions.
    for written in (log_dim..code.log_n).map(|layer| 1_usize << layer) {
        word.copy_within(..written, written);
    }
    for layer in (0..log_dim).rev() {
        let stride = 1_usize << layer;
        for (block_index, pair) in word.chunks_exact_mut(2 * stride).enumerate() {
            let x = (block_index * 2 * stride) as u64;
            let twist = point(code.log_n, x).pow(1_u64 << layer);
            let (left, right) = pair.split_at_mut(stride);
            for (a, b) in left.iter_mut().zip(right) {
                let u = *a;
                let v = *b * twist;
                *a = u + v;
                *b = u - v;
            }
        }
    }
    Ok(())
}
