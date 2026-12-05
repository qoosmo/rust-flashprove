//! Native PSC message reader over the reconstructed H821 transcript.
//! Diagnostic adapter: shapes and summands must come from the caller.
//! No algebraic acceptance verdict is produced by the inventory.

use crate::ChainWalk;
use flashprove_field::Ext3 as E;
use flashprove_iop::{claims::elements, psc::Channel};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum State {
    Start,
    Epsilon,
    Ready,
    Challenge,
    Finished,
}

pub struct PscChannel<'a> {
    proof: &'a [u8],
    chain: &'a ChainWalk,
    at: usize,
    state: State,
}

impl<'a> PscChannel<'a> {
    pub fn new(proof: &'a [u8], chain: &'a ChainWalk, start: usize) -> Result<Self, &'static str> {
        if chain.rounds.get(start).map(|r| r.name.as_str()) != Some("PSC epsilon") {
            return Err("PSC: expected epsilon round");
        }
        Ok(Self {
            proof,
            chain,
            at: start,
            state: State::Start,
        })
    }

    pub fn next_index(&self) -> usize {
        self.at
    }

    fn name(&self) -> Result<&str, &'static str> {
        self.chain
            .rounds
            .get(self.at)
            .map(|r| r.name.as_str())
            .ok_or("PSC: missing round")
    }

    fn message(&self) -> Result<Vec<E>, &'static str> {
        let r = self.chain.rounds.get(self.at).ok_or("PSC: missing round")?;
        let end = r
            .message_offset
            .checked_add(r.message_bytes)
            .ok_or("PSC: message overflow")?;
        let bytes = self
            .proof
            .get(r.message_offset..end)
            .ok_or("PSC: message outside proof")?;
        elements(bytes).inspect_err(|err| {
            eprintln!(
                "PSC_MESSAGE_ERROR round={} name={} offset={} bytes={} error={}",
                r.round, r.name, r.message_offset, r.message_bytes, err
            );
        })
    }

    fn draw(&self, nonzero: bool) -> Result<E, &'static str> {
        let r = self
            .chain
            .rounds
            .get(self.at)
            .ok_or("PSC: missing draw round")?;
        let mut d = self.chain.draw(r.round).ok_or("PSC: missing native draw")?;
        if nonzero {
            d.extension_nonzero()
        } else {
            d.extension()
        }
        .map_err(|_| "PSC: transcript draw failed")
    }
}

impl Channel for PscChannel<'_> {
    fn hiding_sum(&mut self) -> Result<E, &'static str> {
        if self.state != State::Start || self.name()? != "PSC epsilon" {
            return Err("PSC: hiding sum out of order");
        }
        let r = self
            .chain
            .rounds
            .get(self.at)
            .ok_or("PSC: missing epsilon round")?;

        if r.message_bytes < 24 {
            return Err("PSC: truncated hiding sum");
        }

        let end = r
            .message_offset
            .checked_add(r.message_bytes)
            .ok_or("PSC: epsilon message overflow")?;

        let tail = self
            .proof
            .get(end - 24..end)
            .ok_or("PSC: hiding sum outside proof")?;

        let mu = E::from_le_bytes(tail).map_err(|_| "PSC: noncanonical hiding sum")?;

        self.state = State::Epsilon;
        Ok(mu)
    }

    fn epsilon(&mut self) -> Result<E, &'static str> {
        if self.state != State::Epsilon {
            return Err("PSC: epsilon out of order");
        }
        let e = self.draw(false)?;
        self.at += 1;
        self.state = State::Ready;
        Ok(e)
    }

    fn coefficients(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
        if self.state != State::Ready || !matches!(self.name()?, "PSC round" | "PSC Y") {
            return Err("PSC: coefficients out of order");
        }
        let m = self.message()?;
        if m.len() != count {
            return Err("PSC: coefficient count mismatch");
        }
        self.state = State::Challenge;
        Ok(m)
    }

    fn challenge(&mut self, is_y: bool) -> Result<E, &'static str> {
        let expected = if is_y { "PSC Y" } else { "PSC round" };
        if self.state != State::Challenge || self.name()? != expected {
            return Err("PSC: challenge out of order");
        }
        let g = self.draw(is_y)?;
        self.at += 1;
        self.state = State::Ready;
        Ok(g)
    }

    fn end_values(&mut self, count: usize) -> Result<Vec<E>, &'static str> {
        if self.state != State::Ready || self.name()? != "PSC values" {
            return Err("PSC: end values out of order");
        }
        let m = self.message()?;
        if m.len() != count {
            return Err("PSC: end value count mismatch");
        }
        self.at += 1;
        self.state = State::Finished;
        Ok(m)
    }
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Inventory {
    pub instances: usize,
    pub x_rounds: usize,
    pub y_rounds: usize,
    pub values_rounds: usize,
    pub transmitted_elements: usize,
}

/// Inspect the native transcript's PSC messages and draws.
/// Counts inferred here are diagnostics, not independently derived shapes.
pub fn inventory(proof: &[u8], chain: &ChainWalk) -> Result<Inventory, &'static str> {
    let mut result = Inventory::default();
    let mut at = 0;

    while at < chain.rounds.len() {
        let name = chain.rounds[at].name.as_str();

        if name != "PSC epsilon" {
            if matches!(name, "PSC round" | "PSC Y" | "PSC values") {
                return Err("PSC: orphan round");
            }
            at += 1;
            continue;
        }

        let mut ch = PscChannel::new(proof, chain, at)?;
        let r = &chain.rounds[at];
        if r.message_bytes != 24 {
            println!(
                "PSC_EPSILON_PREFIX round={} offset={} bytes={} prefix_bytes={}",
                r.round,
                r.message_offset,
                r.message_bytes,
                r.message_bytes.saturating_sub(24)
            );
        }
        ch.hiding_sum()?;
        ch.epsilon()?;
        result.instances += 1;
        result.transmitted_elements += 1;

        let mut xs = 0;
        while ch.name().ok() == Some("PSC round") {
            let count = ch.message()?.len();
            if count == 0 {
                return Err("PSC: empty coefficient message");
            }
            ch.coefficients(count)?;
            ch.challenge(false)?;
            xs += 1;
            result.x_rounds += 1;
            result.transmitted_elements += count;
        }

        if ch.name().ok() == Some("PSC Y") {
            let count = ch.message()?.len();
            if count == 0 {
                return Err("PSC: empty Y message");
            }
            ch.coefficients(count)?;
            if ch.challenge(true)? == E::ZERO {
                return Err("PSC: zero Y challenge");
            }
            result.y_rounds += 1;
            result.transmitted_elements += count;

            if ch.name()? != "PSC values" {
                return Err("PSC: missing end values");
            }
            let count = ch.message()?.len();
            if count == 0 {
                return Err("PSC: empty end values");
            }
            ch.end_values(count)?;
            result.values_rounds += 1;
            result.transmitted_elements += count;
        } else if xs == 0 {
            return Err("PSC: no variables");
        }

        at = ch.next_index();
    }
    Ok(result)
}
