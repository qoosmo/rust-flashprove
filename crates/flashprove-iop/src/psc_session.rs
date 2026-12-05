//! PSC allocation and row admission over the native Statement.
//! Keeps one non-cloneable allocator per session.

use crate::mask::MaskBook;
use crate::psc_relations::MaskId;
use crate::relation::{GroupId, OracleId, Part, Row, RunInput, Statement};

pub struct PscSession {
    statement: Statement,
    masks: MaskBook,
}

impl PscSession {
    pub fn new(statement: Statement) -> Self {
        Self {
            statement,
            masks: MaskBook::default(),
        }
    }

    /// Register the shape of an oracle message.
    /// The caller must bind it to its authenticated root.
    pub fn sent(&mut self, shape: crate::shapes::OracleShape) -> Result<OracleId, &'static str> {
        self.statement.sent(shape)
    }

    pub fn new_group(
        &mut self,
        name: impl Into<String>,
        code: u32,
        mask_code: u32,
    ) -> Result<GroupId, &'static str> {
        self.statement.new_group(name, code, mask_code)
    }

    /// The caller must derive these sample rows and pads
    /// using the authenticated SEND transcript.
    pub fn sampled(
        &mut self,
        oracle: OracleId,
        rows: Vec<Row>,
        pads: Vec<(Part, u64)>,
    ) -> Result<(), &'static str> {
        self.statement.checked_oracle(oracle)?;
        self.statement.sampled(oracle, rows, pads)
    }

    pub fn join(
        &mut self,
        group: GroupId,
        oracle: OracleId,
        kept: bool,
    ) -> Result<(), &'static str> {
        self.statement.join(group, oracle, kept)
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// Admit the unused prefix of a sampled oracle's
    /// mask table. No sample pads may be allocated.
    ///
    /// Oracle IDs must come from the owned Statement.
    pub fn admit_masks(&mut self, oracle: OracleId) -> Result<u32, &'static str> {
        let o = self.statement.checked_oracle(oracle)?;

        if !o.sampled {
            return Err("PSC SESSION: oracle not sampled");
        }

        if o.groups.iter().any(|&g| self.statement.group(g).in_run) {
            return Err("PSC SESSION: oracle already tested");
        }

        let rows =
            u32::try_from(o.shape.mask_rows).map_err(|_| "PSC SESSION: too many mask rows")?;

        if rows == 0 {
            return Err("PSC SESSION: no mask table");
        }

        let h = self.statement.row_bits(oracle, Part::Mask);

        let bits = self.statement.table_bits(oracle, Part::Mask);

        if h >= 32 || bits > 32 {
            return Err("PSC SESSION: mask index overflow");
        }

        let stride = 1_u64 << h;
        let limit = 1_u64 << bits;

        let mut end = limit;

        for &(part, index) in &o.pad {
            if part == Part::Mask {
                if index >= limit || index % stride >= u64::from(rows) {
                    return Err("PSC SESSION: invalid sample pad");
                }

                end = end.min(index);
            }
        }

        // Count real entries before the first pad.
        let count = (end / stride) * u64::from(rows) + (end % stride).min(u64::from(rows));

        let count = u32::try_from(count).map_err(|_| "PSC SESSION: mask capacity overflow")?;

        self.masks.admit_sampled(oracle, 0, count, rows, h)?;

        Ok(count)
    }

    pub fn take_masks(
        &mut self,
        oracle: OracleId,
        count: usize,
    ) -> Result<Vec<MaskId>, &'static str> {
        let o = self.statement.checked_oracle(oracle)?;

        if !o.sampled {
            return Err("PSC SESSION: oracle not sampled");
        }

        if o.groups.iter().any(|&g| self.statement.group(g).in_run) {
            return Err("PSC SESSION: oracle already tested");
        }

        self.masks.take(oracle, count)
    }

    pub fn left(&self, oracle: OracleId) -> Result<u32, &'static str> {
        self.masks.left(oracle)
    }

    pub fn add_row(&mut self, group: GroupId, row: Row) -> Result<(), &'static str> {
        self.statement.add_row(group, row)
    }

    pub fn begin_run(&mut self, group: GroupId) -> Result<RunInput, &'static str> {
        let members = self.statement.checked_group(group)?.members.clone();

        // begin_run validates and freezes the group.
        let run = self.statement.begin_run(group)?;

        // Close only ledgers that were actually admitted.
        for oracle in members {
            if self.masks.left(oracle).is_ok() {
                self.masks.close_group(&[oracle])?;
            }
        }

        Ok(run)
    }

    pub fn require_all_tested(&self) -> Result<(), &'static str> {
        self.statement.require_all_tested()
    }
}
