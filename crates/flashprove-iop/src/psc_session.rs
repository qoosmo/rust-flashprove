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

    /// Admit SEND equations using transcript-derived seeds
    /// and answers. The caller supplies authenticated draws.
    ///
    /// Work on a candidate statement so malformed SEND
    /// input cannot leave a partially sampled statement.
    pub fn admit_send(
        &mut self,
        ids: &[OracleId],
        seeds: &[crate::send::SampleSeed],
        answers: &[flashprove_field::Ext3],
    ) -> Result<(), &'static str> {
        let mut shapes = Vec::new();

        if ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err("PSC SEND: invalid oracle order");
        }

        for &o in ids {
            let oracle = self.statement.checked_oracle(o)?;

            if oracle.sampled {
                return Err("PSC SEND: already sampled");
            }

            shapes.push(oracle.shape);
        }

        let (bits, count) = crate::send::seed_shape(self.statement.codes(), &shapes);

        if count == 0 {
            return Err("PSC SEND: no sampled oracle");
        }

        if seeds.len() != count as usize {
            return Err("PSC SEND: seed count mismatch");
        }

        for seed in seeds {
            if seed.z.len() != bits as usize || seed.beta == flashprove_field::Ext3::ZERO {
                return Err("PSC SEND: invalid seed");
            }
        }

        let expected = shapes
            .iter()
            .try_fold(0_usize, |n, s| n.checked_add(s.answers as usize))
            .ok_or("PSC SEND: answer count overflow")?;

        if answers.len() != expected {
            return Err("PSC SEND: answer count mismatch");
        }

        let mut candidate = self.statement.clone();

        crate::send::admit_all(&mut candidate, ids, seeds, answers)?;

        self.statement = candidate;

        Ok(())
    }

    /// Admit fresh masks only when the sample pads agree
    /// exactly with the existing SEND implementation.
    pub fn admit_send_masks(&mut self, oracle: OracleId) -> Result<u32, &'static str> {
        let o = self.statement.checked_oracle(oracle)?;

        if !o.sampled || o.shape.answers == 0 {
            return Err("PSC SEND: missing sample");
        }

        if o.shape.mask_rows == 0 {
            return Err("PSC SEND: no mask table");
        }

        if o.sample_rows.len() != o.shape.answers as usize {
            return Err("PSC SEND: missing sample equations");
        }

        let expected: Vec<_> = crate::send::pad(self.statement.codes(), &o.shape)?
            .into_iter()
            .map(|p| (p.part, p.index))
            .collect();

        if o.pad != expected {
            return Err("PSC SEND: pad mismatch");
        }

        let code = o.shape.mask_code.ok_or("PSC SEND: missing mask code")?;

        let ell = self
            .statement
            .codes()
            .mask
            .get(code as usize)
            .ok_or("PSC SEND: invalid mask code")?
            .ell;

        let rows = o.shape.mask_rows;
        let answers = o.shape.answers;

        if ell < u64::from(answers) {
            return Err("PSC SEND: insufficient mask columns");
        }

        rows.checked_mul(ell).ok_or("PSC SEND: capacity overflow")?;

        let count = crate::send::free_mask_entries(rows, ell, answers);

        let count = u32::try_from(count).map_err(|_| "PSC SEND: capacity overflow")?;

        if o.groups.iter().any(|&g| self.statement.group(g).in_run) {
            return Err("PSC SEND: oracle already tested");
        }

        let rows = u32::try_from(rows).map_err(|_| "PSC SEND: row count overflow")?;

        let h = self.statement.row_bits(oracle, Part::Mask);

        let bits = self.statement.table_bits(oracle, Part::Mask);

        if h >= 32 || bits > 32 {
            return Err("PSC SEND: index overflow");
        }

        self.masks.admit_sampled(oracle, 0, count, rows, h)?;

        Ok(count)
    }

    /// Register a SEND batch through the session's
    /// owned Statement and the chain's existing TreeBook.
    ///
    /// Failure leaves both objects unchanged.
    pub fn enter_send(
        &mut self,
        book: &mut crate::book::TreeBook,
        notices: &[crate::book::OracleNotice],
    ) -> Result<Vec<OracleId>, &'static str> {
        if notices.is_empty() {
            return Err("PSC SEND: empty batch");
        }

        let mut candidate = self.statement.clone();
        let mut next_book = book.clone();

        let ids = next_book.enter(&mut candidate, notices)?;

        self.statement = candidate;
        *book = next_book;

        Ok(ids)
    }


    /// Import already authenticated sample claims.
    /// No new mask capacity is admitted here.
    pub fn sampled_elsewhere(
        &mut self,
        mine: u32,
        from: &crate::relation::Statement,
        theirs: u32,
    ) -> Result<(), &'static str> {
        self.statement.sampled_elsewhere(
            mine,
            from,
            theirs,
        )
    }

    pub fn statement(&self) -> &Statement {
        &self.statement
    }

    /// Stage a public-statement operation without borrowing or replacing
    /// the session's private mask allocator. Operations that consume masks
    /// must use the dedicated session methods.
    pub fn edit_statement<T, E>(
        &mut self,
        edit: impl FnOnce(&mut Statement) -> Result<T, E>,
    ) -> Result<T, E> {
        let mut candidate = self.statement.clone();
        let result = edit(&mut candidate)?;
        self.statement = candidate;
        Ok(result)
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

    /// Construct and admit one request equation.
    ///
    /// All fallible row checks precede mask consumption.
    /// The caller still supplies authenticated frame
    /// bindings and sub-verifier-derived coefficients.
    pub fn admit_equation(
        &mut self,
        request: &crate::req::ReqShape,
        layout: &crate::req_layout::ReqLayout,
        bindings: &crate::req_equation::OracleBindings,
        current: usize,
        group: GroupId,
        equation: &crate::req_equation::ReqEquation,
    ) -> Result<(), &'static str> {
        let prepared = crate::req_equation::prepare(
            request,
            layout,
            &self.statement,
            bindings,
            current,
            group,
            equation,
        )?;

        let mut candidate = self.statement.clone();

        candidate.add_row(group, prepared.row)?;

        if let Some(oracle) = prepared.mask_oracle {
            let o = self.statement.checked_oracle(oracle)?;

            if !o.sampled || o.groups.iter().any(|&g| self.statement.group(g).in_run) {
                return Err("REQ ROW: mask unavailable");
            }

            self.masks.take_prefix(oracle, prepared.mask_count)?;
        }

        self.statement = candidate;

        Ok(())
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


    /// One-time consumption of a FOLD or BASE rider.
    pub fn spend_as_mask(
        &mut self,
        oracle: OracleId,
    ) -> Result<(), &'static str> {
        self.statement.spend_as_mask(oracle)
    }

    pub fn require_all_tested(&self) -> Result<(), &'static str> {
        self.statement.require_all_tested()
    }
}
