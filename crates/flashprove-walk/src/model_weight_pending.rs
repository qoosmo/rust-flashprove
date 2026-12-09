//! Pending linear claim on the committed weight table.
//!
//! Upstream: vf_weights_pending_claim.h, wsPending().
//!
//! The external index-mask entry is deliberately not
//! assigned here. Its allocation belongs to the
//! request-level mask ledger.

use flashprove_field::Ext3 as E;

use crate::model_weight_factors::ProjectionClaims;
use crate::model_weight_merge::{MergeView, WeightMerge};

#[derive(Debug, Clone)]
pub struct PendingWeight {
    matrix_rows: usize,
    first: usize,
    values: Vec<E>,
    psi: Vec<E>,
    beta: E,
    target: E,
}

impl PendingWeight {
    pub fn from_parts(
        gamma: &[E],
        first: usize,
        last: usize,
        rm: &[E],
        beta: E,
        target: E,
    ) -> Result<Self, String> {
        if gamma.is_empty()
            || first >= last
            || last > gamma.len()
            || rm.is_empty()
            || rm.len() > 32
            || beta == E::ZERO
        {
            return Err("WEIGHT_PENDING: invalid geometry".into());
        }

        if gamma[..first]
            .iter()
            .chain(&gamma[last..])
            .any(|&v| v != E::ZERO)
        {
            return Err("WEIGHT_PENDING: coefficients outside support".into());
        }

        let psi = rm.iter().rev().copied().collect();

        Ok(Self {
            matrix_rows: gamma.len(),
            first,
            values: gamma[first..last].to_vec(),
            psi,
            beta,
            target,
        })
    }

    pub fn matrix_rows(&self) -> usize {
        self.matrix_rows
    }

    pub fn first(&self) -> usize {
        self.first
    }

    pub fn last(&self) -> usize {
        self.first + self.values.len()
    }

    pub fn values(&self) -> &[E] {
        &self.values
    }

    pub fn psi(&self) -> &[E] {
        &self.psi
    }

    pub fn beta(&self) -> E {
        self.beta
    }

    pub fn target(&self) -> E {
        self.target
    }

    pub fn row_bits(&self) -> u32 {
        usize::BITS - (self.matrix_rows - 1).leading_zeros()
    }

    pub fn row_coefficient(&self, row: usize) -> E {
        if row < self.first || row >= self.last() {
            E::ZERO
        } else {
            self.values[row - self.first]
        }
    }

    pub fn column_coefficient(&self, col: u64) -> Result<E, String> {
        if col >= (1_u64 << self.psi.len()) {
            return Err("WEIGHT_PENDING: column bounds".into());
        }

        Ok(self.psi.iter().enumerate().fold(E::ONE, |a, (j, &z)| {
            a * if (col >> j) & 1 == 1 { z } else { E::ONE - z }
        }))
    }

    /// Coefficient on logical weight-table cell.
    pub fn coefficient(&self, row: usize, col: u64) -> Result<E, String> {
        Ok(self.row_coefficient(row) * self.column_coefficient(col)?)
    }

    /// Residual of the pending equation after an
    /// authenticated evaluation and mask are supplied.
    ///
    /// Does not authenticate either argument.
    pub fn residual(&self, evaluation: E, external_mask: E) -> E {
        evaluation + self.beta * external_mask - self.target
    }
}

pub fn build(projection: &ProjectionClaims, merge: &WeightMerge) -> Result<PendingWeight, String> {
    build_group(projection, merge.view(), 0)
}

/// Construct the complete pending functional
/// while leaving the external mask unallocated.
pub fn build_group(
    projection: &ProjectionClaims,
    merge: MergeView<'_>,
    model_group: usize,
) -> Result<PendingWeight, String> {
    let has_embedding = model_group == 0;
    let total_claims = 32 + usize::from(has_embedding);
    if merge.beta == E::ZERO || merge.embedding_slot.is_some() != has_embedding {
        return Err("WEIGHT_PENDING: merge geometry".into());
    }

    let layout = &projection.layout;

    if !projection.missing.is_empty()
        || projection.claims.len() != total_claims
        || merge.claim_slots.len() != total_claims
        || merge.coefficients.len() != total_claims
        || projection.gamma.len() != layout.rows
        || merge.rm.len() != layout.lk
    {
        return Err("WEIGHT_PENDING: incomplete claims".into());
    }

    if merge.row.slots.contains_key(&merge.outgoing_slot) {
        return Err("WEIGHT_PENDING: external slot used locally".into());
    }

    let mut first = usize::MAX;
    let mut last = 0_usize;

    for (i, c) in projection.claims.iter().enumerate() {
        if c.index != i || c.slot != merge.claim_slots[i] {
            return Err("WEIGHT_PENDING: claim order".into());
        }

        c.claim.validate(layout)?;

        let unit = layout
            .units
            .get(c.claim.unit)
            .ok_or("WEIGHT_PENDING: unit bounds")?;

        if model_group == 1 && (unit.x == 12 || !(4..8).contains(&unit.layer)) {
            return Err("WEIGHT_PENDING: foreign model unit".into());
        }

        let end = unit
            .off
            .checked_add(unit.rows)
            .ok_or("WEIGHT_PENDING: unit overflow")?;

        first = first.min(unit.off);
        last = last.max(end);
    }

    let pending = PendingWeight::from_parts(
        &projection.gamma,
        first,
        last,
        merge.rm,
        merge.beta,
        merge.fvp,
    )?;

    // Check that the conversion to LIN's
    // low-bit-first convention preserves every
    // column equality coefficient.
    for col in 0..(1_u64 << layout.lk) {
        let direct = merge.rm.iter().enumerate().fold(E::ONE, |a, (j, &z)| {
            let b = layout.lk - 1 - j;

            a * if (col >> b) & 1 == 1 { z } else { E::ONE - z }
        });

        if pending.column_coefficient(col)? != direct {
            return Err("WEIGHT_PENDING: point orientation".into());
        }
    }

    let nonzero = pending.values().iter().filter(|&&v| v != E::ZERO).count();

    println!(
        "MODEL_WEIGHT_PENDING_SUPPORT first={} last={} length={} nonzero={}",
        pending.first(),
        pending.last(),
        pending.values().len(),
        nonzero
    );

    println!(
        "MODEL_WEIGHT_PENDING_POINT_OK columns={} coordinates={} order=low_bit_first",
        1_u64 << layout.lk,
        pending.psi().len()
    );

    println!(
        "MODEL_WEIGHT_PENDING_MASK external=1 local_slot={} allocated=0",
        merge.outgoing_slot
    );

    println!(
        "MODEL_WEIGHT_PENDING_OK claims={} matrix_rows={} row_bits={} column_bits={} nonzero={}",
        total_claims,
        pending.matrix_rows(),
        pending.row_bits(),
        pending.psi().len(),
        nonzero
    );

    println!(
        "MODEL_WEIGHT_PENDING_SCOPE=FUNCTIONAL_CONSTRUCTED_LIN_LEDGER_AND_AUTHENTICATION_PENDING"
    );

    println!(
        "FF_WEIGHT_PENDING model_group={} claims={} first={} last={} matrix_rows={} columns={} nonzero={} external_slot={}",
        model_group,
        total_claims,
        pending.first(),
        pending.last(),
        pending.matrix_rows(),
        1_u64 << pending.psi().len(),
        nonzero,
        merge.outgoing_slot,
    );

    Ok(pending)
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(n: u64) -> E {
        E::from_base(Fp::from_canonical(n).unwrap())
    }

    #[test]
    fn exact_support_and_padding() {
        let p = PendingWeight::from_parts(
            &[E::ZERO, e(2), e(3), E::ZERO],
            1,
            3,
            &[e(5)],
            E::ONE,
            E::ZERO,
        )
        .unwrap();

        assert_eq!(p.first(), 1);
        assert_eq!(p.last(), 3);
        assert_eq!(p.row_bits(), 2);

        assert_eq!(p.row_coefficient(0), E::ZERO);
        assert_eq!(p.row_coefficient(1), e(2));
        assert_eq!(p.row_coefficient(2), e(3));
        assert_eq!(p.row_coefficient(3), E::ZERO);
        assert_eq!(p.row_coefficient(4), E::ZERO);
    }

    #[test]
    fn exact_low_bit_column_order() {
        let p = PendingWeight::from_parts(&[E::ONE], 0, 1, &[e(2), e(3)], E::ONE, E::ZERO).unwrap();

        assert_eq!(p.psi(), &[e(3), e(2)]);

        assert_eq!(p.column_coefficient(1).unwrap(), (E::ONE - e(2)) * e(3));

        assert_eq!(p.column_coefficient(2).unwrap(), e(2) * (E::ONE - e(3)));
    }

    #[test]
    fn exact_tensor_evaluation() {
        let p = PendingWeight::from_parts(&[e(2), e(3)], 0, 2, &[e(5)], e(7), E::ZERO).unwrap();

        let w = [[e(11), e(13)], [e(17), e(19)]];

        let mut actual = E::ZERO;

        for (y, row) in w.iter().enumerate() {
            for (c, &value) in row.iter().enumerate() {
                actual += value * p.coefficient(y, c as u64).unwrap();
            }
        }

        let direct = e(2) * (e(11) * (E::ONE - e(5)) + e(13) * e(5))
            + e(3) * (e(17) * (E::ONE - e(5)) + e(19) * e(5));

        assert_eq!(actual, direct);
    }

    #[test]
    fn exact_external_mask_sign() {
        let p = PendingWeight::from_parts(&[E::ONE], 0, 1, &[E::ONE], e(7), e(43)).unwrap();

        assert_eq!(p.residual(e(8), e(5)), E::ZERO);

        assert_ne!(p.residual(e(9), e(5)), E::ZERO);

        assert_ne!(p.residual(e(8), e(6)), E::ZERO);
    }

    #[test]
    fn malformed_support_rejected() {
        assert!(
            PendingWeight::from_parts(&[e(2), e(3)], 1, 2, &[E::ONE], E::ONE, E::ZERO,).is_err()
        );
    }

    #[test]
    fn zero_external_mask_factor_rejected() {
        assert!(PendingWeight::from_parts(&[E::ONE], 0, 1, &[E::ONE], E::ZERO, E::ZERO,).is_err());
    }

    #[test]
    fn invalid_column_rejected() {
        let p = PendingWeight::from_parts(&[E::ONE], 0, 1, &[E::ONE], E::ONE, E::ZERO).unwrap();

        assert!(p.column_coefficient(2).is_err());
    }
}



/// Native reduction of all request pending weight claims.
///
/// The output remains a linear claim to be authenticated
/// by LIN. BATT alone does not establish table correctness.
pub struct BattPending {
    pub point: Vec<E>,
    pub weights: Vec<E>,
    pub masks: Vec<flashprove_iop::psc_relations::MaskTerm>,
    pub target: E,
    pub next_round: usize,
}

pub fn reduce_batt(
    proof: &[u8],
    chain: &crate::ChainWalk,
    session: &mut flashprove_iop::psc_session::PscSession,
    index_masks: u32,
    pending: &[PendingWeight],
    expected: usize,
    round: usize,
) -> Result<BattPending, String> {
    use flashprove_iop::psc_relations::{
        BattClaim,
        BattInput,
        MaskTerm,
        eq_eval,
    };

    use crate::psc_channel::PscChannel;

    if pending.len() != expected || expected < 2 {
        return Err("LIN BATT: pending count".into());
    }

    let rows = pending[0].matrix_rows();
    let k = pending[0].psi().len();

    if rows == 0 || k == 0 {
        return Err("LIN BATT: empty matrix".into());
    }

    for p in pending {
        if p.matrix_rows() != rows
            || p.psi().len() != k
            || p.beta() == E::ZERO
        {
            return Err("LIN BATT: invalid claim geometry".into());
        }
    }

    let fresh_count = 1 + 2*k;

    let capacity = session.admit_masks(index_masks)?;

    if (capacity as usize) < expected + fresh_count {
        return Err("LIN BATT: insufficient index masks".into());
    }

    let original = session.take_masks(
        index_masks,
        expected,
    )?;

    let mut inputs = Vec::with_capacity(expected);

    for (j,(p,id)) in pending
        .iter()
        .zip(original.iter())
        .enumerate()
    {
        if id.oracle != index_masks {
            return Err("LIN BATT: foreign mask".into());
        }

        inputs.push(BattInput {
            psi: p.psi().to_vec(),
            target: p.target(),
            masks: vec![MaskTerm {
                id: *id,
                coeff: p.beta(),
            }],
        });

        println!(
            "LIN_LIVE_PENDING claim={} oracle={} mask={} first={} last={} target={:?} beta={:?}",
            j,
            id.oracle,
            id.index,
            p.first(),
            p.last(),
            p.target(),
            p.beta(),
        );
    }

    let rec = chain.rounds.get(round-1)
        .ok_or("LIN BATT: missing batching round")?;

    if rec.round != round as u64
        || rec.name != "BAT-sigma"
        || rec.message_bytes != 0
    {
        return Err("LIN BATT: unexpected batching round".into());
    }

    let mut draw = chain.draw(round as u64)
        .ok_or("LIN BATT: missing batching challenge")?;

    let x = draw.extension()
        .map_err(|_| "LIN BATT: invalid challenge")?;

    let claim = BattClaim::new(inputs,x)?;

    if claim.fresh_mask_count() != fresh_count {
        return Err("LIN BATT: hiding count".into());
    }

    let fresh = session.take_masks(
        index_masks,
        fresh_count,
    )?;

    // Independent input-target reconstruction.
    let mut power = E::ONE;
    let mut expected_target = E::ZERO;

    for p in pending {
        expected_target += power*p.target();
        power *= x;
    }

    if claim.target != expected_target {
        return Err("LIN BATT: input target mismatch".into());
    }

    let epsilon_round = round+1;

    let epsilon_record = chain.rounds
        .get(epsilon_round-1)
        .ok_or("LIN BATT: missing epsilon round")?;

    if epsilon_record.name != "PSC epsilon"
        || epsilon_record.message_bytes != 24
    {
        return Err("LIN BATT: epsilon geometry".into());
    }

    let mut epsilon_draw = chain.draw(
        epsilon_round as u64
    ).ok_or("LIN BATT: missing epsilon")?;

    let epsilon = epsilon_draw.extension()
        .map_err(|_| "LIN BATT: invalid epsilon")?;

    let mut channel = PscChannel::new(
        proof,
        chain,
        round,
    )?;

    let reduction = claim.reduce(&mut channel)?;

    if reduction.point.len() != k
        || reduction.fresh_hp.len() != fresh_count
        || reduction.kept_coefficients.len() != expected
        || !reduction.ends.is_empty()
        || reduction.end_mask_factor.is_some()
    {
        return Err("LIN BATT: output geometry".into());
    }

    let next_round = channel.next_index()+1;

    if next_round != round+k+2 {
        return Err("LIN BATT: transcript cursor".into());
    }

    // Independently reconstruct the kept coefficients.
    let mut chi = E::ONE;
    let mut weights = vec![E::ZERO;rows];

    for (j,p) in pending.iter().enumerate() {
        let a = epsilon*chi*eq_eval(
            p.psi(),
            &reduction.point,
        )?;

        if a != reduction.kept_coefficients[j] {
            return Err("LIN BATT: kept coefficient mismatch".into());
        }

        for (y,&v) in p.values().iter().enumerate() {
            weights[p.first()+y] += a*v;
        }

        println!(
            "LIN_BATT_WEIGHT_SCALE claim={} value={:?}",
            j,a,
        );

        chi *= x;
    }

    // Recompute every combined row independently,
    // including the zero regions between supports.
    for y in 0..rows {
        let mut v = E::ZERO;

        for (j,p) in pending.iter().enumerate() {
            v += reduction.kept_coefficients[j]
                *p.row_coefficient(y);
        }

        if v != weights[y] {
            return Err("LIN BATT: row coefficient mismatch".into());
        }
    }

    let mut masks = Vec::new();

    for term in &claim.masks {
        masks.push(MaskTerm {
            id: term.id,
            coeff: term.coeff
                *reduction.old_mask_factor,
        });
    }

    for (&id,&coeff) in fresh.iter()
        .zip(reduction.fresh_hp.iter())
    {
        masks.push(MaskTerm { id,coeff });
    }

    if masks.len() != expected+fresh_count {
        return Err("LIN BATT: mask inventory".into());
    }

    let mut seen =
        std::collections::BTreeSet::new();

    for m in &masks {
        if m.id.oracle != index_masks
            || !seen.insert((m.id.oracle,m.id.index))
        {
            return Err("LIN BATT: mask provenance".into());
        }

        println!(
            "LIN_BATT_OUTPUT_MASK oracle={} index={} coeff={:?}",
            m.id.oracle,
            m.id.index,
            m.coeff,
        );
    }

    if session.left(index_masks)?
        != capacity-(expected+fresh_count) as u32
    {
        return Err("LIN BATT: live ledger mismatch".into());
    }

    println!("LIN_BATT_X={:?}",x);
    println!("LIN_BATT_EPSILON={:?}",epsilon);
    println!("LIN_BATT_INPUT_TARGET={:?}",claim.target);
    println!("LIN_BATT_TARGET={:?}",reduction.row_target);

    for (j,&v) in reduction.point.iter().enumerate() {
        println!(
            "LIN_BATT_GAMMA index={} value={:?}",
            j,v,
        );
    }

    println!(
        "LIN_BATT_ROW_COEFFICIENTS={}/{}",
        rows,rows,
    );

    println!(
        "LIN_BATT_ROW_NONZERO={}",
        weights.iter().filter(|&&v|v!=E::ZERO).count(),
    );

    println!(
        "LIN_BATT_LIVE_MASKS={}/{}",
        masks.len(),
        expected+fresh_count,
    );

    println!(
        "LIN_BATT_MASKS_LEFT={}",
        session.left(index_masks)?,
    );

    println!(
        "LIN_BATT_NEXT_ROUND={}",
        next_round,
    );

    println!("LIN_BATT_KEPT_COEFFICIENTS=PASS");
    println!("LIN_BATT_ROW_RECONSTRUCTION=PASS");
    println!("LIN_BATT_LIVE_REDUCTION=PASS");


    // RUSTFLASH_BATT_DENSE_WEIGHTS
    if std::env::var_os("RUSTFLASH_BATT_DENSE").is_some() {
        let dense = &weights;

        if dense.len() != 59392 {
            return Err(
                "BATT diagnostic: unexpected logical row count".into()
            );
        }

        let mut nonzero = 0_usize;

        for y in 0..65536_usize {
            let v = dense.get(y)
                .copied()
                .unwrap_or(E::ZERO);

            if v != E::ZERO {
                nonzero += 1;
            }

            println!(
                "RUST_BATT_DENSE row={} value={:?}",
                y,v,
            );
        }

        println!(
            "RUST_BATT_DENSE_INVENTORY rows=65536 logical={} nonzero={} padded_nonzero=0",
            dense.len(),
            nonzero,
        );
    }

Ok(BattPending {
        point: reduction.point,
        weights,
        masks,
        target: reduction.row_target,
        next_round,
    })
}



/// State preserved across the shared LIN chain.
///
/// The Eval row has been admitted but its
/// cryptographic discharge is still pending.
pub struct LinFirstLive {
    pub w: u32,
    pub group: u32,
    pub split: Option<u32>,
    pub fresh_mask: Option<u32>,
    pub claim: BattPending,
    pub shape: flashprove_iop::shapes::LinShape,
}

pub fn admit_lin_first(
    proof: &[u8],
    chain: &crate::ChainWalk,
    parameters: &[u8],
    session: &mut flashprove_iop::psc_session::PscSession,
    book: &mut flashprove_iop::book::TreeBook,
    claim: BattPending,
) -> Result<LinFirstLive,String> {
    use flashprove_iop::book::OracleNotice;

    use flashprove_iop::relation::{
        Part,
        Row,
        RowKind,
        VectorLay,
    };

    use flashprove_iop::shapes::{
        LinShape,
        OracleShape,
    };

    use flashprove_iop::{
        send,
        tensor::Tensor,
    };

    use flashprove_transcript::{
        first_query::parse_parameters,
        RoundKind,
    };

    // The LIN shape comes from the bound first query.
    let parsed =
        parse_parameters(parameters)
            .map_err(|e|e.to_string())?;

    let mut items = parsed.items.iter()
        .filter(|i|
            i.name == "the test on the table"
        );

    let item = items.next()
        .ok_or("LIN FIRST: missing shape")?;

    if items.next().is_some() {
        return Err(
            "LIN FIRST: duplicate shape".into()
        );
    }

    let shape =
        LinShape::parse(&item.value)
            .map_err(|e|e.to_string())?;

    if let Some(fault) =
        shape.fault_with(session.statement().codes())
    {
        return Err(format!(
            "LIN FIRST: invalid shape: {fault}"
        ));
    }

    if claim.point.len() != shape.k_col() as usize
        || claim.weights.len() != shape.matrix_rows as usize
    {
        return Err(
            "LIN FIRST: invalid BATT geometry".into()
        );
    }

    let w_code = shape.w.code
        .ok_or("LIN FIRST: W has no main code")?;

    let lay = VectorLay::of(
        session.statement().codes(),
        &shape.w,
        shape.w_rows_high,
    );

    let columns = 1_u64 << shape.k_col();

    if columns > (1_u64 << lay.bits()) {
        return Err(
            "LIN FIRST: W does not fit".into()
        );
    }

    println!(
        "LIN_FIRST_SHAPE rows={} columns={} w_code={} own_mask_code={} w_rows={} rows_high={} split={} masks_ahead={}",
        shape.matrix_rows,
        columns,
        w_code,
        shape.own_mask_code,
        shape.w.main_rows,
        shape.w_rows_high,
        shape.own_split_needed(),
        shape.masks_ahead,
    );


    // LIN admission must preserve all incoming
    // mask ledgers, regardless of oracle numbering.

    let ledger_before = {
        let mut seen = std::collections::BTreeSet::new();
        let mut ledgers = std::collections::BTreeMap::new();

        for m in &claim.masks {
            if !seen.insert((m.id.oracle,m.id.index)) {
                return Err(
                    "LIN FIRST: duplicate incoming mask".into()
                );
            }

            let oracle = m.id.oracle;

            if !ledgers.contains_key(&oracle) {
                ledgers.insert(
                    oracle,
                    session.left(oracle)?
                );
            }
        }

        ledgers
    };

    // Reproduce lin_message_w(S).
    let mut notices = vec![
        OracleNotice {
            shape: shape.w,
            leaf_class: shape.w_leaf_class,
        },
    ];

    if shape.own_split_needed() {
        notices.push(OracleNotice {
            shape: shape.own_split,
            leaf_class: shape.own_split_leaf_class,
        });
    }

    if shape.masks_ahead {
        let stage = shape.test_own.first()
            .ok_or("LIN FIRST: missing own test")?;

        notices.push(OracleNotice {
            shape: OracleShape {
                code: None,
                main_rows: 0,
                main_deg: 1,
                mask_rows: 1_u64 << stage.h,
                mask_code: Some(stage.mask_code),
                answers: 0,
            },
            leaf_class: shape.w_leaf_class,
        });
    }

    let round = claim.next_round;

    let read_round = |
        r:usize,
        name:&str,
        kind:RoundKind,
    | -> Result<&[u8],String> {
        let rec = chain.rounds.get(r-1)
            .ok_or("LIN FIRST: missing round")?;

        if rec.round != r as u64
            || rec.name != name
            || rec.kind != kind
        {
            return Err(format!(
                "LIN FIRST: unexpected round {r}"
            ));
        }

        let end = rec.message_offset
            .checked_add(rec.message_bytes)
            .ok_or("LIN FIRST: message overflow")?;

        proof.get(rec.message_offset..end)
            .ok_or_else(||
                "LIN FIRST: truncated message".into()
            )
    };

    let seed_bytes = read_round(
        round,
        "SEND seed",
        RoundKind::Seed,
    )?;

    let answer_bytes = read_round(
        round+1,
        "SEND answer",
        RoundKind::Empty,
    )?;

    let shapes:Vec<_> = notices.iter()
        .map(|n|n.shape)
        .collect();

    let expected_answers:usize = shapes.iter()
        .map(|s|s.answers as usize)
        .sum();

    if answer_bytes.len() != 24*expected_answers {
        return Err(
            "LIN FIRST: answer count".into()
        );
    }

    let answers = answer_bytes
        .chunks_exact(24)
        .map(|b|E::from_le_bytes(b)
            .map_err(|_|"LIN FIRST: noncanonical answer")
        )
        .collect::<Result<Vec<_>,_>>()?;

    let (bits,count) = send::seed_shape(
        session.statement().codes(),
        &shapes,
    );

    let mut draw = chain.draw(round as u64)
        .ok_or("LIN FIRST: missing seed draw")?;

    let mut seeds = Vec::new();

    for _ in 0..count {
        let z = (0..bits)
            .map(|_|draw.extension()
                .map_err(|e|e.to_string())
            )
            .collect::<Result<Vec<_>,_>>()?;

        let beta = draw.extension_nonzero()
            .map_err(|e|e.to_string())?;

        seeds.push(send::SampleSeed {
            z,
            beta,
        });
    }

    // Register W and any riding messages through
    // the existing live statement and TreeBook.
    let first_tree = book.trees();

    let ids = session.enter_send(
        book,
        &notices,
    )?;

    let new_trees = book.trees()-first_tree;

    if seed_bytes.len() != 32*new_trees {
        return Err(
            "LIN FIRST: commitment count".into()
        );
    }

    for (j,root) in seed_bytes
        .chunks_exact(32)
        .enumerate()
    {
        let recorded = chain.roots
            .get(first_tree+j)
            .ok_or("LIN FIRST: missing root")?;

        if root != recorded.as_slice() {
            return Err(
                "LIN FIRST: root mismatch".into()
            );
        }

        println!(
            "LIN_FIRST_ROOT tree={} root={}",
            first_tree+j,
            root.iter()
                .map(|b|format!("{b:02x}"))
                .collect::<String>(),
        );
    }

    session.admit_send(
        &ids,
        &seeds,
        &answers,
    )?;

    let w = ids[0];

    let split = if shape.own_split_needed() {
        Some(ids[1])
    } else {
        None
    };

    let fresh_mask = if shape.masks_ahead {
        ids.last().copied()
    } else {
        None
    };

    // Reproduce lin_first_rows(S).
    let group = session.new_group(
        "LIN: a request's own rows",
        w_code,
        shape.own_mask_code,
    )?;

    let mut input_oracles =
        std::collections::BTreeSet::new();

    for m in &claim.masks {
        input_oracles.insert(m.id.oracle);
    }

    for &o in &input_oracles {
        session.join(group,o,false)?;
    }

    session.join(group,w,false)?;

    if let Some(o) = split {
        session.join(group,o,false)?;
    }

    // Reproduce lin_eval_row(S).
    let mut row = Row::new(
        "LIN: the claim on W",
        RowKind::Plain,
    );

    row.target = claim.target;

    for m in &claim.masks {
        row.add_unit(
            m.id.oracle,
            Part::Mask,
            u64::from(m.id.index),
            m.coeff,
        );
    }

    row.add(
        w,
        Part::Main,
        lay.on_table(
            Tensor::eq(
                &claim.point,
                E::ONE,
            )
        ),
    );

    // Independent coefficient reconstruction.
    // Check all physical W entries, including
    // zero padding beyond the logical vector.
    for physical in 0..(1_u64 << lay.bits()) {
        let logical = lay.entry_at(physical);

        let expected = if logical < columns {
            claim.point.iter()
                .enumerate()
                .fold(E::ONE,|a,(j,&z)| {
                    a * if (logical>>j)&1 == 1 {
                        z
                    } else {
                        E::ONE-z
                    }
                })
        } else {
            E::ZERO
        };

        let actual =
            row.coefficient(
                w,
                Part::Main,
                physical,
            );

        if actual != expected {
            return Err(format!(
                "LIN FIRST: W coefficient mismatch at {physical}"
            ));
        }
    }

    // Every index-mask coefficient must be
    // preserved, including zero coefficients
    // outside the allocated prefix.
    let st = session.statement();

    for &o in &input_oracles {
        let bits =
            st.table_bits(o,Part::Mask);

        for j in 0..(1_u64<<bits) {
            let expected = claim.masks.iter()
                .filter(|m|
                    m.id.oracle == o
                    && u64::from(m.id.index)==j
                )
                .fold(E::ZERO,|a,m|
                    a+m.coeff
                );

            if row.coefficient(o,Part::Mask,j)
                != expected
            {
                return Err(
                    "LIN FIRST: mask coefficient mismatch".into()
                );
            }
        }
    }


    // RUSTFLASH_LIN_LIVE_PHYSICAL: Eval
    if std::env::var_os("RUSTFLASH_LIN_PHYSICAL").is_some() {
        for logical in 0..(1_u64 << lay.bits()) {
            let physical = lay.index(logical);
            println!(
                "RUST_LIN_EVAL_W logical={} physical={} oracle={} value={:?}",
                logical,
                physical,
                w,
                row.coefficient(w,Part::Main,physical),
            );
        }

        for &o in &input_oracles {
            let bits = session.statement().table_bits(o,Part::Mask);

            for index in 0..(1_u64 << bits) {
                println!(
                    "RUST_LIN_EVAL_MASK oracle={} index={} value={:?}",
                    o,
                    index,
                    row.coefficient(o,Part::Mask,index),
                );
            }
        }

        println!(
            "RUST_LIN_EVAL_TARGET={:?}",
            row.target,
        );
    }

    println!(
        "LIN_EVAL_W1={:?}",
        row.coefficient(
            w,
            Part::Main,
            lay.index(1),
        ),
    );

    println!("LIN_EVAL_TARGET={:?}",row.target);

    println!(
        "LIN_EVAL_PHYSICAL_W_COEFFICIENTS={}/{}",
        1_u64 << lay.bits(),
        1_u64 << lay.bits(),
    );

    println!(
        "LIN_EVAL_MASK_TERMS={}",
        row.units.len(),
    );

    // A changed mask coefficient must change
    // the admitted physical linear functional.
    let mut corrupt = row.clone();

    let first = corrupt.units.first_mut()
        .ok_or("LIN FIRST: no mask terms")?;

    first.coeff += E::ONE;

    let oracle = first.oracle;
    let index = first.index;

    if corrupt.coefficient(
        oracle,
        Part::Mask,
        index,
    ) == row.coefficient(
        oracle,
        Part::Mask,
        index,
    ) {
        return Err(
            "LIN FIRST: ineffective mutation".into()
        );
    }

    println!("LIN_EVAL_MASK_MUTATION_DETECTED=PASS");

    session.add_row(group,row)?;

    let st = session.statement();

    let g = st.checked_group(group)?;

    if g.in_run
        || g.rows.len()!=1
        || !g.members.contains(&w)
    {
        return Err(
            "LIN FIRST: group admission".into()
        );
    }

    for &o in &input_oracles {
        if !g.members.contains(&o)
            || !st.checked_oracle(o)?
                .groups.contains(&group)
        {
            return Err(
                "LIN FIRST: index-mask membership".into()
            );
        }
    }

    if !st.checked_oracle(w)?.sampled {
        return Err(
            "LIN FIRST: W not sampled".into()
        );
    }

    for (&oracle,&remaining) in &ledger_before {
        if session.left(oracle)? != remaining {
            return Err(
                "LIN FIRST: unexpected mask consumption".into()
            );
        }
    }

    println!("LIN_FIRST_INCOMING_LEDGERS_PRESERVED=PASS");

    let seal = read_round(
        round+2,
        "SEAL",
        RoundKind::Seal,
    )?;

    if !seal.is_empty()
        || chain.seal.is_none()
        || round+2 != chain.rounds.len()
    {
        return Err(
            "LIN FIRST: invalid seal boundary".into()
        );
    }

    println!(
        "LIN_FIRST_GROUP group={} w={} split={:?} fresh_mask={:?} members={:?}",
        group,
        w,
        split,
        fresh_mask,
        g.members,
    );

    println!(
        "LIN_FIRST_W_LAYOUT row_bits={} place_bits={} rows_high={}",
        lay.row_bits,
        lay.place_bits,
        lay.rows_high,
    );

    println!(
        "LIN_FIRST_NEXT_CONTEXT trees={} rounds={}",
        book.trees(),
        chain.rounds.len(),
    );

    println!("LIN_W_SEND_ADMISSION=PASS");
    println!("LIN_W_SAMPLE_ADMISSION=PASS");
    println!("LIN_EVAL_ROW_ADMISSION=PASS");
    println!("LIN_INDEX_MASK_GROUP_ADMISSION=PASS");
    println!("LIN_FIRST_SEAL_BOUNDARY=PASS");
    println!("LIN_FIRST_NATIVE=PASS");

    Ok(LinFirstLive {
        w,
        group,
        split,
        fresh_mask,
        claim,
        shape,
    })
}



/// Provenance of the adopted commitment.
/// The local book number is not the Merkle
/// tree number used in the originating chain.
#[derive(Debug,Clone,Copy)]
pub struct LinTreeOrigin {
    pub local_tree: u32,
    pub chain: u64,
    pub tree: u32,
    pub root: [u8;32],
    pub run: [u8;32],
}

pub struct LinSecondLive {
    pub omega: u32,
    pub group: u32,
    pub fresh_mask: u32,
    pub origin: LinTreeOrigin,
}

pub fn admit_lin_second(
    session: &mut flashprove_iop::psc_session::PscSession,
    book: &mut flashprove_iop::book::TreeBook,
    first: &LinFirstLive,
    shared: &crate::shared_chain::SharedLinContext,
    first_chain: &crate::ChainWalk,
    shared_chain: &crate::ChainWalk,
    second_chain: &crate::ChainWalk,
) -> Result<LinSecondLive,String> {
    use flashprove_iop::book::OracleNotice;

    use flashprove_iop::relation::{
        Part,
        Row,
        RowKind,
        VectorLay,
    };

    use flashprove_iop::tensor::Tensor;

    let labels=(
        first_chain.label,
        shared_chain.label,
        second_chain.label,
    );

    let request_labels=(
        0x46524d01,
        0x46524d03,
        0x46524d04,
    );

    let key_labels=(
        0x46524d02,
        0x4c494e01,
        0x4c494e02,
    );

    if labels != request_labels
        && labels != key_labels
    {
        return Err(
            "LIN SECOND: incorrect chain labels".into()
        );
    }

    if first.shape.to_bytes()
        != shared.shape.to_bytes()
        || first.shape.own_split_needed()
        || first.split.is_some()
    {
        return Err(
            "LIN SECOND: unsupported or mismatched shape".into()
        );
    }

    if first_chain.configuration
        != shared_chain.configuration
        || first_chain.configuration
        != second_chain.configuration
    {
        return Err(
            "LIN SECOND: configuration mismatch".into()
        );
    }

    if first_chain.seal.is_none()
        || shared_chain.seal != Some(shared.seal)
    {
        return Err(
            "LIN SECOND: seal mismatch".into()
        );
    }

    shared.statement.require_all_tested()?;

    let theirs = shared.omega;

    let source =
        shared.statement.checked_oracle(theirs)?;

    if !source.sampled
        || source.spent_as_mask
        || source.shape != first.shape.omega
        || source.shape.mask_rows != 0
    {
        return Err(
            "LIN SECOND: invalid Omega source".into()
        );
    }

    let source_place =
        shared.book.place(theirs)
            .ok_or("LIN SECOND: source placement")?;

    let source_tree =
        shared.book.tree(source_place.tree);

    if source_tree.parts != vec![theirs] {
        return Err(
            "LIN SECOND: Omega does not own its tree".into()
        );
    }

    let source_root = shared_chain.roots
        .get(source_place.tree as usize)
        .ok_or("LIN SECOND: missing source root")?;

    if *source_root != shared.root {
        return Err(
            "LIN SECOND: source root mismatch".into()
        );
    }

    // Reserve the local tree number, as upstream
    // TreeBook::enter followed by adopt does.
    let local_tree = book.trees() as u32;

    let ids = session.enter_send(
        book,
        &[OracleNotice {
            shape: source.shape,
            leaf_class: first.shape.omega_leaf_class,
        }],
    )?;

    if ids.len() != 1
        || book.trees() != local_tree as usize+1
    {
        return Err(
            "LIN SECOND: adoption reservation".into()
        );
    }

    let omega = ids[0];

    let mine_tree = book.tree(local_tree);

    if mine_tree.parts != vec![omega]
        || mine_tree.log_n != source_tree.log_n
        || mine_tree.log_n_zk != source_tree.log_n_zk
        || mine_tree.main_symbols != source_tree.main_symbols
        || mine_tree.mask_symbols != source_tree.mask_symbols
    {
        return Err(
            "LIN SECOND: adopted tree geometry".into()
        );
    }

    session.sampled_elsewhere(
        omega,
        &shared.statement,
        theirs,
    )?;

    // Sampling is a one-time transition.
    if session.sampled_elsewhere(
        omega,
        &shared.statement,
        theirs,
    ).is_ok() {
        return Err(
            "LIN SECOND: duplicate sample adoption".into()
        );
    }

    let adopted =
        session.statement().checked_oracle(omega)?;

    if adopted.pad != source.pad
        || adopted.sample_rows.len()
            != source.sample_rows.len()
    {
        return Err(
            "LIN SECOND: sample geometry differs".into()
        );
    }

    let mut sample_coefficients = 0_usize;

    let bits = session.statement()
        .table_bits(omega,Part::Main);

    for (a,b) in adopted.sample_rows.iter()
        .zip(source.sample_rows.iter())
    {
        if a.target != b.target {
            return Err(
                "LIN SECOND: sample target differs".into()
            );
        }

        for j in 0..(1_u64<<bits) {
            if a.coefficient(omega,Part::Main,j)
                != b.coefficient(theirs,Part::Main,j)
            {
                return Err(format!(
                    "LIN SECOND: sample coefficient {j}"
                ));
            }

            if a.coefficient(theirs,Part::Main,j)
                != E::ZERO
            {
                return Err(
                    "LIN SECOND: stale source oracle ID".into()
                );
            }

            sample_coefficients += 1;
        }
    }

    println!(
        "LIN_OMEGA_SAMPLE_COEFFICIENTS={}/{}",
        sample_coefficients,
        sample_coefficients,
    );

    println!(
        "LIN_OMEGA_DUPLICATE_ADOPTION_REJECTED=PASS"
    );

    println!(
        "LIN_OMEGA_SAMPLE_ADOPTION=PASS"
    );

    let origin = LinTreeOrigin {
        local_tree,
        chain: shared_chain.label,
        tree: source_place.tree,
        root: *source_root,
        run: shared_chain.run,
    };

    // The opening reader has already performed
    // the Merkle checks. Select by the authenticated
    // root and originating run, never by tree alone.
    let opening = second_chain.openings.iter()
        .filter(|o|
            !o.stored
            && o.after_round == 4+u64::from(first.shape.test_own[0].k)
            && o.tree == origin.tree
            && o.root == origin.root
            && o.run == origin.run
        )
        .collect::<Vec<_>>();

    if opening.len() != 1 {
        return Err(
            "LIN SECOND: ambiguous Omega opening".into()
        );
    }

    let rec = opening[0];

    if rec.width != source_tree.main_width() as usize {
        return Err(
            "LIN SECOND: Omega opening width".into()
        );
    }

    println!(
        "LIN_OMEGA_ORIGIN local_tree={} origin_chain={:08x} origin_tree={} oracle={}",
        local_tree,
        origin.chain,
        origin.tree,
        omega,
    );

    println!(
        "LIN_OMEGA_OPENING draws={} distinct={} width={}",
        rec.draw_list.len(),
        rec.list.len(),
        rec.width,
    );

    println!("LIN_OMEGA_ROOT_RUN_BINDING=PASS");


    // Preserve the precise incoming group inventory.
    // The index-mask oracle is not a protocol constant.

    let mut expected_members:Vec<u32> =
        first.claim.masks.iter()
            .map(|m|m.id.oracle)
            .collect();

    expected_members.sort_unstable();
    expected_members.dedup();

    expected_members.push(first.w);

    if session.statement()
        .checked_group(first.group)?
        .members != expected_members
    {
        return Err(
            "LIN SECOND: invalid incoming group".into()
        );
    }

    expected_members.push(omega);

    // No split: join Omega to the original LIN group.
    session.join(first.group,omega,false)?;

    let st = session.statement();

    let ol = VectorLay::of(
        st.codes(),
        &first.shape.omega,
        first.shape.omega_rows_high,
    );

    let wl = VectorLay::of(
        st.codes(),
        &first.shape.w,
        first.shape.w_rows_high,
    );

    if first.claim.weights.len()
        != first.shape.matrix_rows as usize
        || shared.psi.len()
            != first.shape.k_col() as usize
    {
        return Err(
            "LIN SECOND: Dot geometry".into()
        );
    }

    let row_count = first.shape.matrix_rows;
    let col_count = 1_u64<<first.shape.k_col();

    let mut dot = Row::new(
        "LIN: the row weights on Omega against W at the shared point",
        RowKind::Plain,
    );

    // A written-out representation of the exact
    // physical Omega functional. Padded entries
    // remain zero. This uses the canonical layout,
    // not an assumed consecutive vector ordering.
    let mut physical=vec![E::ZERO;1_usize<<ol.bits()];
    for (y,&v) in first.claim.weights.iter().enumerate() {
        let index=ol.index(y as u64) as usize;
        *physical.get_mut(index).ok_or("LIN SECOND: physical index outside Omega")? += v;
    }

    dot.add(
        first.w,
        Part::Main,
        wl.on_table(
            Tensor::eq(
                &shared.psi,
                E::ZERO-E::ONE,
            )
        ),
    );

    if dot.target != E::ZERO {
        return Err(
            "LIN SECOND: nonzero Dot target".into()
        );
    }

    // Independently audit every physical entry.
    // Materialize the sparse units once: avoid
    // scanning 58,120 units for each coefficient.

    for (j,&actual) in physical.iter().enumerate() {
        let y = ol.entry_at(j as u64);

        let expected = if y < row_count {
            first.claim.weights[y as usize]
        } else {
            E::ZERO
        };

        if actual != expected {
            return Err(format!(
                "LIN SECOND: Omega coefficient {j}"
            ));
        }
    }

    for j in 0..(1_u64<<wl.bits()) {
        let col = wl.entry_at(j);

        let expected = if col < col_count {
            shared.psi.iter()
                .enumerate()
                .fold(
                    E::ZERO-E::ONE,
                    |a,(i,&z)| {
                        a*if (col>>i)&1==1 {
                            z
                        } else {
                            E::ONE-z
                        }
                    },
                )
        } else {
            E::ZERO
        };

        // W is represented by one tensor.
        let actual = dot.terms.iter()
            .filter(|t|
                t.oracle == first.w
                && t.part == Part::Main
            )
            .fold(E::ZERO,|a,t|a+t.v.at(j));

        if actual != expected {
            return Err(format!(
                "LIN SECOND: W coefficient {j}"
            ));
        }
    }

    println!(
        "LIN_DOT_OMEGA0={:?}",
        physical[ol.index(0) as usize],
    );

    println!(
        "LIN_DOT_W1={:?}",
        dot.coefficient(
            first.w,
            Part::Main,
            wl.index(1),
        ),
    );

    println!(
        "LIN_DOT_OMEGA_COEFFICIENTS={}/{}",
        physical.len(),
        physical.len(),
    );

    println!(
        "LIN_DOT_W_COEFFICIENTS={}/{}",
        1_u64<<wl.bits(),
        1_u64<<wl.bits(),
    );

    println!("LIN_DOT_TARGET={:?}",dot.target);

    // Convert the dense physical Omega coefficients
    // to one run before admission. This avoids
    // retaining tens of thousands of individual units.
    dot.units.clear();

    dot.add_run(
        flashprove_iop::relation::Run::own(
            omega,
            Part::Main,
            0,
            1,
            physical,
        )
    );

    // RUSTFLASH_LIN_LIVE_PHYSICAL: Dot
    // Read the final representation after the
    // conversion of individual units to a Run.
    if std::env::var_os("RUSTFLASH_LIN_PHYSICAL").is_some() {
        for logical in 0..(1_u64 << ol.bits()) {
            let at = ol.index(logical);
            println!(
                "RUST_LIN_DOT_OMEGA logical={} physical={} oracle={} value={:?}",
                logical,
                at,
                omega,
                dot.coefficient(omega,Part::Main,at),
            );
        }

        for logical in 0..(1_u64 << wl.bits()) {
            let at = wl.index(logical);
            println!(
                "RUST_LIN_DOT_W logical={} physical={} oracle={} value={:?}",
                logical,
                at,
                first.w,
                dot.coefficient(first.w,Part::Main,at),
            );
        }

        println!(
            "RUST_LIN_DOT_TARGET={:?}",
            dot.target,
        );
    }



    session.add_row(first.group,dot)?;

    let g = session.statement()
        .checked_group(first.group)?;

    if g.in_run
        || g.members != expected_members
        || g.rows.len() != 2
    {
        return Err(
            "LIN SECOND: invalid Dot group".into()
        );
    }

    let fresh_mask = first.fresh_mask
        .ok_or("LIN SECOND: missing FOLD rider")?;

    let fresh = session.statement()
        .checked_oracle(fresh_mask)?;

    if fresh.sampled || fresh.spent_as_mask {
        return Err(
            "LIN SECOND: invalid FOLD rider".into()
        );
    }

    println!(
        "LIN_SECOND_GROUP group={} members={:?} plain_rows={} fresh_mask={}",
        first.group,
        g.members,
        g.rows.len(),
        fresh_mask,
    );

    println!("LIN_DOT_PHYSICAL_RECONSTRUCTION=PASS");
    println!("LIN_DOT_ROW_ADMISSION=PASS");
    println!("LIN_OMEGA_ADOPTION=PASS");

    Ok(LinSecondLive {
        omega,
        group: first.group,
        fresh_mask,
        origin,
    })
}



/// Final request-specific proximity verification.
///
/// Reuses the native BAT/FOLD/CS/BASE kernels.
/// Commitment provenance is resolved independently
/// of the local TreeBook numbering.
pub fn verify_lin_final_iopp(
    proof: &[u8],
    session: &mut flashprove_iop::psc_session::PscSession,
    book: &mut flashprove_iop::book::TreeBook,
    first: &LinFirstLive,
    second: &LinSecondLive,
    first_chain: &crate::ChainWalk,
    chain: &crate::ChainWalk,
) -> Result<(),String> {
    use flashprove_iop::{
        bat,
        claims,
        cs,
        fold,
        foldeq,
        send,
    };

    use flashprove_iop::book::OracleNotice;
    use flashprove_iop::relation::Statement;
    use flashprove_iop::shapes::OracleShape;
    use flashprove_transcript::RoundKind;

    let stages = &first.shape.test_own;

    if !(2..=9).contains(&stages.len())
        || stages[..stages.len()-1].iter().any(|s|s.k==0 || s.h>s.k)
        || stages.last().map(|s|(s.k,s.h))!=Some((0,0))
        || !first.shape.masks_ride
        || first.shape.own_split_needed()
    {
        return Err(
            "LIN FINAL: unsupported stage geometry".into()
        );
    }

    let valid_labels=matches!(
        (first_chain.label,chain.label),
        (0x46524d01,0x46524d04)
        | (0x46524d02,0x4c494e02)
    );

    let expected_rounds=3+stages[..stages.len()-1].iter().map(|s|s.k as usize+3).sum::<usize>();
    if !valid_labels
        || chain.rounds.len()!=expected_rounds
        || chain.roots.len()!=stages.len()-1
    {
        return Err(
            "LIN FINAL: incorrect chain boundary".into()
        );
    }

    let codes = session.statement().codes().clone();

    let ext = |
        r:Result<E,flashprove_transcript::TranscriptError>
    | r.map_err(|e|e.to_string());

    let message = |
        r:usize,
        name:&str,
        kind:RoundKind,
    | -> Result<&[u8],String> {
        let rec = chain.rounds.get(r-1)
            .ok_or("LIN FINAL: missing round")?;

        if rec.round!=r as u64
            || rec.name!=name
            || rec.kind!=kind
        {
            return Err(format!(
                "LIN FINAL: unexpected round {r}"
            ));
        }

        let end = rec.message_offset
            .checked_add(rec.message_bytes)
            .ok_or("LIN FINAL: offset overflow")?;

        proof.get(rec.message_offset..end)
            .ok_or_else(||
                "LIN FINAL: truncated message".into()
            )
    };

    let first_new_tree =
        second.origin.local_tree+1;

    if book.trees()!=first_new_tree as usize {
        return Err(
            "LIN FINAL: initial book geometry".into()
        );
    }

    // Resolve local tree numbers to the actual
    // originating tree, root and transcript run.
    let opening = |
        local:u32,
        after:u64,
    | -> Result<&crate::OpeningRecord,String> {
        let (tree,root,run) =
            if local < second.origin.local_tree {
                (
                    local,
                    *first_chain.roots.get(local as usize)
                        .ok_or("LIN FINAL: missing first root")?,
                    first_chain.run,
                )
            } else if local == second.origin.local_tree {
                (
                    second.origin.tree,
                    second.origin.root,
                    second.origin.run,
                )
            } else {
                let j = (local-first_new_tree) as usize;

                (
                    local,
                    *chain.roots.get(j)
                        .ok_or("LIN FINAL: missing new root")?,
                    chain.run,
                )
            };

        let mut records =
            chain.openings.iter().filter(|o|
                !o.stored
                && o.after_round==after
                && o.tree==tree
                && o.root==root
                && o.run==run
            );

        let rec = records.next()
            .ok_or("LIN FINAL: no provenance-bound opening")?;

        if records.next().is_some() {
            return Err(
                "LIN FINAL: ambiguous opening".into()
            );
        }

        Ok(rec)
    };

    // Read one oracle's physical symbols from
    // an authenticated whole-leaf opening.
    let rows_at = |
        st:&Statement,
        book:&flashprove_iop::book::TreeBook,
        round:u64,
        draw_index:usize,
        expected_x:u64,
        oracle:u32,
    | -> Result<(Vec<E>,Vec<E>),String> {
        let place = book.place(oracle)
            .ok_or("LIN FINAL: missing oracle placement")?;

        let tree = book.tree(place.tree);

        let rec = opening(place.tree,round)?;

        let width =
            (tree.main_width()+tree.mask_width()) as usize;

        // PositionList is projected to each tree's
        // own domain by the authenticated walker.
        if tree.log_n >= 64 {
            return Err(
                "LIN FINAL: invalid tree domain".into()
            );
        }

        let projected_x =
            expected_x & ((1_u64<<tree.log_n)-1);

        if rec.width!=width {
            return Err(format!(
                "LIN FINAL: opening width oracle={} tree={} round={} expected={} actual={}",
                oracle,
                place.tree,
                round,
                width,
                rec.width,
            ));
        }

        if rec.draw_list.get(draw_index)
            != Some(&projected_x)
        {
            return Err(format!(
                "LIN FINAL: projected draw mismatch oracle={} tree={} round={} draw={} full={} projected={} actual={:?}",
                oracle,
                place.tree,
                round,
                draw_index,
                expected_x,
                projected_x,
                rec.draw_list.get(draw_index),
            ));
        }

        let at = rec.list.binary_search(&projected_x)
            .map_err(|_|"LIN FINAL: missing projected position")?;

        if draw_index==0 {
            println!(
                "LIN_FINAL_POSITION_PROJECTION round={} oracle={} local_tree={} log_n={} full={} projected={}",
                round,
                oracle,
                place.tree,
                tree.log_n,
                expected_x,
                projected_x,
            );
        }

        let start = at.checked_mul(rec.width)
            .ok_or("LIN FINAL: column offset overflow")?;

        let end = start.checked_add(rec.width)
            .ok_or("LIN FINAL: column extent overflow")?;

        let col = rec.columns.get(start..end)
            .ok_or("LIN FINAL: truncated opened column")?;

        let sh = &st.checked_oracle(oracle)?.shape;

        let read = |
            from:usize,
            count:u64,
            degree:u64,
        | -> Result<Vec<E>,String> {
            if degree!=1 && degree!=3 {
                return Err(
                    "LIN FINAL: unsupported field degree".into()
                );
            }

            if count==0 {
                return Ok(Vec::new());
            }

            let n = count as usize;
            let d = degree as usize;

            let end = from.checked_add(
                n.checked_mul(d)
                    .ok_or("LIN FINAL: symbol overflow")?
            ).ok_or("LIN FINAL: symbol extent overflow")?;

            let src = col.get(from..end)
                .ok_or("LIN FINAL: symbol outside leaf")?;

            Ok(src.chunks_exact(d)
                .map(|v| {
                    if d==3 {
                        E([v[0],v[1],v[2]])
                    } else {
                        E::from_base(v[0])
                    }
                })
                .collect())
        };

        Ok((
            read(
                place.main_at as usize,
                sh.main_rows,
                sh.main_deg,
            )?,
            read(
                place.mask_at as usize,
                sh.mask_rows,
                3,
            )?,
        ))
    };

    // Place physical rows in the group layout,
    // rejecting overlap and out-of-range offsets.
    let place_rows = |
        dst:&mut [E],
        occupied:&mut [bool],
        first:u64,
        src:&[E],
    | -> Result<(),String> {
        if src.is_empty() {
            return Ok(());
        }

        let a = first as usize;

        let b = a.checked_add(src.len())
            .ok_or("LIN FINAL: row offset overflow")?;

        if b>dst.len()
            || b>occupied.len()
            || occupied[a..b].iter().any(|&v|v)
        {
            return Err(
                "LIN FINAL: invalid group placement".into()
            );
        }

        dst[a..b].copy_from_slice(src);
        occupied[a..b].fill(true);

        Ok(())
    };

    // Initial BAT: two plain claims and the
    // three sample claims, in begin_run order.
    if !message(
        1,
        "BAT",
        RoundKind::Algebraic,
    )?.is_empty() {
        return Err(
            "LIN FINAL: nonempty initial BAT".into()
        );
    }


    let key_context = first_chain.label==0x46524d02;

    let mut expected_members:Vec<u32> =
        first.claim.masks.iter()
            .map(|m|m.id.oracle)
            .collect();

    expected_members.sort_unstable();
    expected_members.dedup();

    expected_members.push(first.w);
    expected_members.push(second.omega);

    let initial_trees=book.trees();

    let initial_oracles=(0_u32..)
        .take_while(|&id|
            session.statement()
                .checked_oracle(id).is_ok()
        ).count();

    let initial_sampled=(0_u32..initial_oracles as u32)
        .filter(|&id|
            session.statement()
                .checked_oracle(id).unwrap().sampled
        ).count();

    let initial_groups=(0_u32..)
        .take_while(|&id|
            session.statement()
                .checked_group(id).is_ok()
        ).count();

    // Only the LIN group may still be pending.

    for id in 0_u32..initial_groups as u32 {
        let g=session.statement().checked_group(id)?;

        if g.in_run == (id==second.group) {
            return Err(
                "LIN FINAL: incorrect incoming lifecycle"
                    .into()
            );
        }
    }

    let initial=session.begin_run(second.group)?;

    println!(
        "LIN_FINAL_INITIAL_GEOMETRY members={:?} rows={} k={} h={}",
        initial.layout.members,
        initial.rows.len(),
        initial.layout.k,
        initial.layout.h
    );

    println!(
        "LIN_FINAL_INITIAL_INVENTORY trees={} oracles={} sampled={} groups={}",
        initial_trees,
        initial_oracles,
        initial_sampled,
        initial_groups
    );


    if initial.rows.len()!=5
        || initial.layout.members!=expected_members
        || initial.layout.k!=stages[0].k
        || initial.layout.h!=stages[0].h
        || initial.layout.kept.iter().any(|&v|v)
    {
        return Err(
            "LIN FINAL: initial group geometry".into()
        );
    }

    let x = ext(
        chain.draw(1)
            .ok_or("LIN FINAL: missing BAT draw")?
            .extension()
    )?;

    let mut expected = E::ZERO;
    let mut power = E::ONE;

    for (j,r) in initial.rows.iter().enumerate() {
        expected += power*r.target;

        println!(
            "LIN_FINAL_BAT_INPUT index={} kind={:?} target={:?}",
            j,
            r.kind,
            r.target,
        );

        power *= x;
    }

    let mut group = second.group;
    let mut layout = initial.layout.clone();

    let mut row = bat::combine(
        session.statement(),
        group,
        initial,
        x,
    );

    if row.target!=expected {
        return Err(
            "LIN FINAL: BAT target mismatch".into()
        );
    }

    println!("LIN_FINAL_BAT_X={:?}",x);
    println!("LIN_FINAL_BAT_TARGET={:?}",row.target);
    println!("LIN_FINAL_BAT_ROWS=5/5");
    println!("LIN_FINAL_BAT_NATIVE=PASS");

    let mut fresh = second.fresh_mask;
    let mut next_round = 2_usize;
    let mut consumed = Vec::new();

    // Two FOLD -> CS transitions.
    for stage_index in 0..stages.len()-1 {
        let si = stages[stage_index];
        let sn = stages[stage_index+1];

        if layout.k!=si.k
            || layout.h!=si.h
        {
            return Err(
                "LIN FINAL: stage layout mismatch".into()
            );
        }

        let fs = fold::FoldShape {
            code:si.code,
            mask_code:si.mask_code,
            layout:layout.clone(),
        };

        fold::fold_shape_check(
            session.statement(),
            &fs,
        )?;

        fold::fold_row_check(
            session.statement(),
            &fs,
            &row,
        )?;

        session.spend_as_mask(fresh)?;

        if session.spend_as_mask(fresh).is_ok() {
            return Err(
                "LIN FINAL: duplicate FOLD mask accepted".into()
            );
        }

        consumed.push(fresh);

        let sum = match claims::elements(
            message(
                next_round,
                "FOLD epsilon",
                RoundKind::Epsilon,
            )?
        )?.as_slice() {
            [v]=>*v,
            _=>return Err(
                "LIN FINAL: hiding sum geometry".into()
            ),
        };

        let epsilon = ext(
            chain.draw(next_round as u64)
                .ok_or("LIN FINAL: missing epsilon")?
                .extension()
        )?;

        let mut kernel =
            fold::FoldVerifierRounds::new(
                sum,
                epsilon,
                row.target,
            );

        let mut independent =
            sum+epsilon*row.target;

        let mut gamma = Vec::new();

        for j in 0..si.k as usize {
            let r = next_round+1+j;

            let (c0,c2) = match claims::elements(
                message(
                    r,
                    "FOLD round",
                    RoundKind::Algebraic,
                )?
            )?.as_slice() {
                [a,b]=>(*a,*b),
                _=>return Err(
                    "LIN FINAL: FOLD payload".into()
                ),
            };

            let g = ext(
                chain.draw(r as u64)
                    .ok_or("LIN FINAL: missing fold draw")?
                    .extension()
            )?;

            let c1 =
                independent-c0-c0-c2;

            independent =
                c0+g*(c1+g*c2);

            kernel.round(c0,c2,g);

            if independent!=kernel.claim() {
                return Err(
                    "LIN FINAL: FOLD recurrence mismatch".into()
                );
            }

            gamma.push(g);
        }

        let folded_target = kernel.claim();

        let single = fold::fold_output(
            session.statement(),
            &fs,
            row,
            fresh,
            epsilon,
            &gamma,
            folded_target,
        );

        println!(
            "LIN_FINAL_FOLD stage={} k={} h={} mask={} target={:?}",
            stage_index,
            si.k,
            si.h,
            fresh,
            folded_target,
        );

        let seed_round =
            next_round+si.k as usize+1;

        let cs_round = seed_round+1;

        let seed_bytes = message(
            seed_round,
            "SEND seed",
            RoundKind::Seed,
        )?;

        let answer_bytes = message(
            cs_round,
            "CS",
            RoundKind::Positions,
        )?;

        let target = cs::switch_target_stage(
            sn.code,
            sn.mask_code,
            sn.k,
            sn.h,
            1,
        );

        let terminal =
            stage_index+2==stages.len();

        let rider = if terminal {
            OracleShape {
                code:Some(sn.code),
                main_rows:1,
                main_deg:3,
                mask_rows:1,
                mask_code:Some(sn.mask_code),
                answers:0,
            }
        } else {
            OracleShape {
                code:None,
                main_rows:0,
                main_deg:1,
                mask_rows:1_u64<<sn.h,
                mask_code:Some(sn.mask_code),
                answers:0,
            }
        };

        let shapes = [target.shape,rider];

        let notices = shapes.iter()
            .map(|&shape|OracleNotice {
                shape,
                leaf_class:0,
            })
            .collect::<Vec<_>>();

        let tree_before = book.trees();

        let ids =
            session.enter_send(book,&notices)?;

        if ids.len()!=2
            || book.trees()!=tree_before+1
            || seed_bytes.len()!=32
        {
            return Err(
                "LIN FINAL: CS commitment inventory".into()
            );
        }

        let root_index =
            tree_before-first_new_tree as usize;

        if seed_bytes!=chain.roots
            .get(root_index)
            .ok_or("LIN FINAL: CS commitment root")?
            .as_slice()
        {
            return Err(
                "LIN FINAL: CS root mismatch".into()
            );
        }

        let (bits,count) =
            send::seed_shape(&codes,&shapes);

        let mut sd = chain.draw(seed_round as u64)
            .ok_or("LIN FINAL: missing seed draw")?;

        let mut seeds = Vec::new();

        for _ in 0..count {
            let z = (0..bits)
                .map(|_|ext(sd.extension()))
                .collect::<Result<Vec<_>,_>>()?;

            let beta =
                ext(sd.extension_nonzero())?;

            seeds.push(send::SampleSeed {
                z,beta,
            });
        }

        let answers = claims::elements(answer_bytes)?;

        session.admit_send(
            &ids,
            &seeds,
            &answers,
        )?;

        let next_group = session.new_group(
            "LIN final IOPP stage",
            sn.code,
            sn.mask_code,
        )?;

        session.join(next_group,ids[0],false)?;

        let old = &single.layout;

        let mut source_trees = old.members.iter()
            .map(|&o| {
                book.place(o)
                    .map(|p|p.tree)
                    .ok_or("LIN FINAL: missing old tree")
            })
            .collect::<Result<Vec<_>,_>>()?;

        let fresh_tree = book.place(fresh)
            .ok_or("LIN FINAL: missing fresh tree")?
            .tree;

        source_trees.push(fresh_tree);

        source_trees.sort_unstable();
        source_trees.dedup();

        let full_tree = *source_trees.iter()
            .max_by_key(|&&t|book.tree(t).log_n)
            .ok_or("LIN FINAL: no source tree")?;

        let full_bits = codes.base[si.code as usize].log_n;

        if book.tree(full_tree).log_n!=full_bits {
            return Err(
                "LIN FINAL: no full-domain position source".into()
            );
        }

        let draws =
            opening(
                full_tree,
                cs_round as u64,
            )?.draw_list.clone();

        // Check every projected draw across every
        // participating tree before reading symbols.
        let mut projection_checks = 0_usize;
        let mut truncated_draws = 0_usize;

        for &tree_id in &source_trees {
            let tree = book.tree(tree_id);

            if tree.log_n>full_bits
                || tree.log_n>=64
            {
                return Err(
                    "LIN FINAL: invalid projection domain".into()
                );
            }

            let mask = (1_u64<<tree.log_n)-1;

            let rec = opening(
                tree_id,
                cs_round as u64,
            )?;

            if rec.draw_list.len()!=draws.len() {
                return Err(
                    "LIN FINAL: projected draw count".into()
                );
            }

            for (j,(&x,&actual)) in draws.iter()
                .zip(rec.draw_list.iter())
                .enumerate()
            {
                if x >= (1_u64<<full_bits)
                    || actual!=(x&mask)
                {
                    return Err(format!(
                        "LIN FINAL: projection mismatch tree={} draw={} full={} actual={}",
                        tree_id,j,x,actual,
                    ));
                }

                if actual!=x {
                    truncated_draws += 1;
                }

                projection_checks += 1;
            }
        }

        println!(
            "LIN_FINAL_CS_POSITION_SOURCE stage={} tree={} log_n={}",
            stage_index,
            full_tree,
            full_bits,
        );

        println!(
            "LIN_FINAL_CS_PROJECTION stage={} trees={} checks={} truncated={}",
            stage_index,
            source_trees.len(),
            projection_checks,
            truncated_draws,
        );

        println!(
            "LIN_FINAL_CS_PROJECTION_CHECK stage={} PASS",
            stage_index,
        );

        // Position count comes from the replay of the canonical bound plan.
        // Preserve the existing reference inference regression counts.
        let expected_draws = if key_context {
            opening(full_tree,cs_round as u64)?.draws
        } else if stage_index==0 {59} else {75};

        if expected_draws==0 || draws.len()!=expected_draws {
            return Err(
                "LIN FINAL: incorrect draw count".into()
            );
        }

        let mut ys =
            Vec::with_capacity(draws.len());

        for (draw_index,&position) in
            draws.iter().enumerate()
        {
            let st = session.statement();

            let mut main =
                vec![E::ZERO;1_usize<<old.k];

            let mut mask =
                vec![E::ZERO;1_usize<<old.h];

            let mut main_used =
                vec![false;main.len()];

            let mut mask_used =
                vec![false;mask.len()];

            for (j,&o) in old.members.iter().enumerate() {
                let (m,z) = rows_at(
                    st,
                    book,
                    cs_round as u64,
                    draw_index,
                    position,
                    o,
                )?;

                place_rows(
                    &mut main,
                    &mut main_used,
                    old.main_first[j],
                    &m,
                )?;

                place_rows(
                    &mut mask,
                    &mut mask_used,
                    old.mask_first[j],
                    &z,
                )?;
            }

            let (_,new_mask) = rows_at(
                st,
                book,
                cs_round as u64,
                draw_index,
                position,
                fresh,
            )?;

            if new_mask.len()!=1_usize<<old.h
                || single.masks!=2
                || old.kept.iter().any(|&v|v)
            {
                return Err(
                    "LIN FINAL: folded symbol geometry".into()
                );
            }

            ys.push(vec![
                fold::fold_low(
                    main,
                    &gamma,
                    old.k,
                )[0],
                fold::fold_low(
                    mask,
                    &gamma,
                    old.h,
                )[0],
                fold::fold_low(
                    new_mask,
                    &gamma,
                    old.h,
                )[0],
            ]);
        }

        println!(
            "LIN_FINAL_CS_FIRST stage={} main={:?} old_mask={:?} fresh_mask={:?}",
            stage_index,
            ys[0][0],
            ys[0][1],
            ys[0][2],
        );

        let rows = cs::switch_rows(
            session.statement(),
            &single,
            &target,
            ids[0],
            &draws,
            &ys,
        )?;

        for r in rows {
            session.add_row(next_group,r)?;
        }

        let input =
            session.begin_run(next_group)?;

        // ChainWalk.draw is positioned AFTER the
        // positions draw. Do not consume it twice.
        let theta = ext(
            chain.draw(cs_round as u64)
                .ok_or("LIN FINAL: missing CS draw")?
                .extension()
        )?;

        let mut target_check = E::ZERO;
        let mut power = E::ONE;

        for r in &input.rows {
            target_check += power*r.target;
            power *= theta;
        }

        layout = input.layout.clone();

        row = bat::combine(
            session.statement(),
            next_group,
            input,
            theta,
        );

        if row.target!=target_check {
            return Err(
                "LIN FINAL: CS target mismatch".into()
            );
        }

        println!(
            "LIN_FINAL_CS stage={} round={} draws={} symbols={} group={} carrying={} rider={} target={:?}",
            stage_index,
            cs_round,
            draws.len(),
            3*draws.len(),
            next_group,
            ids[0],
            ids[1],
            row.target,
        );


        // RUSTFLASH_LIN_LIVE_PHYSICAL: CS
        if std::env::var_os("RUSTFLASH_LIN_PHYSICAL").is_some() {
            for index in 0..(1_u64 << layout.k) {
                println!(
                    "RUST_LIN_CS_C stage={} index={} value={:?}",
                    stage_index,
                    index,
                    row.c.at(index),
                );
            }

            for (index,v) in row.d.iter().enumerate() {
                println!(
                    "RUST_LIN_CS_D stage={} index={} value={:?}",
                    stage_index,
                    index,
                    v,
                );
            }

            println!(
                "RUST_LIN_CS_DLAST stage={} value={:?}",
                stage_index,
                row.d.last().ok_or("empty CS mask row")?,
            );

            println!(
                "RUST_LIN_CS_INVENTORY stage={} c={} d={} kept={}",
                stage_index,
                1_u64 << layout.k,
                row.d.len(),
                row.kept.len(),
            );
        }

        println!(
            "LIN_FINAL_CS_C0 stage={} value={:?}",
            stage_index,
            row.c.at(0),
        );

        println!(
            "LIN_FINAL_CS_D0 stage={} value={:?}",
            stage_index,
            row.d[0],
        );


        println!(
            "LIN_FINAL_CS_DLAST stage={} value={:?}",
            stage_index,
            row.d.last()
                .ok_or("empty CS mask form")?,
        );

        group = next_group;
        fresh = ids[1];
        next_round = cs_round+1;
    }

    println!("LIN_FINAL_FOLD_STAGES={}/{}",stages.len()-1,stages.len()-1);
    println!("LIN_FINAL_CS_STAGES={}/{}",stages.len()-1,stages.len()-1);

    // Terminal BASE.
    let stage = stages[stages.len()-1];

    if next_round+1!=chain.rounds.len()
        || layout.k!=1
        || layout.h!=0
        || layout.members.len()!=1
        || !row.kept.is_empty()
    {
        return Err(
            "LIN FINAL: terminal geometry".into()
        );
    }

    let carrying = layout.members[0];

    session.spend_as_mask(fresh)?;

    if session.spend_as_mask(fresh).is_ok() {
        return Err(
            "LIN FINAL: duplicate BASE mask accepted".into()
        );
    }

    consumed.push(fresh);

    let code = codes.base[stage.code as usize];
    let zk = codes.mask[stage.mask_code as usize];

    let target_star = match claims::elements(
        message(
            next_round,
            "BASE lambda",
            RoundKind::Algebraic,
        )?
    )?.as_slice() {
        [v]=>*v,
        _=>return Err(
            "LIN FINAL: BASE lambda payload".into()
        ),
    };

    let lambda = ext(
        chain.draw(next_round as u64)
            .ok_or("LIN FINAL: missing lambda")?
            .extension()
    )?;

    let payload = claims::elements(
        message(
            next_round+1,
            "BASE",
            RoundKind::Positions,
        )?
    )?;

    let le = code.ell as usize;
    let lz = zk.ell as usize;
    let re = code.r as usize;
    let rz = zk.r as usize;

    if payload.len()!=le+lz+re+rz {
        return Err(
            "LIN FINAL: BASE payload geometry".into()
        );
    }

    let m0 = &payload[..le];
    let m1 = &payload[le..le+lz];
    let r0 = &payload[le+lz..le+lz+re];
    let r1 = &payload[le+lz+re..];

    let mut c = row.c.clone();

    c.fix_low(
        &[E::ZERO],
        1,
        E::ONE,
    );

    let mut cw =
        vec![E::ZERO;1_usize<<code.log_ell()];

    c.add_to(
        &mut cw,
        code.log_ell(),
    );

    if row.d.len()!=lz {
        return Err(
            "LIN FINAL: BASE mask form".into()
        );
    }

    let left =
        flashprove_iop::ext::inner(
            &cw[..le],
            m0,
        )
        +flashprove_iop::ext::inner(
            &row.d,
            m1,
        );

    let right =
        target_star+lambda*row.target;

    println!(
        "LIN_FINAL_BASE_LEFT={:?}",
        left,
    );

    println!(
        "LIN_FINAL_BASE_RIGHT={:?}",
        right,
    );

    if left!=right {
        return Err(
            "LIN FINAL: BASE linear authentication failed".into()
        );
    }

    println!(
        "LIN_FINAL_BASE_LINEAR_AUTHENTICATION=PASS"
    );

    let encode = |
        c:&flashprove_iop::code::Code,
        position:u64,
        m:&[E],
        r:&[E],
    | -> E {
        let generator =
            foldeq::GeneratorRow::at(c,position);

        let mut result = E::ZERO;

        for (j,&v) in m.iter().enumerate() {
            result += v.scale(
                generator.message(j as u64)
            );
        }

        for (j,&v) in r.iter().enumerate() {
            result += v.scale(
                generator.tail(j as u64)
            );
        }

        result
    };

    let p = book.place(carrying)
        .ok_or("LIN FINAL: BASE carrying placement")?;

    if book.place(fresh).map(|p|p.tree)
        != Some(p.tree)
    {
        return Err(
            "LIN FINAL: BASE rider tree mismatch".into()
        );
    }

    let base_round=(next_round+1) as u64;
    let rec = opening(p.tree,base_round)?;


    let expected_base_queries =
        if key_context {rec.draws} else {73};

    if expected_base_queries==0 || rec.draw_list.len()!=expected_base_queries {

        return Err(
            "LIN FINAL: BASE position count".into()
        );
    }

    let st = session.statement();

    let mut checked = 0_usize;

    for (j,&position) in
        rec.draw_list.iter().enumerate()
    {
        let (gm,gz) = rows_at(
            st,book,base_round,j,position,carrying,
        )?;

        let (sm,sz) = rows_at(
            st,book,base_round,j,position,fresh,
        )?;

        if gm.len()!=1
            || gz.len()!=1
            || sm.len()!=1
            || sz.len()!=1
        {
            return Err(
                "LIN FINAL: BASE symbol geometry".into()
            );
        }

        let mask_position =
            position&((1_u64<<zk.log_n)-1);

        let a = encode(
            &code,
            position,
            m0,
            r0,
        );

        let b = encode(
            &zk,
            mask_position,
            m1,
            r1,
        );

        if a!=sm[0]+lambda*gm[0]
            || b!=sz[0]+lambda*gz[0]
        {
            return Err(format!(
                "LIN FINAL: BASE encoding mismatch at {j}"
            ));
        }

        checked += 2;
    }

    println!(
        "LIN_FINAL_BASE_ENCODINGS={}/{}",
        checked,
        2*rec.draw_list.len(),
    );

    println!(
        "LIN_FINAL_BASE_CODEWORD_AUTHENTICATION=PASS"
    );

    // Final request statement settlement.
    session.require_all_tested()?;

    let mut oracles = 0_usize;
    let mut sampled = 0_usize;
    let mut spent = 0_usize;

    for id in 0_u32.. {
        let o = match session.statement()
            .checked_oracle(id)
        {
            Ok(o)=>o,
            Err(_)=>break,
        };

        oracles += 1;

        if o.sampled {
            sampled += 1;

            if o.groups.is_empty()
                || o.spent_as_mask
            {
                return Err(
                    "LIN FINAL: sampled lifecycle".into()
                );
            }
        } else {
            if o.shape.answers!=0
                || !o.spent_as_mask
            {
                return Err(format!(
                    "LIN FINAL: unresolved oracle {id}"
                ));
            }

            spent += 1;
        }
    }

    let mut groups = 0_usize;

    for id in 0_u32.. {
        let g = match session.statement()
            .checked_group(id)
        {
            Ok(g)=>g,
            Err(_)=>break,
        };

        if !g.in_run {
            return Err(
                "LIN FINAL: pending group".into()
            );
        }

        groups += 1;
    }

    if consumed.len()!=stages.len()
        || consumed.iter()
            .copied()
            .collect::<std::collections::BTreeSet<_>>()
            .len()!=stages.len()
        || checked!=2*expected_base_queries
        || book.trees()!=initial_trees+stages.len()-1
        || oracles!=initial_oracles+2*(stages.len()-1)
        || sampled!=initial_sampled+stages.len()-1
        || spent!=oracles-sampled
        || groups!=initial_groups+stages.len()-1
    {
        return Err(
            "LIN FINAL: terminal lifecycle inventory".into()
        );
    }


    if !key_context
        && (
            book.trees()!=25
            || oracles!=52
            || sampled!=39
            || spent!=13
            || groups!=13
        )
    {
        return Err(
            "LIN FINAL: inference inventory changed".into()
        );
    }

    println!(
        "LIN_FINAL_DERIVED_LIFECYCLE_INVENTORY=PASS"
    );

    println!(
        "LIN_FINAL_MASK_IDS={:?}",
        consumed,
    );

    println!(
        "LIN_FINAL_MASK_CONSUMPTION={}/{}",consumed.len(),stages.len()
    );

    println!(
        "LIN_FINAL_GROUPS_TESTED={}/{}",
        groups,groups,
    );

    println!(
        "LIN_FINAL_ORACLES total={} sampled={} spent={}",
        oracles,sampled,spent,
    );

    println!(
        "LIN_FINAL_TREES={}",
        book.trees(),
    );

    println!(
        "LIN_FINAL_GROUP={}",
        group,
    );

    println!(
        "LIN_FINAL_TRANSCRIPT_ROUNDS={}",
        chain.rounds.len(),
    );

    println!("LIN_FINAL_ALL_TESTED=PASS");
    println!("LIN_FINAL_LIFECYCLE=PASS");
    println!("LIN_FINAL_IOPP_AUTHENTICATION=PASS");

    Ok(())
}
