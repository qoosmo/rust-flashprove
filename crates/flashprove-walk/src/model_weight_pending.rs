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
    merge.validate_group(model_group)?;

    let total_claims = 32 + usize::from(model_group == 0);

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

    if session.left(4)? != 229 {
        return Err(
            "LIN FIRST: unexpected mask consumption".into()
        );
    }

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

    if first_chain.label != 0x46524d01
        || shared_chain.label != 0x46524d03
        || second_chain.label != 0x46524d04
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
            && o.after_round == 7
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
    for (y,&v) in first.claim.weights.iter().enumerate() {
        if v != E::ZERO {
            dot.add_unit(
                omega,
                Part::Main,
                ol.index(y as u64),
                v,
            );
        }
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
    let mut physical =
        vec![E::ZERO;1_usize<<ol.bits()];

    for u in &dot.units {
        if u.oracle != omega
            || u.part != Part::Main
        {
            return Err(
                "LIN SECOND: invalid Omega coefficient".into()
            );
        }

        physical[u.index as usize] += u.coeff;
    }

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

    session.add_row(first.group,dot)?;

    let g = session.statement()
        .checked_group(first.group)?;

    if g.in_run
        || g.members != vec![4,first.w,omega]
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
