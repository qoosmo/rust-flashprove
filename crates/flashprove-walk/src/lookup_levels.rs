//! Request lookup product-tree execution.
//! Upstream: readProductLevelRounds(), handDown(),
//! forestPad(), orderForestRange().
//!
//! Constructs actual hidden affine equations.
//! Does not discharge them against committed masks.

use flashprove_field::Ext3 as E;
use flashprove_iop::hidden::{reduce_mask_only, Affine, HiddenSlots};
use flashprove_iop::psc::{self, Weight};

use crate::psc_channel::PscChannel;
use crate::ChainWalk;

pub struct LookupState {
    pub slots: HiddenSlots,
    pub equations: Vec<Affine>,
    pub next_slot: u32,
    pub at: usize,
    pub key_root: u32,
    pub plane_roots: Vec<u32>,
}

pub struct ProductClaim {
    pub rho: Vec<E>,
    pub claim: Affine,
}

pub(crate) fn eq_index(point: &[E], index: usize) -> E {
    point.iter().enumerate().fold(E::ONE, |v, (j, &x)| {
        let bit = point.len() - 1 - j;

        v * if (index >> bit) & 1 == 0 {
            E::ONE - x
        } else {
            x
        }
    })
}

pub(crate) fn default_order(mu: usize) -> Vec<usize> {
    (0..mu).rev().collect()
}

pub(crate) fn forest_range_order(mu: usize, rk: usize) -> Result<Vec<usize>, &'static str> {
    if mu < rk + 9 {
        return Err("LEVEL: invalid range order");
    }

    let mut order = Vec::with_capacity(mu);

    for v in [2, 1, 0, 5, 4, 3, 8, 7, 6] {
        order.push(rk + v);
    }

    order.extend((rk + 9..mu).rev());
    order.extend((0..rk).rev());

    validate_order(mu, &order)?;

    Ok(order)
}

fn validate_order(mu: usize, order: &[usize]) -> Result<(), &'static str> {
    if order.len() != mu {
        return Err("LEVEL: wrong permutation length");
    }

    let mut seen = vec![false; mu];

    for &v in order {
        if v >= mu || seen[v] {
            return Err("LEVEL: invalid permutation");
        }

        seen[v] = true;
    }

    Ok(())
}

pub(crate) fn draw_point(
    chain: &ChainWalk,
    at: usize,
    name: &str,
    count: usize,
) -> Result<Vec<E>, String> {
    let r = chain
        .rounds
        .get(at)
        .ok_or("LEVEL: missing challenge round")?;

    if r.name != name || r.message_bytes != 0 {
        return Err(format!(
            "LEVEL: expected {name}, got {} at round {} bytes={}",
            r.name, r.round, r.message_bytes
        ));
    }

    let mut draw = chain.draw(r.round).ok_or("LEVEL: missing draw")?;

    (0..count)
        .map(|_| draw.extension().map_err(|e| e.to_string()))
        .collect()
}

pub(crate) fn level(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    input: &ProductClaim,
    order: &[usize],
) -> Result<ProductClaim, String> {
    let mu = input.rho.len();

    validate_order(mu, order)?;

    let first_slot = state.next_slot;
    let first_round = state.at;

    let weights = order
        .iter()
        .map(|&v| Weight::equality(input.rho[mu - 1 - v], 3))
        .collect::<Result<Vec<_>, _>>()?;

    let target = state.slots.public_part(&input.claim)?;

    let mut channel = PscChannel::new(proof, chain, state.at)?;

    let reduction = psc::reduce(&mut channel, &weights, target, 2, 2, 0, |_, v| {
        Ok(vec![v[0] * v[1]])
    })?;

    if reduction.point.len() != mu
        || reduction.ends.len() != 2
        || reduction.fresh_hp.len() != 2 * mu + 3
    {
        return Err("LEVEL: unexpected PSC output shape".into());
    }

    let left = first_slot
        .checked_add(reduction.fresh_hp.len() as u32)
        .ok_or("LEVEL: slot overflow")?;

    let right = left + 1;

    let (row, next_slot) =
        reduce_mask_only(&mut state.slots, first_slot, &input.claim, &reduction)?;

    if next_slot != first_slot + (2 * mu + 5) as u32 || next_slot != right + 1 {
        return Err("LEVEL: wrong slot accounting".into());
    }

    // Restore the logical coordinate order.
    // C++: r[mu - 1 - v] = challenge.
    let mut r = vec![E::ZERO; mu];

    for (j, &v) in order.iter().enumerate() {
        r[mu - 1 - v] = reduction.point[j];
    }

    let line_at = channel.next_index();

    let tau = draw_point(chain, line_at, "LINE", 1)?[0];

    let mut claim = Affine::default();

    claim.add_scaled(&Affine::slot(left), E::ONE - tau);

    claim.add_scaled(&Affine::slot(right), tau);

    let mut rho = Vec::with_capacity(mu + 1);
    rho.push(tau);
    rho.extend(r);

    // Independent check of LINE's public component.
    let direct = (E::ONE - tau) * reduction.ends[0] + tau * reduction.ends[1];

    if state.slots.public_part(&claim)? != direct {
        return Err("LEVEL: LINE propagation mismatch".into());
    }

    let equation = state.slots.materialize(&row)?;

    if equation.coefficients.is_empty() {
        return Err("LEVEL: empty mask equation".into());
    }

    state.next_slot = next_slot;
    state.at = line_at + 1;
    state.equations.push(row);

    if state.at != first_round + mu + 4 {
        return Err("LEVEL: transcript accounting mismatch".into());
    }

    println!(
        "LKP_LEVEL mu={} rounds={}-{} slots={}-{} mask_terms={} constant={:?}",
        mu,
        first_round + 1,
        state.at,
        first_slot,
        state.next_slot,
        equation.coefficients.len(),
        equation.constant
    );

    Ok(ProductClaim { rho, claim })
}

/// Completed key and table product reductions.
/// The equations remain outstanding masked relations.
pub struct ProductReduction {
    pub key: ProductClaim,
    pub table: ProductClaim,
}

/// Feed-forward product-tree traversal shared by G0
/// and G1.
///
/// The transcript cursor is absolute. Slot indices
/// remain local to the segment.
pub fn reduce_products(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    forest: &flashprove_iop::lookup_forest::Forest,
) -> Result<ProductReduction, String> {
    let v = forest.key_variables() as usize;
    let d = forest.table_variables() as usize;
    let rk = forest.rk as usize;

    let spec = crate::native_model_lookup::LookupSpec::forest(
        forest.key_variables(),
        forest.table_variables(),
        true,
    );
    let (roots, _, _) = spec.validate()?;
    let roots = roots as usize;
    let plane_bits = spec.mu as usize;
    let table_width = d + plane_bits;
    let relations = roots - 1;

    if state.plane_roots.len() != roots
        || state.equations.len() != relations
        || state.next_slot as usize != 6 * relations + 1
        || state.key_root != 4
    {
        return Err("PRODUCT: invalid initial tie state".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    let start_index = state.at;
    let start_slot = state.next_slot as usize;
    let start_equations = state.equations.len();

    let mut plane_point = draw_point(chain, state.at, "JOIN", plane_bits)?;

    state.at += 1;

    plane_point.reverse();

    let mut table_claim = Affine::default();

    for (j, &root) in state.plane_roots.iter().enumerate() {
        table_claim.add_scaled(&Affine::slot(root), eq_index(&plane_point, j));
    }

    let mut table = ProductClaim {
        rho: plane_point,
        claim: table_claim,
    };

    let mut key = ProductClaim {
        rho: Vec::new(),
        claim: Affine::slot(state.key_root),
    };

    // Key forest.
    for mu in 0..v {
        let order = if mu + 1 == v {
            forest_range_order(mu, rk)?
        } else {
            default_order(mu)
        };

        println!("LKP_KEY_LEVEL level={} order={:?}", mu, order);

        key = level(proof, chain, state, &key, &order)?;
    }

    let key_slots: usize = (0..v).map(|mu| 2 * mu + 5).sum();

    let key_rounds: usize = (0..v).map(|mu| mu + 4).sum();

    if key.rho.len() != v
        || state.next_slot as usize != start_slot + key_slots
        || state.at != start_index + 1 + key_rounds
        || state.equations.len() != start_equations + v
    {
        return Err("PRODUCT: key forest accounting".into());
    }

    println!(
        "LKP_KEY_LEVELS_OK levels={} slots={} next_round={} equations={}",
        v,
        state.next_slot,
        state.at + 1,
        state.equations.len(),
    );

    println!(
        "FF_KEY_PRODUCT start_round={} levels={} slots={} equations={} next_round={}",
        start_index + 1,
        v,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    // Table forest.
    for l in 0..d {
        let mu = plane_bits + l;

        println!("LKP_TABLE_LEVEL level={} mu={}", l, mu);

        table = level(proof, chain, state, &table, &default_order(mu))?;
    }

    let table_slots: usize = (plane_bits..table_width).map(|mu| 2 * mu + 5).sum();

    let table_rounds: usize = (plane_bits..table_width).map(|mu| mu + 4).sum();

    if table.rho.len() != table_width
        || state.next_slot as usize != start_slot + key_slots + table_slots
        || state.at != start_index + 1 + key_rounds + table_rounds
        || state.equations.len() != start_equations + v + d
    {
        return Err("PRODUCT: table forest accounting".into());
    }

    state.slots.require_initialized(state.next_slot as usize)?;

    println!(
        "LKP_PRODUCT_LEVELS_OK key={} table={} slots={} equations={} next_round={}",
        v,
        d,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    println!(
        "FF_TABLE_PRODUCT start_round={} levels={} slots={} equations={} next_round={}",
        start_index + 1,
        d,
        state.next_slot,
        state.equations.len(),
        state.at + 1,
    );

    println!("LKP_KEY_END point={:?} claim={:?}", key.rho, key.claim,);

    println!(
        "LKP_TABLE_END point={:?} claim={:?}",
        table.rho, table.claim,
    );

    println!("LKP_PRODUCT_SCOPE=NATIVE_EQUATION_RECONSTRUCTION_NOT_CPP_DIFFERENTIAL_OR_VERDICT");

    Ok(ProductReduction { key, table })
}

/// Public parameters for the terminal lookup
/// relations of a feed-forward segment.
pub struct PlaneInput<'a> {
    pub theta: E,
    pub alpha: E,
    pub u3_length: u64,
    pub padding_keys: u64,
    pub forest: &'a flashprove_iop::lookup_forest::Forest,
    pub log_rows: u32,
}

/// Outstanding leaf and plane equations.
///
/// No committed-array or mask obligation
/// is discharged by this reconstruction.
pub struct PlaneReduction {
    pub leaves: crate::lookup_leaves::LookupLeaves,
    pub rows0: Vec<E>,
    pub rows1: Vec<E>,
    pub counts: Vec<E>,
    pub claims: flashprove_iop::lookup_u3::PlaneClaims,
}

/// Terminal feed-forward lookup reduction shared
/// across the two H821 feed-forward segments.
pub fn reduce_planes(
    proof: &[u8],
    chain: &ChainWalk,
    state: &mut LookupState,
    table: &ProductClaim,
    input: PlaneInput<'_>,
) -> Result<PlaneReduction, String> {
    use flashprove_iop::lookup_planes::{count_weights, real_key_count, PlaneWeights};

    let start_at = state.at;
    let forest = input.forest;
    let d = forest.table_variables() as usize;
    let columns = forest.plane_columns(input.log_rows)?;
    let suffix = 3 * columns;
    let offsets = flashprove_iop::lookup_u3::PlaneOffsets::from_tail(input.u3_length, columns)?;
    let log_rows = input.log_rows as usize;
    let kt = forest.kt as usize;
    let ck = forest.ck as usize;

    let leaves = crate::lookup_leaves::run_generic(proof, chain, state, table, d)?;
    let w0 = PlaneWeights::new(&leaves.pending_leaf.point, kt, ck, log_rows)?;
    let w1 = PlaneWeights::new(&leaves.bit_point, kt, ck, log_rows)?;
    let rows0 = w0.row_weights();
    let rows1 = w1.row_weights();
    let calls = forest.iota.len();
    let cols0 = w0.column_weights(calls, ck)?;
    let cols1 = w1.column_weights(calls, ck)?;
    let counts = count_weights(log_rows)?;

    for weights in [&rows0, &rows1, &cols0, &cols1] {
        if weights
            .iter()
            .copied()
            .fold(E::ZERO, |sum, weight| sum + weight)
            != E::ONE
        {
            return Err("PLANES: invalid equality weights".into());
        }
    }

    println!(
        "LKP_PLANE_WEIGHTS_OK rows={} columns={columns} tables=3 u3_entries={suffix}",
        rows0.len(),
    );
    let count_target = real_key_count(forest.key_variables(), input.padding_keys)?;
    println!("LKP_PLANE_COUNT target={count_target}");

    let tables = flashprove_iop::lookup_tables::evaluate_reference(
        &leaves.pending_leaf.point,
        input.theta,
        input.alpha,
    )?;

    if tables.tables.len() != 8 {
        return Err("FF PLANES: table inventory".into());
    }

    for (c, value) in tables.tables.iter().enumerate() {
        println!("LKP_PUBLIC_MLE call={} value={:?}", c, value);
    }

    let array_coefficient = leaves.pending_leaf.array_scale * tables.leaves_a;

    println!("LKP_PUBLIC_SHIFTED_ROW={:?}", tables.shifted_row);

    println!("LKP_LEAVES_A={:?}", tables.leaves_a);

    println!("LKP_LEAF_ARRAY_COEFFICIENT={array_coefficient:?}");

    println!("LKP_PUBLIC_TABLES_OK calls=8 mle_evaluated=8 u3_binding_pending=1");

    let claims = flashprove_iop::lookup_u3::claims(
        &offsets,
        leaves.pending_leaf.mask_part.clone(),
        array_coefficient,
        leaves.bit_slot,
        &cols0,
        &cols1,
        count_target,
    )?;

    println!(
        "LKP_U3_OFFSETS tb0={} tb1={} tp={} total={}",
        offsets.tb0, offsets.tb1, offsets.tp, offsets.total,
    );

    let mut support = std::collections::BTreeSet::new();

    for (name, eq) in [
        ("leaves", &claims.leaves),
        ("bits", &claims.bits),
        ("count", &claims.count),
    ] {
        let masks = eq.materialize_masks(&state.slots)?;

        if eq.entries.len() as u64 != columns {
            return Err("U3: unexpected reference term count".into());
        }

        for &j in eq.entries.keys() {
            if j >= input.u3_length || !support.insert(j) {
                return Err("FF PLANES: invalid U3 support".into());
            }
        }

        println!(
            "LKP_U3_CLAIM name={} array_terms={} mask_terms={} constant={:?}",
            name,
            eq.entries.len(),
            masks.coefficients.len(),
            masks.constant,
        );
    }

    if support.len() as u64 != suffix {
        return Err("FF PLANES: incomplete support".into());
    }

    for (j, actual) in support.into_iter().enumerate() {
        let expected = offsets.tb0 + j as u64;

        if actual != expected {
            return Err("FF PLANES: noncontiguous U3 tail".into());
        }
    }

    println!(
        "LKP_U3_CLAIMS_OK equations=3 array_terms={suffix} mask_slots={}",
        state.next_slot
    );

    println!("LKP_U3_SCOPE=LOGICAL_RELATIONS_RECONSTRUCTED_PHYSICAL_BINDING_PENDING");

    println!(
        "FF_PLANE_REDUCTION start_round={} next_round={} slots={} equations={} u3_length={} plane_entries={} bit_slot={}",
        start_at + 1,
        state.at + 1,
        state.next_slot,
        state.equations.len(),
        input.u3_length,
        suffix,
        leaves.bit_slot,
    );

    Ok(PlaneReduction {
        leaves,
        rows0,
        rows1,
        counts,
        claims,
    })
}

/// Diagnostic records for exact comparison with a pinned feed-forward forest.
pub(crate) fn trace_feed_forward_forest(
    group: &str,
    state: &LookupState,
    products: &ProductReduction,
    planes: &PlaneReduction,
) {
    let emit = |kind: &str, row: usize, index: u64, value: E| {
        let [a, b, c] = value.0.map(|limb| limb.value());
        println!("{group}_FOREST_RUST {kind} {row} {index} {a} {b} {c}");
    };
    let affine = |row: usize, form: &Affine| {
        emit("constant", row, 0, form.constant);
        for (&index, &value) in &form.slots {
            emit("slot", row, index.into(), value);
        }
    };
    for (row, point) in [
        &products.key.rho,
        &products.table.rho,
        &planes.leaves.pending_leaf.point,
        &planes.leaves.bit_point,
    ]
    .into_iter()
    .enumerate()
    {
        for (index, &value) in point.iter().enumerate() {
            emit("point", row, index as u64, value);
        }
    }
    for (row, form) in state.equations.iter().enumerate() {
        affine(row, form);
    }
    for (offset, form) in [
        &planes.claims.leaves,
        &planes.claims.bits,
        &planes.claims.count,
    ]
    .into_iter()
    .enumerate()
    {
        let row = state.equations.len() + offset;
        affine(row, &form.hidden);
        for (&index, &value) in &form.entries {
            emit("u3", row, index, value);
        }
    }
}

pub fn run(
    proof: &[u8],
    chain: &ChainWalk,
    mut state: LookupState,
    policy: &[u8],
    kl: &[u8],
    request: &[u8],
    statement: &[u8],
) -> Result<
    (
        flashprove_iop::req_equation::ReqEquation,
        crate::model_weight_pending::PendingWeight,
    ),
    String,
> {
    if state.next_slot != 187
        || state.at != 97
        || state.equations.len() != 31
        || state.plane_roots.len() != 32
    {
        return Err("LEVEL: invalid initial tie state".into());
    }

    let (forest, placed) = crate::lookup_public::reconstruct_placed(policy)?;
    let model_plan = flashprove_iop::model_plan::ModelPlan::reference(policy, 0)?;

    let ProductReduction { key, table } = reduce_products(proof, chain, &mut state, &forest)?;

    let theta = draw_point(chain, 2, "LKP shift", 1)?[0];

    let alpha = draw_point(chain, 3, "LKP", 1)?[0];

    let PlaneReduction {
        leaves,
        rows0,
        rows1,
        counts,
        claims: plane_claims,
    } = reduce_planes(
        proof,
        chain,
        &mut state,
        &table,
        PlaneInput {
            theta,
            alpha,
            u3_length: model_plan.total,
            padding_keys: forest.padding_count()?,
            forest: &forest,
            log_rows: crate::native_model_smallness::policy_number(policy, "lmb")? as u32,
        },
    )?;

    let context = crate::native_model_smallness::policy_number(policy, "lt")?;
    let join = flashprove_iop::lookup_join::JoinGeometry::new(&forest, &key.rho, 2, context)?;

    let mut total_columns = 0_usize;

    for c in &join.calls {
        let columns = c.column_weights()?;
        let layers = c.layer_weights()?;
        let tokens = c.token_weights()?;

        for w in [&columns, &layers, &tokens] {
            if w.iter().copied().fold(E::ZERO, |a, b| a + b) != E::ONE {
                return Err("JOIN: invalid local weights".into());
            }
        }

        total_columns += columns.len();

        println!(
            "LKP_JOIN_CALL call={} local_bits={} layers={} columns={} tokens={} factor={:?}",
            c.call,
            c.point.len(),
            layers.len(),
            columns.len(),
            tokens.len(),
            c.factor
        );
    }

    let public_prefix = join.public_prefix(theta, alpha, forest.pad_key(0, theta)?);

    println!("LKP_JOIN_EMPTY_WEIGHT={:?}", join.empty_weight);

    println!("LKP_JOIN_PUBLIC_PREFIX={public_prefix:?}");

    println!(
        "LKP_JOIN_GEOMETRY_OK calls={} columns={} key_bits={}",
        join.calls.len(),
        total_columns,
        key.rho.len()
    );

    let partial =
        crate::lookup_padding_join::run(&forest, &placed, &join, theta, alpha, &key.claim, None)?;

    let partial_masks = state.slots.materialize(&partial.start)?;

    println!(
        "LKP_JOIN_PARTIAL_MASK_TERMS={}",
        partial_masks.coefficients.len()
    );

    println!("LKP_JOIN_SCOPE=PUBLIC_PADDING_COMPLETE_MODEL_LINES_AND_TOKEN_CLAIM_PENDING");

    let model = crate::model_lines::run(policy, kl, &placed, &join)?;

    let mut partial_join = flashprove_iop::lookup_u3::U3Equation::new(partial.start.clone());

    partial_join.add_scaled(&model, E::ONE);

    println!(
        "MODEL_JOIN_PARTIAL array_terms={} mask_terms={} constant={:?}",
        partial_join.entries.len(),
        state
            .slots
            .materialize(&partial_join.hidden)?
            .coefficients
            .len(),
        partial_join.hidden.constant
    );

    println!("MODEL_JOIN_SCOPE=ALL_LINES_RECONSTRUCTED_TOKEN_AND_STACK_PENDING");

    let tokens = crate::model_token::run(
        proof,
        chain,
        &mut state,
        &key.rho,
        forest.dt as usize,
        policy,
        0,
    )?;

    // JF also subtracts the starting claim
    // of TSC(zt).
    partial_join
        .hidden
        .add_scaled(&Affine::slot(tokens.tt.claim_slot), E::ZERO - E::ONE);

    println!(
        "MODEL_STACK_INPUT_READY next_slot={} next_round={} join_array_terms={} kt_slots={}",
        state.next_slot,
        state.at + 1,
        partial_join.entries.len(),
        tokens.kt.slots.len()
    );

    println!("MODEL_TOKEN_SCOPE=PSC_RECONSTRUCTION_NORM_BINDINGS_AND_STACK_PENDING");

    let mut stack = crate::model_stack::run_policy(
        proof,
        chain,
        &mut state,
        &partial_join,
        &tokens.kt,
        policy,
        0,
    )?;

    println!(
        "MODEL_STACK_STATE_READY weight_claims={} virtual_values={} array_terms={}",
        32,
        3,
        stack.pending.entries.len()
    );

    let scales =
        flashprove_iop::model_access::LayerScales::parse_for_layers(kl, stack.geometry.layers)?;

    let panels = crate::model_panels::run(&placed, &join, &scales, &tokens, &mut stack)?;

    let stack_masks = stack.pending.materialize_masks(&state.slots)?;

    println!(
        "MODEL_STACK_ROW_RECONSTRUCTED panels={} array_terms={} mask_terms={} constant={:?}",
        panels.panels.len(),
        stack.pending.entries.len(),
        stack_masks.coefficients.len(),
        stack_masks.constant
    );

    let bindings =
        crate::model_panel_bindings::run(&model_plan, &placed, &join, &tokens, &stack, &panels)?;

    let a_masks = bindings.a.materialize_masks(&state.slots)?;

    let b_masks = bindings.b.materialize_masks(&state.slots)?;

    println!(
        "MODEL_ENDPOINT_A array_terms={} mask_terms={} constant={:?}",
        bindings.a.entries.len(),
        a_masks.coefficients.len(),
        a_masks.constant
    );

    println!(
        "MODEL_ENDPOINT_B array_terms={} mask_terms={} constant={:?}",
        bindings.b.entries.len(),
        b_masks.coefficients.len(),
        b_masks.constant
    );

    println!(
        "MODEL_ENDPOINT_BINDINGS_READY equations=2 stack_equation=1 next_round={} next_slot={}",
        state.at + 1,
        state.next_slot
    );

    let gated = crate::model_gated::run(
        proof,
        chain,
        &mut state,
        &model_plan,
        &key.rho,
        forest.dt as usize,
        &tokens,
        &stack,
    )?;

    // Retain the six equations as logical forms.
    // Final upstream claim ordering is still
    // reconstructed separately.
    let gated_rows = [
        flashprove_iop::lookup_u3::U3Equation::new(gated.h1.row.clone()),
        gated.h1.left_binding.clone(),
        gated.h1.right_binding.clone(),
        flashprove_iop::lookup_u3::U3Equation::new(gated.h2.row.clone()),
        gated.h2.left_binding.clone(),
        gated.h2.right_binding.clone(),
    ];

    for (i, row) in gated_rows.iter().enumerate() {
        let masks = row.materialize_masks(&state.slots)?;

        println!(
            "MODEL_GATED_ROW id={} array_terms={} mask_terms={} constant={:?}",
            i,
            row.entries.len(),
            masks.coefficients.len(),
            masks.constant
        );
    }

    println!("MODEL_GATED_SCOPE=RECONSTRUCTED_SIX_EQUATIONS_FINAL_BATCHING_PENDING");

    let semantics = crate::model_semantics::run(&model_plan, policy, &scales, &tokens, &state)?;

    println!(
        "MODEL_SEMANTICS_READY equations={} gated_equations=6",
        semantics.all().len()
    );

    let weight_merge = crate::model_weight_merge::run(proof, chain, &mut state, &stack, policy)?;

    println!(
        "MODEL_WEIGHT_MERGE_READY claims={} outgoing_slot={} next_round={}",
        weight_merge.claim_slots.len(),
        weight_merge.outgoing_slot,
        state.at + 1
    );

    let mut weight_factors =
        crate::model_weight_factors::run(policy, &placed, &join, &panels, &stack, &weight_merge)?;

    println!(
        "MODEL_WEIGHT_FACTORS_READY constructed={} pending={} gamma_rows={}",
        weight_factors.claims.len(),
        weight_factors.missing.len(),
        weight_factors.gamma.len()
    );

    crate::model_weight_dense::run(
        crate::model_weight_dense::DenseInputs {
            policy,
            placed: &placed,
            join: &join,
            scales: &scales,
            tokens: &tokens,
            stack: &stack,
            merge: &weight_merge,
        },
        &mut weight_factors,
    )?;

    println!(
        "MODEL_DENSE_FACTORS_READY constructed={} pending={} gamma_rows={}",
        weight_factors.claims.len(),
        weight_factors.missing.len(),
        weight_factors.gamma.len()
    );

    let embedding_unit = weight_factors
        .layout
        .unit(12, stack.geometry.layers as u32)?;
    let vocabulary = weight_factors.layout.units[embedding_unit].groups[0].r;
    let request_tokens = crate::model_embedding::RequestTokens::decode_for_context(
        request,
        vocabulary,
        tokens.tt.point.len() as u32,
    )?;

    request_tokens.bind_statement(request, statement, vocabulary)?;

    crate::model_embedding::complete(&request_tokens, &tokens, &weight_merge, &mut weight_factors)?;

    let embedding_row =
        crate::model_embedding::stream_binding(&model_plan, &tokens, weight_merge.embedding_slot)?;

    let embedding_masks = embedding_row.materialize_masks(&state.slots)?;

    println!(
        "MODEL_EMBEDDING_STREAM_ROW array_terms={} mask_terms={} constant={:?}",
        embedding_row.entries.len(),
        embedding_masks.coefficients.len(),
        embedding_masks.constant
    );

    println!(
        "MODEL_EMBEDDING_READY claims=33 pending=0 outgoing_slot={}",
        weight_merge.outgoing_slot
    );

    let lin_pending = crate::model_weight_pending::build(&weight_factors, &weight_merge)?;

    println!(
        "MODEL_LIN_PENDING_READY rows={} columns={} external_mask_unallocated=1",
        lin_pending.matrix_rows(),
        1_u64 << lin_pending.psi().len()
    );

    let smallness = crate::model_smallness::run(
        proof,
        chain,
        &mut state,
        &model_plan,
        policy,
        usize::try_from(model_plan.table("b-bits-0")?.len)
            .map_err(|_| "SMALLNESS: plane width overflow")?,
    )?;

    println!(
        "MODEL_SMALLNESS_NATIVE_READY matrices={} trits={} next_round={} first_slot={}",
        smallness.plan.matrices.len(),
        smallness.trits.len(),
        state.at + 1,
        smallness.first_slot,
    );

    let digit_forest =
        crate::model_smallness_forest::run(proof, chain, &mut state, &smallness, policy)?;

    println!(
        "MODEL_DIGIT_FOREST_NATIVE_READY equations={} slots={} next_round={} next_slot={}",
        digit_forest.geometry.equations(),
        digit_forest.geometry.slots(),
        state.at + 1,
        state.next_slot
    );

    let smallness_claims = crate::model_smallness_claims::run(
        chain,
        &mut state,
        &model_plan,
        &smallness,
        &digit_forest,
    )?;

    println!(
        "MODEL_SMALLNESS_CLAIMS_READY ties={} bindings={} planned_claims={} next_round={}",
        smallness_claims.ties.len(),
        smallness_claims.bindings.len(),
        smallness_claims.plan.total,
        state.at + 1
    );

    let functional_reads = crate::model_smallness_reads::run(
        &model_plan,
        &smallness,
        &smallness_claims,
        crate::model_smallness_reads::Points {
            tree_key: key
                .rho
                .get(..forest.dt as usize)
                .ok_or("MODEL_READS: forest point shape")?,
            tokens: &tokens,
            gated: &gated,
            bits0: &rows0,
            bits1: &rows1,
            pin: &counts,
        },
    )?;

    println!(
        "MODEL_ALL_SMALLNESS_READY forest={} bindings={} ties={} reads={} u3_entries={} next_round={}",
        digit_forest.geometry.equations(),
        smallness_claims.bindings.len(),
        smallness_claims.ties.len(),
        functional_reads.rows.len(),
        functional_reads.covered_entries,
        state.at+1
    );

    let segment_batch = crate::model_segment_batch::run(crate::model_segment_batch::Inputs {
        state: &state,
        semantics: &semantics,
        gated: &gated_rows,
        planes: [
            &plane_claims.leaves,
            &plane_claims.bits,
            &plane_claims.count,
        ],
        embedding: &embedding_row,
        digit_forest: &digit_forest,
        smallness: &smallness_claims,
        reads: &functional_reads,
        stack: &stack.pending,
        endpoint_a: &bindings.a,
        endpoint_b: &bindings.b,
        merge: &weight_merge.row,
        outgoing_slot: weight_merge.outgoing_slot,
    })?;

    println!(
        "MODEL_SEGMENT_BATCH_READY claims={} u3_coefficients={} next_round={}",
        segment_batch.next,
        segment_batch.row.entries.len(),
        state.at + 1
    );

    // D9-C6.3b.1: first physical equation component.
    // Reference-specific geometry, not yet authenticated
    // through the complete native ReqLayout.
    let physical_masks = state.slots.materialize(&segment_batch.row.hidden)?;

    let u3_size = usize::try_from(model_plan.total).map_err(|_| "MODEL PHYSICAL: U3 size")?;
    let u3_capacity = u3_size
        .checked_next_power_of_two()
        .ok_or("MODEL PHYSICAL: U3 capacity")?;
    let mut physical = crate::model_physical_req::partial_equation(
        &segment_batch.row,
        &physical_masks,
        0,
        u3_size,
        u3_capacity,
        state.next_slot as usize,
    )?;

    println!(
        "MODEL_PHYSICAL_PARTIAL terms={} masks={} target={:?}",
        physical.terms.len(),
        physical.on_masks.len(),
        physical.target
    );

    let u3 = &physical.terms[0];

    let mut nonzero = 0_usize;

    for j in 0..u3_capacity as u64 {
        let v = u3.on_columns.at(j)?;

        let expected = segment_batch
            .row
            .entries
            .get(&j)
            .copied()
            .unwrap_or(E::ZERO);

        if v != expected {
            return Err("MODEL PHYSICAL: U3 conversion mismatch".into());
        }

        if v != E::ZERO {
            nonzero += 1;
        }
    }

    println!(
        "MODEL_PHYSICAL_U3_OK logical={} capacity={} nonzero={}",
        u3_size, u3_capacity, nonzero
    );

    crate::model_physical_req::append_digit_bindings(&mut physical, &smallness_claims, 0)?;

    if physical.terms.len() != 6 {
        return Err("MODEL PHYSICAL: digit term count".into());
    }

    crate::model_physical_req::append_smallness_zz(
        &mut physical,
        &smallness_claims.ties,
        &functional_reads,
        0,
    )?;

    if physical.terms.len() != 8 {
        return Err("MODEL PHYSICAL: smallness ZZ term count".into());
    }

    println!(
        "MODEL_PHYSICAL_ZZ_SMALLNESS_OK ties=9 reads={} terms=2",
        functional_reads.rows.len()
    );

    crate::model_physical_req::append_symbol_ties_plan(
        &mut physical,
        &smallness_claims.ties,
        &smallness.plan,
        smallness_claims.chi,
        0,
    )?;

    if physical.terms.len() != 17 {
        return Err("MODEL PHYSICAL: symbol term count".into());
    }

    println!(
        "MODEL_PHYSICAL_SYMBOLS_OK pk=7 px=2 packed_rows={}",
        smallness
            .plan
            .matrices
            .iter()
            .map(|m| m.rows.div_ceil(3))
            .sum::<usize>()
    );

    crate::model_physical_req::export_full_g0_physical(&physical, &smallness.plan, u3_size)?;
    if u3_size == 167328 {
        crate::model_physical_req::export_physical(&physical)?;
    } else if std::env::var_os("RUSTFLASH_PHYSICAL_DUMP").is_some() {
        return Err("MODEL PHYSICAL: full-size differential exporter not implemented".into());
    }

    for (i, t) in physical.terms.iter().enumerate() {
        println!(
            "MODEL_PHYSICAL_TERM id={} born={} array={} scale={:?}",
            i, t.born, t.array, t.scale
        );
    }

    println!("MODEL_PHYSICAL_DIGIT_BINDINGS_OK claims=4 zz=2 bz=3");

    println!("MODEL_PHYSICAL_SCOPE=SMALLNESS_TERMS_CONSTRUCTED_REMAINING_BINDINGS_PENDING");

    let pending = state.slots.materialize(&leaves.pending_leaf.mask_part)?;

    println!(
        "LKP_PENDING_LEAF mask_terms={} constant={:?} array_scale={:?}",
        pending.coefficients.len(),
        pending.constant,
        leaves.pending_leaf.array_scale
    );

    println!("LKP_FINAL_SCOPE=G0_EQUATION_CONSTRUCTED_ADMISSION_PENDING");

    Ok((physical, lin_pending))
}

#[cfg(test)]
mod tests {
    use super::*;
    use flashprove_field::Fp;

    fn e(v: u64) -> E {
        E::from_base(Fp::from_canonical(v).unwrap())
    }

    #[test]
    fn default_variable_order() {
        assert_eq!(default_order(5), [4, 3, 2, 1, 0]);

        assert!(default_order(0).is_empty());
    }

    #[test]
    fn last_key_level_order() {
        let order = forest_range_order(23, 4).unwrap();

        assert_eq!(
            order,
            [6, 5, 4, 9, 8, 7, 12, 11, 10, 22, 21, 20, 19, 18, 17, 16, 15, 14, 13, 3, 2, 1, 0,]
        );

        assert!(validate_order(23, &order).is_ok());
    }

    #[test]
    fn malformed_order_rejected() {
        assert!(validate_order(3, &[0, 0, 2]).is_err());
        assert!(validate_order(3, &[0, 1, 3]).is_err());
        assert!(validate_order(3, &[0, 1]).is_err());
        assert!(forest_range_order(8, 4).is_err());
    }

    #[test]
    fn high_bit_first_eq_weights() {
        let p = [e(2), e(3)];

        assert_eq!(eq_index(&p, 0), (E::ONE - e(2)) * (E::ONE - e(3)));

        assert_eq!(eq_index(&p, 1), (E::ONE - e(2)) * e(3));

        assert_eq!(eq_index(&p, 2), e(2) * (E::ONE - e(3)));

        assert_eq!(eq_index(&p, 3), e(2) * e(3));

        let sum = (0..4).fold(E::ZERO, |s, i| s + eq_index(&p, i));

        assert_eq!(sum, E::ONE);
    }
}
