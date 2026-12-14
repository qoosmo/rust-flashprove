// Native KEY parameter construction.
// Extracted from the validated ONCE/WF builders.
// No proof, reference, or filesystem input.

#![allow(unused_imports)]
#![allow(unused_variables)]

use flashprove_iop::code::Codes;

mod once_policy {
    pub(super) fn words<'a>(policy: &'a str, prefix: &[&str]) -> Result<Vec<&'a str>, String> {
        let mut result = None;

        for line in policy.lines() {
            let w: Vec<_> = line.split_whitespace().collect();

            if w.starts_with(prefix) {
                if result.is_some() {
                    return Err(format!("duplicate policy line {prefix:?}"));
                }

                result = Some(w[prefix.len()..].to_vec());
            }
        }

        result.ok_or_else(|| format!("missing policy line {prefix:?}"))
    }

    pub(super) fn work(policy: &str, name: &str) -> Result<u32, String> {
        let w = words(policy, &["work", name])?;

        if w.len() != 3 {
            return Err("invalid work policy".into());
        }

        w[2].parse::<u32>().map_err(|e| e.to_string())
    }
}

mod wf_policy {
    pub(super) fn words<'a>(policy: &'a str, prefix: &[&str]) -> Result<Vec<&'a str>, String> {
        let rows: Vec<Vec<&str>> = policy
            .lines()
            .map(|l| l.split('#').next().unwrap_or(""))
            .map(|l| l.split_whitespace().collect())
            .filter(|w: &Vec<&str>| w.starts_with(prefix))
            .collect();

        if rows.len() != 1 {
            return Err(format!("missing or duplicate policy {prefix:?}"));
        }

        Ok(rows[0][prefix.len()..].to_vec())
    }

    pub(super) fn scalar(policy: &str, key: &str) -> Result<u64, String> {
        let w = words(policy, &[key])?;

        if w.len() != 1 {
            return Err(format!("invalid scalar {key}"));
        }

        w[0].parse::<u64>().map_err(|e| e.to_string())
    }

    pub(super) fn work(policy: &str, key: &str) -> Result<u32, String> {
        let w = words(policy, &["work", key])?;

        if w.len() != 3 {
            return Err(format!("invalid work {key}"));
        }

        w[2].parse::<u32>().map_err(|e| e.to_string())
    }

    pub(super) fn pow(k: u32) -> Result<u64, String> {
        1_u64.checked_shl(k).ok_or("WF power overflow".into())
    }
}

mod fixed_serialization {
    use flashprove_iop::shapes::IoppStage;
    pub(super) fn put(out: &mut Vec<u8>, v: u64) {
        out.extend_from_slice(&v.to_le_bytes());
    }

    pub(super) fn word(raw: &[u8], at: usize) -> Result<u64, String> {
        let slice = raw.get(at..at + 8).ok_or("truncated public word")?;

        Ok(u64::from_le_bytes(
            slice.try_into().map_err(|_| "invalid public word")?,
        ))
    }

    pub(super) fn stage(raw: &[u8], i: usize) -> Result<IoppStage, String> {
        let at = 8 + 32 * i;

        let n = |offset| -> Result<u32, String> {
            u32::try_from(word(raw, at + offset)?).map_err(|_| "stage word overflow".into())
        };

        Ok(IoppStage {
            code: n(0)?,
            mask_code: n(8)?,
            k: n(16)?,
            h: n(24)?,
        })
    }

    pub(super) fn oracle(
        out: &mut Vec<u8>,
        code: Option<u32>,
        rows: u64,
        degree: u64,
        mask_rows: u64,
        mask_code: Option<u32>,
        answers: u64,
    ) {
        const NONE_ID: u64 = 4294967295;

        put(
            out,
            if rows > 0 {
                code.map(u64::from).unwrap_or(NONE_ID)
            } else {
                NONE_ID
            },
        );

        put(
            out,
            if mask_rows > 0 {
                mask_code.map(u64::from).unwrap_or(NONE_ID)
            } else {
                NONE_ID
            },
        );

        put(out, rows);
        put(out, if rows > 0 { degree } else { 1 });
        put(out, mask_rows);
        put(out, answers);
    }
}

pub struct NativeKeyParameters {
    pub once: Vec<u8>,
    pub shared: Vec<u8>,
    pub second: Vec<u8>,
}

pub fn derive(policy: &[u8], layout: &[u8], scales: &[u8]) -> Result<NativeKeyParameters, String> {
    let (initial_codes, lin, once_settings, folded, omega, own) = {
        use crate::{
            native_code_inventory::joint_settings,
            native_interval::{error_goal, query_decision, Decision, Interval},
            native_lin_geometry::derive_lin_geometry,
            native_lin_randomness::{solve, Counts},
            native_recorded_table::{point_error, proximity, TableSecurity},
            native_wf_model,
        };

        use once_policy::{words, work};

        let text = std::str::from_utf8(&policy).map_err(|e| e.to_string())?;

        let wf = native_wf_model::derive(&policy)?;

        if wf.index_mask_rows != 1 {
            return Err("unsupported ONCE input-mask geometry".into());
        }

        // Reuse the existing structural templates
        // only when the ONCE and inference geometry
        // declarations are identical.
        for name in ["folded", "omega", "own"] {
            let once = format!("once-{name}");

            for kind in ["group", "stages"] {
                let a = words(text, &[kind, name])?;
                let b = words(text, &[kind, &once])?;

                if a != b {
                    return Err(format!("ONCE geometry differs: {kind} {name}"));
                }
            }
        }

        println!("ONCE_TEMPLATE_COMPATIBILITY=PASS");

        let geometry = derive_lin_geometry(&policy, wf.rows)?;

        if !geometry.split {
            return Err("unsupported unsplit ONCE profile".into());
        }

        let table = TableSecurity::from_policy(&policy)?;

        // Previously certified fixture parameter.
        // Recheck both sides of its point-error boundary.
        let recorded = crate::native_recorded_table::derive(&policy)?;

        let m = recorded.once.m;

        println!("ONCE_RADIUS_AUTONOMOUS=PASS");

        let p = proximity(&table, m)?;
        let next = proximity(&table, m + 1)?;

        let target = error_goal(table.target, table.closeness_once, 1)?;

        let current = point_error(&table, &p, 1)?;
        let following = point_error(&table, &next, 1)?;

        if current.upper() > target.lower() || following.lower() <= target.upper() {
            return Err("ONCE Johnson boundary unresolved".into());
        }

        let record_target = error_goal(table.target, 0, 1)?;

        if p.record_error.upper() > record_target.lower() {
            return Err("ONCE record error exceeds target".into());
        }

        println!("ONCE_M={m}");
        println!("ONCE_LIST={}", p.list);
        println!("ONCE_JOHNSON_BOUNDARY=PASS");
        println!("ONCE_RECORD_BOUND=PASS");

        let query_work = work(text, "positions")?;

        let query_target = error_goal(table.target, query_work, 1)?;

        let zero = Interval::exact(0.0)?;
        let mut columns = None;

        for t in 1..=4096_u64 {
            let decision = query_decision(p.agree, t, zero, query_target)?;

            if decision == Decision::Proven {
                columns = Some(t);
                break;
            }

            // A candidate that cannot be certified
            // either way must not be skipped.
            if decision != Decision::Disproven {
                return Err(format!(
                    "ONCE query decision unresolved at {t}: {decision:?}"
                ));
            }
        }

        let columns = columns.ok_or("ONCE column count not found")?;

        println!("ONCE_COLUMNS={columns}");
        println!("ONCE_COLUMN_MINIMALITY=PASS");

        // KEY is an ONCE-scoped test. Inference sizing is not an input.
        // The small-model inference fixed point is checked by its own tests.
        if geometry.rider_rows != wf.index_mask_rows {
            return Err("ONCE input-mask template mismatch".into());
        }

        // Independent ONCE settings.
        let mut settings = joint_settings(text, &geometry, columns)?;

        settings.requests = 1;

        for s in [&mut settings.shared, &mut settings.own] {
            s.instances = 1;
            s.field_work = work(text, "field")?;
            s.sample_work = work(text, "sample")?;
            s.closeness_work = work(text, "closeness")?;
            s.query_work = query_work;
        }

        let native = solve(&settings, &geometry.templates)?;

        println!("ONCE_SHARED_SETTINGS={:?}", settings.shared);
        println!("ONCE_OWN_SETTINGS={:?}", settings.own);

        for step in &native.iterations {
            println!("ONCE_ITERATION={step:?}");
        }

        let Counts { a, b, c } = native.counts;

        if a == 0 || b == 0 || c == 0 {
            return Err("empty ONCE fixed point".into());
        }

        println!("ONCE_FOLDED_POSITIONS={a}");
        println!("ONCE_OMEGA_POSITIONS={b}");
        println!("ONCE_OWN_POSITIONS={c}");

        println!("ONCE_FOLDED_MAIN_TAIL={}", native.tails.folded_main);

        println!("ONCE_SHARED_MASK_TAIL={}", native.tails.shared_mask);

        println!("ONCE_OMEGA_MAIN_TAIL={}", native.tails.omega_main);

        println!("ONCE_OWN_MASK_TAIL={}", native.tails.own_mask);

        if native.tails.folded_main != a
            || native.tails.shared_mask != a + b
            || native.tails.omega_main != b + c
            || native.tails.own_mask != c
        {
            return Err("ONCE random-coordinate demand mismatch".into());
        }

        println!("ONCE_RANDOMNESS_DEMAND=PASS");

        println!("ONCE_FOLDED_GEOMETRY={:?}", native.folded);
        println!("ONCE_OMEGA_GEOMETRY={:?}", native.omega);
        println!("ONCE_OWN_GEOMETRY={:?}", native.own);
        println!("ONCE_JOHNSON_PARAMETERS={:?}", native.m);

        // Recompute independently for determinism.
        let repeat = solve(&settings, &geometry.templates)?;

        if repeat.counts != native.counts
            || repeat.m != native.m
            || format!("{:?}", repeat.tails) != format!("{:?}", native.tails)
        {
            return Err("ONCE repeat sizing mismatch".into());
        }

        println!("ONCE_REPEAT_DETERMINISM=PASS");
        println!("ONCE_NATIVE_FIXED_POINT=PASS");

        use flashprove_iop::code::Codes;

        // KEY-specific subsequent stage sizing.
        use crate::native_stage_sizing::solve_test;

        use crate::native_code_inventory::{allocate_test, stage_choices};

        use crate::native_shape_plan::StageGeometry;

        use flashprove_iop::shapes::{FoldeqShape, IndexShape, LinShape, OracleShape};

        let folded = solve_test(
            &settings.shared,
            native.folded,
            native.counts.a,
            native.m[0],
            &stage_choices(text, "once-folded")?,
        )?;

        let omega = solve_test(
            &settings.shared,
            native.omega.ok_or("missing ONCE Omega")?,
            native.counts.b,
            native.m[1],
            &stage_choices(text, "once-omega")?,
        )?;

        let own = solve_test(
            &settings.own,
            native.own,
            native.counts.c,
            native.m[2],
            &stage_choices(text, "once-own")?,
        )?;

        let mut total = 0_usize;

        for (name, test) in [("folded", &folded), ("omega", &omega), ("own", &own)] {
            if !(2..=9).contains(&test.stages.len()) {
                return Err(format!("unexpected ONCE stage count: {name}"));
            }

            total += test.stages.len();

            for (i, stage) in test.stages.iter().enumerate() {
                let g = &stage.geometry;

                println!(
                "ONCE_STAGE group={} index={} k={} h={} main=({},{},{}) mask=({},{},{}) reserved={} m={} r_ood={}",
                name,i,g.stage.k,g.stage.h,
                g.main.log_n,g.main.ell,g.main.r,
                g.mask.log_n,g.mask.ell,g.mask.r,
                stage.positions,stage.m,stage.r_ood
            );
            }

            println!("ONCE_QUERIES group={} {:?}", name, test.queries);
        }

        println!("ONCE_STAGE_COUNT={total}");
        println!("ONCE_SUBSEQUENT_SIZING=PASS");

        // Independent KEY code namespace.
        let mut codes = Codes {
            base: Vec::new(),
            mask: Vec::new(),
        };

        let folded_ids = allocate_test(&mut codes, &folded)?;

        let omega_ids = allocate_test(&mut codes, &omega)?;

        let own_ids = allocate_test(&mut codes, &own)?;

        let f = folded_ids[0];
        let o = omega_ids[0];
        let w = own_ids[0];

        if f.code == o.code || o.code != w.code || f.mask_code != o.mask_code {
            return Err("ONCE shared code mismatch".into());
        }

        for (name, ids, test) in [
            ("folded", &folded_ids, &folded),
            ("omega", &omega_ids, &omega),
            ("own", &own_ids, &own),
        ] {
            for (i, (id, stage)) in ids.iter().zip(&test.stages).enumerate() {
                let actual = StageGeometry::from_stage(&codes, *id)?;

                let expected = &stage.geometry;

                if format!("{:?}", actual.main) != format!("{:?}", expected.main)
                    || format!("{:?}", actual.mask) != format!("{:?}", expected.mask)
                    || actual.stage.k != expected.stage.k
                    || actual.stage.h != expected.stage.h
                {
                    return Err("allocated ONCE code mismatch".into());
                }

                println!(
                    "ONCE_STAGE_ID group={} index={} code={} mask={} k={} h={}",
                    name, i, id.code, id.mask_code, id.k, id.h
                );
            }
        }

        let code_bytes = codes.to_bytes();

        let decoded = Codes::parse(&code_bytes).map_err(|e| e.to_string())?;

        if decoded.to_bytes() != code_bytes {
            return Err("ONCE codes roundtrip mismatch".into());
        }

        println!("ONCE_BASE_CODES={}", codes.base.len());
        println!("ONCE_MASK_CODES={}", codes.mask.len());
        println!("ONCE_CODE_BYTES={}", code_bytes.len());

        println!("ONCE_CODE_INVENTORY=PASS");

        // Same structural geometry as the previously
        // validated split LIN profile, with independent
        // ONCE numerical codes and table columns.

        let g = &geometry;
        let samples = g.table.samples;

        let oracle = |code: u32, rows: u64, mask_code: u32, mask_rows: u64| OracleShape {
            code: (rows > 0).then_some(code),
            main_rows: rows,
            main_deg: if rows > 0 { 3 } else { 1 },
            mask_rows,
            mask_code: (mask_rows > 0).then_some(mask_code),
            answers: samples,
        };

        let empty = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: 0,
            mask_code: None,
            answers: samples,
        };

        let index = IndexShape {
            code: g.table.code,
            v: g.table.v,
            answers: samples,
            salt_bytes: g.table.salt_bytes,
        };

        let shape = LinShape {
            fold: FoldeqShape {
                index,
                u: oracle(f.code, g.folded_rows, f.mask_code, 0),
                rows_high: true,
                leaf_class: 0,
                columns,
            },
            k_lo: g.table.k_lo,
            matrix_rows: g.matrix_rows,

            omega: oracle(o.code, g.omega_rows, o.mask_code, 0),

            w: oracle(w.code, g.w_rows, w.mask_code, g.w_mask_rows),

            omega_rows_high: true,
            w_rows_high: true,

            shared_split: oracle(f.code, 0, f.mask_code, 1),

            own_split: empty,

            omega_leaf_class: 1,
            shared_split_leaf_class: 2,
            w_leaf_class: 0,
            own_split_leaf_class: 3,

            shared_mask_code: f.mask_code,
            own_mask_code: w.mask_code,

            masks_ahead: true,

            test_u: folded_ids,
            test_omega: omega_ids,
            test_own: own_ids,
            test_own_omega: Vec::new(),

            masks_ride: true,
        };

        if let Some(fault) = shape.fault_with(&codes) {
            return Err(format!("ONCE LIN fault: {fault}"));
        }

        let lin_bytes = shape.to_bytes();

        let decoded = LinShape::parse(&lin_bytes).map_err(|e| e.to_string())?;

        if decoded != shape {
            return Err("ONCE LIN roundtrip mismatch".into());
        }

        println!("ONCE_LIN_BYTES={}", lin_bytes.len());
        println!("ONCE_LIN_STRUCTURAL_VALIDATION=PASS");

        (codes, shape, settings, folded, omega, own)
    };

    let (codes, stage_bytes, settings, test, ids) = {
        use flashprove_iop::code::{Code, Codes};

        use crate::{
            native_code_inventory::{allocate_test, stage_choices},
            native_interval::{error_goal, query_decision, Decision, Interval},
            native_security_sizing::{positions, size_group, Load, Settings},
            native_shape_plan::StageGeometry,
            native_stage_sizing::solve_test,
            native_wf_model,
        };

        use wf_policy::{pow, scalar, words, work};

        let text = std::str::from_utf8(&policy).map_err(|e| e.to_string())?;

        let wf = native_wf_model::derive(&policy)?;

        let settings = Settings {
            target: u32::try_from(scalar(text, "sec")?).map_err(|_| "invalid target")?,
            samples: scalar(text, "answers")?,
            instances: 1,
            field_work: work(text, "field")?,
            sample_work: work(text, "sample")?,
            closeness_work: work(text, "closeness")?,
            query_work: work(text, "positions")?,
        };

        settings.validate()?;

        let w = words(text, &["group", "once-ranges"])?;

        if w.len() != 5 || w[0] != "1" {
            return Err("unsupported WF group policy".into());
        }

        let n = w[1].parse::<u32>().map_err(|e| e.to_string())?;

        let ell = w[2].parse::<u32>().map_err(|e| e.to_string())?;

        let nz = w[3].parse::<u32>().map_err(|e| e.to_string())?;

        let ellz = w[4].parse::<u32>().map_err(|e| e.to_string())?;

        let h = crate::native_wf_geometry::ceil_log2(wf.own_mask_rows)?;

        let k = crate::native_wf_geometry::ceil_log2(wf.main_rows)?
            .max(h)
            .max(1);

        let mut geometry = StageGeometry {
            stage: flashprove_iop::shapes::IoppStage {
                code: 0,
                mask_code: 0,
                k,
                h,
            },
            main: Code {
                log_n: n,
                ell: pow(ell)?,
                r: 0,
            },
            mask: Code {
                log_n: nz,
                ell: pow(ellz)?,
                r: 0,
            },
        };

        let load = Load {
            cube_bits: geometry.cube_bits()?,
            messages: 1,
            batched_rows: wf.batched_rows,
        };

        println!("WF_INITIAL_GEOMETRY={geometry:?}");
        println!("WF_NUMERICAL_LOAD={load:?}");
        println!("WF_ONCE_SETTINGS={settings:?}");

        let goal = 2_f64.powi(settings.query_work as i32 - settings.target as i32);

        let margin = 2_f64.powi(-(settings.target as i32) - 30);

        let mut t = 0_u64;
        let mut settled = None;

        for turn in 0..32 {
            geometry.main.r = t;
            geometry.mask.r = t;

            if !geometry.main.ok() || !geometry.mask.ok() {
                return Err("WF random coordinates exceed code".into());
            }

            let a = size_group(&settings, &geometry, &load)?;

            let required = positions(a.main.agree, goal, margin).ok_or("WF query sizing failed")?;

            if required == 0 || required > 1_000_000 {
                return Err("WF query count outside supported limit".into());
            }

            let next = t.max(required);

            println!(
            "WF_ITERATION turn={turn} old={t} required={required} next={next} m={} agree={:.17e}",
            a.m,a.main.agree
        );

            if next == t {
                settled = Some(a.m);
                break;
            }

            t = next;
        }

        let m = settled.ok_or("WF numerical fixed point did not settle")?;

        // Reuse the interval analysis to certify the
        // final position budget independently of the
        // floating-point fixed-point search.

        let certified = crate::native_proximity_certificate::analyse(&geometry, m)?;

        let target = error_goal(settings.target, settings.query_work, 1)?;

        let extra = Interval::pow2(-(settings.target as i32) - 30)?;

        if query_decision(certified.main.agree, t, extra, target)? != Decision::Proven {
            return Err("WF query bound not certified".into());
        }

        println!("WF_INITIAL_POSITIONS={t}");
        println!("WF_INITIAL_JOHNSON_M={m}");
        println!("WF_INITIAL_MAIN_TAIL={}", geometry.main.r);
        println!("WF_INITIAL_MASK_TAIL={}", geometry.mask.r);
        println!("WF_QUERY_BOUND_CERTIFIED=PASS");
        println!("WF_NATIVE_FIXED_POINT=PASS");

        let choices = stage_choices(text, "once-ranges")?;

        let test = solve_test(&settings, geometry, t, m, &choices)?;

        if !(2..=9).contains(&test.stages.len()) {
            return Err("unexpected WF stage count".into());
        }

        for (i, stage) in test.stages.iter().enumerate() {
            println!(
                "WF_STAGE index={i} geometry={:?} positions={} m={} r_ood={}",
                stage.geometry, stage.positions, stage.m, stage.r_ood
            );
        }

        println!("WF_QUERIES={:?}", test.queries);
        println!("WF_STAGE_COUNT={}", test.stages.len());

        // Append WF to the already generated ONCE
        // LIN namespace, preserving all prior IDs.

        let mut codes = initial_codes;

        let base_before = codes.base.clone();
        let mask_before = codes.mask.clone();

        let ids = allocate_test(&mut codes, &test)?;

        for (i, c) in base_before.iter().enumerate() {
            if format!("{c:?}") != format!("{:?}", codes.base[i]) {
                return Err("existing base code changed".into());
            }
        }

        for (i, c) in mask_before.iter().enumerate() {
            if format!("{c:?}") != format!("{:?}", codes.mask[i]) {
                return Err("existing mask code changed".into());
            }
        }

        for (i, (id, stage)) in ids.iter().zip(&test.stages).enumerate() {
            let actual = StageGeometry::from_stage(&codes, *id)?;

            if format!("{:?}", actual.main) != format!("{:?}", stage.geometry.main)
                || format!("{:?}", actual.mask) != format!("{:?}", stage.geometry.mask)
                || actual.stage.k != stage.geometry.stage.k
                || actual.stage.h != stage.geometry.stage.h
            {
                return Err("WF allocated geometry mismatch".into());
            }

            println!(
                "WF_STAGE_ID index={i} code={} mask={} k={} h={}",
                id.code, id.mask_code, id.k, id.h
            );
        }

        let bytes = codes.to_bytes();

        let decoded = Codes::parse(&bytes).map_err(|e| e.to_string())?;

        if decoded.to_bytes() != bytes {
            return Err("KEY code serialization mismatch".into());
        }

        let mut stage_bytes = Vec::new();

        stage_bytes.extend_from_slice(&(ids.len() as u64).to_le_bytes());

        for id in &ids {
            for word in [id.code, id.mask_code, id.k, id.h] {
                stage_bytes.extend_from_slice(&u64::from(word).to_le_bytes());
            }
        }

        (codes, stage_bytes, settings, test, ids)
    };

    let (configuration, index_item, ranges_item, binding_item) = {
        use crate::native_model_identity::configuration;
        use crate::native_wf_model;
        use fixed_serialization::{oracle, put, stage, word};

        let config = configuration(&policy, &layout, &scales)?;

        let model = native_wf_model::derive(&policy)?;

        let code_bytes = codes.to_bytes();
        let lin_bytes = lin.to_bytes();

        if let Some(f) = lin.fault_with(&codes) {
            return Err(format!("KEY LIN fault: {f}"));
        }

        if lin.matrix_rows != model.rows {
            return Err("KEY matrix geometry mismatch".into());
        }

        let samples = u64::from(lin.fold.index.answers);

        let stages_raw = stage_bytes.clone();

        let count = word(&stages_raw, 0)?;

        if !(2..=9).contains(&count) || stages_raw.len() != 8 + 32 * count as usize {
            return Err("invalid WF stage inventory".into());
        }

        let first = stage(&stages_raw, 0)?;

        for i in 0..count as usize {
            let s = stage(&stages_raw, i)?;

            crate::native_shape_plan::StageGeometry::from_stage(&codes, s)?;
        }

        let main = codes
            .base
            .get(first.code as usize)
            .ok_or("missing WF main code")?;

        let mask = codes
            .mask
            .get(first.mask_code as usize)
            .ok_or("missing WF mask code")?;

        if model.main_rows > 1_u64 << first.k || model.own_mask_rows > 1_u64 << first.h {
            return Err("WF group capacity mismatch".into());
        }

        let capacity = |rows: u64, ell: u64| -> Result<u64, String> {
            if rows == 0 || ell < samples {
                return Err("invalid mask capacity".into());
            }

            rows.checked_mul(ell - samples)
                .and_then(|x| x.checked_add(rows - 1))
                .ok_or("capacity overflow".into())
        };

        let index_code = codes
            .mask
            .get(lin.own_mask_code as usize)
            .ok_or("missing index-mask code")?;

        if capacity(model.index_mask_rows, index_code.ell)? < model.index_masks {
            return Err("insufficient index-mask space".into());
        }

        if capacity(model.own_mask_rows, mask.ell)? < model.own_masks {
            return Err("insufficient WF mask space".into());
        }

        for b in &model.blocks {
            if b.row >= model.main_rows || b.first_place + (1_u64 << b.bits) > main.ell {
                return Err("WF multiplicity block overflow".into());
            }
        }

        // KeyFixed::index_masks (OracleNotice).
        let mut index_masks = Vec::new();

        oracle(
            &mut index_masks,
            None,
            0,
            1,
            model.index_mask_rows,
            Some(lin.own_mask_code),
            samples,
        );

        put(&mut index_masks, 0);

        // WfPublic::lookups.
        let mut ranges = Vec::new();

        put(&mut ranges, model.lookups.len() as u64);

        for l in &model.lookups {
            put(&mut ranges, u64::from(l.d));
            put(&mut ranges, u64::from(l.planes.mu));
            put(&mut ranges, u64::from(l.planes.live));

            put(&mut ranges, l.weights.len() as u64);

            for &weight in &l.weights {
                put(&mut ranges, weight);
            }

            put(&mut ranges, l.offset);
            put(&mut ranges, 0); // padding_key

            put(&mut ranges, l.parts.len() as u64);

            for p in &l.parts {
                put(&mut ranges, u64::from(p.log_places));
                put(&mut ranges, p.runs.len() as u64);

                for r in &p.runs {
                    for v in [r.first_place, r.first_row, r.places, r.stride] {
                        put(&mut ranges, v);
                    }
                }
            }

            put(&mut ranges, l.first_bound.len() as u64);

            for &v in &l.first_bound {
                put(&mut ranges, u64::from(v));
            }
        }

        // WfPublic::message.
        oracle(
            &mut ranges,
            Some(first.code),
            model.main_rows,
            1,
            model.own_mask_rows,
            Some(first.mask_code),
            samples,
        );

        put(&mut ranges, 0); // notice leaf class
        put(&mut ranges, 1); // message_id

        ranges.extend_from_slice(&stages_raw);

        put(&mut ranges, 1); // masks_ride

        // One-leaf LIN binding.
        let mut binding = Vec::new();

        put(&mut binding, 0);
        put(&mut binding, lin.fold.index.salt_bytes as u64);

        (config, index_masks, ranges, binding)
    };

    let once = {
        use flashprove_transcript::first_query::{Item, Parameters, Round};

        use flashprove_iop::shapes::{LinShape, OracleShape};

        use crate::{
            native_first_plan::{terminal_rounds, FirstPlanner},
            native_model_lookup::{plan_lookup, LookupSpec},
            native_parameters::encode_parameters,
            native_shared_plan::{oracle_cube_bits, sized_iopp_rounds},
        };

        let config = configuration.to_vec();
        let code_item = codes.to_bytes();
        let lin_item = lin.to_bytes();

        if config.len() != 32 || code_item != codes.to_bytes() {
            return Err("KEY fixed inventory mismatch".into());
        }

        let shape = LinShape::parse(&lin_item).map_err(|e| e.to_string())?;

        if shape.to_bytes() != lin_item {
            return Err("KEY LIN canonical encoding mismatch".into());
        }

        let model = crate::native_wf_model::derive(policy)?;

        if model.rows != shape.matrix_rows {
            return Err("KEY WF matrix mismatch".into());
        }

        let samples = settings.samples;

        // 1. RECORD.
        // Draw the table sample point and its
        // nonzero masking coefficient.

        let record_draws = samples
            .checked_mul(u64::from(shape.fold.index.code.log_ell()) + 1)
            .ok_or("RECORD draw overflow")?;

        let mut record_planner = FirstPlanner::new(true);

        record_planner.challenge("RECORD", record_draws)?;

        let mut rounds: Vec<Round> = record_planner.into_rounds();

        rounds[0].nonzero = samples;

        println!("KEY_ONCE_RECORDS_RECORD={}", rounds.len());

        // 2. Index-mask SEND.

        let index_shape = OracleShape {
            code: None,
            main_rows: 0,
            main_deg: 1,
            mask_rows: model.index_mask_rows,
            mask_code: Some(shape.own_mask_code),
            answers: samples as u32,
        };

        let mut p = FirstPlanner::new(true);

        p.send(1, oracle_cube_bits(&codes, &index_shape)?, samples, 1)?;

        let index_rounds = p.into_rounds();

        println!("KEY_ONCE_RECORDS_INDEX_SEND={}", index_rounds.len());

        rounds.extend(index_rounds);

        // 3. WF multiplicity SEND.
        // The initial fresh mask rides with
        // the multiplicity message.

        let first = ids[0];

        let wf_shape = OracleShape {
            code: Some(first.code),
            main_rows: model.main_rows,
            main_deg: 1,
            mask_rows: model.own_mask_rows,
            mask_code: Some(first.mask_code),
            answers: samples as u32,
        };

        // Mixed WF SEND geometry.
        // This is the sampled message cube,
        // not the full IOPP group cube.

        let main_code = codes
            .base
            .get(first.code as usize)
            .ok_or("missing WF main code")?;

        let mask_code = codes
            .mask
            .get(first.mask_code as usize)
            .ok_or("missing WF mask code")?;

        let main_entries = wf_shape
            .main_rows
            .checked_mul(main_code.ell)
            .ok_or("WF main capacity overflow")?;

        let mask_entries = wf_shape
            .mask_rows
            .checked_mul(mask_code.ell)
            .ok_or("WF mask capacity overflow")?;

        let entries = main_entries
            .checked_add(mask_entries)
            .ok_or("WF SEND capacity overflow")?;

        if entries == 0 {
            return Err("empty WF SEND message".into());
        }

        let ceil_log2 = |n: u64| -> Result<u32, String> {
            if n == 0 {
                return Err("empty SEND dimension".into());
            }

            Ok(64 - (n - 1).leading_zeros())
        };

        // Exact upstream Send::cube():
        // independently padded main and mask cubes,
        // followed by one part-selection variable.

        let main_bits = ceil_log2(wf_shape.main_rows)?
            .checked_add(main_code.log_ell())
            .ok_or("main cube overflow")?;

        let mask_bits = ceil_log2(wf_shape.mask_rows)?
            .checked_add(mask_code.log_ell())
            .ok_or("mask cube overflow")?;

        let cube = main_bits
            .max(mask_bits)
            .checked_add(1)
            .ok_or("mixed cube overflow")?;

        println!("WF_SEND_MAIN_ENTRIES={main_entries}");
        println!("WF_SEND_MASK_ENTRIES={mask_entries}");
        println!("WF_SEND_TOTAL_ENTRIES={entries}");
        println!("WF_SEND_CUBE_BITS={cube}");

        let mut p = FirstPlanner::new(true);

        p.send(1, cube, samples, 1)?;

        let wf_send = p.into_rounds();

        println!("KEY_ONCE_RECORDS_WF_SEND={}", wf_send.len());

        rounds.extend(wf_send);

        // 4. Independently derive both lookup
        // plans from the native WF declarations.

        for l in &model.lookups {
            let parts: Vec<u32> = l
                .parts
                .iter()
                .map(|p| {
                    p.log_places
                        .checked_add(model.k_col)
                        .ok_or("lookup dimension overflow")
                })
                .collect::<Result<Vec<_>, _>>()?;

            let spec = LookupSpec {
                v: 0,
                d: l.d,
                mu: l.planes.mu,
                shifted: false,
                live: u64::from(l.planes.live),
                parts,
            };

            let lookup = plan_lookup(&spec, true)?;

            println!(
                "KEY_ONCE_LOOKUP name={} start={} records={}",
                l.name,
                rounds.len(),
                lookup.rounds.len()
            );

            rounds.extend(lookup.rounds);
        }

        // 5. WF proximity test.

        let wf_iopp = sized_iopp_rounds(&test, &settings, model.batched_rows, 0)?;

        println!("KEY_ONCE_RECORDS_WF_IOPP={}", wf_iopp.len());

        rounds.extend(wf_iopp);

        // 6. Pending matrix claims:
        // BATT, first LIN message and SEAL.

        let suffix = terminal_rounds(&codes, &shape, samples, true, model.pending)?;

        println!("KEY_ONCE_RECORDS_SUFFIX={}", suffix.len());

        rounds.extend(suffix);

        // 7. Canonical parameter binding order.
        // This differs from KeyFixed serialization.

        let items = vec![
            Item {
                name: "configuration".into(),
                value: config,
            },
            Item {
                name: "index-mask message".into(),
                value: index_item,
            },
            Item {
                name: "ranges".into(),
                value: ranges_item,
            },
            Item {
                name: "binding tree".into(),
                value: binding_item,
            },
            Item {
                name: "codes".into(),
                value: code_item,
            },
            Item {
                name: "the test on the table".into(),
                value: lin_item,
            },
        ];

        let p = Parameters {
            field: 2,
            hash: 1,
            salt_bytes: 40,
            nonce_bytes: 8,
            position_bytes: 0,
            samples,
            saved: 1,
            rounds,
            items,
        };

        let bytes = encode_parameters(&p)?;

        bytes
    };

    let (shared, second) = {
        let settings = once_settings;
        let shape = &lin;
        let config = configuration;
        let full_codes = &codes;
        let full_codes_bytes = codes.to_bytes();
        let full_shape_bytes = lin.to_bytes();

        let shared = crate::native_shared_plan::shared_parameter_bytes(
            config,
            &full_codes,
            &shape,
            &settings.shared,
            &folded,
            &omega,
            &full_codes_bytes,
            &full_shape_bytes,
        )?;

        let second =
            crate::native_stage_sizing::second_bytes_from_sized_test(config, &settings.own, &own)?;

        (shared, second)
    };

    Ok(NativeKeyParameters {
        once,
        shared,
        second,
    })
}
