//! Native model-specific mathematical round planning.
//!
//! Ports the own-argument contracts from:
//!
//! prover/prover/plan_rounds.h
//! prover/attn/plan_rounds.h
//! prover/head/plan_rounds.h
//! prover/hiding/token_plan.h
//!
//! No reference round records enter these planners.
//!
//! Scalar payloads accumulate until the next
//! physical round closes.

use flashprove_transcript::first_query::Round;

use crate::native_first_plan::{
    FirstPlanner,
    PscSpec,
};

fn add(a:u64,b:u64)->Result<u64,String> {

    a.checked_add(b)
        .ok_or_else(
            ||"model own addition overflow".into()
        )
}

fn mul(a:u64,b:u64)->Result<u64,String> {

    a.checked_mul(b)
        .ok_or_else(
            ||"model own multiplication overflow".into()
        )
}

fn vars(a:u32,b:u32)->Result<u32,String> {

    a.checked_add(b)
        .filter(|&v|v<=128)
        .ok_or_else(
            ||"model own dimension overflow".into()
        )
}

pub struct OwnPlanner {

    saved:bool,

    pending:u64,

    rounds:Vec<Round>,
}

impl OwnPlanner {

    pub fn new(saved:bool)->Self {

        Self {

            saved,

            pending:0,

            rounds:Vec::new(),
        }
    }

    /// plan_scalars: append to the payload
    /// of the next physical round.
    pub fn scalars(
        &mut self,
        n:u64,
    )->Result<(),String> {

        self.pending=add(
            self.pending,
            mul(24,n)?,
        )?;

        Ok(())
    }

    fn append(
        &mut self,
        mut rounds:Vec<Round>,
    )->Result<(),String> {

        if rounds.is_empty() {

            return Err(
                "empty mathematical round block".into()
            );
        }

        rounds[0].message_bytes=add(
            rounds[0].message_bytes,
            self.pending,
        )?;

        self.pending=0;

        if self.rounds.len()
            .checked_add(rounds.len())
            .ok_or("round count overflow")?
            >200000
        {

            return Err(
                "model own round budget exceeded".into()
            );
        }

        self.rounds.extend(rounds);

        Ok(())
    }

    pub fn psc(
        &mut self,
        degree:Vec<u64>,
        dy:u64,
        values:u64,
        with_y:bool,
    )->Result<(),String> {

        if degree.len()>128
            || values>1000000
            || dy>128
            || degree.iter().any(
                |&d|d<2||d>128
            )
        {

            return Err(
                "unsupported PSC own geometry".into()
            );
        }

        let mut p=FirstPlanner::new(
            self.saved
        );

        p.psc(&PscSpec {

            degree,

            degree_y:dy,

            values,

            with_y,
        })?;

        self.append(
            p.into_rounds()
        )
    }

    pub fn zero(
        &mut self,
        variables:u32,
    )->Result<(),String> {

        let mut p=FirstPlanner::new(
            self.saved
        );

        p.zero(variables)?;

        self.append(
            p.into_rounds()
        )
    }

    pub fn join(
        &mut self,
        variables:u32,
    )->Result<(),String> {

        let mut p=FirstPlanner::new(
            self.saved
        );

        p.join(variables)?;

        self.append(
            p.into_rounds()
        )
    }

    pub fn line(
        &mut self,
    )->Result<(),String> {

        let mut p=FirstPlanner::new(
            self.saved
        );

        p.line()?;

        self.append(
            p.into_rounds()
        )
    }

    pub fn sigma(
        &mut self,
        rows:u64,
    )->Result<(),String> {

        if rows==0 {

            return Err(
                "empty model batching relation".into()
            );
        }

        self.append(
            vec![Round {

                name:"BAT-sigma".into(),

                count:1,

                work:0,

                message_bytes:0,

                roots:0,

                answers:0,

                draw_e:1,

                nonzero:0,

                positions:0,

                log_n:0,

                trits:0,

                rows,
            }]
        )
    }

    pub fn uniform_psc(
        &mut self,
        n:u32,
        d:u64,
        dy:u64,
        values:u64,
    )->Result<(),String> {

        if n>128 {

            return Err(
                "too many PSC variables".into()
            );
        }

        self.psc(
            vec![d;n as usize],
            dy,
            values,
            true,
        )
    }

    pub fn product_layer(
        &mut self,
        n:u32,
    )->Result<(),String> {

        self.uniform_psc(
            n,3,2,2,
        )?;

        self.line()
    }

    pub fn token_sum(
        &mut self,
        lt:u32,
        shown:u64,
        dy:u64,
        more:u32,
    )->Result<(),String> {

        self.scalars(1)?;

        self.psc(
            vec![3;vars(lt,more)? as usize],
            dy,
            shown,
            shown>0,
        )
    }

    pub fn sc3(
        &mut self,
        n:u32,
        pairs:u64,
    )->Result<(),String> {

        self.uniform_psc(
            n,
            4,
            2,
            mul(2,pairs)?,
        )
    }

    pub fn finish(
        self,
    )->Result<Vec<Round>,String> {

        if self.pending!=0 {

            return Err(
                "unclosed scalar payload".into()
            );
        }

        Ok(self.rounds)
    }
}

#[derive(Debug,Clone)]
pub struct LayerSpec {

    pub lt:u32,

    pub ls:u32,

    pub lni:u32,

    pub lpd:u32,

    pub ll:u32,

    pub lpf:u32,

    pub lfe:u32,

    pub lams:u32,

    pub lkw:u32,

    pub ni:u64,

    pub ns:u64,

    pub np:u64,

    pub no:u64,

    pub with_terms:bool,

    pub shown_by_terms:u64,

    pub never_sent:u64,

    pub weight_claims:u64,

    pub first_group:bool,

    pub routed:bool,
}

/// Exact physical composition of plan_layer_own().
pub fn plan_layer(
    x:&LayerSpec,
    saved:bool,
)->Result<Vec<Round>,String> {

    let mut p=OwnPlanner::new(saved);

    p.zero(x.lt)?;

    if x.first_group {

        p.zero(
            vars(x.ls,x.lt)?
        )?;

        p.zero(
            x.lpd.checked_sub(x.ls)
                .ok_or("invalid embedding dimension")?
        )?;
    }

    p.scalars(
        mul(x.ns,x.ni)?
    )?;

    p.sigma(x.ns)?;

    if x.lni!=0 {

        p.join(x.lni)?;
    }

    p.product_layer(
        vars(
            vars(x.lni,x.lpd)?,
            x.lt,
        )?
    )?;

    let rows=mul(
        x.np,x.ni,
    )?;

    p.scalars(rows)?;

    p.sigma(rows)?;

    p.token_sum(
        x.lt,
        mul(x.no,x.ni)?,
        2,
        0,
    )?;

    if x.with_terms {

        p.token_sum(
            x.lt,
            x.shown_by_terms,
            1,
            0,
        )?;

        p.sigma(2)?;
    }

    p.uniform_psc(
        x.lams,
        3,
        2,
        add(
            add(2,x.never_sent)?,
            x.weight_claims,
        )?,
    )?;

    p.product_layer(
        vars(
            vars(x.ll,x.lpf)?,
            x.lt,
        )?
    )?;

    if x.routed {

        let l=x.ll.checked_sub(1)
            .ok_or(
                "invalid routed layer dimension"
            )?;

        if x.ll>1 {

            p.join(l)?;
        }

        p.product_layer(
            vars(
                vars(l,x.lfe)?,
                x.lt,
            )?
        )?;
    }

    if x.first_group {

        p.scalars(1)?;
    }

    p.sigma(
        add(
            x.weight_claims,
            u64::from(x.first_group),
        )?
    )?;

    p.uniform_psc(
        x.lkw,
        3,
        1,
        1,
    )?;

    p.finish()
}

#[derive(Debug,Clone)]
pub struct AttentionSpec {

    pub lt:u32,

    pub lgk:u32,

    pub pairs:u64,

    pub lam:u64,

    pub plane_messages:u64,

    pub score:Vec<(u32,u64)>,

    pub e:u32,

    pub value_m:u32,

    pub value_d:u32,

    pub attained:u32,

    pub bits:u32,
}

/// Exact physical composition of
/// plan_attention_own().
pub fn plan_attention(
    x:&AttentionSpec,
    saved:bool,
)->Result<Vec<Round>,String> {

    if x.pairs==0
        || x.lam==0
        || x.lt==0
        || x.lt>32
        || x.lgk>32
        || x.score.len()>32
    {

        return Err(
            "invalid attention own geometry".into()
        );
    }

    let mut p=OwnPlanner::new(saved);

    p.scalars(
        mul(3,x.plane_messages)?
    )?;

    for &(n,pairs) in &x.score {

        p.scalars(7)?;

        p.sc3(n,pairs)?;
    }

    p.scalars(
        add(7,u64::from(x.lt))?
    )?;

    p.sc3(
        x.e,x.pairs,
    )?;

    p.sigma(2)?;

    p.scalars(2)?;

    p.sc3(
        x.value_m,x.pairs,
    )?;

    p.sc3(
        x.value_d,x.pairs,
    )?;

    p.zero(
        2*x.lgk+2*x.lt+4
    )?;

    p.scalars(x.pairs)?;

    p.sigma(x.pairs)?;

    p.sc3(
        x.attained,x.pairs,
    )?;

    p.sigma(x.pairs)?;

    let mut degree=
        vec![3_u64;x.lt as usize];

    degree.extend(
        vec![
            u64::from(x.lt)+3;
            x.lgk as usize
        ]
    );

    degree.extend(
        vec![
            u64::from(x.lt)+2;
            x.lt as usize
        ]
    );

    p.psc(
        degree,
        u64::from(x.lt)+1,
        add(
            x.lam,
            mul(
                x.pairs,
                u64::from(x.lt),
            )?,
        )?,
        true,
    )?;

    p.sigma(x.pairs)?;

    p.sc3(
        x.bits,x.pairs,
    )?;

    p.finish()
}

#[derive(Debug,Clone)]
pub struct HeadSpec {

    pub lt:u32,

    pub lpd:u32,

    pub lkw:u32,

    pub sums:u64,

    pub products:u64,

    pub row_values:u64,
}

/// Exact physical composition of plan_head_own().
pub fn plan_head(
    x:&HeadSpec,
    saved:bool,
)->Result<Vec<Round>,String> {

    let mut p=OwnPlanner::new(saved);

    p.zero(x.lt)?;

    p.scalars(x.sums)?;

    p.sigma(x.sums)?;

    p.product_layer(
        vars(x.lpd,x.lt)?
    )?;

    p.scalars(x.products)?;

    p.sigma(x.products)?;

    p.token_sum(
        x.lt,x.row_values,2,0,
    )?;

    p.token_sum(
        x.lt,2,2,0,
    )?;

    p.token_sum(
        x.lt,2,2,x.lpd,
    )?;

    p.finish()
}

/// The head's weight merge.
///
/// The final claims/equations BAT-sigma is
/// generated by the generic closing planner.
pub fn plan_head_merge(
    lkw:u32,
    saved:bool,
)->Result<Vec<Round>,String> {

    let mut p=OwnPlanner::new(saved);

    p.sigma(1)?;

    p.uniform_psc(
        lkw,
        3,
        1,
        1,
    )?;

    p.finish()
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn scalar_accumulates_into_sigma() {

        let mut p=
            OwnPlanner::new(true);

        p.scalars(7).unwrap();

        p.sigma(3).unwrap();

        let r=p.finish().unwrap();

        assert_eq!(r.len(),1);

        assert_eq!(
            r[0].message_bytes,
            168,
        );

        assert_eq!(r[0].rows,3);
    }

    #[test]
    fn scalar_accumulates_into_epsilon() {

        let mut p=
            OwnPlanner::new(true);

        p.scalars(1).unwrap();

        p.uniform_psc(
            6,3,2,2,
        ).unwrap();

        let r=p.finish().unwrap();

        assert_eq!(
            r[0].message_bytes,
            48,
        );

        assert_eq!(r.len(),9);
    }

    #[test]
    fn unclosed_payload_rejected() {

        let mut p=
            OwnPlanner::new(true);

        p.scalars(1).unwrap();

        assert!(
            p.finish().is_err()
        );
    }

    #[test]
    fn scalar_overflow_rejected() {

        let mut p=
            OwnPlanner::new(true);

        assert!(
            p.scalars(u64::MAX)
                .is_err()
        );
    }

    #[test]
    fn attention_sc3_degree() {

        let mut p=
            OwnPlanner::new(true);

        p.sc3(2,8).unwrap();

        let r=p.finish().unwrap();

        assert_eq!(r.len(),5);

        assert_eq!(
            r[1].message_bytes,72
        );

        assert_eq!(
            r[2].message_bytes,72
        );

        assert_eq!(
            r[4].message_bytes,384
        );
    }

    #[test]
    fn head_merge_geometry() {

        let r=plan_head_merge(
            11,true
        ).unwrap();

        assert_eq!(r.len(),15);

        assert_eq!(
            r[0].name,
            "BAT-sigma",
        );

        assert_eq!(r[0].rows,1);
    }

    #[test]
    fn head_own_geometry() {

        let x=HeadSpec {

            lt:6,

            lpd:9,

            lkw:11,

            sums:9,

            products:7,

            row_values:4,
        };

        let r=plan_head(
            &x,true,
        ).unwrap();

        assert_eq!(r.len(),58);
    }

    #[test]
    fn empty_sigma_rejected() {

        let mut p=
            OwnPlanner::new(true);

        assert!(
            p.sigma(0).is_err()
        );
    }
}

/// Explicit semantic configuration, not transcript data.
#[derive(Debug, Clone, Copy)]
pub struct LayerLedger {
    pub limbs: u32,
    pub norms_per_layer: u64,
    pub weight_column_bits: u32,
    pub with_terms: bool,
}

fn layer_number(policy: &str, key: &str) -> Result<u64, String> {
    let mut result = None;
    for line in policy.lines() {
        let words: Vec<_> = line.split('#')
            .next().unwrap_or("")
            .split_whitespace().collect();

        if words.first() == Some(&key) {
            if words.len() != 2 || result.is_some() {
                return Err(format!("invalid layer policy {key}"));
            }
            result = Some(words[1].parse::<u64>()
                .map_err(|e| e.to_string())?);
        }
    }
    result.ok_or_else(|| format!("missing layer policy {key}"))
}

fn layer_log(n: u64) -> Result<u32, String> {
    if n == 0 {
        return Err("zero layer dimension".into());
    }
    Ok(64 - (n - 1).leading_zeros())
}

fn layer_pow(k: u32) -> Result<u64, String> {
    1_u64.checked_shl(k)
        .ok_or_else(|| "layer dimension overflow".into())
}

fn layer_pad(n: u64) -> Result<u64, String> {
    layer_pow(layer_log(n)?)
}

/// vf_layers_plan.inc: batched inner-product inventory.
pub fn layer_inner_inventory(
    lam: u64,
    lam_m: u64,
    d: u64,
    dq: u64,
    f: u64,
    fe: u64,
    ne: u64,
) -> Result<u64, String> {
    let wl = layer_pad(lam)?;
    let wm = layer_pad(lam_m)?;
    let pd = layer_pad(d)?;
    let pq = layer_pad(dq)?;
    let pf = layer_pad(f)?;
    let pfe = layer_pad(fe)?;
    let pe = layer_pad(ne)?;

    let terms = [
        mul(4, mul(wl, pd)?)?,
        mul(wl, pq)?,
        mul(wl, pf)?,
        mul(2, wl)?,
        mul(wm, pd)?,
        wm,
        mul(2, mul(wm, pe)?)?,
        mul(lam_m, add(
            mul(2, mul(pe, pd)?)?,
            mul(pe, pfe)?,
        )?)?,
    ];

    terms.into_iter().try_fold(0_u64, add)
}

/// Current admitted routed reference model.
/// The ledger and weight-column geometry remain
/// explicit semantic inputs.
pub fn layer_spec_from_policy(
    policy: &[u8],
    group: usize,
    ledger: LayerLedger,
) -> Result<LayerSpec, String> {
    use flashprove_iop::model_plan::ModelPlan;

    let model = ModelPlan::reference(policy, group)?;
    model.validate_coverage()?;

    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let n = |k: &str| layer_number(text, k);
    let u = |v: u64| u32::try_from(v)
        .map_err(|_| "layer u32 overflow".to_string());

    let lt = u(n("lt")?)?;
    let la = u(n("la")?)?;
    let ll = u(n("ll")?)?;
    let lam = layer_pow(ll)?;
    let layers = n("L")?;

    if lam < 2 || layers % lam != 0
        || group as u64 >= layers / lam
    {
        return Err("invalid layer topology".into());
    }

    let lam_m = lam / 2;
    let d = n("d")?;
    let f = n("f")?;
    let fe = n("fe")?;
    let ne = n("NE")?;
    let dq = mul(n("H")?, n("dh")?)?;

    let ls = la.checked_sub(lt)
        .ok_or("invalid feature block")?;

    let lpd = layer_log(d)?;

    if ls > lpd || ledger.norms_per_layer == 0 {
        return Err("invalid norm/block geometry".into());
    }

    let ni = mul(lam, ledger.norms_per_layer)?;

    let (ns, np, no) = match ledger.limbs {
        5 => (9_u64, 7_u64, 4_u64),
        3 => (5_u64, 3_u64, 3_u64),
        _ => return Err("unsupported ledger mode".into()),
    };

    let weight_claims = add(
        mul(6, lam)?,
        mul(4, lam_m)?,
    )?;

    let shown_by_terms = if ledger.with_terms {
        add(ni, mul(lam_m, add(1, ne)?)?)?
    } else {
        0
    };

    let inner = layer_inner_inventory(
        lam, lam_m, d, dq, f, fe, ne,
    )?;

    Ok(LayerSpec {
        lt,
        ls,
        lni: layer_log(ni)?,
        lpd,
        ll,
        lpf: layer_log(f)?,
        lfe: layer_log(fe)?,
        lams: layer_log(inner)?,
        lkw: ledger.weight_column_bits,
        ni,
        ns,
        np,
        no,
        with_terms: ledger.with_terms,
        shown_by_terms,
        never_sent: add(1, lam_m)?,
        weight_claims,
        first_group: group == 0,
        routed: true,
    })
}

#[cfg(test)]
mod layer_geometry_tests {
    use super::*;

    #[test]
    fn inner_inventory_exact() {
        let n = layer_inner_inventory(
            4, 2, 512, 512, 1024, 512, 4,
        ).unwrap();

        assert_eq!(n, 27674);
        assert_eq!(layer_log(n).unwrap(), 15);
    }

    #[test]
    fn zero_width_rejected() {
        assert!(layer_inner_inventory(
            4, 2, 0, 512, 1024, 512, 4,
        ).is_err());
    }

    #[test]
    fn padding_geometry() {
        assert_eq!(layer_pad(513).unwrap(), 1024);
        assert_eq!(layer_log(512).unwrap(), 9);
        assert!(layer_pow(64).is_err());
    }

    #[test]
    fn duplicate_policy_rejected() {
        assert!(layer_number(
            "lt 6\nlt 7", "lt"
        ).is_err());
    }
}
