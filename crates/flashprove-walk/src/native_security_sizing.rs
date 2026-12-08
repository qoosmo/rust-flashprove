//! Numerical reconstruction of upstream IOPP sizing.
//!
//! AUDIT ONLY:
//! f64 arithmetic is not directed-rounding interval
//! arithmetic. These calculations must not authorize
//! production acceptance or certify security bounds.

use flashprove_iop::code::Code;

use crate::native_shape_plan::StageGeometry;

const P: f64 = 18446744069414584321.0;

fn card_e() -> f64 {
    P * P * P
}

#[derive(Debug, Clone, Copy)]
pub struct Settings {
    pub target: u32,
    pub samples: u64,
    pub instances: u64,
    pub field_work: u32,
    pub sample_work: u32,
    pub closeness_work: u32,
    pub query_work: u32,
}

impl Settings {

    fn goal(&self, work: u32) -> f64 {

        2_f64.powi(
            work as i32
                - self.target as i32
        ) / self.instances as f64
    }

    pub fn validate(&self)
        -> Result<(), String>
    {
        if self.target == 0
            || self.target > 256
            || self.instances == 0
            || self.samples == 0
            || self.samples > 64
            || [
                self.field_work,
                self.sample_work,
                self.closeness_work,
                self.query_work,
            ].iter().any(
                |w| *w > self.target
            )
        {
            return Err(
                "unsupported sizing setting".into()
            );
        }

        Ok(())
    }
}

#[derive(Debug, Clone, Copy)]
pub struct Load {
    pub cube_bits: u32,
    pub messages: u64,
    pub batched_rows: u64,
}

#[derive(Debug, Clone, Copy)]
pub struct Word {
    pub n: u64,
    pub k: u64,
}

impl Word {

    pub fn from_code(
        c: &Code,
    ) -> Result<Self, String> {

        if !c.ok() {
            return Err("invalid code".into());
        }

        let k = c.ell
            .checked_add(c.r)
            .and_then(|v|v.checked_sub(1))
            .ok_or("invalid code rate")?;

        Ok(Self {
            n: c.n(),
            k,
        })
    }

    pub fn repeated(
        self,
        n: u64,
    ) -> Result<Self,String> {

        if n < self.n
            || n % self.n != 0
        {
            return Err(
                "invalid repeated-code length".into()
            );
        }

        let k = self.k
            .checked_mul(n / self.n)
            .ok_or("repeated-code overflow")?;

        Ok(Self { n,k })
    }

    pub fn rho(&self) -> f64 {
        self.k as f64 / self.n as f64
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CountSource {
    Third,
    Johnson,
}

#[derive(Debug, Clone, Copy)]
pub struct Proximity {
    pub agree: f64,
    pub delta: f64,
    pub count: f64,
    pub list: f64,
    pub m: u64,
    pub source: CountSource,
}

fn johnson_list(
    agree: f64,
    rho: f64,
) -> Option<f64> {

    let denominator = agree * agree - rho;

    if denominator <= 0.0 {
        return None;
    }

    let result =
        ((agree-rho)/denominator).floor();

    if result.is_finite()
        && result >= 1.0
    {
        Some(result)
    } else {
        None
    }
}

fn johnson_count(
    word: Word,
    delta: f64,
    m: u64,
) -> Option<f64> {

    let rho = word.rho();

    let root = rho.sqrt();

    let big_m = m as f64 + 0.5;

    if rho <= 0.0
        || rho >= 1.0
        || delta < 0.0
        || m < 3
    {
        return None;
    }

    let count =
        (
            2.0 * big_m.powi(5)
            + 3.0 * big_m * delta * rho
        )
        / (3.0 * rho * root)
        * word.n as f64
        + big_m / root;

    if count.is_finite() {
        Some(count)
    } else {
        None
    }
}

pub fn johnson(
    word: Word,
    m: u64,
) -> Option<Proximity> {

    let rho = word.rho();

    if m < 3
        || rho <= 0.0
        || rho >= 1.0
    {
        return None;
    }

    let root = rho.sqrt();

    let agree =
        root + root / m as f64;

    let delta = 1.0-agree;

    if !(0.0..1.0).contains(&agree) {
        return None;
    }

    Some(Proximity {
        agree,
        delta,
        count: johnson_count(
            word,delta,m,
        )?,
        list: johnson_list(
            agree,rho,
        )?,
        m,
        source: CountSource::Johnson,
    })
}

/// Resolve the upstream directed-rounding convention for a shared
/// Johnson radius when the two codes have exactly the same rate.
///
/// Let r = sqrt(k/n), a = r + r/m. The real quotient r/(a-r)
/// is m. Upstream uses ceil of the 192-bit *upper* endpoint.
/// For dyadic rates, the root is dyadic iff the reduced numerator
/// is a square and the reduced denominator exponent is even.
/// If the root or r/m is not dyadic, the upper quotient is strictly
/// greater than m (upper root, lower positive slack). Otherwise all
/// these operations are exact in 192 bits for the admitted sizes.
/// The interval certificate separately checks the resulting integer
/// against its outward-rounded enclosure; no error bound is waived.
pub(crate) fn equal_rate_reference_slack(
    word: Word, driver: Word, m: u64,
) -> Option<u64> {
    if m < 3 || m > (1_u64 << 40)
        || word.k == 0 || word.k >= word.n
        || driver.k == 0 || driver.k >= driver.n
        || !word.n.is_power_of_two() || !driver.n.is_power_of_two()
        || u128::from(word.k) * u128::from(driver.n)
            != u128::from(driver.k) * u128::from(word.n)
    {
        return None;
    }
    let t = word.k.trailing_zeros();
    let exponent = word.n.trailing_zeros().checked_sub(t)?;
    let odd = word.k >> t;
    // Exact integer square root, not a floating-point equality test.
    let (mut lo, mut hi) = (0_u64, 1_u64 << 32);
    while hi - lo > 1 {
        let mid = lo + (hi - lo) / 2;
        if u128::from(mid) * u128::from(mid) <= u128::from(odd) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    let odd_m = m >> m.trailing_zeros();
    let exact = exponent % 2 == 0 && lo * lo == odd && lo % odd_m == 0;
    if exact { Some(m) } else { m.checked_add(1) }
}

pub fn at_distance(word: Word, agree: f64) -> Option<Proximity> {
    at_distance_from(word, agree, None)
}

fn at_distance_from(
    word: Word,
    agree: f64,
    driver: Option<(Word, u64)>,
) -> Option<Proximity> {

    if word.k >= word.n
        || !(0.0..1.0).contains(&agree)
    {
        return None;
    }

    let delta = 1.0-agree;

    let errors =
        (delta * word.n as f64).floor();

    let distance =
        (word.n-word.k) as f64;

    if 3.0 * errors < distance {

        return Some(Proximity {
            agree,
            delta,
            count: errors+1.0,
            list: 1.0,
            m: 0,
            source: CountSource::Third,
        });

    }

    let rho = word.rho();

    let root = rho.sqrt();

    let eta = agree-root;

    if eta <= 0.0 {
        return None;
    }

    let q = (root/eta).ceil();

    if !q.is_finite()
        || q >= u64::MAX as f64
    {
        return None;
    }

    let m = driver.and_then(|(source, parameter)|
        equal_rate_reference_slack(word, source, parameter)
    ).unwrap_or((q as u64).max(3));

    let list =
        if 2.0*delta*(word.n as f64)
            < distance
        {
            1.0
        } else {
            johnson_list(agree,rho)?
        };

    Some(Proximity {
        agree,
        delta,
        count: johnson_count(
            word,delta,m,
        )?,
        list,
        m,
        source: CountSource::Johnson,
    })
}

#[derive(Debug, Clone, Copy)]
pub struct Analysis {
    pub main: Proximity,
    pub mask: Proximity,
    pub list: f64,
    pub m: u64,
}

pub fn analyse(
    g: &StageGeometry,
    m: u64,
) -> Option<Analysis> {

    let main =
        Word::from_code(&g.main).ok()?;

    let mask =
        Word::from_code(&g.mask)
            .ok()?
            .repeated(main.n)
            .ok()?;

    let mask_rules =
        (mask.k as u128)
            * (main.n as u128)
        >
        (main.k as u128)
            * (mask.n as u128);

    if g.stage.k > 0
        && g.stage.h == 0
        && mask_rules
    {
        return None;
    }

    let (a,mut z) = if mask_rules {

        let z = johnson(mask,m)?;

        let a =
            at_distance_from(
                main,z.agree,Some((mask,m)),
            )?;

        (a,z)

    } else {

        let a = johnson(main,m)?;

        let z =
            at_distance_from(
                mask,a.agree,Some((main,m)),
            )?;

        (a,z)

    };

    // Repetition is analysed through a
    // larger RS code. The upstream analysis
    // adds a subcode list term for JOHNSON.

    if z.source == CountSource::Johnson {
        z.count += z.list;
    }

    Some(Analysis {
        main: a,
        mask: z,
        list: a.list.max(z.list),
        m,
    })
}

pub fn powers_error(rows: u64) -> f64 {

    rows.saturating_sub(1) as f64
        / card_e()
}

pub fn field_error(degree: u64) -> f64 {

    degree as f64 / card_e()
}

pub fn sample_error(
    list: f64,
    cube_bits: u32,
    samples: u64,
) -> f64 {

    let pair =
        if cube_bits >= 2 {
            field_error(
                u64::from(cube_bits)
            )
        } else {
            1.0 / (card_e()-1.0)
        };

    list*list/2.0
        * pair.powf(samples as f64)
}

pub fn closeness_error(
    g: &StageGeometry,
    a: &Analysis,
) -> f64 {

    if g.stage.k == 0 {

        return (
            a.main.count
            + a.mask.count
            + a.list
        ) / card_e();

    }

    let mask_term =
        if g.stage.h >= 1 {
            2.0*a.mask.count
        } else {
            0.0
        };

    (
        a.main.count
        + mask_term
        + 2.0*a.list
    ) / card_e()
}

pub fn group_holds(
    setting: &Settings,
    geometry: &StageGeometry,
    load: &Load,
    m: u64,
) -> bool {

    let Some(a) =
        analyse(geometry,m)
    else {
        return false;
    };

    let close =
        closeness_error(geometry,&a);

    let sample =
        load.messages as f64
        * sample_error(
            a.list,
            load.cube_bits,
            setting.samples,
        );

    let field =
        a.list * (
            powers_error(load.batched_rows)
            + field_error(1)
        );

    close <= setting.goal(
        setting.closeness_work
    )
    &&
    sample <= setting.goal(
        setting.sample_work
    )
    &&
    field <= setting.goal(
        setting.field_work
    )
}

pub fn largest_m(
    good: impl Fn(u64) -> bool,
) -> Option<u64> {

    const LIMIT:u64=1<<40;

    let mut lo=3_u64;

    while lo<67 && !good(lo) {
        lo+=1;
    }

    if lo==67 {
        return None;
    }

    let mut hi=lo+1;

    while hi<LIMIT && good(hi) {
        lo=hi;
        hi*=2;
    }

    if hi>=LIMIT {

        if good(LIMIT) {
            return Some(LIMIT);
        }

        hi=LIMIT;
    }

    while hi-lo>1 {

        let mid=lo+(hi-lo)/2;

        if good(mid) {
            lo=mid;
        } else {
            hi=mid;
        }
    }

    Some(lo)
}

pub fn size_group(
    settings: &Settings,
    geometry: &StageGeometry,
    load: &Load,
) -> Result<Analysis,String> {

    settings.validate()?;

    let m=largest_m(
        |m| group_holds(
            settings,
            geometry,
            load,
            m,
        )
    ).ok_or("no admissible Johnson parameter")?;

    analyse(geometry,m)
        .ok_or_else(
            || "invalid selected proximity".into()
        )
}

pub fn positions(
    agree: f64,
    goal: f64,
    extra: f64,
) -> Option<u64> {

    if !agree.is_finite()
        || !goal.is_finite()
        || !extra.is_finite()
        || agree<=0.0
        || agree>=1.0
        || extra<0.0
        || goal<=extra
    {
        return None;
    }

    let ok=|t:u64| {
        agree.powf(t as f64)+extra
            <=goal
    };

    let mut hi=1_u64;

    while !ok(hi) {

        hi*=2;

        if hi>1_u64<<32 {
            return None;
        }

    }

    let mut lo=hi/2;

    while hi-lo>1 {

        let mid=lo+(hi-lo)/2;

        if ok(mid) {
            hi=mid;
        } else {
            lo=mid;
        }

    }

    Some(hi)
}

pub fn cs_positions(
    s: &Settings,
    from: &Analysis,
    next: &Analysis,
    old_rows:u64,
    symbols:u64,
) -> Result<u64,String> {

    s.validate()?;

    let mut t=0_u64;

    let goal=s.goal(s.query_work);

    for _ in 0..128 {

        let rows=symbols
            .checked_mul(t)
            .and_then(
                |x|x.checked_add(old_rows)
            )
            .and_then(
                |x|x.checked_add(s.samples)
            )
            .ok_or("CS row overflow")?;

        let extra =
            next.list*powers_error(rows);

        let next_t =
            positions(
                from.main.agree,
                goal,
                extra,
            ).ok_or(
                "no admissible CS query count"
            )?;

        if next_t==t {
            return Ok(t);
        }

        if next_t<t {
            return Err(
                "non-monotonic CS iteration".into()
            );
        }

        t=next_t;
    }

    Err(
        "CS query iteration did not settle".into()
    )
}

pub fn base_positions(
    s: &Settings,
    a: &Analysis,
) -> Result<u64,String> {

    s.validate()?;

    positions(
        a.main.agree,
        s.goal(s.query_work),
        0.0,
    ).ok_or_else(
        || "no admissible BASE count".into()
    )
}

/// The reference's load for a further stage
/// of solve_stages(). Initial LIN stages
/// use a separate caller-defined load.
pub fn subsequent_load(
    previous:&StageGeometry,
    current:&StageGeometry,
) -> Result<Load,String> {

    let batched_rows=
        previous.main.r.max(1024)
            .checked_mul(3)
            .and_then(|n|n.checked_add(4))
            .ok_or("stage load overflow")?;

    Ok(Load {
        cube_bits:current.cube_bits()?,
        messages:1,
        batched_rows,
    })
}

#[cfg(test)]
mod tests {

    use super::*;

    #[test]
    fn reference_equal_rate_slack_cases() {
        // Known answers from pinned blocks/numbers/real.h, q.hi.ceil().
        for (n,k,m,expected) in [
            (32768,284,202,203), (32768,284,201,202),
            (4096,1024,348,349), (4096,1024,256,256),
            (4096,576,3,3), (4096,576,5,6),
        ] {
            let w=Word { n,k };
            let repeated=Word { n:2*n,k:2*k };
            assert_eq!(equal_rate_reference_slack(w,repeated,m),Some(expected));
            let a=johnson(w,m).unwrap();
            let z=at_distance_from(w,a.agree,Some((w,m))).unwrap();
            assert_eq!(z.source,CountSource::Johnson);
            assert_eq!(z.m,expected);
        }
        let w=Word { n:32768,k:284 };
        assert_eq!(equal_rate_reference_slack(w,Word {n:32768,k:285},202),None);
    }

    #[test]
    fn exact_power_of_two_queries() {

        assert_eq!(
            positions(0.5,2_f64.powi(-108),0.0),
            Some(108)
        );

    }

    #[test]
    fn impossible_extra_is_rejected() {

        assert_eq!(
            positions(0.5,0.01,0.01),
            None,
        );

    }

    #[test]
    fn query_minimality() {

        let a=0.3_f64;

        let goal=2_f64.powi(-108);

        let t=positions(a,goal,0.0).unwrap();

        assert!(a.powf(t as f64)<=goal);

        assert!(
            a.powf((t-1) as f64)>goal
        );

    }

    #[test]
    fn repeated_rate_is_preserved() {

        let w=Word {
            n:8192,
            k:314,
        };

        let z=w.repeated(262144).unwrap();

        assert_eq!(z.rho(),w.rho());

    }

    #[test]
    fn johnson_agreement_decreases() {

        let w=Word {
            n:32768,
            k:4168,
        };

        assert!(
            johnson(w,100).unwrap().agree
            <
            johnson(w,10).unwrap().agree
        );

    }

    #[test]
    fn integer_search_exact() {

        assert_eq!(
            largest_m(|m|m<=12345),
            Some(12345),
        );

    }

    #[test]
    fn integer_search_no_solution() {

        assert_eq!(
            largest_m(|_|false),
            None,
        );

    }

    #[test]
    fn third_distance_count() {

        let w=Word {
            n:100,
            k:20,
        };

        let a=at_distance(w,0.875).unwrap();

        assert_eq!(a.source,CountSource::Third);

        assert_eq!(a.count,13.0);

        assert_eq!(a.list,1.0);

    }
}

/// Initial LIN load, parameterized by the number
/// of relations admitted by the caller's sizing rule.
///
/// The geometry and the two-message load follow
/// blocks/frame/lin_frame.h.
pub fn lin_initial_load(
    geometry: &StageGeometry,
    batched_rows: u64,
) -> Result<Load, String> {
    if batched_rows == 0 {
        return Err("missing initial LIN load".into());
    }

    Ok(Load {
        cube_bits: geometry.cube_bits()?,
        messages: 2,
        batched_rows,
    })
}

/// Numerical audit of the query budgets for
/// an existing sequence of masked IOPP stages.
///
/// This is not a production security certificate.
/// The caller-supplied initial load must be
/// independently derived, and the arithmetic
/// must eventually be directed-rounding.
pub fn derive_query_budgets(
    settings: &Settings,
    stages: &[StageGeometry],
    initial_batched_rows: u64,
) -> Result<
    (
        Vec<crate::native_shape_plan::QueryBudget>,
        Vec<Analysis>,
    ),
    String,
> {
    settings.validate()?;

    if stages.len() < 2 {
        return Err("insufficient IOPP stages".into());
    }

    if stages.last().map(|g| g.stage.k) != Some(0)
        || stages.last().map(|g| g.stage.h) != Some(0)
    {
        return Err("invalid terminal IOPP stage".into());
    }

    let mut analyses = Vec::with_capacity(
        stages.len()
    );

    for (i, stage) in stages.iter().enumerate() {
        let load = if i == 0 {
            lin_initial_load(
                stage,
                initial_batched_rows,
            )?
        } else {
            subsequent_load(
                &stages[i - 1],
                stage,
            )?
        };

        let a = size_group(
            settings,
            stage,
            &load,
        )?;

        analyses.push(a);
    }

    let mut budgets = Vec::with_capacity(
        stages.len()
    );

    for i in 0..stages.len() {
        let t = if i + 1 == stages.len() {
            base_positions(
                settings,
                &analyses[i],
            )?
        } else {
            if stages[i].stage.k == 0 {
                return Err(
                    "premature terminal stage".into()
                );
            }

            cs_positions(
                settings,
                &analyses[i],
                &analyses[i + 1],
                1,
                3,
            )?
        };

        let budget =
            crate::native_shape_plan::QueryBudget {
                positions: t,
                work: u64::from(
                    settings.query_work
                ),
            };

        stages[i].check_budget(budget)?;

        budgets.push(budget);
    }

    Ok((budgets, analyses))
}

/// Parse the numerical security settings used
/// for REQUEST-scope sizing.
///
/// This parses only the security-related policy
/// items. Full policy authorization remains a
/// separate production obligation.
pub fn request_settings_from_policy(
    policy: &str,
) -> Result<Settings, String> {
    let lines: Vec<Vec<&str>> = policy.lines()
        .map(|line| {
            line.split('#')
                .next()
                .unwrap_or("")
                .split_whitespace()
                .collect()
        })
        .filter(|line: &Vec<&str>| {
            !line.is_empty()
        })
        .collect();

    let scalar = |name: &str|
        -> Result<u32, String>
    {
        let found: Vec<_> = lines.iter()
            .filter(|line| line[0] == name)
            .collect();

        if found.len() != 1
            || found[0].len() != 2
        {
            return Err(format!(
                "invalid policy scalar {name}"
            ));
        }

        found[0][1].parse()
            .map_err(|_| format!(
                "invalid policy integer {name}"
            ))
    };

    let work = |name: &str|
        -> Result<u32, String>
    {
        let found: Vec<_> = lines.iter()
            .filter(|line| {
                line.len() >= 2
                    && line[0] == "work"
                    && line[1] == name
            })
            .collect();

        if found.len() != 1
            || found[0].len() != 5
        {
            return Err(format!(
                "invalid work policy {name}"
            ));
        }

        found[0][2].parse()
            .map_err(|_| format!(
                "invalid work integer {name}"
            ))
    };

    let s = Settings {
        target: scalar("sec")?,
        samples: u64::from(
            scalar("answers")?
        ),
        instances: 1,
        field_work: work("field")?,
        sample_work: work("sample")?,
        closeness_work: work("closeness")?,
        query_work: work("positions")?,
    };

    s.validate()?;

    Ok(s)
}

#[cfg(test)]
mod integration_tests {
    use super::*;

    fn policy() -> &'static str {
        "sec 128\n\
         answers 1\n\
         work field 0 0 0\n\
         work sample 0 0 0\n\
         work closeness 0 0 0\n\
         work positions 20 28 32\n"
    }

    #[test]
    fn request_policy_scope() {
        let s =
            request_settings_from_policy(
                policy()
            ).unwrap();

        assert_eq!(s.target, 128);
        assert_eq!(s.samples, 1);
        assert_eq!(s.query_work, 20);
    }

    #[test]
    fn changed_policy_changes_budget_goal() {
        let a =
            request_settings_from_policy(
                policy()
            ).unwrap();

        let changed =
            policy().replace(
                "20 28 32",
                "21 28 32",
            );

        let b =
            request_settings_from_policy(
                &changed
            ).unwrap();

        assert_eq!(
            b.goal(b.query_work),
            2.0 * a.goal(a.query_work),
        );
    }

    #[test]
    fn duplicate_policy_rejected() {
        let text = format!(
            "{}sec 128\n",
            policy(),
        );

        assert!(
            request_settings_from_policy(
                &text
            ).is_err()
        );
    }

    #[test]
    fn missing_policy_rejected() {
        assert!(
            request_settings_from_policy(
                "sec 128\n"
            ).is_err()
        );
    }

    #[test]
    fn empty_stage_sequence_rejected() {
        let s =
            request_settings_from_policy(
                policy()
            ).unwrap();

        assert!(
            derive_query_budgets(
                &s,
                &[],
                5,
            ).is_err()
        );
    }
}

/// Exact own-request LIN BAT relation count.
/// Reference: lin_sized() and lin_plan_second(),
/// blocks/frame/lin_frame.h.
pub fn own_lin_batched_rows(
    samples: u64,
) -> Result<u64, String> {
    if samples == 0 {
        return Err("missing LIN samples".into());
    }

    samples.checked_mul(3)
        .and_then(|n| n.checked_add(2))
        .ok_or_else(|| {
            "LIN relation count overflow".into()
        })
}

#[cfg(test)]
mod lin_load_tests {
    use super::*;

    #[test]
    fn own_lin_relation_formula() {
        assert_eq!(
            own_lin_batched_rows(1).unwrap(),5
        );

        assert_eq!(
            own_lin_batched_rows(2).unwrap(),8
        );

        assert_eq!(
            own_lin_batched_rows(4).unwrap(),14
        );
    }

    #[test]
    fn invalid_own_lin_load() {
        assert!(
            own_lin_batched_rows(0).is_err()
        );

        assert!(
            own_lin_batched_rows(u64::MAX).is_err()
        );
    }
}
