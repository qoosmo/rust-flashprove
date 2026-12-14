//! Public research verifier entry point. No proof-derived authorization.
pub use flashprove_walk::native_global_verify::{
    AuthorizedInference, GlobalError, GlobalInputs, TrustedAuthorization,
};
use std::fmt;

#[derive(Debug)]
pub enum PublicVerificationError {
    InvalidPolicy(String),
    UnsupportedProfile(&'static str),
    Global(GlobalError),
}
impl fmt::Display for PublicVerificationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidPolicy(e) => write!(f, "invalid policy: {e}"),
            Self::UnsupportedProfile(e) => write!(f, "unsupported profile: {e}"),
            Self::Global(e) => write!(f, "global verification: {e}"),
        }
    }
}
impl std::error::Error for PublicVerificationError {}

/// Exact-match classification follows cp_verify.cpp's documented policy
/// contract. This is only an admission gate, not validation of the policy.
pub fn require_exact_h821_profile(policy: &[u8]) -> Result<(), PublicVerificationError> {
    use PublicVerificationError::{InvalidPolicy, UnsupportedProfile};
    let field = |key: &str| policy_field(policy, key);
    let n = |key: &str| policy_number(policy, key);
    if field("version")? != "H821" {
        return Err(UnsupportedProfile("protocol version"));
    }
    let sh = n("sh")?;
    let exact = 1_u32
        .checked_shl(sh)
        .ok_or_else(|| InvalidPolicy("sh overflow".into()))?;
    if n("sT")?.checked_add(4) != Some(sh)
        || n("C")? != exact
        || n("theta")? != exact
        || n("cap")? != 0
    {
        return Err(UnsupportedProfile("non-exact acceptance policy"));
    }
    supported_context(policy).map(|_| ())
}

fn policy_field<'a>(policy: &'a [u8], key: &str) -> Result<&'a str, PublicVerificationError> {
    use PublicVerificationError::InvalidPolicy;
    if policy.len() > 1024 * 1024 {
        return Err(InvalidPolicy("policy size limit".into()));
    }
    let text = std::str::from_utf8(policy).map_err(|e| InvalidPolicy(e.to_string()))?;
    let mut found = None;
    for line in text.lines() {
        let mut parts = line.split('#').next().unwrap_or("").split_whitespace();
        if parts.next() == Some(key) {
            let value = parts
                .next()
                .ok_or_else(|| InvalidPolicy(format!("missing {key}")))?;
            if parts.next().is_some() || found.replace(value).is_some() {
                return Err(InvalidPolicy(format!("ambiguous {key}")));
            }
        }
    }
    found.ok_or_else(|| InvalidPolicy(format!("missing {key}")))
}

fn policy_number(policy: &[u8], key: &str) -> Result<u32, PublicVerificationError> {
    policy_field(policy, key)?
        .parse()
        .map_err(|_| PublicVerificationError::InvalidPolicy(format!("invalid {key}")))
}

fn supported_context(policy: &[u8]) -> Result<u32, PublicVerificationError> {
    use PublicVerificationError::UnsupportedProfile;

    let log_context = policy_number(policy, "lt")?;
    let expected = match log_context {
        6 => [8, 2, 512, 4, 2, 128, 1024, 512, 4, 512, 1],
        10 => [48, 2, 5120, 40, 8, 128, 16384, 8192, 128, 202048, 1],
        _ => {
            return Err(UnsupportedProfile(
                "model geometry outside validated H821 fixture shapes",
            ))
        }
    };
    let keys = [
        "L", "ll", "d", "H", "G", "dh", "f", "fe", "NE", "V", "toksrc",
    ];
    for (key, expected) in keys.into_iter().zip(expected) {
        if policy_number(policy, key)? != expected {
            return Err(UnsupportedProfile(
                "model geometry outside validated H821 fixture shapes",
            ));
        }
    }
    Ok(1_u32 << log_context)
}

/// Accept only after the existing KEY -> LINK -> REQ verifier succeeds.
/// This API deliberately does not issue clipped-gap or production verdicts.
pub fn verify_authorized(
    input: GlobalInputs<'_>,
) -> Result<AuthorizedInference, PublicVerificationError> {
    require_exact_h821_profile(input.policy)?;
    flashprove_walk::native_global_verify::verify(input).map_err(PublicVerificationError::Global)
}

#[cfg(test)]
mod tests {
    use super::*;
    const P: &str = "version H821\nlt 6\nL 8\nll 2\nd 512\nH 4\nG 2\ndh 128\nf 1024\nfe 512\nNE 4\nV 512\ntoksrc 1\nC 256\ntheta 256\ncap 0\nsh 8\nsT 4\n";
    #[test]
    fn exact_profile() {
        assert!(require_exact_h821_profile(P.as_bytes()).is_ok());
    }
    #[test]
    fn clipped_cannot_be_exact() {
        for (a, b) in [
            ("cap 0", "cap 1"),
            ("C 256", "C 257"),
            ("theta 256", "theta 255"),
            ("sT 4", "sT 3"),
        ] {
            assert!(matches!(
                require_exact_h821_profile(P.replace(a, b).as_bytes()),
                Err(PublicVerificationError::UnsupportedProfile(_))
            ));
        }
    }
    #[test]
    fn larger_geometry_is_not_a_verdict() {
        assert!(matches!(
            require_exact_h821_profile(P.replace("lt 6", "lt 10").as_bytes()),
            Err(PublicVerificationError::UnsupportedProfile(_))
        ));
    }
    #[test]
    fn full_size_geometry_is_admitted_as_a_unit() {
        let policy = b"lt 10\nL 48\nll 2\nd 5120\nH 40\nG 8\ndh 128\nf 16384\nfe 8192\nNE 128\nV 202048\ntoksrc 1\n";
        assert_eq!(supported_context(policy).unwrap(), 1024);
        let partial = P.replace("lt 6", "lt 10").replace("L 8", "L 48");
        assert!(matches!(
            supported_context(partial.as_bytes()),
            Err(PublicVerificationError::UnsupportedProfile(_))
        ));
    }

    #[test]
    fn malformed_policy_is_not_admitted() {
        for p in [
            format!("{P}cap 0\n"),
            P.replace("sh 8", "sh 32"),
            P.replace("theta 256\n", ""),
        ] {
            assert!(matches!(
                require_exact_h821_profile(p.as_bytes()),
                Err(PublicVerificationError::InvalidPolicy(_))
            ));
        }
    }
}

/// Explicitly named policy, independent of the proof and supplied configuration.
/// Numeric semantics: upstream vf_common.h (PolicyNamed, policyEmpty, aboveClip)
/// and cp_verify.cpp (cpPolicyHeld, cpCovered).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClippedGapPolicy {
    pub clip: u32,
    pub theta: u32,
    pub cap: u32,
    pub scale: u32,
    pub digit_shift: u32,
}
impl ClippedGapPolicy {
    pub fn parse(s: &str) -> Result<Self, PublicVerificationError> {
        use PublicVerificationError::InvalidPolicy;
        let mut words = s.split(',');
        if words.next() != Some("clipped-gap") {
            return Err(InvalidPolicy("expected clipped-gap policy name".into()));
        }
        let mut next = || -> Result<u32, PublicVerificationError> {
            let s = words
                .next()
                .ok_or_else(|| InvalidPolicy("missing named policy number".into()))?;
            if s.is_empty()
                || s.len() > 10
                || !s.bytes().all(|b| b.is_ascii_digit())
                || (s.len() > 1 && s.starts_with('0'))
            {
                return Err(InvalidPolicy("invalid named policy number".into()));
            }
            s.parse()
                .map_err(|_| InvalidPolicy("named policy number overflow".into()))
        };
        let p = Self {
            clip: next()?,
            theta: next()?,
            cap: next()?,
            scale: next()?,
            digit_shift: next()?,
        };
        if words.next().is_some() {
            return Err(InvalidPolicy("extra named policy number".into()));
        }
        Ok(p)
    }

    fn from_policy(policy: &[u8]) -> Result<Self, PublicVerificationError> {
        let n = |key: &str| policy_number(policy, key);
        Ok(Self {
            clip: n("C")?,
            theta: n("theta")?,
            cap: n("cap")?,
            scale: n("s")?,
            digit_shift: n("sh")?,
        })
    }

    fn check(&self, count: u32, context: u32) -> Result<(), PublicVerificationError> {
        use PublicVerificationError::{InvalidPolicy, UnsupportedProfile};
        if self.digit_shift != 8 || self.scale > 63 {
            return Err(UnsupportedProfile("clipped-gap digit/scale geometry"));
        }
        let least = 1u32 << self.digit_shift;
        if self.clip < least
            || self.theta < least
            || self.theta > self.clip
            || self.cap > context
            || self.cap >= (1 << 16)
        {
            return Err(InvalidPolicy("clipped-gap bounds".into()));
        }
        if self.clip == least && self.theta == least && self.cap == 0 {
            return Err(InvalidPolicy("named clipped-gap is exact-match".into()));
        }
        if count == 0 {
            // The original emits YES for y-only; this is deliberately not the
            // clipped-gap request-token acceptance API. Leave that path open.
            return Err(UnsupportedProfile("clipped-gap next-token-only request"));
        }
        if self.theta == self.clip && count <= self.cap {
            return Err(InvalidPolicy(
                "named policy permits every covered token".into(),
            ));
        }
        Ok(())
    }

    fn above_clip(&self, count: u32) -> u32 {
        let least = 1u32 << self.digit_shift;
        let k = self.cap.min(count);
        if self.clip <= least {
            return k;
        }
        let room =
            u128::from(count) * u128::from(self.theta - least) / u128::from(self.clip - least);
        room.min(u128::from(k)) as u32
    }
}
impl fmt::Display for ClippedGapPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "clipped-gap C={} theta={} cap={} s={} sh={}",
            self.clip, self.theta, self.cap, self.scale, self.digit_shift
        )
    }
}

/// A completed named-policy verification. No raw reply is exposed as a
/// verified next token when e < T (the file then contains the zero placeholder).
#[derive(Debug)]
pub struct AuthorizedClippedInference {
    verified: AuthorizedInference,
    policy: ClippedGapPolicy,
    first: u32,
    last: u32,
    above_clip: u32,
    has_next_token: bool,
}
impl AuthorizedClippedInference {
    pub fn policy(&self) -> ClippedGapPolicy {
        self.policy
    }
    pub fn first_covered_token(&self) -> u32 {
        self.first
    }
    pub fn last_covered_token(&self) -> u32 {
        self.last
    }
    pub fn above_clip_bound(&self) -> u32 {
        self.above_clip
    }
    pub fn next_token(&self) -> Option<u32> {
        self.has_next_token.then(|| self.verified.token())
    }
    pub fn copy(&self) -> u32 {
        self.verified.copy()
    }
}

pub fn verify_authorized_clipped(
    input: GlobalInputs<'_>,
    expected: ClippedGapPolicy,
) -> Result<AuthorizedClippedInference, PublicVerificationError> {
    use PublicVerificationError::{InvalidPolicy, UnsupportedProfile};
    if policy_field(input.policy, "version")? != "H821" {
        return Err(UnsupportedProfile("protocol version"));
    }
    let context = supported_context(input.policy)?;
    if policy_number(input.policy, "sT")?.checked_add(4) != Some(expected.digit_shift)
        || policy_number(input.policy, "F")? != 24
    {
        return Err(UnsupportedProfile("not the supported step-table policy"));
    }
    if ClippedGapPolicy::from_policy(input.policy)? != expected {
        return Err(InvalidPolicy("named policy mismatch".into()));
    }
    let request = flashprove_format::Request::parse(input.request, context as usize)
        .map_err(|e| InvalidPolicy(e.to_string()))?;
    request
        .validate_window()
        .map_err(|e| InvalidPolicy(e.to_string()))?;
    if request.tokens.len() != context as usize {
        return Err(UnsupportedProfile("request context"));
    }
    let token = flashprove_format::parse_next_token(input.reply)
        .map_err(|e| InvalidPolicy(e.to_string()))?;
    request
        .validate_next_token(token)
        .map_err(|e| InvalidPolicy(e.to_string()))?;
    let last = request.e.min(context - 1);
    let count = last.saturating_sub(request.r);
    expected.check(count, context)?;
    let has_next_token = request.e == context;
    // The same cryptographic acceptance path, including the existing
    // HeadCoverage and HeadLedgerBindings::bind_policy equations.
    let verified = flashprove_walk::native_global_verify::verify(input)
        .map_err(PublicVerificationError::Global)?;
    Ok(AuthorizedClippedInference {
        verified,
        policy: expected,
        first: request.r + 1,
        last,
        above_clip: expected.above_clip(count),
        has_next_token,
    })
}

#[cfg(test)]
mod clipped_policy_tests {
    use super::*;
    #[test]
    fn original_small_policy_and_above_clip() {
        let p = ClippedGapPolicy::parse("clipped-gap,9244130,323343,1,16,8").unwrap();
        assert!(p.check(32, 64).is_ok());
        assert_eq!(p.above_clip(32), 1);
        assert_eq!(
            p.to_string(),
            "clipped-gap C=9244130 theta=323343 cap=1 s=16 sh=8"
        );
    }
    #[test]
    fn empty_and_exact_policies_refused() {
        for s in [
            "clipped-gap,255,255,0,16,8",
            "clipped-gap,300,255,0,16,8",
            "clipped-gap,256,257,0,16,8",
            "clipped-gap,256,256,0,16,8",
            "clipped-gap,256,256,3,16,8",
        ] {
            assert!(ClippedGapPolicy::parse(s).unwrap().check(3, 64).is_err());
        }
        assert!(ClippedGapPolicy::parse("clipped-gap,256,256,3,16,8")
            .unwrap()
            .check(4, 64)
            .is_ok());
    }
    #[test]
    fn upstream_above_clip_examples() {
        let p = ClippedGapPolicy::parse("clipped-gap,100000,40000,64,16,8").unwrap();
        assert_eq!(p.above_clip(32), 12);
        assert_eq!(p.above_clip(3), 1);
        assert_eq!(p.above_clip(2), 0);
    }
    #[test]
    fn policy_syntax_fail_closed() {
        for s in [
            "exact-match,256,256,0,16,8",
            "clipped-gap,01,256,0,16,8",
            "clipped-gap,256,256,0,16",
            "clipped-gap,256,256,0,16,8,0",
            "clipped-gap,256,256,0,16, 8",
            "clipped-gap,4294967296,256,0,16,8",
        ] {
            assert!(ClippedGapPolicy::parse(s).is_err());
        }
    }
}
