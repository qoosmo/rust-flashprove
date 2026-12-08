
//! Global autonomous H821 verification boundary.
//!
//! Authorization is supplied by a trusted application,
//! never extracted from an untrusted inference proof.

use crate::{
    native_key_verify::verify_key,
    native_link_public::verify_leaf,
    native_model_identity::configuration,
    request_audit::{
        AutonomousInferenceInputs,
        audit_autonomous_inference,
    },
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedAuthorization {
    pub model_identity: [u8; 32],
    pub configuration: [u8; 32],
    pub leaf_root: [u8; 32],
    pub copy: u32,
}

pub struct GlobalInputs<'a> {
    pub authorization: &'a TrustedAuthorization,
    pub key: &'a [u8],
    pub link: &'a [u8],
    pub proof: &'a [u8],
    pub policy: &'a [u8],
    pub layout: &'a [u8],
    pub scales: &'a [u8],
    pub request: &'a [u8],
    pub reply: &'a [u8],
}

/// This type cannot be constructed externally.
#[derive(Debug)]
pub struct AuthorizedInference {
    model_identity: [u8; 32],
    configuration: [u8; 32],
    leaf_root: [u8; 32],
    copy: u32,
    token: u32,
}

impl AuthorizedInference {
    pub fn model_identity(&self) -> [u8; 32] {
        self.model_identity
    }

    pub fn configuration(&self) -> [u8; 32] {
        self.configuration
    }

    pub fn leaf_root(&self) -> [u8; 32] {
        self.leaf_root
    }

    pub fn copy(&self) -> u32 {
        self.copy
    }

    pub fn token(&self) -> u32 {
        self.token
    }
}

#[derive(Debug)]
pub enum GlobalError {
    Input(&'static str),
    Configuration(String),
    Authorization(&'static str),
    Key(String),
    Link(String),
    Inference(String),
    InternalPanic,
}

impl std::fmt::Display for GlobalError {
    fn fmt(
        &self,
        f: &mut std::fmt::Formatter<'_>,
    ) -> std::fmt::Result {
        write!(f, "{self:?}")
    }
}

impl std::error::Error for GlobalError {}

fn verify_inner(
    input: GlobalInputs<'_>,
) -> Result<AuthorizedInference, GlobalError> {

    let auth = input.authorization;

    if input.reply.len() != 4 {
        return Err(
            GlobalError::Input("invalid reply length")
        );
    }

    if input.key.is_empty()
        || input.link.is_empty()
        || input.proof.is_empty()
        || input.request.is_empty()
    {
        return Err(
            GlobalError::Input("empty required input")
        );
    }

    let token = u32::from_le_bytes(
        input.reply.try_into()
            .map_err(|_| {
                GlobalError::Input("invalid reply")
            })?
    );

    let config = configuration(
        input.policy,
        input.layout,
        input.scales,
    ).map_err(GlobalError::Configuration)?;

    if config != auth.configuration {
        return Err(
            GlobalError::Authorization(
                "configuration digest mismatch"
            )
        );
    }

    let (copy, _) = crate::read_head(input.proof)
        .map_err(|e| {
            GlobalError::Inference(e.to_string())
        })?;

    if copy != auth.copy {
        return Err(
            GlobalError::Authorization(
                "unauthorized stored copy"
            )
        );
    }

    let anchor = verify_key(
        input.key,
        input.policy,
        input.layout,
        input.scales,
        auth.model_identity,
    ).map_err(|e| {
        GlobalError::Key(format!("{e:?}"))
    })?;

    if anchor.configuration() != config {
        return Err(
            GlobalError::Authorization(
                "KEY configuration mismatch"
            )
        );
    }

    let leaf = verify_leaf(
        &anchor,
        input.link,
        input.policy,
        input.layout,
        input.scales,
    ).map_err(GlobalError::Link)?;

    if leaf.configuration() != config {
        return Err(
            GlobalError::Authorization(
                "LINK configuration mismatch"
            )
        );
    }

    if leaf.root() != auth.leaf_root {
        return Err(
            GlobalError::Authorization(
                "unauthorized leaf root"
            )
        );
    }

    audit_autonomous_inference(
        AutonomousInferenceInputs {
            leaf: &leaf,
            authorized_copy: auth.copy,
            proof: input.proof,
            request: input.request,
            reply: input.reply,
            policy: input.policy,
            layout: input.layout,
            scales: input.scales,
        }
    ).map_err(GlobalError::Inference)?;

    Ok(AuthorizedInference {
        model_identity: auth.model_identity,
        configuration: config,
        leaf_root: leaf.root(),
        copy: auth.copy,
        token,
    })
}

/// Fail-closed API for the currently supported profile.
///
/// Internal panics are distinguished from ordinary
/// rejection. They are never classified as acceptance.
pub fn verify(
    input: GlobalInputs<'_>,
) -> Result<AuthorizedInference, GlobalError> {

    match std::panic::catch_unwind(
        std::panic::AssertUnwindSafe(
            || verify_inner(input)
        )
    ) {
        Ok(result) => result,
        Err(_) => Err(GlobalError::InternalPanic),
    }
}
