// SPDX-License-Identifier: Apache-2.0

//! Join a verified review to the protected request. Casework admission and
//! terminal-result verification belong to the review adapter. These types
//! compare its independently recorded and observed bindings, never infer a
//! match from a display name, email or phone number.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use registry_messaging_client::Recipient;
use registry_platform_yaml::{Digest, ExternalId, LocalId};
use serde::Serialize;
use serde_json::Value;

use crate::{digest, Effect, Failure};

/// From the admitted application and the office's accepted request. The
/// subject is an opaque reference to the exact version, not a lookup key.
#[derive(Serialize, PartialEq, Eq)]
pub struct Origin {
    subject: ExternalId,
    provider: ExternalId,
    policy: LocalId,
    request: ExternalId,
    submission_digest: Digest,
}

impl Origin {
    pub fn new(
        subject: &str,
        provider: &str,
        policy: &str,
        request: &str,
        submission_digest: &str,
    ) -> Result<Self, Failure> {
        Ok(Self {
            subject: identifier(subject)?,
            provider: identifier(provider)?,
            policy: local(policy)?,
            request: identifier(request)?,
            submission_digest: Digest::new(submission_digest).map_err(|_| Failure::Binding)?,
        })
    }
}

/// One original, validated grantee and one approved contact. Neither one
/// can be supplied again when preparing a message.
#[derive(Serialize)]
pub struct Target {
    pub(crate) grantee: ExternalId,
    pub(crate) contact: Recipient,
}

impl Target {
    pub fn new(subject: &str, contact: Recipient) -> Result<Self, Failure> {
        if !contact.is_well_formed() {
            return Err(Failure::Binding);
        }
        Ok(Self {
            grantee: identifier(subject)?,
            contact,
        })
    }
}

#[derive(Serialize, PartialEq, Eq)]
pub struct BoundReview(String);

impl BoundReview {
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Load only from the host's protected record of the accepted request.
    pub fn from_record(value: &str) -> Result<Self, Failure> {
        Digest::new(value).map_err(|_| Failure::Binding)?;
        Ok(Self(value.to_owned()))
    }
}

#[derive(Serialize)]
pub struct Application {
    institution: ExternalId,
    run: ExternalId,
    origin: Origin,
    pub(crate) target: Target,
    pub(crate) facts: BTreeMap<LocalId, Value>,
}

impl Application {
    /// Pass only verified, projected scalar facts. Layout data, credentials
    /// and unclassified answers have no place in this record.
    pub fn new<'a>(
        effect: Effect<'_>,
        origin: Origin,
        target: Target,
        fields: impl IntoIterator<Item = (&'a str, Value)>,
    ) -> Result<Self, Failure> {
        let mut facts = BTreeMap::new();
        for (name, value) in fields {
            let valid = match &value {
                Value::String(s) => s.len() <= 4096 && !s.chars().any(char::is_control),
                Value::Number(n) => n
                    .as_i64()
                    .is_some_and(|x| x.unsigned_abs() <= 9_007_199_254_740_991),
                Value::Bool(_) => true,
                _ => false,
            };
            if !valid || facts.len() >= 64 || facts.insert(local(name)?, value).is_some() {
                return Err(Failure::Binding);
            }
        }
        Ok(Self {
            institution: identifier(effect.institution)?,
            run: identifier(effect.run)?,
            origin,
            target,
            facts,
        })
    }

    /// Keep with the accepted review. Reconstruct the application from its
    /// protected record when consuming the owner's terminal evidence.
    pub fn binding(&self) -> Result<BoundReview, Failure> {
        digest(self).map(BoundReview)
    }

    pub fn resolve(
        self,
        accepted: &BoundReview,
        observed: &Origin,
        completed_at: DateTime<Utc>,
        decision: Decision,
    ) -> Result<Reviewed, Failure> {
        if self.binding()? != *accepted || self.origin != *observed {
            return Err(Failure::Binding);
        }
        let identity = digest(&(accepted, completed_at, &decision))?;
        match decision {
            Decision::Approved => Ok(Reviewed::Approved(Approval {
                application: self,
                identity,
                completed_at,
            })),
            Decision::Refused(reason)
                if !reason.trim().is_empty()
                    && reason.len() <= 1024
                    && !reason.chars().any(char::is_control) =>
            {
                Ok(Reviewed::Refused(Refusal {
                    application: self,
                    identity,
                    reason,
                }))
            }
            _ => Err(Failure::Binding),
        }
    }

    pub(crate) fn check(&self, effect: Effect<'_>) -> Result<(), Failure> {
        if self.institution.as_str() != effect.institution || self.run.as_str() != effect.run {
            return Err(Failure::Binding);
        }
        Ok(())
    }
}

/// Supply only a verified terminal decision, never a partial answer.
#[derive(Serialize)]
pub enum Decision {
    Approved,
    Refused(String),
}

pub enum Reviewed {
    Approved(Approval),
    Refused(Refusal),
}

pub struct Approval {
    pub(crate) application: Application,
    pub(crate) identity: String,
    pub(crate) completed_at: DateTime<Utc>,
}

pub struct Refusal {
    pub(crate) application: Application,
    pub(crate) identity: String,
    pub(crate) reason: String,
}

#[derive(Copy, Clone, PartialEq, Eq, Serialize)]
pub enum ResultKind {
    Ready,
    Refusal,
}

pub(crate) fn identifier(value: &str) -> Result<ExternalId, Failure> {
    ExternalId::new(value).map_err(|_| Failure::Binding)
}

pub(crate) fn local(value: &str) -> Result<LocalId, Failure> {
    LocalId::new(value).map_err(|_| Failure::Binding)
}

pub(crate) fn instant(value: &str) -> Result<DateTime<Utc>, Failure> {
    value.parse().map_err(|_| Failure::InvalidEvidence)
}

pub(crate) fn valid_id(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}
