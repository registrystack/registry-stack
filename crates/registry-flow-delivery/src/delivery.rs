// SPDX-License-Identifier: Apache-2.0

//! Join a verified review to the protected request. Casework admission and
//! terminal-result verification belong to the review adapter. These types
//! compare its independently recorded and observed bindings, never infer a
//! match from a display name, email or phone number.
use std::collections::BTreeMap;

use chrono::{DateTime, Utc};
use registry_documents_client::{ActorKind, GranteeRef};
use registry_notifications_client::Recipient;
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
            submission_digest: binding_digest(submission_digest)?,
        })
    }
}

/// A contact is resolved only by the installed directory.
#[derive(Serialize)]
pub(crate) struct Address {
    pub(crate) grantee: ExternalId,
    /// Not part of the binding. An operator can name it while a run waits
    /// for it, and the grant itself records it.
    #[serde(skip)]
    sign_in_issuer: Option<ExternalId>,
    pub(crate) contact: Recipient,
}

impl Address {
    pub(crate) fn reader(&self) -> GranteeRef {
        GranteeRef {
            issuer: None,
            sign_in_issuer: self.sign_in_issuer.clone(),
            subject: self.grantee.clone(),
            kind: ActorKind::Human,
        }
    }
}

/// The direct case keeps its original serialized binding. A counter
/// operation can narrow an approved directory only at the grant or notice
/// boundary. Earlier content is bound to the entire authorized set.
#[derive(Serialize)]
#[serde(untagged)]
enum Audience {
    Direct(Address),
    Directory {
        readers: BTreeMap<String, Address>,
        #[serde(skip)]
        selected: Option<String>,
    },
}

#[derive(Serialize)]
#[serde(transparent)]
pub struct Target(Audience);

impl Target {
    pub fn new(subject: &str, contact: Recipient) -> Result<Self, Failure> {
        if !contact.is_well_formed() {
            return Err(Failure::Binding);
        }
        Ok(Self(Audience::Direct(Address {
            grantee: identifier(subject)?,
            sign_in_issuer: None,
            contact,
        })))
    }

    /// Say where the one person of this target signs in.
    pub fn signing_in_at(self, issuer: &str) -> Result<Self, Failure> {
        let Audience::Direct(mut address) = self.0 else {
            return Err(Failure::Binding);
        };
        address.sign_in_issuer = Some(identifier(issuer)?);
        Ok(Self(Audience::Direct(address)))
    }

    pub fn directory(
        choices: BTreeMap<String, Target>,
        selected: Option<&str>,
    ) -> Result<Self, Failure> {
        if choices.is_empty() || selected.is_some_and(|name| !choices.contains_key(name)) {
            return Err(Failure::Denied);
        }
        let mut readers = BTreeMap::new();
        for (key, Target(audience)) in choices {
            local(&key)?;
            let Audience::Direct(address) = audience else {
                return Err(Failure::Binding);
            };
            if readers
                .values()
                .any(|reader: &Address| reader.grantee == address.grantee)
            {
                return Err(Failure::Binding);
            }
            readers.insert(key, address);
        }
        Ok(Self(Audience::Directory {
            readers,
            selected: selected.map(str::to_owned),
        }))
    }

    pub(crate) fn selected(&self) -> Result<&Address, Failure> {
        match &self.0 {
            Audience::Direct(address) => Ok(address),
            Audience::Directory { readers, selected } => selected
                .as_ref()
                .and_then(|name| readers.get(name))
                .ok_or(Failure::Denied),
        }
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
        binding_digest(value)?;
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
    /// An installed template carrying only explicitly mapped business facts.
    Independent,
    Ready,
    Refusal,
}

pub(crate) fn binding_digest(value: &str) -> Result<Digest, Failure> {
    Digest::new(value).map_err(|_invalid_digest| Failure::Binding)
}

pub(crate) fn identifier(value: &str) -> Result<ExternalId, Failure> {
    ExternalId::new(value).map_err(|_invalid_external_id| Failure::Binding)
}

pub(crate) fn local(value: &str) -> Result<LocalId, Failure> {
    LocalId::new(value).map_err(|_invalid_local_id| Failure::Binding)
}

pub(crate) fn instant(value: &str) -> Result<DateTime<Utc>, Failure> {
    value
        .parse()
        .map_err(|_invalid_owner_timestamp| Failure::InvalidEvidence)
}

pub(crate) fn valid_id(value: &str) -> bool {
    uuid::Uuid::parse_str(value).is_ok_and(|id| !id.is_nil() && id.to_string() == value)
}
