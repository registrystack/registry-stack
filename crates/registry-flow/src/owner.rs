// SPDX-License-Identifier: Apache-2.0
//! Boundary for installed product adapters. No bearer or destination URL
//! crosses this boundary. Adapters resolve the original binding and acquire
//! fresh authority for every operation, including receipt queries.

use crate::Limit;
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use uuid::Uuid;

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Invocation {
    pub run: Uuid,
    pub step: String,
    pub operation: String,
    pub operation_key: String,
    pub destination: String,
    pub audience: String,
    pub service_role: String,
    pub binding_revision: String,
    /// The checked call, including only its projected fields and settings.
    pub call: Value,
    /// Separate producer-only subject, correlation and authorisation evidence.
    pub protected: Value,
    pub deadline_seconds: Option<i64>,
}

impl Invocation {
    /// Resolve the selected operation under the original, pinned procedure.
    pub(crate) fn selected<'a>(
        &self,
        plan: &'a dyn crate::Plan,
    ) -> Option<&'a registry_flow_core::Operation> {
        let compiled = plan.execution()?;
        let process = compiled
            .processes
            .get(self.protected["procedure"].as_str()?)?;
        let step = process.steps.get(self.protected["step"].as_str()?)?;
        if step.reference != self.operation || self.call["step"] != step.id {
            return None;
        }
        compiled.operation(step)
    }

    // Both worker dispatch and late lookup derive these from the checked route.
    // Keep them out of the stored request and its digest.
    pub(crate) fn for_owner(mut self, trigger: &str, repeated: Option<Value>) -> Self {
        self.protected["process"] = trigger.into();
        if let Some(steps) = repeated {
            self.protected["repeated"] = steps;
        }
        self
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Mode {
    Dispatch,
    /// Perform only the unstarted content upload for a verified reservation.
    /// This mode must never reserve, publish, or return to ordinary dispatch.
    ResumeUpload,
    Lookup,
    /// Settle by key with the owner. Never create work or invoke an action.
    Close,
}

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Acceptance {
    /// Original accepted binding, including the owner's request and policy IDs,
    /// exact subject and submission digest for a human task.
    pub binding: Value,
    pub created_at: DateTime<Utc>,
    pub due_at: Option<DateTime<Utc>>,
    pub available_until: DateTime<Utc>,
}

pub enum Observation {
    /// Human tasks always report acceptance before a terminal result.
    Accepted(Acceptance),
    /// Authenticated terminal evidence for this exact invocation. The adapter
    /// validates the owner-specific binding and projects the permitted reply.
    Confirmed {
        output: Value,
        evidence: Value,
        completed_at: Option<DateTime<Utc>>,
    },
    /// The notification owner verified delivery on this exact operation and
    /// the document owner established that the corresponding grant is inactive.
    /// Neither pending delivery nor a failed permission check proves this.
    DeliveredAccessInactive {
        evidence: Value,
    },
    /// The owner, on its own clock, committed expiry.
    Expired {
        evidence: Value,
        expired_at: DateTime<Utc>,
    },
    /// Verified closure or prevention of a commit on the original key.
    Closed {
        evidence: Value,
    },
    Pending,
    /// Definitive proof that no send happened or can still succeed. The
    /// dispatch costs no attempt, and the next one follows after a pause that
    /// grows with the absence. The recovery time has not begun.
    NotDispatched,
    /// The owner itself asked to wait and took nothing of this dispatch. It
    /// costs no attempt and the same request follows under the same key.
    /// Stopping still asks the owner. The same answer from something in front
    /// of the owner is `Unknown`.
    Busy {
        retry_after_seconds: Option<u64>,
        limit: Option<Limit>,
    },
    /// A predecessor release could not be verified before sending a
    /// correction. This attempt never submitted the successor.
    ReturnUnavailable,
    /// The document owner refused a request for access before it recorded
    /// anything, because the installation does not say where the recipient
    /// signs in. Nobody got access. An operator can name the issuer, and the
    /// same step then goes on under its original key. A notice about that
    /// access reports the same before it leaves, when its own list of people
    /// does not name the issuer that the grant names.
    RecipientSignInMissing,
    /// A request for access left without the sign-in issuer that the
    /// installation names now, and its answer is still open. This attempt sent
    /// nothing. Only the original request can find out what the owner recorded.
    RecipientSignInChanged,
    /// An authenticated lookup for the exact saved request and key found
    /// no receipt. A delayed original may still be in flight.
    NoReceipt,
    /// The credential of this attempt names another account than the one that
    /// the request was prepared under. Nothing was sent, asked or closed: an
    /// owner answers an account only about its own keys. It says nothing
    /// about an earlier request.
    OtherAccount,
    /// The owner refused this request itself, before it took anything. It
    /// speaks for this dispatch alone: an earlier one may have been taken.
    Refused,
    /// Like `Refused`, because the owner accepts no sign-in from the issuer
    /// of the person that the request names.
    RecipientIssuerUnknown,
    /// The answer names a signing key that this installation does not trust.
    /// Nothing in it was used. The operator may activate that key.
    UntrustedKey,
    /// The owner refused what the request asks for by a rule of its own, and
    /// may keep the key. No later request under it can succeed. The code is
    /// one that the owner publishes, and carries no value.
    Rejected {
        code: Option<String>,
    },
    /// The owner rejected a guarded write on this dispatch. This is
    /// neither a receipt nor proof that a previous send did not commit.
    ConditionRefused,
    /// The exact reservation exists but its separate content upload has
    /// provably never started. Lookup itself has performed no mutation.
    UploadRequired,
    Unknown,
    Denied,
    Invalid,
}

/// Names the setting that the operator has to add, `recipientSignInIssuer`.
pub(crate) const RECIPIENT_SIGN_IN_MISSING: &str = "recipient-sign-in-issuer-missing";

/// The operator takes the setting out again until the first answer is back.
pub(crate) const RECIPIENT_SIGN_IN_CHANGED: &str = "recipient-sign-in-issuer-changed";

impl Observation {
    /// Whether the dispatch that got this answer reached nobody or was refused
    /// before the owner took anything. Only then is its attempt given back,
    /// and a request without a counted attempt can go again without asking the
    /// owner. Every answer that leaves a doubt keeps the attempt.
    pub(crate) fn took_nothing(&self) -> bool {
        match self {
            Self::NotDispatched
            | Self::Busy { .. }
            | Self::Refused
            | Self::RecipientSignInMissing
            | Self::RecipientIssuerUnknown
            | Self::ReturnUnavailable
            | Self::OtherAccount => true,
            Self::Accepted(_)
            | Self::Confirmed { .. }
            | Self::DeliveredAccessInactive { .. }
            | Self::Expired { .. }
            | Self::Closed { .. }
            | Self::Pending
            | Self::NoReceipt
            | Self::Rejected { .. }
            | Self::UntrustedKey
            | Self::ConditionRefused
            | Self::UploadRequired
            | Self::Unknown
            | Self::Denied
            | Self::RecipientSignInChanged
            | Self::Invalid => false,
        }
    }
}

pub(crate) const INACTIVE_DELIVERY: &str = "delivered-access-inactive";

pub(crate) fn inactive_receipt(evidence: Value) -> Option<Value> {
    if evidence.as_object()?.is_empty() {
        return None;
    }
    Some(serde_json::json!({"condition":INACTIVE_DELIVERY,"receipt":evidence}))
}

/// An operation whose steps wait, because the check of its owner was never
/// right in this process.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NotServing {
    /// The connection of the project and the operation, joined by a dot.
    pub operation: String,
    /// The reason that a waiting run shows, or `not-checked`.
    pub cause: &'static str,
}

#[async_trait]
pub trait Owner: Send + Sync {
    /// Name of the optional projected settlement time. Only this field
    /// duplicates the authenticated clock on a confirmed human observation.
    /// Earlier implementations have a fixed projection.
    fn completion_field(&self, _request: &Invocation) -> Option<&str> {
        Some("completedAt")
    }

    /// Only the approved operation may identify a manual reconciliation role.
    fn reconciliation_role(&self, _request: &Invocation) -> Option<&str> {
        None
    }

    /// Public name of the installed access profile, never a credential.
    fn access_profile(&self, _operation: &str) -> Option<&str> {
        None
    }

    /// Compiled-in private adapter tables. Never accept SQL from a package
    /// or from runtime configuration.
    fn migrations(&self) -> &'static [crate::Migration] {
        &[]
    }

    /// Live checks of the approved owner contracts before activation.
    async fn preflight(&self) -> crate::Result<()> {
        Ok(())
    }

    /// What the operator can change after `preflight` refused, without the
    /// file. None when the owner has nothing more to say than the error.
    async fn preflight_finding(&self) -> Option<registry_platform_yaml::Diagnostic> {
        None
    }

    /// Whether the files that the operator gave to this owner can be used. It
    /// asks nobody else, and `preflight` includes it.
    fn own_files(&self) -> crate::Result<()> {
        Ok(())
    }

    /// Whether a request that was sent may be looked up and closed while
    /// `preflight` fails. Only for an owner whose `access` does not compare its
    /// present contract for such a call.
    fn asked_early(&self) -> bool {
        false
    }

    /// The operations that cannot be used yet, each one once.
    fn not_serving(&self) -> Vec<NotServing> {
        Vec::new()
    }

    /// Runs beside the workers while Flow serves, and may end before them.
    async fn watch(&self) {}

    /// Whether this call may go to its owner in this process. A host answers
    /// with the error of its check until that check was right once. A step
    /// whose owner is away or does not fit then waits and is checked again.
    async fn fits(&self, _request: &Invocation, _mode: Mode) -> crate::Result<()> {
        Ok(())
    }

    /// Where a request goes and under which account, in a form that names
    /// neither. The runtime asks before each dispatch until something may have
    /// left, and then supplies the last answer to every call in protected.route.
    async fn route(&self, _request: &Invocation) -> crate::Result<Option<Value>> {
        Ok(None)
    }

    /// Keep a temporary outage distinct from a revoked service grant.
    async fn access(&self, request: &Invocation) -> crate::Result<()> {
        if self.permits(request).await {
            Ok(())
        } else {
            Err(crate::Error::Denied)
        }
    }

    /// Compare the pinned binding against the live permissions. Fail closed
    /// on a missing operation, revoked role or changed destination.
    async fn permits(&self, request: &Invocation) -> bool;
    /// Construct a non-sending owner request. Exclusive writes require
    /// preparation. The runtime persists the exact returned value before
    /// dispatch and supplies it to every observe in protected.prepared.
    /// `Error::Conflict` says that the owner has a later revision of the
    /// record that this step was decided on, and nothing else.
    async fn prepare(&self, _request: &Invocation) -> crate::Result<Option<Value>> {
        Ok(None)
    }

    /// Each invocation performs at most one attempt. Network uncertainty
    /// must return Unknown, never NotDispatched or a business outcome.
    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation;
}
