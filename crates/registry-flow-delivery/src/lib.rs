// SPDX-License-Identifier: Apache-2.0

//! One bounded owner exchange at a time. The worker reserves an effect before
//! calling an adapter and persists protected inputs and results outside history.
//! No adapter schedules a retry or acquires authority on behalf of the worker.
//!
//! Document delivery uses a grant to a specific human reader and a separate
//! notice with a document reference. The recipient signs in to retrieve the
//! granted version. Notifications has no attachment field. A requirement to
//! attach the PDF is unsupported and must stop installation of that variant.
//! A public link or a second mail transport would bypass the grant.
//!
//! An authenticated delivery report confirms the notice reached its
//! destination. It cannot establish that anyone opened the PDF. For a
//! counter recipient, staff remain responsible for informing the applicant.
use registry_notifications_client::ProblemCode;
use registry_platform_dispatch::idempotency_key;
use serde::Serialize;

pub mod delivery;
pub mod documents;
pub mod handoff;
pub mod notices;

/// All values come from the pinned run and its installed binding. Destination
/// is the resolved stable identity of the receiver, never its mutable alias.
#[derive(Clone, Copy)]
pub struct Effect<'a> {
    pub institution: &'a str,
    pub run: &'a str,
    pub element: &'a str,
    pub operation: &'a str,
    pub destination: &'a str,
}

impl Effect<'_> {
    /// Distinct parts of a compound activity (reserve and upload, for
    /// example) are independently recoverable. Payload changes must collide
    /// with the original key, never manufacture a second identity.
    pub fn key(self, part: &str) -> Result<String, Failure> {
        for value in [
            self.institution,
            self.run,
            self.element,
            self.operation,
            self.destination,
        ] {
            delivery::identifier(value)?;
        }
        delivery::local(part)?;
        Ok(idempotency_key(
            b"registry-flow-delivery-v1",
            &[
                self.institution.as_bytes(),
                self.run.as_bytes(),
                self.element.as_bytes(),
                self.operation.as_bytes(),
                self.destination.as_bytes(),
                part.as_bytes(),
            ],
        ))
    }
}

/// The host owns the attempt budget and the reservation lock. A lookup can
/// never be promoted to a new send by the adapter.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    First,
    Lookup,
    Repeat,
}

/// Value-free failures. None may silently take a business exit.
#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Failure {
    #[error("the operation or its pinned inputs do not match")]
    Binding,
    #[error("permission denied at the destination")]
    Denied,
    #[error("the owner has not confirmed the outcome")]
    Unknown,
    #[error("the owner holds no receipt for this key")]
    NoReceipt,
    /// Speaks for this request alone. An earlier one may have been taken.
    #[error("the owner refused the request before it took anything")]
    Refused,
    /// The owner itself did not allow the write, or a read before it. Speaks for
    /// this request alone, like `Refused`. A denial after the write is `Denied`.
    #[error("the owner did not allow the request and took nothing")]
    NotAllowed,
    /// The owner answered 401. It says nothing about the request, and nothing
    /// about a write before it.
    #[error("the owner refused the sign-in")]
    SignInRefused,
    /// The same answer to the write or to a read before it, so the owner took
    /// nothing. Speaks for this request alone, like `Refused`.
    #[error("the owner refused the sign-in and took nothing")]
    NotSignedIn,
    /// Speaks for this request alone, like `Refused`.
    #[error("the request never reached the owner")]
    NotSent,
    /// The seconds that the receiver asked to wait, and the code with which
    /// Notifications names its limit. It does not say whether an earlier
    /// request, or this one behind a gateway, was taken.
    #[error("the receiver asked to wait before the same request comes again")]
    Busy(Option<u64>, Option<ProblemCode>),
    #[error("the receiver does not protect a repeated submission")]
    UnsafeRepeat,
    #[error("the recovery window has ended")]
    Expired,
    #[error("the owner reply did not match the request")]
    InvalidEvidence,
    #[error("the configured operation is not available")]
    Unavailable,
    #[error("the required document access is no longer active")]
    InactiveGrant,
    /// The store asks where the person signs in, and the installation does
    /// not say. The store refused the request before it recorded anything.
    #[error("the installation does not name the sign-in issuer of the recipient")]
    SignInIssuerMissing,
    /// An earlier request left without the sign-in issuer that the
    /// installation names now, and its answer is still open. The store
    /// compares the two, so this one is not sent.
    #[error("the sign-in issuer was named while an earlier request is open")]
    SignInIssuerChanged,
}

// Serde can quote a protected value. Keep the distinction between an
// invalid command binding and untrustworthy evidence from the owner.
fn invalid_binding(_may_quote_command: serde_json::Error) -> Failure {
    Failure::Binding
}

fn invalid_evidence(_may_quote_receipt: serde_json::Error) -> Failure {
    Failure::InvalidEvidence
}

fn digest(value: &impl Serialize) -> Result<String, Failure> {
    let value = serde_json::to_value(value).map_err(invalid_binding)?;
    let bytes = registry_platform_canonical_json::canonicalize_json(&value)
        .map_err(|_may_quote_binding| Failure::Binding)?;
    Ok(registry_platform_config::sha256_uri(&bytes))
}
