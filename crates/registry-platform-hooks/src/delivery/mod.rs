// SPDX-License-Identifier: Apache-2.0

//! The delivery core: the at-least-once notification delivery worker and the
//! neutral delivery INSERT.
//!
//! The worker claims due deliveries under `FOR UPDATE SKIP LOCKED` leases,
//! reaps expired leases, expires retained payloads, schedules retries from
//! the per-delivery frozen retry profile, dead-letters exhausted work, and
//! offers bounded operator status and replay. It validates the retained
//! canonical envelope against the claim and sends its bytes unchanged.
//! Standard Webhooks signs the claimed event ID, the lease's attempt
//! timestamp, and the exact envelope bytes.
//!
//! A delivery row names the kind of handler that answers it. For the `url`
//! kind the worker signs and sends, and the bounded response body is the
//! answer. For `rhai` the worker resolves the product's runnable
//! handler for the row's binding and reads the answer back from it; the
//! reviewed program is the product's, and the engine that runs it is this
//! crate's `executor` module when the product enables it. The
//! answer is the same [`crate::HookMessage`] either way: bounded, canonical,
//! digested, and recorded in the delivery state. An answer that proposes
//! hands the proposal to the product's apply seam between the answer and
//! finalization, and the row records what became of it: nothing proposed,
//! applied, refused, or dead-lettered.
//!
//! Everything product-owned enters through [`DeliverySeams`]: the key
//! material, the audit journal, the operational-event
//! vocabulary, the registry identity preflight, and the activated
//! destinations. The pieces every product fills the same way live beside the
//! seams so no product re-implements them: the `url` destination
//! ([`UrlDestination`]: Standard Webhooks signing, the closed request template, and
//! the bounded answer read), the pooled connection, the uninhabited
//! [`NoLocalHandler`], the audit words and entry shape
//! ([`hook_audit_entry`]), and the activation-record identity preflight
//! ([`verify_active_package`]). The library carries no product
//! name and no product policy; [`DeliveryConfig`] carries the product's
//! schema name and delivery source identity.

mod audit;
mod backlog;
mod binding;
#[cfg(test)]
mod captured_binding_tests;
mod connection;
mod destination;
mod identity;
mod insert;
mod retention;
mod seams;
mod service;
mod store;
mod url_binding;

pub use audit::{hook_audit_entry, InvalidDeliveryAudit, MAX_AUDIT_COMPILED_DELIVERY_ID_BYTES};
pub use binding::{blocked_deliveries_in_transaction, BlockedDeliveries, CapturedBinding};
pub use connection::NoLocalHandler;
pub use destination::{
    url_destination_address, url_destination_address_selected, SharedUrlDestination,
    UrlDestination, UrlDestinationAddress, UrlDestinationError, UrlDestinationParts,
    MIN_HMAC_SHA256_KEY_BYTES,
};
pub use identity::verify_active_package;
pub use insert::{insert_delivery, DeliveryCapture};
pub use registry_platform_config::UrlHookDestinationConfig;
pub use registry_platform_dispatch::postgres::RetentionError;
pub use retention::{prune_terminal_deliveries, terminal_delivery_eligibility};
pub use seams::{
    DeliveryAuditDisposition, DeliveryAuditOutcome, DeliveryAuditPhase, DeliveryAuditRecord,
    DeliveryConnection, DeliveryError, DeliveryOperationalEvent, DeliverySeams,
    DeliverySignatureFields, DeliverySignatureRefused, DeliveryTransitionCode, DestinationAnswer,
    HandlerRunFailure, HookDestination, HookHandler, HookHandlerBinding, ProposalApplication,
    ProposalCode, ProposalOutcome, ProposalReceiptRecovery, ProposalSummary,
};
pub use service::{
    DeliveryConfig, DeliveryFailureReason, DeliveryOutcome, DeliveryService, DeliveryStatus,
    DeliveryStatusKind, DeliveryWorker, RetainedBindingError, MAX_DELIVERY_STATUS_RESULTS,
};
pub use url_binding::{
    activate_url_hook_destination, activate_url_hook_destinations, check_url_hook_destination,
    check_url_hook_destination_file, ActivatedUrlHookDestinations, UrlHookActivationError,
};
