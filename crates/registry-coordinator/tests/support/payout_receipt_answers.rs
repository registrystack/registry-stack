// SPDX-License-Identifier: Apache-2.0
//! What the Adapter answers when Coordinator asks for the receipt of a payout.
use registry_payment_client::PaymentProblemCode::{
    self, Forbidden, NotFound, OutcomeUnknown, ReceiptExpired, ReceiptUnresolved, RecoveryHeld,
    Unavailable,
};

/// Each refusal of the receipt route, the code that Coordinator makes of it, and
/// whether a person who looked at the provider's statement can then end the run.
pub const PAYOUT_RECEIPT_ANSWERS: [(PaymentProblemCode, &str, bool); 7] = [
    // The Adapter has no command under this key, for example because the
    // request never arrived.
    (ReceiptUnresolved, "receipt-unresolved", true),
    (ReceiptExpired, "receipt-unresolved", true),
    // It has the payout and cannot say what became of it.
    (RecoveryHeld, "outcome-unknown", true),
    (OutcomeUnknown, "outcome-unknown", true),
    (Unavailable, "observation-unavailable", false),
    // A wrong connection or a missing right: nobody looked the payout up.
    (NotFound, "observation-refused", false),
    (Forbidden, "observation-refused", false),
];
