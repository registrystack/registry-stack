// SPDX-License-Identifier: Apache-2.0

//! The exchange notifier: Camel's event notifier ported as synchronous,
//! value-free audit events written through the platform audit writer
//! before the response is sent.
//!
//! Event kinds follow Camel's: `exchangeCreated`, `exchangeSending` and
//! `exchangeSent` (endpoint id, method, path template, status, duration,
//! response size and digest), `exchangeRedelivery`,
//! `exchangeFailureHandled`, `exchangeCompleted`, and `exchangeFailed`
//! (error class, problem code). Each event carries the exchange id, the
//! concrete operation, the keyed caller reference, and the route id. It
//! records no bodies: no request payloads, no response payloads, no field
//! values, no filled query strings. The audit destination's rotation and
//! retention follow the shared `audit` block; the idempotency store is the
//! one retained body and keeps its own retention.
