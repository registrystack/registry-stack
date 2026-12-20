// SPDX-License-Identifier: Apache-2.0
//! Bounded script execution mechanics shared across Registry Stack products.
//!
//! The crate prepares and runs reviewed Rhai source under explicit resource
//! limits. The owning product decides what its scripts mean. Products keep
//! entry-point names, helper inventories, source-review policy, every input and
//! output conversion, result validation, cancellation handling, and every
//! public error. Product adapters may name Rhai types directly and need no
//! conversion through JSON. A product may construct a fresh engine per call
//! or retain one engine and its registration surface for the process lifetime.

pub mod rhai;
