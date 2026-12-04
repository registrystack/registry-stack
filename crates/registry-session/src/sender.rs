// SPDX-License-Identifier: Apache-2.0

//! The sender: the service sends a reviewer's Casework call itself, with the
//! Casework bearer and the source pair, on the closed set of calls that need the
//! pair. No check response ever carries the source bearer.

pub(crate) mod shapes;
