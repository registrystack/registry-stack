// SPDX-License-Identifier: Apache-2.0

//! Checked identifiers and receipt values shared by delivery activities.
use chrono::{DateTime, Utc};
use registry_platform_yaml::{Digest, ExternalId, LocalId};
use serde::Serialize;

use crate::Failure;

#[derive(Copy, Clone, PartialEq, Eq, Serialize)]
pub enum ResultKind {
    /// An installed template carrying only explicitly mapped business facts.
    Independent,
    Ready,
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
