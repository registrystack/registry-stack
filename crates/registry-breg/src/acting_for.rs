// SPDX-License-Identifier: Apache-2.0
//! Request-scoped acting-for party header parsing and applicability checks.

use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "runtime")]
use uuid::Uuid;

use crate::access::ActingForExplanation;
use crate::contract::FieldTypeSource;
#[cfg(feature = "runtime")]
use crate::model::CompiledRegistry;
use crate::model::{CompiledEntity, CompiledMembershipBoundary};

/// Request header naming the party (`recordId` UUID) the caller acts for.
#[cfg(feature = "runtime")]
pub const ACTING_FOR_HEADER: &str = "registry-acting-for";

#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ActingForHeaderError {
    Invalid,
}

#[cfg(feature = "runtime")]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum ActingForApplicabilityError {
    NotApplicable,
}

/// Parse an optional `Registry-Acting-For` header.
///
/// Absent returns `Ok(None)`. A repeated header, an empty value, or any value
/// that is not a canonical lowercase UUID returns `Err(Invalid)`.
#[cfg(feature = "runtime")]
pub(crate) fn parse_acting_for_header(
    headers: &axum::http::HeaderMap,
) -> Result<Option<Uuid>, ActingForHeaderError> {
    let mut values = headers.get_all(ACTING_FOR_HEADER).iter();
    let Some(first) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(ActingForHeaderError::Invalid);
    }
    let raw = first.to_str().map_err(|_| ActingForHeaderError::Invalid)?;
    let parsed = Uuid::parse_str(raw).map_err(|_| ActingForHeaderError::Invalid)?;
    if parsed.to_string() != raw {
        return Err(ActingForHeaderError::Invalid);
    }
    Ok(Some(parsed))
}

fn target_admits_acting_for(boundaries: &[CompiledMembershipBoundary]) -> bool {
    !boundaries.is_empty()
}

pub(crate) fn record_target<'a>(
    entity: &'a CompiledEntity,
    profile: &str,
) -> [(&'a str, &'a [CompiledMembershipBoundary]); 1] {
    [(&entity.id, crate::membership::boundaries(entity, profile))]
}

/// A named party must narrow every target, through keys of one Record type.
/// Grants without any membership boundary have no acting-for explanation.
pub(crate) fn explain_grant<'a>(
    entities: &BTreeMap<String, CompiledEntity>,
    targets: impl IntoIterator<Item = (&'a str, &'a [CompiledMembershipBoundary])>,
) -> Option<ActingForExplanation> {
    let mut keys = BTreeSet::new();
    let mut unbounded = BTreeSet::new();
    for (id, boundaries) in targets {
        if !target_admits_acting_for(boundaries) {
            unbounded.insert(id);
        }
        for boundary in boundaries {
            let source = entities.get(&boundary.membership_entity)?;
            let declaration = source.membership.as_ref()?;
            let FieldTypeSource::Reference { target, .. } =
                &source.fields.get(&declaration.key)?.field_type
            else {
                return None;
            };
            keys.insert(target.clone());
        }
    }
    (!keys.is_empty()).then(|| ActingForExplanation {
        usable: unbounded.is_empty() && keys.len() == 1,
        key_record_types: keys.into_iter().collect(),
        unbounded_targets: unbounded.into_iter().map(str::to_owned).collect(),
    })
}

#[cfg(feature = "runtime")]
pub(crate) fn grant_supports_acting_for<'a>(
    registry: &CompiledRegistry,
    targets: impl IntoIterator<Item = (&'a str, &'a [CompiledMembershipBoundary])>,
) -> bool {
    explain_grant(registry.entities(), targets).is_some_and(|grant| grant.usable)
}

/// Check whether the caller may name a party for the grant's targets.
///
/// Refuses when a party is named on a delegated token (`act` claim) or on a
/// grant that has no usable membership boundary.
#[cfg(feature = "runtime")]
pub(crate) fn check_acting_for_applicable<'a>(
    registry: &CompiledRegistry,
    targets: impl IntoIterator<Item = (&'a str, &'a [CompiledMembershipBoundary])>,
    delegated: bool,
) -> Result<(), ActingForApplicabilityError> {
    if delegated || !grant_supports_acting_for(registry, targets) {
        return Err(ActingForApplicabilityError::NotApplicable);
    }
    Ok(())
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};

    #[test]
    fn parses_absent_valid_and_invalid_acting_for_headers() {
        let empty = HeaderMap::new();
        assert_eq!(parse_acting_for_header(&empty), Ok(None));

        let party = Uuid::new_v4();
        let mut valid = HeaderMap::new();
        valid.insert(
            ACTING_FOR_HEADER,
            HeaderValue::from_str(&party.to_string()).unwrap(),
        );
        assert_eq!(parse_acting_for_header(&valid), Ok(Some(party)));

        // Uppercase is non-canonical and refused.
        let mut uppercase = HeaderMap::new();
        uppercase.insert(
            ACTING_FOR_HEADER,
            HeaderValue::from_str(&party.to_string().to_uppercase()).unwrap(),
        );
        assert_eq!(
            parse_acting_for_header(&uppercase),
            Err(ActingForHeaderError::Invalid)
        );

        // Empty value is refused.
        let mut blank = HeaderMap::new();
        blank.insert(ACTING_FOR_HEADER, HeaderValue::from_static(""));
        assert_eq!(
            parse_acting_for_header(&blank),
            Err(ActingForHeaderError::Invalid)
        );

        // Repeated header is refused.
        let mut repeated = HeaderMap::new();
        repeated.append(
            ACTING_FOR_HEADER,
            HeaderValue::from_str(&party.to_string()).unwrap(),
        );
        repeated.append(
            ACTING_FOR_HEADER,
            HeaderValue::from_str(&party.to_string()).unwrap(),
        );
        assert_eq!(
            parse_acting_for_header(&repeated),
            Err(ActingForHeaderError::Invalid)
        );

        // Non-UUID text is refused.
        let mut garbage = HeaderMap::new();
        garbage.insert(ACTING_FOR_HEADER, HeaderValue::from_static("not-a-uuid"));
        assert_eq!(
            parse_acting_for_header(&garbage),
            Err(ActingForHeaderError::Invalid)
        );
    }
}
