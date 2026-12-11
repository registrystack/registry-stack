// SPDX-License-Identifier: Apache-2.0
//! Request-scoped acting-for party header parsing and applicability checks.

#[cfg(any(feature = "runtime", feature = "tooling"))]
use std::collections::BTreeSet;

#[cfg(feature = "runtime")]
use uuid::Uuid;

#[cfg(any(feature = "runtime", feature = "tooling"))]
use crate::contract::FieldTypeSource;
#[cfg(any(feature = "runtime", feature = "tooling"))]
use crate::model::{CompiledMembershipBoundary, CompiledRegistry};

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

/// The distinct target Record types referenced by `membership.key` across a
/// grant's membership boundaries.
#[cfg(any(feature = "runtime", feature = "tooling"))]
pub(crate) fn key_record_types<'a>(
    registry: &CompiledRegistry,
    boundaries: impl IntoIterator<Item = &'a CompiledMembershipBoundary>,
) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    for boundary in boundaries {
        let Some(source) = registry.entities().get(&boundary.membership_entity) else {
            continue;
        };
        let Some(declaration) = &source.membership else {
            continue;
        };
        if let Some(FieldTypeSource::Reference { target, .. }) = source
            .fields
            .get(&declaration.key)
            .map(|field| &field.field_type)
        {
            targets.insert(target.clone());
        }
    }
    targets
}

/// Whether a grant with `boundaries` can accept `Registry-Acting-For`: it must
/// declare at least one membership boundary and every boundary's membership key
/// must point at the same Record type.
#[cfg(feature = "runtime")]
pub(crate) fn grant_supports_acting_for<'a>(
    registry: &CompiledRegistry,
    boundaries: impl IntoIterator<Item = &'a CompiledMembershipBoundary>,
) -> bool {
    let mut saw_any = false;
    let targets = key_record_types(
        registry,
        boundaries.into_iter().inspect(|_| {
            saw_any = true;
        }),
    );
    saw_any && targets.len() == 1
}

/// Check whether `acting_for` may be used with `claims` and `boundaries`.
///
/// Refuses when a party is named on a delegated token (`act` claim) or on a
/// grant that has no usable membership boundary.
#[cfg(feature = "runtime")]
pub(crate) fn check_acting_for_applicable<'a>(
    registry: &CompiledRegistry,
    boundaries: impl IntoIterator<Item = &'a CompiledMembershipBoundary>,
    delegated: bool,
) -> Result<(), ActingForApplicabilityError> {
    if delegated || !grant_supports_acting_for(registry, boundaries) {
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
