// SPDX-License-Identifier: Apache-2.0
//! Request-scoped acting-for header parsing and applicability checks.

use std::collections::{BTreeMap, BTreeSet};

#[cfg(feature = "runtime")]
use registry_platform_oidc::call_context::ACTING_FOR_ACTOR_HEADER;
#[cfg(feature = "runtime")]
use uuid::Uuid;

use crate::access::ActingForExplanation;
use crate::contract::FieldTypeSource;
#[cfg(feature = "runtime")]
use crate::model::CompiledRegistry;
use crate::model::{CompiledEntity, CompiledMembershipBoundary};

/// Request header naming the party (`recordId` UUID) the caller acts for.
#[cfg(feature = "runtime")]
pub use registry_platform_oidc::call_context::ACTING_FOR_HEADER;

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

/// A party-only operation must never use its caller's own memberships
/// when the request names another actor.
#[cfg(feature = "runtime")]
pub(crate) fn parse_acting_for_header(
    headers: &axum::http::HeaderMap,
) -> Result<Option<Uuid>, ActingForHeaderError> {
    if headers.contains_key(ACTING_FOR_ACTOR_HEADER) {
        return Err(ActingForHeaderError::Invalid);
    }
    parse_acting_for_party(headers)
}

/// Validate the stated subject as received, borrowing it from the request.
#[cfg(feature = "runtime")]
pub(crate) fn parse_stated_actor(
    headers: &axum::http::HeaderMap,
) -> Result<Option<&str>, ActingForHeaderError> {
    let mut values = headers.get_all(ACTING_FOR_ACTOR_HEADER).iter();
    let Some(actor) = values.next() else {
        return Ok(None);
    };
    let bytes = actor.as_bytes();
    if values.next().is_some()
        || !(1..=512).contains(&bytes.len())
        || !bytes.iter().all(u8::is_ascii_graphic)
    {
        return Err(ActingForHeaderError::Invalid);
    }
    actor
        .to_str()
        .map(Some)
        .map_err(|_| ActingForHeaderError::Invalid)
}

#[cfg(feature = "runtime")]
pub(crate) fn parse_party_binding(
    headers: &axum::http::HeaderMap,
) -> Result<Option<crate::idempotency::PartyBinding>, ActingForHeaderError> {
    use crate::idempotency::PartyBinding;
    match (
        parse_acting_for_party(headers)?,
        parse_stated_actor(headers)?,
    ) {
        (None, None) => Ok(None),
        (None, Some(_)) => Err(ActingForHeaderError::Invalid),
        (Some(party), None) => Ok(Some(PartyBinding::direct(party))),
        (Some(party), Some(actor)) => Ok(Some(PartyBinding::stated(party, actor))),
    }
}

/// Parse the party for the HTTP gate, before route-specific admission.
///
/// Absent returns `Ok(None)`. A repeated header, an empty value, or any value
/// that is not a canonical lowercase UUID returns `Err(Invalid)`.
#[cfg(feature = "runtime")]
pub(crate) fn parse_acting_for_party(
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

/// A `within` boundary reaches everything below each assigned node, so naming
/// one party would not narrow the rows to that party.
fn target_admits_acting_for(boundaries: &[CompiledMembershipBoundary]) -> bool {
    !boundaries.is_empty() && !boundaries.iter().any(CompiledMembershipBoundary::is_within)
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

#[cfg(feature = "runtime")]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum PartyScopeViolation {
    Outside,
    Transfer,
}

#[cfg(feature = "runtime")]
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PartyScope {
    key_record_type: String,
    fields: BTreeMap<String, BTreeSet<String>>,
}

#[cfg(feature = "runtime")]
impl PartyScope {
    pub(crate) fn from_grant(
        registry: &CompiledRegistry,
        targets: &BTreeMap<String, Vec<CompiledMembershipBoundary>>,
    ) -> Result<Self, PartyScopeViolation> {
        let grant = explain_grant(
            registry.entities(),
            targets
                .iter()
                .map(|(id, entries)| (id.as_str(), entries.as_slice())),
        )
        .filter(|grant| grant.usable)
        .ok_or(PartyScopeViolation::Outside)?;
        let key_record_type = grant
            .key_record_types
            .into_iter()
            .next()
            .ok_or(PartyScopeViolation::Outside)?;
        let mut fields = BTreeMap::<String, BTreeSet<String>>::new();
        for (id, entries) in targets {
            if let Some(membership) = registry
                .entities()
                .get(id)
                .and_then(|entity| entity.membership.as_ref())
            {
                fields
                    .entry(id.clone())
                    .or_default()
                    .insert(membership.key.clone());
            }
            for entry in entries {
                fields
                    .entry(id.clone())
                    .or_default()
                    .insert(entry.field.clone());
                let source = registry
                    .entities()
                    .get(&entry.membership_entity)
                    .and_then(|entity| entity.membership.as_ref())
                    .ok_or(PartyScopeViolation::Outside)?;
                fields
                    .entry(entry.membership_entity.clone())
                    .or_default()
                    .insert(source.key.clone());
            }
        }
        Ok(Self {
            key_record_type,
            fields,
        })
    }
}

#[cfg(feature = "runtime")]
type PartyRow<'a> = (
    &'a str,
    Uuid,
    &'a serde_json::Map<String, serde_json::Value>,
);

/// Every target of an Action accepting the header has a membership boundary
/// under the strict rule in `explain_grant`. That makes this scope complete.
/// Loosening that rule requires a declared party key first.
///
/// Nobody may transfer a party's record in a Proposal started for that party.
/// A transfer requires its own Proposal started for neither party.
#[cfg(feature = "runtime")]
pub(crate) fn check_party_scope<'a>(
    registry: &CompiledRegistry,
    recorded: Option<Uuid>,
    scope: Option<&PartyScope>,
    current: impl IntoIterator<Item = PartyRow<'a>>,
    after: impl IntoIterator<Item = PartyRow<'a>>,
) -> Result<(), PartyScopeViolation> {
    use PartyScopeViolation::{Outside, Transfer};
    let Some(party) = recorded else { return Ok(()) };
    let scope = scope.ok_or(Outside)?;
    if !registry.entities().contains_key(&scope.key_record_type) {
        return Err(Outside);
    }
    for (kind, fields) in &scope.fields {
        let entity = registry.entities().get(kind).ok_or(Outside)?;
        for field in fields {
            if field != crate::membership::CANONICAL_ID
                && !matches!(
                    entity.fields.get(field).map(|field| &field.field_type),
                    Some(FieldTypeSource::Reference { target, .. }) if target == &scope.key_record_type
                )
            {
                return Err(Outside);
            }
        }
    }
    // A Record type the frozen scope does not name, such as a target a later
    // package activation added to the Action, cannot be shown to belong to
    // the party and is outside it.
    let belongs = |(kind, id, row): PartyRow<'_>| {
        let known = kind == scope.key_record_type || scope.fields.contains_key(kind);
        known
            && (kind != scope.key_record_type || id == party)
            && scope.fields.get(kind).into_iter().flatten().all(|field| {
                if field == crate::membership::CANONICAL_ID {
                    id == party
                } else {
                    row.get(field)
                        .and_then(serde_json::Value::as_str)
                        .and_then(|value| Uuid::parse_str(value).ok())
                        == Some(party)
                }
            })
    };
    let mut existing = BTreeSet::new();
    for row in current {
        if !belongs(row) {
            return Err(Outside);
        }
        existing.insert((row.0, row.1));
    }
    for row in after {
        if !belongs(row) {
            return Err(if existing.contains(&(row.0, row.1)) {
                Transfer
            } else {
                Outside
            });
        }
    }
    Ok(())
}

#[cfg(all(test, feature = "runtime"))]
mod tests {
    use super::*;
    use axum::http::{HeaderMap, HeaderValue};
    use serde_json::{json, Value};
    use PartyScopeViolation::{Outside, Transfer};

    #[test]
    fn stated_actor_accepts_visible_ascii_at_both_length_limits() {
        let mut headers = HeaderMap::new();
        assert!(parse_stated_actor(&headers).unwrap().is_none());
        let visible = (b'!'..=b'~').collect::<Vec<_>>();
        for actor in [b"!".as_slice(), &visible, &[b'~'; 512]] {
            headers.insert(
                ACTING_FOR_ACTOR_HEADER,
                HeaderValue::from_bytes(actor).unwrap(),
            );
            assert!(parse_stated_actor(&headers)
                .unwrap()
                .is_some_and(|s| s.as_bytes() == actor));
        }
    }

    #[test]
    fn party_only_admission_never_drops_a_stated_actor() {
        let mut headers = HeaderMap::new();
        headers.insert(ACTING_FOR_ACTOR_HEADER, HeaderValue::from_static("actor-2"));
        assert_eq!(
            parse_acting_for_header(&headers),
            Err(ActingForHeaderError::Invalid)
        );
        headers.insert(
            ACTING_FOR_HEADER,
            HeaderValue::from_static("00000000-0000-4000-8000-0000000000aa"),
        );
        assert_eq!(
            parse_acting_for_header(&headers),
            Err(ActingForHeaderError::Invalid)
        );
    }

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

    #[test]
    fn party_scope_binds_the_membership_source_through_its_declared_key() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/fixtures/organization-membership-access/registry.yaml"
        ))
        .unwrap();
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .unwrap();
        let boundaries = crate::membership::boundaries(&registry.entities()["facility"], "member");
        let scope = PartyScope::from_grant(
            &registry,
            &BTreeMap::from([("facility".to_owned(), boundaries.to_vec())]),
        )
        .unwrap();
        let p = Uuid::new_v4();
        let row = json!({"organization":p});
        for (party, expected) in [(p, Ok(())), (Uuid::new_v4(), Err(Outside))] {
            assert_eq!(
                check_party_scope(
                    &registry,
                    Some(party),
                    Some(&scope),
                    [],
                    [("membership", Uuid::new_v4(), row.as_object().unwrap())]
                ),
                expected
            );
        }
    }

    #[test]
    fn party_scope_checks_current_and_proposed_values() {
        let registry = crate::action_evidence_fixture::registry(false);
        let scope = PartyScope {
            key_record_type: "operator".into(),
            fields: BTreeMap::from([(
                "facility-assignment".into(),
                BTreeSet::from(["operator".into()]),
            )]),
        };
        let p = Uuid::new_v4();
        let q = Uuid::new_v4();
        let id = Uuid::new_v4();
        let check = |party, kind, id, before: Option<Value>, after: Option<Value>| {
            check_party_scope(
                &registry,
                party,
                Some(&scope),
                before
                    .iter()
                    .map(|row| (kind, id, row.as_object().unwrap())),
                after.iter().map(|row| (kind, id, row.as_object().unwrap())),
            )
        };
        let row = |party| Some(json!({"operator":party}));
        let kind = "facility-assignment";
        assert_eq!(check(None, kind, id, row(q), row(q)), Ok(()));
        // A Record type the frozen scope does not name is outside the party,
        // whatever its values, and an unnamed type is never a transfer.
        assert_eq!(check(Some(p), "facility", id, row(q), row(q)), Err(Outside));
        assert_eq!(check(Some(p), "facility", id, None, row(p)), Err(Outside));
        assert_eq!(
            check(Some(p), "facility", id, Some(json!({})), Some(json!({}))),
            Err(Outside)
        );
        assert_eq!(check(Some(p), kind, id, row(p), row(p)), Ok(()));
        assert_eq!(check(Some(p), kind, id, row(p), row(q)), Err(Transfer));
        let null = Some(json!({"operator":null}));
        assert_eq!(
            check(Some(p), kind, id, row(p), null.clone()),
            Err(Transfer)
        );
        assert_eq!(check(Some(p), kind, id, row(q), row(p)), Err(Outside));
        assert_eq!(check(Some(p), kind, id, null, None), Err(Outside));
        assert_eq!(
            check(Some(p), kind, id, None, Some(json!({}))),
            Err(Outside)
        );
        assert_eq!(check(Some(p), kind, id, None, row(q)), Err(Outside));
        assert_eq!(check(Some(p), kind, id, None, row(p)), Ok(()));
        assert_eq!(
            check(Some(p), "operator", p, Some(json!({})), Some(json!({}))),
            Ok(())
        );
        assert_eq!(
            check(Some(p), "operator", q, Some(json!({})), None),
            Err(Outside)
        );
        let created = json!({"operator":q});
        let empty = json!({});
        assert_eq!(
            check_party_scope(
                &registry,
                Some(p),
                Some(&scope),
                [],
                [
                    (kind, id, created.as_object().unwrap()),
                    ("operator", q, empty.as_object().unwrap())
                ]
            ),
            Err(Outside)
        );
        let mut missing = scope;
        missing
            .fields
            .get_mut(kind)
            .unwrap()
            .insert("missing".into());
        assert_eq!(
            check_party_scope(&registry, Some(p), Some(&missing), [], []),
            Err(Outside)
        );
    }
}
