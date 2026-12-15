// SPDX-License-Identifier: Apache-2.0

use super::*;

pub(super) const MAXIMUM_BATCH_IDS: usize = 100;
pub(super) const MAXIMUM_BATCH_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

pub(super) async fn dispatch(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    body: Body,
) -> Response {
    let options = match QueryOptions::for_admission(raw_query.as_deref()) {
        Ok(options) => options,
        Err(error) => {
            return audited_known_read_refusal(
                &service,
                &route,
                &claims,
                None,
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match authorize_route_with_reason(&service, &route, &claims, &options) {
        Ok(surface) => surface,
        Err(RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(RouteAdmissionError::Refused(refusal)) => {
            return audited_read_concealment(
                &service,
                &route,
                &options,
                &claims,
                None,
                &correlation,
                refusal,
            )
            .await;
        }
    };
    if let Err(error) = super::acting_for::bind_record_acting_for(
        &service.registry,
        &mut surface,
        &claims,
        &headers,
    ) {
        surface.context = surface
            .context
            .with_acting_for(super::acting_for::acting_for_binding_party(&error));
        return audited_read_refusal(
            &service,
            &route,
            &surface,
            None,
            super::acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    let ids = match batch_input(&mut surface, raw_query.as_deref(), &headers, body).await {
        Ok(ids) => ids,
        Err(refusal) => {
            return audited_read_refusal(&service, &route, &surface, None, refusal, &correlation)
                .await;
        }
    };
    if let Some(refusal) = field_encryption_refusal(&service, surface.entity) {
        return refusal;
    }
    let requests = ids
        .iter()
        .map(|id| exact_request(&surface, id, surface.readable_fields.clone(), &correlation))
        .collect();
    let outcomes = match service.records.get_many(requests).await {
        Ok(outcomes) if outcomes.len() == ids.len() => outcomes,
        Err(ReadServiceError::FieldEncryptionUnavailable) => return field_encryption_unavailable(),
        Err(ReadServiceError::ActingForNotHeld) => return super::acting_for::acting_for_not_held(),
        _ => return unavailable(),
    };
    let mut items = Vec::with_capacity(ids.len());
    for (id, outcome) in ids.into_iter().zip(outcomes) {
        let value = match outcome {
            Some(record) => {
                let Ok(document) = serde_json::from_slice::<Value>(record.body()) else {
                    return unavailable();
                };
                json!({"id": id, "record": document})
            }
            None => json!({"id": id, "problem":{"code":"resource.not-found"}}),
        };
        items.push(value);
    }
    proposals::json_response(json!({"items":items}), None)
}

pub(super) fn exact_request(
    surface: &AuthorizedSurface<'_>,
    id: &str,
    selected_fields: BTreeSet<String>,
    correlation: &RequestCorrelation,
) -> RecordReadRequest {
    RecordReadRequest {
        entity_id: surface.route.entity_id.clone(),
        operation_id: surface.route.id.clone(),
        method: surface.route.method,
        context: surface.context.clone(),
        selected_fields,
        representation: CursorRepresentation::Json,
        adapter: CursorAdapter::Native,
        adapter_origin: None,
        geojson_next_link_prefix: None,
        kind: RecordReadKind::Get { id: id.to_owned() },
        maximum_records: 1,
        correlation: correlation.read_item(),
    }
}

async fn batch_input(
    surface: &mut AuthorizedSurface<'_>,
    raw_query: Option<&str>,
    headers: &HeaderMap,
    body: Body,
) -> Result<Vec<String>, Response> {
    QueryOptions::parse(raw_query, false).map_err(|error| error.problem())?;
    surface
        .context
        .bind_access_attribution(surface.response_entity, headers)
        .map_err(access_binding_refusal)?;
    if !single_content_type(headers, "application/json") {
        return Err(unsupported_media_type());
    }
    let bytes = bounded_body_to(body, MAX_LOOKUP_BODY_BYTES)
        .await
        .map_err(|_| invalid_request())?;
    parse_ids(&bytes).map_err(body_refusal)
}

/// Parse a batch get body, naming `/ids` when that fixed member is absent or
/// malformed. Unparseable JSON, non-object bodies, and unknown top-level
/// members stay unlocated.
fn parse_ids(bytes: &[u8]) -> Result<Vec<String>, Option<RequestLocation>> {
    let value = parse_json_strict(bytes).map_err(|_| None)?;
    let object = value.as_object().ok_or(None)?;
    if object.keys().any(|key| key.as_str() != "ids") {
        return Err(None);
    }
    let ids = object
        .get("ids")
        .and_then(Value::as_array)
        .ok_or_else(|| Some(RequestLocation::batch_ids()))?;
    if !(1..=MAXIMUM_BATCH_IDS).contains(&ids.len()) {
        return Err(Some(RequestLocation::batch_ids()));
    }
    let mut seen = BTreeSet::new();
    ids.iter()
        .map(|id| {
            let id = id
                .as_str()
                .ok_or_else(|| Some(RequestLocation::batch_ids()))?;
            if valid_canonical_record_uuid(id) && seen.insert(id) {
                Ok(id.to_owned())
            } else {
                Err(Some(RequestLocation::batch_ids()))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const RECORD_A: &str = "00000000-0000-4000-8000-000000000001";
    const RECORD_B: &str = "00000000-0000-4000-8000-000000000002";

    #[test]
    fn parse_ids_accepts_bounded_unique_canonical_uuids() {
        let body = serde_json::to_vec(&serde_json::json!({"ids": [RECORD_B, RECORD_A]})).unwrap();
        assert_eq!(
            parse_ids(&body),
            Ok(vec![RECORD_B.to_owned(), RECORD_A.to_owned()])
        );
    }

    #[test]
    fn parse_ids_locates_only_fixed_ids_member_and_leaves_unlocatable_bodies_unlocated() {
        let over_limit_ids: Vec<String> = (0_u128..=MAXIMUM_BATCH_IDS as u128)
            .map(|id| uuid::Uuid::from_u128(id).to_string())
            .collect();
        let over_limit = serde_json::to_vec(&serde_json::json!({"ids": over_limit_ids})).unwrap();
        let duplicate =
            serde_json::to_vec(&serde_json::json!({"ids": [RECORD_A, RECORD_A]})).unwrap();
        let extra_with_ids =
            serde_json::to_vec(&serde_json::json!({"ids": [RECORD_A], "extraCanary": true}))
                .unwrap();

        let ids_cases: &[(&str, &[u8])] = &[
            ("empty object", br#"{}"#),
            ("non-array ids", br#"{"ids":"batch-shape-canary"}"#),
            ("null ids", br#"{"ids":null}"#),
            ("non-string id element", br#"{"ids":[123]}"#),
            ("duplicate uuid", &duplicate),
            (
                "noncanonical uuid",
                br#"{"ids":["00000000-0000-4000-8000-0000000000AA"]}"#,
            ),
            ("malformed uuid", br#"{"ids":["batch-uuid-canary"]}"#),
            ("empty ids", br#"{"ids":[]}"#),
            ("over max ids", &over_limit),
        ];
        for &(case, body) in ids_cases {
            assert_eq!(
                parse_ids(body),
                Err(Some(RequestLocation::batch_ids())),
                "{case}"
            );
        }

        let unlocated_cases: &[(&str, &[u8])] = &[
            ("non-json body", br#"{"ids":["batch-non-json-canary""#),
            (
                "non-object json",
                br#"["00000000-0000-4000-8000-000000000001"]"#,
            ),
            ("unknown member only", br#"{"unknownCanary":1}"#),
            ("extra unknown member alongside ids", &extra_with_ids),
        ];
        for &(case, body) in unlocated_cases {
            assert_eq!(parse_ids(body), Err(None), "{case}");
        }
    }
}
