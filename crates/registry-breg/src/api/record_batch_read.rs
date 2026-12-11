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
    let Ok(options) = QueryOptions::for_admission(raw_query.as_deref()) else {
        return audited_known_read_refusal(
            &service,
            &route,
            &claims,
            None,
            invalid_query(),
            &correlation,
        )
        .await;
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
    parse_ids(&bytes).ok_or_else(invalid_request)
}

fn parse_ids(bytes: &[u8]) -> Option<Vec<String>> {
    let value = parse_json_strict(bytes).ok()?;
    let object = value.as_object().filter(|object| object.len() == 1)?;
    let ids = object.get("ids")?.as_array()?;
    if !(1..=MAXIMUM_BATCH_IDS).contains(&ids.len()) {
        return None;
    }
    let mut seen = BTreeSet::new();
    ids.iter()
        .map(|id| {
            let id = id.as_str()?;
            (valid_canonical_record_uuid(id) && seen.insert(id)).then(|| id.to_owned())
        })
        .collect()
}
