// SPDX-License-Identifier: Apache-2.0

//! Record attachment downloads. A slot is readable only through the record
//! type's own `get` authority and the selected profile's `readableAttachments`
//! grant. Every other case answers the same concealed refusal.
use super::*;
use crate::problem_location::QUERY_CONTAINER;
use base64::Engine as _;

pub(super) fn routes(service: &HttpService) -> Router<Arc<HttpService>> {
    let mut app = Router::new();
    for route in &service.registry.routes().routes {
        if route.operation != Operation::Get || read_path_for_route(service, route).is_some() {
            continue;
        }
        if service
            .registry
            .entities()
            .get(&route.entity_id)
            .is_some_and(|entity| !entity.attachments.is_empty())
        {
            app = app.route(
                &format!("{}/attachments/{{slot_id}}", route.path),
                get(download).layer(Extension(route.clone())),
            );
        }
    }
    app
}

async fn download(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    Path(path): Path<HashMap<String, String>>,
) -> Response {
    let record_id = path.get("record_id");
    let declared_slot = path.get("slot_id").and_then(|slot| {
        service
            .registry
            .entities()
            .get(&route.entity_id)?
            .attachments
            .get_key_value(slot)
            .map(|(id, _)| id.as_str())
    });
    let mut audit_route = route.clone();
    audit_route.id = crate::attachment::record_attachment_operation_id(&route.id, declared_slot);
    let options = match parse_options(raw_query.as_deref()) {
        Ok(options) => options,
        Err(error) => {
            return audited_known_read_refusal(
                &service,
                &audit_route,
                &claims,
                record_id,
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match select_record_route(&service, &route, &claims, &options, &headers) {
        Ok(surface) => surface,
        Err(super::RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(super::RouteAdmissionError::Refused(refusal)) => {
            if let Some(problem) = refusal.missing_statement_problem(
                &service,
                &route,
                &options,
                &claims,
                &headers,
                |profile| {
                    declared_slot.is_some_and(|slot| profile.readable_attachments.contains(slot))
                },
            ) {
                return audited_known_read_refusal(
                    &service,
                    &audit_route,
                    &claims,
                    None,
                    problem,
                    &correlation,
                )
                .await;
            }
            return audited_read_concealment(
                &service,
                &audit_route,
                &options,
                &claims,
                record_id,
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
            &audit_route,
            &surface,
            record_id,
            super::acting_for::acting_for_binding_problem(&error),
            &correlation,
        )
        .await;
    }
    if let Err(binding) = surface
        .context
        .bind_access_attribution(surface.response_entity, &headers)
    {
        return audited_read_refusal(
            &service,
            &audit_route,
            &surface,
            record_id,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    let slot_id = path.get("slot_id");
    let granted = slot_id.is_some_and(|slot| {
        surface.entity.attachments.contains_key(slot)
            && surface
                .entity
                .access_profiles
                .get(surface.context.selected_profile())
                .is_some_and(|profile| profile.readable_attachments.contains(slot))
    });
    // The attachment row-level policy needs a principal, so a principal-less
    // caller is refused here rather than by an empty database answer.
    let refused_check = if claims.principal().is_none() {
        Some(FailedCheck::TokenClaims)
    } else if record_id.is_none_or(|id| !valid_canonical_record_uuid(id)) {
        Some(FailedCheck::Visibility)
    } else if !granted {
        Some(FailedCheck::Operation)
    } else {
        None
    };
    if let Some(check) = refused_check {
        return audited_read_refusal(
            &service,
            &audit_route,
            &surface,
            record_id,
            concealed(check),
            &correlation,
        )
        .await;
    }
    let request = RecordReadRequest {
        entity_id: route.entity_id.clone(),
        operation_id: route.id.clone(),
        method: route.method,
        context: surface.context,
        selected_fields: BTreeSet::new(),
        representation: CursorRepresentation::Json,
        adapter: CursorAdapter::Native,
        adapter_origin: None,
        geojson_next_link_prefix: None,
        kind: RecordReadKind::Get {
            id: record_id.expect("validated record id").clone(),
        },
        maximum_records: 1,
        include_actions: None,
        correlation: correlation.clone(),
    };
    match service
        .records
        .record_attachment(request, slot_id.expect("granted slot").clone())
        .await
    {
        Ok(Some(held)) => attachment_response(held),
        Ok(None) => concealed(FailedCheck::Visibility),
        Err(super::ReadServiceError::ActingForNotHeld) => super::acting_for::acting_for_not_held(),
        Err(_) => unavailable(),
    }
}

/// The stored bytes with the digest recorded when the file was attached. A
/// stored digest that is not a SHA-256 hex value fails closed.
fn attachment_response(held: HeldRecordAttachment) -> Response {
    let Some(digest) = representation_digest(&held.sha256) else {
        return unavailable();
    };
    Response::builder()
        .status(StatusCode::OK)
        .header(CONTENT_TYPE, held.response.content_type())
        .header("repr-digest", digest)
        .header(
            "content-disposition",
            crate::attachment::DOWNLOAD_CONTENT_DISPOSITION,
        )
        .header("x-content-type-options", "nosniff")
        .header(CACHE_CONTROL, "no-store")
        .header(VARY, "authorization")
        .body(Body::from(held.response.body().to_vec()))
        .unwrap_or_else(|_| unavailable())
}

/// RFC 9530 `Repr-Digest` for a lowercase hex SHA-256 digest.
fn representation_digest(sha256: &str) -> Option<String> {
    let bytes = hex::decode(sha256).ok().filter(|bytes| bytes.len() == 32)?;
    Some(format!(
        "sha-256=:{}:",
        base64::engine::general_purpose::STANDARD.encode(bytes)
    ))
}

/// Only `accessProfile` is accepted, once.
fn parse_options(raw: Option<&str>) -> Result<QueryOptions, QueryParseError> {
    let mut profile = None;
    if raw.is_some_and(|value| value.len() > 2048) {
        return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
    }
    for pair in raw
        .unwrap_or_default()
        .split('&')
        .filter(|pair| !pair.is_empty())
    {
        let (name, value) = pair
            .split_once('=')
            .map_or((pair, None), |(name, value)| (name, Some(value)));
        let name = percent_decode(name).map_err(|_| QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        if name != "accessProfile" {
            return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
        }
        let value = percent_decode(value.ok_or(QueryParseError::InvalidAt("accessProfile"))?)
            .map_err(|_| QueryParseError::InvalidAt("accessProfile"))?;
        if profile.replace(value).is_some() {
            return Err(QueryParseError::InvalidAt("accessProfile"));
        }
    }
    let mut options = QueryOptions::default();
    options.parsed.access_profile = profile;
    Ok(options)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn representation_digest_encodes_the_stored_hex_digest() {
        let sha256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        assert_eq!(
            representation_digest(sha256).as_deref(),
            Some("sha-256=:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU=:")
        );
        assert_eq!(representation_digest("not-hex"), None);
        assert_eq!(representation_digest("abcd"), None);
    }

    #[test]
    fn download_query_accepts_one_access_profile_only() {
        assert!(parse_options(None).is_ok());
        assert_eq!(
            parse_options(Some("accessProfile=clerk"))
                .expect("profile")
                .access_profile()
                .map(String::as_str),
            Some("clerk")
        );
        assert_eq!(
            parse_options(Some("%61ccessProfile=cl%65rk"))
                .expect("encoded profile")
                .access_profile()
                .map(String::as_str),
            Some("clerk")
        );
        let mut query = String::from("accessProfile=");
        query.push_str(&"a".repeat(2048 - query.len()));
        assert!(parse_options(Some(&query)).is_ok());
        query.push('a');
        assert_eq!(
            parse_options(Some(&query)).err(),
            Some(QueryParseError::InvalidAt(QUERY_CONTAINER))
        );
    }

    #[test]
    fn download_query_locates_only_the_known_profile_or_query_container() {
        for (query, location) in [
            ("accessProfile=a&accessProfile=b", "accessProfile"),
            ("accessProfile=a&%61ccessProfile=b", "accessProfile"),
            ("accessProfile=%GG", "accessProfile"),
            ("accessProfile=%ff", "accessProfile"),
            ("fields=name", QUERY_CONTAINER),
            ("unknown", QUERY_CONTAINER),
            ("access%GGProfile=value", QUERY_CONTAINER),
            ("unknown=%GG", QUERY_CONTAINER),
            ("accessProfile", "accessProfile"),
            ("%61ccessProfile", "accessProfile"),
        ] {
            assert_eq!(
                parse_options(Some(query)).err(),
                Some(QueryParseError::InvalidAt(location)),
                "{query}"
            );
        }
    }
}
