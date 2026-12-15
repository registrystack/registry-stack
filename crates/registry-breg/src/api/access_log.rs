// SPDX-License-Identifier: Apache-2.0

use super::*;
use crate::problem_location::QUERY_CONTAINER;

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
            .is_some_and(|entity| entity.access_log.is_some())
        {
            app = app.route(
                &format!("{}/access-log", route.path),
                get(read).layer(Extension(route.clone())),
            );
        }
    }
    app
}

async fn read(
    State(service): State<Arc<HttpService>>,
    Extension(route): Extension<CompiledRoute>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    headers: HeaderMap,
    Path(path): Path<HashMap<String, String>>,
) -> Response {
    let parsed = parse_options(raw_query.as_deref());
    let (options, cursor, limit) = match parsed {
        Ok(value) => value,
        Err(error) => {
            return audited_known_read_refusal(
                &service,
                &route,
                &claims,
                path.get("record_id"),
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let mut surface = match super::authorize_route_with_reason(&service, &route, &claims, &options)
    {
        Ok(surface) => surface,
        Err(super::RouteAdmissionError::Ambiguous(profiles)) => {
            return crate::correlation::ambiguous_access_profile_response(profiles);
        }
        Err(super::RouteAdmissionError::Refused(refusal)) => {
            return audited_read_concealment(
                &service,
                &route,
                &options,
                &claims,
                path.get("record_id"),
                &correlation,
                refusal,
            )
            .await;
        }
    };
    let record_id = path.get("record_id");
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
            &route,
            &surface,
            record_id,
            access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    let refused_check = if claims
        .principal()
        .is_none_or(|value| value.trim().is_empty())
    {
        Some(FailedCheck::TokenClaims)
    } else if record_id.is_none_or(|id| !valid_canonical_record_uuid(id))
        || headers.contains_key(crate::subject_access_log::REQUESTER_HEADER)
        || headers.contains_key(crate::subject_access_log::PURPOSE_HEADER)
    {
        Some(FailedCheck::Visibility)
    } else {
        None
    };
    if let Some(check) = refused_check {
        return audited_read_refusal(
            &service,
            &route,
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
        selected_fields: surface.readable_fields.clone(),
        representation: CursorRepresentation::Json,
        adapter: CursorAdapter::Native,
        adapter_origin: None,
        geojson_next_link_prefix: None,
        kind: RecordReadKind::Get {
            id: record_id.expect("validated record id").clone(),
        },
        maximum_records: 1,
        correlation: correlation.clone(),
    };
    match service.records.access_log(request, cursor, limit).await {
        Ok(Some(held)) => {
            let mut response = (
                [(CONTENT_TYPE, HeaderValue::from_static("application/json"))],
                held.body().to_vec(),
            )
                .into_response();
            response
                .headers_mut()
                .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
            response
        }
        Ok(None) => concealed(FailedCheck::Visibility),
        Err(ReadServiceError::CursorInvalid) => cursor_invalid(),
        Err(ReadServiceError::ActingForNotHeld) => super::acting_for::acting_for_not_held(),
        Err(_) => unavailable(),
    }
}

fn access_log_parameter(name: &str) -> Option<&'static str> {
    match name {
        "accessProfile" => Some("accessProfile"),
        "cursor" => Some("cursor"),
        "limit" => Some("limit"),
        _ => None,
    }
}

fn parse_options(
    raw: Option<&str>,
) -> Result<(QueryOptions, Option<String>, u16), QueryParseError> {
    let mut profile = None;
    let mut cursor = None;
    let mut limit = None;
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
            .ok_or(QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        let name = percent_decode(name).map_err(|_| QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        let Some(parameter) = access_log_parameter(&name) else {
            return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
        };
        let value = percent_decode(value).map_err(|_| QueryParseError::InvalidAt(parameter))?;
        match parameter {
            "accessProfile" => {
                if profile.is_some() {
                    return Err(QueryParseError::InvalidAt("accessProfile"));
                }
                profile = Some(value);
            }
            "cursor" => {
                if cursor.is_some() || !valid_canonical_record_uuid(&value) {
                    return Err(QueryParseError::InvalidAt("cursor"));
                }
                cursor = Some(value);
            }
            "limit" => {
                if limit.is_some() {
                    return Err(QueryParseError::InvalidAt("limit"));
                }
                let parsed: u16 = value
                    .parse()
                    .map_err(|_| QueryParseError::InvalidAt("limit"))?;
                if !(1..=100).contains(&parsed) || parsed.to_string() != value {
                    return Err(QueryParseError::InvalidAt("limit"));
                }
                limit = Some(parsed);
            }
            _ => unreachable!("access_log_parameter returns only accessProfile, cursor, or limit"),
        }
    }
    let mut options = QueryOptions::default();
    options.parsed.access_profile = profile;
    Ok((options, cursor, limit.unwrap_or(50)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::api::{
        HttpService, ReadRuntimeIdentity, ReadServiceError, ReadinessProbe, RecordReadRequest,
        RecordReadService, ServiceFuture, VerifiedClaimValue, VerifiedRequestClaims,
    };
    use crate::cursor::CursorCodec;
    use crate::{compile_project, parse_project_json, CompileProfile};
    use axum::body::Body;
    use axum::http::Request;
    use serde_json::json;
    use std::collections::{BTreeMap, BTreeSet};
    use std::time::Duration;
    use tower::ServiceExt as _;
    use zeroize::Zeroizing;

    struct RefuseReadService;

    impl RecordReadService for RefuseReadService {
        fn access_log(
            &self,
            _request: RecordReadRequest,
            _cursor: Option<String>,
            _limit: u16,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            panic!("access_log must not be called for a missing or blank principal");
        }

        fn get(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }

        fn list(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
            Box::pin(async { Err(ReadServiceError::Unavailable) })
        }

        fn lookup(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Err(ReadServiceError::Unavailable) })
        }
    }

    struct Ready;

    impl ReadinessProbe for Ready {
        fn is_ready(&self) -> ServiceFuture<'_, bool> {
            Box::pin(async { true })
        }
    }

    #[tokio::test]
    async fn blank_or_missing_principal_is_refused_before_read_service() {
        let project = parse_project_json(
            serde_json::to_vec(&json!({
                "datasets": {"records": {}},
                "apiVersion": "id.registrystack.org/formats/breg/project/v1",
                "kind": "BRegProject",
                "project": {
                    "id": "access-log-handler-test",
                    "version": "1",
                    "defaultLanguage": "en",
                    "canonicalBaseIri": "https://registry.example.test"
                },
                "recordTypes": {
                    "entry": {
                        "primaryDataset": "records",
                        "route": "entries",
                        "mutationMode": "mutable",
                        "classification": "restricted",
                        "fields": [
                            {
                                "id": "subject",
                                "type": "string",
                                "maximumLength": 128,
                                "required": false,
                                "classification": "restricted"
                            },
                            {
                                "id": "label",
                                "type": "string",
                                "maximumLength": 128,
                                "required": true,
                                "classification": "restricted"
                            }
                        ],
                        "accessLog": {"subjectField": "subject"}
                    }
                },
                "accessProfiles": {
                    "reader": {
                        "default": true,
                        "principalClaim": "sub",
                        "requiredScopes": "unrestricted",
                        "permissions": {
                            "records": [{
                                "recordType": "entry",
                                "operations": ["get"],
                                "readableFields": ["label"],
                                "rowBoundaries": "unrestricted"
                            }]
                        }
                    }
                }
            }))
            .unwrap()
            .as_slice(),
        )
        .unwrap();
        let registry = Arc::new(compile_project(&project, &[], CompileProfile::Authoring).unwrap());
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x42; 32]), Duration::from_secs(300)).unwrap(),
        );
        let service = Arc::new(HttpService::new(
            registry,
            ReadRuntimeIdentity {
                package_revision: "rev-1".to_owned(),
                schema_fingerprint: "fp-1".to_owned(),
            },
            Arc::new(RefuseReadService),
            Arc::new(Ready),
            cursors,
        ));
        let app = routes(&service).with_state(service);

        for (raw_principal, expected_status) in [
            (None, StatusCode::FORBIDDEN),
            (Some(String::new()), StatusCode::NOT_FOUND),
            (Some("   ".to_owned()), StatusCode::NOT_FOUND),
            (Some("\u{00A0}".to_owned()), StatusCode::NOT_FOUND),
        ] {
            let claims = VerifiedRequestClaims::authenticated(
                "sub",
                "initial-subject",
                BTreeSet::new(),
                None,
                BTreeMap::from([(
                    "sub".to_owned(),
                    VerifiedClaimValue::direct_string("initial-subject").unwrap(),
                )]),
            )
            .unwrap()
            .with_raw_principal_for_test(raw_principal.clone());
            let mut request = Request::builder()
                .uri("/v1/records/entries/00000000-0000-4000-8000-000000000001/access-log?accessProfile=reader")
                .body(Body::empty())
                .unwrap();
            request
                .extensions_mut()
                .insert(RequestCorrelation::breg_created());
            request.extensions_mut().insert(claims);
            let response = app.clone().oneshot(request).await.unwrap();
            assert_eq!(
                response.status(),
                expected_status,
                "raw principal {raw_principal:?} must be refused before read service"
            );
            if expected_status == StatusCode::NOT_FOUND {
                assert_eq!(
                    response
                        .extensions()
                        .get::<registry_platform_authcommon::RefusalNote>()
                        .map(|note| note.check),
                    Some(FailedCheck::TokenClaims),
                    "raw principal {raw_principal:?} must record TokenClaims"
                );
            }
        }
    }

    #[test]
    fn parse_options_accepts_valid_parameters_and_defaults_limit() {
        let (options, cursor, limit) = parse_options(None).unwrap();
        assert_eq!((options.access_profile(), cursor, limit), (None, None, 50));

        let uuid = "00000000-0000-4000-8000-000000000001";
        let query = format!("accessProfile=reader&limit=25&cursor={uuid}");
        let (options, cursor, limit) = parse_options(Some(&query)).unwrap();
        assert_eq!(options.access_profile().map(String::as_str), Some("reader"));
        assert_eq!((cursor.as_deref(), limit), (Some(uuid), 25));
    }

    #[test]
    fn parse_options_locates_known_parameters_and_uses_query_container_otherwise() {
        let uuid = "00000000-0000-4000-8000-000000000001";
        let duplicate_cursor = format!("cursor={uuid}&cursor={uuid}");
        let duplicate_profile = "accessProfile=reader&accessProfile=profile-canary";
        let oversized = format!("limit={}", "1".repeat(2049));

        for (case, query, expected_key) in [
            ("zero limit", "limit=0", "limit"),
            ("over-max limit", "limit=101", "limit"),
            ("leading-zero limit", "limit=01", "limit"),
            ("non-numeric limit", "limit=limit-canary", "limit"),
            ("duplicate limit", "limit=1&limit=2", "limit"),
            ("bad limit encoding", "limit=%ff", "limit"),
            ("malformed cursor", "cursor=cursor-canary", "cursor"),
            (
                "noncanonical cursor",
                "cursor=00000000-0000-4000-8000-0000000000AA",
                "cursor",
            ),
            ("duplicate cursor", duplicate_cursor.as_str(), "cursor"),
            ("bad cursor encoding", "cursor=%ff", "cursor"),
            ("dup accessProfile", duplicate_profile, "accessProfile"),
            ("bad profile encoding", "accessProfile=%ff", "accessProfile"),
            (
                "unknown param",
                "unknownCanary=value-canary",
                QUERY_CONTAINER,
            ),
            ("retired top", "$top=1", QUERY_CONTAINER),
            ("missing equals", "unknownCanary", QUERY_CONTAINER),
            ("bad name encoding", "%ff=1", QUERY_CONTAINER),
            ("oversized query", oversized.as_str(), QUERY_CONTAINER),
        ] {
            assert_eq!(
                parse_options(Some(query)).err(),
                Some(QueryParseError::InvalidAt(expected_key)),
                "{case}"
            );
        }
    }
}
