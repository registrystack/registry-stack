// SPDX-License-Identifier: Apache-2.0

//! Bounded QGIS-facing OAPIF-shaped adapter.
//!
//! This module is only a transport adapter over compiled direct spatial list operations.
//! It does not declare OGC API Features conformance, compute extents, add a
//! query engine, or reinterpret Registry access profiles.

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::extract::{Path, RawQuery, State};
use axum::http::header::{CACHE_CONTROL, CONTENT_TYPE, VARY};
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Extension, Json, Router};
use serde_json::{json, Map, Value};

use super::{
    audited_read_concealment, audited_read_refusal, authorize_route_with_reason, concealed,
    data_field_type, exact_non_record_no_store, has_retired_page_parameter, percent_decode,
    profile_not_authorized, read_query, unavailable, Authenticated, AuthorizedSurface, HttpService,
    QueryOptions, QueryParseError, ReadQueryError, RecordReadKind, RecordReadRequest,
    VerifiedRequestClaims, MAX_RAW_QUERY_BYTES,
};
use crate::audit::ReadRefusalReason;
use crate::contract::{FieldTypeSource, Operation};
use crate::correlation::RequestCorrelation;
use crate::cursor::{CursorAdapter, CursorRepresentation};
use crate::model::{CompiledEntity, CompiledQueryKind, CompiledQueryOperation, CompiledRoute};
use crate::problem_location::QUERY_CONTAINER;
use crate::query as strict_query;
use registry_platform_authcommon::FailedCheck;

const GIS_ROOT: &str = "/v1/gis";
const SERVICE_DESC_MEDIA_TYPE: &str = "application/vnd.oai.openapi+json;version=3.0";
use crate::artifacts::MAX_GIS_LIMIT;

/// Route inventory for the governed GIS adapter.
///
/// The parent API router mounts this literal six-route set under the same
/// authentication, correlation, security-header, and fallback layers as the
/// native Registry routes.
pub(crate) fn routes() -> Router<Arc<HttpService>> {
    Router::new()
        .route(GIS_ROOT, get(landing))
        .route(&format!("{GIS_ROOT}/api"), get(api))
        .route(&format!("{GIS_ROOT}/conformance"), get(conformance))
        .route(&format!("{GIS_ROOT}/collections"), get(collections))
        .route(
            &format!("{GIS_ROOT}/collections/{{collection}}"),
            get(collection),
        )
        .route(
            &format!("{GIS_ROOT}/collections/{{collection}}/items"),
            get(items),
        )
        .route_layer(axum::middleware::from_fn(
            super::acting_for::refuse_not_applicable_layer,
        ))
}

async fn landing(
    State(service): State<Arc<HttpService>>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(error) = parse_metadata_query(raw_query.as_deref()) {
        return error.problem();
    }
    let Some(origin) = public_origin(&service) else {
        return unavailable();
    };
    let collections = visible_gis_collections(&service, &claims);
    let polygon_visible = collections
        .iter()
        .any(|collection| collection.geometry_kind == GisGeometryKind::Polygon);
    let body = json!({
        "title": service.registry.registry_id(),
        "description": if polygon_visible {
            "Bounded Registry GIS adapter for authorized CRS84 geometry bbox reads."
        } else {
            "Bounded Registry GIS adapter for authorized CRS84 Point bbox reads."
        },
        "links": [
            link(origin, "self", "application/json", GIS_ROOT),
            link(origin, "data", "application/json", &format!("{GIS_ROOT}/collections")),
            link(origin, "conformance", "application/json", &format!("{GIS_ROOT}/conformance")),
            link(origin, "service-desc", SERVICE_DESC_MEDIA_TYPE, &format!("{GIS_ROOT}/api")),
        ],
        "registry": {
            "profile": if polygon_visible {
                "breg-gis-bounded-crs84-geometry-bbox-v1"
            } else {
                "breg-gis-bounded-crs84-point-bbox-v1"
            },
            "collections": collections.len(),
        },
    });
    exact_json_no_store(body)
}

async fn conformance(
    State(service): State<Arc<HttpService>>,
    _: Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(error) = parse_metadata_query(raw_query.as_deref()) {
        return error.problem();
    }
    if public_origin(&service).is_none() {
        return unavailable();
    }
    exact_json_no_store(json!({"conformsTo": []}))
}

async fn api(
    State(service): State<Arc<HttpService>>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(error) = parse_metadata_query(raw_query.as_deref()) {
        return error.problem();
    }
    let Some(origin) = public_origin(&service) else {
        return unavailable();
    };
    let collections = visible_gis_collections(&service, &claims);
    let mut paths = Map::new();
    for collection in &collections {
        paths.insert(
            format!("{GIS_ROOT}/collections/{}/items", collection.id),
            json!({
                "get": {
                    "operationId": format!("gis.{}.items", collection.id),
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {
                            "name": "bbox",
                            "in": "query",
                            "required": false,
                            "schema": {
                                "type": "array",
                                "items": {"type": "number"},
                                "minItems": 4,
                                "maxItems": 4,
                            },
                            "style": "form",
                            "explode": false,
                        },
                        {
                            "name": "limit",
                            "in": "query",
                            "required": false,
                            "schema": {
                                "type": "integer",
                                "minimum": 1,
                                "maximum": collection.max_page_size,
                            },
                        },
                        {
                            "name": "cursor",
                            "in": "query",
                            "required": false,
                            "schema": {"type": "string", "maxLength": strict_query::MAX_CURSOR_TOKEN_BYTES},
                        },
                        {
                            "name": "f",
                            "in": "query",
                            "required": false,
                            "schema": {"type": "string", "enum": ["json"]},
                        },
                    ],
                    "responses": {
                        "200": {
                            "description": "Authorized GeoJSON FeatureCollection page.",
                            "content": {
                                "application/geo+json": {
                                    "schema": {"$ref": "#/components/schemas/FeatureCollection"}
                                }
                            }
                        }
                    }
                }
            }),
        );
    }
    let geometry_schema = gis_geometry_schema(&collections);
    let body = json!({
        "openapi": "3.0.0",
        "info": {
            "title": format!("{} GIS adapter", service.registry.registry_id()),
            "version": service.registry.version(),
        },
        "servers": [{"url": origin}],
        "paths": paths,
        "components": {
            "securitySchemes": {
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                },
            },
            "schemas": {
                "FeatureCollection": {
                    "type": "object",
                    "required": ["type", "features"],
                    "properties": {
                        "type": {"type": "string", "enum": ["FeatureCollection"]},
                        "features": {"type": "array", "items": {"$ref": "#/components/schemas/Feature"}},
                        "numberReturned": {"type": "integer", "minimum": 0},
                        "links": {"type": "array", "items": {"type": "object"}},
                        "registry": {"type": "object"},
                    },
                    "additionalProperties": true,
                },
                "Feature": {
                    "type": "object",
                    "required": ["type", "id", "geometry", "properties"],
                    "properties": {
                        "type": {"type": "string", "enum": ["Feature"]},
                        "id": {"type": "string"},
                        "geometry": geometry_schema,
                        "properties": {"type": "object"},
                        "registry": {"type": "object"},
                    },
                    "additionalProperties": true,
                },
            },
        },
    });
    exact_json_media_no_store(body, SERVICE_DESC_MEDIA_TYPE)
}

async fn collections(
    State(service): State<Arc<HttpService>>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
) -> Response {
    if let Err(error) = parse_metadata_query(raw_query.as_deref()) {
        return error.problem();
    }
    let Some(origin) = public_origin(&service) else {
        return unavailable();
    };
    let collections = visible_gis_collections(&service, &claims)
        .into_iter()
        .map(|collection| collection.value(origin))
        .collect::<Vec<_>>();
    exact_json_no_store(json!({
        "links": [link(origin, "self", "application/json", &format!("{GIS_ROOT}/collections"))],
        "collections": collections,
    }))
}

async fn collection(
    State(service): State<Arc<HttpService>>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    Path(collection): Path<String>,
) -> Response {
    let collection = match authorize_gis_collection_with_reason(&service, &claims, &collection) {
        Some(Ok(collection)) => collection,
        Some(Err(refusal)) => return profile_not_authorized(refusal.refusal.check),
        None => return concealed(FailedCheck::Visibility),
    };
    if let Err(error) = parse_metadata_query(raw_query.as_deref()) {
        return error.problem();
    }
    let Some(origin) = public_origin(&service) else {
        return unavailable();
    };
    exact_json_no_store(collection.collection.value(origin))
}

async fn items(
    State(service): State<Arc<HttpService>>,
    Extension(correlation): Extension<RequestCorrelation>,
    Authenticated(claims): Authenticated,
    RawQuery(raw_query): RawQuery,
    Path(collection): Path<String>,
    headers: axum::http::HeaderMap,
) -> Response {
    let mut authorized = match authorize_gis_collection_with_reason(&service, &claims, &collection)
    {
        Some(Ok(authorized)) => authorized,
        Some(Err(refusal)) if refusal.refusal.reason == ReadRefusalReason::ProfileAdmission => {
            return audited_read_concealment(
                &service,
                refusal.route,
                &profile_query_options(refusal.profile_id),
                &claims,
                None,
                &correlation,
                refusal.refusal,
            )
            .await;
        }
        Some(Err(refusal)) => return profile_not_authorized(refusal.refusal.check),
        None => return concealed(FailedCheck::Visibility),
    };
    if let Err(binding) = authorized
        .surface
        .context
        .bind_access_attribution(authorized.surface.response_entity, &headers)
    {
        return audited_read_refusal(
            &service,
            authorized.route,
            &authorized.surface,
            None,
            super::access_binding_refusal(binding),
            &correlation,
        )
        .await;
    }
    // GIS query errors use the feature surface's parameter contract.
    let query = match parse_items_query(raw_query.as_deref()) {
        Ok(query) => query,
        Err(error) => {
            return audited_read_refusal(
                &service,
                authorized.route,
                &authorized.surface,
                None,
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let options = match query_options(&authorized, query) {
        Ok(options) => options,
        Err(error) => {
            return audited_read_refusal(
                &service,
                authorized.route,
                &authorized.surface,
                None,
                error.problem(),
                &correlation,
            )
            .await;
        }
    };
    let Some(origin) = public_origin(&service) else {
        return unavailable();
    };
    let next_link_prefix = absolute_href(
        origin,
        &format!(
            "{GIS_ROOT}/collections/{}/items?cursor=",
            authorized.collection.id
        ),
    );
    let read = match read_query(
        &service,
        authorized.route,
        &authorized.surface,
        &options,
        None,
        CursorRepresentation::GeoJson,
        CursorAdapter::Gis,
    )
    .await
    {
        Ok(Some(query)) => query,
        Ok(None) => return unavailable(),
        Err(error) => {
            return audited_read_refusal(
                &service,
                authorized.route,
                &authorized.surface,
                None,
                gis_read_query_refusal(error),
                &correlation,
            )
            .await;
        }
    };
    let readable_fields = read
        .cursor_binding
        .selected_fields
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>();
    if !readable_fields.is_subset(&authorized.surface.readable_fields) {
        return audited_read_concealment(
            &service,
            authorized.route,
            &options,
            &claims,
            None,
            &correlation,
            super::RouteRefusal::select_overreach(),
        )
        .await;
    }
    let maximum_records = usize::from(read.page_size) + 1;
    let request = RecordReadRequest {
        entity_id: authorized.route.entity_id.clone(),
        operation_id: authorized.route.id.clone(),
        method: authorized.route.method,
        context: authorized.surface.context,
        selected_fields: readable_fields,
        representation: CursorRepresentation::GeoJson,
        adapter: CursorAdapter::Gis,
        adapter_origin: Some(origin.to_owned()),
        geojson_next_link_prefix: Some(next_link_prefix),
        kind: RecordReadKind::List { plan: read },
        maximum_records,
        include_actions: None,
        correlation,
    };
    match service.records.list(request).await {
        Ok(response) => exact_non_record_no_store(response),
        Err(super::ReadServiceError::Unavailable | super::ReadServiceError::SnapshotUnreadable) => {
            unavailable()
        }
        Err(super::ReadServiceError::FieldEncryptionUnavailable) => {
            super::field_encryption_unavailable()
        }
        Err(super::ReadServiceError::CursorInvalid) => super::cursor_invalid(),
        Err(super::ReadServiceError::ActingForNotHeld) => super::acting_for::acting_for_not_held(),
    }
}

struct GisAdmissionRefusal<'a> {
    route: &'a CompiledRoute,
    profile_id: &'a str,
    refusal: super::RouteRefusal,
}

struct AuthorizedGisCollection<'a> {
    collection: GisCollection,
    route: &'a CompiledRoute,
    surface: AuthorizedSurface<'a>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GisCollection {
    id: String,
    title: String,
    entity_id: String,
    profile_id: String,
    geometry_field: String,
    geometry_kind: GisGeometryKind,
    geometry_maximum_positions: Option<u32>,
    max_page_size: u16,
    fields: Vec<GisField>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum GisGeometryKind {
    Point,
    Polygon,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct GisField {
    name: String,
    field_type: FieldTypeSource,
}

impl GisCollection {
    fn value(&self, origin: &str) -> Value {
        json!({
            "id": self.id,
            "title": self.title,
            "itemType": "feature",
            "links": [
                link(origin, "self", "application/json", &format!("{GIS_ROOT}/collections/{}", self.id)),
                link(origin, "items", "application/geo+json", &format!("{GIS_ROOT}/collections/{}/items", self.id)),
            ],
            "registry": {
                "entity": self.entity_id,
                "accessProfile": self.profile_id,
                "geometryField": self.geometry_field,
                "pageLimitMaximum": self.max_page_size,
                "profile": match self.geometry_kind {
                    GisGeometryKind::Point => "bounded-crs84-point-bbox",
                    GisGeometryKind::Polygon => "bounded-crs84-polygon-bbox",
                },
                "fields": self.fields.iter().map(|field| {
                    json!({
                        "name": field.name,
                        "type": field_type_name(&field.field_type),
                    })
                }).collect::<Vec<_>>(),
            },
        })
    }
}

fn visible_gis_collections(
    service: &HttpService,
    claims: &VerifiedRequestClaims,
) -> Vec<GisCollection> {
    service
        .registry
        .queries()
        .operations
        .iter()
        .filter_map(|operation| {
            let id = operation.gis_collection_id()?;
            authorize_gis_collection(service, claims, &id).map(|authorized| authorized.collection)
        })
        .collect()
}

pub(crate) fn visible_gis_openapi_targets<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    selected_access_profile: Option<&str>,
) -> Vec<crate::artifacts::GisCollectionOpenApiTarget<'a>> {
    service
        .registry
        .queries()
        .operations
        .iter()
        .filter(|operation| {
            selected_access_profile.is_none_or(|selected| operation.profile_id.as_str() == selected)
        })
        .filter_map(|operation| {
            let id = operation.gis_collection_id()?;
            let authorized = authorize_gis_collection(service, claims, &id)?;
            Some(crate::artifacts::GisCollectionOpenApiTarget {
                id,
                operation,
                entity: authorized.surface.response_entity,
                readable_fields: authorized.surface.readable_fields,
            })
        })
        .collect()
}

fn authorize_gis_collection<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    collection_id: &str,
) -> Option<AuthorizedGisCollection<'a>> {
    authorize_gis_collection_with_reason(service, claims, collection_id).and_then(Result::ok)
}

// Discovery treats denied profiles as absent; items preserves their admission
// reason only after resolving a configured collection and its native route.
fn authorize_gis_collection_with_reason<'a>(
    service: &'a HttpService,
    claims: &VerifiedRequestClaims,
    collection_id: &str,
) -> Option<Result<AuthorizedGisCollection<'a>, GisAdmissionRefusal<'a>>> {
    let operation = service
        .registry
        .queries()
        .operations
        .iter()
        .find(|operation| operation.gis_collection_id().as_deref() == Some(collection_id))?;
    if operation.kind != CompiledQueryKind::List || operation.read_path.is_some() {
        return None;
    }
    let bbox = operation.spatial.as_ref()?.bbox.as_ref()?;
    let route = service.registry.routes().routes.iter().find(|route| {
        route.id == operation.route_id
            && route.operation == Operation::List
            && route.query_kind == Some(CompiledQueryKind::List)
    })?;
    let options = profile_query_options(&operation.profile_id);
    let surface = match authorize_route_with_reason(service, route, claims, &options) {
        Ok(surface) => surface,
        Err(super::RouteAdmissionError::Refused(refusal)) => {
            return Some(Err(GisAdmissionRefusal {
                route,
                profile_id: &operation.profile_id,
                refusal,
            }))
        }
        Err(super::RouteAdmissionError::Ambiguous(_)) => {
            return Some(Err(GisAdmissionRefusal {
                route,
                profile_id: &operation.profile_id,
                refusal: super::RouteRefusal::surface(FailedCheck::AccessProfile),
            }))
        }
    };
    if surface.read_path.is_some()
        || surface.response_entity.id != operation.entity_id
        || !surface.readable_fields.contains(&bbox.geometry_field)
        || !geojson_geometry_available(surface.response_entity, &surface.readable_fields)
    {
        return None;
    }
    let collection = gis_collection_value(operation, surface.response_entity, &surface)?;
    Some(Ok(AuthorizedGisCollection {
        collection,
        route,
        surface,
    }))
}

fn gis_collection_value(
    operation: &CompiledQueryOperation,
    entity: &CompiledEntity,
    surface: &AuthorizedSurface<'_>,
) -> Option<GisCollection> {
    let collection_id = operation.gis_collection_id()?;
    let bbox = operation.spatial.as_ref()?.bbox.as_ref()?;
    let (geometry_kind, geometry_maximum_positions) =
        match data_field_type(entity, &bbox.geometry_field)? {
            FieldTypeSource::Crs84Point { .. } => (GisGeometryKind::Point, None),
            FieldTypeSource::Crs84Polygon { max_positions, .. } => {
                (GisGeometryKind::Polygon, Some(*max_positions))
            }
            _ => return None,
        };
    let mut fields = Vec::new();
    for field_id in &operation.projection_fields {
        if field_id == &bbox.geometry_field || !surface.readable_fields.contains(field_id) {
            continue;
        }
        let field_type = data_field_type(entity, field_id)?;
        fields.push(GisField {
            name: api_name_for_field(entity, field_id)?.to_owned(),
            field_type: field_type.clone(),
        });
    }
    Some(GisCollection {
        id: collection_id,
        title: format!("{}.{}", operation.entity_id, operation.profile_id),
        entity_id: operation.entity_id.clone(),
        profile_id: operation.profile_id.clone(),
        geometry_field: bbox.geometry_field.clone(),
        geometry_kind,
        geometry_maximum_positions,
        max_page_size: operation.max_page_size,
        fields,
    })
}

fn geojson_geometry_available(entity: &CompiledEntity, readable_fields: &BTreeSet<String>) -> bool {
    let Some(geojson) = entity.geojson.as_ref() else {
        return false;
    };
    readable_fields.contains(&geojson.geometry_field)
        && entity
            .fields
            .get(&geojson.geometry_field)
            .map(|field| &field.field_type)
            .is_some_and(FieldTypeSource::is_crs84_geometry)
}

fn gis_geometry_schema(collections: &[GisCollection]) -> Value {
    let point_visible = collections
        .iter()
        .any(|collection| collection.geometry_kind == GisGeometryKind::Point);
    let polygon_visible = collections
        .iter()
        .any(|collection| collection.geometry_kind == GisGeometryKind::Polygon);
    if !polygon_visible {
        return point_geometry_schema();
    }
    let minimum_ring_positions = crate::contract::MIN_CRS84_POLYGON_POSITIONS;
    let maximum_positions = collections
        .iter()
        .filter_map(|collection| collection.geometry_maximum_positions)
        .max()
        .unwrap_or(crate::contract::MAX_CRS84_POLYGON_POSITIONS);
    let maximum_rings = maximum_positions / minimum_ring_positions;
    let position = json!({
        "type": "array",
        "items": {"type": "number"},
        "minItems": 2,
        "maxItems": 2,
    });
    let ring = json!({
        "type": "array",
        "items": position,
        "minItems": minimum_ring_positions,
        "maxItems": maximum_positions,
    });
    let polygon_coordinates = json!({
        "type": "array",
        "items": ring,
        "minItems": 1,
        "maxItems": maximum_rings,
    });
    let polygon = tagged_geometry_schema("Polygon", polygon_coordinates.clone());
    let multi_polygon = tagged_geometry_schema(
        "MultiPolygon",
        json!({
            "type": "array",
            "items": polygon_coordinates,
            "minItems": 1,
            "maxItems": maximum_rings,
        }),
    );
    let mut variants = Vec::with_capacity(if point_visible { 3 } else { 2 });
    if point_visible {
        variants.push(point_geometry_schema_without_null());
    }
    variants.extend([polygon, multi_polygon]);
    json!({"type": "object", "nullable": true, "oneOf": variants})
}

fn point_geometry_schema() -> Value {
    let mut schema = point_geometry_schema_without_null();
    schema["nullable"] = Value::Bool(true);
    schema
}

fn point_geometry_schema_without_null() -> Value {
    tagged_geometry_schema(
        "Point",
        json!({
            "type": "array",
            "items": {"type": "number"},
            "minItems": 2,
            "maxItems": 2,
        }),
    )
}

fn tagged_geometry_schema(kind: &str, coordinates: Value) -> Value {
    json!({
        "type": "object",
        "required": ["type", "coordinates"],
        "properties": {
            "type": {"type": "string", "enum": [kind]},
            "coordinates": coordinates,
        },
    })
}

fn api_name_for_field<'a>(entity: &'a CompiledEntity, field_id: &str) -> Option<&'a str> {
    entity
        .stored_fields
        .iter()
        .map(|field| &field.logical)
        .chain(entity.derived_fields.values().map(|field| &field.logical))
        .find(|field| field.id == field_id)
        .map(|field| field.api_name.as_str())
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct GisItemsQuery {
    bbox: Option<String>,
    limit: Option<u32>,
    cursor: Option<String>,
}

fn gis_read_query_refusal(error: ReadQueryError) -> Response {
    match error {
        ReadQueryError::InvalidAt(parameter @ ("bbox" | "limit" | "cursor")) => {
            QueryParseError::InvalidAt(parameter).problem()
        }
        ReadQueryError::Invalid | ReadQueryError::InvalidAt(_) => {
            QueryParseError::InvalidAt(QUERY_CONTAINER).problem()
        }
        ReadQueryError::FilterRequired(_) | ReadQueryError::CursorInvalid => error.problem(),
    }
}

// OAPIF parameters outside this bounded set (including crs, filter, datetime,
// properties, sortby, offset, and accessProfile) fall back to the fixed
// "query" container.
fn gis_items_parameter(name: &str) -> Option<&'static str> {
    match name {
        "f" => Some("f"),
        "bbox" => Some("bbox"),
        "limit" => Some("limit"),
        "cursor" => Some("cursor"),
        _ => None,
    }
}

fn parse_metadata_query(raw: Option<&str>) -> Result<(), QueryParseError> {
    let Some(raw) = raw else {
        return Ok(());
    };
    if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
    }
    if has_retired_page_parameter(Some(raw)) {
        return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
    }
    let mut seen_format = false;
    for pair in raw.split('&') {
        let (name, value) = pair
            .split_once('=')
            .ok_or(QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        let name = percent_decode(name).map_err(|_| QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        if name != "f" {
            return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
        }
        if seen_format {
            return Err(QueryParseError::InvalidAt("f"));
        }
        seen_format = true;
        let value = percent_decode(value).map_err(|_| QueryParseError::InvalidAt("f"))?;
        if value != "json" {
            return Err(QueryParseError::InvalidAt("f"));
        }
    }
    Ok(())
}

fn parse_items_query(raw: Option<&str>) -> Result<GisItemsQuery, QueryParseError> {
    let Some(raw) = raw else {
        return Ok(GisItemsQuery::default());
    };
    if raw.is_empty() || raw.len() > MAX_RAW_QUERY_BYTES {
        return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
    }
    if has_retired_page_parameter(Some(raw)) {
        return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
    }
    let mut seen = BTreeSet::new();
    let mut query = GisItemsQuery::default();
    for pair in raw.split('&') {
        let (name, value) = pair
            .split_once('=')
            .ok_or(QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        let name = percent_decode(name).map_err(|_| QueryParseError::InvalidAt(QUERY_CONTAINER))?;
        let Some(parameter) = gis_items_parameter(&name) else {
            return Err(QueryParseError::InvalidAt(QUERY_CONTAINER));
        };
        if !seen.insert(parameter) {
            return Err(QueryParseError::InvalidAt(parameter));
        }
        let value = percent_decode(value).map_err(|_| QueryParseError::InvalidAt(parameter))?;
        match parameter {
            "f" => {
                if value != "json" {
                    return Err(QueryParseError::InvalidAt("f"));
                }
            }
            "bbox" => {
                strict_query::parse_read_query([("bbox", value.as_str())])
                    .map_err(|_| QueryParseError::InvalidAt("bbox"))?;
                query.bbox = Some(value);
            }
            "limit" => {
                query.limit = Some(parse_limit(&value)?);
            }
            "cursor" => {
                if value.is_empty()
                    || value.len() > strict_query::MAX_CURSOR_TOKEN_BYTES
                    || value.bytes().any(|byte| byte.is_ascii_control())
                {
                    return Err(QueryParseError::InvalidAt("cursor"));
                }
                query.cursor = Some(value);
            }
            _ => unreachable!("gis_items_parameter returns only f, bbox, limit, or cursor"),
        }
    }
    if query.cursor.is_some() && (query.bbox.is_some() || query.limit.is_some()) {
        return Err(QueryParseError::InvalidAt("cursor"));
    }
    Ok(query)
}

fn parse_limit(value: &str) -> Result<u32, QueryParseError> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(QueryParseError::InvalidAt("limit"));
    }
    let parsed = value
        .parse::<u32>()
        .map_err(|_| QueryParseError::InvalidAt("limit"))?;
    if parsed == 0 || parsed > MAX_GIS_LIMIT {
        return Err(QueryParseError::InvalidAt("limit"));
    }
    Ok(parsed)
}

fn query_options(
    authorized: &AuthorizedGisCollection<'_>,
    query: GisItemsQuery,
) -> Result<QueryOptions, QueryParseError> {
    let mut pairs = Vec::new();
    pairs.push((
        "accessProfile".to_owned(),
        authorized.collection.profile_id.clone(),
    ));
    if let Some(cursor) = query.cursor {
        pairs.push(("cursor".to_owned(), cursor));
    } else {
        let page_size = query
            .limit
            .map(|limit| limit.min(u32::from(authorized.collection.max_page_size)))
            .unwrap_or(u32::from(authorized.collection.max_page_size));
        pairs.push(("limit".to_owned(), page_size.to_string()));
        if let Some(bbox) = query.bbox {
            pairs.push(("bbox".to_owned(), bbox));
        }
    }
    let parsed =
        strict_query::parse_read_query_located(pairs).map_err(
            |(_, parameter)| match parameter {
                Some(name @ ("bbox" | "limit" | "cursor")) => QueryParseError::InvalidAt(name),
                _ => QueryParseError::InvalidAt(QUERY_CONTAINER),
            },
        )?;
    Ok(QueryOptions {
        parsed,
        historical: None,
    })
}

fn profile_query_options(profile_id: &str) -> QueryOptions {
    QueryOptions {
        parsed: strict_query::ParsedReadQuery {
            access_profile: Some(profile_id.to_owned()),
            as_of: None,
            mode: strict_query::ParsedReadQueryMode::Query(
                strict_query::ReadQueryOptions::default(),
            ),
        },
        historical: None,
    }
}

fn exact_json_no_store(body: Value) -> Response {
    exact_json_media_no_store(body, "application/json")
}

fn exact_json_media_no_store(body: Value, content_type: &'static str) -> Response {
    (
        StatusCode::OK,
        [
            (CONTENT_TYPE, content_type),
            (CACHE_CONTROL, "no-store"),
            (VARY, "authorization, accept"),
        ],
        Json(body),
    )
        .into_response()
}

fn public_origin(service: &HttpService) -> Option<&str> {
    service.public_origin.as_ref().map(|origin| origin.as_str())
}

fn absolute_href(origin: &str, path: &str) -> String {
    debug_assert!(path.starts_with('/'));
    format!("{origin}{path}")
}

fn link(origin: &str, rel: &str, media_type: &str, path: &str) -> Value {
    json!({
        "rel": rel,
        "type": media_type,
        "href": absolute_href(origin, path),
    })
}

fn field_type_name(field_type: &FieldTypeSource) -> &'static str {
    match field_type {
        FieldTypeSource::Boolean => "boolean",
        FieldTypeSource::String { .. } => "string",
        FieldTypeSource::Text { .. } => "string",
        FieldTypeSource::Int64 => "integer",
        FieldTypeSource::Decimal { .. } => "number",
        FieldTypeSource::Date => "date",
        FieldTypeSource::Timestamp => "dateTime",
        FieldTypeSource::Uuid => "string",
        FieldTypeSource::VocabularyCode { .. } => "string",
        FieldTypeSource::Reference { .. } => "string",
        FieldTypeSource::Crs84Point { .. } => "geometry",
        FieldTypeSource::Crs84Polygon { .. } => "geometry",
        FieldTypeSource::Structured { schema, .. } => {
            if schema.get("type").and_then(Value::as_str) == Some("array") {
                "array"
            } else {
                "object"
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_yaml;

    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use std::time::Duration;

    use axum::body::{to_bytes, Body};
    use axum::http::{header, Method, Request, StatusCode};
    use tower::ServiceExt;
    use zeroize::Zeroizing;

    use crate::api::{
        HeldReadResponse, ReadRuntimeIdentity, ReadServiceError, ReadinessProbe, RecordReadService,
        ServiceFuture,
    };
    use crate::cursor::CursorCodec;
    use crate::runtime_config::PublicOrigin;

    #[test]
    fn gis_items_query_accepts_qgis_limit_and_rejects_cursor_rewrites() {
        let query = parse_items_query(Some("bbox=100,13,101,14&limit=1000&f=json"))
            .expect("QGIS first page query is accepted");
        assert_eq!(query.bbox.as_deref(), Some("100,13,101,14"));
        assert_eq!(query.limit, Some(1000));
        assert_eq!(query.cursor, None);

        for raw in ["%24top=2", "%24skiptoken=opaque"] {
            assert_eq!(
                parse_items_query(Some(raw)),
                Err(QueryParseError::InvalidAt("query"))
            );
        }
        assert_eq!(
            parse_items_query(Some("limit=2&limit=2")),
            Err(QueryParseError::InvalidAt("limit"))
        );
        assert_eq!(
            parse_items_query(Some("cursor=opaque&bbox=100,13,101,14")),
            Err(QueryParseError::InvalidAt("cursor"))
        );
        assert_eq!(
            parse_items_query(Some("cursor=opaque&limit=2")),
            Err(QueryParseError::InvalidAt("cursor"))
        );
        assert_eq!(
            parse_items_query(Some("limit=2&cursor=opaque")),
            Err(QueryParseError::InvalidAt("cursor"))
        );
        assert_eq!(
            parse_items_query(Some("bbox=100,13,99,14")),
            Err(QueryParseError::InvalidAt("bbox"))
        );
        assert_eq!(
            parse_items_query(Some("crs=http%3A%2F%2Fexample.test%2Fcrs")),
            Err(QueryParseError::InvalidAt("query"))
        );
        for (raw, expected) in [
            ("f=xml", "f"),
            ("f=", "f"),
            ("f=%ZZ", "f"),
            ("f=json&f=json", "f"),
            ("bbox=", "bbox"),
            ("bbox=%ZZ", "bbox"),
            ("bbox=100,13,101,14&bbox=100,13,101,14", "bbox"),
            ("limit=0", "limit"),
            ("limit=10001", "limit"),
            ("limit=abc", "limit"),
            ("limit=%ZZ", "limit"),
            ("cursor=%ZZ", "cursor"),
            ("cursor=a&cursor=b", "cursor"),
            ("", "query"),
            ("f", "query"),
            ("%ZZ=1", "query"),
            ("accessProfile=map-reader", "query"),
            ("filter=code%20eq%201", "query"),
            ("datetime=2026-01-01T00:00:00Z", "query"),
            ("properties=code", "query"),
            ("sortby=code", "query"),
            ("offset=10", "query"),
            ("unknownCanary=secret", "query"),
            ("limit=1&%24top=2", "query"),
        ] {
            assert_eq!(
                parse_items_query(Some(raw)),
                Err(QueryParseError::InvalidAt(expected)),
                "items query {raw}"
            );
        }
        let oversized_raw = format!("f=json&bbox={}", "1".repeat(MAX_RAW_QUERY_BYTES));
        assert_eq!(
            parse_items_query(Some(&oversized_raw)),
            Err(QueryParseError::InvalidAt("query"))
        );
    }

    #[test]
    fn gis_cursor_uses_the_codec_envelope_bound() {
        let token = "a".repeat(strict_query::MAX_CURSOR_TOKEN_BYTES);
        let query = parse_items_query(Some(&format!("cursor={token}")))
            .expect("maximum cursor fits the GIS query budget");
        assert_eq!(query.cursor.as_ref().map(String::len), Some(token.len()));
        for (label, raw) in [
            ("oversized", format!("cursor={token}a")),
            ("with limit", format!("cursor={token}&limit=1")),
            ("control byte", "cursor=token%0A".to_owned()),
            ("empty", "cursor=".to_owned()),
        ] {
            assert_eq!(
                parse_items_query(Some(&raw)),
                Err(QueryParseError::InvalidAt("cursor")),
                "cursor case {label}"
            );
        }
    }

    #[test]
    fn metadata_queries_only_accept_honest_json_format() {
        assert_eq!(parse_metadata_query(None), Ok(()));
        assert_eq!(parse_metadata_query(Some("f=json")), Ok(()));
        for (raw, expected) in [
            ("f=html", "f"),
            ("f=", "f"),
            ("f=%ZZ", "f"),
            ("f=json&f=json", "f"),
            ("f=json&f=xml", "f"),
            ("", "query"),
            ("f", "query"),
            ("%ZZ=json", "query"),
            ("bbox=100,13,101,14", "query"),
            ("limit=1", "query"),
            ("cursor=opaque", "query"),
            ("accessProfile=map-reader", "query"),
            ("%24top=1", "query"),
            ("%24skiptoken=opaque", "query"),
            ("unknownCanary=secret", "query"),
        ] {
            assert_eq!(
                parse_metadata_query(Some(raw)),
                Err(QueryParseError::InvalidAt(expected)),
                "metadata query {raw}"
            );
        }
        let oversized_raw = format!("f={}", "a".repeat(MAX_RAW_QUERY_BYTES));
        assert_eq!(
            parse_metadata_query(Some(&oversized_raw)),
            Err(QueryParseError::InvalidAt("query"))
        );
    }

    #[test]
    fn collection_links_use_public_origin() {
        let collection = GisCollection {
            id: "service-site.map-reader".to_owned(),
            title: "service-site.map-reader".to_owned(),
            entity_id: "service-site".to_owned(),
            profile_id: "map-reader".to_owned(),
            geometry_field: "location".to_owned(),
            geometry_kind: GisGeometryKind::Point,
            geometry_maximum_positions: None,
            max_page_size: 100,
            fields: vec![],
        };
        let value = collection.value("https://registry.example.test");
        let links = value["links"].as_array().expect("collection links");
        assert!(links.iter().all(|link| {
            link["href"]
                .as_str()
                .is_some_and(|href| href.starts_with("https://registry.example.test/v1/gis"))
        }));

        let prefixed = collection.value("https://registry.example.test/registry-a");
        let links = prefixed["links"].as_array().expect("prefixed links");
        assert!(links.iter().all(|link| link["href"].as_str().is_some_and(
            |href| href.starts_with("https://registry.example.test/registry-a/v1/gis")
        )));
        assert_eq!(value["registry"]["profile"], "bounded-crs84-point-bbox");
    }

    #[tokio::test]
    async fn gis_discovery_uses_public_origin_not_request_headers() {
        let app = test_app(Some("https://registry.example.test"));
        let response = request_with_malicious_origin_headers(
            app,
            "/v1/gis/collections",
            Some(map_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body = response_body_string(response).await;
        assert!(body.contains("https://registry.example.test/v1/gis/collections"));
        assert!(body.contains(
            "https://registry.example.test/v1/gis/collections/service-site.map-reader/items"
        ));
        assert!(!body.contains("evil.example"));
        assert!(!body.contains("\"href\":\"/v1/gis"));
    }

    #[tokio::test]
    async fn gis_service_description_uses_openapi_3_nullable_point_schema() {
        let landing = request_with_malicious_origin_headers(
            test_app(Some("https://registry.example.test")),
            "/v1/gis",
            Some(map_reader_claims()),
        )
        .await;
        let landing: Value =
            serde_json::from_str(&response_body_string(landing).await).expect("landing JSON");
        assert_eq!(
            landing["registry"]["profile"],
            "breg-gis-bounded-crs84-point-bbox-v1"
        );
        let response = request_with_malicious_origin_headers(
            test_app(Some("https://registry.example.test")),
            "/v1/gis/api",
            Some(map_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value = serde_json::from_str(&response_body_string(response).await).unwrap();
        assert_eq!(body["openapi"], "3.0.0");
        let parameters = body["paths"]["/v1/gis/collections/service-site.map-reader/items"]["get"]
            ["parameters"]
            .as_array()
            .expect("GIS item query parameters");
        let names: Vec<_> = parameters
            .iter()
            .map(|parameter| parameter["name"].as_str().expect("query parameter name"))
            .collect();
        assert_eq!(names, ["bbox", "limit", "cursor", "f"]);
        let cursor = parameters
            .iter()
            .find(|parameter| parameter["name"] == "cursor")
            .expect("GIS continuation parameter");
        assert_eq!(
            cursor["schema"]["maxLength"],
            strict_query::MAX_CURSOR_TOKEN_BYTES
        );
        let geometry = &body["components"]["schemas"]["Feature"]["properties"]["geometry"];
        assert_eq!(geometry["type"], "object");
        assert_eq!(geometry["nullable"], true);
        assert_eq!(geometry["properties"]["type"]["enum"], json!(["Point"]));
        assert!(geometry.get("oneOf").is_none());
        assert!(!body.to_string().contains("Polygon"));
        assert!(!body.to_string().contains("\"type\":\"null\""));
    }

    #[tokio::test]
    async fn polygon_visibility_changes_landing_collection_and_schema_profiles() {
        let app = test_app(Some("https://registry.example.test"));
        let landing = request_with_malicious_origin_headers(
            app.clone(),
            "/v1/gis",
            Some(area_reader_claims()),
        )
        .await;
        assert_eq!(landing.status(), StatusCode::OK);
        let landing: Value =
            serde_json::from_str(&response_body_string(landing).await).expect("landing JSON");
        assert_eq!(
            landing["registry"]["profile"],
            "breg-gis-bounded-crs84-geometry-bbox-v1"
        );
        assert_eq!(landing["registry"]["collections"], 1);

        let collection = request_with_malicious_origin_headers(
            app.clone(),
            "/v1/gis/collections/service-area.area-map-reader",
            Some(area_reader_claims()),
        )
        .await;
        assert_eq!(collection.status(), StatusCode::OK);
        let collection: Value =
            serde_json::from_str(&response_body_string(collection).await).expect("collection JSON");
        assert_eq!(
            collection["registry"]["profile"],
            "bounded-crs84-polygon-bbox"
        );

        let api =
            request_with_malicious_origin_headers(app, "/v1/gis/api", Some(area_reader_claims()))
                .await;
        assert_eq!(api.status(), StatusCode::OK);
        let api: Value = serde_json::from_str(&response_body_string(api).await).expect("API JSON");
        assert!(api["paths"]
            .get("/v1/gis/collections/service-area.area-map-reader/items")
            .is_some());
        assert!(api["paths"]
            .get("/v1/gis/collections/service-site.map-reader/items")
            .is_none());
        let geometry = &api["components"]["schemas"]["Feature"]["properties"]["geometry"];
        assert_eq!(geometry["type"], "object");
        assert_eq!(geometry["nullable"], true);
        let variants = geometry["oneOf"].as_array().expect("polygon variants");
        assert_eq!(
            geometry_kinds(variants),
            BTreeSet::from(["MultiPolygon", "Polygon"])
        );
        let polygon = variants
            .iter()
            .find(|variant| variant["properties"]["type"]["enum"][0] == "Polygon")
            .expect("Polygon schema");
        assert_eq!(
            polygon["properties"]["coordinates"]["items"]["items"]["minItems"],
            2
        );
        assert_eq!(polygon["properties"]["coordinates"]["items"]["minItems"], 4);
        assert_eq!(
            polygon["properties"]["coordinates"]["items"]["maxItems"],
            1000
        );
        assert_eq!(polygon["properties"]["coordinates"]["maxItems"], 250);
    }

    #[tokio::test]
    async fn mixed_visible_collections_describe_all_served_geometry_tags() {
        let response = request_with_malicious_origin_headers(
            test_app(Some("https://registry.example.test")),
            "/v1/gis/api",
            Some(all_map_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_str(&response_body_string(response).await).expect("API JSON");
        let variants = body["components"]["schemas"]["Feature"]["properties"]["geometry"]["oneOf"]
            .as_array()
            .expect("mixed geometry variants");
        assert_eq!(
            geometry_kinds(variants),
            BTreeSet::from(["MultiPolygon", "Point", "Polygon"])
        );
    }

    #[tokio::test]
    async fn gis_service_description_declares_explicit_bearer_security_on_visible_operations() {
        let expected_scheme = json!({
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT",
            }
        });
        let cases = [
            (
                "point-only",
                map_reader_claims(),
                BTreeSet::from(["/v1/gis/collections/service-site.map-reader/items"]),
            ),
            (
                "polygon-only",
                area_reader_claims(),
                BTreeSet::from(["/v1/gis/collections/service-area.area-map-reader/items"]),
            ),
            (
                "mixed",
                all_map_reader_claims(),
                BTreeSet::from([
                    "/v1/gis/collections/service-area.area-map-reader/items",
                    "/v1/gis/collections/service-site.map-reader/items",
                ]),
            ),
        ];

        for (label, claims, expected_paths) in cases {
            let response = request_with_malicious_origin_headers(
                test_app(Some("https://registry.example.test")),
                "/v1/gis/api",
                Some(claims),
            )
            .await;
            assert_eq!(response.status(), StatusCode::OK, "{label}");
            assert_eq!(
                response.headers().get(header::CONTENT_TYPE),
                Some(&header::HeaderValue::from_static(SERVICE_DESC_MEDIA_TYPE)),
                "{label}: media type"
            );
            assert_eq!(
                response.headers().get(header::CACHE_CONTROL),
                Some(&header::HeaderValue::from_static("no-store")),
                "{label}: cache-control"
            );
            assert_eq!(
                response.headers().get(header::VARY),
                Some(&header::HeaderValue::from_static("authorization, accept")),
                "{label}: vary"
            );

            let body: Value = serde_json::from_str(&response_body_string(response).await)
                .expect("GIS service description JSON");
            assert_eq!(body["openapi"], "3.0.0", "{label}: exact OpenAPI version");
            assert_eq!(body["info"]["version"], "1", "{label}: registry version");
            assert_eq!(
                body["servers"],
                json!([{"url": "https://registry.example.test"}]),
                "{label}: server origin"
            );
            assert!(
                body.get("security").is_none(),
                "{label}: security is explicit per operation"
            );
            assert_eq!(
                body["components"]["securitySchemes"], expected_scheme,
                "{label}: bearerAuth scheme definition"
            );

            let paths = body["paths"].as_object().expect("paths object");
            assert!(!paths.is_empty(), "{label}: must have visible operations");
            let actual_paths: BTreeSet<&str> = paths.keys().map(String::as_str).collect();
            assert_eq!(actual_paths, expected_paths, "{label}: visible operations");

            for (path, path_item) in paths {
                let operation = path_item
                    .get("get")
                    .unwrap_or_else(|| panic!("{label}: {path} missing get operation"));
                assert_eq!(
                    operation["security"],
                    json!([{"bearerAuth": []}]),
                    "{label}: {path} must declare explicit bearerAuth security"
                );
            }
        }
    }

    #[derive(Clone)]
    enum ParityReadMode {
        Features { next_cursor: Option<String> },
        CursorInvalid,
        Unavailable,
        FieldEncryptionUnavailable,
    }

    struct GisParityReadService {
        mode: Mutex<ParityReadMode>,
        list_requests: Mutex<Vec<RecordReadRequest>>,
    }

    impl GisParityReadService {
        fn new(mode: ParityReadMode) -> Self {
            Self {
                mode: Mutex::new(mode),
                list_requests: Mutex::new(Vec::new()),
            }
        }

        fn set_mode(&self, mode: ParityReadMode) {
            *self.mode.lock().expect("mode lock") = mode;
        }
    }

    impl RecordReadService for GisParityReadService {
        fn get(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }

        fn list(
            &self,
            request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
            let entity_id = request.entity_id.clone();
            let next_prefix = request.geojson_next_link_prefix.clone();
            self.list_requests
                .lock()
                .expect("recorded requests")
                .push(request);
            let mode = self.mode.lock().expect("mode lock").clone();
            Box::pin(async move {
                match mode {
                    ParityReadMode::CursorInvalid => Err(ReadServiceError::CursorInvalid),
                    ParityReadMode::Unavailable => Err(ReadServiceError::Unavailable),
                    ParityReadMode::FieldEncryptionUnavailable => {
                        Err(ReadServiceError::FieldEncryptionUnavailable)
                    }
                    ParityReadMode::Features { next_cursor } => {
                        let feature = if entity_id == "service-area" {
                            json!({
                                "type": "Feature",
                                "id": "00000000-0000-4000-8000-0000000000a2",
                                "geometry": {
                                    "type": "Polygon",
                                    "coordinates": [[[100.0, 13.0], [100.5, 13.0], [100.5, 13.5], [100.0, 13.0]]]
                                },
                                "properties": {"code": "AREA-1"},
                                "registry": {"revision": 2}
                            })
                        } else {
                            json!({
                                "type": "Feature",
                                "id": "00000000-0000-4000-8000-0000000000a1",
                                "geometry": {"type": "Point", "coordinates": [100.5, 13.5]},
                                "properties": {"code": "SITE-1", "label": "Alpha"},
                                "registry": {"revision": 1}
                            })
                        };
                        let mut body = json!({
                            "type": "FeatureCollection",
                            "features": [feature],
                            "numberReturned": 1,
                            "registry": {"pageInfo": {"nextCursor": next_cursor}}
                        });
                        if let (Some(cursor), Some(prefix)) =
                            (next_cursor.as_deref(), next_prefix.as_deref())
                        {
                            body["links"] = json!([{
                                "rel": "next",
                                "type": "application/geo+json",
                                "href": format!("{prefix}{cursor}")
                            }]);
                        }
                        HeldReadResponse::from_geojson(&body)
                    }
                }
            })
        }

        fn lookup(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }
    }

    fn build_openapi_router(
        registry: Arc<crate::model::CompiledRegistry>,
        origin: Option<&str>,
        records: Arc<dyn RecordReadService>,
    ) -> Router {
        let identity = ReadRuntimeIdentity {
            package_revision: "test-package".to_owned(),
            schema_fingerprint: "test-schema".to_owned(),
        };
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x51; 32]), Duration::from_secs(60))
                .expect("cursor codec"),
        );
        let readiness = Arc::new(Ready) as Arc<dyn ReadinessProbe>;
        let mut service = HttpService::new(registry, identity, records, readiness, cursors);
        if let Some(origin) = origin {
            service =
                service.with_public_origin(PublicOrigin::parse(origin).expect("public origin"));
        }
        super::super::router(Arc::new(service))
    }

    fn compile_get_response_schema(
        openapi: &Value,
        path: &str,
        status: &str,
        media: &str,
    ) -> jsonschema::JSONSchema {
        let schema =
            &openapi["paths"][path]["get"]["responses"][status]["content"][media]["schema"];
        jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&json!({
                "$schema": "https://json-schema.org/draft/2020-12/schema",
                "$ref": "#/$defs/response",
                "$defs": {"response": schema},
                "components": openapi["components"].clone(),
            }))
            .unwrap_or_else(|error| panic!("GET {path} {status} schema compiles: {error}"))
    }

    async fn send_gis_request(
        app: &Router,
        uri: &str,
        claims: Option<VerifiedRequestClaims>,
        extra_headers: &[(&'static str, &'static str)],
    ) -> Response {
        let mut builder = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, "evil.example")
            .header("forwarded", "for=_hidden;host=evil.example;proto=https")
            .header("x-forwarded-host", "evil.example")
            .header("x-forwarded-proto", "https");
        for (name, value) in extra_headers {
            builder = builder.header(*name, *value);
        }
        let mut request = builder.body(Body::empty()).expect("request");
        if let Some(claims) = claims {
            request.extensions_mut().insert(claims);
        }
        app.clone().oneshot(request).await.expect("response")
    }

    async fn response_json(response: Response) -> Value {
        serde_json::from_str(&response_body_string(response).await).expect("response JSON")
    }

    fn assert_gis_ok_headers(response: &Response, media_type: &'static str, label: &str) {
        assert_eq!(response.status(), StatusCode::OK, "{label}");
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&header::HeaderValue::from_static(media_type)),
            "{label} content-type"
        );
        assert_eq!(
            response.headers().get(header::CACHE_CONTROL),
            Some(&header::HeaderValue::from_static("no-store")),
            "{label} cache-control"
        );
        assert_eq!(
            response.headers().get(header::VARY),
            Some(&header::HeaderValue::from_static("authorization, accept")),
            "{label} vary"
        );
        assert!(
            response.headers().contains_key("traceparent"),
            "{label} traceparent"
        );
    }

    async fn assert_gis_problem(
        response: Response,
        openapi: &Value,
        path: &str,
        expected_status: StatusCode,
        expected_code: &str,
        label: &str,
    ) {
        assert_eq!(response.status(), expected_status, "{label}");
        if expected_status == StatusCode::UNAUTHORIZED {
            assert_eq!(
                response.headers().get(header::WWW_AUTHENTICATE),
                Some(&header::HeaderValue::from_static("Bearer")),
                "{label}: WWW-Authenticate"
            );
        }
        let status_key = expected_status.as_u16().to_string();
        let validator =
            compile_get_response_schema(openapi, path, &status_key, "application/problem+json");
        let problem = response_json(response).await;
        assert_eq!(problem["code"], expected_code, "{label}: problem code");
        assert!(
            validator.is_valid(&problem),
            "{label}: problem failed schema: {problem}"
        );
    }

    #[tokio::test]
    async fn main_openapi_gis_metadata_routes_match_real_handlers_and_visibility() {
        let registry = Arc::new(compile_fixture());
        let static_openapi: Value = serde_json::from_slice(
            &registry
                .artifacts()
                .get("generated/openapi.json")
                .expect("static openapi artifact")
                .bytes,
        )
        .expect("static openapi JSON");
        let records = Arc::new(RecordingReadService::default());
        let app_with_origin = build_openapi_router(
            Arc::clone(&registry),
            Some("https://registry.example.test"),
            Arc::clone(&records) as Arc<dyn RecordReadService>,
        );
        let app_without_origin = build_openapi_router(
            Arc::clone(&registry),
            None,
            Arc::clone(&records) as Arc<dyn RecordReadService>,
        );

        let gis_metadata_routes = [
            ("/v1/gis", "application/json", "GisLandingDocument"),
            (
                "/v1/gis/api",
                SERVICE_DESC_MEDIA_TYPE,
                "GisServiceDescription",
            ),
            (
                "/v1/gis/conformance",
                "application/json",
                "GisConformanceDocument",
            ),
            (
                "/v1/gis/collections",
                "application/json",
                "GisCollectionsDocument",
            ),
        ];

        for (label, claims, expected_collection_count) in [
            ("zero-visible-gis", map_claims([]), 0usize),
            ("point-only", map_reader_claims(), 1usize),
            ("polygon-only", area_reader_claims(), 1usize),
            ("mixed", all_map_reader_claims(), 2usize),
        ] {
            let openapi_response =
                send_gis_request(&app_with_origin, "/openapi.json", Some(claims.clone()), &[])
                    .await;
            assert_eq!(openapi_response.status(), StatusCode::OK, "{label}");
            let runtime_openapi = response_json(openapi_response).await;

            for (path, media_type, schema_name) in gis_metadata_routes {
                assert!(
                    runtime_openapi["paths"][path].is_object(),
                    "{label}: runtime OpenAPI includes {path}"
                );
                assert_eq!(
                    runtime_openapi["paths"][path], static_openapi["paths"][path],
                    "{label}: static/runtime parity for {path}"
                );
                assert_eq!(
                    runtime_openapi["components"]["schemas"][schema_name],
                    static_openapi["components"]["schemas"][schema_name],
                    "{label}: static/runtime parity for {schema_name}"
                );

                let ok_validator =
                    compile_get_response_schema(&runtime_openapi, path, "200", media_type);
                for uri in [path.to_owned(), format!("{path}?f=json")] {
                    let response =
                        send_gis_request(&app_with_origin, &uri, Some(claims.clone()), &[]).await;
                    assert_gis_ok_headers(&response, media_type, &format!("{label} {uri}"));
                    let body = response_json(response).await;
                    assert!(
                        ok_validator.is_valid(&body),
                        "{label} {uri} failed schema: {body}"
                    );
                    if path == "/v1/gis" {
                        assert_eq!(body["registry"]["collections"], expected_collection_count);
                    }
                    if path == "/v1/gis/collections" {
                        assert_eq!(
                            body["collections"].as_array().expect("collections").len(),
                            expected_collection_count
                        );
                    }
                }
            }

            if label == "zero-visible-gis" {
                let rendered = runtime_openapi.to_string();
                for hidden in [
                    "service-area",
                    "service-areas",
                    "area-map-reader",
                    "map-reader",
                    "service-site.map-reader",
                    "service-area.area-map-reader",
                    "\"boundary\"",
                ] {
                    assert!(
                        !rendered.contains(hidden),
                        "zero-visible-gis OpenAPI leaked hidden {hidden}"
                    );
                }
            }
        }

        // Caller with no visible surfaces anywhere receives concealed 404 on /openapi.json,
        // while the unconditional GIS metadata routes remain mounted and return 200 or 503.
        let nobody = VerifiedRequestClaims::authenticated(
            "unrelated_principal",
            "nobody",
            BTreeSet::new(),
            None,
            BTreeMap::new(),
        )
        .expect("nobody claims");
        assert_eq!(
            send_gis_request(&app_with_origin, "/openapi.json", Some(nobody.clone()), &[])
                .await
                .status(),
            StatusCode::NOT_FOUND
        );
        for (path, media_type, _) in gis_metadata_routes {
            let ok_validator =
                compile_get_response_schema(&static_openapi, path, "200", media_type);
            let ok_response =
                send_gis_request(&app_with_origin, path, Some(nobody.clone()), &[]).await;
            assert_eq!(ok_response.status(), StatusCode::OK, "nobody {path}");
            let body = response_json(ok_response).await;
            assert!(ok_validator.is_valid(&body), "nobody {path}: {body}");

            assert_gis_problem(
                send_gis_request(&app_without_origin, path, Some(nobody.clone()), &[]).await,
                &static_openapi,
                path,
                StatusCode::SERVICE_UNAVAILABLE,
                "source.unavailable",
                &format!("missing origin {path}"),
            )
            .await;

            for bad_uri in [
                format!("{path}?accessProfile=map-reader"),
                format!("{path}?f=xml"),
                format!("{path}?f=json&f=json"),
            ] {
                assert_gis_problem(
                    send_gis_request(&app_with_origin, &bad_uri, Some(map_reader_claims()), &[])
                        .await,
                    &static_openapi,
                    path,
                    StatusCode::BAD_REQUEST,
                    "query.invalid",
                    &bad_uri,
                )
                .await;
            }
        }

        assert_eq!(
            records
                .list_requests
                .lock()
                .expect("recorded requests")
                .len(),
            0,
            "GIS metadata discovery and OpenAPI checks perform no entity reads"
        );
    }

    #[tokio::test]
    async fn main_openapi_gis_collection_routes_match_real_handlers_and_visibility() {
        let registry = Arc::new(compile_fixture());
        let static_openapi: Value = serde_json::from_slice(
            &registry
                .artifacts()
                .get("generated/openapi.json")
                .expect("static openapi artifact")
                .bytes,
        )
        .expect("static openapi JSON");
        let collection_path = "/v1/gis/collections/{collection}";
        let items_path = "/v1/gis/collections/{collection}/items";

        let records = Arc::new(GisParityReadService::new(ParityReadMode::Features {
            next_cursor: None,
        }));
        let app_with_origin = build_openapi_router(
            Arc::clone(&registry),
            Some("https://registry.example.test"),
            Arc::clone(&records) as Arc<dyn RecordReadService>,
        );
        let app_without_origin = build_openapi_router(
            Arc::clone(&registry),
            None,
            Arc::clone(&records) as Arc<dyn RecordReadService>,
        );

        // 1. Visibility & accessProfile filtering table.
        let hide_both = &[
            "service-site.map-reader",
            "service-area.area-map-reader",
            "area-map-reader",
            "\"boundary\"",
        ][..];
        let hide_area = &[
            "service-area.area-map-reader",
            "area-map-reader",
            "\"Polygon\"",
            "\"boundary\"",
        ][..];
        let visibility_cases = [
            (
                "zero-visible-gis",
                "/openapi.json",
                map_claims([]),
                &[][..],
                hide_both,
            ),
            (
                "accessProfile-no-bbox",
                "/openapi.json?accessProfile=no-bbox",
                all_map_reader_claims(),
                &[][..],
                hide_both,
            ),
            (
                "point-only",
                "/openapi.json",
                map_reader_claims(),
                &["service-site.map-reader"][..],
                hide_area,
            ),
            (
                "accessProfile-map-reader-narrows-mixed",
                "/openapi.json?accessProfile=map-reader",
                all_map_reader_claims(),
                &["service-site.map-reader"][..],
                hide_area,
            ),
            (
                "polygon-only",
                "/openapi.json",
                area_reader_claims(),
                &["service-area.area-map-reader"][..],
                &[
                    "service-site.map-reader",
                    "\"map-reader\"",
                    "\"Point\"",
                    "\"label\"",
                ][..],
            ),
            (
                "mixed",
                "/openapi.json",
                all_map_reader_claims(),
                &["service-area.area-map-reader", "service-site.map-reader"][..],
                &["service-site.get-only", "service-site.no-bbox"][..],
            ),
        ];

        for (label, openapi_uri, claims, expected_ids, forbidden_tokens) in visibility_cases {
            let resp = send_gis_request(&app_with_origin, openapi_uri, Some(claims), &[]).await;
            assert_eq!(resp.status(), StatusCode::OK, "{label}");
            let runtime_openapi = response_json(resp).await;

            if expected_ids.is_empty() {
                for path in [collection_path, items_path] {
                    assert!(
                        runtime_openapi["paths"].get(path).is_none(),
                        "{label}: must omit {path}"
                    );
                }
                for schema_name in ["GisCollectionDocument", "GisFeatureCollection"] {
                    assert!(
                        runtime_openapi["components"]["schemas"]
                            .get(schema_name)
                            .is_none(),
                        "{label}: must omit {schema_name}"
                    );
                }
            } else {
                for path in [collection_path, items_path] {
                    let param = runtime_openapi["paths"][path]["get"]["parameters"]
                        .as_array()
                        .expect("params")
                        .iter()
                        .find(|p| p["name"] == "collection")
                        .expect("collection param");
                    assert_eq!(
                        param["schema"]["enum"],
                        json!(expected_ids),
                        "{label} {path}"
                    );
                }
                if label == "mixed" {
                    for path in [collection_path, items_path] {
                        assert_eq!(
                            runtime_openapi["paths"][path], static_openapi["paths"][path],
                            "mixed runtime/static parity for {path}"
                        );
                    }
                    for schema_name in ["GisCollectionDocument", "GisFeatureCollection"] {
                        assert_eq!(
                            runtime_openapi["components"]["schemas"][schema_name],
                            static_openapi["components"]["schemas"][schema_name],
                            "mixed runtime/static parity for {schema_name}"
                        );
                    }
                }
            }

            let rendered = runtime_openapi.to_string();
            let rendered_gis = json!({
                "collection": runtime_openapi["paths"].get(collection_path),
                "items": runtime_openapi["paths"].get(items_path),
                "collectionSchema": runtime_openapi["components"]["schemas"].get("GisCollectionDocument"),
                "itemsSchema": runtime_openapi["components"]["schemas"].get("GisFeatureCollection"),
            })
            .to_string();
            for hidden in forbidden_tokens {
                let target = if matches!(
                    *hidden,
                    "\"Point\"" | "\"label\"" | "\"Polygon\"" | "\"boundary\""
                ) {
                    &rendered_gis
                } else {
                    &rendered
                };
                assert!(
                    !target.contains(hidden),
                    "{label}: OpenAPI leaked hidden token {hidden}"
                );
            }
        }

        // Unknown / unauthorized accessProfile remains concealed 404.
        for concealed_uri in [
            "/openapi.json?accessProfile=unknown",
            "/openapi.json?accessProfile=area-map-reader",
        ] {
            assert_eq!(
                send_gis_request(
                    &app_with_origin,
                    concealed_uri,
                    Some(map_reader_claims()),
                    &[]
                )
                .await
                .status(),
                StatusCode::NOT_FOUND,
                "concealed {concealed_uri}"
            );
        }

        // 2. Real handler parity against served schemas for both routes.
        let mixed_openapi = response_json(
            send_gis_request(
                &app_with_origin,
                "/openapi.json",
                Some(all_map_reader_claims()),
                &[],
            )
            .await,
        )
        .await;
        let collection_ok =
            compile_get_response_schema(&mixed_openapi, collection_path, "200", "application/json");
        let items_ok =
            compile_get_response_schema(&mixed_openapi, items_path, "200", "application/geo+json");

        for (cid, claims) in [
            ("service-site.map-reader", map_reader_claims()),
            ("service-area.area-map-reader", area_reader_claims()),
        ] {
            for uri in [
                format!("/v1/gis/collections/{cid}"),
                format!("/v1/gis/collections/{cid}?f=json"),
            ] {
                let resp =
                    send_gis_request(&app_with_origin, &uri, Some(claims.clone()), &[]).await;
                assert_gis_ok_headers(&resp, "application/json", &uri);
                assert!(resp.headers().get(header::ETAG).is_none());
                let body = response_json(resp).await;
                assert!(collection_ok.is_valid(&body), "{uri} failed schema: {body}");
            }

            records.set_mode(ParityReadMode::Features { next_cursor: None });
            for uri in [
                format!("/v1/gis/collections/{cid}/items"),
                format!("/v1/gis/collections/{cid}/items?f=json&bbox=100,13,101,14&limit=1000"),
                format!("/v1/gis/collections/{cid}/items?limit=10000"),
            ] {
                let resp =
                    send_gis_request(&app_with_origin, &uri, Some(claims.clone()), &[]).await;
                assert_gis_ok_headers(&resp, "application/geo+json", &uri);
                assert!(resp.headers().get(header::ETAG).is_none());
                assert!(resp.headers().get(header::LINK).is_none());
                let body = response_json(resp).await;
                assert!(body.get("links").is_none());
                assert!(items_ok.is_valid(&body), "{uri} failed schema: {body}");
            }

            records.set_mode(ParityReadMode::Features {
                next_cursor: Some("next-page-token".to_owned()),
            });
            let paged_uri = format!("/v1/gis/collections/{cid}/items?limit=1");
            let paged_resp =
                send_gis_request(&app_with_origin, &paged_uri, Some(claims.clone()), &[]).await;
            assert_eq!(paged_resp.status(), StatusCode::OK, "paged {cid}");
            let paged_body = response_json(paged_resp).await;
            assert!(
                items_ok.is_valid(&paged_body),
                "paged {cid} failed schema: {paged_body}"
            );
        }

        // Verify limit=10000 clamped to collection max_page_size (100).
        let max_recorded_page = records
            .list_requests
            .lock()
            .expect("recorded requests")
            .iter()
            .filter_map(|req| match &req.kind {
                RecordReadKind::List { plan } => Some(plan.page_size),
                _ => None,
            })
            .max();
        assert_eq!(max_recorded_page, Some(100));

        // Real error parity table across collection detail and items.
        let site_col = "/v1/gis/collections/service-site.map-reader";
        let site_items = "/v1/gis/collections/service-site.map-reader/items";
        let oversized_cursor = format!(
            "{site_items}?cursor={}",
            "a".repeat(strict_query::MAX_CURSOR_TOKEN_BYTES + 1)
        );
        let bad_af = &[("registry-acting-for", "not-a-uuid")][..];
        let valid_af = &[(
            "registry-acting-for",
            "00000000-0000-4000-8000-0000000000aa",
        )][..];
        let untrusted_attr = &[
            ("registry-access-requester", "dW50cnVzdGVk"),
            ("registry-access-purpose", "dGVzdA"),
        ][..];
        let error_cases = [
            (collection_path, "collection 401", site_col, None, &[][..], StatusCode::UNAUTHORIZED, "authentication.refused", true),
            (collection_path, "collection 403", "/v1/gis/collections/service-area.area-map-reader", Some(map_reader_claims()), &[][..], StatusCode::FORBIDDEN, "profile.not-authorized", true),
            (collection_path, "collection 404 non-gis", "/v1/gis/collections/service-site.no-bbox", Some(all_map_reader_claims()), &[][..], StatusCode::NOT_FOUND, "resource.not-found", true),
            (collection_path, "collection 404 unknown", "/v1/gis/collections/unknown.profile", Some(all_map_reader_claims()), &[][..], StatusCode::NOT_FOUND, "resource.not-found", true),
            (collection_path, "collection 400 bad query", "/v1/gis/collections/service-site.map-reader?f=xml", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (collection_path, "collection 400 acting-for invalid", site_col, Some(map_reader_claims()), bad_af, StatusCode::BAD_REQUEST, "request.acting-for-invalid", true),
            (collection_path, "collection 400 acting-for not applicable", site_col, Some(map_reader_claims()), valid_af, StatusCode::BAD_REQUEST, "request.acting-for-not-applicable", true),
            (collection_path, "collection 503 missing origin", site_col, Some(map_reader_claims()), &[][..], StatusCode::SERVICE_UNAVAILABLE, "source.unavailable", false),
            (items_path, "items 401", site_items, None, &[][..], StatusCode::UNAUTHORIZED, "authentication.refused", true),
            (items_path, "items 403", "/v1/gis/collections/service-area.area-map-reader/items", Some(map_reader_claims()), &[][..], StatusCode::FORBIDDEN, "profile.not-authorized", true),
            (items_path, "items 404 non-gis get-only", "/v1/gis/collections/service-site.get-only/items", Some(all_map_reader_claims()), &[][..], StatusCode::NOT_FOUND, "resource.not-found", true),
            (items_path, "items 404 untrusted attribution", site_items, Some(map_reader_claims()), untrusted_attr, StatusCode::NOT_FOUND, "resource.not-found", true),
            (items_path, "items 400 limit zero", "/v1/gis/collections/service-site.map-reader/items?limit=0", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 limit above 10000", "/v1/gis/collections/service-site.map-reader/items?limit=10001", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 cursor oversized", oversized_cursor.as_str(), Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 cursor with bbox", "/v1/gis/collections/service-site.map-reader/items?cursor=opaque&bbox=100,13,101,14", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 cursor with limit", "/v1/gis/collections/service-site.map-reader/items?cursor=opaque&limit=5", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 bbox span exceeded", "/v1/gis/collections/service-site.map-reader/items?bbox=100,13,105,14", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 retired $top", "/v1/gis/collections/service-site.map-reader/items?%24top=1", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.invalid", true),
            (items_path, "items 400 invalid cursor token", "/v1/gis/collections/service-site.map-reader/items?cursor=not-a-valid-token&f=json", Some(map_reader_claims()), &[][..], StatusCode::BAD_REQUEST, "query.cursor-invalid", true),
            (items_path, "items 400 acting-for invalid", site_items, Some(map_reader_claims()), bad_af, StatusCode::BAD_REQUEST, "request.acting-for-invalid", true),
            (items_path, "items 400 acting-for not applicable", site_items, Some(map_reader_claims()), valid_af, StatusCode::BAD_REQUEST, "request.acting-for-not-applicable", true),
            (items_path, "items 503 missing origin", site_items, Some(map_reader_claims()), &[][..], StatusCode::SERVICE_UNAVAILABLE, "source.unavailable", false),
        ];
        for (path, label, uri, claims, headers, status, code, with_origin) in error_cases {
            let app = if with_origin {
                &app_with_origin
            } else {
                &app_without_origin
            };
            assert_gis_problem(
                send_gis_request(app, uri, claims, headers).await,
                &mixed_openapi,
                path,
                status,
                code,
                label,
            )
            .await;
        }

        // Backend unavailable and cursor-invalid read service errors match 503 / 400.
        for (mode, status, code, label) in [
            (
                ParityReadMode::Unavailable,
                StatusCode::SERVICE_UNAVAILABLE,
                "source.unavailable",
                "backend 503",
            ),
            (
                ParityReadMode::CursorInvalid,
                StatusCode::BAD_REQUEST,
                "query.cursor-invalid",
                "backend cursor 400",
            ),
        ] {
            records.set_mode(mode);
            assert_gis_problem(
                send_gis_request(&app_with_origin, site_items, Some(map_reader_claims()), &[])
                    .await,
                &mixed_openapi,
                items_path,
                status,
                code,
                label,
            )
            .await;
        }

        // 3. Dedicated /v1/gis/api OpenAPI 3.0.0 contract remains untouched.
        let dedicated = send_gis_request(
            &app_with_origin,
            "/v1/gis/api",
            Some(map_reader_claims()),
            &[],
        )
        .await;
        assert_gis_ok_headers(&dedicated, SERVICE_DESC_MEDIA_TYPE, "dedicated 3.0");
        let dedicated_body = response_json(dedicated).await;
        assert_eq!(dedicated_body["openapi"], "3.0.0");
        assert_eq!(
            dedicated_body["components"]["schemas"]["Feature"]["properties"]["geometry"]
                ["nullable"],
            true
        );
        assert_eq!(
            dedicated_body["paths"]["/v1/gis/collections/service-site.map-reader/items"]["get"]
                ["parameters"][1]["schema"]["maximum"],
            100
        );
    }

    #[tokio::test]
    async fn main_openapi_gis_items_matches_attribution_filter_required_and_encryption_handlers() {
        let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: gis-attr-test, version: "1", defaultLanguage: en, canonicalBaseIri: https://gis-attr.example.test}
datasets: {"test-dataset": {}}
recordTypes:
  plain-point:
    primaryDataset: test-dataset
    route: plain-points
    mutationMode: create-only
    geojson: {geometryField: location}
    fields:
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: location, type: crs84-point, precision: 6, classification: public}
  governed-point:
    primaryDataset: test-dataset
    route: governed-points
    mutationMode: create-only
    geojson: {geometryField: location}
    accessLog: {subjectField: owner-ref, retentionDays: 30, trustedIntermediaries: [portal-client]}
    fields:
      - {id: owner-ref, type: string, maximumLength: 64, classification: internal, required: true}
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: secret-tag, type: string, maximumLength: 64, classification: restricted, encrypted: true}
      - {id: location, type: crs84-point, precision: 6, classification: public}
accessProfiles:
  plain-reader:
    principalClaim: principal
    requiredScopes: [plain.read]
    permissions:
      records:
        - {recordType: plain-point, rowBoundaries: unrestricted, operations: [get, list], readableFields: [code, location], spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}}
  reason-reader:
    principalClaim: principal
    requiredScopes: [governed.read]
    requireAccessReason: true
    permissions:
      records:
        - {recordType: governed-point, rowBoundaries: unrestricted, operations: [get, list], readableFields: [code, secret-tag, location], spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}}
  filtered-reader:
    principalClaim: principal
    requiredScopes: [filtered.read]
    permissions:
      records:
        - {recordType: governed-point, rowBoundaries: unrestricted, operations: [get, list], readableFields: [code, location], filterableFields: [code], requiredFilters: [{fields: [code]}], spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}}
"#;
        let project = parse_project_yaml(source.as_bytes()).expect("fixture parses");
        let registry = Arc::new(
            compile_project(&project, &[], CompileProfile::Authoring).expect("fixture compiles"),
        );
        let app = build_openapi_router(
            registry,
            Some("https://registry.example.test"),
            Arc::new(GisParityReadService::new(
                ParityReadMode::FieldEncryptionUnavailable,
            )),
        );
        let items_path = "/v1/gis/collections/{collection}/items";

        // Plain reader must not see governed attribution/filter/encryption contract.
        let plain_openapi = response_json(
            send_gis_request(&app, "/openapi.json", Some(map_claims(["plain.read"])), &[]).await,
        )
        .await;
        let plain_param_names: Vec<&str> = plain_openapi["paths"][items_path]["get"]["parameters"]
            .as_array()
            .expect("params")
            .iter()
            .map(|p| p["name"].as_str().expect("name"))
            .collect();
        assert!(!plain_param_names.contains(&"Registry-Access-Reason"));
        assert!(!plain_param_names.contains(&"Registry-Access-Requester"));
        assert!(!plain_openapi.to_string().contains("secretTag"));
        assert!(!plain_openapi.to_string().contains("governed-point"));

        let portal_reason_claims = map_claims(["governed.read"])
            .with_contextual_authority(
                None,
                Some("portal-client".to_owned()),
                None,
                None,
                BTreeMap::new(),
            )
            .expect("contextual authority");
        let governed_openapi = response_json(
            send_gis_request(
                &app,
                "/openapi.json",
                Some(portal_reason_claims.clone()),
                &[],
            )
            .await,
        )
        .await;
        let reason_headers = &[
            ("registry-access-reason", "YXVkaXQ"),
            ("registry-access-requester", "Y2FsbGVy"),
            ("registry-access-purpose", "cmV2aWV3"),
        ][..];
        let reason_uri = "/v1/gis/collections/governed-point.reason-reader/items";
        for (label, claims, headers, status, code) in [
            (
                "missing reason",
                portal_reason_claims.clone(),
                &[][..],
                StatusCode::BAD_REQUEST,
                "request.access-reason-required",
            ),
            (
                "untrusted intermediary",
                map_claims(["governed.read"]),
                reason_headers,
                StatusCode::NOT_FOUND,
                "resource.not-found",
            ),
            (
                "trusted encryption 503",
                portal_reason_claims,
                reason_headers,
                StatusCode::SERVICE_UNAVAILABLE,
                "runtime.field-encryption.unavailable",
            ),
        ] {
            assert_gis_problem(
                send_gis_request(&app, reason_uri, Some(claims), headers).await,
                &governed_openapi,
                items_path,
                status,
                code,
                label,
            )
            .await;
        }

        // Filtered reader: 400 query.filter-required matches runtime schema.
        let filtered_claims = map_claims(["filtered.read"]);
        let filtered_openapi = response_json(
            send_gis_request(&app, "/openapi.json", Some(filtered_claims.clone()), &[]).await,
        )
        .await;
        assert_gis_problem(
            send_gis_request(
                &app,
                "/v1/gis/collections/governed-point.filtered-reader/items",
                Some(filtered_claims),
                &[],
            )
            .await,
            &filtered_openapi,
            items_path,
            StatusCode::BAD_REQUEST,
            "query.filter-required",
            "filtered reader 400",
        )
        .await;
    }

    #[tokio::test]
    async fn gis_service_description_omits_paths_and_keeps_scheme_when_no_collections_are_visible()
    {
        let response = request_with_malicious_origin_headers(
            test_app(Some("https://registry.example.test")),
            "/v1/gis/api",
            Some(map_claims([])),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(
            response.headers().get(header::CONTENT_TYPE),
            Some(&header::HeaderValue::from_static(SERVICE_DESC_MEDIA_TYPE))
        );
        let body: Value = serde_json::from_str(&response_body_string(response).await)
            .expect("GIS service description JSON");
        assert_eq!(body["openapi"], "3.0.0");
        assert!(body.get("security").is_none());
        assert_eq!(body["paths"], json!({}));
        assert_eq!(
            body["components"]["securitySchemes"],
            json!({
                "bearerAuth": {
                    "type": "http",
                    "scheme": "bearer",
                    "bearerFormat": "JWT",
                }
            })
        );
        let geometry = &body["components"]["schemas"]["Feature"]["properties"]["geometry"];
        assert_eq!(geometry["type"], "object");
        assert_eq!(geometry["nullable"], true);
        assert_eq!(geometry["properties"]["type"]["enum"], json!(["Point"]));
        assert!(geometry.get("oneOf").is_none());
    }

    #[tokio::test]
    async fn gis_metadata_without_public_origin_refuses_without_relative_fallback() {
        let records = Arc::new(RecordingReadService::default());
        let app = test_app_with_records(None, Arc::clone(&records) as Arc<dyn RecordReadService>);
        let response =
            request_with_malicious_origin_headers(app, "/v1/gis", Some(map_reader_claims())).await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = response_body_string(response).await;
        assert!(body.contains("runtime.unavailable") || body.contains("unavailable"));
        assert!(!body.contains("/v1/gis/collections"));
        assert!(!body.contains("evil.example"));
        assert_eq!(
            records
                .list_requests
                .lock()
                .expect("recorded requests")
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn gis_items_without_public_origin_does_not_enter_record_runtime() {
        let records = Arc::new(RecordingReadService::default());
        let app = test_app_with_records(None, Arc::clone(&records) as Arc<dyn RecordReadService>);
        let response = request_with_malicious_origin_headers(
            app,
            "/v1/gis/collections/service-site.map-reader/items?bbox=100,13,101,14&limit=1000&f=json",
            Some(map_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        let body = response_body_string(response).await;
        assert!(!body.contains("/v1/gis/collections/service-site.map-reader/items"));
        assert!(!body.contains("evil.example"));
        assert_eq!(
            records
                .list_requests
                .lock()
                .expect("recorded requests")
                .len(),
            0
        );
    }

    #[tokio::test]
    async fn gis_items_passes_absolute_trusted_next_link_prefix_to_record_runtime() {
        let records = Arc::new(RecordingReadService::default());
        let app = test_app_with_records(
            Some("https://registry.example.test"),
            Arc::clone(&records) as Arc<dyn RecordReadService>,
        );
        let response = request_with_malicious_origin_headers(
            app,
            "/v1/gis/collections/service-site.map-reader/items?bbox=100,13,101,14&limit=1000&f=json",
            Some(map_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let requests = records.list_requests.lock().expect("recorded requests");
        assert_eq!(requests.len(), 1);
        assert_eq!(
            requests[0].geojson_next_link_prefix.as_deref(),
            Some(
                "https://registry.example.test/v1/gis/collections/service-site.map-reader/items?cursor="
            )
        );
    }

    #[tokio::test]
    async fn polygon_gis_items_reach_the_bounded_spatial_read_plan() {
        let records = Arc::new(RecordingReadService::default());
        let app = test_app_with_records(
            Some("https://registry.example.test"),
            Arc::clone(&records) as Arc<dyn RecordReadService>,
        );
        let response = request_with_malicious_origin_headers(
            app,
            "/v1/gis/collections/service-area.area-map-reader/items?bbox=100,13,101,14&limit=50",
            Some(area_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::OK);
        let requests = records.list_requests.lock().expect("recorded requests");
        assert_eq!(requests.len(), 1);
        let read = match &requests[0].kind {
            RecordReadKind::List { plan } => plan,
            _ => panic!("GIS items must remain a list read"),
        };
        assert_eq!(
            read.spatial
                .as_ref()
                .map(|spatial| spatial.bbox.geometry_field.as_str()),
            Some("boundary")
        );
        assert_eq!(
            read.cursor_binding.representation,
            CursorRepresentation::GeoJson
        );
    }

    #[test]
    fn compiled_gis_collection_id_omits_get_only_and_no_bbox_profiles() {
        let registry = compile_fixture();
        let ids = registry
            .queries()
            .operations
            .iter()
            .filter_map(CompiledQueryOperation::gis_collection_id)
            .collect::<BTreeSet<_>>();
        assert!(ids.contains("service-site.map-reader"));
        assert!(!ids.contains("service-site.get-only"));
        assert!(!ids.contains("service-site.no-bbox"));
    }

    #[test]
    fn qgis_limit_is_clamped_to_compiled_page_maximum() {
        let registry = compile_fixture();
        let operation = registry
            .queries()
            .operations
            .iter()
            .find(|operation| {
                operation.gis_collection_id().as_deref() == Some("service-site.map-reader")
            })
            .expect("GIS operation exists");
        let authorized = AuthorizedGisCollection {
            collection: GisCollection {
                id: "service-site.map-reader".to_owned(),
                title: "service-site.map-reader".to_owned(),
                entity_id: "service-site".to_owned(),
                profile_id: "map-reader".to_owned(),
                geometry_field: "location".to_owned(),
                geometry_kind: GisGeometryKind::Point,
                geometry_maximum_positions: None,
                max_page_size: operation.max_page_size,
                fields: vec![],
            },
            route: registry
                .routes()
                .routes
                .iter()
                .find(|route| route.id == operation.route_id)
                .expect("route exists"),
            surface: test_surface(&registry, operation),
        };
        let options = query_options(
            &authorized,
            GisItemsQuery {
                bbox: None,
                limit: Some(1000),
                cursor: None,
            },
        )
        .expect("limit is parsed");
        let strict_query::ParsedReadQueryMode::Query(query) = options.parsed.mode else {
            panic!("first page query expected");
        };
        assert_eq!(query.top, Some(u32::from(operation.max_page_size)));
    }

    #[test]
    fn query_options_locates_gis_parameters_and_hides_internal_profile_selector() {
        let registry = compile_fixture();
        let operation = registry
            .queries()
            .operations
            .iter()
            .find(|operation| {
                operation.gis_collection_id().as_deref() == Some("service-site.map-reader")
            })
            .expect("GIS operation exists");
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.id == operation.route_id)
            .expect("route exists");
        let mut authorized = AuthorizedGisCollection {
            collection: GisCollection {
                id: "service-site.map-reader".to_owned(),
                title: "service-site.map-reader".to_owned(),
                entity_id: "service-site".to_owned(),
                profile_id: "map-reader".to_owned(),
                geometry_field: "location".to_owned(),
                geometry_kind: GisGeometryKind::Point,
                geometry_maximum_positions: None,
                max_page_size: operation.max_page_size,
                fields: vec![],
            },
            route,
            surface: test_surface(&registry, operation),
        };
        assert_eq!(
            query_options(
                &authorized,
                GisItemsQuery {
                    bbox: Some("bad-bbox".to_owned()),
                    limit: None,
                    cursor: None,
                },
            )
            .err(),
            Some(QueryParseError::InvalidAt("bbox"))
        );
        assert_eq!(
            query_options(
                &authorized,
                GisItemsQuery {
                    bbox: None,
                    limit: None,
                    cursor: Some(String::new()),
                },
            )
            .err(),
            Some(QueryParseError::InvalidAt("cursor"))
        );
        authorized.collection.profile_id = "bad profile!".to_owned();
        assert_eq!(
            query_options(&authorized, GisItemsQuery::default()).err(),
            Some(QueryParseError::InvalidAt("query"))
        );
    }

    #[tokio::test]
    async fn gis_items_read_query_bbox_span_refusal_locates_bbox() {
        let response = request_with_malicious_origin_headers(
            test_app(Some("https://registry.example.test")),
            "/v1/gis/collections/service-site.map-reader/items?bbox=100,13,105,14",
            Some(map_reader_claims()),
        )
        .await;
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        let body = response_json(response).await;
        assert_eq!(body["code"], "query.invalid");
        assert_eq!(body["fieldPath"], "bbox");
    }

    #[tokio::test]
    async fn gis_read_query_refusal_restricts_locations_to_gis_parameters() {
        for (label, error, expected_code, expected_field_path) in [
            (
                "bbox",
                ReadQueryError::InvalidAt("bbox"),
                "query.invalid",
                Some("bbox"),
            ),
            (
                "limit",
                ReadQueryError::InvalidAt("limit"),
                "query.invalid",
                Some("limit"),
            ),
            (
                "cursor",
                ReadQueryError::InvalidAt("cursor"),
                "query.invalid",
                Some("cursor"),
            ),
            (
                "unlocated",
                ReadQueryError::Invalid,
                "query.invalid",
                Some("query"),
            ),
            (
                "non-gis select",
                ReadQueryError::InvalidAt("$select"),
                "query.invalid",
                Some("query"),
            ),
            (
                "non-gis accessProfile",
                ReadQueryError::InvalidAt("accessProfile"),
                "query.invalid",
                Some("query"),
            ),
            (
                "forged cursor",
                ReadQueryError::CursorInvalid,
                "query.cursor-invalid",
                None,
            ),
            (
                "required filter",
                ReadQueryError::FilterRequired(vec![]),
                "query.filter-required",
                None,
            ),
        ] {
            let response = gis_read_query_refusal(error);
            assert_eq!(response.status(), StatusCode::BAD_REQUEST, "{label}");
            let body = response_json(response).await;
            assert_eq!(body["code"], expected_code, "{label}");
            assert_eq!(
                body.get("fieldPath").and_then(Value::as_str),
                expected_field_path,
                "{label}"
            );
        }
    }

    #[derive(Default)]
    struct RecordingReadService {
        list_requests: Mutex<Vec<RecordReadRequest>>,
    }

    impl RecordReadService for RecordingReadService {
        fn get(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }

        fn list(
            &self,
            request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<HeldReadResponse, ReadServiceError>> {
            self.list_requests
                .lock()
                .expect("recorded requests")
                .push(request);
            Box::pin(async {
                HeldReadResponse::from_geojson(&json!({
                    "type": "FeatureCollection",
                    "features": [],
                    "numberReturned": 0,
                    "links": [],
                }))
            })
        }

        fn lookup(
            &self,
            _request: RecordReadRequest,
        ) -> ServiceFuture<'_, Result<Option<HeldReadResponse>, ReadServiceError>> {
            Box::pin(async { Ok(None) })
        }
    }

    struct Ready;

    impl ReadinessProbe for Ready {
        fn is_ready(&self) -> ServiceFuture<'_, bool> {
            Box::pin(async { true })
        }
    }

    fn test_app(origin: Option<&str>) -> Router {
        test_app_with_records(origin, Arc::new(RecordingReadService::default()))
    }

    fn test_app_with_records(origin: Option<&str>, records: Arc<dyn RecordReadService>) -> Router {
        let registry = Arc::new(compile_fixture());
        let identity = ReadRuntimeIdentity {
            package_revision: "test-package".to_owned(),
            schema_fingerprint: "test-schema".to_owned(),
        };
        let cursors = Arc::new(
            CursorCodec::new(Zeroizing::new(vec![0x51; 32]), Duration::from_secs(60))
                .expect("cursor codec"),
        );
        let readiness = Arc::new(Ready) as Arc<dyn ReadinessProbe>;
        let mut service = HttpService::new(registry, identity, records, readiness, cursors);
        if let Some(origin) = origin {
            service =
                service.with_public_origin(PublicOrigin::parse(origin).expect("public origin"));
        }
        super::super::route_set(Arc::new(service))
    }

    fn map_reader_claims() -> VerifiedRequestClaims {
        VerifiedRequestClaims::authenticated(
            "principal",
            "qgis-client",
            BTreeSet::from(["registry:sites:read".to_owned()]),
            None,
            BTreeMap::new(),
        )
        .expect("claims")
    }

    fn area_reader_claims() -> VerifiedRequestClaims {
        map_claims(["registry:areas:read"])
    }

    fn all_map_reader_claims() -> VerifiedRequestClaims {
        map_claims(["registry:areas:read", "registry:sites:read"])
    }

    fn map_claims(scopes: impl IntoIterator<Item = &'static str>) -> VerifiedRequestClaims {
        VerifiedRequestClaims::authenticated(
            "principal",
            "qgis-client",
            scopes.into_iter().map(str::to_owned).collect(),
            None,
            BTreeMap::new(),
        )
        .expect("claims")
    }

    fn geometry_kinds(variants: &[Value]) -> BTreeSet<&str> {
        variants
            .iter()
            .filter_map(|variant| variant["properties"]["type"]["enum"][0].as_str())
            .collect()
    }

    async fn request_with_malicious_origin_headers(
        app: Router,
        uri: &str,
        claims: Option<VerifiedRequestClaims>,
    ) -> Response {
        let mut request = Request::builder()
            .method(Method::GET)
            .uri(uri)
            .header(header::HOST, "evil.example")
            .header("forwarded", "for=192.0.2.10;host=evil.example;proto=https")
            .header("x-forwarded-host", "evil.example")
            .header("x-forwarded-proto", "https")
            .body(Body::empty())
            .expect("request");
        request
            .extensions_mut()
            .insert(RequestCorrelation::breg_created());
        if let Some(claims) = claims {
            request.extensions_mut().insert(claims);
        }
        app.oneshot(request).await.expect("response")
    }

    async fn response_body_string(response: Response) -> String {
        let bytes = to_bytes(response.into_body(), 1024 * 1024)
            .await
            .expect("response body");
        String::from_utf8(bytes.to_vec()).expect("utf8 body")
    }

    fn test_surface<'a>(
        registry: &'a crate::model::CompiledRegistry,
        operation: &CompiledQueryOperation,
    ) -> AuthorizedSurface<'a> {
        let entity = registry
            .entities()
            .get(&operation.entity_id)
            .expect("entity exists");
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.id == operation.route_id)
            .expect("route exists");
        AuthorizedSurface {
            route,
            entity,
            response_entity: entity,
            context: super::super::AuthorizedRequestContext::new(
                Some("principal".to_owned()),
                None,
                operation.profile_id.clone(),
                vec![],
            ),
            readable_fields: entity.access_profiles[&operation.profile_id]
                .readable_fields
                .clone()
                .into(),
            read_path: None,
            admitted_profiles: vec![operation.profile_id.clone()],
        }
    }

    fn compile_fixture() -> crate::model::CompiledRegistry {
        let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: gis-test, version: "1", defaultLanguage: en, canonicalBaseIri: https://gis-test.example.test}
datasets: {"test-dataset": {}}
recordTypes:
  service-site:
    primaryDataset: test-dataset
    route: service-sites
    mutationMode: create-only
    geojson: {geometryField: location}
    fields:
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: label, type: string, maximumLength: 80, classification: public}
      - {id: location, type: crs84-point, precision: 6, classification: public}
  service-area:
    primaryDataset: test-dataset
    route: service-areas
    mutationMode: create-only
    geojson: {geometryField: boundary}
    fields:
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: boundary, type: crs84-polygon, precision: 6, maximumPositions: 1000, classification: public}
accessProfiles:
  map-reader:
    default: true
    principalClaim: principal
    requiredScopes: [registry:sites:read]
    permissions:
      records:
        - recordType: service-site
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, label, location]
          spatialQueries:
            bbox:
              maximumLongitudeSpanDegrees: 2
              maximumLatitudeSpanDegrees: 2
  get-only:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: service-site
          rowBoundaries: unrestricted
          operations: [get]
          readableFields: [code, label, location]
  no-bbox:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - recordType: service-site
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, label, location]
  area-map-reader:
    principalClaim: principal
    requiredScopes: [registry:areas:read]
    permissions:
      records:
        - recordType: service-area
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, boundary]
          spatialQueries:
            bbox:
              maximumLongitudeSpanDegrees: 2
              maximumLatitudeSpanDegrees: 2
"#;
        let project = parse_project_yaml(source.as_bytes()).expect("fixture parses");
        compile_project(&project, &[], CompileProfile::Authoring)
            .unwrap_or_else(|failure| panic!("fixture compiles: {:?}", failure.diagnostics()))
    }

    #[test]
    fn structured_field_types_report_their_declared_schema_root() {
        assert_eq!(
            field_type_name(&FieldTypeSource::Structured {
                max_bytes: 512,
                schema: json!({"type": "object", "additionalProperties": false}),
            }),
            "object"
        );
        assert_eq!(
            field_type_name(&FieldTypeSource::Structured {
                max_bytes: 512,
                schema: json!({"type": "array", "items": {"type": "string"}}),
            }),
            "array"
        );
    }
}
