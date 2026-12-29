// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_canonical_json::canonicalize_json;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

use crate::contract::{
    ConstraintSource, EventTrigger, FieldTypeSource, HookSource, MutationMode, Operation,
    ProvenanceFieldSource,
};
use crate::diagnostics::Diagnostic;
use crate::generated_ddl::DdlInventory;
use crate::manifest_adapter::project_manifest_artifacts;
use crate::model::{
    action_offered_to_profile, action_targets_entity, record_target_input, ActionRouteKind,
    CompiledAccessInventory, CompiledAction, CompiledActionExecution, CompiledActionInput,
    CompiledActionInventory, CompiledActionRoute, CompiledEntity, CompiledEventDeliveryInventory,
    CompiledManifestProjection, CompiledMetadataInventory, CompiledModuleIdentity,
    CompiledPlanEffect, CompiledPlanMutation, CompiledPlanValue, CompiledQueryInventory,
    CompiledQueryKind, CompiledQueryOperation, CompiledQueryTemporalBinding,
    CompiledQueryTemporalSemantics, CompiledQueryTemporalValueKind, CompiledRecipients,
    CompiledRevisionKind, CompiledRoute, CompiledRouteInventory, CompiledStatisticalDataset,
    DisclosureWithhold, HttpMethod,
};
use crate::physical_names::{hex_prefix, PhysicalNameInventory};
use crate::record_profile::{link_header_value, CONTEXT_IDENTIFIER, PROFILE_IDENTIFIER};

#[path = "project_sdk.rs"]
mod project_sdk;
#[path = "proposal_artifacts.rs"]
mod proposal_artifacts;
pub(crate) use proposal_artifacts::append_proposal_openapi;

pub const REGISTRY_METADATA_ARTIFACT_PATH: &str = "generated/metadata/registry.json";
const OPENAPI_ARTIFACT_PATH: &str = "generated/openapi.json";
pub const ACTION_CONTRACTS_API_VERSION: &str =
    "id.registrystack.org/formats/breg/action-contracts/v1";
pub const ACTION_CONTRACTS_KIND: &str = "BRegActionContracts";

pub(crate) struct EventDataSchemaBinding {
    pub schema: Value,
    pub fingerprint: String,
    pub data_schema: String,
    pub artifact_path: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct GeneratedArtifact {
    pub path: String,
    pub media_type: String,
    pub sha256: String,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct GeneratedArtifacts {
    artifacts: BTreeMap<String, GeneratedArtifact>,
}

impl GeneratedArtifacts {
    pub fn entries(&self) -> &BTreeMap<String, GeneratedArtifact> {
        &self.artifacts
    }

    pub fn get(&self, path: &str) -> Option<&GeneratedArtifact> {
        self.artifacts.get(path)
    }

    pub fn canonical_inventory_bytes(&self) -> Result<Vec<u8>, Diagnostic> {
        let value = serde_json::to_value(self).map_err(|_| canonicalization_error())?;
        canonicalize_json(&value).map_err(|_| canonicalization_error())
    }

    /// The register revision, which covers every generated file.
    pub(crate) fn revision(&self) -> Result<String, Diagnostic> {
        let digest = Sha256::digest(self.canonical_inventory_bytes()?);
        Ok(format!("sha256:{}", hex_prefix(&digest, digest.len())))
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct EffectiveModel<'a> {
    pub registry_id: &'a str,
    pub version: &'a str,
    pub default_language: &'a str,
    #[serde(skip_serializing_if = "crate::model::display_is_empty")]
    pub display: &'a crate::contract::DisplaySource,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub timezone: Option<&'a str>,
    #[serde(skip_serializing_if = "<[crate::contract::ReviewAuthoritySource]>::is_empty")]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Vec<crate::contract::presentation::CompiledDisplay<crate::contract::ReviewAuthoritySource>>"
        )
    )]
    pub review_authorities: &'a [crate::contract::ReviewAuthoritySource],
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Vec<crate::contract::presentation::CompiledDisplay<crate::contract::DatasetSource>>"
        )
    )]
    pub datasets: &'a [crate::contract::DatasetSource],
    pub access_profiles: &'a [crate::model::CompiledAccessProfileDisplay],
    #[serde(skip_serializing_if = "Option::is_none")]
    pub manifest_projection: Option<&'a CompiledManifestProjection>,
    pub module_order: &'a [String],
    pub module_closure: &'a [CompiledModuleIdentity],
    #[serde(rename = "recordTypes")]
    pub entities: &'a BTreeMap<String, CompiledEntity>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub statistical_datasets: &'a BTreeMap<String, CompiledStatisticalDataset>,
    #[serde(skip_serializing_if = "crate::external_views::CompiledExternalViews::is_empty")]
    pub external_views: &'a crate::external_views::CompiledExternalViews,
    pub physical_names: &'a PhysicalNameInventory,
    #[serde(skip_serializing_if = "CompiledActionInventory::is_empty")]
    pub action_inventory: &'a CompiledActionInventory,
    pub metadata_inventory: &'a CompiledMetadataInventory,
    pub query_inventory: &'a CompiledQueryInventory,
    pub event_delivery_inventory: &'a CompiledEventDeliveryInventory,
    #[serde(skip_serializing_if = "CompiledRecipients::is_empty")]
    pub recipients: &'a CompiledRecipients,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn generate_artifacts(
    registry_id: &str,
    version: &str,
    default_language: &str,
    display: &crate::contract::DisplaySource,
    timezone: Option<&str>,
    review_authorities: &[crate::contract::ReviewAuthoritySource],
    datasets: &[crate::contract::DatasetSource],
    access_profiles: &[crate::model::CompiledAccessProfileDisplay],
    manifest_projection: Option<&CompiledManifestProjection>,
    module_order: &[String],
    module_closure: &[CompiledModuleIdentity],
    entities: &BTreeMap<String, CompiledEntity>,
    statistical_datasets: &BTreeMap<String, CompiledStatisticalDataset>,
    external_views: &crate::external_views::CompiledExternalViews,
    physical_names: &PhysicalNameInventory,
    actions: &CompiledActionInventory,
    routes: &CompiledRouteInventory,
    access: &CompiledAccessInventory,
    metadata: &CompiledMetadataInventory,
    query: &CompiledQueryInventory,
    event_deliveries: &CompiledEventDeliveryInventory,
    recipients: &CompiledRecipients,
    ddl: &DdlInventory,
) -> Result<GeneratedArtifacts, Diagnostic> {
    let mut artifacts = BTreeMap::new();
    let effective_model = EffectiveModel {
        registry_id,
        version,
        default_language,
        display,
        timezone,
        review_authorities,
        datasets,
        access_profiles,
        manifest_projection,
        module_order,
        module_closure,
        entities,
        statistical_datasets,
        external_views,
        physical_names,
        action_inventory: actions,
        metadata_inventory: metadata,
        query_inventory: query,
        event_delivery_inventory: event_deliveries,
        recipients,
    };
    insert_json_value(
        &mut artifacts,
        "compiled/effective-model.json",
        &sanitized_effective_model(&effective_model)?,
    )?;
    insert_json(&mut artifacts, "compiled/modules.json", &module_closure)?;
    if !statistical_datasets.is_empty() {
        insert_json(
            &mut artifacts,
            "compiled/statistical-datasets.json",
            statistical_datasets,
        )?;
    }
    if !actions.is_empty() {
        insert_json(&mut artifacts, "compiled/actions.json", actions)?;
        insert_json_value(
            &mut artifacts,
            "generated/action-contracts.json",
            &action_contracts(actions, entities),
        )?;
        insert_json_value(
            &mut artifacts,
            "generated/action-contracts.schema.json",
            &action_contracts_schema(),
        )?;
    }
    if !external_views.is_empty() {
        insert_json(
            &mut artifacts,
            "compiled/external-views.json",
            external_views,
        )?;
    }
    insert_json(&mut artifacts, "compiled/routes.json", routes)?;
    insert_json(&mut artifacts, "compiled/access.json", access)?;
    insert_json(&mut artifacts, "compiled/metadata-inventory.json", metadata)?;
    insert_json(&mut artifacts, "compiled/query-inventory.json", query)?;
    insert_json(
        &mut artifacts,
        "compiled/event-deliveries.json",
        event_deliveries,
    )?;
    insert_json_value(
        &mut artifacts,
        REGISTRY_METADATA_ARTIFACT_PATH,
        &registry_metadata_artifact(metadata, actions, entities, statistical_datasets),
    )?;
    insert_bytes(
        &mut artifacts,
        "generated/postgres/schema.sql",
        "application/sql",
        ddl.script().into_bytes(),
    );

    let mut schemas = BTreeMap::new();
    for entity in entities.values() {
        let schema = entity_schema(entity);
        let path = format!("generated/schemas/{}.schema.json", entity.id);
        insert_json_value(&mut artifacts, &path, &schema)?;
        schemas.insert(entity.id.clone(), schema);
    }
    for delivery in &event_deliveries.deliveries {
        let record_type = match &delivery.owner {
            crate::model::CompiledEventOwner::RecordType { record_type, .. } => record_type,
            crate::model::CompiledEventOwner::ProposalAction { .. } => {
                insert_json_value(
                    &mut artifacts,
                    crate::proposal_hooks::PROPOSAL_EVENT_SCHEMA_PATH,
                    &crate::proposal_hooks::proposal_event_schema(),
                )?;
                continue;
            }
            crate::model::CompiledEventOwner::StatisticalDataset { .. } => {
                insert_json_value(
                    &mut artifacts,
                    crate::release_hooks::RELEASE_EVENT_SCHEMA_PATH,
                    &crate::release_hooks::release_event_schema(),
                )?;
                continue;
            }
        };
        let entity = entities
            .get(record_type)
            .expect("compiled event delivery refers to a compiled entity");
        let event = entity
            .hooks
            .get(&delivery.event_id)
            .expect("compiled event delivery refers to a compiled event");
        let binding = event_data_schema_binding(registry_id, entity, event)?;
        debug_assert_eq!(delivery.data_schema, binding.data_schema);
        debug_assert_eq!(delivery.data_schema_fingerprint, binding.fingerprint);
        debug_assert_eq!(delivery.data_schema_artifact_path, binding.artifact_path);
        insert_json_value(&mut artifacts, &binding.artifact_path, &binding.schema)?;
    }
    for action in actions.public_actions() {
        insert_json_value(
            &mut artifacts,
            &format!(
                "generated/action-schemas/{}.invoke.input.schema.json",
                action.id
            ),
            &openapi_action_input_schema(action),
        )?;
        insert_json_value(
            &mut artifacts,
            &format!(
                "generated/action-schemas/{}.invoke.response.schema.json",
                action.id
            ),
            &openapi_action_response_schema(action, entities, None),
        )?;
        if action.condition_route.is_some() {
            insert_json_value(
                &mut artifacts,
                &format!(
                    "generated/action-schemas/{}.target-conditions.input.schema.json",
                    action.id
                ),
                &openapi_action_condition_request_schema(action),
            )?;
            insert_json_value(
                &mut artifacts,
                &format!(
                    "generated/action-schemas/{}.target-conditions.response.schema.json",
                    action.id
                ),
                &openapi_action_condition_response_schema(action),
            )?;
        }
        if action_has_availability(action) {
            insert_json_value(
                &mut artifacts,
                &format!(
                    "generated/action-schemas/{}.availability.input.schema.json",
                    action.id
                ),
                &openapi_action_availability_request_schema(action),
            )?;
            insert_json_value(
                &mut artifacts,
                &format!(
                    "generated/action-schemas/{}.availability.response.schema.json",
                    action.id
                ),
                &openapi_action_availability_response_schema(action),
            )?;
        }
    }
    let openapi = openapi_document(OpenApiDocumentInput {
        registry_id,
        version,
        entities,
        routes,
        actions,
        query,
        schemas: &schemas,
        statistical_datasets,
        external_views,
    })?;
    insert_json_value(&mut artifacts, OPENAPI_ARTIFACT_PATH, &openapi)?;
    if let Some(projection) = manifest_projection {
        let projected = project_manifest_artifacts(registry_id, projection, entities)?;
        insert_bytes(
            &mut artifacts,
            "generated/manifest/registry-manifest.json",
            "application/json",
            projected.manifest,
        );
        insert_bytes(
            &mut artifacts,
            "generated/manifest/dcat.jsonld",
            "application/ld+json",
            projected.dcat,
        );
    }
    let mut review_contexts = BTreeMap::new();
    for action in actions.public_actions() {
        if let Some(context) = crate::compiler::review_context::compile_schema_from_parts(
            registry_id,
            entities,
            action,
        )? {
            let path = format!("generated/review-context-schemas/{}.schema.json", action.id);
            review_contexts.insert(action.id.clone(),json!({"id":context.id,"revision":context.revision,"digest":context.digest,"path":path}));
            insert_bytes(
                &mut artifacts,
                &path,
                "application/schema+json",
                context.bytes,
            );
        }
    }
    if !review_contexts.is_empty() {
        insert_json(
            &mut artifacts,
            "generated/review-context-schemas/index.json",
            &review_contexts,
        )?;
    }
    project_sdk::generate(&mut artifacts, registry_id, entities, actions)?;
    Ok(GeneratedArtifacts { artifacts })
}

/// Compiled function assets already exclude executable bytes and local paths.
pub(crate) fn sanitized_effective_model(model: &EffectiveModel<'_>) -> Result<Value, Diagnostic> {
    use crate::contract::presentation::{retain_compiled_display, LegacyDisplay};

    let mut value = serde_json::to_value(model).map_err(|_| canonicalization_error())?;
    // Keep released compiled and HTTP revision bytes independent of where an
    // author writes presentation. The captured source uses the authored shape.
    for collection in ["datasets", "reviewAuthorities"] {
        if let Some(items) = value.get_mut(collection).and_then(Value::as_array_mut) {
            for item in items {
                retain_compiled_display(item, LegacyDisplay::Title);
            }
        }
    }
    Ok(value)
}

pub(crate) fn event_data_schema_binding(
    registry_id: &str,
    entity: &CompiledEntity,
    event: &HookSource,
) -> Result<EventDataSchemaBinding, Diagnostic> {
    let mut value_properties = Map::new();
    for field_id in &event.projection {
        let field = entity
            .fields
            .get(field_id)
            .expect("validated event projection refers to a compiled field");
        let schema = field_schema(&field.field_type);
        let mut schema = if field.required {
            schema
        } else {
            json!({"anyOf": [schema, {"type": "null"}]})
        };
        if field.generate.is_some() {
            schema
                .as_object_mut()
                .expect("field schemas are objects")
                .insert("readOnly".to_owned(), Value::Bool(true));
        }
        value_properties.insert(field_id.clone(), schema);
    }
    let trigger = match event.trigger {
        EventTrigger::Created => "created",
        EventTrigger::Patched => "patched",
        EventTrigger::Tombstoned => "tombstoned",
        EventTrigger::Read => "read",
    };
    let mut properties = Map::new();
    properties.insert("recordType".to_owned(), json!({"const": entity.id}));
    properties.insert(
        "recordId".to_owned(),
        json!({"type": "string", "format": "uuid"}),
    );
    properties.insert(
        "revision".to_owned(),
        json!({"type": "integer", "format": "int64", "minimum": 1}),
    );
    properties.insert("trigger".to_owned(), json!({"const": trigger}));
    properties.insert("packageRevision".to_owned(), json!({"type": "string"}));
    properties.insert(
        "values".to_owned(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": value_properties,
            "required": event.projection,
        }),
    );
    let mut required = vec![
        "recordType",
        "recordId",
        "revision",
        "trigger",
        "packageRevision",
        "values",
    ];
    if event.trigger == EventTrigger::Read {
        // A read alert names who read and why, and carries no record values.
        properties.insert(
            "access".to_owned(),
            json!({
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "accessProfile": {"type": "string"},
                    "operationId": {"type": "string"},
                    "requester": {"type": "string"},
                    "purpose": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    "accessReason": {"anyOf": [{"type": "string"}, {"type": "null"}]},
                    "accessLogEventId": {"type": "string", "format": "uuid"},
                },
                "required": [
                    "accessProfile", "operationId", "requester", "purpose",
                    "accessReason", "accessLogEventId"
                ],
            }),
        );
        required.push("access");
    }
    let schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    });
    let bytes = canonicalize_json(&schema).map_err(|_| canonicalization_error())?;
    let digest = Sha256::digest(&bytes);
    let fingerprint = format!("sha256:{}", hex_prefix(&digest, digest.len()));
    let data_schema = format!(
        "urn:breg:event-schema:{registry_id}:{}:{}:{fingerprint}",
        entity.id, event.id
    );
    let artifact_path = format!(
        "generated/event-schemas/{}.{}.schema.json",
        entity.id, event.id
    );
    Ok(EventDataSchemaBinding {
        schema,
        fingerprint,
        data_schema,
        artifact_path,
    })
}

fn entity_schema(entity: &CompiledEntity) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    let mut server_checked = BTreeSet::new();
    for field in &entity.stored_fields {
        let mut field_schema =
            stored_field_value_schema(field, entity.fields[&field.logical.id].generate.is_some());
        apply_portable_pattern(
            &mut field_schema,
            entity.fields[&field.logical.id].pattern.as_deref(),
            crate::predicate::field_rule_id(&field.logical.id, "pattern"),
            &mut server_checked,
        );
        properties.insert(field.logical.api_name.clone(), field_schema);
        if field.required {
            required.push(Value::String(field.logical.api_name.clone()));
        }
    }
    for field in entity.derived_fields.values() {
        let mut schema = field_value_schema(&field.logical.field_type, true);
        schema
            .as_object_mut()
            .expect("field schemas are objects")
            .insert("readOnly".to_owned(), Value::Bool(true));
        properties.insert(field.logical.api_name.clone(), schema);
    }

    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:record-type:{}", entity.id),
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
        "x-registry-mutationMode": match entity.mutation_mode {
            MutationMode::Mutable => "mutable",
            MutationMode::CreateOnly => "create-only",
        }
    });
    let object = schema.as_object_mut().expect("entity schema is an object");
    if entity.change_control.is_some() {
        object.insert(
            "x-registry-mutationPolicy".to_owned(),
            render_mutation_policy(entity),
        );
    }
    if let Some(temporal) = temporal_marker(entity) {
        object.insert("x-registry-temporal".to_owned(), temporal);
    }
    apply_entity_field_rules_schema(&mut schema, entity, None);
    schema
}

/// The validity interval of a record type that has one, its route, and the
/// scopes its non-overlap constraints cover, in API names. A caller reading the
/// record in force on a date needs all three: the interval kind says whether a
/// date can select a record, the route names the record type the check applies
/// to, and a scope that is a subset of the caller's subject says the register
/// allows at most one match.
fn temporal_marker(entity: &CompiledEntity) -> Option<Value> {
    let binding = crate::compiler::temporal_binding(entity, entity.temporal.as_ref()?)?;
    let scopes = entity
        .constraints
        .values()
        .filter_map(|constraint| match constraint {
            ConstraintSource::TemporalNonOverlap { scope_fields, .. } => {
                Some(api_field_names(entity, scope_fields))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let mut marker = rendered_temporal(entity, &binding);
    marker["route"] = json!(entity.route);
    marker["nonOverlapScopeProperties"] = json!(scopes);
    Some(marker)
}

/// The validity interval as query profiles and record-type schemas both render
/// it, so the two cannot describe the interval differently. `endProperty` is
/// the field that closes the interval; `semantics` says whether it holds the
/// exclusive end or the inclusive last day.
fn rendered_temporal(entity: &CompiledEntity, temporal: &CompiledQueryTemporalBinding) -> Value {
    json!({
        "startProperty": entity.api_field_name(&temporal.start_field).unwrap_or(temporal.start_field.as_str()),
        "endProperty": entity.api_field_name(&temporal.end_field).unwrap_or(temporal.end_field.as_str()),
        "valueKind": match temporal.value_kind {
            CompiledQueryTemporalValueKind::Date => "date",
            CompiledQueryTemporalValueKind::Timestamp => "timestamp",
        },
        "semantics": match temporal.semantics {
            CompiledQueryTemporalSemantics::StartInclusiveEndExclusive => "start-inclusive-end-exclusive",
            CompiledQueryTemporalSemantics::StartInclusiveLastDayInclusive => "start-inclusive-last-day-inclusive",
        },
    })
}

pub(crate) fn openapi_input_schema_id(entity_id: &str, operation: Operation) -> String {
    format!("{entity_id}-{}-input", operation_name(operation))
}

pub(crate) fn openapi_entity_input_schema(
    entity: &CompiledEntity,
    writable_fields: Option<&BTreeSet<String>>,
) -> Value {
    let mut properties = Map::new();
    let mut required = Vec::new();
    let mut included_fields = BTreeSet::new();
    let mut server_checked = BTreeSet::new();
    for field in &entity.stored_fields {
        if entity.fields[&field.logical.id].generate.is_some() {
            continue;
        }
        if writable_fields.is_some_and(|fields| !fields.contains(&field.logical.id)) {
            continue;
        }
        included_fields.insert(field.logical.id.clone());
        let mut field_schema = field_value_schema(&field.logical.field_type, !field.required);
        apply_portable_pattern(
            &mut field_schema,
            entity.fields[&field.logical.id].pattern.as_deref(),
            crate::predicate::field_rule_id(&field.logical.id, "pattern"),
            &mut server_checked,
        );
        properties.insert(field.logical.api_name.clone(), field_schema);
        if field.required {
            required.push(Value::String(field.logical.api_name.clone()));
        }
    }
    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:record-type:{}:input", entity.id),
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
        "x-registry-mutationMode": match entity.mutation_mode {
            MutationMode::Mutable => "mutable",
            MutationMode::CreateOnly => "create-only",
        }
    });
    apply_entity_field_rules_schema(&mut schema, entity, Some(&included_fields));
    schema
}

fn apply_portable_pattern(
    schema: &mut Value,
    pattern: Option<&str>,
    rule_id: String,
    server_checked: &mut BTreeSet<String>,
) {
    let Some(pattern) = pattern else {
        return;
    };
    if crate::predicate::is_portable_regex_pattern(pattern) {
        let target = if let Some(first) = schema
            .get_mut("anyOf")
            .and_then(Value::as_array_mut)
            .and_then(|items| items.first_mut())
        {
            first
        } else {
            schema
        };
        if let Some(object) = target.as_object_mut() {
            object.insert("pattern".to_owned(), Value::String(pattern.to_owned()));
        }
    } else {
        server_checked.insert(rule_id);
    }
}

/// Map a predicate's connectives to JSON Schema. `test` maps one test, so a
/// Record, an Action input and a Proposal submission share these semantics and
/// differ only in where a subject sits.
fn predicate_to_json_schema(
    expr: &registry_platform_predicate::PredicateExpr,
    test: &impl Fn(&registry_platform_predicate::FieldTest) -> Option<Value>,
) -> Option<Value> {
    use registry_platform_predicate::PredicateExpr;

    match expr {
        PredicateExpr::AllOf(items) => {
            let mut mapped = Vec::with_capacity(items.len());
            for item in items {
                mapped.push(predicate_to_json_schema(item, test)?);
            }
            Some(json!({ "allOf": mapped }))
        }
        PredicateExpr::AnyOf(items) => {
            let mut mapped = Vec::with_capacity(items.len());
            for item in items {
                mapped.push(predicate_to_json_schema(item, test)?);
            }
            Some(json!({ "anyOf": mapped }))
        }
        PredicateExpr::Not(inner) => {
            let mapped = predicate_to_json_schema(inner, test)?;
            Some(json!({ "not": mapped }))
        }
        PredicateExpr::Test(field_test) => test(field_test),
    }
}

/// One test over a member of the object the schema applies to.
fn field_test_to_json_schema(
    test: &registry_platform_predicate::FieldTest,
    subject_types: &BTreeMap<String, registry_platform_predicate::NeutralType>,
    api_names: &BTreeMap<String, String>,
) -> Option<Value> {
    use registry_platform_predicate::{FieldOperator, NeutralType, Operand, ScalarValue};
    const JS_SAFE_INT_MAX: u64 = 9_007_199_254_740_991;

    let api_name = api_names.get(&test.subject)?;
    let ty = *subject_types.get(&test.subject)?;
    match &test.operator {
        FieldOperator::IsNull(true) => Some(json!({
            "anyOf": [
                { "not": { "required": [api_name] } },
                { "properties": { (api_name.clone()): { "type": "null" } } }
            ]
        })),
        FieldOperator::IsNull(false) => Some(json!({
            "required": [api_name],
            "properties": { (api_name.clone()): { "not": { "type": "null" } } }
        })),
        FieldOperator::Equals(Operand::Literal(scalar)) => Some(json!({
            "required": [api_name],
            "properties": { (api_name.clone()): { "const": scalar.to_json() } }
        })),
        FieldOperator::In(values) => Some(json!({
            "required": [api_name],
            "properties": {
                (api_name.clone()): {
                    "enum": values.iter().map(ScalarValue::to_json).collect::<Vec<_>>()
                }
            }
        })),
        FieldOperator::AtLeast(Operand::Literal(ScalarValue::Integer(n)))
            if ty == NeutralType::Int64 && n.unsigned_abs() <= JS_SAFE_INT_MAX =>
        {
            Some(json!({
                "required": [api_name],
                "properties": { (api_name.clone()): { "type": "integer", "minimum": n } }
            }))
        }
        FieldOperator::AtMost(Operand::Literal(ScalarValue::Integer(n)))
            if ty == NeutralType::Int64 && n.unsigned_abs() <= JS_SAFE_INT_MAX =>
        {
            Some(json!({
                "required": [api_name],
                "properties": { (api_name.clone()): { "type": "integer", "maximum": n } }
            }))
        }
        FieldOperator::LessThan(Operand::Literal(ScalarValue::Integer(n)))
            if ty == NeutralType::Int64 && n.unsigned_abs() <= JS_SAFE_INT_MAX =>
        {
            Some(json!({
                "required": [api_name],
                "properties": { (api_name.clone()): { "type": "integer", "exclusiveMaximum": n } }
            }))
        }
        FieldOperator::GreaterThan(Operand::Literal(ScalarValue::Integer(n)))
            if ty == NeutralType::Int64 && n.unsigned_abs() <= JS_SAFE_INT_MAX =>
        {
            Some(json!({
                "required": [api_name],
                "properties": { (api_name.clone()): { "type": "integer", "exclusiveMinimum": n } }
            }))
        }
        _ => None,
    }
}

/// The condition of one rule, or `None` when a JSON Schema evaluator cannot
/// reproduce it and only the server checks it.
fn portable_condition(
    expr: &registry_platform_predicate::PredicateExpr,
    subject_types: &BTreeMap<String, registry_platform_predicate::NeutralType>,
    test: &impl Fn(&registry_platform_predicate::FieldTest) -> Option<Value>,
) -> Option<Value> {
    let checked = registry_platform_predicate::CheckedPredicate {
        expr: expr.clone(),
        subject_types: subject_types.clone(),
        referenced_subjects: expr.subjects(),
        referenced_inputs: expr.inputs(),
        uses_today: expr.uses_today(),
    };
    if checked.has_non_portable_schema_check() {
        return None;
    }
    predicate_to_json_schema(expr, test)
}

#[allow(clippy::too_many_arguments)]
fn push_field_rule_schema(
    gov_id: &str,
    gov_api_name: &str,
    kind: &str,
    expr: &registry_platform_predicate::PredicateExpr,
    subject_types: &BTreeMap<String, registry_platform_predicate::NeutralType>,
    api_names: &BTreeMap<String, String>,
    emit_if_then: bool,
    all_of: &mut Vec<Value>,
    server_checked: &mut BTreeSet<String>,
) {
    let rule_id = crate::predicate::field_rule_id(gov_id, kind);
    let cond = emit_if_then
        .then(|| {
            portable_condition(expr, subject_types, &|test| {
                field_test_to_json_schema(test, subject_types, api_names)
            })
        })
        .flatten();
    let Some(cond) = cond else {
        server_checked.insert(rule_id);
        return;
    };
    if kind == "required-when" {
        all_of.push(json!({
            "if": cond,
            "then": {
                "required": [gov_api_name],
                "properties": { (gov_api_name.to_owned()): { "not": { "type": "null" } } }
            }
        }));
    } else {
        all_of.push(json!({
            "if": { "not": cond },
            "then": {
                "anyOf": [
                    { "not": { "required": [gov_api_name] } },
                    { "properties": { (gov_api_name.to_owned()): { "type": "null" } } }
                ]
            }
        }));
    }
}

pub(crate) fn apply_entity_field_rules_schema(
    schema: &mut Value,
    entity: &CompiledEntity,
    visible_fields: Option<&BTreeSet<String>>,
) {
    let mut subject_types = BTreeMap::new();
    let mut api_names = BTreeMap::new();
    for field in &entity.stored_fields {
        subject_types.insert(
            field.logical.id.clone(),
            crate::predicate::breg_neutral_type(&field.logical.field_type),
        );
        api_names.insert(field.logical.id.clone(), field.logical.api_name.clone());
    }
    let mut all_of = Vec::new();
    let mut server_checked = BTreeSet::new();
    for field in &entity.stored_fields {
        let id = &field.logical.id;
        if visible_fields.is_some_and(|set| !set.contains(id)) {
            continue;
        }
        let Some(compiled_field) = entity.fields.get(id) else {
            continue;
        };
        if let Some(pattern) = compiled_field.pattern.as_deref() {
            if !crate::predicate::is_portable_regex_pattern(pattern) {
                server_checked.insert(crate::predicate::field_rule_id(id, "pattern"));
            }
        }
        for (kind, expr) in [
            ("required-when", compiled_field.required_when.as_ref()),
            ("allowed-when", compiled_field.allowed_when.as_ref()),
        ] {
            let Some(expr) = expr else {
                continue;
            };
            if visible_fields
                .is_some_and(|set| !expr.subjects().iter().all(|subject| set.contains(subject)))
            {
                continue;
            }
            push_field_rule_schema(
                id,
                &field.logical.api_name,
                kind,
                expr,
                &subject_types,
                &api_names,
                true,
                &mut all_of,
                &mut server_checked,
            );
        }
    }
    let Some(object) = schema.as_object_mut() else {
        return;
    };
    if !all_of.is_empty() {
        object.insert("allOf".to_owned(), Value::Array(all_of));
    }
    if !server_checked.is_empty() {
        object.insert(
            "x-registry-serverChecked".to_owned(),
            json!(server_checked.into_iter().collect::<Vec<_>>()),
        );
    }
}

/// The input schema of a record type for its author. A caller's schema leaves a
/// rule out when it reads a field the caller cannot write. The author's report
/// names it as checked by the server only, so no rule is missing in silence.
fn inspected_entity_input_schema(entity: &CompiledEntity) -> Value {
    let mut schema = openapi_entity_input_schema(entity, None);
    let generated = |id: &String| {
        entity
            .fields
            .get(id)
            .is_some_and(|field| field.generate.is_some())
    };
    let mut server_checked = schema["x-registry-serverChecked"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(Value::as_str)
        .map(str::to_owned)
        .collect::<BTreeSet<_>>();
    for (id, field) in entity.fields.iter().filter(|(id, _)| !generated(id)) {
        for (kind, rule) in [
            ("required-when", field.required_when.as_ref()),
            ("allowed-when", field.allowed_when.as_ref()),
        ] {
            if rule.is_some_and(|rule| rule.subjects().iter().any(&generated)) {
                server_checked.insert(crate::predicate::field_rule_id(id, kind));
            }
        }
    }
    if !server_checked.is_empty() {
        schema["x-registry-serverChecked"] = json!(server_checked);
    }
    schema
}

fn stored_field_value_schema(field: &crate::model::CompiledStoredField, generated: bool) -> Value {
    let mut schema = field_value_schema(&field.logical.field_type, !field.required);
    if generated {
        schema
            .as_object_mut()
            .expect("field schemas are objects")
            .insert("readOnly".to_owned(), Value::Bool(true));
    }
    schema
}

fn application_reason_schema() -> Value {
    json!({
        "type": "string",
        "maxLength": crate::proposal_workflow::MAX_APPLICATION_REASON_CHARS,
        "pattern": "^[^\\u0000]*$",
        "description": "Optional application explanation, preserved unchanged. At most 4096 Unicode characters; NUL is refused."
    })
}

pub(crate) fn render_mutation_policy(entity: &CompiledEntity) -> Value {
    let mut policy = Map::new();
    if let Some(control) = &entity.change_control {
        for operation in &control.required_for {
            policy.insert(
                operation_name(*operation).to_owned(),
                json!("proposal-required"),
            );
        }
    }
    Value::Object(policy)
}

/// Author inspection of a normalized Action definition. Program bytes are never
/// included; caller metadata separately selects only its permitted fields.
pub fn inspect_action(action: &CompiledAction) -> Value {
    let plan = match &action.handler {
        Some(plan) => json!({"type": "scripted", "actionPlan": inspect_scripted_plan(plan)}),
        None => json!({"type": "fixed", "effects": action.effects,
            "order": action.effects.iter().map(|effect| &effect.id).collect::<Vec<_>>()}),
    };
    let guards = action
        .requires
        .iter()
        .map(|guard| {
            let mut value = serde_json::to_value(guard).expect("compiled guard serializes");
            value
                .as_object_mut()
                .expect("guard is an object")
                .retain(|key, value| {
                    // A present equals:null is an authored comparison, not a placeholder.
                    key == "equals" || !(value.is_null() || key == "field" && value == "")
                });
            value
        })
        .collect::<Vec<_>>();
    let mut inspection = json!({
        "id": action.id, "apiName": action.api_name,
        "revision": action.definition_revision, "display": action.display,
        "migrationReviewRevision": crate::immediate_actions::migration_review_revision(action),
        "execution": action.execution,
        "inputs": action.inputs.iter().map(|input| {
            let mut value = action_input_metadata(input, action.handler.is_some());
            // Only the authenticated submission and approval may provide these
            // values. Expose that distinction in the local owner explanation.
            if action.approval.as_ref().is_some_and(|guard| {
                guard.request == input.id || guard.result == input.id
                    || guard.submission == input.id || guard.context_files.contains(&input.id)
                    || guard.result_files.contains(&input.id)
            }) {
                value["approvalEvidence"] = json!(true);
            }
            flatten_inspected_display(&mut value);
            inspect_rules(&mut value, &[
                ("requiredWhen", &input.required_when),
                ("allowedWhen", &input.allowed_when),
                ("derivedRequiredWhen", &input.derived_required_when),
                ("derivedAllowedWhen", &input.derived_allowed_when),
            ]);
            value
        }).collect::<Vec<_>>(),
        "plan": plan,
        "permissions": action.permissions,
        "commitGuards": guards,
        "dependencies": {"evidence": action.evidence},
        "bounds": {"maximumTargets": action.maximum_targets,
            "maximumFieldMutations": action.maximum_field_mutations,
            "maximumSnapshotBytes": action.maximum_snapshot_bytes},
    });
    flatten_inspected_display(&mut inspection);
    if let Some(presentation) = &action.grouping {
        inspection["presentation"] = json!(presentation);
    }
    if let Some(proposal) = inspection.pointer_mut("/execution/proposal") {
        if let Some(hooks) = proposal.get_mut("hooks").and_then(Value::as_array_mut) {
            for hook in hooks {
                flatten_inspected_display(hook);
            }
        }
        if let Some(forms) = proposal
            .get_mut("additionalForms")
            .and_then(Value::as_object_mut)
        {
            for form in forms.values_mut() {
                if let Some(inputs) = form.get_mut("inputs").and_then(Value::as_array_mut) {
                    for input in inputs {
                        flatten_inspected_display(input);
                    }
                }
            }
        }
    }
    if let CompiledActionExecution::Proposal { proposal } = &action.execution {
        if !proposal.additional_forms.is_empty() {
            let contracts: Map<_, _> = proposal
                .additional_forms
                .iter()
                .map(|(id, form)| {
                    (
                        id.clone(),
                        additional_form_contract(&action.id, id, &form.inputs),
                    )
                })
                .collect();
            inspection["additionalFormContracts"] = Value::Object(contracts);
        }
    }
    inspection
}

pub(crate) fn flatten_inspected_display(value: &mut Value) {
    if let Some(element) = value.as_object_mut() {
        if let Some(Value::Object(display)) = element.remove("display") {
            element.extend(display);
        }
    }
}

pub(crate) fn inspected_presentation(value: &impl Serialize) -> Value {
    let mut value = serde_json::to_value(value).expect("inspected presentation serializes");
    flatten_inspected_display(&mut value);
    value
}

pub(crate) fn serialize_inspected_presentations<S: serde::Serializer, T: Serialize>(
    values: &[T],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    values
        .iter()
        .map(inspected_presentation)
        .collect::<Vec<_>>()
        .serialize(serializer)
}

/// Author inspection of the external declarations retains their source text layout.
pub fn inspect_external_views(views: &crate::external_views::CompiledExternalViews) -> Value {
    let mut inspection = serde_json::to_value(views).expect("external views serialize");
    for record in inspection["recordTypes"]
        .as_object_mut()
        .expect("external Record types are keyed")
        .values_mut()
    {
        flatten_inspected_display(record);
    }
    inspection
}

fn inspect_statistical_dataset(dataset: &CompiledStatisticalDataset) -> Value {
    let mut value = inspected_presentation(dataset);
    let object = value
        .as_object_mut()
        .expect("compiled dataset is an object");
    object.remove("measureDisplay");
    if let Some(measures) = object.get_mut("measures").and_then(Value::as_array_mut) {
        for measure in measures {
            let Some(display) = measure["id"]
                .as_str()
                .and_then(|id| dataset.measure_display.get(id))
            else {
                continue;
            };
            let Value::Object(display) =
                serde_json::to_value(display).expect("measure text serializes")
            else {
                unreachable!("measure text is an object");
            };
            measure
                .as_object_mut()
                .expect("compiled measure is an object")
                .extend(display);
        }
    }
    if let Some(profiles) = object
        .get_mut("accessProfiles")
        .and_then(Value::as_object_mut)
    {
        for profile in profiles.values_mut() {
            flatten_inspected_display(profile);
        }
    }
    value
}

pub(crate) fn additional_form_contract(
    action_id: &str,
    form_id: &str,
    inputs: &[CompiledActionInput],
) -> Value {
    let mut inputs: Vec<_> = inputs.iter().collect();
    inputs.sort_by(|left, right| left.api_name.cmp(&right.api_name));
    let mut schema = action_input_properties_schema(inputs.iter().copied(), &[], false, false);
    schema["minProperties"] = json!(1);
    let fields = inputs
        .iter()
        .map(|input| {
            json!({
                "id": input.id,
                "apiName": input.api_name,
                "fieldType": input.field_type,
                "classification": input.classification,
            })
        })
        .collect::<Vec<_>>();
    let contract = json!({"actionId":action_id,"formId":form_id,"fields":fields,"schema":schema});
    let canonical = canonicalize_json(&contract).expect("compiled additional form canonicalizes");
    let digest = registry_review_protocol::ContentDigest::for_bytes(&canonical);
    json!({"digest":digest,"schema":schema})
}

fn inspect_scripted_plan(plan: &crate::model::CompiledPlanFunction) -> Value {
    let mut value = serde_json::to_value(plan).expect("compiled scripted plan serializes");
    value["source"] = json!(plan.script_path);
    value
}

fn compact_event_condition(value: &mut Value) {
    if let Some(condition) = value.get_mut("when").and_then(Value::as_object_mut) {
        condition.retain(|_, value| match value {
            Value::Array(values) => !values.is_empty(),
            Value::Object(values) => !values.is_empty(),
            _ => true,
        });
    }
}

/// Author inspection of an Action with its served schema, and with the Record
/// rules and whole-number ranges its commit checks and that schema leaves out.
/// Only the author's reports state them: a caller's document stays silent,
/// since the caller may not read the field.
pub fn inspect_registered_action(
    registry: &crate::model::CompiledRegistry,
    action: &CompiledAction,
) -> Value {
    let mut inspection = inspect_action(action);
    // The served schema carries the rules a form follows. A Proposal's draft
    // input is partial, so its complete submission is the one to follow.
    match action_submission_schema(action, registry.entities()) {
        Some(schema) => inspection["submissionSchema"] = schema,
        None => inspection["inputSchema"] = openapi_action_input_schema(action),
    }
    let rules = crate::record_rule_coverage::uncarried_rules(action, registry.entities());
    if !rules.is_empty() {
        inspection["uncarriedRules"] = json!(rules);
    }
    let ranges = crate::record_rule_coverage::stored_ranges(action, registry.entities());
    for input in inspection["inputs"]
        .as_array_mut()
        .expect("inspected inputs are a list")
    {
        if let Some(range) = input["id"].as_str().and_then(|id| ranges.get(id)) {
            input["storedRange"] = json!(range);
        }
    }
    inspection
}

pub(crate) fn inspect_actions(registry: &crate::model::CompiledRegistry) -> Vec<Value> {
    registry
        .actions()
        .actions
        .iter()
        .map(|action| inspect_registered_action(registry, action))
        .collect()
}

/// Inspect deliveries with the lifecycle selection owned by their definitions.
/// Delivery inventories alone do not carry Proposal transitions or hook phases.
pub fn inspect_events(registry: &crate::model::CompiledRegistry) -> Value {
    let deliveries = registry
        .event_deliveries()
        .deliveries
        .iter()
        .map(|delivery| {
            let mut value = serde_json::to_value(delivery).expect("compiled delivery serializes");
            value["handlerType"] = json!(delivery.handler_kind().as_str());
            match &delivery.owner {
                crate::model::CompiledEventOwner::RecordType { record_type, .. } => {
                    let hook = &registry.entities()[record_type].hooks[&delivery.event_id];
                    value["phase"] = json!(hook.phase);
                }
                crate::model::CompiledEventOwner::ProposalAction { action } => {
                    let action = registry
                        .actions()
                        .actions
                        .iter()
                        .find(|candidate| candidate.id == *action)
                        .expect("compiled Proposal delivery owns an Action");
                    let crate::model::CompiledActionExecution::Proposal { proposal } =
                        &action.execution
                    else {
                        unreachable!("compiled Proposal delivery owns a Proposal Action")
                    };
                    let hook = proposal
                        .hooks
                        .iter()
                        .find(|hook| hook.id == delivery.event_id)
                        .expect("compiled Proposal delivery owns a hook");
                    value["transitions"] = json!(crate::proposal_hooks::matching_transitions(
                        &hook.transitions
                    )
                    .collect::<Vec<_>>());
                    value["phase"] = json!(crate::contract::HookPhase::After);
                    let schema = crate::proposal_hooks::proposal_event_schema();
                    value["envelopeFields"] = json!(schema["properties"]
                        .as_object()
                        .expect("Proposal event schema defines its envelope properties")
                        .keys()
                        .collect::<Vec<_>>());
                    value["includesRecordValues"] = json!(false);
                }
                crate::model::CompiledEventOwner::StatisticalDataset { dataset } => {
                    let hook = registry.statistical_datasets()[dataset]
                        .hooks
                        .iter()
                        .find(|hook| hook.id == delivery.event_id)
                        .expect("compiled release delivery owns a hook");
                    value["transitions"] = json!(crate::release_hooks::matching_transitions(
                        &hook.transitions
                    )
                    .collect::<Vec<_>>());
                    value["phase"] = json!(crate::contract::HookPhase::After);
                    let schema = crate::release_hooks::release_event_schema();
                    value["envelopeFields"] = json!(schema["properties"]
                        .as_object()
                        .expect("release event schema defines its envelope properties")
                        .keys()
                        .collect::<Vec<_>>());
                    value["includesRecordValues"] = json!(false);
                }
            }
            compact_event_condition(&mut value);
            value
        })
        .collect::<Vec<_>>();
    json!({"deliveries": deliveries})
}

/// Add the authored and derived predicates an inspected input or field has.
fn inspect_rules(
    value: &mut Value,
    rules: &[(&str, &Option<registry_platform_predicate::PredicateExpr>)],
) {
    for (key, expr) in rules {
        if let Some(expr) = expr {
            value[*key] = json!(expr);
        }
    }
}

/// Author inspection uses exactly the normalized definitions used by execution.
pub fn inspect_registry(registry: &crate::model::CompiledRegistry) -> Value {
    let record_types = registry
        .entities()
        .values()
        .map(|record_type| {
            let hooks = record_type
                .hooks
                .iter()
                .map(|(id, hook)| {
                    let mut value = inspected_presentation(hook);
                    compact_event_condition(&mut value);
                    (id, value)
                })
                .collect::<BTreeMap<_, _>>();
            let mut inspection = json!({
                "id": record_type.id, "apiName": record_type.api_name,
                "revision": record_type.definition_revision, "display": record_type.display,
                "eventRecord": record_type.event_record,
                "sourceModule": record_type.source_module,
                "moduleOrigins": record_type.module_origins,
                "primaryDataset": record_type.primary_dataset, "route": record_type.route,
                "mutationMode": record_type.mutation_mode,
                "mutationPolicy": render_mutation_policy(record_type),
                "classification": record_type.classification,
                "canonicalId": {"id": record_type.canonical_id.id,
                    "apiName": record_type.canonical_id.api_name,
                    "classification": record_type.canonical_id.classification,
                    "fieldType": record_type.canonical_id.field_type,
                    "schema": field_value_schema(&record_type.canonical_id.field_type, false)},
                "tombstone": record_type.tombstone, "batch": record_type.batch,
                "temporal": record_type.temporal, "geojson": record_type.geojson,
                "accessLog": record_type.access_log,
                "constraints": record_type.constraints, "indexes": record_type.indexes,
                "lookups": record_type.selector_profiles,
                "readPaths": record_type.read_paths, "hooks": hooks,
                "relationships": record_type.relationships,
                "derivedRelations": record_type.derived_relations.values().map(|relation| json!({
                    "id": relation.id, "source": relation.sql_path,
                    "sha256": relation.sql_sha256, "keyField": relation.key_field,
                    "execution": relation.execution, "fields": relation.fields,
                    "sourceRecordTypes": relation.source_entities,
                    "usesEvaluationDate": relation.uses_evaluation_date,
                })).collect::<Vec<_>>(),
                "inputSchema": inspected_entity_input_schema(record_type),
                "fields": record_type.stored_fields.iter().map(|field| { let mut value = json!({
                    "id": field.logical.id, "apiName": field.logical.api_name,
                    "display": record_type.fields[&field.logical.id].display,
                    "fieldType": field.logical.field_type,
                    "schema": stored_field_value_schema(field, record_type.fields[&field.logical.id].generate.is_some()),
                    "classification": field.logical.classification,
                    "encrypted": field.logical.encryption.is_some(),
                    "required": field.required, "validTimeRole": field.valid_time_role,
                });
                let authored = &record_type.fields[&field.logical.id];
                inspect_rules(&mut value, &[
                    ("requiredWhen", &authored.required_when),
                    ("allowedWhen", &authored.allowed_when),
                ]);
                value }).chain(record_type.derived_fields.values().map(|field| json!({
                    "id": field.logical.id, "apiName": field.logical.api_name,
                    "display": field.display,
                    "fieldType": field.logical.field_type,
                    "schema": field_value_schema(&field.logical.field_type, true),
                    "classification": field.logical.classification,
                    "encrypted": false,
                    "required": false, "derivation": field.derivation_id,
                }))).map(|mut field| {
                    flatten_inspected_display(&mut field);
                    field
                }).collect::<Vec<_>>()
            });
            flatten_inspected_display(&mut inspection);
            if let Some(presentation) = &record_type.grouping {
                inspection["presentation"] = json!(presentation);
            }
            if !record_type.disclosure_conditions.is_empty() {
                inspection["disclosureConditions"] = json!(record_type.disclosure_conditions);
            }
            inspection
        })
        .collect::<Vec<_>>();
    let mut inspection = json!({"registryId": registry.registry_id(), "revision": registry.revision(),
        "display": registry.display(), "reviewAuthorities": registry.review_authorities(),
        "datasets": registry.datasets(),
        "accessProfiles": registry.access_profile_displays().iter().map(inspected_presentation).collect::<Vec<_>>(),
        "recordTypes": record_types,
        "statisticalDatasets": registry.statistical_datasets().values().map(inspect_statistical_dataset).collect::<Vec<_>>(),
        "actions": inspect_actions(registry)});
    flatten_inspected_display(&mut inspection);
    inspection
}

pub(crate) fn openapi_action_input_schema_id(action_id: &str) -> String {
    format!("action-{action_id}-invoke-input")
}

pub(crate) fn openapi_action_condition_request_schema_id(action_id: &str) -> String {
    format!("action-{action_id}-target-conditions-input")
}

pub(crate) fn openapi_action_condition_response_schema_id(action_id: &str) -> String {
    format!("action-{action_id}-target-conditions-response")
}

pub(crate) fn openapi_action_availability_request_schema_id(action_id: &str) -> String {
    format!("action-{action_id}-availability-input")
}

pub(crate) fn openapi_action_availability_response_schema_id(action_id: &str) -> String {
    format!("action-{action_id}-availability-response")
}

pub(crate) fn openapi_action_response_schema_id(action_id: &str) -> String {
    format!("action-{action_id}-invoke-response")
}

pub(crate) fn openapi_action_input_schema(action: &CompiledAction) -> Value {
    let condition_inputs = action_condition_inputs(action);
    let mut input_schema = action_input_properties_schema(
        action.inputs.iter(),
        &condition_inputs,
        action.handler.is_some(),
        !action.execution.is_proposal(),
    );
    if action.execution.is_proposal() {
        input_schema["required"] = json!([]);
    }
    let mut properties = Map::from_iter([("input".to_owned(), input_schema)]);
    if !action.execution.is_proposal() {
        properties.insert(
            "preconditions".to_owned(),
            action_preconditions_schema(condition_inputs.iter().copied()),
        );
    }
    let mut required = vec![Value::String("input".to_owned())];
    if !condition_inputs.is_empty() {
        required.push(Value::String("preconditions".to_owned()));
    }
    if !action.execution.is_proposal() && !action.attachments.is_empty() {
        properties.insert("attachments".to_owned(), action_attachments_schema(action));
        required.push(Value::String("attachments".to_owned()));
    }
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:invoke-input", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties,
        "x-registry-action": action.id,
        "x-registry-requiredConditionKeys": condition_inputs
            .iter()
            .map(|input| input.api_name.as_str())
            .collect::<Vec<_>>(),
    })
}

/// What Submit requires of a complete Proposal submission: its inputs and the
/// document type of each file, with every input and slot rule a client can
/// evaluate faithfully as `if`/`then`, and an `anyOf` over the optional inputs
/// of an effect that needs one of them to write anything. The draft input
/// schema stays partial. `None` for an immediate Action, which has an invoke
/// schema.
pub fn action_submission_schema(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> Option<Value> {
    use crate::predicate::site::submission_subject_types;

    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return None;
    };
    let slots = &proposal.attachments;
    let mut input =
        action_input_properties_schema(action.inputs.iter(), &[], action.handler.is_some(), true);
    for effect in &action.effects {
        let needed = entities
            .get(&effect.target.entity_id)
            .and_then(|entity| crate::plan::inputs_an_effect_needs_one_of(action, entity, effect));
        if let Some(needed) = needed {
            let one_of_them = needed
                .iter()
                .map(|input| json!({"required":[input.api_name]}))
                .collect::<Vec<_>>();
            let rules = input
                .as_object_mut()
                .expect("input schema is an object")
                .entry("allOf")
                .or_insert_with(|| json!([]));
            rules
                .as_array_mut()
                .expect("allOf is an array")
                .push(json!({"anyOf":one_of_them}));
        }
    }
    let files = slots
        .values()
        .map(|slot| {
            let mut file = json!({"type":"object","additionalProperties":false});
            if !slot.document_types.is_empty() {
                file["required"] = json!(["documentType"]);
                file["properties"] = json!({"documentType":{"type":"string",
                    "enum":slot.document_types.iter().map(|item| &item.id).collect::<Vec<_>>()}});
            }
            (slot.id.clone(), file)
        })
        .collect::<Map<_, _>>();
    let always_required = slots
        .values()
        .filter(|slot| slot.required)
        .map(|slot| &slot.id)
        .collect::<Vec<_>>();

    let subject_types = submission_subject_types(action, slots);
    let api_names = action
        .inputs
        .iter()
        .map(|input| (input.id.clone(), input.api_name.clone()))
        .collect::<BTreeMap<_, _>>();
    let test = |test: &registry_platform_predicate::FieldTest| {
        if slots.contains_key(&test.subject) {
            slot_test_to_json_schema(test)
                .map(|attachments| json!({"properties":{"attachments":attachments}}))
        } else {
            field_test_to_json_schema(test, &subject_types, &api_names)
                .map(|input| json!({"properties":{"input":input}}))
        }
    };
    let mut all_of = Vec::new();
    let mut server_checked = BTreeSet::new();
    for slot in slots.values() {
        for (kind, expr) in slot.rules() {
            let Some(condition) = portable_condition(expr, &subject_types, &test) else {
                server_checked.insert(crate::predicate::field_rule_id(&slot.id, kind));
                continue;
            };
            let present = json!({"required":[slot.id]});
            all_of.push(if kind == "required-when" {
                json!({"if":condition,"then":{"properties":{"attachments":present}}})
            } else {
                json!({"if":{"not":condition},
                    "then":{"properties":{"attachments":{"not":present}}}})
            });
        }
    }
    let mut schema = json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:submission", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": ["input", "attachments"],
        "properties": {
            "input": input,
            "attachments": {
                "type": "object",
                "additionalProperties": false,
                "required": always_required,
                "properties": files,
            },
        },
    });
    if !all_of.is_empty() {
        schema["allOf"] = json!(all_of);
    }
    if !server_checked.is_empty() {
        schema["x-registry-serverChecked"] = json!(server_checked);
    }
    Some(schema)
}

/// One test over the submission's `attachments` object. An empty slot has no
/// member, and a file without a document type is an empty object.
fn slot_test_to_json_schema(test: &registry_platform_predicate::FieldTest) -> Option<Value> {
    use registry_platform_predicate::{FieldOperator, Operand, ScalarValue};

    let slot = &test.subject;
    let stated = |value: Value| {
        json!({"required":[slot],"properties":{(slot.clone()):{
            "required":["documentType"],"properties":{"documentType":value}}}})
    };
    match &test.operator {
        FieldOperator::IsNull(true) => Some(json!({"not":{"required":[slot]}})),
        FieldOperator::IsNull(false) => Some(json!({"required":[slot]})),
        FieldOperator::Equals(Operand::Literal(value)) => {
            Some(stated(json!({"const":value.to_json()})))
        }
        FieldOperator::In(values) => Some(stated(json!({
            "enum":values.iter().map(ScalarValue::to_json).collect::<Vec<_>>()
        }))),
        _ => None,
    }
}

/// Add a slot's display text and document types to a served slot description.
pub(crate) fn describe_attachment_slot(
    description: &mut Value,
    slot: &crate::model::CompiledAttachmentSlot,
) {
    if let Some(label) = &slot.label {
        description["label"] = json!(label);
    }
    if let Some(text) = &slot.description {
        description["description"] = json!(text);
    }
    if !slot.document_types.is_empty() {
        description["documentTypes"] = json!(slot.document_types);
    }
}

/// The JSON Schema members `describe_attachment_slot` may add.
fn attachment_slot_description_properties() -> Map<String, Value> {
    let text = json!({"type":"string","minLength":1});
    Map::from_iter([
        ("label".to_owned(), text.clone()),
        ("description".to_owned(), text.clone()),
        (
            "documentTypes".to_owned(),
            json!({"type":"array","minItems":1,
                "maxItems":crate::contract::MAX_ATTACHMENT_DOCUMENT_TYPES,
                "items":{"type":"object","additionalProperties":false,"required":["id","label"],
                    "properties":{"id":text,"label":text}}}),
        ),
    ])
}

/// The `attachments` member of an immediate Action request: exactly one file
/// for each declared attachment, in standard base64 with its media type and
/// lowercase SHA-256 digest. The server refuses a size, media type or digest
/// outside the slot's declaration with the slot's own problem code.
fn action_attachments_schema(action: &CompiledAction) -> Value {
    let properties = action
        .attachments
        .iter()
        .map(|(name, attachment)| {
            let encoded = u64::from(attachment.maximum_bytes).div_ceil(3) * 4;
            (
                name.clone(),
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["contentType", "sha256", "content"],
                    "properties": {
                        "contentType": {"type": "string", "enum": attachment.content_types},
                        "sha256": {"type": "string", "pattern": "^[0-9a-f]{64}$"},
                        "content": {
                            "type": "string",
                            "contentEncoding": "base64",
                            "minLength": 4,
                            "maxLength": encoded,
                            "pattern": "^[A-Za-z0-9+/]*={0,2}$",
                        },
                    },
                    "x-registry-recordType": attachment.entity_id,
                    "x-registry-attachmentSlot": attachment.slot_id,
                    "x-registry-maximumBytes": attachment.maximum_bytes,
                }),
            )
        })
        .collect::<Map<_, _>>();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": action.attachments.keys().collect::<Vec<_>>(),
        "properties": properties,
    })
}

pub(crate) fn openapi_action_condition_request_schema(action: &CompiledAction) -> Value {
    let condition_inputs = action_condition_inputs(action);
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:target-conditions-input", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": ["input"],
        "properties": {
            "input": action_condition_input_properties_schema(condition_inputs.iter().copied()),
        },
        "x-registry-action": action.id,
        "x-registry-requiredConditionKeys": condition_inputs
            .iter()
            .map(|input| input.api_name.as_str())
            .collect::<Vec<_>>(),
    })
}

pub(crate) fn openapi_action_condition_response_schema(action: &CompiledAction) -> Value {
    let condition_inputs = action_condition_inputs(action);
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:target-conditions-response", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": ["preconditions"],
        "properties": {
            "preconditions": action_preconditions_schema(condition_inputs.iter().copied()),
        },
        "x-registry-action": action.id,
    })
}

pub(crate) fn action_has_availability(action: &CompiledAction) -> bool {
    !action.execution.is_proposal()
        && action
            .inputs
            .iter()
            .any(|input| matches!(&input.field_type, FieldTypeSource::Reference { .. }))
}

pub(crate) fn openapi_action_availability_request_schema(action: &CompiledAction) -> Value {
    let condition_inputs = action_condition_inputs(action);
    let reference_inputs = action
        .inputs
        .iter()
        .filter(|input| matches!(&input.field_type, FieldTypeSource::Reference { .. }))
        .collect::<Vec<_>>();
    let mut input_schema = action_input_properties_schema(
        action.inputs.iter(),
        &condition_inputs,
        action.handler.is_some(),
        false,
    );
    input_schema["required"] = json!([]);
    let target_input_names = reference_inputs
        .iter()
        .map(|input| Value::String(input.api_name.clone()))
        .collect::<Vec<_>>();
    let target_shapes = reference_inputs
        .iter()
        .map(|input| {
            json!({
                "properties": {
                    "targetInput": {"const": input.api_name},
                    "input": {
                        "required": [input.api_name],
                        "properties": {
                            (input.api_name.clone()): field_schema(&input.field_type),
                        },
                    },
                }
            })
        })
        .collect::<Vec<_>>();
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:availability-input", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": ["targetInput", "input"],
        "properties": {
            "targetInput": {"type": "string", "enum": target_input_names},
            "input": input_schema,
        },
        "oneOf": target_shapes,
        "x-registry-action": action.id,
    })
}

pub(crate) fn openapi_action_availability_response_schema(action: &CompiledAction) -> Value {
    let input_names = action
        .inputs
        .iter()
        .map(|input| Value::String(input.api_name.clone()))
        .collect::<Vec<_>>();
    let observed_revision = json!({"type": "integer", "format": "int64", "minimum": 1});
    let availability_checked = json!({
        "type": "array",
        "uniqueItems": true,
        "items": {
            "type": "string",
            "enum": [
                "authority",
                "guards",
                "input-rules",
                "plan",
                "record-rules",
                "write-boundary"
            ]
        }
    });
    let availability_not_checked = json!({
        "type": "object",
        "propertyNames": {
            "type": "string",
            "enum": [
                "authority",
                "guards",
                "input-rules",
                "plan",
                "record-rules",
                "write-boundary",
                "uniqueness",
                "identifiers",
                "attachments",
                "evidence"
            ]
        },
        "additionalProperties": {
            "type": "string",
            "enum": [
                "dry-run",
                "external-call",
                "earlier-refusal",
                "not-disclosed",
                "input-required"
            ]
        }
    });
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:availability-response", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": ["availability"],
        "properties": {
            "availability": {
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["available", "observedRevision", "checked", "notChecked"],
                        "properties": {
                            "available": {"const": true},
                            "observedRevision": observed_revision,
                            "checked": availability_checked,
                            "notChecked": availability_not_checked,
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["available", "observedRevision", "reason", "checked", "notChecked"],
                        "properties": {
                            "available": {"const": false},
                            "observedRevision": observed_revision,
                            "reason": {"enum": [
                                "guard-not-satisfied",
                                "input-rule-failed",
                                "plan-refused",
                                "record-rule-failed",
                                "outside-boundary"
                            ]},
                            "code": {"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                            "label": {"type":"string","minLength":1,"maxLength":256},
                            "checked": availability_checked,
                            "notChecked": availability_not_checked,
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["available", "observedRevision", "reason", "missingInputs", "checked", "notChecked"],
                        "properties": {
                            "available": {"type": "null"},
                            "observedRevision": observed_revision,
                            "reason": {"const": "input-required"},
                            "missingInputs": {
                                "type": "array",
                                "minItems": 1,
                                "uniqueItems": true,
                                "items": {"type": "string", "enum": input_names},
                            },
                            "checked": availability_checked,
                            "notChecked": availability_not_checked,
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["available", "observedRevision", "reason", "checked", "notChecked"],
                        "properties": {
                            "available": {"type": "null"},
                            "observedRevision": {"type": ["integer", "null"], "format": "int64", "minimum": 1},
                            "reason": {"const": "not-disclosed"},
                            "checked": availability_checked,
                            "notChecked": availability_not_checked,
                        },
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["available", "observedRevision", "reason", "checked", "notChecked"],
                        "properties": {
                            "available": {"type": "null"},
                            "observedRevision": observed_revision,
                            "reason": {"enum": ["external-call", "dry-run"]},
                            "checked": availability_checked,
                            "notChecked": availability_not_checked,
                        },
                    },
                ]
            }
        },
        "x-registry-action": action.id,
    })
}

pub(crate) fn openapi_action_response_schema(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    selected_result_effects: Option<&BTreeSet<String>>,
) -> Value {
    let moves_nodes = entities
        .values()
        .any(|entity| crate::hierarchy::action_changes_parent(action, entity));
    if let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution {
        let mut schema = proposal_schema_for(ProposalSchemaOptions::for_policy(proposal));
        if !proposal.additional_forms.is_empty() {
            append_proposal_forms_schema(&mut schema);
        }
        if proposal.messages.is_some() {
            schema["properties"]["messages"] = proposal_artifacts::proposal_messages_schema(false);
        }
        if moves_nodes {
            schema["properties"]["hierarchyMove"] = hierarchy_move_schema();
        }
        return schema;
    }
    let result_shapes = action_response_result_shapes(action, selected_result_effects);
    let results_schema = match result_shapes.as_slice() {
        [shape] => action_results_schema(action, shape),
        shapes => Value::Object(Map::from_iter([(
            if action.handler.is_some() {
                "anyOf"
            } else {
                "oneOf"
            }
            .to_owned(),
            Value::Array(
                shapes
                    .iter()
                    .map(|shape| action_results_schema(action, shape))
                    .collect(),
            ),
        )])),
    };
    let mut properties = Map::from_iter([
        ("action".to_owned(), json!({"const": action.id})),
        (
            "applicationId".to_owned(),
            json!({"type": "string", "format": "uuid"}),
        ),
        ("results".to_owned(), results_schema),
    ]);
    if action.permissions.iter().any(|permission| {
        permission
            .entity_target_locks()
            .any(|target| !target.membership_boundaries.is_empty())
    }) {
        properties.insert(
            "actingFor".to_owned(),
            json!({"type": "string", "format": "uuid"}),
        );
    }
    if moves_nodes {
        properties.insert("hierarchyMove".to_owned(), hierarchy_move_schema());
    }
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": format!("urn:breg:action:{}:invoke-response", action.id),
        "type": "object",
        "additionalProperties": false,
        "required": ["action", "applicationId", "results"],
        "properties": properties
    })
}

fn action_response_result_shapes(
    action: &CompiledAction,
    selected_result_effects: Option<&BTreeSet<String>>,
) -> Vec<BTreeSet<String>> {
    if let Some(results) = selected_result_effects {
        return vec![known_action_result_effects(action, results)];
    }
    let mut shapes = action
        .permissions
        .iter()
        .map(|grant| known_action_result_effects(action, &grant.results))
        .collect::<BTreeSet<_>>();
    if shapes.is_empty() {
        shapes.insert(known_action_result_effects(action, &action.result_effects));
    }
    shapes.into_iter().collect()
}

fn known_action_result_effects(
    action: &CompiledAction,
    results: &BTreeSet<String>,
) -> BTreeSet<String> {
    action
        .effects
        .iter()
        .filter(|effect| results.contains(&effect.id))
        .map(|effect| effect.id.clone())
        .collect()
}

fn action_results_schema(action: &CompiledAction, effect_ids: &BTreeSet<String>) -> Value {
    let result_properties = action
        .effects
        .iter()
        .filter(|effect| effect_ids.contains(&effect.id))
        .map(|effect| {
            (
                effect.id.clone(),
                json!({
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["recordType", "recordId", "revision"],
                    "properties": {
                        "recordType": {"const": effect.target.entity_id},
                        "recordId": {"type": "string", "format": "uuid"},
                        "revision": {"type": "integer", "format": "int64", "minimum": 1}
                    }
                }),
            )
        })
        .collect::<Map<_, _>>();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": if action.handler.is_some() {
            Vec::<String>::new()
        } else {
            effect_ids.iter().cloned().collect()
        },
        "properties": result_properties,
    })
}

pub(crate) fn openapi_action_operation(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Value {
    let action_profiles = access_profiles.route_profiles(&route.access_profiles);
    let summary = action_acting_for_summary(route, action, entities, action_profiles);
    let acting_for_mode = summary.header_mode(route.kind != ActionRouteKind::Availability, true);
    let mut action_metadata = action_metadata_entry(action, entities, access_profiles);
    if !matches!(access_profiles, OpenApiAccessProfiles::All) && !summary.has_ordinary {
        action_metadata["routes"]["availability"] = Value::Null;
    }
    let mut operation = Map::from_iter([
        ("operationId".to_owned(), json!(route.id)),
        ("x-registry-action".to_owned(), action_metadata),
        (
            "x-registry-operation".to_owned(),
            json!(operation_name(route.operation)),
        ),
        (
            "x-registry-routeKind".to_owned(),
            json!(action_route_kind_name(route.kind)),
        ),
        ("security".to_owned(), bearer_security()),
    ]);
    match access_profiles {
        OpenApiAccessProfiles::All => {
            operation.insert(
                "x-registry-accessProfiles".to_owned(),
                json!(route.access_profiles),
            );
            operation.insert(
                "x-registry-defaultAccessProfile".to_owned(),
                json!(route.default_access_profile),
            );
        }
        OpenApiAccessProfiles::Selected(profile) => {
            operation.insert("x-registry-accessProfile".to_owned(), json!(profile));
        }
        OpenApiAccessProfiles::Admitted(profiles) => {
            operation.insert("x-registry-accessProfiles".to_owned(), json!(profiles));
            let default_profile = route
                .default_access_profile
                .as_deref()
                .filter(|id| profiles.iter().any(|profile| profile == id));
            operation.insert(
                "x-registry-defaultAccessProfile".to_owned(),
                json!(default_profile),
            );
        }
    }
    let mut parameters = vec![
        header_parameter(
            "traceparent",
            false,
            traceparent_schema(),
            "Optional W3C trace context. Responses carry Registry trace context for the request.",
        ),
        access_profile_parameter(),
    ];
    if route.kind == ActionRouteKind::Invoke {
        parameters.push(header_parameter(
            "Idempotency-Key",
            true,
            json!({"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!-~]+$"}),
            "Idempotency key bound to the action route, selected profile, normalized action input, preconditions, and granted result contract.",
        ));
    }
    let capabilities = immediate_action_problem_capabilities(
        route,
        action,
        entities,
        access_profiles,
        acting_for_mode,
    );
    if capabilities.may_require_access_reason {
        parameters.push(header_parameter(
            "Registry-Access-Reason",
            false,
            json!({"type": "string", "minLength": 1, "maxLength": 684, "pattern": "^[A-Za-z0-9_-]+$"}),
            "Access reason as unpadded base64url UTF-8. Supply it when the selected profile requires a reason.",
        ));
    }
    let mut responses = action_operation_responses(route, action, capabilities);
    append_acting_for_headers(&mut parameters, &mut responses, acting_for_mode);
    operation.insert("parameters".to_owned(), Value::Array(parameters));
    let command = json!({"$ref": format!(
        "#/components/schemas/{}",
        match route.kind {
            ActionRouteKind::Availability => {
                openapi_action_availability_request_schema_id(&action.id)
            }
            ActionRouteKind::Invoke => openapi_action_input_schema_id(&action.id),
            ActionRouteKind::TargetConditions => {
                openapi_action_condition_request_schema_id(&action.id)
            }
        }
    )});
    let request = if action.supports_receipt_lookup(route.kind) {
        let mut forms = vec![
            command.clone(),
            json!({
                "type": "object",
                "description": "Read the held receipt under the original key and authority. A missing receipt never invokes the Action.",
                "additionalProperties": false,
                "required": ["lookupReceipt"],
                "properties": {"lookupReceipt": command}

            }),
        ];
        // Settlement is a running engine capability. It cannot change
        // generated project bytes or attest to a future installed engine.
        if !matches!(access_profiles, OpenApiAccessProfiles::All) {
            forms.push(json!({
            "type": "object",
            "description": "Settle the original command under the same caller and key. Recover its receipt or permanently prevent that command, without invoking it.",
            "additionalProperties": false,
            "required": ["settleReceipt"],
            "properties": {"settleReceipt": command}

            }));
            let ok = &mut responses["200"];
            ok["description"] =
                json!("Immediate action receipt or confirmed prevention on settleReceipt");
            let schema = &mut ok["content"]["application/json"]["schema"];
            let receipt = schema.take();
            *schema = json!({"oneOf":[receipt,{"type":"object","additionalProperties":false,
                "properties":{"settlement":{"const":"prevented"}},"required":["settlement"]}]});
        }
        forms.push(json!({
            "type": "object",
            "description": "Observe the same keyed receipt. action.receipt-absent means none was held during this check. An in-flight operation may yet commit.",
            "additionalProperties": false,
            "required": ["observeReceipt"],
            "properties": {"observeReceipt": command}
        }));
        json!({"oneOf":forms})
    } else {
        command
    };
    operation.insert("requestBody".to_owned(), json_request_body(request));
    operation.insert("responses".to_owned(), responses);
    Value::Object(operation)
}

pub(crate) fn public_action_metadata(
    actions: &CompiledActionInventory,
    entities: &BTreeMap<String, CompiledEntity>,
) -> Value {
    json!({
        "actions": actions
            .public_actions()
            .map(|action| public_action_metadata_entry(action, entities, None))
            .collect::<Vec<_>>()
    })
}

/// Portable interaction contracts derived from the same definitions and schemas
/// as the receiving API. They describe policy without exporting its grants.
fn action_contracts(
    actions: &CompiledActionInventory,
    entities: &BTreeMap<String, CompiledEntity>,
) -> Value {
    let entries = actions
        .public_actions()
        .map(|action| {
            let mut contract = json!({
                "id": action.id,
                "revision": action.definition_revision,
                "display": action.display,
                "mode": if action.execution.is_proposal() { "proposal" } else { "immediate" },
                "input": openapi_action_input_schema(action),
                "output": openapi_action_response_schema(action, entities, None),
            });
            if let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution
            {
                contract["review"] =
                    serde_json::to_value(&proposal.review).expect("compiled review serializes");
                contract["application"] = serde_json::to_value(&proposal.application)
                    .expect("compiled application policy serializes");
                // A form generator needs the input API name and, for a
                // Record reference, the declared field ID of the subject.
                if let Some(subject) = &proposal.subject {
                    let subject_input = action
                        .inputs
                        .iter()
                        .find(|input| input.id == subject.input)
                        .expect("a Proposal subject names a compiled Action input");
                    let mut public_subject = json!({"input": subject_input.api_name});
                    if let Some(field) = &subject.field {
                        public_subject["field"] = json!(field);
                    }
                    contract["subject"] = public_subject;
                }
                if let Some(submit_guards) = &proposal.submit_guards {
                    contract["submitGuards"] = json!(submit_guards
                        .identity
                        .iter()
                        .map(|guard| json!({
                            "id": guard.id,
                            "kind": "identity",
                            "label": guard.label,
                        }))
                        .collect::<Vec<_>>());
                }
            }
            let refusals: Vec<_> = action
                .handler
                .iter()
                .flat_map(|handler| handler.refusals.keys())
                .collect();
            // A Proposal invocation creates a draft. Its planner only runs on
            // Submit, so these invocation schemas must not promise that refusal.
            if !action.execution.is_proposal() && !refusals.is_empty() {
                contract["declaredRefusal"] = json!({
                    "type": "object", "additionalProperties": false,
                    "required": ["refusalCode"],
                    "properties": { "refusalCode": { "type": "string", "enum": refusals } }
                });
            }
            contract
        })
        .collect::<Vec<_>>();
    json!({ "apiVersion": ACTION_CONTRACTS_API_VERSION, "kind": ACTION_CONTRACTS_KIND, "actions": entries })
}

/// Closed envelope for the public Action contract projection. Embedded schemas
/// retain their owning API's JSON Schema vocabulary and validation rules.
fn action_contracts_schema() -> Value {
    json!({
        "$schema":"https://json-schema.org/draft/2020-12/schema",
        "$id":"https://id.registrystack.org/schemas/breg/action-contracts/action-contracts.v1.schema.json",
        "title":"BReg Action contracts", "type":"object", "additionalProperties":false,
        "required":["apiVersion","kind","actions"],
        "properties":{
            "apiVersion":{"const":ACTION_CONTRACTS_API_VERSION},
            "kind":{"const":ACTION_CONTRACTS_KIND},
            "actions":{"type":"array","items":{"$ref":"#/$defs/Action"}}
        },
        "$defs":{
            "Schema":{"type":["object","boolean"]},
            "Display":{"type":"object","additionalProperties":false,"properties":{
                "label":{"type":"string"},"description":{"type":"string"},"titleField":{"type":"string"}
            }},
            "PolicySelection":{"type":"object","additionalProperties":false,"required":["id"],
                "dependentRequired":{"version":["digest"],"digest":["version"]},"properties":{
                "id":{"type":"string"},"version":{"type":"string"},"digest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"}
            }},
            "Review":{"oneOf":[
                {"type":"object","additionalProperties":false,"required":["type"],"properties":{"type":{"const":"none"}}},
                {"type":"object","additionalProperties":false,"required":["type","authority","source","policy"],"properties":{
                    "type":{"const":"required"},"authority":{"type":"string"},"source":{"type":"string"},"policy":{"$ref":"#/$defs/PolicySelection"}
                }}
            ]},
            "Application":{"oneOf":[
                {"type":"object","additionalProperties":false,"required":["mode"],"properties":{"mode":{"const":"manual"}}},
                {"type":"object","additionalProperties":false,"required":["mode","maximumAttempts"],"properties":{
                    "mode":{"const":"automatic"},"maximumAttempts":{"type":"integer","minimum":1,"maximum":32}
                }}
            ]},
            "Subject":{"type":"object","additionalProperties":false,"required":["input"],"properties":{
                "input":{"type":"string"},
                "field":{"type":"string","description":"Declared field ID on the Record named by the reference input."}
            }},
            "SubmitGuard":{"type":"object","additionalProperties":false,"required":["id","kind","label"],"properties":{
                "id":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                "kind":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
                "label":{"type":"string"}
            }},
            "Action":{"type":"object","additionalProperties":false,"required":["id","revision","display","mode","input","output"],"dependentSchemas":{
                "submitGuards":{"required":["subject"],"properties":{"subject":{"properties":{"field":false}}}}
            },"properties":{
                "id":{"type":"string"},"revision":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
                "display":{"$ref":"#/$defs/Display"},"mode":{"enum":["immediate","proposal"]},
                "input":{"$ref":"#/$defs/Schema"},"output":{"$ref":"#/$defs/Schema"},
                "declaredRefusal":{"$ref":"#/$defs/Schema"},"review":{"$ref":"#/$defs/Review"},"application":{"$ref":"#/$defs/Application"},
                "subject":{"$ref":"#/$defs/Subject"},"submitGuards":{"type":"array","minItems":1,"maxItems":crate::contract::MAXIMUM_SUBMIT_IDENTITY_GUARDS,"items":{"$ref":"#/$defs/SubmitGuard"}}
            },"allOf":[{"if":{"properties":{"mode":{"const":"proposal"}}},"then":{"required":["review","application"]},"else":{"not":{"anyOf":[{"required":["review"]},{"required":["application"]},{"required":["subject"]},{"required":["submitGuards"]}]}}}]}
        }
    })
}

fn registry_metadata_artifact(
    metadata: &CompiledMetadataInventory,
    actions: &CompiledActionInventory,
    entities: &BTreeMap<String, CompiledEntity>,
    statistical_datasets: &BTreeMap<String, CompiledStatisticalDataset>,
) -> Value {
    let mut value = serde_json::to_value(metadata).expect("compiled metadata serializes");
    let object = value
        .as_object_mut()
        .expect("compiled metadata serializes as object");
    if !actions.is_empty() {
        object.insert(
            "actions".to_owned(),
            public_action_metadata(actions, entities)["actions"].clone(),
        );
    }
    if !statistical_datasets.is_empty() {
        object.insert(
            "statisticalDatasets".to_owned(),
            crate::statistical_artifacts::all_statistical_dataset_metadata(statistical_datasets),
        );
    }
    value
}

pub(crate) fn public_action_metadata_entry(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    selected_profile: Option<&str>,
) -> Value {
    action_metadata_entry(
        action,
        entities,
        match selected_profile {
            Some(profile) => OpenApiAccessProfiles::Selected(profile),
            None => OpenApiAccessProfiles::All,
        },
    )
}

/// Only the digest of the *declaration* travels on the wire. This value
/// contains neither a Record value nor an assertion derived from an owner ID.
#[cfg(feature = "runtime")]
pub(crate) fn owner_binding_digest(
    registry: &crate::model::CompiledRegistry,
    action: &CompiledAction,
    grant: &crate::model::CompiledProposalPermission,
) -> Option<String> {
    let binding = grant.verify_owner.as_ref()?;
    let CompiledActionExecution::Proposal { proposal } = &action.execution else {
        return None;
    };
    let subject = proposal.subject.as_ref()?;
    let input = action.inputs.iter().find(|i| i.id == subject.input)?;
    let crate::contract::FieldTypeSource::Reference { target, .. } = &input.field_type else {
        return None;
    };
    let field = registry
        .entities()
        .get(target)?
        .api_field_name(subject.field.as_ref()?)?;
    Some(binding_digest(
        &json!({"version":1,"issuer":binding.issuer,"principalClaim":binding.principal_claim,
        "input":input.api_name,"recordType":target,"field":field}),
    ))
}

pub(crate) fn binding_digest(document: &Value) -> String {
    let bytes = canonicalize_json(document).expect("only valid bounded metadata");
    let digest = Sha256::digest(&bytes);
    format!("sha256:{}", hex_prefix(&digest, digest.len()))
}

/// A consumer can compare an independently approved declaration without the
/// metadata disclosing hidden fields, a policy identifier or any guard value.
fn immediate_binding(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    selected: &BTreeSet<String>,
) -> Value {
    use crate::model::CompiledPlanTargetBinding::Existing;
    let input = |id: &str| {
        action
            .inputs
            .iter()
            .find(|f| f.id == id)
            .map(|f| f.api_name.as_str())
            .expect("compiled action input")
    };
    let mut targets = BTreeMap::new();
    for effect in &action.effects {
        if let Existing { input: id } = &effect.target.binding {
            if selected.contains(&effect.id) {
                targets.insert(&effect.id, input(id));
            }
        }
    }
    let approval=action.approval.as_ref().map(|guard|{
        let effect=action.effects.iter().find(|effect|matches!(
            &effect.target.binding,Existing{input} if input == &guard.target))
            .expect("compiled approval target");
        let entity=&entities[&effect.target.entity_id];
        let field=|name:&String|entity.api_field_name(name).expect("compiled approval field");
        let mut descriptor=json!({
            "version":1,"authority":guard.authority,"policy":guard.policy,
            "target":input(&guard.target),"request":input(&guard.request),"result":input(&guard.result),"submission":input(&guard.submission),
            "subjectFields":guard.subject_fields.iter().map(field).collect::<BTreeSet<_>>(),
            "contextFields":guard.context_fields.iter().map(field).collect::<BTreeSet<_>>(),
            "contextInputs":guard.context_inputs.iter().map(|id|input(id)).collect::<BTreeSet<_>>(),
            "answers":guard.required_answers,
        });
        if !guard.answer_groups.is_empty() {
            descriptor["answerGroups"]=json!(guard.answer_groups);
        }
        if !guard.context_files.is_empty() {
            descriptor["contextFiles"]=json!(guard.context_files.iter().map(|id|input(id)).collect::<BTreeSet<_>>());
        }
        if !guard.result_fields.is_empty()||!guard.result_files.is_empty(){
            descriptor["resultFields"]=json!(guard.result_fields.iter().map(|id|input(id)).collect::<BTreeSet<_>>());
            descriptor["resultFiles"]=json!(guard.result_files.iter().map(|id|input(id)).collect::<BTreeSet<_>>());
        }
        binding_digest(&descriptor)
    });
    json!({"version":1, "receiptLookup":action.supports_receipt_lookup(ActionRouteKind::Invoke),
        "targets":targets,"approvalDigest":approval})
}

fn action_metadata_entry(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Value {
    let condition_inputs = action_condition_inputs(action);
    let selected_result_effects = action_selected_result_effects(action, access_profiles);
    let selected_profile = match access_profiles {
        OpenApiAccessProfiles::Selected(profile) => Some(profile),
        OpenApiAccessProfiles::All | OpenApiAccessProfiles::Admitted(_) => None,
    };
    let access = match access_profiles {
        OpenApiAccessProfiles::Selected(profile) => json!({"selectedProfile": profile}),
        OpenApiAccessProfiles::All => json!({"accessProfiles": action_profile_ids(action)}),
        OpenApiAccessProfiles::Admitted(profiles) => json!({"accessProfiles": profiles}),
    };
    let mut metadata = json!({
        "id": action.id,
        "apiName": action.api_name,
        "revision": action.definition_revision,
        "display": action.display,
        "execution": {"mode": if action.execution.is_proposal() { "proposal" } else { "immediate" }},
        "route": action.route,
        "conditionRoute": action.condition_route,
        "inputMode": if action.handler.is_some() { "handler" } else { "fixed" },
        "maximumInputStringBytes": action.handler.as_ref().map(|_| crate::rhai_planner::MAXIMUM_STRING_BYTES),
        "inputs": action.inputs.iter().map(|input| action_input_metadata(input, action.handler.is_some())).collect::<Vec<_>>(),
        "referenceInputs": action.inputs.iter().filter_map(reference_input_metadata).collect::<Vec<_>>(),
        "requiredConditionKeys": condition_inputs
            .iter()
            .map(|input| input.api_name.as_str())
            .collect::<Vec<_>>(),
        "resultEffects": action.effects.iter()
            .filter(|effect| selected_result_effects.contains(&effect.id))
            .map(|effect| json!({
                "effect": effect.id,
                "recordType": effect.target.entity_id,
                "operation": operation_name(effect.operation),
            }))
            .collect::<Vec<_>>(),
        "access": access,
        "routes": {
            "invoke": {
                "method": "POST",
                "path": action.route,
                "operationId": format!("actions.{}.invoke", action.id),
                "requiresIdempotencyKey": true,
                "inputSchema": openapi_action_input_schema_id(&action.id),
                "responseSchema": openapi_action_response_schema_id(&action.id),
            },
            "targetConditions": action.condition_route.as_ref().map(|path| json!({
                "method": "POST",
                "path": path,
                "operationId": format!("actions.{}.target-conditions", action.id),
                "requiresIdempotencyKey": false,
                "inputSchema": openapi_action_condition_request_schema_id(&action.id),
                "responseSchema": openapi_action_condition_response_schema_id(&action.id),
            })),
            "availability": action_has_availability(action).then(|| json!({
                "method": "POST",
                "path": format!("{}/availability", action.route),
                "operationId": format!("actions.{}.availability", action.id),
                "requiresIdempotencyKey": false,
                "inputSchema": openapi_action_availability_request_schema_id(&action.id),
                "responseSchema": openapi_action_availability_response_schema_id(&action.id),
            })),
        },
        "bounds": {
            "maximumTargets": action.maximum_targets,
            "maximumFieldMutations": action.maximum_field_mutations,
            "maximumSnapshotBytes": action.maximum_snapshot_bytes,
        }
    });
    // A selected caller can bind the full result only if every committed
    // effect is visible. Never advertise or name a hidden effect.
    if !action.execution.is_proposal()
        && action.handler.is_none()
        && selected_profile.is_some()
        && action
            .effects
            .iter()
            .all(|effect| selected_result_effects.contains(&effect.id))
    {
        metadata["immediateBinding"] =
            immediate_binding(action, entities, &selected_result_effects);
    }
    if let crate::model::CompiledActionExecution::Proposal { proposal } = &action.execution {
        if let Some(subject) = &proposal.subject {
            metadata["subject"] = json!({"input": subject.input});
        }
        // The inputs the selected profile's draft may set, from the entry
        // that governs a draft it starts.
        if let Some(profile) = selected_profile {
            if let Some(grant) = proposal.permissions.iter().find(|grant| {
                grant.profile_id == profile
                    && matches!(grant.party, None | Some(crate::model::ProposalParty::Owner))
            }) {
                metadata["writableInputs"] = json!(proposal_writable_inputs(action, grant));
            }
        }
        // Callers learn only whether a request is reviewed and whether an
        // accepted request is applied automatically. The review authority,
        // source, policy selection and attempt limit stay in the build-time
        // Action contracts written by `action_contracts`.
        metadata["execution"]["review"] = json!(match proposal.review {
            crate::model::CompiledProposalReview::None => "none",
            crate::model::CompiledProposalReview::Required { .. } => "required",
        });
        metadata["execution"]["application"] = json!(match proposal.application {
            crate::model::CompiledProposalApplication::Manual => "manual",
            crate::model::CompiledProposalApplication::Automatic { .. } => "automatic",
        });
        metadata["attachments"] = json!(proposal
            .attachments
            .values()
            .map(|slot| {
                let mut description = json!({
                    "id": slot.id,
                    "required": slot.required,
                    "contentTypes": slot.content_types,
                    "maximumBytes": slot.maximum_bytes,
                });
                describe_attachment_slot(&mut description, slot);
                description
            })
            .collect::<Vec<_>>());
        metadata["submissionSchema"] = json!(action_submission_schema(action, entities));
        metadata
            .as_object_mut()
            .expect("action metadata object")
            .remove("conditionRoute");
        metadata["routes"]
            .as_object_mut()
            .expect("route object")
            .remove("targetConditions");
        metadata["requiredConditionKeys"] = json!([]);
        let mut start = metadata["routes"]["invoke"].take();
        start["operationId"] = json!(format!("actions.{}.start", action.id));
        metadata["routes"]
            .as_object_mut()
            .expect("route object")
            .remove("invoke");
        metadata["routes"]["start"] = start;
    }
    if let (Some(profile), CompiledActionExecution::Proposal { proposal }) =
        (selected_profile, &action.execution)
    {
        if let Some(thread) = proposal.messages.filter(|_| {
            proposal.permissions.iter().any(|grant| {
                grant.profile_id == profile
                    && grant
                        .operations
                        .contains(&crate::model::ProposalOperation::Message)
            })
        }) {
            metadata["messages"] =
                json!({"maximumCount":thread.maximum_count,"maximumTextBytes":2000});
        }
        let forms = proposal.additional_forms.iter().filter(|(id, _)| {
            proposal.permissions.iter().any(|grant| {
                grant.profile_id == profile
                    && (grant.readable_forms.contains(*id) || grant.writable_forms.contains(*id))
            })
        }).map(|(id, form)| {
            (id.clone(), json!({"inputs":form.inputs.iter().map(|input|action_input_metadata(input,false)).collect::<Vec<_>>()}))
        }).collect::<Map<_,_>>();
        if !forms.is_empty() {
            metadata["additionalForms"] = Value::Object(forms);
        }
    }
    metadata
}

/// The inputs a Proposal grant may set: its `writableInputs`, every declared
/// input when it names none, and none when it can neither start the Action
/// nor Edit, Revise or Rebase.
pub(crate) fn proposal_writable_inputs(
    action: &CompiledAction,
    grant: &crate::model::CompiledProposalPermission,
) -> Vec<String> {
    use crate::model::ProposalOperation;
    let starts = grant.party != Some(crate::model::ProposalParty::Subject)
        && action.permissions.iter().any(|permission| {
            permission.profile_id == grant.profile_id
                && permission.operations.contains(&Operation::Start)
        });
    let edits = grant.operations.iter().any(|operation| {
        matches!(
            operation,
            ProposalOperation::Edit | ProposalOperation::Revise | ProposalOperation::Rebase
        )
    });
    if !(starts || edits) {
        return Vec::new();
    }
    match &grant.writable_inputs {
        Some(writable) => writable.iter().cloned().collect(),
        None => action.inputs.iter().map(|input| input.id.clone()).collect(),
    }
}

/// Shared schema for the distinct Proposal resource, never a Record envelope.
pub fn proposal_apply_input_schema() -> Value {
    json!({"type":"object","additionalProperties":false,
        "required":["submissionVersion","effectDigest"],
        "properties":{"submissionVersion":{"type":"integer","minimum":1,"maximum":u32::MAX},
            "effectDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "reason":application_reason_schema()}})
}

#[derive(Clone, Copy, Default)]
struct ProposalSchemaOptions {
    additions: bool,
    deferred_identifiers: bool,
}

impl ProposalSchemaOptions {
    fn for_policy(policy: &crate::model::CompiledProposalPolicy) -> Self {
        Self {
            additions: policy.additions.is_some(),
            deferred_identifiers: policy.allocate_identifiers
                == crate::contract::IdentifierAllocation::Apply,
        }
    }
}

pub fn proposal_schema() -> Value {
    proposal_schema_for(ProposalSchemaOptions::default())
}

fn proposal_schema_for(options: ProposalSchemaOptions) -> Value {
    let mut schema = json!({"type":"object", "additionalProperties":false,
    "required":["id","actionId","actionRevision","submissionVersion","revision","state","turn","links"],
    "properties": {
        "id":{"type":"string","format":"uuid"},
        "actionId":{"type":"string"},"actionRevision":{"type":"string"},
        "submittedActionRevision":{"type":"string"},
        "actingFor":{"type":"string","format":"uuid"},
        "createdAt":{"type":"string","format":"date-time"},
        "firstSubmittedAt":{"type":"string","format":"date-time"},
        "submissionVersion":{"type":"integer","minimum":0},"revision":{"type":"integer","minimum":1},
        "state":{"enum":["draft","submitted","applied","cancelled","rejected"]},
        "status":{"enum":crate::lifecycle::ProposalStatus::ALL.map(crate::lifecycle::ProposalStatus::as_str)},
        "title":{"type":"string","maxLength":1024},
        "input":{"type":"object"},
        "application":proposal_application_schema(),
        "applicationStatus":proposal_application_status_schema(options.deferred_identifiers),
        "turn":{"enum":["party","official","nobody"]},
        "partyRole":{"enum":["owner","subject"]},
        "decision":proposal_decision_schema(),
        "asks":proposal_asks_schema(false),
        "handoffRefusal":proposal_handoff_refusal_schema(),
        "blockedReason":proposal_blocked_reason_schema(),"effectDigest":{"type":"string"},
        "attachments":{"type":"object","maxProperties":8,"additionalProperties":proposal_attachment_schema()},
        "links":{"type":"object","additionalProperties":{
            "type":"object","additionalProperties":false,
            "required":["method","path","accessProfile","operation"],
            "properties":{"method":{"enum":["GET","POST"]},"path":{"type":"string"},
                "accessProfile":{"type":"string"},"operation":{"type":"string"},
                "ifMatch":{"type":"string"},"availability":availability_schema()}
        }}
    }});
    schema["properties"]["verifiedOwner"] = json!({"type":"object","additionalProperties":false,
          "required":["version","digest","targetRevision"],"properties":{
            "version":{"const":1},"digest":{"type":"string","pattern":"^sha256:[a-f0-9]{64}$"},
            "targetRevision":{"type":"integer","minimum":1}}});
    if options.additions {
        append_proposal_additions_schema(&mut schema);
    }
    schema
}

/// Questions are intrinsic context and never authored context fields.
pub(crate) fn proposal_asks_schema(review: bool) -> Value {
    let uuid = json!({"type":"string","format":"uuid"});
    let instant = json!({"type":"string","format":"date-time"});
    let text = json!({"type":"string","minLength":1,"maxLength":2000});
    let wants = json!({"type":"array","maxItems":8,"uniqueItems":true,"items":{"oneOf":[
        {"type":"object","additionalProperties":false,"required":["kind"],
         "properties":{"kind":{"enum":["answer","document"]}}},
        {"type":"object","additionalProperties":false,"required":["kind","form"],
         "properties":{"kind":{"const":"form"},"form":{"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"}}}
    ]}});
    let mut answer = json!({"type":"object","additionalProperties":false,
        "required":["answeredAt"],"properties":{"text":text,"answeredAt":instant}});
    let mut properties = json!({"id":uuid,"text":text,"wants":wants,
        "askedAt":instant,"dueAt":instant,"state":{"enum":["open","answered","expired","closed"]}});
    let mut required = vec!["id", "text", "wants", "askedAt", "state"];
    if review {
        answer["required"] = json!(["documents", "answeredAt"]);
        answer["properties"]["formEntries"] =
            json!({"type":"array","maxItems":32,"items":proposal_form_entry_schema(false)});
        answer["properties"]["documents"] = json!({"type":"array","maxItems":32,"items":{
            "type":"object","additionalProperties":false,
            "required":["id","sha256","contentType","byteSize","verificationStatus"],
            "properties":{"id":uuid,"sha256":{"type":"string","pattern":"^[0-9a-f]{64}$"},
                "contentType":{"type":"string","maxLength":255},"byteSize":{"type":"integer","minimum":1,"maximum":crate::contract::MAX_ATTACHMENT_BYTES},
                "verificationStatus":{"enum":["notRequired","pending","approved","rejected"]},
                "download":{"type":"object","additionalProperties":false,"required":["method","operation","accessProfile","path"],
                    "properties":{"method":{"const":"GET"},"operation":{"const":"get-review-context"},"accessProfile":{"type":"string"},"path":{"type":"string"}}}}}});
    } else {
        answer["required"] = json!(["additions", "answeredAt"]);
        answer["properties"]["formEntries"] =
            json!({"type":"array","maxItems":32,"uniqueItems":true,"items":uuid});
        answer["properties"]["additions"] =
            json!({"type":"array","maxItems":32,"uniqueItems":true,"items":uuid});
        required.push("links");
        properties["links"] = json!({"type":"object","additionalProperties":false,"properties":{"answer":{
            "type":"object","additionalProperties":false,"required":["method","path","accessProfile","operation","ifMatch","availability"],
            "properties":{"method":{"const":"POST"},"operation":{"const":"answer"},"path":{"type":"string"},"accessProfile":{"type":"string"},"ifMatch":{"type":"string"},"availability":availability_schema()}}}});
    }
    properties["answer"] = answer;
    json!({"type":"array","maxItems":crate::contract::MAX_MIRRORED_REVIEW_ASKS,"items":{"type":"object","additionalProperties":false,"required":required,"properties":properties}})
}

fn proposal_form_entry_schema(applicant: bool) -> Value {
    let mut schema = json!({
        "type":"object","additionalProperties":false,"required":["id","addedAt"],
        "oneOf":[{"required":["input"],"not":{"required":["contractChanged"]}},
                 {"required":["contractChanged"],"not":{"required":["input"]}}],
        "properties":{
            "id":{"type":"string","format":"uuid"},"addedAt":{"type":"string","format":"date-time"},
            "input":{"type":"object","minProperties":1,"maxProperties":16},
            "contractChanged":{"const":true}
        }
    });
    if applicant {
        schema["required"]
            .as_array_mut()
            .expect("required members")
            .push(json!("submissionVersion"));
        schema["properties"]["submissionVersion"] =
            json!({"type":"integer","minimum":1,"maximum":u32::MAX});
    }
    schema
}

pub(crate) fn append_proposal_forms_schema(schema: &mut Value) {
    schema["properties"]["formEntryId"] = json!({"type":"string","format":"uuid"});
    schema["properties"]["additionalForms"] = json!({"type":"object","maxProperties":8,
        "additionalProperties":{"type":"object","additionalProperties":false,"required":["id","maximumCount"],
            "anyOf":[{"required":["items"]},{"required":["links"]}],
            "properties":{"id":{"type":"string"},"maximumCount":{"type":"integer","minimum":1,"maximum":32},
                "items":{"type":"array","maxItems":32,"items":proposal_form_entry_schema(true)},
                "links":{"type":"object","additionalProperties":false,"properties":{"add":{
                    "type":"object","additionalProperties":false,"required":["method","path","accessProfile","operation","ifMatch","availability"],
                    "properties":{"method":{"const":"POST"},"operation":{"const":"add"},"path":{"type":"string"},
                        "accessProfile":{"type":"string"},"ifMatch":{"type":"string"},"availability":availability_schema()}
                }}}
            }
        }
    });
}

pub(crate) fn append_proposal_additions_schema(schema: &mut Value) {
    let availability = availability_schema();
    let link = |method: &str, operation: &str| {
        json!({"type":"object","additionalProperties":false,
        "required":["method","path","accessProfile","operation"],"properties":{
            "method":{"const":method},"operation":{"const":operation},"path":{"type":"string"},
            "accessProfile":{"type":"string"},"ifMatch":{"type":"string"},"availability":availability}})
    };
    let item = json!({"type":"object","additionalProperties":false,
        "required":["id","submissionVersion","sha256","byteSize","contentType","addedAt","verificationStatus","links"],
        "properties":{"id":{"type":"string","format":"uuid"},"submissionVersion":{"type":"integer","minimum":1,"maximum":u32::MAX},
            "sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},"byteSize":{"type":"integer","minimum":1,"maximum":crate::contract::MAX_ATTACHMENT_BYTES},
            "contentType":{"type":"string"},"addedAt":{"type":"string","format":"date-time"},
            "verificationStatus":{"enum":["notRequired","pending","approved","rejected"]},
            "links":{"type":"object","additionalProperties":false,"properties":{"download":link("GET","download")}}}});
    schema["properties"]["additions"] = json!({"type":"object","maxProperties":1,"additionalProperties":{
        "type":"object","additionalProperties":false,
        "required":["id","maximumBytes","maximumCount","contentTypes","classification","items","links"],
        "properties":{"id":{"type":"string"},"maximumBytes":{"type":"integer","minimum":1,"maximum":crate::contract::MAX_ATTACHMENT_BYTES},
            "maximumCount":{"type":"integer","minimum":1,"maximum":32},
            "contentTypes":{"type":"array","minItems":1,"maxItems":16,"uniqueItems":true,"items":{"type":"string"}},
            "classification":{"enum":["public","internal","restricted"]},"items":{"type":"array","maxItems":32,"items":item},
            "links":{"type":"object","additionalProperties":false,"properties":{"add":link("POST","add")}}}}});
}

/// Why the review authority refused a submission's hand-off for good. Only
/// allowlisted codes are named; the authority's text is never served.
pub(crate) fn proposal_handoff_refusal_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["code"],"properties":{
        "code":{"enum":["review.initiator-required","review.initiator-excluded",
            "review.policy-mismatch","review.refused"]}}})
}

/// The reviewer's decision on a submission. The public reason is the only
/// reviewer text BReg serves.
pub fn proposal_decision_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["status","decidedAt"],
    "properties":{
        "status":{"enum":["approved","rejected","changes-requested","answered"]},
        "decidedAt":{"type":"string","format":"date-time"},
        "publicReason":{"type":"string","minLength":1,
            "pattern":r"^[^\u0000-\u001F\u007F-\u009F]*[^\u0000-\u0020\u007F-\u00A0\u1680\u2000-\u200A\u2028\u2029\u202F\u205F\u3000][^\u0000-\u001F\u007F-\u009F]*$",
            "x-maximum-utf8-bytes":registry_review_protocol::MAXIMUM_PUBLIC_REASON_BYTES}
    }})
}

/// Why a Proposal is blocked. The set of codes is open: a caller treats one
/// it does not know as blocked, so a new code needs no new schema.
fn proposal_blocked_reason_schema() -> Value {
    json!({"type":"string","pattern":"^[a-z][a-z0-9]*(-[a-z0-9]+)*$","maxLength":64})
}

fn proposal_application_status_schema(deferred_identifiers: bool) -> Value {
    // Response schemas contribute to the registry revision. Keep the
    // original vocabulary for projects that reserve everything at Submit.
    let mut reasons = vec![
        "package-changed",
        "dependency-outage",
        "evidence-not-accepted",
        "lease-expired",
        "application-refused",
        "target-outside-party",
        "transfer-refused",
        "attempts-exhausted",
    ];
    if deferred_identifiers {
        reasons.push("identifier-exhausted");
    }
    json!({"type":"object","additionalProperties":false,"required":["state","mode"],
    "properties":{
        "state":{"enum":["awaiting-review","pending","applying","blocked","applied","cancelled","rejected"]},
        "mode":{"enum":["automatic","manual"]},
        "reason":{"enum":reasons},
        "recovery":{"enum":["retry","rebase","revise","correct-input","cancel"]},
        "automaticRetry":{"type":"object","additionalProperties":false,
            "required":["scheduled","attempts","maximumAttempts"],"properties":{
                "scheduled":{"type":"boolean"},"attempts":{"type":"integer","minimum":0,"maximum":1000},
                "maximumAttempts":{"type":"integer","minimum":1,"maximum":1000}
            }}
    }})
}

fn proposal_application_schema() -> Value {
    let reference = json!({"type":"object","additionalProperties":false,"required":["recordType","recordId","revision"],
        "properties":{"recordType":{"type":"string"},"recordId":{"type":"string","format":"uuid"},"revision":{"type":"integer","minimum":1}}});
    json!({"type":"object","additionalProperties":false,
        "required":["applicationId","submissionVersion","effectDigest","resultLinks"],
        "properties":{"applicationId":{"type":"string","format":"uuid"},"submissionVersion":{"type":"integer","minimum":1},
            "effectDigest":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "resultLinks":{"type":"array","maxItems":16,"items":reference}}})
}

fn proposal_attachment_schema() -> Value {
    let value = json!({"type":"object","additionalProperties":false,
        "required":["submissionVersion","sha256","contentType","byteSize","verificationStatus"],
        "properties":{"submissionVersion":{"type":"integer","minimum":0},"sha256":{"type":"string","pattern":"^[a-f0-9]{64}$"},
            "contentType":{"type":"string"},"byteSize":{"type":"integer","minimum":1},
            "uploadedAt":{"type":"string"},
            "documentType":{"type":"string","description":"The document the applicant stated this file is."},
            "verificationStatus":{"enum":["notRequired","pending","approved","rejected"]}}});
    let link = json!({"type":"object","additionalProperties":false,
        "required":["method","path","accessProfile","operation"],
        "properties":{"method":{"enum":["GET","PATCH","DELETE"]},"path":{"type":"string"},
            "accessProfile":{"type":"string"},"operation":{"enum":["download","upload","remove"]},
            "ifMatch":{"type":"string"},"availability":availability_schema()}});
    let mut slot = json!({"type":"object","additionalProperties":false,
        "required":["id","required","maximumBytes","contentTypes","classification","links"],
        "properties":{"id":{"type":"string"},"required":{"type":"boolean"},
            "maximumBytes":{"type":"integer","minimum":1,"maximum":16777216},
            "contentTypes":{"type":"array","minItems":1,"maxItems":16,"uniqueItems":true,"items":{"type":"string"}},
            "classification":{"enum":["public","internal","restricted"]},
            "links":{"type":"object","additionalProperties":link},"value":value}});
    slot["properties"]
        .as_object_mut()
        .expect("slot properties are an object")
        .extend(attachment_slot_description_properties());
    slot
}

pub fn availability_schema() -> Value {
    json!({"type":"object","additionalProperties":false,"required":["available","observedRevision"],
        "properties":{"available":{"type":"boolean"},"observedRevision":{"type":"integer","minimum":1},
            "reason":{"enum":crate::lifecycle::ProposalAvailabilityReason::ALL.iter().map(|reason| reason.as_str()).collect::<Vec<_>>()},
            "recovery":{"enum":crate::lifecycle::ProposalLinkRecovery::ALL.iter().map(|recovery| recovery.as_str()).collect::<Vec<_>>()}},
        "if":{"properties":{"available":{"const":false}}},"then":{"required":["reason","recovery"]}})
}

fn action_input_metadata(input: &CompiledActionInput, handler: bool) -> Value {
    let mut metadata = json!({
        "id": input.id,
        "apiName": input.api_name,
        "label": input.display.label.as_deref().unwrap_or(&input.api_name),
        "schema": field_value_schema(&input.field_type, handler && !input.required),
        "fieldType": input.field_type,
        "required": input.required,
        "nullable": handler && !input.required,
        "classification": input.classification,
    });
    if !crate::model::display_is_empty(&input.display) {
        metadata["display"] = json!(input.display);
    }
    if let Some(description) = &input.display.description {
        metadata["description"] = json!(description);
    }
    metadata
}

fn action_profile_ids(action: &CompiledAction) -> Vec<String> {
    action
        .permissions
        .iter()
        .map(|grant| grant.profile_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn action_selected_result_effects(
    action: &CompiledAction,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> BTreeSet<String> {
    match access_profiles {
        OpenApiAccessProfiles::All => action.result_effects.clone(),
        OpenApiAccessProfiles::Selected(profile) => action
            .permissions
            .iter()
            .filter(|grant| grant.profile_id == profile)
            .flat_map(|grant| grant.results.iter().cloned())
            .collect(),
        OpenApiAccessProfiles::Admitted(profiles) => action
            .permissions
            .iter()
            .filter(|grant| profiles.iter().any(|profile| profile == &grant.profile_id))
            .flat_map(|grant| grant.results.iter().cloned())
            .collect(),
    }
}

fn reference_input_metadata(input: &CompiledActionInput) -> Option<Value> {
    let FieldTypeSource::Reference { target, .. } = &input.field_type else {
        return None;
    };
    Some(json!({
        "input": input.id,
        "apiName": input.api_name,
        "targetRecordType": target,
    }))
}

fn action_input_properties_schema<'a>(
    inputs: impl IntoIterator<Item = &'a CompiledActionInput>,
    condition_inputs: &[&CompiledActionInput],
    handler_inputs: bool,
    emit_conditional_if_then: bool,
) -> Value {
    let inputs = inputs.into_iter().collect::<Vec<_>>();
    let is_required = |input: &CompiledActionInput| {
        input.required || condition_inputs.iter().any(|target| target.id == input.id)
    };
    let mut server_checked = BTreeSet::new();
    let mut subject_types = BTreeMap::new();
    let mut api_names = BTreeMap::new();
    let mut properties = Map::new();
    for input in &inputs {
        subject_types.insert(
            input.id.clone(),
            crate::predicate::breg_neutral_type(&input.field_type),
        );
        api_names.insert(input.id.clone(), input.api_name.clone());
        let mut field_schema =
            field_value_schema(&input.field_type, handler_inputs && !is_required(input));
        apply_portable_pattern(
            &mut field_schema,
            input.pattern.as_deref(),
            crate::predicate::field_rule_id(&input.id, "pattern"),
            &mut server_checked,
        );
        properties.insert(input.api_name.clone(), field_schema);
    }
    let required = inputs
        .iter()
        .filter(|input| is_required(input))
        .map(|input| Value::String(input.api_name.clone()))
        .collect::<Vec<_>>();
    let mut all_of = Vec::new();
    for input in &inputs {
        for (kind, expr) in [
            ("required-when", input.required_when.as_ref()),
            ("allowed-when", input.allowed_when.as_ref()),
            ("required-when", input.derived_required_when.as_ref()),
            ("allowed-when", input.derived_allowed_when.as_ref()),
        ] {
            let Some(expr) = expr else {
                continue;
            };
            push_field_rule_schema(
                &input.id,
                &input.api_name,
                kind,
                expr,
                &subject_types,
                &api_names,
                emit_conditional_if_then,
                &mut all_of,
                &mut server_checked,
            );
        }
    }
    let mut schema = json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    });
    let object = schema.as_object_mut().expect("input schema is an object");
    if !all_of.is_empty() {
        object.insert("allOf".to_owned(), Value::Array(all_of));
    }
    if !server_checked.is_empty() {
        object.insert(
            "x-registry-serverChecked".to_owned(),
            json!(server_checked.into_iter().collect::<Vec<_>>()),
        );
    }
    schema
}

fn action_condition_input_properties_schema<'a>(
    inputs: impl IntoIterator<Item = &'a CompiledActionInput>,
) -> Value {
    let inputs = inputs.into_iter().collect::<Vec<_>>();
    let properties = inputs
        .iter()
        .map(|input| (input.api_name.clone(), field_schema(&input.field_type)))
        .collect::<Map<_, _>>();
    let required = inputs
        .iter()
        .map(|input| Value::String(input.api_name.clone()))
        .collect::<Vec<_>>();
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    })
}

fn action_preconditions_schema<'a>(
    inputs: impl IntoIterator<Item = &'a CompiledActionInput>,
) -> Value {
    let inputs = inputs.into_iter().collect::<Vec<_>>();
    let properties = inputs
        .iter()
        .map(|input| {
            (
                input.api_name.clone(),
                immediate_action_precondition_schema(),
            )
        })
        .collect::<Map<_, _>>();
    let required = inputs
        .iter()
        .map(|input| Value::String(input.api_name.clone()))
        .collect::<Vec<_>>();
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": properties,
        "required": required,
    })
}

fn action_condition_inputs(action: &CompiledAction) -> Vec<&CompiledActionInput> {
    if action.execution.is_proposal() {
        return Vec::new();
    }
    let condition_input_ids = crate::plan::condition_inputs(action);
    action
        .inputs
        .iter()
        .filter(|input| condition_input_ids.contains(input.id.as_str()))
        .collect()
}

fn immediate_action_precondition_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["ifMatch"],
        "properties": {
            "ifMatch": {"type": "string", "minLength": 3, "maxLength": 256, "pattern": "^\\\"[\\x21\\x23-\\x7E]+\\\"$"}
        }
    })
}

fn immediate_action_result_reference_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["recordType", "recordId", "revision"],
        "properties": {
            "recordType": {"type": "string"},
            "recordId": {"type": "string", "format": "uuid"},
            "revision": {"type": "integer", "format": "int64", "minimum": 1}
        }
    })
}

/// Every governed operation requires a bearer credential: the registry serves
/// authenticated callers only.
fn bearer_security() -> Value {
    json!([{"bearerAuth": []}])
}

fn route_admits_any_profile(
    route: &CompiledActionRoute,
    access_profiles: OpenApiAccessProfiles<'_>,
    mut predicate: impl FnMut(&str) -> bool,
) -> bool {
    match access_profiles {
        OpenApiAccessProfiles::All => route
            .access_profiles
            .iter()
            .any(|profile_id| predicate(profile_id)),
        OpenApiAccessProfiles::Selected(profile_id) => {
            route
                .access_profiles
                .iter()
                .any(|profile| profile == profile_id)
                && predicate(profile_id)
        }
        OpenApiAccessProfiles::Admitted(profiles) => profiles.iter().any(|profile_id| {
            route
                .access_profiles
                .iter()
                .any(|profile| profile == profile_id)
                && predicate(profile_id)
        }),
    }
}

/// Whether the Action, by its declared effects or its handler, may create or
/// patch a Record type that satisfies `predicate`.
fn action_writes_record_type(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    predicate: impl Fn(&CompiledEntity) -> bool,
) -> bool {
    action.target_uses.iter().any(|target| {
        matches!(target.operation, Operation::Create | Operation::Patch)
            && entities.get(&target.entity_id).is_some_and(&predicate)
    })
}

/// Whether a written Record may break a rule that its own fields decide.
fn record_may_fail_field_rule(entity: &CompiledEntity) -> bool {
    entity
        .fields
        .values()
        .any(|field| field.pattern.is_some() || field.field_rules().next().is_some())
        || entity.constraints.values().any(|constraint| {
            matches!(
                constraint,
                crate::contract::ConstraintSource::Compare { .. }
                    | crate::contract::ConstraintSource::IntRange { .. }
                    | crate::contract::ConstraintSource::Vocabulary { .. }
            )
        })
}

/// Whether the Action may be refused by a rule of its inputs or of a Record it
/// writes. An input `pattern` is a request error, not a rule failure.
fn action_may_fail_field_rule(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> bool {
    action_input_may_fail_field_rule(action)
        || action_writes_record_type(action, entities, record_may_fail_field_rule)
}

fn action_input_may_fail_field_rule(action: &CompiledAction) -> bool {
    action.inputs.iter().any(|input| {
        input.required_when.is_some()
            || input.allowed_when.is_some()
            || input.derived_required_when.is_some()
            || input.derived_allowed_when.is_some()
    })
}

/// Whether Proposal Submit may refuse the Action by a rule. It checks the
/// conditional rules of the inputs and of the candidate Records, and leaves
/// patterns and declared constraints to Apply.
fn submit_may_fail_field_rule(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
) -> bool {
    action_input_may_fail_field_rule(action)
        || action_writes_record_type(action, entities, |entity| {
            entity
                .fields
                .values()
                .any(|field| field.field_rules().next().is_some())
        })
}

/// Whether an immediate Action invoke by a profile the document describes may
/// be refused as outside what the profile may write.
fn invoke_may_refuse_write(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> bool {
    if route.kind != ActionRouteKind::Invoke || action.execution.is_proposal() {
        return false;
    }
    route_admits_any_profile(route, access_profiles, |profile_id| {
        action_may_refuse_write(action, entities, profile_id)
    })
}

fn action_may_refuse_write(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    profile_id: &str,
) -> bool {
    if action_may_refuse_disclosure_write(action, entities, profile_id) {
        return true;
    }
    if !action.evidence.is_empty() {
        return false;
    }
    let Some(grant) = action.permissions.iter().find(|grant| {
        grant.profile_id == profile_id && grant.operations.contains(&Operation::Invoke)
    }) else {
        return false;
    };
    action.effects.iter().any(|effect| {
        grant.targets.iter().any(|target| {
            target.operation == effect.operation
                && target.entity_id == effect.target.entity_id
                && match effect.operation {
                    Operation::Create => {
                        effect_may_be_request_only(action, effect)
                            && entities.get(&target.entity_id).is_some_and(|entity| {
                                target.row_boundaries.iter().any(|boundary| {
                                    entity
                                        .fields
                                        .get(&boundary.field)
                                        .is_none_or(|field| field.generate.is_none())
                                })
                            })
                    }
                    Operation::Patch => target
                        .row_boundaries
                        .iter()
                        .any(|boundary| patch_effect_may_change(action, effect, &boundary.field)),
                    _ => false,
                }
        })
    })
}

/// Whether the request alone can make the patch change `field`. A plan with a
/// handler emits any part of its declared fields, a fixed plan all of them.
fn patch_effect_may_change(
    action: &CompiledAction,
    effect: &CompiledPlanEffect,
    field: &str,
) -> bool {
    if let Some(handler) = &action.handler {
        return handler.writes.iter().any(|slot| {
            slot.id == effect.id
                && slot.ceiling.fields.contains(field)
                && slot
                    .ceiling
                    .reference_sources
                    .get(field)
                    .is_none_or(|sources| !sources.inputs.is_empty())
        });
    }
    effect_may_be_request_only(action, effect)
        && effect.mutations.iter().any(|mutation| match mutation {
            CompiledPlanMutation::Set { field: changed, .. }
            | CompiledPlanMutation::Clear { field: changed } => changed == field,
        })
}

fn effect_may_be_request_only(action: &CompiledAction, effect: &CompiledPlanEffect) -> bool {
    if let Some(handler) = &action.handler {
        let Some(slot) = handler.writes.iter().find(|slot| slot.id == effect.id) else {
            return false;
        };
        let ceiling = &slot.ceiling;
        let can_set_without_effect = |field: &String| {
            ceiling
                .reference_sources
                .get(field)
                .is_none_or(|sources| !sources.inputs.is_empty())
        };
        // A request-only emission must supply every required field and at
        // least one mutation, unless the ceiling admits a generated-only Create.
        return ceiling.allows_empty_mutations()
            || (ceiling.required_fields.iter().all(can_set_without_effect)
                && ceiling.fields.iter().any(can_set_without_effect));
    }
    !effect.mutations.iter().any(|mutation| {
        matches!(
            mutation,
            CompiledPlanMutation::Set {
                value: CompiledPlanValue::FromEffect { .. },
                ..
            }
        )
    })
}

/// Whether disclosure conditions can refuse a Create or Patch by this profile.
pub(crate) fn action_may_refuse_disclosure_write(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    profile_id: &str,
) -> bool {
    action.effects.iter().any(|effect| {
        let Some(entity) = entities.get(&effect.target.entity_id) else {
            return false;
        };
        let disclosure = crate::disclosure::plan(entity, profile_id);
        match effect.operation {
            Operation::Create => disclosure
                .conditions()
                .iter()
                .any(|condition| matches!(condition.withhold, DisclosureWithhold::Record)),
            Operation::Patch => !disclosure.is_empty(),
            _ => false,
        }
    })
}

#[derive(Clone, Copy, Default)]
struct ImmediateActionProblemCapabilities {
    may_refuse_write: bool,
    acting_for_mode: ActingForHeaderMode,
    may_transfer_acting_for: bool,
    may_overlap_membership_validity: bool,
    may_fail_hierarchy: bool,
    may_fail_field_rule: bool,
    may_require_access_reason: bool,
    may_fail_guard: bool,
    may_fail_field_encryption: bool,
}

fn immediate_action_problem_capabilities(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
    acting_for_mode: ActingForHeaderMode,
) -> ImmediateActionProblemCapabilities {
    if let CompiledActionExecution::Proposal { proposal } = &action.execution {
        return ImmediateActionProblemCapabilities {
            acting_for_mode,
            may_require_access_reason: route.operation == Operation::Start
                && proposal.permissions.iter().any(|grant| {
                    grant.require_access_reason && access_profiles.includes(&grant.profile_id)
                }),
            ..Default::default()
        };
    }
    if !route_admits_any_profile(route, access_profiles, |_| true) {
        return ImmediateActionProblemCapabilities {
            acting_for_mode,
            ..Default::default()
        };
    }
    let may_refuse_write = invoke_may_refuse_write(route, action, entities, access_profiles);
    let may_transfer_acting_for = route.kind == ActionRouteKind::Invoke
        && acting_for_mode != ActingForHeaderMode::None
        && action
            .effects
            .iter()
            .any(|effect| effect.operation == Operation::Patch);
    let may_fail_hierarchy = route.kind == ActionRouteKind::Invoke
        && action_writes_record_type(action, entities, |entity| entity.hierarchy.is_some());
    let may_fail_field_rule =
        route.kind == ActionRouteKind::Invoke && action_may_fail_field_rule(action, entities);
    let may_overlap_membership_validity = route.kind == ActionRouteKind::Invoke
        && action.effects.iter().any(|effect| {
            matches!(effect.operation, Operation::Create | Operation::Patch)
                && entities
                    .get(&effect.target.entity_id)
                    .is_some_and(|entity| {
                        entity
                            .membership
                            .as_ref()
                            .is_some_and(|membership| membership.validity.is_some())
                    })
        });
    let may_require_access_reason = (route.kind == ActionRouteKind::Availability
        && any_observable_action_target(
            route,
            action,
            entities,
            access_profiles,
            |_, _, get_profile| get_profile.require_access_reason,
        ))
        || (route.kind == ActionRouteKind::Invoke
            && action.permissions.iter().any(|grant| {
                grant.require_access_reason && access_profiles.includes(&grant.profile_id)
            }));
    let may_fail_guard = route.kind == ActionRouteKind::Invoke
        && any_observable_action_target(route, action, entities, access_profiles, |input, _, _| {
            action
                .requires
                .iter()
                .any(|guard| guard.input == input.id && !guard.revision_unchanged)
        });
    let may_fail_field_encryption = match route.kind {
        ActionRouteKind::Availability => any_observable_action_target(
            route,
            action,
            entities,
            access_profiles,
            |_, entity, _| {
                entity
                    .fields
                    .values()
                    .any(|field| field.encryption.is_some())
            },
        ),
        ActionRouteKind::Invoke => {
            invoke_may_use_field_encryption(route, action, entities, access_profiles)
        }
        ActionRouteKind::TargetConditions => false,
    };
    ImmediateActionProblemCapabilities {
        may_refuse_write,
        acting_for_mode,
        may_transfer_acting_for,
        may_overlap_membership_validity,
        may_fail_hierarchy,
        may_fail_field_rule,
        may_require_access_reason,
        may_fail_guard,
        may_fail_field_encryption,
    }
}

/// Whether a profile described by the document can reach `observe_target` for
/// a reference input whose `(input, entity, get_profile)` satisfies `predicate`.
fn any_observable_action_target(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
    mut predicate: impl FnMut(
        &crate::model::CompiledActionInput,
        &CompiledEntity,
        &crate::contract::AccessProfileSource,
    ) -> bool,
) -> bool {
    if action.execution.is_proposal() {
        return false;
    }
    route_admits_any_profile(route, access_profiles, |profile_id| {
        profile_has_observable_action_target(action, entities, profile_id, &mut predicate)
    })
}

fn profile_has_observable_action_target(
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    profile_id: &str,
    predicate: &mut impl FnMut(
        &crate::model::CompiledActionInput,
        &CompiledEntity,
        &crate::contract::AccessProfileSource,
    ) -> bool,
) -> bool {
    let Some(grant) = action.permissions.iter().find(|grant| {
        // observe_target reads with the selected profile and no statement.
        grant.profile_id == profile_id
            && grant.operations.contains(&Operation::Invoke)
            && grant.acting_for.is_none()
    }) else {
        return false;
    };
    action.inputs.iter().any(|input| {
        let FieldTypeSource::Reference { target, .. } = &input.field_type else {
            return false;
        };
        let Some(entity) = entities.get(target) else {
            return false;
        };
        let Some(target_lock) = grant
            .entity_target_locks()
            .find(|lock| lock.entity_id == *target)
        else {
            return false;
        };
        let Some(get_profile) = entity.access_profiles.get(profile_id) else {
            return false;
        };
        if !get_profile.operations.contains(&Operation::Get)
            || !action_grant_and_get_profile_compatible(grant, get_profile)
        {
            return false;
        }
        let observable = action
            .requires
            .iter()
            .filter(|guard| guard.input == input.id && !guard.revision_unchanged)
            .all(|guard| {
                guard
                    .referenced_fields()
                    .iter()
                    .all(|field| get_profile.readable_fields.contains(field))
            })
            && target_lock
                .row_boundaries
                .iter()
                .filter(|boundary| boundary.field != entity.canonical_id.id)
                .map(|boundary| boundary.field.as_str())
                .chain(
                    target_lock
                        .membership_boundaries
                        .iter()
                        .flat_map(crate::model::CompiledMembershipBoundary::target_fields)
                        .filter(|field| *field != entity.canonical_id.id),
                )
                .all(|field| get_profile.readable_fields.contains(field));
        observable && predicate(input, entity, get_profile)
    })
}

/// Whether an immediate Action invoke can write an encrypted field or stage a
/// Record timer whose predicate materializes an encrypted field.
fn invoke_may_use_field_encryption(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> bool {
    if route.kind != ActionRouteKind::Invoke
        || action.execution.is_proposal()
        || !route_admits_any_profile(route, access_profiles, |_| true)
    {
        return false;
    }
    action
        .effects
        .iter()
        .filter(|effect| matches!(effect.operation, Operation::Create | Operation::Patch))
        .any(|effect| {
            let Some(entity) = entities.get(&effect.target.entity_id) else {
                return false;
            };
            let writes_encrypted_field = effect.mutations.iter().any(|mutation| {
                let field_id = match mutation {
                    CompiledPlanMutation::Set { field, .. }
                    | CompiledPlanMutation::Clear { field } => field,
                };
                entity
                    .fields
                    .get(field_id)
                    .is_some_and(|field| field.encryption.is_some())
            });
            writes_encrypted_field || effect_may_stage_encrypted_timer(action, effect, entity)
        })
}

fn effect_may_stage_encrypted_timer(
    action: &CompiledAction,
    effect: &CompiledPlanEffect,
    entity: &CompiledEntity,
) -> bool {
    entity.timers.values().any(|timer| {
        let encrypted_predicate = timer.predicate_fields.iter().any(|field_id| {
            entity
                .fields
                .get(field_id)
                .is_some_and(|field| field.encryption.is_some())
        });
        if !encrypted_predicate {
            return false;
        }
        match effect.operation {
            Operation::Create => effect.mutations.iter().any(|mutation| match mutation {
                CompiledPlanMutation::Set { field, value } if field == &timer.at => {
                    action.handler.is_some()
                        || !matches!(value, CompiledPlanValue::Literal { value } if value.is_null())
                }
                _ => false,
            }),
            Operation::Patch => action.handler.is_some()
                || !action
                    .effects
                    .iter()
                    .filter(|other| {
                        other.operation == Operation::Patch && other.target == effect.target
                    })
                    .flat_map(|other| other.mutations.iter())
                    .any(|mutation| match mutation {
                        CompiledPlanMutation::Clear { field } if field == &timer.at => true,
                        CompiledPlanMutation::Set { field, value } if field == &timer.at => {
                            matches!(value, CompiledPlanValue::Literal { value } if value.is_null())
                        }
                        _ => false,
                    }),
            _ => false,
        }
    })
}

/// Whether a single verified request can satisfy both the Action invoke grant
/// and the target Record type's GET profile under the same profile id.
fn action_grant_and_get_profile_compatible(
    grant: &crate::model::CompiledActionPermission,
    get_profile: &crate::contract::AccessProfileSource,
) -> bool {
    if grant.principal_claim.as_deref() != Some(get_profile.principal_claim.as_str()) {
        return false;
    }
    if grant.task_grant.is_some() != get_profile.task_grant.is_some() {
        return false;
    }
    if let (Some(action_grant), Some(get_grant)) = (&grant.task_grant, &get_profile.task_grant) {
        if action_grant.source_issuer != get_grant.source_issuer {
            return false;
        }
    }
    if grant.task_grant.is_none()
        && get_profile.actor_kind == Some(crate::contract::ActorKindSource::Agent)
    {
        return false;
    }
    if let (Some(action_actor), Some(get_actor)) = (grant.actor_kind, get_profile.actor_kind) {
        if action_actor != get_actor {
            return false;
        }
    }
    if !grant.required_purposes.is_empty()
        && !get_profile.required_purposes.is_empty()
        && grant
            .required_purposes
            .is_disjoint(&get_profile.required_purposes)
    {
        return false;
    }
    if !grant.requester_clients.is_empty()
        && !get_profile.requester_clients.is_empty()
        && grant
            .requester_clients
            .is_disjoint(&get_profile.requester_clients)
    {
        return false;
    }
    true
}

fn action_operation_responses(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    capabilities: ImmediateActionProblemCapabilities,
) -> Value {
    let (success_status, success) = if route.operation == Operation::Start {
        (
            "201",
            success_response(
                "Proposal created",
                StatusResponseHeaders::ProposalCreate,
                json!({"$ref": format!("#/components/schemas/{}", openapi_action_response_schema_id(&action.id))}),
            ),
        )
    } else {
        let success = match route.kind {
            ActionRouteKind::Availability => success_response(
                "Action availability returned",
                StatusResponseHeaders::NoStore,
                json!({"$ref": format!(
                    "#/components/schemas/{}",
                    openapi_action_availability_response_schema_id(&action.id)
                )}),
            ),
            ActionRouteKind::Invoke => success_response(
                "Immediate action committed",
                StatusResponseHeaders::ActionMutation,
                json!({"$ref": format!("#/components/schemas/{}", openapi_action_response_schema_id(&action.id))}),
            ),
            ActionRouteKind::TargetConditions => success_response(
                "Action target conditions returned",
                StatusResponseHeaders::NoStore,
                json!({"$ref": format!(
                    "#/components/schemas/{}",
                    openapi_action_condition_response_schema_id(&action.id)
                )}),
            ),
        };
        ("200", success)
    };
    let mut responses = Map::from_iter([(success_status.to_owned(), success)]);
    if route.operation == Operation::Start {
        let mut document = json!({"operationId":route.id,"responses":responses});
        proposal_artifacts::append_operation_problems(&mut document, "post");
        proposal_artifacts::append_acting_for_problems(&mut document, capabilities.acting_for_mode);
        proposal_artifacts::append_access_reason_problems(
            &mut document,
            capabilities.may_require_access_reason,
        );
        return document["responses"].take();
    }

    for (status, problems) in action_problem_responses(route.kind, action, capabilities) {
        let mut examples = problems
            .iter()
            .map(|problem| {
                (
                    problem.code.to_owned(),
                    json!({"value": problem_example(status, problem.code, problem.detail)}),
                )
            })
            .collect::<Map<_, _>>();
        let mut codes = problems
            .iter()
            .map(|problem| problem.code)
            .collect::<BTreeSet<_>>();
        if status == "422" {
            if let Some(handler) = action
                .handler
                .as_ref()
                .filter(|handler| !handler.refusals.is_empty())
            {
                let action_refused = crate::problem::ProblemCode::ActionRefused.code();
                codes.insert(action_refused);
                examples.extend(handler.refusals.iter().map(|(code, label)| {
                    let mut example = problem_example(status, action_refused, label);
                    example["refusalCode"] = json!(code);
                    (
                        format!("{action_refused}/{code}"),
                        json!({"value": example}),
                    )
                }));
            }
        }
        let codes = codes.into_iter().collect::<Vec<_>>();
        let schema = problem_code_schema(&codes);
        let mut response = json!({
            "description": "Problem response",
            "headers": {
                "traceparent": traceparent_header("Trace context for this problem response."),
                "Cache-Control": no_store_header()
            },
            "content": {
                "application/problem+json": {
                    "schema": schema,
                    "examples": examples
                }
            }
        });
        if status == "401" {
            response["headers"]["WWW-Authenticate"] = bearer_challenge_header();
        }
        responses.insert(status.to_owned(), response);
    }
    Value::Object(responses)
}

fn action_problem_responses(
    kind: ActionRouteKind,
    action: &CompiledAction,
    capabilities: ImmediateActionProblemCapabilities,
) -> BTreeMap<&'static str, Vec<ProblemExample>> {
    use crate::problem::ProblemCode;

    let mut responses = BTreeMap::from([
        (
            "400",
            vec![
                ProblemExample::from_code(ProblemCode::RequestInvalid),
                ACCESS_PROFILE_AMBIGUOUS,
                ProblemExample::from_code(ProblemCode::CallContextInvalid),
                ProblemExample::from_code(ProblemCode::RequestActingForInvalid),
                ProblemExample::from_code(ProblemCode::RequestActingForNotApplicable),
                ProblemExample::from_code(ProblemCode::RequestActingForStatementNotAccepted),
            ],
        ),
        ("401", vec![AUTHENTICATION_REFUSAL_EXAMPLE]),
        ("403", vec![PROFILE_NOT_AUTHORIZED]),
        (
            "404",
            vec![ProblemExample::from_code(ProblemCode::ResourceNotFound)],
        ),
        (
            "415",
            vec![ProblemExample::from_code(ProblemCode::UnsupportedMediaType)],
        ),
        (
            "503",
            vec![
                ProblemExample::from_code(ProblemCode::ServiceUnavailable),
                ProblemExample::from_code(ProblemCode::SourceUnavailable),
            ],
        ),
        (
            "504",
            vec![ProblemExample::from_code(ProblemCode::RequestTimeout)],
        ),
    ]);
    if capabilities.acting_for_mode.accepts_statement() {
        responses
            .entry("400")
            .or_default()
            .push(ProblemExample::from_code(
                ProblemCode::RequestActingForStatementRequired,
            ));
    }
    if kind == ActionRouteKind::Invoke {
        responses
            .entry("400")
            .or_default()
            .push(ProblemExample::from_code(
                ProblemCode::IdempotencyKeyInvalid,
            ));
    }
    if matches!(
        kind,
        ActionRouteKind::Availability | ActionRouteKind::Invoke
    ) && capabilities.may_require_access_reason
    {
        responses
            .entry("400")
            .or_default()
            .push(ProblemExample::from_code(
                ProblemCode::RequestAccessReasonRequired,
            ));
    }
    if capabilities.may_fail_field_encryption {
        responses
            .entry("503")
            .or_default()
            .push(ProblemExample::from_code(
                ProblemCode::RuntimeFieldEncryptionUnavailable,
            ));
    }
    if kind == ActionRouteKind::Invoke {
        if !action.execution.is_proposal() {
            if !action.evidence.is_empty() || !action.commit_evidence.is_empty() {
                responses
                    .entry("503")
                    .or_default()
                    .push(ProblemExample::from_code(ProblemCode::ActionEvidenceFailed));
            }
            if let Some(handler) = &action.handler {
                responses.insert(
                    "500",
                    vec![ProblemExample::from_code(ProblemCode::ActionHandlerFailed)],
                );
                if !handler.refusals.is_empty() {
                    responses.insert("422", Vec::new());
                }
            }
        }
        let mut conflict_problems = vec![
            ProblemExample::from_code(ProblemCode::MutationConflict),
            ProblemExample::from_code(ProblemCode::IdempotencyConflict),
        ];
        if action.supports_receipt_lookup(kind) {
            conflict_problems.push(ProblemExample::from_code(ProblemCode::ActionReceiptAbsent));
        }
        if capabilities.acting_for_mode != ActingForHeaderMode::None {
            conflict_problems.push(ProblemExample::from_code(
                ProblemCode::ActingForTargetOutsideParty,
            ));
            if capabilities.may_transfer_acting_for {
                conflict_problems.push(ProblemExample::from_code(
                    ProblemCode::ActingForTransferRefused,
                ));
            }
        }
        if capabilities.may_overlap_membership_validity {
            conflict_problems.push(ProblemExample::from_code(
                ProblemCode::MembershipValidityOverlap,
            ));
        }
        if capabilities.may_fail_hierarchy {
            for code in [
                ProblemCode::HierarchyCycle,
                ProblemCode::HierarchyTooDeep,
                ProblemCode::HierarchyMoveTooLarge,
            ] {
                conflict_problems.push(ProblemExample::from_code(code));
            }
        }
        if !action.execution.is_proposal() && !action.attachments.is_empty() {
            conflict_problems.push(ProblemExample::from_code(
                ProblemCode::AttachmentSlotWriteOnce,
            ));
        }
        responses.insert("409", conflict_problems);
        responses.insert(
            "410",
            vec![ProblemExample::from_code(ProblemCode::IdempotencyExpired)],
        );
        let mut precondition_problems =
            vec![ProblemExample::from_code(ProblemCode::PreconditionFailed)];
        if capabilities.may_fail_guard {
            precondition_problems
                .insert(0, ProblemExample::from_code(ProblemCode::ActionGuardFailed));
        }
        responses.insert("412", precondition_problems);
        if capabilities.may_fail_field_rule {
            responses
                .entry("422")
                .or_default()
                .push(ProblemExample::from_code(ProblemCode::FieldRuleFailed));
        }
        if !action.execution.is_proposal() && !action.attachments.is_empty() {
            responses.insert(
                "413",
                vec![ProblemExample::from_code(ProblemCode::AttachmentTooLarge)],
            );
            responses
                .entry("415")
                .or_default()
                .push(ProblemExample::from_code(
                    ProblemCode::AttachmentContentType,
                ));
            responses
                .entry("422")
                .or_default()
                .push(ProblemExample::from_code(
                    ProblemCode::AttachmentDigestMismatch,
                ));
        }
    }
    if capabilities.acting_for_mode != ActingForHeaderMode::None {
        responses
            .entry("403")
            .or_default()
            .push(ProblemExample::from_code(ProblemCode::ActingForNotHeld));
    }
    if capabilities.may_refuse_write {
        responses
            .entry("403")
            .or_default()
            .push(WRITE_OUTSIDE_BOUNDARY);
    }
    responses
}

fn action_route_kind_name(kind: ActionRouteKind) -> &'static str {
    match kind {
        ActionRouteKind::Availability => "availability",
        ActionRouteKind::Invoke => "invoke",
        ActionRouteKind::TargetConditions => "target-conditions",
    }
}

pub(crate) fn field_value_schema(field_type: &FieldTypeSource, nullable: bool) -> Value {
    let schema = field_schema(field_type);
    if nullable {
        json!({"anyOf": [schema, {"type": "null"}]})
    } else {
        schema
    }
}

pub(crate) fn field_schema(field_type: &FieldTypeSource) -> Value {
    match field_type {
        FieldTypeSource::Boolean => json!({"type": "boolean"}),
        FieldTypeSource::String {
            min_length,
            max_length,
        } => json!({
            "type": "string",
            "minLength": min_length,
            "maxLength": max_length,
        }),
        FieldTypeSource::Text { max_length } => json!({
            "type": "string",
            "maxLength": max_length,
        }),
        FieldTypeSource::Int64 => json!({
            "type": "integer",
            "format": "int64",
        }),
        FieldTypeSource::Decimal {
            precision,
            scale,
            minimum,
            maximum,
        } => {
            let mut schema = json!({
                "type": "string",
                "pattern": decimal_pattern(*precision, *scale),
                "x-registry-decimalPrecision": precision,
                "x-registry-decimalScale": scale,
            });
            let object = schema.as_object_mut().expect("decimal schema is an object");
            if let Some(minimum) = minimum {
                object.insert(
                    "x-registry-decimalMinimum".to_owned(),
                    Value::String(minimum.clone()),
                );
            }
            if let Some(maximum) = maximum {
                object.insert(
                    "x-registry-decimalMaximum".to_owned(),
                    Value::String(maximum.clone()),
                );
            }
            schema
        }
        FieldTypeSource::Date => json!({"type": "string", "format": "date"}),
        FieldTypeSource::Timestamp => json!({"type": "string", "format": "date-time"}),
        FieldTypeSource::Uuid | FieldTypeSource::Reference { .. } => {
            json!({"type": "string", "format": "uuid"})
        }
        FieldTypeSource::VocabularyCode { vocabulary, values } => json!({
            "type": "string",
            "enum": values,
            "x-registry-vocabulary": vocabulary,
        }),
        FieldTypeSource::Crs84Point { precision, bbox } => {
            let mut schema = json!({
                "type": "object",
                "description": "CRS84 GeoJSON Point with coordinates in [longitude, latitude] order.",
                "additionalProperties": false,
                "properties": {
                    "type": {"const": "Point"},
                    "coordinates": {
                        "type": "array",
                        "prefixItems": [
                            {"type": "number", "minimum": -180, "maximum": 180},
                            {"type": "number", "minimum": -90, "maximum": 90}
                        ],
                        "items": false,
                        "minItems": 2,
                        "maxItems": 2
                    }
                },
                "required": ["type", "coordinates"],
                "x-registry-coordinateReferenceSystem": "CRS84",
                "x-registry-coordinatePrecision": precision,
            });
            if let Some(bbox) = bbox {
                schema
                    .as_object_mut()
                    .expect("point schema is an object")
                    .insert("x-registry-bbox".to_owned(), json!(bbox));
            }
            schema
        }
        FieldTypeSource::Crs84Polygon {
            precision,
            bbox,
            max_positions,
        } => {
            let position = json!({
                "type": "array",
                "prefixItems": [
                    {"type": "number", "minimum": -180, "maximum": 180},
                    {"type": "number", "minimum": -90, "maximum": 90}
                ],
                "items": false,
                "minItems": 2,
                "maxItems": 2
            });
            let ring = json!({
                "type": "array",
                "items": position,
                "minItems": 4,
                "maxItems": max_positions
            });
            let polygon_coordinates = json!({
                "type": "array",
                "items": ring,
                "minItems": 1,
                "maxItems": max_positions / 4
            });
            let mut schema = json!({
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "type": {"const": "Polygon"},
                            "coordinates": polygon_coordinates.clone()
                        },
                        "required": ["type", "coordinates"]
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "properties": {
                            "type": {"const": "MultiPolygon"},
                            "coordinates": {
                                "type": "array",
                                "items": polygon_coordinates,
                                "minItems": 1,
                                "maxItems": max_positions / 4
                            }
                        },
                        "required": ["type", "coordinates"]
                    }
                ],
                "description": "CRS84 GeoJSON Polygon or MultiPolygon with positions in [longitude, latitude] order. Rings are closed and contain at least four positions.",
                "x-registry-coordinateReferenceSystem": "CRS84",
                "x-registry-coordinatePrecision": precision,
                "x-registry-maximumPositions": max_positions
            });
            if let Some(bbox) = bbox {
                schema
                    .as_object_mut()
                    .expect("polygon schema is an object")
                    .insert("x-registry-bbox".to_owned(), json!(bbox));
            }
            schema
        }
        FieldTypeSource::Structured { max_bytes, schema } => {
            let mut schema = schema.clone();
            schema
                .as_object_mut()
                .expect("validated structured schema is an object")
                .insert("x-registry-maxBytes".to_owned(), json!(max_bytes));
            schema
        }
    }
}

pub(crate) fn decimal_pattern(precision: u8, scale: u8) -> String {
    let integer_digits = precision - scale;
    let integer = if integer_digits == 0 {
        "0".to_owned()
    } else {
        format!("(0|[1-9][0-9]{{0,{}}})", integer_digits - 1)
    };
    if scale == 0 {
        format!("^-?{integer}$")
    } else {
        format!("^-?{integer}\\.[0-9]{{{scale}}}$")
    }
}

struct OpenApiDocumentInput<'a> {
    registry_id: &'a str,
    version: &'a str,
    entities: &'a BTreeMap<String, CompiledEntity>,
    routes: &'a CompiledRouteInventory,
    actions: &'a CompiledActionInventory,
    query: &'a CompiledQueryInventory,
    schemas: &'a BTreeMap<String, Value>,
    statistical_datasets: &'a BTreeMap<String, CompiledStatisticalDataset>,
    external_views: &'a crate::external_views::CompiledExternalViews,
}

fn openapi_document(input: OpenApiDocumentInput<'_>) -> Result<Value, Diagnostic> {
    let OpenApiDocumentInput {
        registry_id,
        version,
        entities,
        routes,
        actions,
        query,
        schemas,
        statistical_datasets,
        external_views,
    } = input;
    let mut paths = Map::new();
    let mut input_schemas = Map::new();
    let mut has_access_log = false;
    let has_proposal_actions = actions
        .actions
        .iter()
        .any(|action| action.execution.is_proposal());
    for route in &routes.routes {
        // An import grant is exercised only through the ingestion-run surface,
        // appended by `ingestion_artifacts::append_static_openapi`.
        if route.operation == Operation::Import {
            continue;
        }
        let entity = entities
            .get(&route.entity_id)
            .expect("compiled route refers to a compiled entity");
        let response_entity = response_entity_for_route(route, entities);
        let path_entry = paths
            .entry(route.path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(operations) = path_entry else {
            unreachable!("OpenAPI path entries are objects")
        };
        let request_schema_ref = openapi_input_schema_id(&entity.id, route.operation);
        if matches!(route.operation, Operation::Create | Operation::Batch) {
            let writable_fields = create_writable_fields_for_route(route, entity);
            input_schemas.insert(
                request_schema_ref.clone(),
                openapi_entity_input_schema(entity, Some(&writable_fields)),
            );
        }
        let spec = OpenApiOperationSpec {
            registry_identifier: registry_id,
            route,
            entity,
            entities,
            response_entity,
            query,
            schema_ref: &response_entity.id,
            request_schema_ref: &request_schema_ref,
            readable_fields: None,
            access_profiles: OpenApiAccessProfiles::All,
            proposal_links: has_proposal_actions,
            inline_actions: route_reports_actions(route, entity, response_entity, actions),
        };
        operations.insert(
            method_name(route.method).to_owned(),
            openapi_operation(spec),
        );
        append_batch_get_openapi(&mut paths, spec);
        if route.operation == Operation::Get
            && read_path_for_route(route, entity).is_none()
            && entity.access_log.is_some()
        {
            let path = paths
                .entry(access_log_path(route))
                .or_insert_with(|| Value::Object(Map::new()));
            path.as_object_mut()
                .expect("OpenAPI path entries are objects")
                .insert(
                    "get".to_owned(),
                    openapi_access_log_operation(
                        route,
                        entity,
                        entities,
                        OpenApiAccessProfiles::All,
                    ),
                );
            has_access_log = true;
        }
        if route.operation == Operation::Get && read_path_for_route(route, entity).is_none() {
            for slot in entity.attachments.values() {
                if record_attachment_profiles(route, entity, &slot.id).is_empty() {
                    continue;
                }
                paths
                    .entry(record_attachment_path(route, &slot.id))
                    .or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut()
                    .expect("OpenAPI path entries are objects")
                    .insert(
                        "get".to_owned(),
                        openapi_record_attachment_operation(
                            route,
                            entity,
                            entities,
                            slot,
                            OpenApiAccessProfiles::All,
                        ),
                    );
            }
        }
    }

    let mut has_immediate_actions = false;
    for action in actions.public_actions() {
        has_immediate_actions = true;
        input_schemas.insert(
            openapi_action_input_schema_id(&action.id),
            openapi_action_input_schema(action),
        );
        if action.condition_route.is_some() {
            input_schemas.insert(
                openapi_action_condition_request_schema_id(&action.id),
                openapi_action_condition_request_schema(action),
            );
            input_schemas.insert(
                openapi_action_condition_response_schema_id(&action.id),
                openapi_action_condition_response_schema(action),
            );
        }
        if action_has_availability(action) {
            input_schemas.insert(
                openapi_action_availability_request_schema_id(&action.id),
                openapi_action_availability_request_schema(action),
            );
            input_schemas.insert(
                openapi_action_availability_response_schema_id(&action.id),
                openapi_action_availability_response_schema(action),
            );
        }
        input_schemas.insert(
            openapi_action_response_schema_id(&action.id),
            openapi_action_response_schema(action, entities, None),
        );
    }
    for route in &actions.routes {
        let action = actions
            .actions
            .iter()
            .find(|action| action.id == route.action_id)
            .expect("compiled action route refers to a compiled action");
        let path_entry = paths
            .entry(route.path.clone())
            .or_insert_with(|| Value::Object(Map::new()));
        let Value::Object(operations) = path_entry else {
            unreachable!("OpenAPI path entries are objects")
        };
        operations.insert(
            method_name(route.method).to_owned(),
            openapi_action_operation(route, action, entities, OpenApiAccessProfiles::All),
        );
    }
    append_proposal_openapi(&mut paths, actions, entities, None)?;
    crate::external_view_artifacts::append(
        &mut paths,
        external_views,
        |profile, entity, _, operation| {
            entities
                .get(entity)
                .and_then(|entity| entity.access_profiles.get(profile))
                .is_some_and(|access| access.operations.contains(&operation))
        },
    );
    let mut component_schemas: Map<String, Value> = schemas
        .iter()
        .map(|(id, schema)| (id.clone(), schema.clone()))
        .collect();
    component_schemas.extend(input_schemas);
    if has_access_log {
        component_schemas.insert(
            ACCESS_LOG_RESPONSE_SCHEMA_ID.to_owned(),
            openapi_access_log_response_schema(),
        );
    }
    let has_record_schemas = routes.routes.iter().any(|route| {
        !matches!(
            route.operation,
            Operation::Invoke | Operation::Start | Operation::Import | Operation::Reference
        ) && schemas.contains_key(&response_entity_for_route(route, entities).id)
    });
    let has_registry_metadata = routes.routes.iter().any(|route| {
        !matches!(
            route.operation,
            Operation::Invoke | Operation::Start | Operation::Import | Operation::Reference
        ) && response_entity_for_route(route, entities)
            .primary_dataset
            .is_some()
    }) || !actions.routes.is_empty()
        || actions.actions.iter().any(|action| {
            matches!(
                &action.execution,
                crate::model::CompiledActionExecution::Proposal { proposal }
                    if !proposal.permissions.is_empty()
            )
        })
        || statistical_datasets.values().any(|dataset| {
            dataset.access_profiles.keys().any(|profile| {
                !crate::statistical_artifacts::statistical_dataset_operations(dataset, profile)
                    .is_empty()
            })
        });
    append_probe_openapi(&mut paths, &mut component_schemas);
    append_discovery_openapi(
        &mut paths,
        &mut component_schemas,
        has_record_schemas,
        has_registry_metadata,
    );
    append_gis_metadata_openapi(&mut paths, &mut component_schemas);
    let gis_collections = compiled_gis_collection_targets(entities, routes, query);
    append_gis_collection_openapi(&mut paths, &mut component_schemas, &gis_collections);
    append_review_completion_openapi(&mut paths, &mut component_schemas);
    append_mandate_check_openapi(&mut paths);
    append_acting_for_parties_openapi(&mut paths, &mut component_schemas);
    crate::statistical_artifacts::append_statistics_openapi(
        &mut paths,
        &mut component_schemas,
        statistical_datasets,
        statistical_datasets,
        false,
    );
    crate::ingestion_artifacts::append_static_openapi(
        entities,
        routes,
        &mut paths,
        &mut component_schemas,
    );
    Ok(json!({
        "openapi": "3.1.0",
        "info": {"title": registry_id, "version": version},
        "paths": paths,
        "components": openapi_components(component_schemas, has_immediate_actions)
    }))
}

/// The most Records one batch Get reads.
pub(crate) const MAXIMUM_BATCH_GET_IDS: usize = 100;
/// The most one batch Get answers, over all of its Records.
pub(crate) const MAXIMUM_BATCH_GET_RESPONSE_BYTES: usize = 8 * 1024 * 1024;

pub(crate) fn append_batch_get_openapi(
    paths: &mut Map<String, Value>,
    spec: OpenApiOperationSpec<'_>,
) {
    let Some(path) = spec.route.batch_get_path() else {
        return;
    };
    let id = json!({"type":"string","format":"uuid"});
    let record = single_response_schema(spec, record_member_schema(spec), false);
    let response = json!({"type":"object","additionalProperties":false,"required":["items"],
    "properties":{"items":{"type":"array","minItems":1,"maxItems":MAXIMUM_BATCH_GET_IDS,"items":{"oneOf":[
        {"type":"object","additionalProperties":false,"required":["id","record"],
            "properties":{"id":id,"record":record}},
        {"type":"object","additionalProperties":false,"required":["id","problem"],
            "properties":{"id":id,"problem":{"type":"object","additionalProperties":false,
                "required":["code"],"properties":{"code":{"const":"resource.not-found"}}}}}
    ]}}}});
    let mut responses = operation_responses(spec);
    responses["200"] = success_response(
        "Exact reads returned in request order",
        StatusResponseHeaders::NoStore,
        response,
    );
    responses["415"] = record_profile_problem_response(
        "Send the request body as application/json.",
        "415",
        ProblemExample {
            code: "unsupported.media-type",
            detail: "The request media type is not supported.",
        },
    );
    let mut parameters = vec![
        header_parameter("traceparent", false, traceparent_schema(),
            "Optional W3C trace context. Responses carry Registry trace context for the request."),
        access_profile_parameter(),
        header_parameter("Registry-Access-Reason", false,
            json!({"type":"string","minLength":1,"maxLength":684,"pattern":"^[A-Za-z0-9_-]+$"}),
            "Access reason as unpadded base64url UTF-8. Supply it when the selected profile requires a reason."),
    ];
    let acting_for_mode = record_route_acting_for_summary(
        spec.route,
        spec.entity,
        spec.entities,
        spec.access_profiles,
    )
    .header_mode(record_accepts_statements(spec.route, spec.entity), false);
    append_acting_for_headers(&mut parameters, &mut responses, acting_for_mode);
    let mut operation = json!({
        "operationId": format!("{}.many", spec.route.id),
        "description":format!(
            "Read up to {MAXIMUM_BATCH_GET_IDS} distinct Records under the selected Get grant. Missing and concealed Records share one per-item problem code. Send each ID as a lowercase UUID with hyphens, the spelling BReg returns; any other spelling is refused. The answer holds at most {} MiB. A larger one is refused as a whole with source.unavailable: split the IDs over more requests.",
            MAXIMUM_BATCH_GET_RESPONSE_BYTES / (1024 * 1024)
        ),
        "security":bearer_security(),
        "x-registry-recordType":spec.entity.id,
        "x-registry-operation":"get_many",
        "parameters":parameters,
        "requestBody":{"required":true,"content":{"application/json":{"schema":{
            "type":"object","additionalProperties":false,"required":["ids"],
            "properties":{"ids":{"type":"array","items":id,"minItems":1,"maxItems":MAXIMUM_BATCH_GET_IDS,"uniqueItems":true}}
        }}}},
        "responses":responses
    });
    match spec.access_profiles {
        OpenApiAccessProfiles::All => {
            operation["x-registry-accessProfiles"] = json!(spec.route.access_profiles)
        }
        OpenApiAccessProfiles::Selected(profile) => {
            operation["x-registry-accessProfile"] = json!(profile)
        }
        OpenApiAccessProfiles::Admitted(profiles) => {
            operation["x-registry-accessProfiles"] = json!(profiles)
        }
    }
    paths.entry(path).or_insert_with(|| json!({}))["post"] = operation;
}

pub(crate) const ACCESS_LOG_RESPONSE_SCHEMA_ID: &str = "SubjectAccessLogPage";

pub(crate) fn access_log_path(route: &CompiledRoute) -> String {
    format!("{}/access-log", route.path)
}

pub(crate) fn openapi_access_log_operation(
    route: &CompiledRoute,
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Value {
    debug_assert_eq!(route.operation, Operation::Get);
    debug_assert!(entity.access_log.is_some());
    let mut operation = Map::from_iter([
        (
            "operationId".to_owned(),
            json!(format!("{}.access-log", route.id)),
        ),
        ("x-registry-recordType".to_owned(), json!(entity.id)),
        ("x-registry-operation".to_owned(), json!("access_log")),
        (
            "x-registry-responseShape".to_owned(),
            json!("BRegSubjectAccessLogV1"),
        ),
        (
            "description".to_owned(),
            json!(
                "Return the subject-facing access history for this record. The selected profile must currently grant get, and the record's configured subject field must exactly match the verified principal. Other records are concealed as 404."
            ),
        ),
        ("security".to_owned(), json!([{"bearerAuth": []}])),
    ]);
    match access_profiles {
        OpenApiAccessProfiles::All => {
            operation.insert(
                "x-registry-accessProfiles".to_owned(),
                json!(route.access_profiles),
            );
        }
        OpenApiAccessProfiles::Selected(profile) => {
            operation.insert("x-registry-accessProfile".to_owned(), json!(profile));
        }
        OpenApiAccessProfiles::Admitted(profiles) => {
            operation.insert("x-registry-accessProfiles".to_owned(), json!(profiles));
        }
    }
    let mut parameters = vec![
        path_parameter(
            "record_id",
            json!({"type": "string", "format": "uuid"}),
            "Canonical record UUID owned by the verified subject.",
        ),
        header_parameter(
            "traceparent",
            false,
            traceparent_schema(),
            "Optional W3C trace context. Responses carry Registry trace context for the request.",
        ),
        access_profile_parameter(),
        query_parameter(
            "limit",
            false,
            false,
            json!({"type": "integer", "minimum": 1, "maximum": 100, "default": 50}),
            "Maximum visible access events returned in this page.",
        ),
        query_parameter(
            "cursor",
            false,
            false,
            json!({"type": "string", "format": "uuid"}),
            "Opaque event cursor from the preceding page, scoped to this record and verified subject.",
        ),
    ];
    let mut responses = json!({
        "200": {
            "description": "Subject-facing access events returned",
            "headers": {
                "traceparent": traceparent_header("Trace context for this response."),
                "Cache-Control": no_store_header()
            },
            "content": {
                "application/json": {
                    "schema": {"$ref": format!("#/components/schemas/{ACCESS_LOG_RESPONSE_SCHEMA_ID}")}
                }
            }
        },
        "400": record_profile_problem_response("The query or cursor is invalid, or profile selection is ambiguous.", "400", ACCESS_PROFILE_AMBIGUOUS),
        "403": record_profile_problem_response(PROFILE_NOT_AUTHORIZED.detail, "403", PROFILE_NOT_AUTHORIZED),
        "404": record_detail_problem_response("The record or subject-owned access log was not found."),
        "503": record_detail_problem_response("The subject access-log service is unavailable.")
    });
    let acting_for_mode = record_route_acting_for_summary(route, entity, entities, access_profiles)
        .header_mode(record_accepts_statements(route, entity), false);
    append_acting_for_headers(&mut parameters, &mut responses, acting_for_mode);
    operation.insert("parameters".to_owned(), Value::Array(parameters));
    operation.insert("responses".to_owned(), responses);
    Value::Object(operation)
}

pub(crate) fn record_attachment_path(route: &CompiledRoute, slot_id: &str) -> String {
    format!("{}/attachments/{slot_id}", route.path)
}

/// The route's profiles whose `readableAttachments` grant names the slot.
pub(crate) fn record_attachment_profiles<'a>(
    route: &'a CompiledRoute,
    entity: &CompiledEntity,
    slot_id: &str,
) -> Vec<&'a String> {
    route
        .access_profiles
        .iter()
        .filter(|profile| {
            entity
                .access_profiles
                .get(profile.as_str())
                .is_some_and(|grant| grant.readable_attachments.contains(slot_id))
        })
        .collect()
}

/// The download of one record slot. With every profile, it names only the
/// profiles whose grant reads the slot.
pub(crate) fn openapi_record_attachment_operation(
    route: &CompiledRoute,
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    slot: &crate::model::CompiledRecordAttachmentSlot,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Value {
    debug_assert_eq!(route.operation, Operation::Get);
    let mut operation = Map::from_iter([
        (
            "operationId".to_owned(),
            json!(format!("{}.attachment.{}", route.id, slot.id)),
        ),
        ("x-registry-recordType".to_owned(), json!(entity.id)),
        ("x-registry-operation".to_owned(), json!("attachment")),
        ("x-registry-attachmentSlot".to_owned(), json!(slot.id)),
        (
            "description".to_owned(),
            json!(
                "Download the file in this record slot. The selected profile must grant get on the record type and name the slot in readableAttachments. The record must be visible to it as on get. A record outside the caller's authority, an unknown record and an empty slot all answer 404."
            ),
        ),
        ("security".to_owned(), json!([{"bearerAuth": []}])),
    ]);
    let reaching_profiles = match access_profiles {
        OpenApiAccessProfiles::All => {
            let profiles = record_attachment_profiles(route, entity, &slot.id);
            operation.insert("x-registry-accessProfiles".to_owned(), json!(profiles));
            profiles.into_iter().map(String::as_str).collect::<Vec<_>>()
        }
        OpenApiAccessProfiles::Selected(profile) => {
            operation.insert("x-registry-accessProfile".to_owned(), json!(profile));
            vec![profile]
        }
        OpenApiAccessProfiles::Admitted(profiles) => {
            let profiles = profiles
                .iter()
                .filter(|profile| {
                    entity
                        .access_profiles
                        .get(profile.as_str())
                        .is_some_and(|grant| grant.readable_attachments.contains(&slot.id))
                })
                .map(String::as_str)
                .collect::<Vec<_>>();
            operation.insert("x-registry-accessProfiles".to_owned(), json!(profiles));
            profiles
        }
    };
    let mut parameters = vec![
        path_parameter(
            "record_id",
            json!({"type": "string", "format": "uuid"}),
            "Canonical record UUID.",
        ),
        header_parameter(
            "traceparent",
            false,
            traceparent_schema(),
            "Optional W3C trace context. Responses carry Registry trace context for the request.",
        ),
        access_profile_parameter(),
    ];
    let content = slot
        .content_types
        .iter()
        .map(|media_type| {
            (
                media_type.clone(),
                json!({"schema": {"type": "string", "format": "binary", "maxLength": slot.maximum_bytes}}),
            )
        })
        .collect::<Map<_, _>>();
    let mut responses = json!({
        "200": {
            "description": "The stored file, with the media type and SHA-256 digest recorded when it was attached",
            "headers": {
                "traceparent": traceparent_header("Trace context for this response."),
                "Cache-Control": no_store_header(),
                "Content-Disposition": {"schema": {"const": crate::attachment::DOWNLOAD_CONTENT_DISPOSITION}},
                "X-Content-Type-Options": {"schema": {"const": "nosniff"}},
                "Repr-Digest": {
                    "description": "RFC 9530 SHA-256 digest of the stored bytes.",
                    "schema": {"type": "string", "pattern": "^sha-256=:[A-Za-z0-9+/]{43}=:$"}
                }
            },
            "content": content
        },
        "400": record_profile_problem_response("The query is invalid or profile selection is ambiguous.", "400", ACCESS_PROFILE_AMBIGUOUS),
        "403": record_profile_problem_response(PROFILE_NOT_AUTHORIZED.detail, "403", PROFILE_NOT_AUTHORIZED),
        "404": record_detail_problem_response("The record or its file was not found."),
        "503": record_detail_problem_response("The record attachment service is unavailable.")
    });
    let acting_for_mode = record_acting_for_summary(entity, entities, reaching_profiles)
        .header_mode(record_accepts_statements(route, entity), false);
    append_acting_for_headers(&mut parameters, &mut responses, acting_for_mode);
    operation.insert("parameters".to_owned(), Value::Array(parameters));
    operation.insert("responses".to_owned(), responses);
    Value::Object(operation)
}

fn record_profile_problem_response(
    description: &str,
    status: &str,
    example: ProblemExample,
) -> Value {
    let mut response = record_detail_problem_response(description);
    response["content"]["application/problem+json"]["examples"][example.code]["value"] =
        problem_example(status, example.code, example.detail);
    response
}

fn record_detail_problem_response(description: &str) -> Value {
    json!({
        "description": description,
        "headers": {
            "traceparent": traceparent_header("Trace context for this problem response."),
            "Cache-Control": no_store_header()
        },
        "content": {
            "application/problem+json": {
                "schema": {"$ref": "#/components/schemas/Problem"}
            }
        }
    })
}

pub(crate) fn openapi_access_log_response_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["events", "nextCursor"],
        "properties": {
            "events": {
                "type": "array",
                "maxItems": 100,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": [
                        "id", "accessedAt", "requester", "serviceClient", "purpose",
                        "operationId", "visibleAfter", "exemptionReason", "accessReason",
                        "accessKind"
                    ],
                    "properties": {
                        "id": {"type": "string", "format": "uuid"},
                        "accessedAt": {"type": "string", "format": "date-time"},
                        "requester": {"type": "string", "minLength": 1, "maxLength": 512},
                        "serviceClient": {"type": ["string", "null"], "minLength": 1, "maxLength": 512},
                        "purpose": {"type": ["string", "null"], "minLength": 1, "maxLength": 512},
                        "operationId": {"type": "string", "minLength": 1, "maxLength": 256},
                        "visibleAfter": {"type": "string", "format": "date-time"},
                        "exemptionReason": {"type": ["string", "null"], "minLength": 1, "maxLength": 256},
                        "accessReason": {"type": ["string", "null"], "minLength": 1, "maxLength": 512},
                        "accessKind": {"type": "string", "enum": ["read", "write"]}
                    }
                }
            },
            "nextCursor": {"type": ["string", "null"], "format": "uuid"}
        }
    })
}

fn health_status_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status"],
        "properties": {
            "status": {"type": "string", "const": "alive"}
        }
    })
}

fn ready_status_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["status", "posture", "developmentSettings"],
        "properties": {
            "status": {"type": "string", "const": "ready"},
            "posture": {
                "type": "string",
                "enum": [
                    registry_platform_config::Posture::Development.as_str(),
                    registry_platform_config::Posture::Production.as_str()
                ]
            },
            "developmentSettings": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["code"],
                    "properties": {
                        "code": {"type": "string"},
                        "pointer": {"type": "string"}
                    }
                }
            }
        }
    })
}

pub(crate) fn append_probe_openapi(
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    let not_ready = crate::problem::ProblemCode::RuntimeNotReady;
    debug_assert_eq!(not_ready.status(), 503);
    let trace_parameter = || {
        vec![header_parameter(
            "traceparent",
            false,
            traceparent_schema(),
            "Optional W3C trace context. Responses carry Registry trace context for the request.",
        )]
    };
    let probe_headers = |trace_description: &str| {
        json!({
            "traceparent": traceparent_header(trace_description),
            "Cache-Control": {
                "description": "Probe responses must not be stored.",
                "schema": {"const": "no-store"}
            }
        })
    };
    let not_ready_examples = Map::from_iter([(
        not_ready.code().to_owned(),
        json!({
            "value": problem_example("503", not_ready.code(), not_ready.description())
        }),
    )]);

    schemas.insert("HealthStatus".to_owned(), health_status_schema());
    schemas.insert("ReadyStatus".to_owned(), ready_status_schema());

    paths.insert(
        "/health".to_owned(),
        json!({
            "get": {
                "operationId": "getHealth",
                "summary": "Report process liveness",
                "description": "Report process liveness without credentials or registry data access.",
                "security": [],
                "parameters": trace_parameter(),
                "responses": {
                    "200": {
                        "description": "Process is alive.",
                        "headers": probe_headers("Trace context for this response."),
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/HealthStatus"},
                                "examples": {
                                    "alive": {"value": {"status": "alive"}}
                                }
                            }
                        }
                    }
                }
            },
            "head": {
                "operationId": "headHealth",
                "summary": "Probe process liveness without a response body",
                "description": "Probe process liveness without credentials or a response body.",
                "security": [],
                "parameters": trace_parameter(),
                "responses": {
                    "200": {
                        "description": "Process is alive. The response body is empty.",
                        "headers": probe_headers("Trace context for this response.")
                    }
                }
            }
        }),
    );

    paths.insert(
        "/ready".to_owned(),
        json!({
            "get": {
                "operationId": "getReady",
                "summary": "Report runtime readiness",
                "description": "Report runtime readiness, declared posture, and any development settings without credentials.",
                "security": [],
                "parameters": trace_parameter(),
                "responses": {
                    "200": {
                        "description": "Runtime is ready.",
                        "headers": probe_headers("Trace context for this response."),
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/ReadyStatus"},
                                "examples": {
                                    "ready": {
                                        "value": {
                                            "status": "ready",
                                            "posture": registry_platform_config::Posture::Production.as_str(),
                                            "developmentSettings": []
                                        }
                                    }
                                }
                            }
                        }
                    },
                    "503": {
                        "description": "Runtime is not ready.",
                        "headers": probe_headers("Trace context for this problem response."),
                        "content": {
                            "application/problem+json": {
                                "schema": {
                                    "allOf": [
                                        {"$ref": "#/components/schemas/Problem"},
                                        {
                                            "type": "object",
                                            "properties": {
                                                "code": {"enum": [not_ready.code()]}
                                            }
                                        }
                                    ]
                                },
                                "examples": not_ready_examples
                            }
                        }
                    }
                }
            },
            "head": {
                "operationId": "headReady",
                "summary": "Probe runtime readiness without a response body",
                "description": "Probe runtime readiness without credentials or a response body.",
                "security": [],
                "parameters": trace_parameter(),
                "responses": {
                    "200": {
                        "description": "Runtime is ready. The response body is empty.",
                        "headers": probe_headers("Trace context for this response.")
                    },
                    "503": {
                        "description": "Runtime is not ready. The response body is empty.",
                        "headers": probe_headers("Trace context for this problem response.")
                    }
                }
            }
        }),
    );
}

fn openapi_document_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["openapi", "info", "servers", "paths", "components"],
        "properties": {
            "openapi": {"type": "string", "const": "3.1.0"},
            "info": {
                "type": "object",
                "additionalProperties": false,
                "required": ["title", "version"],
                "properties": {
                    "title": {"type": "string", "minLength": 1},
                    "version": {"type": "string", "minLength": 1}
                }
            },
            "servers": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["url"],
                    "properties": {
                        "url": {"type": "string", "minLength": 1}
                    }
                }
            },
            "paths": {
                "type": "object",
                "additionalProperties": {"type": "object"}
            },
            "components": {
                "type": "object",
                "additionalProperties": false,
                "required": ["securitySchemes", "schemas"],
                "properties": {
                    "securitySchemes": {
                        "type": "object",
                        "additionalProperties": {"type": "object"}
                    },
                    "schemas": {
                        "type": "object",
                        "additionalProperties": {"type": "object"}
                    }
                }
            }
        }
    })
}

fn record_type_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "$schema",
            "$id",
            "type",
            "additionalProperties",
            "properties",
            "required",
            "x-registry-mutationMode"
        ],
        "properties": {
            "$schema": {
                "type": "string",
                "const": "https://json-schema.org/draft/2020-12/schema"
            },
            "$id": {
                "type": "string",
                "pattern": "^urn:breg:record-type:[a-z][a-z0-9_-]{0,63}$"
            },
            "type": {"type": "string", "const": "object"},
            "additionalProperties": {"type": "boolean", "const": false},
            "properties": {
                "type": "object",
                "additionalProperties": {"type": "object"}
            },
            "required": {
                "type": "array",
                "items": {"type": "string", "minLength": 1}
            },
            "allOf": {
                "type": "array",
                "items": {"type": "object"}
            },
            "x-registry-serverChecked": {
                "type": "array",
                "items": {"type": "string", "minLength": 1}
            },
            "x-registry-mutationMode": {
                "type": "string",
                "enum": ["mutable", "create-only"]
            },
            "x-registry-mutationPolicy": {
                "type": "object",
                "additionalProperties": {"type": "string", "const": "proposal-required"}
            },
            "x-registry-temporal": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "startProperty",
                    "endProperty",
                    "valueKind",
                    "semantics",
                    "route",
                    "nonOverlapScopeProperties"
                ],
                "properties": {
                    "startProperty": {"type": "string", "minLength": 1},
                    "endProperty": {"type": "string", "minLength": 1},
                    "valueKind": {"type": "string", "enum": ["date", "timestamp"]},
                    "semantics": {
                        "type": "string",
                        "enum": [
                            "start-inclusive-end-exclusive",
                            "start-inclusive-last-day-inclusive"
                        ]
                    },
                    "route": {"type": "string", "minLength": 1},
                    "nonOverlapScopeProperties": {
                        "type": "array",
                        "items": {
                            "type": "array",
                            "items": {"type": "string", "minLength": 1}
                        }
                    }
                }
            }
        }
    })
}

fn problem_code_schema(codes: &[&str]) -> Value {
    debug_assert!(!codes.is_empty());
    json!({
        "allOf": [
            {"$ref": "#/components/schemas/Problem"},
            {
                "type": "object",
                "properties": {
                    "code": {"enum": codes}
                }
            }
        ]
    })
}

fn narrowed_problem_response(
    description: &str,
    codes: &[crate::problem::ProblemCode],
    bearer_challenge: bool,
) -> Value {
    debug_assert!(!codes.is_empty());
    let status = codes[0].status();
    debug_assert!(codes.iter().all(|code| code.status() == status));
    let status_text = status.to_string();
    let code_values: Vec<&str> = codes.iter().map(|code| code.code()).collect();
    let examples = codes
        .iter()
        .map(|code| {
            (
                code.code().to_owned(),
                json!({
                    "value": problem_example(&status_text, code.code(), code.description())
                }),
            )
        })
        .collect::<Map<_, _>>();
    let mut headers = Map::from_iter([
        (
            "traceparent".to_owned(),
            traceparent_header("Trace context for this problem response."),
        ),
        ("Cache-Control".to_owned(), no_store_header()),
    ]);
    if bearer_challenge {
        headers.insert("WWW-Authenticate".to_owned(), bearer_challenge_header());
    }
    json!({
        "description": description,
        "headers": headers,
        "content": {
            "application/problem+json": {
                "schema": problem_code_schema(&code_values),
                "examples": examples
            }
        }
    })
}

fn narrowed_authentication_refused_response() -> Value {
    narrowed_problem_response(
        "Authentication is required.",
        &[AUTHENTICATION_REFUSAL_PROBLEM_CODE],
        true,
    )
}

fn registry_engine_version_header() -> Value {
    json!({
        "description": "Engine release version that served this response (same value printed by breg --version). Omitted on concealed 404 and other error responses.",
        "schema": {
            "type": "string",
            "minLength": 1,
            "maxLength": 64,
            "pattern": "^[A-Za-z0-9.+-]+$"
        }
    })
}

fn sha256_digest_schema() -> Value {
    json!({"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"})
}

fn non_empty_string_schema() -> Value {
    json!({"type": "string", "minLength": 1})
}

fn string_list_schema(min_items: Option<u64>) -> Value {
    let mut schema = json!({"type": "array", "items": non_empty_string_schema()});
    if let Some(min) = min_items {
        schema["minItems"] = json!(min);
    }
    schema
}

fn display_source_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "label": {"type": "string"},
            "description": {"type": "string"},
            "titleField": {"type": "string"}
        }
    })
}

fn presentation_source_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "label": {"type": "string"},
            "description": {"type": "string"}
        }
    })
}

fn registry_metadata_record_type_schema() -> Value {
    let non_empty_string = non_empty_string_schema();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "id",
            "datasetIdentifier",
            "route",
            "operations",
            "readableFields",
            "schema",
            "apiName",
            "revision",
            "display"
        ],
        "properties": {
            "id": non_empty_string,
            "datasetIdentifier": non_empty_string,
            "route": non_empty_string,
            "operations": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["operation", "accessProfile", "accessProfiles"],
                    "properties": {
                        "operation": non_empty_string,
                        "accessProfile": non_empty_string,
                        "accessProfiles": string_list_schema(Some(1))
                    }
                }
            },
            "readableFields": string_list_schema(None),
            "schema": {
                "type": "string",
                "pattern": "^/v1/schemas/[a-z][a-z0-9_-]{0,63}$"
            },
            "apiName": non_empty_string,
            "revision": sha256_digest_schema(),
            "display": display_source_schema(),
            "mutationPolicy": {
                "type": "object",
                "additionalProperties": {"type": "string", "const": "proposal-required"}
            },
            "eventRecord": {
                "type": "object",
                "additionalProperties": false,
                "required": ["descriptorVersion", "label", "subjects", "sources", "recordedTime"],
                "properties": {
                    "descriptorVersion": {"type": "integer", "minimum": 1},
                    "label": {"type": "string"},
                    "subjects": {"type": "array", "items": {"type": "object"}},
                    "sources": {"type": "array", "items": {"type": "object"}},
                    "recordedTime": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["source"],
                        "properties": {
                            "source": non_empty_string
                        }
                    },
                    "summary": {"type": "object"},
                    "occurredAt": {"type": "object"},
                    "effective": {"type": "object"},
                    "correction": {"type": "object"},
                    "sourceEventId": {"type": "object"}
                }
            }
        }
    })
}

fn registry_metadata_operation_schema() -> Value {
    let non_empty_string = non_empty_string_schema();
    let string_list = string_list_schema(None);
    let operation_field = json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "id",
            "apiName",
            "label",
            "schema",
            "required",
            "nullable",
            "readOnly",
            "removable"
        ],
        "properties": {
            "id": non_empty_string,
            "apiName": non_empty_string,
            "label": {"type": "string"},
            "schema": {"type": "object"},
            "required": {"type": "boolean"},
            "nullable": {"type": "boolean"},
            "readOnly": {"type": "boolean"},
            "removable": {"type": "boolean"},
            "mayBeWithheld": {"type": "boolean", "const": true},
            "storageValidation": {
                "type": "object",
                "additionalProperties": false,
                "required": ["kind", "pattern"],
                "properties": {
                    "kind": {"type": "string", "const": "postgresql-are"},
                    "pattern": {"type": "string"}
                }
            },
            "reference": {
                "type": "object",
                "additionalProperties": false,
                "required": ["manualEntry", "operations"],
                "properties": {
                    "manualEntry": {"type": "boolean"},
                    "operations": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["operationId", "accessProfile", "labelFields"],
                            "properties": {
                                "operationId": non_empty_string,
                                "accessProfile": non_empty_string,
                                "labelFields": string_list
                            }
                        }
                    },
                    "targetRecordType": non_empty_string,
                    "name": non_empty_string,
                    "cardinality": {
                        "type": "string",
                        "enum": ["one", "optional-one", "many"]
                    },
                    "inverseName": non_empty_string
                }
            },
            "codeLabels": {
                "type": "object",
                "additionalProperties": {"type": "string"}
            }
        }
    });
    let operation_request = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["fieldNames", "queryParameters"],
        "properties": {
            "fieldNames": {"type": "string", "const": "api"},
            "queryParameters": string_list,
            "body": non_empty_string,
            "contentType": non_empty_string,
            "schema": {"type": "object"},
            "idempotencyKeyRequired": {"type": "boolean"},
            "ifMatchRequired": {"type": "boolean"},
            "mutationSemantics": non_empty_string,
            "patchPathPrefix": non_empty_string,
            "patchOperations": string_list,
            "removeSemantics": non_empty_string,
            "maximumItems": {"type": "integer", "minimum": 1},
            "maximumBodyBytes": {"type": "integer", "minimum": 1},
            "allowCreate": {"type": "boolean"},
            "allowPatch": {"type": "boolean"}
        }
    });
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "id",
            "method",
            "path",
            "operation",
            "sourceRecordType",
            "responseRecordType",
            "accessProfile",
            "accessProfiles",
            "requiredCapabilities",
            "recordTypeLabel",
            "identifier",
            "titleFields",
            "fields",
            "readableFields",
            "createWritableFields",
            "patchWritableFields",
            "selectors",
            "query",
            "request"
        ],
        "properties": {
            "id": non_empty_string,
            "method": {"type": "string", "enum": ["DELETE", "GET", "PATCH", "POST"]},
            "path": non_empty_string,
            "operation": non_empty_string,
            "sourceRecordType": non_empty_string,
            "responseRecordType": non_empty_string,
            "trustedFilingDigests":{"type":"array","uniqueItems":true,"items":sha256_digest_schema()},
            "accessProfile": non_empty_string,
            "accessProfiles": string_list_schema(Some(1)),
            "requiredCapabilities": string_list,
            "recordTypeLabel": {"type": "string"},
            "identifier": {
                "type": "object",
                "additionalProperties": false,
                "required": ["apiName", "location"],
                "properties": {
                    "apiName": {"type": "string", "const": "id"},
                    "location": {"type": "string", "const": "envelope"}
                }
            },
            "titleFields": string_list,
            "fields": {"type": "array", "items": operation_field},
            "readableFields": string_list,
            "createWritableFields": string_list,
            "patchWritableFields": string_list,
            "selectors": {"type": "array", "items": {"type": "object"}},
            "query": {"type": ["object", "null"]},
            "request": operation_request,
            "readPath": {
                "type": "object",
                "additionalProperties": false,
                "required": ["id", "label"],
                "properties": {
                    "id": non_empty_string,
                    "label": {"type": "string"}
                }
            },
            "disclosure": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "withhold"],
                    "properties": {
                        "id": non_empty_string,
                        "withhold": {
                            "type": "string",
                            "enum": ["record", "history", "fields"]
                        },
                        "fields": string_list
                    }
                }
            }
        }
    })
}

fn registry_metadata_action_schema() -> Value {
    let non_empty_string = non_empty_string_schema();
    let string_list = string_list_schema(None);
    let action_route = json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "method",
            "path",
            "operationId",
            "requiresIdempotencyKey",
            "inputSchema",
            "responseSchema"
        ],
        "properties": {
            "method": {"type": "string", "const": "POST"},
            "path": non_empty_string,
            "operationId": non_empty_string,
            "requiresIdempotencyKey": {"type": "boolean"},
            "inputSchema": non_empty_string,
            "responseSchema": non_empty_string
        }
    });
    let nullable_action_route = json!({"oneOf": [{"type": "null"}, action_route]});
    let mut attachment_properties = Map::from_iter([
        ("id".to_owned(), json!(non_empty_string)),
        ("required".to_owned(), json!({"type": "boolean"})),
        ("contentTypes".to_owned(), json!(string_list)),
        (
            "maximumBytes".to_owned(),
            json!({"type": "integer", "minimum": 1}),
        ),
    ]);
    attachment_properties.extend(attachment_slot_description_properties());
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "id",
            "apiName",
            "revision",
            "display",
            "execution",
            "inputMode",
            "maximumInputStringBytes",
            "inputs",
            "referenceInputs",
            "requiredConditionKeys",
            "resultEffects",
            "access",
            "routes",
            "bounds"
        ],
        "properties": {
            "id": non_empty_string,
            "apiName": non_empty_string,
            "revision": sha256_digest_schema(),
            "display": display_source_schema(),
            "execution": {
                "type": "object",
                "additionalProperties": false,
                "required": ["mode"],
                "properties": {
                    "mode": {"type": "string", "enum": ["immediate", "proposal"]},
                    "review": {"type": "string", "enum": ["none", "required"]},
                    "application": {"type": "string", "enum": ["manual", "automatic"]}
                }
            },
            "route": non_empty_string,
            "conditionRoute": {"type": ["string", "null"], "minLength": 1},
            "inputMode": {"type": "string", "enum": ["fixed", "handler"]},
            "immediateBinding":{
                "type":"object","additionalProperties":false,
                "required":["version","receiptLookup","targets","approvalDigest"],
                "properties":{
                    "version":{"type":"integer","const":1},
                    "receiptLookup":{"type":"boolean"},
                    "targets":{"type":"object","additionalProperties":non_empty_string},
                    "approvalDigest":{"oneOf":[{"type":"null"},sha256_digest_schema()]}
                }
            },
            "maximumInputStringBytes": {"type": ["integer", "null"], "minimum": 1},
            "inputs": {"type": "array", "items": {"type": "object"}},
            "referenceInputs": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["input", "apiName", "targetRecordType"],
                    "properties": {
                        "input": non_empty_string,
                        "apiName": non_empty_string,
                        "targetRecordType": non_empty_string
                    }
                }
            },
            "requiredConditionKeys": string_list,
            "resultEffects": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["effect", "recordType", "operation"],
                    "properties": {
                        "effect": non_empty_string,
                        "recordType": non_empty_string,
                        "operation": non_empty_string
                    }
                }
            },
            "access": {
                "type": "object",
                "additionalProperties": false,
                "required": ["selectedProfile"],
                "properties": {
                    "selectedProfile": non_empty_string
                }
            },
            "accessProfiles": string_list_schema(Some(1)),
            "routes": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "invoke": action_route,
                    "start": action_route,
                    "targetConditions": nullable_action_route,
                    "availability": nullable_action_route
                }
            },
            "bounds": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "maximumTargets",
                    "maximumFieldMutations",
                    "maximumSnapshotBytes"
                ],
                "properties": {
                    "maximumTargets": {"type": "integer", "minimum": 1},
                    "maximumFieldMutations": {"type": "integer", "minimum": 1},
                    "maximumSnapshotBytes": {"type": "integer", "minimum": 1}
                }
            },
            "attachments": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "required", "contentTypes", "maximumBytes"],
                    "properties": attachment_properties
                }
            },
            "submissionSchema": {
                "type": "object",
                "description": "What Submit requires of a complete submission, over its inputs and the document type of each file."
            },
            "subject": {
                "type": "object",
                "additionalProperties": false,
                "required": ["input"],
                "properties": {
                    "input": non_empty_string
                }
            },
            "writableInputs": string_list,
            "continuesFrom": {
                "description": "The earlier register revisions, newest first, under which a call that was prepared but not sent means the same as under the current one.",
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["registryRevision", "revision"],
                    "properties": {
                        "registryRevision": sha256_digest_schema(),
                        "revision": sha256_digest_schema()
                    }
                }
            },
            "messages": {
                "type": "object",
                "additionalProperties": false,
                "required": ["maximumCount", "maximumTextBytes"],
                "properties": {
                    "maximumCount": {"type": "integer", "minimum": 1},
                    "maximumTextBytes": {"type": "integer", "const": 2000}
                }
            },
            "additionalForms": {
                "type": "object",
                "additionalProperties": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["inputs"],
                    "properties": {
                        "inputs": {"type": "array", "items": {"type": "object"}}
                    }
                }
            }
        }
    })
}

fn registry_metadata_proposals_schema() -> Value {
    let non_empty_string = non_empty_string_schema();
    let string_list = string_list_schema(None);
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["method", "path", "accessProfiles", "get", "actions"],
        "properties": {
            "method": {"type": "string", "const": "GET"},
            "path": {"type": "string", "const": "/v1/proposals"},
            "accessProfiles": string_list,
            "get": {
                "type": "object",
                "additionalProperties": false,
                "required": ["method", "path", "accessProfiles"],
                "properties": {
                    "method": {"type": "string", "const": "GET"},
                    "path": {"type": "string", "const": "/v1/proposals/{proposal_id}"},
                    "accessProfiles": string_list
                }
            },
            "actions": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": [
                        "actionId",
                        "accessProfile",
                        "operations",
                        "readableInputs",
                        "writableInputs",
                        "readableContextFields"
                    ],
                    "properties": {
                        "actionId": non_empty_string,
                        "accessProfile": non_empty_string,
                        "party": {"type": "string", "enum": ["owner", "subject"]},
                        "operations": {
                            "type": "array",
                            "minItems": 1,
                            "items": {
                                "type": "string",
                                "enum": [
                                    "answer",
                                    "get",
                                    "list",
                                    "edit",
                                    "add",
                                    "submit",
                                    "revise",
                                    "cancel",
                                    "apply",
                                    "rebase",
                                    "retry",
                                    "get-review-status",
                                    "get-review-context",
                                    "get-task-grant-context",
                                    "get-application-actor",
                                    "message"
                                ]
                            }
                        },
                        "ownerBindingDigest":{"type":"string","pattern":"^sha256:[a-f0-9]{64}$"},
                        "readableInputs": string_list,
                        "writableInputs": string_list,
                        "readableContextFields": string_list
                    }
                }
            }
        }
    })
}

fn registry_metadata_statistical_dataset_schema() -> Value {
    let non_empty_string = non_empty_string_schema();
    let presentation = presentation_source_schema();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "id",
            "unitType",
            "periodKind",
            "granularity",
            "firstPeriod",
            "dimensions",
            "measures",
            "disclosure",
            "definitionDigest",
            "operations"
        ],
        "properties": {
            "id": non_empty_string,
            "unitType": non_empty_string,
            "periodKind": {"type": "string", "enum": ["flow", "stock"]},
            "granularity": {"type": "string", "enum": ["day", "month", "quarter", "year"]},
            "firstPeriod": non_empty_string,
            "dimensions": {
                "type": "array",
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["field", "vocabulary", "codes"],
                    "properties": {
                        "field": non_empty_string,
                        "vocabulary": non_empty_string,
                        "codes": string_list_schema(Some(1)),
                        "codeLabels": {
                            "type": "object",
                            "description": "The label of each code of a vocabulary dimension. A label is current configuration: it is not part of a stored release and does not change the definition digest. `_U` and the codes of a boolean dimension have none.",
                            "additionalProperties": {"type": "string"}
                        }
                    }
                }
            },
            "measures": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["id", "type"],
                    "properties": {
                        "id": non_empty_string,
                        "type": {
                            "type": "string",
                            "enum": [
                                "count",
                                "distinct-count",
                                "sum",
                                "mean",
                                "ratio",
                                "percentile"
                            ]
                        },
                        "field": non_empty_string,
                        "numerator": non_empty_string,
                        "denominator": non_empty_string,
                        "scale": {"type": "integer", "minimum": 0, "maximum": 38},
                        "percentile": {"type": "integer", "minimum": 1, "maximum": 99},
                        "display": presentation
                    }
                }
            },
            "disclosure": {
                "oneOf": [
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["method", "contributor"],
                        "properties": {
                            "method": {"const": "minimum-count-and-rounding"},
                            "contributor": {
                                "oneOf": [
                                    {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "required": ["type", "field"],
                                        "properties": {
                                            "type": {"const": "field"},
                                            "field": non_empty_string
                                        }
                                    },
                                    {
                                        "type": "object",
                                        "additionalProperties": false,
                                        "required": ["type"],
                                        "properties": {
                                            "type": {"const": "each-record"}
                                        }
                                    }
                                ]
                            }
                        }
                    },
                    {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["method"],
                        "properties": {
                            "method": {"const": "exact-public-values"}
                        }
                    }
                ]
            },
            "definitionDigest": sha256_digest_schema(),
            "operations": {
                "type": "array",
                "minItems": 1,
                "items": {
                    "type": "string",
                    "enum": [
                        "read-live",
                        "read-exact",
                        "list-releases",
                        "list-release-definitions",
                        "read-released-series",
                        "read-latest-release",
                        "read-release-version",
                        "publish-release",
                        "withdraw-release"
                    ]
                }
            },
            "display": presentation
        }
    })
}

fn registry_metadata_schema() -> Value {
    let non_empty_string = non_empty_string_schema();
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "id",
            "version",
            "revision",
            "metadataVersion",
            "recordTypes",
            "operations"
        ],
        "properties": {
            "id": non_empty_string,
            "version": non_empty_string,
            "revision": sha256_digest_schema(),
            "metadataVersion": {"type": "string", "const": "2"},
            "recordTypes": {"type": "array", "items": registry_metadata_record_type_schema()},
            "operations": {"type": "array", "items": registry_metadata_operation_schema()},
            "actions": {
                "type": "array",
                "minItems": 1,
                "items": registry_metadata_action_schema()
            },
            "proposals": registry_metadata_proposals_schema(),
            "statisticalDatasets": {
                "type": "array",
                "minItems": 1,
                "items": registry_metadata_statistical_dataset_schema()
            }
        }
    })
}

pub(crate) fn append_discovery_openapi(
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
    include_record_schema: bool,
    include_registry_metadata: bool,
) {
    use crate::problem::ProblemCode;

    let trace_param = || {
        header_parameter(
            "traceparent",
            false,
            traceparent_schema(),
            "Optional W3C trace context. Responses carry Registry trace context for the request.",
        )
    };
    let access_profile_param = |description: &str| {
        query_parameter(
            "accessProfile",
            false,
            false,
            json!({
                "type": "string",
                "minLength": 1,
                "maxLength": crate::query::MAX_IDENTIFIER_BYTES,
                "pattern": "^[a-z_][a-z0-9_.-]*$"
            }),
            description,
        )
    };
    let acting_for_400 = || {
        narrowed_problem_response(
            "Call context is invalid or Registry-Acting-For headers are malformed or not accepted on discovery routes.",
            &[
                ProblemCode::CallContextInvalid,
                ProblemCode::RequestActingForInvalid,
                ProblemCode::RequestActingForNotApplicable,
                ProblemCode::RequestActingForStatementNotAccepted,
            ],
            false,
        )
    };
    let auth_403 = || {
        narrowed_problem_response(
            "Bearer token admission check failed (for example, client or task-grant restrictions). Authenticated callers with no visible surfaces receive a concealed 404.",
            &[ProblemCode::ProfileNotAuthorized],
            false,
        )
    };

    schemas.insert("OpenApiDocument".to_owned(), openapi_document_schema());
    paths.insert(
        "/openapi.json".to_owned(),
        json!({
            "get": {
                "operationId": "getOpenApiDocument",
                "summary": "Read caller-filtered OpenAPI document",
                "description": "Return the OpenAPI 3.1 document filtered to routes and fields visible to the caller, or a concealed 404 when no surface is visible.",
                "security": bearer_security(),
                "parameters": [
                    trace_param(),
                    access_profile_param(
                        "Optional compiled access profile identifier to narrow discovery. Unknown, unauthorized, or malformed query options return a concealed 404 resource.not-found."
                    )
                ],
                "responses": {
                    "200": success_response(
                        "Caller-filtered OpenAPI 3.1 document.",
                        StatusResponseHeaders::NoStore,
                        json!({"$ref": "#/components/schemas/OpenApiDocument"}),
                    ),
                    "400": acting_for_400(),
                    "401": narrowed_authentication_refused_response(),
                    "403": auth_403(),
                    "404": narrowed_problem_response(
                        "No surface is visible to the caller, the selected accessProfile is unknown or not admitted, or the query string is not accepted.",
                        &[ProblemCode::ResourceNotFound],
                        false,
                    ),
                    "503": narrowed_problem_response(
                        "Authentication key material or OpenAPI assembly is unavailable.",
                        &[ProblemCode::ServiceUnavailable, ProblemCode::SourceUnavailable],
                        false,
                    )
                }
            }
        }),
    );

    if include_registry_metadata {
        schemas.insert("RegistryMetadata".to_owned(), registry_metadata_schema());
        let mut metadata_ok = success_response(
            "Caller-filtered registry metadata v2 document.",
            StatusResponseHeaders::NoStore,
            json!({"$ref": "#/components/schemas/RegistryMetadata"}),
        );
        metadata_ok["headers"]["Registry-Engine-Version"] = registry_engine_version_header();
        paths.insert(
            "/v1/registry".to_owned(),
            json!({
                "get": {
                    "operationId": "getRegistryMetadata",
                    "summary": "Read caller-filtered registry metadata",
                    "description": "Return the caller-filtered registry metadata v2 document for visible record types, operations, actions, proposals, and statistical datasets, or a concealed 404 when no metadata surface is visible.",
                    "security": bearer_security(),
                    "parameters": [
                        trace_param(),
                        access_profile_param(
                            "Optional compiled access profile identifier to narrow metadata discovery. Unknown, unauthorized, or malformed query options return a concealed 404 resource.not-found."
                        )
                    ],
                    "responses": {
                        "200": metadata_ok,
                        "400": acting_for_400(),
                        "401": narrowed_authentication_refused_response(),
                        "403": auth_403(),
                        "404": narrowed_problem_response(
                            "No metadata surface is visible to the caller, the selected accessProfile is unknown or not admitted, or the query string is not accepted.",
                            &[ProblemCode::ResourceNotFound],
                            false,
                        ),
                        "503": narrowed_problem_response(
                            "Authentication key material or the registry database is unavailable.",
                            &[ProblemCode::ServiceUnavailable],
                            false,
                        )
                    }
                }
            }),
        );
    }

    if include_record_schema {
        schemas.insert("RecordTypeSchema".to_owned(), record_type_schema());
        paths.insert(
            "/v1/schemas/{record_type_id}".to_owned(),
            json!({
                "get": {
                    "operationId": "getRecordTypeSchema",
                    "summary": "Read caller-filtered record type schema",
                    "description": "Return the JSON Schema 2020-12 document for one visible record type filtered to the caller's readable fields, or a concealed 404 when the record type is hidden or absent.",
                    "security": bearer_security(),
                    "parameters": [
                        path_parameter(
                            "record_type_id",
                            json!({
                                "type": "string",
                                "minLength": 1,
                                "maxLength": 64,
                                "pattern": "^[a-z][a-z0-9_-]*$"
                            }),
                            "Compiled record type identifier."
                        ),
                        trace_param(),
                        access_profile_param(
                            "Optional compiled access profile identifier to narrow readable fields. Unknown, unauthorized, or malformed query options return a concealed 404 resource.not-found."
                        )
                    ],
                    "responses": {
                        "200": success_response(
                            "Caller-filtered JSON Schema 2020-12 document for the record type.",
                            StatusResponseHeaders::NoStore,
                            json!({"$ref": "#/components/schemas/RecordTypeSchema"}),
                        ),
                        "400": acting_for_400(),
                        "401": narrowed_authentication_refused_response(),
                        "403": auth_403(),
                        "404": narrowed_problem_response(
                            "The record type is hidden or absent, no surface is visible to the caller, or the query string is not accepted.",
                            &[ProblemCode::ResourceNotFound],
                            false,
                        ),
                        "503": narrowed_problem_response(
                            "Authentication key material is unavailable.",
                            &[ProblemCode::ServiceUnavailable],
                            false,
                        )
                    }
                }
            }),
        );
    }
}

const GIS_SERVICE_DESC_MEDIA_TYPE: &str = "application/vnd.oai.openapi+json;version=3.0";
pub(crate) const MAX_GIS_LIMIT: u32 = 10_000;

pub(crate) struct GisCollectionOpenApiTarget<'a> {
    pub(crate) id: String,
    pub(crate) operation: &'a CompiledQueryOperation,
    pub(crate) entity: &'a CompiledEntity,
    pub(crate) readable_fields: BTreeSet<String>,
}

fn gis_collection_id_schema(collection_ids: Option<&[String]>) -> Value {
    let mut schema = json!({
        "type": "string",
        "minLength": 3,
        "maxLength": 129,
        "pattern": "^[a-z][a-z0-9_-]{0,63}\\.[a-z][a-z0-9_-]{0,63}$"
    });
    if let Some(ids) = collection_ids {
        schema["enum"] = json!(ids);
    }
    schema
}

fn gis_trace_param() -> Value {
    header_parameter(
        "traceparent",
        false,
        traceparent_schema(),
        "Optional W3C trace context. Responses carry Registry trace context for the request.",
    )
}

fn gis_format_param(description: &str) -> Value {
    query_parameter(
        "f",
        false,
        false,
        json!({"type": "string", "enum": ["json"]}),
        description,
    )
}

fn gis_access_attribution_header_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 684,
        "pattern": "^[A-Za-z0-9_-]+$"
    })
}

fn gis_ok_headers() -> Value {
    json!({
        "traceparent": traceparent_header("Trace context for this response."),
        "Cache-Control": no_store_header(),
        "Vary": {
            "description": "Responses vary by authorization and accept headers.",
            "schema": {"type": "string", "const": "authorization, accept"}
        }
    })
}

fn gis_auth_403(description: &str) -> Value {
    narrowed_problem_response(
        description,
        &[crate::problem::ProblemCode::ProfileNotAuthorized],
        false,
    )
}

fn gis_unavailable_503(include_field_encryption: bool) -> Value {
    use crate::problem::ProblemCode;

    if include_field_encryption {
        narrowed_problem_response(
            "Authentication key material, listener.publicOrigin, backing storage, or field-encryption key material is unavailable.",
            &[
                ProblemCode::RuntimeFieldEncryptionUnavailable,
                ProblemCode::ServiceUnavailable,
                ProblemCode::SourceUnavailable,
            ],
            false,
        )
    } else {
        narrowed_problem_response(
            "Authentication key material is unavailable or listener.publicOrigin is not configured.",
            &[ProblemCode::ServiceUnavailable, ProblemCode::SourceUnavailable],
            false,
        )
    }
}

fn gis_link_schema(rel_schema: Value, type_schema: Value) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["rel", "type", "href"],
        "properties": {
            "rel": rel_schema,
            "type": type_schema,
            "href": {"type": "string", "format": "uri", "minLength": 1}
        }
    })
}

fn gis_landing_document_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["title", "description", "links", "registry"],
        "properties": {
            "title": non_empty_string_schema(),
            "description": non_empty_string_schema(),
            "links": {
                "type": "array",
                "minItems": 4,
                "maxItems": 4,
                "items": gis_link_schema(
                    json!({"type": "string", "enum": ["self", "data", "conformance", "service-desc"]}),
                    json!({"type": "string", "enum": ["application/json", GIS_SERVICE_DESC_MEDIA_TYPE]}),
                )
            },
            "registry": {
                "type": "object",
                "additionalProperties": false,
                "required": ["profile", "collections"],
                "properties": {
                    "profile": {
                        "type": "string",
                        "enum": [
                            "breg-gis-bounded-crs84-point-bbox-v1",
                            "breg-gis-bounded-crs84-geometry-bbox-v1"
                        ]
                    },
                    "collections": {"type": "integer", "minimum": 0}
                }
            }
        }
    })
}

fn gis_service_description_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["openapi", "info", "servers", "paths", "components"],
        "properties": {
            "openapi": {"type": "string", "const": "3.0.0"},
            "info": {
                "type": "object",
                "additionalProperties": false,
                "required": ["title", "version"],
                "properties": {
                    "title": non_empty_string_schema(),
                    "version": non_empty_string_schema()
                }
            },
            "servers": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["url"],
                    "properties": {
                        "url": {"type": "string", "format": "uri", "minLength": 1}
                    }
                }
            },
            "paths": {
                "type": "object",
                "additionalProperties": {"type": "object"}
            },
            "components": {
                "type": "object",
                "additionalProperties": false,
                "required": ["securitySchemes", "schemas"],
                "properties": {
                    "securitySchemes": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["bearerAuth"],
                        "properties": {
                            "bearerAuth": {
                                "type": "object",
                                "additionalProperties": false,
                                "required": ["type", "scheme", "bearerFormat"],
                                "properties": {
                                    "type": {"type": "string", "const": "http"},
                                    "scheme": {"type": "string", "const": "bearer"},
                                    "bearerFormat": {"type": "string", "const": "JWT"}
                                }
                            }
                        }
                    },
                    "schemas": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["FeatureCollection", "Feature"],
                        "properties": {
                            "FeatureCollection": {"type": "object"},
                            "Feature": {"type": "object"}
                        }
                    }
                }
            }
        }
    })
}

fn gis_conformance_document_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["conformsTo"],
        "properties": {
            "conformsTo": {
                "type": "array",
                "maxItems": 0,
                "items": non_empty_string_schema()
            }
        }
    })
}

fn gis_collection_schema() -> Value {
    let identifier = json!({
        "type": "string",
        "minLength": 1,
        "maxLength": 64,
        "pattern": "^[a-z][a-z0-9_-]{0,63}$"
    });
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["id", "title", "itemType", "links", "registry"],
        "properties": {
            "id": gis_collection_id_schema(None),
            "title": non_empty_string_schema(),
            "itemType": {"type": "string", "const": "feature"},
            "links": {
                "type": "array",
                "minItems": 2,
                "maxItems": 2,
                "items": gis_link_schema(
                    json!({"type": "string", "enum": ["self", "items"]}),
                    json!({"type": "string", "enum": ["application/json", "application/geo+json"]}),
                )
            },
            "registry": {
                "type": "object",
                "additionalProperties": false,
                "required": [
                    "entity",
                    "accessProfile",
                    "geometryField",
                    "pageLimitMaximum",
                    "profile",
                    "fields"
                ],
                "properties": {
                    "entity": identifier.clone(),
                    "accessProfile": identifier.clone(),
                    "geometryField": identifier,
                    "pageLimitMaximum": {"type": "integer", "minimum": 1},
                    "profile": {
                        "type": "string",
                        "enum": [
                            "bounded-crs84-point-bbox",
                            "bounded-crs84-polygon-bbox"
                        ]
                    },
                    "fields": {
                        "type": "array",
                        "items": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["name", "type"],
                            "properties": {
                                "name": non_empty_string_schema(),
                                "type": {
                                    "type": "string",
                                    "enum": [
                                        "boolean",
                                        "string",
                                        "integer",
                                        "number",
                                        "date",
                                        "dateTime",
                                        "geometry",
                                        "array",
                                        "object"
                                    ]
                                }
                            }
                        }
                    }
                }
            }
        }
    })
}

fn gis_collections_document_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["links", "collections"],
        "properties": {
            "links": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": gis_link_schema(
                    json!({"type": "string", "const": "self"}),
                    json!({"type": "string", "const": "application/json"}),
                )
            },
            "collections": {
                "type": "array",
                "items": gis_collection_schema()
            }
        }
    })
}

pub(crate) fn append_gis_metadata_openapi(
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    use crate::problem::ProblemCode;

    let bad_request_400 = || {
        narrowed_problem_response(
            "Query string is not accepted, call context is invalid, or Registry-Acting-For headers are malformed or not accepted on GIS routes.",
            &[
                ProblemCode::CallContextInvalid,
                ProblemCode::QueryInvalid,
                ProblemCode::RequestActingForInvalid,
                ProblemCode::RequestActingForNotApplicable,
                ProblemCode::RequestActingForStatementNotAccepted,
            ],
            false,
        )
    };
    let gis_metadata_get = |operation_id: &str,
                            summary: &str,
                            description: &str,
                            ok_description: &str,
                            media_type: &str,
                            schema_name: &str| {
        json!({
            "get": {
                "operationId": operation_id,
                "summary": summary,
                "description": description,
                "security": bearer_security(),
                "parameters": [
                    gis_trace_param(),
                    gis_format_param(
                        "Optional representation parameter. Only f=json is accepted; any other value or query parameter returns 400 query.invalid."
                    ),
                ],
                "responses": {
                    "200": {
                        "description": ok_description,
                        "headers": gis_ok_headers(),
                        "content": {
                            media_type: {
                                "schema": {"$ref": format!("#/components/schemas/{schema_name}")}
                            }
                        }
                    },
                    "400": bad_request_400(),
                    "401": narrowed_authentication_refused_response(),
                    "403": gis_auth_403(
                        "Bearer token admission check failed (for example, client or task-grant restrictions)."
                    ),
                    "503": gis_unavailable_503(false),
                }
            }
        })
    };

    schemas.insert(
        "GisLandingDocument".to_owned(),
        gis_landing_document_schema(),
    );
    schemas.insert(
        "GisServiceDescription".to_owned(),
        gis_service_description_schema(),
    );
    schemas.insert(
        "GisConformanceDocument".to_owned(),
        gis_conformance_document_schema(),
    );
    schemas.insert(
        "GisCollectionsDocument".to_owned(),
        gis_collections_document_schema(),
    );

    paths.insert(
        "/v1/gis".to_owned(),
        gis_metadata_get(
            "getGisLanding",
            "Read GIS adapter landing document",
            "Return the bounded GIS adapter landing document and links filtered to collections visible to the caller, or 503 source.unavailable when listener.publicOrigin is unset.",
            "Bounded GIS adapter landing document.",
            "application/json",
            "GisLandingDocument",
        ),
    );
    paths.insert(
        "/v1/gis/api".to_owned(),
        gis_metadata_get(
            "getGisServiceDescription",
            "Read GIS adapter OpenAPI 3.0 service description",
            "Return the caller-filtered OpenAPI 3.0 service description for visible GIS collection item routes, or 503 source.unavailable when listener.publicOrigin is unset.",
            "Caller-filtered OpenAPI 3.0 GIS service description.",
            GIS_SERVICE_DESC_MEDIA_TYPE,
            "GisServiceDescription",
        ),
    );
    paths.insert(
        "/v1/gis/conformance".to_owned(),
        gis_metadata_get(
            "getGisConformance",
            "Read GIS adapter conformance declaration",
            "Return an empty conformsTo array because the bounded GIS adapter makes no OGC API Features conformance claim, or 503 source.unavailable when listener.publicOrigin is unset.",
            "Bounded GIS adapter conformance declaration.",
            "application/json",
            "GisConformanceDocument",
        ),
    );
    paths.insert(
        "/v1/gis/collections".to_owned(),
        gis_metadata_get(
            "listGisCollections",
            "List visible GIS collections",
            "Return GIS collection metadata for direct spatial list operations visible to the caller, or 503 source.unavailable when listener.publicOrigin is unset.",
            "Caller-filtered GIS collection inventory.",
            "application/json",
            "GisCollectionsDocument",
        ),
    );
}

fn compiled_gis_collection_targets<'a>(
    entities: &'a BTreeMap<String, CompiledEntity>,
    routes: &CompiledRouteInventory,
    query: &'a CompiledQueryInventory,
) -> Vec<GisCollectionOpenApiTarget<'a>> {
    let mut targets = Vec::new();
    for operation in &query.operations {
        // `gis_collection_id()` already requires `CompiledQueryKind::List`,
        // `read_path.is_none()`, and `spatial.bbox.is_some()`.
        let Some(id) = operation.gis_collection_id() else {
            continue;
        };
        let Some(bbox) = operation.spatial.as_ref().and_then(|s| s.bbox.as_ref()) else {
            continue;
        };
        let has_list_route = routes.routes.iter().any(|route| {
            route.id == operation.route_id
                && route.operation == Operation::List
                && route.query_kind == Some(CompiledQueryKind::List)
        });
        if !has_list_route {
            continue;
        }
        let Some(entity) = entities.get(&operation.entity_id) else {
            continue;
        };
        let Some(profile) = entity.access_profiles.get(&operation.profile_id) else {
            continue;
        };
        let readable_fields: BTreeSet<String> = profile.readable_fields.iter().cloned().collect();
        // The compiler populates `spatial.bbox.geometry_field` directly from
        // `entity.geojson.geometry_field` (`SpatialBboxPermissionSource` has no
        // separate field selector), so bbox filtering and GeoJSON `Feature.geometry`
        // always target the same CRS84 field.
        let Some(geojson) = entity.geojson.as_ref() else {
            continue;
        };
        if bbox.geometry_field != geojson.geometry_field
            || !readable_fields.contains(&geojson.geometry_field)
            || !entity
                .fields
                .get(&geojson.geometry_field)
                .is_some_and(|field| field.field_type.is_crs84_geometry())
        {
            continue;
        }
        targets.push(GisCollectionOpenApiTarget {
            id,
            operation,
            entity,
            readable_fields,
        });
    }
    targets
}

fn gis_feature_collection_schema(targets: &[&GisCollectionOpenApiTarget<'_>]) -> Option<Value> {
    let mut feature_schemas = Vec::new();
    for target in targets {
        let geometry_field = &target.entity.geojson.as_ref()?.geometry_field;
        let projected: BTreeSet<String> = target
            .operation
            .projection_fields
            .iter()
            .filter(|field_id| target.readable_fields.contains(field_id.as_str()))
            .cloned()
            .collect();
        let feature = geojson_feature_schema(
            target.entity,
            geometry_field,
            &projected,
            "Authorized readable fields use their API names. The primary CRS84 geometry appears only in geometry (or null when absent). Registry record metadata is in the registry foreign member.",
        )?;
        if !feature_schemas.contains(&feature) {
            feature_schemas.push(feature);
        }
    }
    let feature_items = match feature_schemas.len() {
        0 => return None,
        1 => feature_schemas.remove(0),
        _ => json!({"anyOf": feature_schemas}),
    };
    Some(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "features", "numberReturned", "registry"],
        "properties": {
            "type": {"const": "FeatureCollection"},
            "features": {"type": "array", "items": feature_items},
            "numberReturned": {"type": "integer", "minimum": 0},
            "registry": {
                "type": "object",
                "additionalProperties": false,
                "required": ["pageInfo"],
                "properties": {
                    "pageInfo": page_info_schema()
                }
            },
            "links": {
                "type": "array",
                "minItems": 1,
                "maxItems": 1,
                "items": gis_link_schema(
                    json!({"type": "string", "const": "next"}),
                    json!({"type": "string", "const": "application/geo+json"}),
                )
            }
        },
        "description": "Authorized GIS FeatureCollection page. Follow links[rel=next] or registry.pageInfo.nextCursor with cursor only (or cursor and f=json); links is omitted on the final page."
    }))
}

pub(crate) fn append_gis_collection_openapi(
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
    targets: &[GisCollectionOpenApiTarget<'_>],
) {
    use crate::problem::ProblemCode;

    if targets.is_empty() {
        return;
    }

    let mut sorted_targets: Vec<&GisCollectionOpenApiTarget<'_>> = targets.iter().collect();
    sorted_targets.sort_by(|left, right| left.id.cmp(&right.id));
    let mut collection_ids: Vec<String> = sorted_targets
        .iter()
        .map(|target| target.id.clone())
        .collect();
    collection_ids.dedup();

    let Some(feature_collection_schema) = gis_feature_collection_schema(&sorted_targets) else {
        return;
    };

    let requires_access_reason = |target: &&GisCollectionOpenApiTarget<'_>| {
        target
            .entity
            .access_profiles
            .get(&target.operation.profile_id)
            .is_some_and(|profile| profile.require_access_reason)
    };
    let any_requires_access_reason = sorted_targets.iter().any(requires_access_reason);
    let all_require_access_reason = sorted_targets.iter().all(requires_access_reason);
    let any_has_trusted_intermediaries = sorted_targets.iter().any(|target| {
        target
            .entity
            .access_log
            .as_ref()
            .is_some_and(|log| !log.trusted_intermediaries.is_empty())
    });
    let required_filters_example = sorted_targets
        .iter()
        .find(|target| !target.operation.required_filters.is_empty())
        .map(|target| target.operation.projected_required_filters(target.entity));
    let any_encrypted_readable_field = sorted_targets.iter().any(|target| {
        let projected: BTreeSet<&str> = target
            .operation
            .projection_fields
            .iter()
            .map(String::as_str)
            .collect();
        target.entity.stored_fields.iter().any(|field| {
            field.logical.encryption.is_some()
                && target.readable_fields.contains(&field.logical.id)
                && projected.contains(field.logical.id.as_str())
        })
    });

    schemas.insert("GisCollectionDocument".to_owned(), gis_collection_schema());
    schemas.insert("GisFeatureCollection".to_owned(), feature_collection_schema);

    let collection_param = || {
        path_parameter(
            "collection",
            gis_collection_id_schema(Some(&collection_ids)),
            "Compiled GIS collection identifier in entity.accessProfile form.",
        )
    };

    paths.insert(
        "/v1/gis/collections/{collection}".to_owned(),
        json!({
            "get": {
                "operationId": "getGisCollection",
                "summary": "Read GIS collection metadata",
                "description": "Return GIS collection metadata for one authorized direct spatial list collection, 403 profile.not-authorized when the collection's access profile refuses the caller, 404 resource.not-found for an unknown or non-GIS collection, or 503 source.unavailable when listener.publicOrigin is unset.",
                "security": bearer_security(),
                "parameters": [
                    collection_param(),
                    gis_trace_param(),
                    gis_format_param(
                        "Optional representation parameter. Only f=json is accepted; any other value or query parameter returns 400 query.invalid."
                    ),
                ],
                "responses": {
                    "200": {
                        "description": "Authorized GIS collection metadata document.",
                        "headers": gis_ok_headers(),
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/GisCollectionDocument"}
                            }
                        }
                    },
                    "400": narrowed_problem_response(
                        "Query string is not accepted, call context is invalid, or Registry-Acting-For headers are malformed or not accepted on GIS routes.",
                        &[
                            ProblemCode::CallContextInvalid,
                            ProblemCode::QueryInvalid,
                            ProblemCode::RequestActingForInvalid,
                            ProblemCode::RequestActingForNotApplicable,
                            ProblemCode::RequestActingForStatementNotAccepted,
                        ],
                        false,
                    ),
                    "401": narrowed_authentication_refused_response(),
                    "403": gis_auth_403(
                        "Bearer token admission check failed or the collection's access profile does not admit the caller."
                    ),
                    "404": narrowed_problem_response(
                        "The GIS collection identifier is unknown or not configured for direct spatial list access.",
                        &[ProblemCode::ResourceNotFound],
                        false,
                    ),
                    "503": gis_unavailable_503(false),
                }
            }
        }),
    );

    let mut items_parameters = vec![collection_param(), gis_trace_param()];
    if any_requires_access_reason {
        items_parameters.push(header_parameter(
            "Registry-Access-Reason",
            all_require_access_reason,
            gis_access_attribution_header_schema(),
            "Access reason as unpadded base64url UTF-8. Required when the selected collection's access profile sets requireAccessReason; missing or malformed values return 400 request.access-reason-required.",
        ));
    }
    if any_has_trusted_intermediaries {
        items_parameters.push(header_parameter(
            "Registry-Access-Requester",
            false,
            gis_access_attribution_header_schema(),
            "Forwarded access requester as unpadded base64url UTF-8, accepted only with Registry-Access-Purpose from configured trusted intermediaries; untrusted or malformed headers return a concealed 404 resource.not-found.",
        ));
        items_parameters.push(header_parameter(
            "Registry-Access-Purpose",
            false,
            gis_access_attribution_header_schema(),
            "Forwarded access purpose as unpadded base64url UTF-8, accepted only with Registry-Access-Requester from configured trusted intermediaries; untrusted or malformed headers return a concealed 404 resource.not-found.",
        ));
    }
    items_parameters.extend([
        gis_format_param(
            "Optional representation parameter. Only f=json is accepted; may combine with cursor or initial query parameters.",
        ),
        query_parameter(
            "bbox",
            false,
            false,
            json!({
                "type": "string",
                "maxLength": crate::query::MAX_BBOX_PARAMETER_BYTES,
                "example": "100.4,13.6,100.6,13.8"
            }),
            "Optional inclusive west,south,east,north CRS84 bounding box within the collection's maximum longitude and latitude spans ([-180,180] x [-90,90], west <= east, south <= north). Mutually exclusive with cursor.",
        ),
        query_parameter(
            "limit",
            false,
            false,
            json!({"type": "integer", "minimum": 1, "maximum": MAX_GIS_LIMIT}),
            "Optional page size from 1 to 10000; values above the collection's pageLimitMaximum are clamped to that maximum, which is also the default when omitted. Mutually exclusive with cursor.",
        ),
        query_parameter(
            "cursor",
            false,
            false,
            json!({
                "type": "string",
                "minLength": 1,
                "maxLength": crate::query::MAX_CURSOR_TOKEN_BYTES
            }),
            "Optional opaque continuation cursor from registry.pageInfo.nextCursor or links[rel=next]. Mutually exclusive with bbox and limit; may combine with f=json.",
        ),
    ]);

    let mut items_400_codes = vec![
        ProblemCode::CallContextInvalid,
        ProblemCode::QueryCursorInvalid,
    ];
    if required_filters_example.is_some() {
        items_400_codes.push(ProblemCode::QueryFilterRequired);
    }
    items_400_codes.push(ProblemCode::QueryInvalid);
    if any_requires_access_reason {
        items_400_codes.push(ProblemCode::RequestAccessReasonRequired);
    }
    items_400_codes.extend([
        ProblemCode::RequestActingForInvalid,
        ProblemCode::RequestActingForNotApplicable,
        ProblemCode::RequestActingForStatementNotAccepted,
    ]);
    let mut items_400 = narrowed_problem_response(
        "Query parameters, cursor, access reason, call context, or Registry-Acting-For headers were refused.",
        &items_400_codes,
        false,
    );
    if let Some(required_filters) = required_filters_example {
        items_400["content"]["application/problem+json"]["examples"]["query.filter-required"]
            ["value"]["requiredFilters"] = json!(required_filters);
    }

    paths.insert(
        "/v1/gis/collections/{collection}/items".to_owned(),
        json!({
            "get": {
                "operationId": "listGisCollectionItems",
                "summary": "List GIS collection features",
                "description": "Return one authorized GeoJSON FeatureCollection page for a direct spatial list collection. Supports optional f=json, bbox, limit (1 to 10000, clamped to the collection's pageLimitMaximum), and cursor (mutually exclusive with bbox and limit). Returns 503 source.unavailable when listener.publicOrigin is unset.",
                "security": bearer_security(),
                "parameters": items_parameters,
                "responses": {
                    "200": {
                        "description": "Authorized GeoJSON FeatureCollection page.",
                        "headers": gis_ok_headers(),
                        "content": {
                            "application/geo+json": {
                                "schema": {"$ref": "#/components/schemas/GisFeatureCollection"}
                            }
                        }
                    },
                    "400": items_400,
                    "401": narrowed_authentication_refused_response(),
                    "403": gis_auth_403(
                        "Bearer token admission check failed or the collection's access profile does not admit the caller."
                    ),
                    "404": narrowed_problem_response(
                        "The GIS collection identifier is unknown or not configured for direct spatial list access, or forwarded access attribution headers were refused.",
                        &[ProblemCode::ResourceNotFound],
                        false,
                    ),
                    "503": gis_unavailable_503(any_encrypted_readable_field),
                }
            }
        }),
    );
}

pub(crate) fn append_review_completion_openapi(
    paths: &mut Map<String, Value>,
    schemas: &mut Map<String, Value>,
) {
    schemas.insert(
        "ReviewCompletion".to_owned(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "properties": {
                "type": {"const": "review.completed"},
                "eventId": {"type": "string", "format": "uuid"},
                "requestId": {"type": "string", "format": "uuid"},
                "resultId": {"type": "string", "format": "uuid"},
                "completedAt": {"type": "string", "format": "date-time"}
            },
            "required": ["type", "eventId", "requestId", "resultId", "completedAt"]
        }),
    );
    paths.insert(
        "/v1/review-completions".to_owned(),
        json!({
            "post": {
                "operationId": "receiveReviewCompletion",
                "summary": "Receive a Casework review completion",
                "description": "Available when a review authority configures a completion block.",
                "security": [{"reviewCompletion": []}],
                "parameters": [
                    {
                        "name": "Registry-Recipient-Binding",
                        "in": "header",
                        "required": true,
                        "schema": {"type": "string", "minLength": 1, "maxLength": 256}
                    },
                    {
                        "name": "webhook-id",
                        "in": "header",
                        "required": true,
                        "description": "Must equal eventId.",
                        "schema": {"type": "string", "format": "uuid"}
                    },
                    {
                        "name": "webhook-timestamp",
                        "in": "header",
                        "required": true,
                        "schema": {"type": "string", "pattern": "^(0|[1-9][0-9]{0,19})$"}
                    },
                    {
                        "name": "webhook-signature",
                        "in": "header",
                        "required": true,
                        "schema": {"type": "string"}
                    }
                ],
                "requestBody": {
                    "required": true,
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/ReviewCompletion"}
                        }
                    }
                },
                "responses": {
                    "204": {"description": "Completion accepted or already recorded."},
                    "400": {"description": "The completion is invalid or eventId differs from webhook-id."},
                    "401": {
                        "description": "The completion authority could not be authenticated.",
                        "headers": {
                            "WWW-Authenticate": {
                                "schema": {"type": "string", "const": "Registry-Signature scheme=\"standard-webhooks\", version=\"v1\""}
                            }
                        }
                    },
                    "413": {"description": "The completion body exceeds 2048 bytes. The response body is empty."},
                    "415": {"description": "The request is not application/json."},
                    "503": {"description": "The completion could not be durably recorded."}
                }
            }
        }),
    );
}

#[derive(Clone, Copy)]
#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) enum OpenApiAccessProfiles<'a> {
    All,
    Selected(&'a str),
    Admitted(&'a [String]),
}

impl<'a> OpenApiAccessProfiles<'a> {
    #[cfg_attr(not(feature = "runtime"), allow(dead_code))]
    pub(crate) fn for_caller(selected: &'a str, admitted: &'a [String]) -> Self {
        match admitted {
            [] => Self::Selected(selected),
            [single] => Self::Selected(single.as_str()),
            many => Self::Admitted(many),
        }
    }

    fn route_profiles<'b>(&self, route_profiles: &'b [String]) -> Vec<&'b str>
    where
        'a: 'b,
    {
        match *self {
            Self::All => route_profiles.iter().map(String::as_str).collect(),
            Self::Selected(profile) => vec![profile],
            Self::Admitted(profiles) => profiles.iter().map(String::as_str).collect(),
        }
    }

    fn includes(&self, profile_id: &str) -> bool {
        match *self {
            Self::All => true,
            Self::Selected(selected) => profile_id == selected,
            Self::Admitted(profiles) => profiles.iter().any(|profile| profile == profile_id),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct OpenApiOperationSpec<'a> {
    pub registry_identifier: &'a str,
    pub route: &'a CompiledRoute,
    pub entity: &'a CompiledEntity,
    pub entities: &'a BTreeMap<String, CompiledEntity>,
    pub response_entity: &'a CompiledEntity,
    pub query: &'a CompiledQueryInventory,
    pub schema_ref: &'a str,
    pub request_schema_ref: &'a str,
    pub readable_fields: Option<&'a BTreeSet<String>>,
    pub access_profiles: OpenApiAccessProfiles<'a>,
    /// Whether a revision response declares the optional `proposal` member.
    /// The static document declares it for a registry with a Proposal
    /// Action. The caller-filtered document declares it only when the
    /// selected profile would receive the link.
    pub proposal_links: bool,
    /// Whether a Record Get or List declares `include=actions` and the answer
    /// members that go with it. The static document declares them when a
    /// profile of the route may observe an Action on the Record type. The
    /// caller-filtered document declares them only when this caller may.
    pub inline_actions: bool,
}

/// Whether a read by `route` can report `action` beside a Record. A Get
/// reports every Action with an input that the Record fills, and a List the
/// requested Actions that target its Record type. Relationship reads report
/// none.
pub(crate) fn read_reports_action(
    route: &CompiledRoute,
    entity: &CompiledEntity,
    response_entity: &CompiledEntity,
    action: &CompiledAction,
) -> bool {
    if read_path_for_route(route, entity).is_some() {
        return false;
    }
    match route.operation {
        Operation::Get => record_target_input(action, &response_entity.id).is_some(),
        Operation::List => action_targets_entity(action, &response_entity.id),
        _ => false,
    }
}

/// Whether the static document declares inline Action availability on `route`:
/// some profile of the route may observe an Action that the read can report.
/// A grant for a party observes none.
fn route_reports_actions(
    route: &CompiledRoute,
    entity: &CompiledEntity,
    response_entity: &CompiledEntity,
    actions: &CompiledActionInventory,
) -> bool {
    actions.actions.iter().any(|action| {
        read_reports_action(route, entity, response_entity, action)
            && action.permissions.iter().any(|grant| {
                grant.acting_for.is_none()
                    && route.access_profiles.contains(&grant.profile_id)
                    && action_offered_to_profile(action, &grant.profile_id)
            })
    })
}

const OPENAPI_EXAMPLE_TRACE_ID: &str = "11111111111111111111111111111111";
const OPENAPI_EXAMPLE_TRACEPARENT: &str = "00-11111111111111111111111111111111-2222222222222222-01";

pub(crate) fn openapi_components(
    mut schemas: Map<String, Value>,
    has_immediate_actions: bool,
) -> Value {
    schemas.insert("Problem".to_owned(), problem_schema());
    if has_immediate_actions {
        schemas.insert(
            "ImmediateActionResultReference".to_owned(),
            immediate_action_result_reference_schema(),
        );
        schemas.insert(
            "ImmediateActionPrecondition".to_owned(),
            immediate_action_precondition_schema(),
        );
    }
    json!({
        "securitySchemes": {
            "bearerAuth": {
                "type": "http",
                "scheme": "bearer",
                "bearerFormat": "JWT"
            },
            "reviewCompletion": {
                "type": "apiKey",
                "in": "header",
                "name": "webhook-signature",
                "description": "The review authority's configured completion key verifies the Standard Webhooks signature."
            }
        },
        "schemas": schemas
    })
}

pub(crate) fn openapi_operation(spec: OpenApiOperationSpec<'_>) -> Value {
    let geojson_profiles = geojson_profiles(spec);
    let mut operation = Map::from_iter([
        ("operationId".to_owned(), json!(spec.route.id)),
        (
            "x-registry-recordType".to_owned(),
            json!(spec.route.entity_id),
        ),
        (
            "x-registry-responseRecordType".to_owned(),
            json!(spec.response_entity.id),
        ),
        (
            "x-registry-operation".to_owned(),
            json!(operation_name(spec.route.operation)),
        ),
        ("security".to_owned(), bearer_security()),
    ]);
    if geojson_profiles.is_empty() {
        operation.insert(
            "x-registry-responseShape".to_owned(),
            json!(operation_response_shape(spec)),
        );
    } else {
        operation.insert(
            "x-registry-responseShapes".to_owned(),
            json!({
                "application/json": operation_response_shape(spec),
                "application/ld+json": operation_response_shape(spec),
                "application/geo+json": geojson_operation_response_shape(spec),
            }),
        );
    }
    if is_registry_record_response(spec) {
        operation.insert(
            "x-registry-responseProfile".to_owned(),
            json!(PROFILE_IDENTIFIER),
        );
    }
    match spec.access_profiles {
        OpenApiAccessProfiles::All => {
            operation.insert(
                "x-registry-accessProfiles".to_owned(),
                json!(spec.route.access_profiles),
            );
        }
        OpenApiAccessProfiles::Selected(profile) => {
            operation.insert("x-registry-accessProfile".to_owned(), json!(profile));
        }
        OpenApiAccessProfiles::Admitted(profiles) => {
            operation.insert("x-registry-accessProfiles".to_owned(), json!(profiles));
        }
    }
    if let Some(kind) = spec.route.query_kind {
        operation.insert(
            "x-registry-queryKind".to_owned(),
            Value::String(query_kind_name(kind).to_owned()),
        );
    }
    if let Some(kind) = spec.route.revision_kind {
        operation.insert(
            "x-registry-revisionKind".to_owned(),
            Value::String(revision_kind_name(kind).to_owned()),
        );
        operation.insert(
            "x-registry-maximumRecords".to_owned(),
            json!(spec.route.maximum_records),
        );
    }
    if spec.route.operation == Operation::Batch {
        let batch = spec
            .entity
            .batch
            .as_ref()
            .expect("batch routes require compiled bounds");
        operation.insert(
            "x-registry-maximumItems".to_owned(),
            json!(batch.maximum_items),
        );
        operation.insert(
            "x-registry-maximumBytes".to_owned(),
            json!(batch.maximum_bytes),
        );
    }
    if let Some(query_profile) = query_profile_extension(spec) {
        operation.insert(query_profile.0, query_profile.1);
    }
    let mut parameters = operation_parameters(spec);
    let acting_for_mode = record_route_acting_for_summary(
        spec.route,
        spec.entity,
        spec.entities,
        spec.access_profiles,
    )
    .header_mode(record_accepts_statements(spec.route, spec.entity), true);
    let mut responses = operation_responses(spec);
    append_acting_for_headers(&mut parameters, &mut responses, acting_for_mode);
    if !geojson_profiles.is_empty() {
        if let Some(select) = parameters
            .iter_mut()
            .find(|parameter| parameter["name"] == "$select")
        {
            select["examples"] = geojson_selection_examples(spec, &geojson_profiles);
        }
        operation.insert(
            "x-registry-geojsonProfiles".to_owned(),
            json!(geojson_profiles),
        );
    }
    if is_registry_record_response(spec) {
        let mut media_types = vec!["application/json", "application/ld+json"];
        if !geojson_profiles.is_empty() {
            media_types.push("application/geo+json");
        }
        parameters.push(header_parameter(
            "Accept",
            false,
            json!({"type": "string", "enum": media_types}),
            if geojson_profiles.is_empty() {
                "Choose the ordinary JSON or JSON-LD Registry Record representation."
            } else {
                "Choose ordinary JSON, JSON-LD, or GeoJSON. Selecting fields without the primary Point returns null geometry; include that Point in $select to display a map feature."
            },
        ));
    }
    if !parameters.is_empty() {
        operation.insert("parameters".to_owned(), Value::Array(parameters));
    }
    if let Some(request_body) = operation_request_body(spec) {
        operation.insert("requestBody".to_owned(), request_body);
    }
    operation.insert("responses".to_owned(), responses);
    Value::Object(operation)
}

fn is_registry_record_response(spec: OpenApiOperationSpec<'_>) -> bool {
    matches!(
        spec.route.operation,
        Operation::Create
            | Operation::Get
            | Operation::Lookup
            | Operation::List
            | Operation::Snapshot
            | Operation::Patch
            | Operation::Tombstone
            | Operation::Revisions
    )
}

fn operation_response_shape(spec: OpenApiOperationSpec<'_>) -> &'static str {
    match spec.route.operation {
        Operation::Create
        | Operation::Get
        | Operation::Lookup
        | Operation::Patch
        | Operation::Tombstone => "RegistryRecordSingleV1",
        Operation::List => "RegistryRecordCollectionV1",
        Operation::Snapshot => "BRegSnapshotCollectionV1",
        Operation::Revisions if spec.route.revision_kind == Some(CompiledRevisionKind::Detail) => {
            "BRegRevisionRecordV1"
        }
        Operation::Revisions => "BRegRevisionCollectionV1",
        Operation::Batch => "BRegAtomicBatchMutationResponseV1",
        Operation::Invoke => "BRegActionReceiptV1",
        Operation::Start => "BRegProposalV1",
        Operation::Import => {
            unreachable!("import routes are served only by the ingestion-run surface")
        }
        Operation::Reference => unreachable!("a reference grant has no route"),
    }
}

fn geojson_operation_response_shape(spec: OpenApiOperationSpec<'_>) -> &'static str {
    match spec.route.operation {
        Operation::Get => "BRegGeoJsonFeatureV1",
        Operation::List => "BRegGeoJsonFeatureCollectionV1",
        _ => unreachable!("only record get and list routes expose GeoJSON"),
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct ActingForGrantSummary {
    has_statement: bool,
    has_ordinary: bool,
    has_ordinary_party: bool,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum ActingForHeaderMode {
    #[default]
    None,
    OrdinaryParty,
    Mixed,
    StatementOnly,
}

impl ActingForHeaderMode {
    fn accepts_statement(self) -> bool {
        matches!(self, Self::Mixed | Self::StatementOnly)
    }
}

impl ActingForGrantSummary {
    pub(crate) fn record(&mut self, is_statement: bool, usable_party: bool) {
        if is_statement {
            self.has_statement = true;
        } else {
            self.has_ordinary = true;
            if usable_party {
                self.has_ordinary_party = true;
            }
        }
    }

    pub(crate) fn header_mode(
        self,
        accepts_statements: bool,
        ordinary_party_as_today: bool,
    ) -> ActingForHeaderMode {
        if accepts_statements && self.has_statement {
            if self.has_ordinary {
                ActingForHeaderMode::Mixed
            } else {
                ActingForHeaderMode::StatementOnly
            }
        } else if ordinary_party_as_today && self.has_ordinary_party {
            ActingForHeaderMode::OrdinaryParty
        } else {
            ActingForHeaderMode::None
        }
    }
}

pub(crate) fn record_accepts_statements(route: &CompiledRoute, entity: &CompiledEntity) -> bool {
    entity.membership.is_none()
        || matches!(
            route.operation,
            Operation::Get | Operation::Lookup | Operation::Revisions
        )
}

fn record_acting_for_summary<'a>(
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: impl IntoIterator<Item = &'a str>,
) -> ActingForGrantSummary {
    let mut summary = ActingForGrantSummary::default();
    for profile_id in profiles {
        let Some(grant) = entity.access_profiles.get(profile_id) else {
            continue;
        };
        let usable_party = crate::acting_for::explain_grant(
            entities,
            crate::acting_for::record_target(entity, profile_id),
        )
        .is_some_and(|explanation| explanation.usable);
        summary.record(grant.acting_for.is_some(), usable_party);
    }
    summary
}

fn record_route_acting_for_summary(
    route: &CompiledRoute,
    entity: &CompiledEntity,
    entities: &BTreeMap<String, CompiledEntity>,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> ActingForGrantSummary {
    record_acting_for_summary(
        entity,
        entities,
        access_profiles.route_profiles(&route.access_profiles),
    )
}

/// Summarize the visible Action grants, including which target locks support
/// `Registry-Acting-For`, for both headers and reachable problem codes.
fn action_acting_for_summary<'a>(
    route: &CompiledActionRoute,
    action: &CompiledAction,
    entities: &BTreeMap<String, CompiledEntity>,
    profiles: impl IntoIterator<Item = &'a str>,
) -> ActingForGrantSummary {
    let mut summary = ActingForGrantSummary::default();
    for profile_id in profiles {
        for permission in action.permissions.iter().filter(|permission| {
            permission.profile_id == profile_id && permission.operations.contains(&route.operation)
        }) {
            let usable_party =
                crate::acting_for::explain_grant(entities, permission.acting_for_targets())
                    .is_some_and(|explanation| explanation.usable);
            summary.record(permission.acting_for.is_some(), usable_party);
        }
    }
    summary
}

fn append_acting_for_headers(
    parameters: &mut Vec<Value>,
    responses: &mut Value,
    mode: ActingForHeaderMode,
) {
    const HEADER: &str = "Registry-Acting-For";
    const ACTOR_HEADER: &str = "Registry-Acting-For-Actor";
    if mode == ActingForHeaderMode::None {
        return;
    }
    let (party_required, party_description) = match mode {
        ActingForHeaderMode::None => unreachable!(),
        ActingForHeaderMode::OrdinaryParty => (
            false,
            "Optional recordId UUID of the party the caller acts for on this request. Valid only on grants narrowed by a single party Record type through membership sources.",
        ),
        ActingForHeaderMode::Mixed => (
            false,
            "Canonical UUID of the party acted for, optional for ordinary membership-bounded grants and required with Registry-Acting-For-Actor for stating grants or refused with request.acting-for-statement-required.",
        ),
        ActingForHeaderMode::StatementOnly => (
            true,
            "Required canonical UUID of the party the stated actor acts for, sent with Registry-Acting-For-Actor or refused with request.acting-for-statement-required.",
        ),
    };
    parameters.push(header_parameter(
        HEADER,
        party_required,
        json!({"type": "string", "format": "uuid"}),
        party_description,
    ));
    if mode.accepts_statement() {
        let (actor_required, actor_description) = match mode {
            ActingForHeaderMode::StatementOnly => (
                true,
                "Required stated actor subject sent with Registry-Acting-For for stating grants, refused with request.acting-for-statement-required when omitted or request.acting-for-invalid when malformed.",
            ),
            ActingForHeaderMode::Mixed => (
                false,
                "Stated actor subject required with Registry-Acting-For for stating grants (refused with request.acting-for-statement-required when omitted) and rejected on ordinary grants with request.acting-for-statement-not-accepted.",
            ),
            _ => unreachable!(),
        };
        parameters.push(header_parameter(
            ACTOR_HEADER,
            actor_required,
            json!({"type": "string", "minLength": 1, "maxLength": 512, "pattern": "^[\\x21-\\x7E]+$"}),
            actor_description,
        ));
        let run_identifier_schema = json!({"type": "string", "minLength": 1, "maxLength": 128, "pattern": "^[A-Za-z0-9_-]+$"});
        parameters.push(header_parameter(
            "Registry-Run-Id",
            false,
            run_identifier_schema.clone(),
            "Optional workflow run identifier recorded with a stated actor, sent with all three Registry-Run-* headers together or none, or refused with request.acting-for-invalid.",
        ));
        parameters.push(header_parameter(
            "Registry-Run-Step",
            false,
            run_identifier_schema,
            "Optional workflow step identifier recorded with a stated actor, sent with all three Registry-Run-* headers together or none, or refused with request.acting-for-invalid.",
        ));
        parameters.push(header_parameter(
            "Registry-Run-Attempt",
            false,
            json!({"type": "integer", "minimum": 1, "maximum": u32::MAX}),
            "Optional workflow attempt number recorded with a stated actor, sent with all three Registry-Run-* headers together or none, or refused with request.acting-for-invalid.",
        ));
    }
    for (status, response) in responses.as_object_mut().expect("operation responses") {
        if status.starts_with('2') {
            response["headers"][HEADER] = json!({
                "description": "Present when the request carried Registry-Acting-For and BReg bound it. It equals the request value.",
                "required": false,
                "schema": {"type": "string", "format": "uuid"}
            });
        }
    }
}

pub(crate) fn append_mandate_check_openapi(paths: &mut Map<String, Value>) {
    use crate::problem::ProblemCode;

    let uuid = json!({
        "type": "string", "format": "uuid",
        "pattern": "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    });
    let source = json!({"type": "string", "pattern": "^[a-z][a-z0-9_-]{0,63}$"});
    let actor_value = json!({
        "type": "string", "pattern": r"\S",
        "not": {"pattern": r"[\u0000-\u001f\u007f-\u009f]"}
    });
    let request = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["basis", "actor", "party", "mandateSource", "operation"],
        "properties": {
            "basis": {"enum": ["person-context", "service-stated"]},
            "actor": {
                "type": "object",
                "additionalProperties": false,
                "required": ["issuer", "subject"],
                "properties": {"issuer": actor_value, "subject": actor_value}
            },
            "party": uuid,
            "mandateSource": source,
            "operation": {"enum": ["list", "read", "download"]},
            "context": {
                "type": "string",
                "description": "Compact signed Txn-Token naming this actor, party and register.",
                "pattern": r"^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$"
            }
        },
        "if": {"properties": {"basis": {"const": "person-context"}}},
        "then": {"required": ["context"]},
        "else": {"not": {"required": ["context"]}}
    });
    let answer = json!({
        "oneOf": [
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["outcome", "mandate"],
                "properties": {
                    "outcome": {"const": "allowed"},
                    "mandate": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["recordId", "revision", "source"],
                        "properties": {
                            "recordId": uuid,
                            "revision": {"type": "integer", "format": "int64", "minimum": 1},
                            "source": source,
                            "validUntil": {
                                "type": "string", "format": "date-time",
                                "pattern": r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|\+00:00)$"
                            },
                            "copyAgeSeconds": {"type": "integer", "minimum": 0}
                        }
                    }
                }
            },
            {
                "type": "object",
                "additionalProperties": false,
                "required": ["outcome"],
                "properties": {"outcome": {"const": "refused"}}
            }
        ]
    });
    let mut responses = json!({
        "200": success_response(
            "An allowed mandate for the requested source or a uniform refusal.",
            StatusResponseHeaders::NoStore,
            answer,
        ),
        "400": record_detail_problem_response("The request is invalid or lacks a valid call context."),
        "401": record_detail_problem_response("A service bearer token is required."),
        "403": record_detail_problem_response(ProblemCode::ProfileNotAuthorized.description()),
        "503": record_detail_problem_response("The register could not complete the mandate check.")
    });
    responses["401"]["headers"]["WWW-Authenticate"] = bearer_challenge_header();
    for code in [
        ProblemCode::RequestInvalid,
        ProblemCode::RequestActingForInvalid,
        ProblemCode::RequestActingForNotApplicable,
        ProblemCode::RequestActingForStatementNotAccepted,
        ProblemCode::CallContextRequired,
        ProblemCode::CallContextInvalid,
        AUTHENTICATION_REFUSAL_PROBLEM_CODE,
        ProblemCode::ProfileNotAuthorized,
        ProblemCode::ServiceUnavailable,
    ] {
        let status = code.status().to_string();
        let media = &mut responses[&status]["content"]["application/problem+json"];
        media["examples"][code.code()]["value"] =
            problem_example(&status, code.code(), code.description());
    }
    // The compiler runs without the OIDC runtime. The HTTP contract test
    // checks the path, byte limit and schemas against the shared wire types.
    paths.insert(
        "/v1/mandate-checks".to_owned(),
        json!({
            "post": {
                "operationId": "mandate-checks.check",
                "description": "A service with mandateChecks permission for the source checks one actor and party. Send the person context in the body. A service-stated check always returns refused.",
                "security": bearer_security(),
                "parameters": [header_parameter(
                    "traceparent", false, traceparent_schema(),
                    "Optional W3C trace context. Responses carry Registry trace context for the request.",
                )],
                "x-registry-maximumBytes": 16 * 1024,
                "requestBody": {
                    "required": true,
                    "content": {"application/json": {"schema": request}}
                },
                "responses": responses
            }
        }),
    );
}

pub(crate) fn append_acting_for_parties_openapi(
    paths: &mut Map<String, Value>,
    component_schemas: &mut Map<String, Value>,
) {
    component_schemas.insert(
        "BRegActingForPartiesPageV1".to_owned(),
        json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["register", "parties", "pageInfo"],
            "properties": {
                "register": {
                    "type": "string",
                    "description": "Audience of the issuer rule that accepted the bearer token."
                },
                "parties": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "additionalProperties": false,
                        "required": ["party", "recordType", "sources"],
                        "properties": {
                            "party": {"type": "string", "format": "uuid"},
                            "recordType": {"type": "string"},
                            "sources": {
                                "type": "array",
                                "minItems": 1,
                                "items": {
                                    "type": "object",
                                    "additionalProperties": false,
                                    "required": ["recordType", "profiles"],
                                    "properties": {
                                        "recordType": {"type": "string"},
                                        "profiles": {
                                            "type": "array",
                                            "minItems": 1,
                                            "items": {"type": "string"}
                                        },
                                        "validFrom": {"type": "string", "format": "date-time"},
                                        "validUntil": {"type": "string", "format": "date-time"}
                                    }
                                }
                            }
                        }
                    }
                },
                "pageInfo": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["hasMore", "nextCursor"],
                    "properties": {
                        "hasMore": {"type": "boolean"},
                        "nextCursor": {"type": ["string", "null"]}
                    }
                }
            }
        }),
    );
    let mut unauthorized = record_detail_problem_response("Authentication is required.");
    unauthorized["headers"]["WWW-Authenticate"] = bearer_challenge_header();
    paths.insert(
        "/v1/acting-for/parties".to_owned(),
        json!({
            "get": {
                "operationId": "acting-for.parties.list",
                "description": "List the parties the non-delegated caller may act for now across eligible membership sources.",
                "security": bearer_security(),
                "parameters": [
                    header_parameter(
                        "traceparent",
                        false,
                        traceparent_schema(),
                        "Optional W3C trace context. Responses carry Registry trace context for the request.",
                    ),
                    query_parameter(
                        "limit",
                        false,
                        false,
                        json!({"type": "integer", "minimum": 1, "maximum": 200, "default": 50}),
                        "Maximum number of parties returned in one page.",
                    ),
                    query_parameter(
                        "cursor",
                        false,
                        false,
                        json!({"type": "string", "minLength": 1, "maxLength": crate::query::MAX_CURSOR_TOKEN_BYTES}),
                        "Opaque pagination cursor from a previous pageInfo.nextCursor value.",
                    )
                ],
                "responses": {
                    "200": {
                        "description": "Parties the caller currently holds an active, in-window membership for.",
                        "headers": {
                            "traceparent": traceparent_header("Trace context for this response."),
                            "Cache-Control": no_store_header()
                        },
                        "content": {
                            "application/json": {
                                "schema": {"$ref": "#/components/schemas/BRegActingForPartiesPageV1"}
                            }
                        }
                    },
                    "400": record_detail_problem_response(
                        "Invalid query parameter, cursor, or acting-for header."
                    ),
                    "401": unauthorized,
                    "403": record_detail_problem_response(
                        "Delegated tokens may not list acting-for parties."
                    )
                }
            }
        }),
    );
}

fn operation_parameters(spec: OpenApiOperationSpec<'_>) -> Vec<Value> {
    let OpenApiOperationSpec {
        route,
        query,
        access_profiles,
        ..
    } = spec;
    let mut parameters = Vec::new();
    if route.path.contains("{record_id}") {
        parameters.push(path_parameter(
            "record_id",
            json!({"type": "string", "format": "uuid"}),
            "Canonical record UUID.",
        ));
    }
    if route.path.contains("{revision}") {
        parameters.push(path_parameter(
            "revision",
            json!({"type": "integer", "format": "int64", "minimum": 1}),
            "Exact positive record revision.",
        ));
    }
    parameters.push(header_parameter(
        "traceparent",
        false,
        traceparent_schema(),
        "Optional W3C trace context. Responses carry Registry trace context for the request.",
    ));
    parameters.push(access_profile_parameter());
    match route.operation {
        Operation::Get => {
            parameters.push(query_parameter(
                "$select",
                false,
                false,
                json!({"type": "string", "maxLength": crate::query::MAX_QUERY_PAYLOAD_BYTES}),
                "Comma-separated subset of readable API property names.",
            ));
            if spec.inline_actions {
                parameters.push(query_parameter(
                    "include",
                    false,
                    false,
                    json!({"type": "string", "enum": ["actions"]}),
                    "Set to `actions` to include inline Action availability for this Record (up to 32 authorized Actions).",
                ));
            }
        }
        Operation::List => {
            parameters.extend(read_query_parameters(route, query, access_profiles));
            if spec.inline_actions {
                parameters.push(query_parameter(
                    "include",
                    false,
                    false,
                    json!({"type": "string", "enum": ["actions"]}),
                    "Set to `actions`, together with the `actions` parameter, to include guard-level inline Action availability on each Record item.",
                ));
                parameters.push(query_parameter(
                    "actions",
                    false,
                    false,
                    json!({"type": "string", "maxLength": crate::query::MAX_QUERY_PAYLOAD_BYTES}),
                    "Comma-separated list of 1 to 8 distinct Action IDs to evaluate. Requires `include=actions`.",
                ));
            }
        }
        Operation::Snapshot => {
            parameters.extend(read_query_parameters(route, query, access_profiles));
            parameters.push(query_parameter(
                "snapshot",
                false,
                false,
                json!({"type": "string", "maxLength": crate::query::MAX_OPAQUE_VALUE_BYTES}),
                "Opaque Registry history snapshot reference. Omit to capture the latest committed position.",
            ));
            if let Some(schema) = temporal_value_schema(route, query, access_profiles) {
                parameters.push(query_parameter(
                    "validAt",
                    false,
                    false,
                    schema,
                    "Effective-validity value evaluated within the selected historical snapshot.",
                ));
            }
        }
        Operation::Lookup => parameters.push(query_parameter(
            "$select",
            false,
            false,
            json!({"type": "string", "maxLength": crate::query::MAX_QUERY_PAYLOAD_BYTES}),
            "Comma-separated subset of readable API property names.",
        )),
        Operation::Create | Operation::Patch | Operation::Tombstone | Operation::Batch => {
            parameters.push(header_parameter(
                "Idempotency-Key",
                true,
                json!({"type": "string", "minLength": 1, "maxLength": 256, "pattern": "^[!-~]+$"}),
                "Idempotency key bound to method, route, caller, target record, request body, and response field set.",
            ));
            if route.operation == Operation::Batch {
                parameters.push(header_parameter(
                    "Registry-Access-Reason",
                    false,
                    json!({"type": "string", "minLength": 1, "maxLength": 684, "pattern": "^[A-Za-z0-9_-]+$"}),
                    "Access reason as unpadded base64url UTF-8. Supply it when the selected Batch profile requires a reason or a Batch item names a reference whose target grant requires one.",
                ));
            }
            if matches!(route.operation, Operation::Patch | Operation::Tombstone) {
                parameters.push(header_parameter(
                    "If-Match",
                    true,
                    json!({"type": "string", "minLength": 6, "maxLength": 256, "pattern": "^\\\"breg-[\\x21\\x23-\\x7E]+\\\"$"}),
                    "Strong Registry ETag for the currently visible record representation.",
                ));
            }
        }
        Operation::Revisions => {}
        Operation::Invoke | Operation::Start => {}
        Operation::Import => {
            unreachable!("import routes are served only by the ingestion-run surface")
        }
        Operation::Reference => unreachable!("a reference grant has no route"),
    }
    parameters
}

fn read_query_parameters(
    route: &CompiledRoute,
    query: &CompiledQueryInventory,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Vec<Value> {
    let mut parameters = vec![
        query_parameter(
            "$select",
            false,
            false,
            json!({"type": "string", "maxLength": crate::query::MAX_QUERY_PAYLOAD_BYTES}),
            "Comma-separated subset of readable API property names.",
        ),
        query_parameter(
            "$filter",
            false,
            false,
            json!({"type": "string", "maxLength": crate::query::MAX_QUERY_PAYLOAD_BYTES}),
            "Strict Registry read filter expression over compiled filterable API properties.",
        ),
        query_parameter(
            "$orderby",
            false,
            false,
            json!({"type": "string", "maxLength": crate::query::MAX_IDENTIFIER_BYTES}),
            "One compiled sortable property, ascending only.",
        ),
        query_parameter(
            "limit",
            false,
            false,
            json!({"type": "integer", "minimum": 1, "maximum": max_page_size(route, query, access_profiles)}),
            "Bounded page size.",
        ),
        query_parameter(
            "$count",
            false,
            false,
            json!({"type": "boolean"}),
            "Request count when the selected compiled query profile allows it.",
        ),
        query_parameter(
            "cursor",
            false,
            false,
            json!({"type": "string", "maxLength": crate::query::MAX_CURSOR_TOKEN_BYTES}),
            "Opaque continuation cursor for the next page.",
        ),
    ];
    if route.query_kind == Some(CompiledQueryKind::AsOf) {
        parameters.push(query_parameter(
            "asOf",
            false,
            false,
            temporal_value_schema(route, query, access_profiles)
                .expect("as-of routes have a compiled temporal binding"),
            "Required on the first page: a date on a date interval or a strict UTC RFC3339 instant on a timestamp interval. Omit on continuation requests, which carry only cursor and the applicable access profile.",
        ));
    }
    if query_profiles_for_route(route, query, access_profiles)
        .iter()
        .any(|profile| {
            profile
                .spatial
                .as_ref()
                .and_then(|spatial| spatial.bbox.as_ref())
                .is_some()
        })
    {
        parameters.push(query_parameter(
            "bbox",
            false,
            false,
            json!({
                "type": "string",
                "maxLength": crate::query::MAX_BBOX_PARAMETER_BYTES,
                "example": "100.4,13.6,100.6,13.8"
            }),
            "Inclusive west,south,east,north CRS84 bounds within the selected profile's maximum spans. Finite decimal or exponent coordinates only; zero spans are valid. No crossing, 3D, alternate CRS or temporal queries. ANDed with $filter. Continuations carry only cursor and routing/profile context.",
        ));
    }
    parameters
}

/// The schema of a temporal read's instant (`validAt`, `asOf`): a calendar
/// date on a date interval and a UTC instant on a timestamp interval.
fn temporal_value_schema(
    route: &CompiledRoute,
    query: &CompiledQueryInventory,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Option<Value> {
    let kind = query_profiles_for_route(route, query, access_profiles)
        .into_iter()
        .filter_map(|operation| {
            operation
                .temporal
                .as_ref()
                .map(|temporal| temporal.value_kind)
        })
        .max()?;
    Some(match kind {
        CompiledQueryTemporalValueKind::Date => json!({"type": "string", "format": "date"}),
        CompiledQueryTemporalValueKind::Timestamp => {
            json!({"type": "string", "format": "date-time"})
        }
    })
}

fn query_parameter(
    name: &str,
    required: bool,
    repeatable: bool,
    schema: Value,
    description: &str,
) -> Value {
    json!({
        "name": name,
        "in": "query",
        "required": required,
        "description": description,
        "schema": schema,
        "explode": repeatable,
    })
}

fn access_profile_parameter() -> Value {
    query_parameter(
        "accessProfile",
        false,
        false,
        json!({"type": "string", "maxLength": crate::query::MAX_IDENTIFIER_BYTES}),
        "Select one compiled access profile. When omitted, the sole admitting profile or the route default is used; if several admit with no default, the route answers 400 access-profile.ambiguous.",
    )
}

fn header_parameter(name: &str, required: bool, schema: Value, description: &str) -> Value {
    json!({
        "name": name,
        "in": "header",
        "required": required,
        "description": description,
        "schema": schema,
    })
}

fn path_parameter(name: &str, schema: Value, description: &str) -> Value {
    json!({
        "name": name,
        "in": "path",
        "required": true,
        "description": description,
        "schema": schema,
    })
}

fn operation_request_body(spec: OpenApiOperationSpec<'_>) -> Option<Value> {
    match spec.route.operation {
        Operation::Create => Some(json_request_body(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["data"],
            "properties": {
                "data": {"$ref": format!("#/components/schemas/{}", spec.request_schema_ref)}
            }
        }))),
        Operation::Patch => Some(json_patch_request_body(route_patch_schema(spec))),
        Operation::Lookup => Some(json_request_body(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["selector"],
            "properties": {
                "selector": {"type": "string", "maxLength": crate::query::MAX_IDENTIFIER_BYTES},
                "values": {
                    "type": "object",
                    "maxProperties": 16,
                    "additionalProperties": {
                        "oneOf": [
                            {"type": "string", "maxLength": crate::query::MAX_LITERAL_BYTES},
                            {"type": "integer", "format": "int64"},
                            {"type": "boolean"}
                        ]
                    }
                }
            }
        }))),
        Operation::Batch => {
            let batch = spec
                .entity
                .batch
                .as_ref()
                .expect("batch routes require compiled bounds");
            let (allow_create, allow_patch) = batch_permissions(spec);
            Some(batch_request_body(
                spec.request_schema_ref,
                batch.maximum_items,
                allow_create,
                allow_patch.then(|| route_patch_schema(spec)),
            ))
        }
        Operation::Get
        | Operation::List
        | Operation::Tombstone
        | Operation::Revisions
        | Operation::Snapshot => None,
        Operation::Invoke | Operation::Start => None,
        Operation::Import => {
            unreachable!("import routes are served only by the ingestion-run surface")
        }
        Operation::Reference => unreachable!("a reference grant has no route"),
    }
}

fn json_request_body(schema: Value) -> Value {
    json!({
        "required": true,
        "content": {"application/json": {"schema": schema}}
    })
}

fn json_patch_request_body(schema: Value) -> Value {
    json!({
        "required": true,
        "content": {"application/json-patch+json": {"schema": schema}}
    })
}

fn batch_request_body(
    schema_ref: &str,
    maximum_items: u16,
    allow_create: bool,
    patch_schema: Option<Value>,
) -> Value {
    json_request_body(batch_input_schema(
        json!({"$ref": format!("#/components/schemas/{schema_ref}")}),
        maximum_items,
        allow_create,
        patch_schema,
    ))
}

#[cfg_attr(not(feature = "runtime"), allow(dead_code))]
pub(crate) fn openapi_batch_input_schema(
    entity: &CompiledEntity,
    writable_fields: Option<&BTreeSet<String>>,
    maximum_items: u16,
    allow_create: bool,
    patch_schema: Option<Value>,
) -> Value {
    batch_input_schema(
        openapi_entity_input_schema(entity, writable_fields),
        maximum_items,
        allow_create,
        patch_schema,
    )
}

fn batch_input_schema(
    create_data_schema: Value,
    maximum_items: u16,
    allow_create: bool,
    patch_schema: Option<Value>,
) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["items"],
        "properties": {
            "changeContext": change_context_request_schema(),
            "items": openapi_batch_items_schema(
                create_data_schema,
                maximum_items,
                allow_create,
                patch_schema,
            )
        }
    })
}

/// The bounded array of batch items one grant admits. The batch request body
/// and the ingestion chunk body carry the same item shapes.
pub(crate) fn openapi_batch_items_schema(
    create_data_schema: Value,
    maximum_items: u16,
    allow_create: bool,
    patch_schema: Option<Value>,
) -> Value {
    let mut item_schemas = Vec::new();
    if allow_create {
        item_schemas.push(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["operation", "data"],
            "properties": {
                "operation": {"const": "create"},
                "data": create_data_schema,
            }
        }));
    }
    if let Some(patch_schema) = patch_schema {
        item_schemas.push(json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["operation", "recordId", "ifMatch", "patch"],
            "properties": {
                "operation": {"const": "patch"},
                "recordId": {"type": "string", "format": "uuid"},
                "ifMatch": {"type": "string", "minLength": 6, "maxLength": 256, "pattern": "^\\\"breg-[\\x21\\x23-\\x7E]+\\\"$"},
                "patch": patch_schema,
            }
        }));
    }
    json!({
        "type": "array",
        "minItems": 1,
        "maxItems": maximum_items,
        "items": {"oneOf": item_schemas}
    })
}

fn change_context_request_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "x-registry-maxCanonicalBytes": 16 * 1024,
        "properties": {
            "kind": {"type": "string", "enum": ["change", "correction"]},
            "reasonCode": bounded_nonempty_text_schema(64),
            "reasonText": bounded_nonempty_text_schema(4 * 1024),
            "sourceReferences": {
                "type": "array",
                "maxItems": 16,
                "items": bounded_nonempty_text_schema(256)
            }
        },
        "allOf": [{
            "if": {
                "required": ["kind"],
                "properties": {"kind": {"const": "correction"}}
            },
            "then": {"required": ["reasonCode"]}
        }]
    })
}

fn bounded_nonempty_text_schema(max_bytes: usize) -> Value {
    let mut schema = bounded_text_schema(max_bytes);
    schema
        .as_object_mut()
        .expect("bounded text schema is an object")
        .insert("minLength".to_owned(), json!(1));
    schema
}

fn bounded_text_schema(max_bytes: usize) -> Value {
    json!({
        "type": "string",
        "maxLength": max_bytes,
        "x-registry-maxBytes": max_bytes
    })
}

fn route_patch_schema(spec: OpenApiOperationSpec<'_>) -> Value {
    json_patch_array_schema(
        spec.entity,
        spec.access_profiles
            .route_profiles(&spec.route.access_profiles),
    )
    .0
}

pub(crate) fn is_patch_writable_field(
    entity: &CompiledEntity,
    writable_fields: &BTreeSet<String>,
    field: &crate::model::CompiledStoredField,
) -> bool {
    writable_fields.contains(&field.logical.id)
        && !entity.is_generated_identifier_immutable(&field.logical.id)
}

pub(crate) fn json_patch_array_schema<'a>(
    entity: &CompiledEntity,
    profile_ids: impl IntoIterator<Item = &'a str>,
) -> (Value, Vec<&'static str>) {
    let mut writable_paths = BTreeSet::new();
    let mut removable_paths = BTreeSet::new();
    let mut testable_paths = BTreeSet::new();
    let mut server_checked = BTreeSet::new();
    for profile_id in profile_ids {
        let profile = &entity.access_profiles[profile_id];
        if !profile.operations.contains(&Operation::Patch) {
            continue;
        }
        let readable =
            crate::disclosure::plan(entity, profile_id).response_fields(&profile.readable_fields);
        for field in &entity.stored_fields {
            let id = &field.logical.id;
            let path = format!(
                "/data/{}",
                registry_platform_yaml::escape_pointer_segment(&field.logical.api_name)
            );
            if is_patch_writable_field(entity, &profile.writable_fields, field) {
                writable_paths.insert(path.clone());
                if !field.required {
                    removable_paths.insert(path.clone());
                }
                if let Some(pattern) = entity
                    .fields
                    .get(id)
                    .and_then(|compiled| compiled.pattern.as_deref())
                {
                    if !crate::predicate::is_portable_regex_pattern(pattern) {
                        server_checked.insert(crate::predicate::field_rule_id(id, "pattern"));
                    }
                }
            }
            if field.logical.encryption.is_none() && readable.contains(id) {
                testable_paths.insert(path);
            }
            if let Some(compiled_field) = entity.fields.get(id) {
                for (kind, expr) in [
                    ("required-when", compiled_field.required_when.as_ref()),
                    ("allowed-when", compiled_field.allowed_when.as_ref()),
                ] {
                    if let Some(expr) = expr {
                        if readable.contains(id)
                            && expr
                                .subjects()
                                .iter()
                                .all(|subject| readable.contains(subject))
                        {
                            server_checked.insert(crate::predicate::field_rule_id(id, kind));
                        }
                    }
                }
            }
        }
    }

    let mut operations = Vec::new();
    let mut branches = Vec::new();
    for (operation, paths) in [
        ("add", &writable_paths),
        ("replace", &writable_paths),
        ("remove", &removable_paths),
        ("test", &testable_paths),
    ] {
        if paths.is_empty() {
            continue;
        }
        operations.push(operation);
        let mut branch = json!({
            "type": "object",
            "additionalProperties": false,
            "required": ["op", "path"],
            "properties": {
                "op": {"const": operation},
                "path": {"type": "string", "enum": paths}
            }
        });
        if operation != "remove" {
            branch["required"] = json!(["op", "path", "value"]);
            branch["properties"]["value"] = json!(true);
        }
        branches.push(branch);
    }

    let items = if branches.is_empty() {
        json!(false)
    } else {
        json!({"oneOf": branches})
    };
    let mut schema = json!({
        "type": "array",
        "minItems": 1,
        "maxItems": 128,
        "items": items,
        "not": {"items": {
            "required": ["op"],
            "properties": {"op": {"const": "test"}}
        }}
    });
    if !server_checked.is_empty() {
        schema
            .as_object_mut()
            .expect("patch schema is an object")
            .insert(
                "x-registry-serverChecked".to_owned(),
                json!(server_checked.into_iter().collect::<Vec<_>>()),
            );
    }
    (schema, operations)
}

fn operation_responses(spec: OpenApiOperationSpec<'_>) -> Value {
    let mut success = match spec.route.operation {
        Operation::Create => registry_record_success_response(
            spec,
            "Record created",
            StatusResponseHeaders::MutationCreate,
            single_response_schema(spec, mutation_record_member_schema(spec.schema_ref), false),
            single_response_schema(spec, mutation_record_member_schema(spec.schema_ref), true),
        ),
        Operation::Get => {
            let mut json_body = single_response_schema(spec, record_member_schema(spec), false);
            let mut json_ld_body = single_response_schema(spec, record_member_schema(spec), true);
            if spec.inline_actions {
                json_body["properties"]["actions"] = inline_actions_schema();
                json_ld_body["properties"]["actions"] = inline_actions_schema();
            }
            registry_record_success_response(
                spec,
                "Record returned",
                StatusResponseHeaders::ReadDetail,
                json_body,
                json_ld_body,
            )
        }
        Operation::Lookup => registry_record_success_response(
            spec,
            "Lookup resolved to one record",
            StatusResponseHeaders::NoStore,
            single_response_schema(spec, record_member_schema(spec), false),
            single_response_schema(spec, record_member_schema(spec), true),
        ),
        Operation::List => registry_record_success_response(
            spec,
            "Records returned",
            StatusResponseHeaders::NoStore,
            list_response_schema(spec, false),
            list_response_schema(spec, true),
        ),
        Operation::Snapshot => registry_record_success_response(
            spec,
            "Historical records returned",
            StatusResponseHeaders::NoStore,
            snapshot_response_schema(spec, false),
            snapshot_response_schema(spec, true),
        ),
        Operation::Patch => registry_record_success_response(
            spec,
            "Record patched",
            StatusResponseHeaders::Mutation,
            patch_response_schema(spec, false),
            patch_response_schema(spec, true),
        ),
        Operation::Tombstone => registry_record_success_response(
            spec,
            "Record tombstoned",
            StatusResponseHeaders::Mutation,
            single_response_schema(spec, mutation_record_member_schema(spec.schema_ref), false),
            single_response_schema(spec, mutation_record_member_schema(spec.schema_ref), true),
        ),
        Operation::Batch => {
            let batch = spec
                .entity
                .batch
                .as_ref()
                .expect("batch routes require compiled bounds");
            let (allow_create, allow_patch) = batch_permissions(spec);
            success_response(
                "Atomic batch committed",
                StatusResponseHeaders::Mutation,
                batch_response_schema(
                    json!({"$ref": format!("#/components/schemas/{}", spec.schema_ref)}),
                    batch.maximum_items,
                    allow_create,
                    allow_patch,
                    allow_patch && spec.entity.hierarchy.is_some(),
                ),
            )
        }
        Operation::Revisions => registry_record_success_response(
            spec,
            "Record revisions returned",
            StatusResponseHeaders::NoStore,
            revision_response_schema(spec, false),
            revision_response_schema(spec, true),
        ),
        Operation::Import => {
            unreachable!("import routes are served only by the ingestion-run surface")
        }
        Operation::Reference => unreachable!("a reference grant has no route"),
        Operation::Invoke | Operation::Start => success_response(
            "Action accepted",
            StatusResponseHeaders::ActionMutation,
            json!({"type": "object"}),
        ),
    };
    if let Some(schema) = geojson_response_schema(spec) {
        success["content"]["application/geo+json"] = json!({"schema": schema});
        success["headers"]["Vary"] = json!({
            "description": "Responses vary by authorization and negotiated representation.",
            "schema": {"type": "string"}
        });
        if spec.route.operation == Operation::Get {
            success["headers"]["ETag"]["description"] = json!(
                "Strong Registry mutation precondition for JSON and JSON-LD only. GeoJSON does not return this validator."
            );
            success["headers"]["Cache-Control"] = json!({
                "description": "Protected GeoJSON responses are not stored.",
                "schema": {"type": "string"}
            });
        }
    }
    let success_status = if spec.route.operation == Operation::Create {
        "201"
    } else {
        "200"
    };
    let mut responses = Map::from_iter([(success_status.to_owned(), success)]);
    let required_filters = example_required_filters(spec);
    for (status, problems) in problem_responses(
        spec.route.operation,
        operation_may_refuse_write(spec),
        required_filters.is_some(),
        operation_may_require_proposal(spec),
        spec.entity.hierarchy.is_some(),
        record_may_fail_field_rule(spec.entity),
    ) {
        let examples = problems
            .iter()
            .map(|problem| {
                let mut value = problem_example(status, problem.code, problem.detail);
                if problem.code == FILTER_REQUIRED.code {
                    if let Some(required_filters) = &required_filters {
                        value["requiredFilters"] = json!(required_filters);
                    }
                }
                (problem.code.to_owned(), json!({"value": value}))
            })
            .collect::<Map<_, _>>();
        let mut response = json!({
            "description": "Problem response",
            "headers": {
                "traceparent": traceparent_header("Trace context for this problem response."),
                "Cache-Control": no_store_header()
            },
            "content": {
                "application/problem+json": {
                    "schema": {"$ref": "#/components/schemas/Problem"},
                    "examples": examples
                }
            }
        });
        if status == "401" {
            response["headers"]["WWW-Authenticate"] = bearer_challenge_header();
        }
        responses.insert(status.to_owned(), response);
    }
    Value::Object(responses)
}

#[derive(Clone, Copy)]
enum StatusResponseHeaders {
    ReadDetail,
    NoStore,
    Mutation,
    MutationCreate,
    ProposalCreate,
    ActionMutation,
}

fn success_response(description: &str, headers: StatusResponseHeaders, schema: Value) -> Value {
    let mut response = Map::from_iter([
        ("description".to_owned(), json!(description)),
        (
            "content".to_owned(),
            json!({"application/json": {"schema": schema}}),
        ),
    ]);
    let mut header_map = match headers {
        StatusResponseHeaders::ReadDetail => json!({
            "ETag": etag_header(),
        }),
        StatusResponseHeaders::NoStore => json!({
            "Cache-Control": no_store_header(),
        }),
        StatusResponseHeaders::Mutation => json!({
            "ETag": etag_header(),
        }),
        StatusResponseHeaders::MutationCreate => json!({
            "ETag": etag_header(),
            "Location": {"description": "Relative URL of the created record.", "schema": {"type": "string"}},
        }),
        StatusResponseHeaders::ProposalCreate => json!({
            "ETag": proposal_etag_header(),
            "Location": {"description": "Relative URL of the created Proposal.", "schema": {"type": "string"}},
        }),
        StatusResponseHeaders::ActionMutation => json!({}),
    };
    header_map
        .as_object_mut()
        .expect("response headers are objects")
        .insert(
            "traceparent".to_owned(),
            traceparent_header("Trace context for this response."),
        );
    header_map
        .as_object_mut()
        .expect("response headers are objects")
        .insert("Cache-Control".to_owned(), no_store_header());
    response.insert("headers".to_owned(), header_map);
    Value::Object(response)
}

fn registry_record_success_response(
    spec: OpenApiOperationSpec<'_>,
    description: &str,
    headers: StatusResponseHeaders,
    json_schema: Value,
    json_ld_schema: Value,
) -> Value {
    let mut response = success_response(description, headers, json_schema);
    response["content"]["application/ld+json"] = json!({"schema": json_ld_schema});
    response["headers"]["Link"] = json!({
        "description": "Emitted only for application/json and application/ld+json Registry Record responses and omitted for application/geo+json. Carries the Registry Record profile and caller-visible record type schema. The describedby target includes the configured deployment prefix and is never derived from Host or forwarded headers.",
        "schema": {
            "type": "string",
            "example": link_header_value(spec.response_entity, "")
                .expect("compiled entity identifiers are safe response-header components")
        }
    });
    response["headers"]["Vary"] = json!({
        "description": "Responses vary by authorization and negotiated representation.",
        "schema": {"type": "string"}
    });
    response
}

/// The challenge a bearer-authenticated route sends with every 401. It is the
/// same for every refused credential.
pub(crate) fn bearer_challenge_header() -> Value {
    json!({
        "description": "The authentication scheme the route accepts. The challenge is the same for every refused credential.",
        "schema": {"type": "string", "const": "Bearer"}
    })
}

fn no_store_header() -> Value {
    json!({"description": "Caller-dependent responses must not be stored.", "schema": {"const": "no-store"}})
}

fn etag_header() -> Value {
    json!({
        "description": "Strong Registry ETag bound to the record, package revision, caller profile, and response field set.",
        "schema": {"type": "string", "pattern": "^\\\"breg-[\\x21\\x23-\\x7E]+\\\"$"}
    })
}

fn proposal_etag_header() -> Value {
    json!({
        "description": "Strong Registry ETag for the created Proposal.",
        "schema": {"type": "string", "pattern": "^\\\"breg-[\\x21\\x23-\\x7E]+\\\"$"}
    })
}

fn traceparent_header(description: &str) -> Value {
    json!({
        "description": description,
        "schema": traceparent_schema(),
        "example": OPENAPI_EXAMPLE_TRACEPARENT,
    })
}

fn traceparent_schema() -> Value {
    json!({
        "type": "string",
        "minLength": 55,
        "maxLength": 55,
        "pattern": "^00-[0-9a-f]{32}-[0-9a-f]{16}-[0-9a-f]{2}$"
    })
}

fn record_member_schema(spec: OpenApiOperationSpec<'_>) -> Value {
    let profiles = spec
        .access_profiles
        .route_profiles(&spec.route.access_profiles);
    let readable = profiles
        .into_iter()
        .flat_map(|profile| selectable_fields_for_profile(spec, profile))
        .collect::<BTreeSet<_>>();
    let properties = spec
        .response_entity
        .stored_fields
        .iter()
        .filter(|field| readable.contains(&field.logical.id))
        .map(|field| {
            (
                field.logical.api_name.clone(),
                stored_field_value_schema(
                    field,
                    spec.response_entity.fields[&field.logical.id]
                        .generate
                        .is_some(),
                ),
            )
        })
        .chain(
            spec.response_entity
                .derived_fields
                .values()
                .filter(|field| readable.contains(&field.logical.id))
                .map(|field| {
                    (
                        field.logical.api_name.clone(),
                        field_value_schema(&field.logical.field_type, true),
                    )
                }),
        )
        .collect::<Map<_, _>>();
    json!({"type":"object","additionalProperties":false,
        "required":["recordId","revisionId","domainData"],
        "properties":{"recordId":{"type":"string","format":"uuid"},
            "revisionId":{"type":"string","pattern":"^[1-9][0-9]*$"},
            "domainData":{"type":"object","additionalProperties":false,"properties":properties}}})
}

fn mutation_record_member_schema(schema_ref: &str) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["recordId", "revisionId", "domainData"],
        "properties": {
            "recordId": {"type": "string", "format": "uuid"},
            "revisionId": {"type": "string", "pattern": "^[1-9][0-9]*$"},
            "domainData": {"$ref": format!("#/components/schemas/{schema_ref}")},
        }
    })
}

fn snapshot_reference_schema() -> Value {
    json!({"type": "string", "maxLength": crate::query::MAX_OPAQUE_VALUE_BYTES})
}

fn response_meta_schema(spec: OpenApiOperationSpec<'_>) -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["registryId", "datasetId", "recordTypeId"],
        "properties": {
            "registryId": {"const": spec.registry_identifier},
            "datasetId": {
                "const": spec.response_entity.primary_dataset.as_deref()
                    .expect("served entities have a compiled primary dataset")
            },
            "recordTypeId": {"const": spec.response_entity.id}
        }
    })
}

fn single_response_schema(
    spec: OpenApiOperationSpec<'_>,
    member_schema: Value,
    json_ld: bool,
) -> Value {
    let mut required = vec!["data", "meta"];
    let mut properties = Map::from_iter([
        ("data".to_owned(), member_schema),
        ("meta".to_owned(), response_meta_schema(spec)),
    ]);
    if json_ld {
        required.push("@context");
        properties.insert("@context".to_owned(), json!({"const": CONTEXT_IDENTIFIER}));
    }
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties
    })
}

/// A Patch answer. One that changes a hierarchy node's parent also states what
/// moved.
fn patch_response_schema(spec: OpenApiOperationSpec<'_>, json_ld: bool) -> Value {
    let mut schema = single_response_schema(
        spec,
        mutation_record_member_schema(spec.schema_ref),
        json_ld,
    );
    if spec.entity.hierarchy.is_some() {
        schema["properties"]["hierarchyMove"] = hierarchy_move_schema();
    }
    schema
}

/// What a change of parent moved: the nodes and the referencing Records of each type the caller may count.
fn hierarchy_move_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["movedNodes", "records"],
        "properties": {
            "movedNodes": {"type": "integer", "minimum": 0},
            "records": {
                "type": "object",
                "additionalProperties": {"type": "integer", "minimum": 0}
            }
        }
    })
}

fn page_info_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["nextCursor"],
        "properties": {
            "nextCursor": {"type": ["string", "null"], "maxLength": crate::query::MAX_CURSOR_TOKEN_BYTES}
        }
    })
}

fn collection_response_schema(
    spec: OpenApiOperationSpec<'_>,
    member_schema: Value,
    mut extensions: Map<String, Value>,
    required_extensions: &[&'static str],
    json_ld: bool,
) -> Value {
    let mut required = vec!["items", "pageInfo", "meta"];
    required.extend_from_slice(required_extensions);
    let mut properties = Map::from_iter([
        (
            "items".to_owned(),
            json!({"type": "array", "items": member_schema}),
        ),
        ("pageInfo".to_owned(), page_info_schema()),
        ("meta".to_owned(), response_meta_schema(spec)),
    ]);
    properties.append(&mut extensions);
    if json_ld {
        required.push("@context");
        properties.insert("@context".to_owned(), json!({"const": CONTEXT_IDENTIFIER}));
    }
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": required,
        "properties": properties
    })
}

fn inline_actions_schema() -> Value {
    json!({
        "type": "array",
        "description": "Present when requested with `?include=actions`. Ordered by Action ID.",
        "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["action", "kind", "availability"],
            "properties": {
                "action": {"type": "string"},
                "kind": {"type": "string", "enum": ["immediate", "proposal"]},
                "availability": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["available"],
                    "properties": {
                        "available": {"type": ["boolean", "null"]},
                        "reason": {"type": "string"},
                        "code": {"type": "string"},
                        "label": {"type": "string"},
                        "missingInputs": {
                            "type": "array",
                            "items": {"type": "string"}
                        },
                        "observedRevision": {"type": ["integer", "null"], "format": "int64", "minimum": 1},
                        "checked": {
                            "type": "array",
                            "items": {"type": "string"}
                        },
                        "notChecked": {
                            "type": "object",
                            "additionalProperties": {"type": "string"}
                        }
                    }
                }
            }
        }
    })
}

fn list_response_schema(spec: OpenApiOperationSpec<'_>, json_ld: bool) -> Value {
    let mut member = record_member_schema(spec);
    let mut extensions = Map::from_iter([(
        "count".to_owned(),
        json!({"type": "integer", "format": "int64", "minimum": 0}),
    )]);
    if spec.inline_actions {
        member["properties"]["actions"] = inline_actions_schema();
        extensions.insert(
            "actionsChecked".to_owned(),
            json!({
                "type": "array",
                "description": "Present when requested with `?include=actions&actions=...`.",
                "items": {"const": "guards"}
            }),
        );
    }
    let mut schema = collection_response_schema(spec, member, extensions, &[], json_ld);
    if matches!(
        spec.route.query_kind,
        Some(CompiledQueryKind::Current | CompiledQueryKind::AsOf)
    ) {
        let as_of = temporal_value_schema(spec.route, spec.query, spec.access_profiles)
            .expect("current and as-of routes have a compiled temporal binding");
        let meta = &mut schema["properties"]["meta"];
        meta["properties"]["asOf"] = as_of;
        if let Some(required) = meta["required"].as_array_mut() {
            required.push(json!("asOf"));
        }
    }
    schema
}

fn snapshot_response_schema(spec: OpenApiOperationSpec<'_>, json_ld: bool) -> Value {
    let mut extensions = Map::from_iter([
        ("snapshot".to_owned(), snapshot_reference_schema()),
        (
            "count".to_owned(),
            json!({"type": "integer", "format": "int64", "minimum": 0}),
        ),
    ]);
    if let Some(valid_at) = temporal_value_schema(spec.route, spec.query, spec.access_profiles) {
        extensions.insert("validAt".to_owned(), valid_at);
    }
    collection_response_schema(
        spec,
        record_member_schema(spec),
        extensions,
        &["snapshot"],
        json_ld,
    )
}

fn geojson_profiles<'a>(spec: OpenApiOperationSpec<'a>) -> Vec<&'a str> {
    let Some(binding) = &spec.response_entity.geojson else {
        return Vec::new();
    };
    if spec.route.revision_kind.is_some()
        || spec.entity.id != spec.response_entity.id
        || read_path_for_route(spec.route, spec.entity).is_some()
        || !matches!(
            (spec.route.operation, spec.route.query_kind),
            (Operation::Get, None) | (Operation::List, Some(CompiledQueryKind::List))
        )
    {
        return Vec::new();
    }
    spec.route
        .access_profiles
        .iter()
        .filter(|profile_id| spec.access_profiles.includes(profile_id))
        .filter(|profile_id| {
            spec.entity
                .access_profiles
                .get(profile_id.as_str())
                .is_some_and(|profile| profile.readable_fields.contains(&binding.geometry_field))
        })
        .map(String::as_str)
        .collect()
}

fn geojson_feature_schema(
    entity: &CompiledEntity,
    geometry_field: &str,
    fields: &BTreeSet<String>,
    description: &str,
) -> Option<Value> {
    let geometry = entity.fields.get(geometry_field)?;
    let mut properties = Map::new();
    for field in &entity.stored_fields {
        if fields.contains(&field.logical.id) && field.logical.id != geometry_field {
            properties.insert(
                field.logical.api_name.clone(),
                stored_field_value_schema(
                    field,
                    entity.fields[&field.logical.id].generate.is_some(),
                ),
            );
        }
    }
    for field in entity.derived_fields.values() {
        if fields.contains(&field.logical.id) && field.logical.id != geometry_field {
            properties.insert(
                field.logical.api_name.clone(),
                field_value_schema(&field.logical.field_type, true),
            );
        }
    }
    Some(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "id", "geometry", "properties", "registry"],
        "properties": {
            "type": {"const": "Feature"},
            "id": {"type": "string", "format": "uuid"},
            "geometry": {"anyOf": [field_schema(&geometry.field_type), {"type": "null"}]},
            "properties": {"type": "object", "additionalProperties": false, "properties": properties},
            "registry": {
                "type": "object",
                "additionalProperties": false,
                "required": ["revision"],
                "properties": {"revision": {"type": "integer", "format": "int64", "minimum": 1}}
            }
        },
        "description": description
    }))
}

fn geojson_response_schema(spec: OpenApiOperationSpec<'_>) -> Option<Value> {
    let profiles = geojson_profiles(spec);
    if profiles.is_empty() {
        return None;
    }
    let entity = spec.response_entity;
    let binding = entity.geojson.as_ref()?;
    let fields: BTreeSet<_> = profiles
        .iter()
        .flat_map(|profile| selectable_fields_for_profile(spec, profile))
        .collect();
    let feature = geojson_feature_schema(
        entity,
        &binding.geometry_field,
        &fields,
        "Selected logical fields use their API names. The primary Point appears only as geometry. Omitting it from $select returns null geometry. Registry record metadata is in the registry foreign member.",
    )?;
    if spec.route.operation == Operation::Get {
        return Some(feature);
    }
    let collection = list_response_schema(spec, false);
    Some(json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "features", "numberReturned", "registry"],
        "properties": {
            "type": {"const": "FeatureCollection"},
            "features": {"type": "array", "items": feature},
            "numberReturned": {"type": "integer", "minimum": 0},
            "registry": {
                "type": "object",
                "additionalProperties": false,
                "required": ["pageInfo"],
                "properties": {
                    "pageInfo": collection["properties"]["pageInfo"],
                    "count": collection["properties"]["count"]
                }
            }
        },
        "description": "Live authorized collection. Follow registry.pageInfo.nextCursor with the same representation and authority. A refresh starts a fresh traversal; concurrent edits can change membership. Count is present only when requested and permitted."
    }))
}

fn geojson_selection_examples(spec: OpenApiOperationSpec<'_>, profiles: &[&str]) -> Value {
    let binding = spec
        .response_entity
        .geojson
        .as_ref()
        .expect("GeoJSON profiles have a binding");
    let geometry = spec
        .response_entity
        .api_field_name(&binding.geometry_field)
        .expect("compiled GeoJSON binding has an API field");
    let attributes: BTreeSet<_> = profiles
        .iter()
        .flat_map(|profile| selectable_fields_for_profile(spec, profile))
        .filter(|field| field != &binding.geometry_field)
        .filter_map(|field| {
            spec.response_entity
                .api_field_name(&field)
                .map(str::to_owned)
        })
        .collect();
    let attributes: Vec<_> = attributes.into_iter().take(2).collect();
    let mut with_geometry = attributes.clone();
    with_geometry.push(geometry.to_owned());
    let mut examples = Map::from_iter([(
        "withGeometry".to_owned(),
        json!({
            "summary": "Include the Point to render a map feature",
            "value": with_geometry.join(",")
        }),
    )]);
    if !attributes.is_empty() {
        examples.insert(
            "withoutGeometry".to_owned(),
            json!({
                "summary": "Select attributes only; GeoJSON geometry is null",
                "value": attributes.join(",")
            }),
        );
    }
    Value::Object(examples)
}

pub(crate) fn batch_response_schema(
    domain_schema: Value,
    maximum_items: u16,
    allow_create: bool,
    allow_patch: bool,
    moves_nodes: bool,
) -> Value {
    let operations = [
        allow_create.then_some("create"),
        allow_patch.then_some("patch"),
    ]
    .into_iter()
    .flatten()
    .collect::<Vec<_>>();
    let mut schema = json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["snapshot", "results"],
        "properties": {
            "snapshot": snapshot_reference_schema(),
            "results": {
                "type": "array",
                "minItems": 1,
                "maxItems": maximum_items,
                "items": {
                    "type": "object",
                    "additionalProperties": false,
                    "required": ["operation", "record", "etag"],
                    "properties": {
                        "operation": {"enum": operations},
                        "record": {
                            "type": "object",
                            "additionalProperties": false,
                            "required": ["recordId", "revisionId", "domainData"],
                            "properties": {
                                "recordId": {"type": "string", "format": "uuid"},
                                "revisionId": {"type": "string", "pattern": "^[1-9][0-9]*$"},
                                "domainData": domain_schema,
                            },
                        },
                        "etag": {"type": "string", "pattern": "^\\\"breg-[\\x21\\x23-\\x7E]+\\\"$"},
                    }
                }
            }
        }
    });
    if moves_nodes {
        schema["properties"]["results"]["items"]["properties"]["hierarchyMove"] =
            hierarchy_move_schema();
    }
    schema
}

fn revision_response_schema(spec: OpenApiOperationSpec<'_>, json_ld: bool) -> Value {
    let mut properties = Map::from_iter([
        (
            "recordId".to_owned(),
            json!({"type": "string", "format": "uuid"}),
        ),
        (
            "revisionId".to_owned(),
            json!({"type": "string", "pattern": "^[1-9][0-9]*$"}),
        ),
        (
            "predecessorRevision".to_owned(),
            json!({"type": ["integer", "null"], "format": "int64", "minimum": 1}),
        ),
        (
            "lifecycle".to_owned(),
            json!({"type": "string", "enum": ["active", "tombstoned"]}),
        ),
        (
            "mutationKind".to_owned(),
            json!({"type": "string", "enum": ["create", "patch", "tombstone", "migration"]}),
        ),
        ("packageRevision".to_owned(), json!({"type": "string"})),
        ("operationIdentifier".to_owned(), json!({"type": "string"})),
        ("actorReference".to_owned(), json!({"type": "string"})),
        ("requestReference".to_owned(), json!({"type": "string"})),
        (
            "createdAt".to_owned(),
            json!({"type": "string", "format": "date-time"}),
        ),
        (
            "domainData".to_owned(),
            json!({"$ref": format!("#/components/schemas/{}", spec.schema_ref)}),
        ),
    ]);
    if let Some(change_context) = revision_change_context_schema(spec) {
        properties.insert("changeContext".to_owned(), change_context);
    }
    if spec.proposal_links {
        properties.insert("proposal".to_owned(), revision_proposal_schema());
    }
    let item = json!({
        "type": "object",
        "additionalProperties": false,
        "required": [
            "recordId",
            "revisionId",
            "predecessorRevision",
            "lifecycle",
            "packageRevision",
            "operationIdentifier",
            "mutationKind",
            "actorReference",
            "requestReference",
            "createdAt",
            "domainData"
        ],
        "properties": properties
    });
    if spec.route.revision_kind == Some(CompiledRevisionKind::Detail) {
        single_response_schema(spec, item, json_ld)
    } else {
        let mut collection = collection_response_schema(spec, item, Map::new(), &[], json_ld);
        collection["properties"]["items"]["maxItems"] =
            json!(crate::model::MAX_REVISION_HISTORY_RECORDS);
        collection
    }
}

/// The Proposal submission that wrote a revision. Present only for a revision
/// a Proposal wrote, and only when the caller could read that Proposal.
fn revision_proposal_schema() -> Value {
    json!({
        "type": "object",
        "additionalProperties": false,
        "required": ["actionId", "proposalId", "submissionVersion"],
        "properties": {
            "actionId": {"type": "string"},
            "proposalId": {"type": "string", "format": "uuid"},
            "submissionVersion": {"type": "integer", "format": "int64", "minimum": 1}
        }
    })
}

fn revision_change_context_schema(spec: OpenApiOperationSpec<'_>) -> Option<Value> {
    let mut fields = Vec::new();
    for profile_id in spec
        .access_profiles
        .route_profiles(&spec.route.access_profiles)
    {
        let Some(profile) = spec.entity.access_profiles.get(profile_id) else {
            continue;
        };
        for field in &profile.provenance_fields {
            if !fields.contains(field) {
                fields.push(*field);
            }
        }
    }
    change_context_response_schema(&fields)
}

fn change_context_response_schema(fields: &[ProvenanceFieldSource]) -> Option<Value> {
    if fields.is_empty() {
        return None;
    }
    let mut properties = Map::new();
    for field in fields {
        match field {
            ProvenanceFieldSource::Kind => {
                properties.insert(
                    "kind".to_owned(),
                    json!({"type": "string", "enum": ["change", "correction"]}),
                );
            }
            ProvenanceFieldSource::ReasonCode => {
                properties.insert("reasonCode".to_owned(), bounded_nonempty_text_schema(64));
            }
            ProvenanceFieldSource::ReasonText => {
                properties.insert("reasonText".to_owned(), bounded_text_schema(4 * 1024));
            }
            ProvenanceFieldSource::SourceReferences => {
                properties.insert(
                    "sourceReferences".to_owned(),
                    json!({
                        "type": "array",
                        "maxItems": 16,
                        "items": bounded_text_schema(256)
                    }),
                );
            }
            ProvenanceFieldSource::ActingFor => {
                properties.insert(
                    "actingFor".to_owned(),
                    json!({
                        "type": "string",
                        "format": "uuid"
                    }),
                );
            }
        }
    }
    Some(Value::Object(Map::from_iter([
        ("type".to_owned(), json!("object")),
        ("additionalProperties".to_owned(), json!(false)),
        ("properties".to_owned(), Value::Object(properties)),
    ])))
}

#[cfg(test)]
#[path = "tests/artifacts_response_schema_tests.rs"]
mod artifacts_response_schema_tests;

#[derive(Clone, Copy)]
struct ProblemExample {
    code: &'static str,
    detail: &'static str,
}

impl ProblemExample {
    const fn from_code(code: crate::problem::ProblemCode) -> Self {
        Self {
            code: code.code(),
            detail: code.description(),
        }
    }
}

const AUTHENTICATION_REFUSAL_PROBLEM_CODE: crate::problem::ProblemCode =
    crate::problem::ProblemCode::AuthenticationRefused;

const AUTHENTICATION_REFUSAL_EXAMPLE: ProblemExample =
    ProblemExample::from_code(AUTHENTICATION_REFUSAL_PROBLEM_CODE);

const ACCESS_PROFILE_AMBIGUOUS: ProblemExample = ProblemExample {
    code: crate::problem::ProblemCode::AccessProfileAmbiguous.code(),
    detail: crate::problem::ProblemCode::AccessProfileAmbiguous.description(),
};

const PROFILE_NOT_AUTHORIZED: ProblemExample = ProblemExample {
    code: crate::problem::ProblemCode::ProfileNotAuthorized.code(),
    detail: crate::problem::ProblemCode::ProfileNotAuthorized.description(),
};

const FILTER_REQUIRED: ProblemExample = ProblemExample {
    code: crate::problem::ProblemCode::QueryFilterRequired.code(),
    detail: crate::problem::ProblemCode::QueryFilterRequired.description(),
};

const WRITE_OUTSIDE_BOUNDARY: ProblemExample = ProblemExample {
    code: "write.outside-boundary",
    detail: "The write falls outside what the selected access profile may write: its row boundary or a disclosure condition.",
};

/// Whether a write by a profile the document describes may be refused as
/// outside what the profile may write: the profile has a row boundary, or a
/// disclosure condition binds it. A bound Patch or Batch item is refused when
/// it would lift a mark or overwrite a withheld field, and a bound Create only
/// when a `record` condition would withhold the resulting record.
fn operation_may_refuse_write(spec: OpenApiOperationSpec<'_>) -> bool {
    let profile_may_be_refused = |profile_id: &str| {
        let has_boundaries = spec
            .entity
            .access_profiles
            .get(profile_id)
            .is_some_and(|profile| !profile.row_boundaries.is_empty())
            || !crate::membership::boundaries(spec.entity, profile_id).is_empty();
        let disclosure = crate::disclosure::plan(spec.entity, profile_id);
        let disclosure_refuses = if spec.route.operation == Operation::Create {
            disclosure
                .conditions()
                .iter()
                .any(|condition| matches!(condition.withhold, DisclosureWithhold::Record))
        } else {
            !disclosure.is_empty()
        };
        has_boundaries || disclosure_refuses
    };
    spec.access_profiles
        .route_profiles(&spec.route.access_profiles)
        .into_iter()
        .any(profile_may_be_refused)
}

/// Whether mutation policy sends a write this operation describes to a
/// Proposal.
fn operation_may_require_proposal(spec: OpenApiOperationSpec<'_>) -> bool {
    if spec.route.operation == Operation::Batch {
        return batch_item_may_require_proposal(
            spec.entity,
            spec.access_profiles
                .route_profiles(&spec.route.access_profiles),
        );
    }
    spec.entity
        .change_control
        .as_ref()
        .is_some_and(|control| control.required_for.contains(&spec.route.operation))
}

/// Whether mutation policy sends to a Proposal an item that one of these
/// profiles may put in a Batch or an ingestion chunk.
pub(crate) fn batch_item_may_require_proposal<'a>(
    entity: &CompiledEntity,
    profile_ids: impl IntoIterator<Item = &'a str>,
) -> bool {
    let Some(control) = &entity.change_control else {
        return false;
    };
    profile_ids.into_iter().any(|profile_id| {
        let granted = &entity.access_profiles[profile_id].operations;
        [Operation::Create, Operation::Patch]
            .iter()
            .any(|item| granted.contains(item) && control.required_for.contains(item))
    })
}

/// The search criteria a list by a profile the document describes must carry,
/// projected as `{fields, minimumLength?}` using API field names: those of the
/// first such profile whose grant requires any. `None` when no described
/// profile's grant does, so the list is never refused for want of search
/// criteria.
fn example_required_filters(
    spec: OpenApiOperationSpec<'_>,
) -> Option<Vec<crate::model::RequiredFilterAlternative>> {
    query_profiles_for_route(spec.route, spec.query, spec.access_profiles)
        .iter()
        .find(|operation| !operation.required_filters.is_empty())
        .map(|operation| operation.projected_required_filters(spec.response_entity))
}

fn problem_responses(
    operation: Operation,
    may_refuse_write: bool,
    may_require_filter: bool,
    may_require_proposal: bool,
    is_hierarchy: bool,
    may_fail_field_rule: bool,
) -> BTreeMap<&'static str, Vec<ProblemExample>> {
    let mut responses = BTreeMap::from([
        (
            "400",
            vec![
                ProblemExample {
                    code: "request.invalid",
                    detail: "The request is invalid.",
                },
                ACCESS_PROFILE_AMBIGUOUS,
            ],
        ),
        ("401", vec![AUTHENTICATION_REFUSAL_EXAMPLE]),
        ("403", vec![PROFILE_NOT_AUTHORIZED]),
        (
            "404",
            vec![ProblemExample {
                code: "resource.not-found",
                detail: "The requested resource was not found.",
            }],
        ),
        (
            "503",
            vec![ProblemExample {
                code: "source.unavailable",
                detail: "The Registry data service is unavailable.",
            }],
        ),
        (
            "504",
            vec![ProblemExample {
                code: "request.timeout",
                detail: "The request timed out.",
            }],
        ),
    ]);
    if matches!(
        operation,
        Operation::List | Operation::Lookup | Operation::Snapshot
    ) {
        responses.entry("400").or_default().extend([
            ProblemExample {
                code: "query.invalid",
                detail: "The query request is invalid.",
            },
            ProblemExample {
                code: "query.cursor-invalid",
                detail: "The query cursor is invalid.",
            },
        ]);
    }
    if operation == Operation::List && may_require_filter {
        responses.entry("400").or_default().push(FILTER_REQUIRED);
    }
    if operation == Operation::Lookup {
        responses.entry("404").or_default().push(ProblemExample {
            code: "lookup.unresolved",
            detail: "The lookup did not resolve exactly one record.",
        });
        responses.insert(
            "415",
            vec![ProblemExample {
                code: "unsupported.media-type",
                detail: "The request media type is not supported.",
            }],
        );
    }
    if matches!(
        operation,
        Operation::Create | Operation::Patch | Operation::Tombstone | Operation::Batch
    ) {
        responses
            .entry("400")
            .or_default()
            .push(ProblemExample::from_code(
                crate::problem::ProblemCode::IdempotencyKeyInvalid,
            ));
        responses.insert(
            "503",
            vec![ProblemExample {
                code: "service.unavailable",
                detail: "The Registry mutation service is unavailable.",
            }],
        );
        let mut conflicts = vec![
            ProblemExample {
                code: "mutation.conflict",
                detail: "The mutation conflicts with current state.",
            },
            ProblemExample {
                code: "idempotency.key-reused",
                detail: "The idempotency key is bound to another request.",
            },
        ];
        if is_hierarchy
            && matches!(
                operation,
                Operation::Create | Operation::Patch | Operation::Batch
            )
        {
            for code in [
                crate::problem::ProblemCode::HierarchyCycle,
                crate::problem::ProblemCode::HierarchyTooDeep,
                crate::problem::ProblemCode::HierarchyMoveTooLarge,
            ] {
                conflicts.push(ProblemExample::from_code(code));
            }
        }
        responses.insert("409", conflicts);
        responses.insert(
            "410",
            vec![ProblemExample {
                code: "idempotency.expired",
                detail: "The held response of the idempotency key expired; the key stays spent.",
            }],
        );
        responses.insert(
            "415",
            vec![ProblemExample {
                code: "unsupported.media-type",
                detail: "The request media type is not supported.",
            }],
        );
    }
    if matches!(
        operation,
        Operation::Create | Operation::Patch | Operation::Batch
    ) && may_refuse_write
    {
        responses
            .entry("403")
            .or_default()
            .push(WRITE_OUTSIDE_BOUNDARY);
    }
    if matches!(
        operation,
        Operation::Create | Operation::Patch | Operation::Batch
    ) && may_fail_field_rule
    {
        responses.insert(
            "422",
            vec![ProblemExample::from_code(
                crate::problem::ProblemCode::FieldRuleFailed,
            )],
        );
    }
    if may_require_proposal {
        responses
            .entry("409")
            .or_default()
            .push(ProblemExample::from_code(
                crate::problem::ProblemCode::MutationProposalRequired,
            ));
    }
    if operation == Operation::Batch && may_refuse_write {
        responses.insert(
            "412",
            vec![ProblemExample {
                code: "precondition.failed",
                detail: "The mutation precondition failed.",
            }],
        );
    }
    if matches!(operation, Operation::Patch | Operation::Tombstone) {
        responses.insert(
            "412",
            vec![ProblemExample {
                code: "precondition.failed",
                detail: "The mutation precondition failed.",
            }],
        );
        responses.insert(
            "428",
            vec![ProblemExample {
                code: "precondition.required",
                detail: "The mutation precondition is required.",
            }],
        );
    }
    responses
}

fn required_filters_problem_schema() -> Value {
    json!({
        "type": "array",
        "minItems": 1,
        "maxItems": crate::compiler::MAXIMUM_REQUIRED_FILTER_ALTERNATIVES,
        "items": {
            "type": "object",
            "additionalProperties": false,
            "required": ["fields"],
            "properties": {
                "fields": {
                    "type": "array",
                    "minItems": 1,
                    "maxItems": crate::query::MAX_FILTER_PREDICATES,
                    "uniqueItems": true,
                    "items": {"type": "string", "minLength": 1, "maxLength": 64}
                },
                "minimumLength": {
                    "type": "integer",
                    "minimum": 1,
                    "maximum": crate::contract::MAX_REQUIRED_FILTER_MINIMUM_LENGTH
                }
            }
        }
    })
}

fn problem_schema() -> Value {
    let write_outside_boundary = crate::problem::ProblemCode::WriteOutsideBoundary;
    let problem_identities = crate::problem::ProblemCode::DOCUMENTED
        .iter()
        .map(|code| {
            json!({"properties": {
                "code": {"const": code.code()},
                "type": {"const": code.type_uri()},
                "status": {"const": code.status()}
            }})
        })
        .collect::<Vec<_>>();
    json!({
        "anyOf": problem_identities,
        "type": "object",
        "additionalProperties": false,
        "required": ["type", "title", "status", "detail", "code", "traceId"],
        "properties": {
            "type": {"type": "string", "format": "uri", "maxLength": 256},
            "title": {"type": "string", "maxLength": 128},
            "status": {"type": "integer", "minimum": 400, "maximum": 599},
            "detail": {"type": "string", "maxLength": 256},
            "traceId": {"type": "string", "minLength": 32, "maxLength": 32, "pattern": "^[0-9a-f]{32}$"},
            "failedCheck": {"type": "string", "description": "The check that refused the request, included only in development."},
            "fieldPath": {"type": "string", "maxLength": 256},
            "refusalCode": {"type": "string", "minLength": 1, "maxLength": 128},
            "guardReason": {"type":"string","pattern":"^[a-z][a-z0-9_-]{0,63}$"},
            "reasonCode": {
                "type": "string",
                "enum": ["computation-error", "source-data-error", "disclosure-risk"]
            },
            "rule": {
                "type": "string",
                "enum": [
                    "pattern",
                    "compare",
                    "int-range",
                    "vocabulary",
                    "required-when",
                    "allowed-when"
                ]
            },
            "constraint": {
                "type": "object",
                "additionalProperties": false,
                "required": ["recordType", "constraintId"],
                "properties": {
                    "recordType": {"type": "string", "minLength": 1, "maxLength": 128},
                    "constraintId": {"type": "string", "minLength": 1, "maxLength": 128},
                    "field": {"type": "string", "minLength": 1, "maxLength": 128},
                    "left": {"type": "string", "minLength": 1, "maxLength": 128},
                    "right": {"type": "string", "minLength": 1, "maxLength": 128}
                },
                "oneOf": [
                    {
                        "required": ["field"],
                        "not": {"anyOf": [{"required": ["left"]}, {"required": ["right"]}]}
                    },
                    {
                        "required": ["left", "right"],
                        "not": {"required": ["field"]}
                    }
                ]
            },
            "atField": {"type": "string", "minLength": 1, "maxLength": 128},
            "notAfterField": {"type": "string", "minLength": 1, "maxLength": 128},
            "requiredFilters": required_filters_problem_schema(),
            "accessProfiles": {
                "type": "array",
                "minItems": 2,
                "uniqueItems": true,
                "items": {"type": "string", "minLength": 1, "maxLength": 128}
            },
            "actions": {
                "type": "array",
                "description": "The sorted IDs of the Proposal Actions that perform the refused operation on this Record type and that the caller may start.",
                "uniqueItems": true,
                "items": {"type": "string", "minLength": 1, "maxLength": 64}
            },
            "code": {
                "type": "string",
                "enum": crate::problem::ProblemCode::DOCUMENTED
                    .iter()
                    .map(|code| code.code())
                    .collect::<Vec<_>>()
            }
        },
        "allOf": [
            {
                "if": {"properties": {"code": {"enum": ["attachment.required","attachment.not-allowed","attachment.document-type","attachment.verification-pending","attachment.verification-rejected"]}}},
                "then": {
                    "required": ["fieldPath"],
                    "propertyNames": {"enum":["type","title","status","detail","code","traceId","fieldPath"]},
                    "properties": {
                        "fieldPath": {"type":"string","pattern":"^/attachments/[a-z][a-z0-9_-]{0,63}$"}
                    },
                    "allOf":[{
                        "if":{"properties":{"code":{"const":"attachment.verification-pending"}}},
                        "then":{"properties":{"status":{"const":409}}},
                        "else":{"properties":{"status":{"const":422}}}
                    }],
                    // The enclosing Problem schema owns all other members.
                    "additionalProperties": true
                }
            },
            {
                "if": {"properties": {"code": {"const": write_outside_boundary.code()}}},
                "then": {
                    "propertyNames": {"enum": [
                        "type", "title", "status", "detail", "code", "traceId", "failedCheck"
                    ]},
                    "properties": {
                        "type": {"const": write_outside_boundary.type_uri()},
                        "title": {"const": write_outside_boundary.title()},
                        "status": {"const": write_outside_boundary.status()},
                        "detail": {"const": write_outside_boundary.description()},
                        "code": {"const": write_outside_boundary.code()}
                    },
                    // The enclosing Problem schema owns all other members.
                    "additionalProperties": true
                }
            },
            {
                "if":{"properties":{"code":{"not":{"const":"action.guard-failed"}}}},
                "then":{"not":{"required":["guardReason"]}}
            },
            {
                "if": {"properties": {"code": {"const": "action.refused"}}},
                "then": {"required": ["refusalCode"], "properties": {"status": {"const": 422}}}
            },
            {
                "if": {"properties": {"code": {"const": "statistical-dataset.release-refused"}}},
                "then": {
                    "required": ["refusalCode"],
                    "properties": {
                        "status": {"const": 422},
                        "refusalCode": {"enum": [
                            "period-not-ended",
                            "before-first-period",
                            "provisional-after-final",
                            "already-withdrawn",
                            "negative-value",
                            "code-removed-from-list",
                            "period-served-by-earlier-series",
                            "code-outside-period-list"
                        ]}
                    }
                }
            },
            {
                "if": {"properties": {"code": {"not": {"enum": [
                    "action.refused",
                    "statistical-dataset.release-refused"
                ]}}}},
                "then": {"not": {"required": ["refusalCode"]}}
            },
            {
                "if": {"properties": {"code": {"const": "statistical-dataset.version-withdrawn"}}},
                "then": {"required": ["reasonCode"], "properties": {"status": {"const": 410}}}
            },
            {
                "if": {"properties": {"code": {"not": {"const": "statistical-dataset.version-withdrawn"}}}},
                "then": {"not": {"required": ["reasonCode"]}}
            },
            {
                "if": {"properties": {"code": {"const": "access-profile.ambiguous"}}},
                "then": {
                    "required": ["accessProfiles"],
                    "not": {"required": ["failedCheck"]},
                    "properties": {"status": {"const": 400}},
                    // The enclosing Problem schema owns all other members.
                    "additionalProperties": true
                }
            },
            {
                "if": {"properties": {"code": {"not": {"const": "access-profile.ambiguous"}}}},
                "then": {"not": {"required": ["accessProfiles"]}}
            },
            {
                "if": {"properties": {"code": {"const": "mutation.proposal-required"}}},
                "then": {
                    "required": ["actions"],
                    "properties": {"status": {"const": 409}}
                }
            },
            {
                "if": {"properties": {"code": {"not": {"const": "mutation.proposal-required"}}}},
                "then": {"not": {"required": ["actions"]}}
            },
            {
                "if": {"properties": {"code": {"const": "query.filter-required"}}},
                "then": {
                    "required": ["requiredFilters"],
                    "properties": {"status": {"const": 400}}
                }
            },
            {
                "if": {"properties": {"code": {"not": {"const": "query.filter-required"}}}},
                "then": {"not": {"required": ["requiredFilters"]}}
            },
            {
                "if": {"properties": {"code": {"const": "action.evidence-failed"}}},
                "then": {"properties": {
                    "status": {"const": 503},
                    "detail": {"const": "The declared Evidence dependency could not be accepted."},
                    "fieldPath": {"type": "string", "pattern": "^/evidence/[a-z][a-z0-9_-]{0,63}$"}
                }}
            },
            {
                "if": {"properties": {"code": {"const": "action.handler-failed"}}},
                "then": {"properties": {"status": {"const": 500}}}
            },
            {
                "if": {"anyOf": [
                    {"required": ["atField"]}, {"required": ["notAfterField"]}
                ]},
                "then": {
                    "required": ["atField", "notAfterField"],
                    "properties": {
                        "code": {"const": "request.invalid"},
                        "status": {"const": 400}
                    }
                }
            },
            {
                "if": {"anyOf": [{"required": ["rule"]}, {"required": ["constraint"]}]},
                "then": {
                    "properties": {"code": {"const": "field.rule-failed"}, "status": {"const": 422}}
                }
            },
            {
                "if": {"properties": {"code": {"const": "field.rule-failed"}}},
                "then": {
                    "properties": {"status": {"const": 422}}
                }
            }
        ]
    })
}

pub(crate) fn problem_example(status: &str, code: &str, detail: &str) -> Value {
    let mut example = json!({
        "type": crate::problem::type_uri(code),
        "title": match status {
            "400" => "Bad Request",
            "401" => "Unauthorized",
            "403" => "Forbidden",
            "404" => "Not Found",
            "409" => "Conflict",
            "410" => "Gone",
            "412" => "Precondition Failed",
            "413" => "Content Too Large",
            "415" => "Unsupported Media Type",
            "422" => "Unprocessable Entity",
            "428" => "Precondition Required",
            "500" => "Internal Server Error",
            "503" => "Service Unavailable",
            "504" => "Gateway Timeout",
            _ => "Request failed",
        },
        "status": status.parse::<u16>().expect("problem status is numeric"),
        "detail": detail,
        "code": code,
        "traceId": OPENAPI_EXAMPLE_TRACE_ID,
    });
    if code == crate::problem::ProblemCode::AccessProfileAmbiguous.code() {
        example["accessProfiles"] = json!(["profile-a", "profile-b"]);
    }
    if code == crate::problem::ProblemCode::MutationProposalRequired.code() {
        example["actions"] = json!(["action-a"]);
    }
    example
}

fn batch_permissions(spec: OpenApiOperationSpec<'_>) -> (bool, bool) {
    let profiles = spec
        .access_profiles
        .route_profiles(&spec.route.access_profiles);
    (
        profiles.iter().any(|profile_id| {
            spec.entity.access_profiles[*profile_id]
                .operations
                .contains(&Operation::Create)
        }),
        profiles.iter().any(|profile_id| {
            spec.entity.access_profiles[*profile_id]
                .operations
                .contains(&Operation::Patch)
        }),
    )
}

fn create_writable_fields_for_route(
    route: &CompiledRoute,
    entity: &CompiledEntity,
) -> BTreeSet<String> {
    route
        .access_profiles
        .iter()
        .filter_map(|profile_id| entity.access_profiles.get(profile_id))
        .filter(|profile| profile.operations.contains(&Operation::Create))
        .flat_map(|profile| profile.writable_fields.iter().cloned())
        .collect()
}

fn query_profile_extension(spec: OpenApiOperationSpec<'_>) -> Option<(String, Value)> {
    if spec.route.query_kind.is_none() && spec.route.operation != Operation::Lookup {
        return None;
    }
    let profiles = query_profiles_for_route(spec.route, spec.query, spec.access_profiles);
    if profiles.is_empty() {
        return None;
    }
    match spec.access_profiles {
        OpenApiAccessProfiles::Selected(_) => Some((
            "x-registry-queryProfile".to_owned(),
            render_query_profile(
                spec.response_entity,
                profiles[0],
                selectable_fields_for_profile(spec, &profiles[0].profile_id),
            ),
        )),
        OpenApiAccessProfiles::All | OpenApiAccessProfiles::Admitted(_) => Some((
            "x-registry-queryProfiles".to_owned(),
            Value::Object(
                profiles
                    .into_iter()
                    .map(|profile| {
                        (
                            profile.profile_id.clone(),
                            render_query_profile(
                                spec.response_entity,
                                profile,
                                selectable_fields_for_profile(spec, &profile.profile_id),
                            ),
                        )
                    })
                    .collect(),
            ),
        )),
    }
}

fn query_profiles_for_route<'a>(
    route: &CompiledRoute,
    query: &'a CompiledQueryInventory,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> Vec<&'a CompiledQueryOperation> {
    let mut profiles = query
        .operations
        .iter()
        .filter(|operation| operation.route_id == route.id)
        .filter(|operation| match access_profiles {
            OpenApiAccessProfiles::All => route
                .access_profiles
                .iter()
                .any(|profile| profile == &operation.profile_id),
            OpenApiAccessProfiles::Selected(profile) => operation.profile_id == profile,
            OpenApiAccessProfiles::Admitted(profiles) => profiles
                .iter()
                .any(|profile| profile == &operation.profile_id),
        })
        .collect::<Vec<_>>();
    profiles.sort_by(|left, right| left.profile_id.cmp(&right.profile_id));
    profiles
}

fn render_query_profile(
    entity: &CompiledEntity,
    operation: &CompiledQueryOperation,
    selectable_fields: BTreeSet<String>,
) -> Value {
    let mut rendered = json!({
        "profile": operation.profile_id,
        "kind": query_kind_name(operation.kind),
        "maximumPageSize": operation.max_page_size,
        "allowCount": operation.allow_count,
        "selectableProperties": api_field_names(entity, &selectable_fields),
        "filterableProperties": operation.filter_fields.iter().map(|field| {
            json!({
                "property": entity.api_field_name(&field.field).unwrap_or(field.field.as_str()),
                "operators": field.operators.iter().map(|operator| query_filter_operator_name(*operator)).collect::<Vec<_>>()
            })
        }).collect::<Vec<_>>(),
        "sortableProperties": operation.sort_fields.iter().map(|field| {
            json!({
                "property": entity.api_field_name(&field.field).unwrap_or(field.field.as_str()),
                "directions": field.directions.iter().map(|direction| match direction {
                    crate::model::CompiledQuerySortDirection::Asc => "asc",
                }).collect::<Vec<_>>()
            })
        }).collect::<Vec<_>>(),
        "selectorProperties": api_field_names(entity, &operation.selector_fields),
        "requiredFilters": operation.projected_required_filters(entity),
        "temporal": operation.temporal.as_ref().map(|temporal| rendered_temporal(entity, temporal))
    });
    if let Some(bbox) = operation
        .spatial
        .as_ref()
        .and_then(|spatial| spatial.bbox.as_ref())
    {
        rendered["spatialQueries"] = json!({"bbox": {
            "geometryProperty": entity.api_field_name(&bbox.geometry_field).unwrap_or(&bbox.geometry_field),
            "maximumLongitudeSpanDegrees": bbox.maximum_longitude_span_degrees,
            "maximumLatitudeSpanDegrees": bbox.maximum_latitude_span_degrees,
            "coordinateReferenceSystem": "CRS84",
            "semantics": "inclusive_2d_non_crossing"
        }});
    }
    rendered
}

fn query_filter_operator_name(operator: crate::model::CompiledQueryFilterOperator) -> &'static str {
    match operator {
        crate::model::CompiledQueryFilterOperator::Equals => "equals",
        crate::model::CompiledQueryFilterOperator::In => "in",
        crate::model::CompiledQueryFilterOperator::Range => "range",
        crate::model::CompiledQueryFilterOperator::IsNull => "is-null",
        crate::model::CompiledQueryFilterOperator::IsNotNull => "is-not-null",
        crate::model::CompiledQueryFilterOperator::Prefix => "prefix",
        crate::model::CompiledQueryFilterOperator::Contains => "contains",
        crate::model::CompiledQueryFilterOperator::Within => "within",
    }
}

fn selectable_fields_for_profile(
    spec: OpenApiOperationSpec<'_>,
    profile_id: &str,
) -> BTreeSet<String> {
    if let Some(readable_fields) = spec.readable_fields {
        return readable_fields.clone();
    }
    if let Some(read_path) = read_path_for_route(spec.route, spec.entity) {
        return spec
            .entity
            .access_profiles
            .get(profile_id)
            .and_then(|profile| {
                profile
                    .read_paths
                    .iter()
                    .find(|grant| grant.path == read_path.id)
            })
            .map(|grant| grant.readable_fields.as_set().clone())
            .unwrap_or_default();
    }
    let fields = spec
        .entity
        .access_profiles
        .get(profile_id)
        .map(|profile| profile.readable_fields.as_set().clone())
        .unwrap_or_default();
    if spec.route.operation == Operation::Snapshot
        && matches!(spec.access_profiles, OpenApiAccessProfiles::Admitted(_))
    {
        return fields
            .into_iter()
            .filter(|field| {
                spec.entity
                    .stored_fields
                    .iter()
                    .any(|stored| stored.logical.id == *field)
            })
            .collect();
    }
    fields
}

fn api_field_names<'a>(
    entity: &CompiledEntity,
    fields: impl IntoIterator<Item = &'a String>,
) -> Vec<String> {
    fields
        .into_iter()
        .filter_map(|field| entity.api_field_name(field).map(str::to_owned))
        .collect()
}

fn max_page_size(
    route: &CompiledRoute,
    query: &CompiledQueryInventory,
    access_profiles: OpenApiAccessProfiles<'_>,
) -> u16 {
    query_profiles_for_route(route, query, access_profiles)
        .into_iter()
        .map(|operation| operation.max_page_size)
        .max()
        .unwrap_or(crate::query::MAX_TOP as u16)
}

fn response_entity_for_route<'a>(
    route: &CompiledRoute,
    entities: &'a BTreeMap<String, CompiledEntity>,
) -> &'a CompiledEntity {
    let entity = entities
        .get(&route.entity_id)
        .expect("compiled route refers to a compiled entity");
    if route.operation == Operation::List && route.id.contains(".path.") {
        if let Some(path) = read_path_for_route(route, entity) {
            return entities
                .get(&path.to)
                .expect("compiled read path refers to a compiled entity");
        }
    }
    entity
}

fn read_path_for_route<'a>(
    route: &CompiledRoute,
    entity: &'a CompiledEntity,
) -> Option<&'a crate::model::CompiledReadPath> {
    entity
        .read_paths
        .values()
        .find(|path| route.id == format!("records.{}.path.{}", entity.id, path.id))
}

fn revision_kind_name(kind: CompiledRevisionKind) -> &'static str {
    match kind {
        CompiledRevisionKind::List => "list",
        CompiledRevisionKind::Detail => "detail",
    }
}

fn method_name(method: HttpMethod) -> &'static str {
    match method {
        HttpMethod::Delete => "delete",
        HttpMethod::Get => "get",
        HttpMethod::Patch => "patch",
        HttpMethod::Post => "post",
    }
}

fn query_kind_name(kind: CompiledQueryKind) -> &'static str {
    match kind {
        CompiledQueryKind::List => "list",
        CompiledQueryKind::Current => "current",
        CompiledQueryKind::AsOf => "as-of",
        CompiledQueryKind::Snapshot => "snapshot",
    }
}

pub(crate) fn operation_name(operation: Operation) -> &'static str {
    match operation {
        Operation::Create => "create",
        Operation::Get => "get",
        Operation::Lookup => "lookup",
        Operation::List => "list",
        Operation::Patch => "patch",
        Operation::Tombstone => "tombstone",
        Operation::Batch => "batch",
        Operation::Revisions => "revisions",
        Operation::Snapshot => "snapshot",
        Operation::Invoke => "invoke",
        Operation::Start => "start",
        Operation::Import => "import",
        Operation::Reference => "reference",
    }
}

fn insert_json<T: Serialize>(
    artifacts: &mut BTreeMap<String, GeneratedArtifact>,
    path: &str,
    value: &T,
) -> Result<(), Diagnostic> {
    let value = serde_json::to_value(value).map_err(|_| canonicalization_error())?;
    insert_json_value(artifacts, path, &value)
}

fn insert_json_value(
    artifacts: &mut BTreeMap<String, GeneratedArtifact>,
    path: &str,
    value: &Value,
) -> Result<(), Diagnostic> {
    let bytes = canonicalize_json(value).map_err(|_| canonicalization_error())?;
    insert_bytes(artifacts, path, "application/json", bytes);
    Ok(())
}

fn insert_bytes(
    artifacts: &mut BTreeMap<String, GeneratedArtifact>,
    path: &str,
    media_type: &str,
    bytes: Vec<u8>,
) {
    let digest = Sha256::digest(&bytes);
    artifacts.insert(
        path.to_owned(),
        GeneratedArtifact {
            path: path.to_owned(),
            media_type: media_type.to_owned(),
            sha256: format!("sha256:{}", hex_prefix(&digest, digest.len())),
            bytes,
        },
    );
}

fn canonicalization_error() -> Diagnostic {
    Diagnostic::error(
        "breg.artifact.canonicalization-failed",
        "artifacts",
        "the generated artifact could not be canonicalized",
    )
}

#[cfg(test)]
mod problem_contract_tests {
    use super::*;

    fn problem_branch_for_code<'a>(schema: &'a Value, code: &str) -> &'a Value {
        let mut matches = schema["allOf"]
            .as_array()
            .expect("Problem schema has allOf branches")
            .iter()
            .filter(|branch| {
                let code_matcher = &branch["if"]["properties"]["code"];
                code_matcher["const"] == code
                    || code_matcher["enum"]
                        .as_array()
                        .is_some_and(|codes| codes.iter().any(|item| item == code))
            });
        let branch = matches
            .next()
            .unwrap_or_else(|| panic!("missing Problem allOf branch for {code}"));
        assert!(
            matches.next().is_none(),
            "expected unique Problem allOf branch for {code}"
        );
        branch
    }

    #[test]
    fn required_attachment_problem_contract_names_a_slot() {
        let schema = problem_schema();
        assert_eq!(schema["additionalProperties"], json!(false));
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        for code in [
            crate::problem::ProblemCode::AttachmentRequired,
            crate::problem::ProblemCode::AttachmentNotAllowed,
            crate::problem::ProblemCode::AttachmentDocumentType,
            crate::problem::ProblemCode::AttachmentVerificationPending,
            crate::problem::ProblemCode::AttachmentVerificationRejected,
        ] {
            let branch = problem_branch_for_code(&schema, code.code());
            assert_eq!(
                branch["then"]["additionalProperties"],
                json!(true),
                "{} branch must explicitly allow enclosing Problem fields",
                code.code()
            );
            let mut body =
                problem_example(&code.status().to_string(), code.code(), code.description());
            assert!(
                !validator.is_valid(&body),
                "a required slot refusal must identify the slot"
            );
            body["fieldPath"] = json!("/attachments/support");
            assert!(validator.is_valid(&body));
            let wrong_status = if code.status() == 409 { 422 } else { 409 };
            let mut bad_status = body.clone();
            bad_status["status"] = json!(wrong_status);
            assert!(
                !validator.is_valid(&bad_status),
                "{} must reject status {wrong_status}",
                code.code()
            );
            for invalid in [
                "/input/support",
                "/attachments",
                "/attachments/support/bytes",
                "/attachments/UPPER",
            ] {
                body["fieldPath"] = json!(invalid);
                assert!(!validator.is_valid(&body), "{invalid}");
            }
            body["fieldPath"] = json!("/attachments/support");
            for (extra_key, extra_value, reason) in [
                (
                    "recordType",
                    json!("private-record"),
                    "a slot problem permits no record metadata",
                ),
                (
                    "failedCheck",
                    json!("attachment-slot"),
                    "a slot problem permits no unrelated Problem fields",
                ),
                (
                    "unexpected",
                    json!(true),
                    "a slot problem permits no unknown fields",
                ),
            ] {
                let mut rejected = body.clone();
                rejected[extra_key] = extra_value;
                assert!(!validator.is_valid(&rejected), "{}: {reason}", code.code());
            }
        }
    }

    #[test]
    fn write_outside_boundary_problem_contract_keeps_boundary_fields_closed() {
        let schema = problem_schema();
        assert_eq!(schema["additionalProperties"], json!(false));
        let code = crate::problem::ProblemCode::WriteOutsideBoundary;
        let branch = problem_branch_for_code(&schema, code.code());
        assert_eq!(
            branch["then"]["additionalProperties"],
            json!(true),
            "{} branch must explicitly allow enclosing Problem fields",
            code.code()
        );
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let body = problem_example(&code.status().to_string(), code.code(), code.description());
        assert!(
            validator.is_valid(&body),
            "valid inherited Problem fields must pass"
        );
        let mut with_failed_check = body.clone();
        with_failed_check["failedCheck"] = json!("row-boundary");
        assert!(
            validator.is_valid(&with_failed_check),
            "optional failedCheck must pass on {}",
            code.code()
        );
        let mut bad_status = body.clone();
        bad_status["status"] = json!(400);
        assert!(
            !validator.is_valid(&bad_status),
            "{} must reject wrong status",
            code.code()
        );
        for (extra_key, extra_value, reason) in [
            (
                "fieldPath",
                json!("/attachments/support"),
                "write.outside-boundary permits no unrelated fieldPath",
            ),
            (
                "recordType",
                json!("private-record"),
                "write.outside-boundary permits no unrelated record metadata",
            ),
            (
                "unexpected",
                json!(true),
                "write.outside-boundary permits no unknown fields",
            ),
        ] {
            let mut rejected = body.clone();
            rejected[extra_key] = extra_value;
            assert!(!validator.is_valid(&rejected), "{reason}");
        }
    }

    #[test]
    fn application_reason_contract_is_optional_bounded_and_closed() {
        {
            let schema = proposal_apply_input_schema();
            let validator = jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&schema)
                .unwrap();
            let mut body = json!({"submissionVersion": 1, "effectDigest": format!("sha256:{}", "a".repeat(64))});
            assert!(validator.is_valid(&body));
            for reason in [json!(""), json!(" สาเหตุ\n🙂 "), json!("🙂".repeat(4096))]
            {
                body["reason"] = reason;
                assert!(validator.is_valid(&body));
            }
            for reason in [
                Value::Null,
                json!(false),
                json!(42),
                json!([]),
                json!({}),
                json!("🙂".repeat(4097)),
                json!("a\0b"),
            ] {
                body["reason"] = reason;
                assert!(!validator.is_valid(&body));
            }
            body.as_object_mut().unwrap().remove("reason");
            body["unexpected"] = json!(true);
            assert!(!validator.is_valid(&body));
        }
    }

    #[test]
    fn proposal_schema_is_a_distinct_closed_resource() {
        let schema = proposal_schema();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let mut proposal = json!({"id":"00000000-0000-4000-8000-000000000001","actionId":"correct-address", "actionRevision":"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "submissionVersion":1,"revision":2,"state":"submitted","turn":"official","createdAt":"2026-10-16T01:00:00.000000Z","links":{}});
        assert!(validator.is_valid(&proposal));
        proposal.as_object_mut().unwrap().remove("turn");
        assert!(!validator.is_valid(&proposal));
        proposal["turn"] = json!("official");
        // A command receipt stored before `createdAt` was served replays
        // without it, so the member is optional.
        proposal.as_object_mut().unwrap().remove("createdAt");
        assert!(validator.is_valid(&proposal));
        proposal["createdAt"] = json!("2026-10-16T01:00:00.000000Z");
        proposal["firstSubmittedAt"] = json!("2026-10-16T01:00:00.000000Z");
        assert!(validator.is_valid(&proposal));
        proposal["request"] = json!({});
        assert!(!validator.is_valid(&proposal));
        proposal.as_object_mut().unwrap().remove("request");
        proposal["state"] = json!("approved");
        assert!(!validator.is_valid(&proposal));
    }

    #[test]
    fn proposal_public_reason_schema_matches_client_text_rules() {
        let schema = proposal_decision_schema();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let decision = |public_reason: &str| {
            json!({
                "status": "approved",
                "decidedAt": "2025-01-01T00:00:00Z",
                "publicReason": public_reason,
            })
        };

        for valid in ["accepted", " accepted ", "เหตุผล 🙂"] {
            assert!(validator.is_valid(&decision(valid)), "{valid:?}");
        }
        for invalid in [
            "",
            " \t\n",
            "\u{00a0}",
            "\u{1680}",
            "\u{2003}",
            "\u{202f}",
            "\u{3000}",
            "contains\0control",
            "contains\u{0085}control",
        ] {
            assert!(!validator.is_valid(&decision(invalid)), "{invalid:?}");
        }
    }

    #[test]
    fn problem_contract_accepts_declared_refusals_and_server_faults() {
        let schema = problem_schema();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let mut refusal = problem_example("422", "action.refused", "A name is required.");
        assert!(
            !validator.is_valid(&refusal),
            "a refusal needs its declared code"
        );
        refusal["refusalCode"] = json!("blank-name");
        refusal["fieldPath"] = json!("/input/givenName");
        assert!(validator.is_valid(&refusal));
        refusal["status"] = json!(400);
        assert!(!validator.is_valid(&refusal));

        let mut fault = problem_example(
            "500",
            "action.handler-failed",
            "The action handler could not produce an accepted result.",
        );
        assert!(validator.is_valid(&fault));
        fault["status"] = json!(400);
        assert!(
            !validator.is_valid(&fault),
            "a package fault is not a caller error"
        );
    }

    #[test]
    fn problem_contract_accepts_closed_statistical_release_details() {
        let schema = problem_schema();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();

        let mut refused = problem_example(
            "422",
            "statistical-dataset.release-refused",
            "The statistical release was refused.",
        );
        refused["refusalCode"] = json!("period-not-ended");
        assert!(validator.is_valid(&refused));
        refused["refusalCode"] = json!("code-removed-from-list");
        assert!(validator.is_valid(&refused));
        refused["refusalCode"] = json!("period-served-by-earlier-series");
        assert!(validator.is_valid(&refused));
        refused["refusalCode"] = json!("code-outside-period-list");
        assert!(validator.is_valid(&refused));
        refused["refusalCode"] = json!("unreviewed-reason");
        assert!(!validator.is_valid(&refused));
        refused.as_object_mut().unwrap().remove("refusalCode");
        assert!(!validator.is_valid(&refused));
        refused["refusalCode"] = json!("already-withdrawn");
        refused["status"] = json!(409);
        assert!(!validator.is_valid(&refused));

        let mut withdrawn = problem_example(
            "410",
            "statistical-dataset.version-withdrawn",
            "The statistical release version was withdrawn.",
        );
        withdrawn["reasonCode"] = json!("source-data-error");
        assert!(validator.is_valid(&withdrawn));
        withdrawn["reasonCode"] = json!("unreviewed-reason");
        assert!(!validator.is_valid(&withdrawn));
        withdrawn.as_object_mut().unwrap().remove("reasonCode");
        assert!(!validator.is_valid(&withdrawn));
        withdrawn["reasonCode"] = json!("disclosure-risk");
        withdrawn["status"] = json!(422);
        assert!(!validator.is_valid(&withdrawn));

        let mut unrelated = problem_example("404", "resource.not-found", "Not found.");
        unrelated["reasonCode"] = json!("computation-error");
        assert!(!validator.is_valid(&unrelated));
    }

    #[test]
    fn evidence_dependency_problem_is_static_and_has_service_unavailable_status() {
        let schema = problem_schema();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let mut problem = problem_example(
            "503",
            "action.evidence-failed",
            "The declared Evidence dependency could not be accepted.",
        );
        assert!(validator.is_valid(&problem));
        problem["fieldPath"] = json!("/evidence/status");
        assert!(validator.is_valid(&problem));
        problem["fieldPath"] = json!("/evidence/status/raw-selector");
        assert!(!validator.is_valid(&problem));
        problem["fieldPath"] = json!("/evidence/status");
        problem["detail"] = json!("provider response or selector canary");
        assert!(!validator.is_valid(&problem));
        problem["detail"] = json!("The declared Evidence dependency could not be accepted.");
        problem["status"] = json!(422);
        assert!(!validator.is_valid(&problem));
    }

    #[test]
    fn problem_contract_keeps_declared_locations_complete_and_errors_closed() {
        let schema = problem_schema();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        let mut problem = problem_example(
            "422",
            "field.rule-failed",
            "A field rule was not satisfied.",
        );
        assert!(validator.is_valid(&problem));
        problem["fieldPath"] = json!("/identifier");
        assert!(validator.is_valid(&problem));
        problem["rule"] = json!("pattern");
        problem["constraint"] = json!({
            "recordType": "person",
            "constraintId": "identifier.pattern",
            "field": "identifier"
        });
        assert!(validator.is_valid(&problem));
        problem["rule"] = json!("compare");
        problem["constraint"] = json!({
            "recordType": "person",
            "constraintId": "chronological",
            "left": "valid-from"
        });
        assert!(!validator.is_valid(&problem));
        problem["constraint"]["right"] = json!("valid-to");
        assert!(validator.is_valid(&problem));
        problem["constraint"]["field"] = json!("status");
        assert!(!validator.is_valid(&problem));
        problem["rule"] = json!("vocabulary");
        problem["constraint"] = json!({
            "recordType": "person",
            "constraintId": "status-vocab",
            "field": "status"
        });
        assert!(validator.is_valid(&problem));
        problem["rule"] = json!("required-when");
        problem["constraint"] = json!({
            "recordType": "person",
            "constraintId": "spouse-name.required-when",
            "field": "spouse-name"
        });
        assert!(validator.is_valid(&problem));
        problem["code"] = json!("resource.not-found");
        assert!(!validator.is_valid(&problem));
        problem["code"] = json!("field.rule-failed");
        problem["refusalCode"] = json!("undeclared-refusal");
        assert!(!validator.is_valid(&problem));
        problem.as_object_mut().unwrap().remove("refusalCode");
        problem["recordValue"] = json!("must-not-be-disclosed");
        assert!(!validator.is_valid(&problem));

        let mut conflict = problem_example("409", "mutation.conflict", "The write was refused.");
        assert!(validator.is_valid(&conflict));
        conflict["rule"] = json!("pattern");
        assert!(!validator.is_valid(&conflict));

        let mut timer_window = problem_example("400", "request.invalid", "The request is invalid.");
        timer_window["atField"] = json!("activates-at");
        assert!(!validator.is_valid(&timer_window));
        timer_window["notAfterField"] = json!("activation-not-after");
        assert!(validator.is_valid(&timer_window));
        timer_window["code"] = json!("precondition.failed");
        assert!(!validator.is_valid(&timer_window));
        timer_window["code"] = json!("request.invalid");
        timer_window["notAfterField"] = json!("");
        assert!(!validator.is_valid(&timer_window));
    }
}

#[cfg(test)]
mod spatial_tests {
    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;
    use crate::model::CompiledRegistry;

    fn registry() -> CompiledRegistry {
        let project = parse_project_json(br#"{
            "apiVersion":"id.registrystack.org/formats/breg/project/v1",
            "kind":"BRegProject",
            "project":{"id":"spatial-artifacts","version":"1","defaultLanguage":"en","canonicalBaseIri":"https://spatial-artifacts.example.test"},
            "datasets":{"test-dataset": {}},"recordTypes":{"site": {"primaryDataset":"test-dataset","route":"sites","mutationMode":"mutable",
                "geojson":{"geometryField":"location"},
                "fields":[
                    {"id":"code","type":"string","maximumLength":32,"classification":"internal"},
                    {"id":"label","type":"string","maximumLength":64,"classification":"internal"},
                    {"id":"location","apiName":"position","type":"crs84-point","precision":9,"classification":"internal"}
                ]
            }},
            "accessProfiles":{
                "map": {"default":true,"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"site","operations":["get","list"],"readableFields":["code","label","location"],"spatialQueries":{"bbox":{"maximumLongitudeSpanDegrees":0.5,"maximumLatitudeSpanDegrees":0.25}}, "rowBoundaries": "unrestricted"}]}},
                "plain": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"site","operations":["get","list"],"readableFields":["code"], "rowBoundaries": "unrestricted"}]}},
                "geometry-only": {"principalClaim":"principal","requiredScopes":"unrestricted","permissions":{"records":[{"recordType":"site","operations":["get","list"],"readableFields":["location"], "rowBoundaries": "unrestricted"}]}}
            }
        }"#).expect("spatial artifact fixture parses");
        compile_project(&project, &[], CompileProfile::Authoring)
            .expect("spatial artifact fixture compiles")
    }

    fn operation(registry: &CompiledRegistry, method: Operation, profile: &str) -> Value {
        let entity = &registry.entities()["site"];
        let route = registry
            .routes()
            .routes
            .iter()
            .find(|route| route.operation == method)
            .expect("fixture route exists");
        openapi_operation(OpenApiOperationSpec {
            registry_identifier: registry.registry_id(),
            route,
            entity,
            entities: registry.entities(),
            response_entity: entity,
            query: registry.queries(),
            schema_ref: "site",
            request_schema_ref: "site",
            readable_fields: None,
            access_profiles: OpenApiAccessProfiles::Selected(profile),
            proposal_links: false,
            inline_actions: false,
        })
    }

    #[test]
    fn selected_profile_controls_bbox_and_geojson_advertisement() {
        let registry = registry();
        let map = operation(&registry, Operation::List, "map");
        assert!(map["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "bbox"));
        assert_eq!(
            map["x-registry-queryProfile"]["spatialQueries"]["bbox"]["geometryProperty"],
            "position"
        );
        assert_eq!(
            map["x-registry-queryProfile"]["spatialQueries"]["bbox"]["maximumLatitudeSpanDegrees"],
            0.25
        );
        assert!(map.get("x-registry-responseShape").is_none());
        assert_eq!(
            map["x-registry-responseShapes"],
            json!({
                "application/json": "RegistryRecordCollectionV1",
                "application/ld+json": "RegistryRecordCollectionV1",
                "application/geo+json": "BRegGeoJsonFeatureCollectionV1",
            })
        );
        assert_eq!(
            map["x-registry-responseProfile"], PROFILE_IDENTIFIER,
            "the stable profile marker governs only the JSON and JSON-LD shapes in the media map"
        );
        let feature = &map["responses"]["200"]["content"]["application/geo+json"]["schema"]
            ["properties"]["features"]["items"];
        assert!(feature["properties"]["properties"]["properties"]["code"].is_object());
        assert!(feature["properties"]["properties"]["properties"]
            .get("position")
            .is_none());
        assert_eq!(
            feature["properties"]["geometry"]["anyOf"][1]["type"],
            "null"
        );
        assert_eq!(
            feature["properties"]["registry"]["required"],
            json!(["revision"])
        );
        let collection = &map["responses"]["200"]["content"]["application/geo+json"]["schema"];
        assert!(collection["required"]
            .as_array()
            .unwrap()
            .contains(&json!("numberReturned")));
        assert_eq!(
            collection["properties"]["numberReturned"],
            json!({"type": "integer", "minimum": 0})
        );
        let select = map["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .find(|parameter| parameter["name"] == "$select")
            .unwrap();
        assert_eq!(select["examples"]["withoutGeometry"]["value"], "code,label");
        assert_eq!(
            select["examples"]["withGeometry"]["value"],
            "code,label,position"
        );

        let plain = operation(&registry, Operation::List, "plain");
        assert!(!plain["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "bbox"));
        assert!(plain["responses"]["200"]["content"]
            .get("application/geo+json")
            .is_none());
        assert_eq!(
            plain["x-registry-responseShape"],
            "RegistryRecordCollectionV1"
        );
        assert_eq!(plain["x-registry-responseProfile"], PROFILE_IDENTIFIER);
        assert!(plain.get("x-registry-responseShapes").is_none());
        assert!(plain.get("x-registry-geojsonProfiles").is_none());
        assert!(plain["x-registry-queryProfile"]
            .get("spatialQueries")
            .is_none());
    }

    #[test]
    fn geojson_without_bbox_does_not_widen_properties() {
        let registry = registry();
        let get = operation(&registry, Operation::Get, "geometry-only");
        let content = &get["responses"]["200"]["content"];
        assert!(content["application/json"].is_object());
        assert_eq!(
            get["x-registry-responseShapes"]["application/geo+json"],
            "BRegGeoJsonFeatureV1"
        );
        assert_eq!(
            get["x-registry-responseShapes"]["application/json"],
            "RegistryRecordSingleV1"
        );
        let schema = &content["application/geo+json"]["schema"];
        assert_eq!(schema["properties"]["type"]["const"], "Feature");
        assert_eq!(schema["properties"]["properties"]["properties"], json!({}));
        assert!(!get["parameters"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["name"] == "bbox"));
    }

    #[test]
    fn polygon_field_schema_describes_polygon_and_multipolygon_nesting() {
        let schema = field_schema(&FieldTypeSource::Crs84Polygon {
            precision: 6,
            bbox: None,
            max_positions: 16,
        });
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .expect("polygon schema compiles");
        let polygon = json!({
            "type": "Polygon",
            "coordinates": [[[100.0, 10.0], [101.0, 10.0], [101.0, 11.0], [100.0, 10.0]]]
        });
        let multi = json!({
            "type": "MultiPolygon",
            "coordinates": [[[[100.0, 10.0], [101.0, 10.0], [101.0, 11.0], [100.0, 10.0]]]]
        });
        assert!(validator.is_valid(&polygon));
        assert!(validator.is_valid(&multi));
        assert!(!validator.is_valid(&json!({
            "type": "Polygon",
            "coordinates": [[100.0, 10.0]]
        })));
        assert_eq!(schema["x-registry-maximumPositions"], 16);
    }
}

#[cfg(test)]
mod attachment_tests {
    use super::*;
    #[test]
    fn proposal_attachment_metadata_has_closed_verification_and_bounded_content() {
        let schema = proposal_attachment_schema();
        let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
        let mut value = json!({"id":"support","required":false,"maximumBytes":1024,"contentTypes":["application/pdf"],"classification":"restricted","links":{},"value":{"submissionVersion":1,"sha256":"a".repeat(64),"contentType":"application/pdf","byteSize":512,"verificationStatus":"approved"}});
        assert!(validator.is_valid(&value));
        for status in ["notRequired", "pending", "approved", "rejected"] {
            value["value"]["verificationStatus"] = json!(status);
            assert!(validator.is_valid(&value));
        }
        value["value"]["verificationStatus"] = json!("unknown");
        assert!(!validator.is_valid(&value));
        value["value"]["verificationStatus"] = json!("approved");
        value["value"]["uploadedBy"] = json!("private-actor-reference");
        assert!(!validator.is_valid(&value));
        value["value"].as_object_mut().unwrap().remove("uploadedBy");
        value["value"]["legacyRecordProjection"] = json!(true);
        assert!(!validator.is_valid(&value));
    }
}

#[cfg(test)]
mod static_ingestion_openapi_tests {
    use super::*;
    use crate::ingestion_artifacts::test_support::{
        assert_closed_schema_refs, assert_ingestion_routes, chunk_item_one_of,
        compile_entry_project, has_reason_problem, ingestion_operations, profile_spec,
        reason_header, static_openapi,
    };

    fn schema_props<'a>(document: &'a Value, schema_id: &str) -> BTreeSet<&'a str> {
        document["components"]["schemas"][schema_id]["properties"]
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect()
    }

    #[test]
    fn static_openapi_emits_batch_ingestion_runs_with_multi_profile_union_and_security() {
        let registry = compile_entry_project(
            Some((4, 8192)),
            &[("label", true), ("note", false), ("extra", false)],
            [
                (
                    "creator-a",
                    profile_spec(
                        true,
                        &["create", "get", "batch"],
                        &["label"],
                        &["label"],
                        false,
                    ),
                ),
                (
                    "creator-b",
                    profile_spec(false, &["create", "batch"], &[], &["label", "note"], true),
                ),
                (
                    "patcher",
                    profile_spec(
                        false,
                        &["patch", "get", "batch"],
                        &["label", "note", "extra"],
                        &["extra"],
                        false,
                    ),
                ),
                (
                    "reader",
                    profile_spec(false, &["get", "list"], &["label"], &[], false),
                ),
            ],
        );
        let document = static_openapi(&registry);

        assert_ingestion_routes(
            &document,
            "entries",
            "entry",
            &["creator-a", "creator-b", "patcher"],
        );
        for (_, _, op) in ingestion_operations(&document) {
            // Mixed profiles: header accepted on all 6 ops with required=false, 400 documents refusal.
            assert_eq!(reason_header(op), Some(("header", false)));
            assert!(has_reason_problem(op));
        }

        let submit =
            &document["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        assert_eq!(
            (
                &submit["x-registry-maximumItems"],
                &submit["x-registry-maximumBytes"]
            ),
            (&json!(4), &json!(8192))
        );
        let one_of = chunk_item_one_of(submit);
        assert_eq!(one_of.len(), 2);
        assert_eq!(one_of[0]["properties"]["operation"]["const"], "create");
        assert_eq!(
            one_of[0]["properties"]["data"]["$ref"],
            "#/components/schemas/entry-batch-input"
        );
        assert_eq!(one_of[1]["properties"]["operation"]["const"], "patch");
        assert_eq!(
            &one_of[1]["properties"]["patch"],
            &document["paths"]["/v1/records/entries/{record_id}"]["patch"]["requestBody"]
                ["content"]["application/json-patch+json"]["schema"]
        );
        assert_eq!(
            schema_props(&document, "entry-batch-input"),
            BTreeSet::from(["label", "note"])
        );
        let schemas = document["components"]["schemas"].as_object().unwrap();
        assert!(
            schemas.contains_key("IngestionRun") && schemas.contains_key("IngestionChunkReceipt")
        );
        assert_closed_schema_refs(&document);
    }

    #[test]
    fn static_openapi_emits_batch_reason_and_patch_only_shapes() {
        for (all_require_reason, patch_only) in [(true, false), (false, false), (false, true)] {
            let ops: &[&str] = if patch_only {
                &["patch", "get", "batch"]
            } else {
                &["create", "get", "batch"]
            };
            let registry = compile_entry_project(
                Some((3, 4096)),
                &[("label", true)],
                [
                    (
                        "alpha",
                        profile_spec(true, ops, &["label"], &["label"], all_require_reason),
                    ),
                    (
                        "beta",
                        profile_spec(false, ops, &["label"], &["label"], all_require_reason),
                    ),
                ],
            );
            let document = static_openapi(&registry);

            assert_ingestion_routes(&document, "entries", "entry", &["alpha", "beta"]);
            for (_, _, op) in ingestion_operations(&document) {
                let is_chunk = op["x-registry-operation"] == "ingestionSubmitChunk";
                assert_eq!(
                    reason_header(op),
                    (all_require_reason || is_chunk).then_some(("header", all_require_reason))
                );
                assert_eq!(has_reason_problem(op), all_require_reason);
            }

            let submit =
                &document["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
            let one_of = chunk_item_one_of(submit);
            assert_eq!(one_of.len(), 1);
            assert_eq!(
                one_of[0]["properties"]["operation"]["const"],
                if patch_only { "patch" } else { "create" }
            );
            assert_closed_schema_refs(&document);
        }
    }

    #[test]
    fn static_openapi_emits_import_only_ingestion_runs_without_standalone_import_operation() {
        let registry = compile_entry_project(
            Some((5, 8192)),
            &[("label", true), ("note", false), ("unused", false)],
            [
                (
                    "loader-a",
                    profile_spec(true, &["import"], &[], &["label"], false),
                ),
                (
                    "loader-b",
                    profile_spec(false, &["import"], &[], &["label", "note"], false),
                ),
                (
                    "reader",
                    profile_spec(false, &["get"], &["label"], &[], false),
                ),
            ],
        );
        let document = static_openapi(&registry);

        assert!(document["paths"].get("/v1/records/entries:batch").is_none());
        let all_op_ids: BTreeSet<&str> = document["paths"]
            .as_object()
            .unwrap()
            .values()
            .flat_map(|m| m.as_object().unwrap().values())
            .filter_map(|op| op["operationId"].as_str())
            .collect();
        assert!(
            !all_op_ids.contains("records.entry.import")
                && !all_op_ids.contains("records.entry.batch")
        );

        assert_ingestion_routes(&document, "entries", "entry", &["loader-a", "loader-b"]);
        for (_, _, op) in ingestion_operations(&document) {
            assert_eq!(reason_header(op), None);
            assert!(!has_reason_problem(op));
        }

        let submit =
            &document["paths"]["/v1/records/entries/ingestion-runs/{run_id}/chunks"]["post"];
        assert_eq!(
            (
                &submit["x-registry-maximumItems"],
                &submit["x-registry-maximumBytes"]
            ),
            (&json!(5), &json!(8192))
        );
        let one_of = chunk_item_one_of(submit);
        assert_eq!(one_of.len(), 1);
        assert_eq!(one_of[0]["properties"]["operation"]["const"], "create");
        assert_eq!(
            one_of[0]["properties"]["data"]["$ref"],
            "#/components/schemas/entry-import-input"
        );
        assert_eq!(
            schema_props(&document, "entry-import-input"),
            BTreeSet::from(["label", "note"])
        );
        let schemas = document["components"]["schemas"].as_object().unwrap();
        assert!(
            schemas.contains_key("IngestionRun") && schemas.contains_key("IngestionChunkReceipt")
        );
        assert_closed_schema_refs(&document);
    }

    #[test]
    fn static_openapi_omits_ingestion_runs_when_no_applicable_grants_exist() {
        for batch in [None, Some((3, 4096))] {
            let registry = compile_entry_project(
                batch,
                &[("label", true)],
                [(
                    "editor",
                    profile_spec(
                        true,
                        &["create", "get", "list"],
                        &["label"],
                        &["label"],
                        false,
                    ),
                )],
            );
            let document = static_openapi(&registry);

            assert!(ingestion_operations(&document).is_empty());
            let schemas = document["components"]["schemas"].as_object().unwrap();
            for absent in [
                "IngestionRun",
                "IngestionChunkReceipt",
                "entry-batch-input",
                "entry-import-input",
            ] {
                assert!(!schemas.contains_key(absent), "unexpected schema {absent}");
            }
            assert_closed_schema_refs(&document);
        }
    }
}

#[cfg(test)]
fn compile_openapi_response_schema(
    document: &Value,
    path: &str,
    method: &str,
    status: &str,
    media_type: &str,
) -> jsonschema::JSONSchema {
    let schema =
        &document["paths"][path][method]["responses"][status]["content"][media_type]["schema"];
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "$ref": "#/$defs/response",
            "$defs": {"response": schema},
            "components": document["components"].clone(),
        }))
        .unwrap_or_else(|error| {
            panic!("response schema for {method} {path} {status} compiles: {error}")
        })
}

#[cfg(test)]
fn compile_problem_schema(document: &Value) -> jsonschema::JSONSchema {
    jsonschema::JSONSchema::options()
        .with_draft(jsonschema::Draft::Draft202012)
        .compile(&document["components"]["schemas"]["Problem"])
        .expect("Problem schema compiles")
}

#[cfg(test)]
fn assert_unique_operation_ids(document: &Value) {
    let mut all_operation_ids = BTreeSet::new();
    for item in document["paths"].as_object().unwrap().values() {
        for operation in item.as_object().unwrap().values() {
            let id = operation["operationId"]
                .as_str()
                .expect("operationId is a string");
            assert!(
                all_operation_ids.insert(id.to_owned()),
                "duplicate operationId {id}"
            );
        }
    }
}

#[cfg(test)]
fn assert_no_store_and_traceparent_headers(response: &Value) {
    assert_eq!(
        response["headers"]["Cache-Control"]["schema"]["const"],
        "no-store"
    );
    assert!(response["headers"].get("traceparent").is_some());
}

#[cfg(test)]
fn compile_reader_entry_registry() -> crate::CompiledRegistry {
    use crate::ingestion_artifacts::test_support::{compile_entry_project, profile_spec};

    compile_entry_project(
        None,
        &[("label", true), ("hidden-secret", false)],
        [(
            "reader",
            profile_spec(true, &["get", "list"], &["label"], &[], false),
        )],
    )
}

#[cfg(test)]
mod probe_openapi_tests {
    use super::*;
    use crate::ingestion_artifacts::test_support::{assert_closed_schema_refs, static_openapi};
    use registry_platform_config::{
        DeclaredPosture, DevelopmentSetting, FoundSetting, Posture, PostureReport, PostureSource,
        SettingOrigin,
    };

    #[test]
    fn static_openapi_emits_public_health_and_readiness_probes_for_get_and_head() {
        let registry = compile_reader_entry_registry();
        let document = static_openapi(&registry);
        assert_closed_schema_refs(&document);
        assert_unique_operation_ids(&document);

        let mut probe_summaries = BTreeSet::new();
        for (path, method, expected_statuses, has_body) in [
            ("/health", "get", vec!["200"], true),
            ("/health", "head", vec!["200"], false),
            ("/ready", "get", vec!["200", "503"], true),
            ("/ready", "head", vec!["200", "503"], false),
        ] {
            let operation = &document["paths"][path][method];
            assert!(operation.is_object(), "missing {method} {path}");
            assert_eq!(operation["security"], json!([]), "{method} {path}");
            assert!(
                operation.get("x-registry-accessProfile").is_none()
                    && operation.get("x-registry-accessProfiles").is_none(),
                "probe {method} {path} must not declare access profiles"
            );
            let summary = operation["summary"]
                .as_str()
                .expect("probe operation has summary");
            assert!(!summary.is_empty());
            assert!(
                probe_summaries.insert(summary.to_owned()),
                "duplicate probe summary {summary}"
            );

            let responses = operation["responses"].as_object().unwrap();
            let actual_statuses: Vec<&str> = responses.keys().map(String::as_str).collect();
            assert_eq!(actual_statuses, expected_statuses, "{method} {path}");
            for status in expected_statuses {
                let response = &responses[status];
                assert_no_store_and_traceparent_headers(response);
                assert_eq!(
                    response.get("content").is_some(),
                    has_body,
                    "{method} {path} {status} content presence"
                );
            }
        }

        let health_validator =
            compile_openapi_response_schema(&document, "/health", "get", "200", "application/json");
        let health_example = &document["paths"]["/health"]["get"]["responses"]["200"]["content"]
            ["application/json"]["examples"]["alive"]["value"];
        assert!(health_validator.is_valid(health_example));
        assert!(health_validator.is_valid(&json!({"status": "alive"})));
        assert!(!health_validator.is_valid(&json!({"status": "ok"})));
        assert!(!health_validator.is_valid(&json!({"status": "alive", "extra": true})));

        let ready_validator =
            compile_openapi_response_schema(&document, "/ready", "get", "200", "application/json");
        let ready_example = &document["paths"]["/ready"]["get"]["responses"]["200"]["content"]
            ["application/json"]["examples"]["ready"]["value"];
        assert!(ready_validator.is_valid(ready_example));

        let production_posture = PostureReport::new(DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Default,
        });
        let mut production_ready = production_posture.ready_member();
        production_ready.insert("status".to_owned(), json!("ready"));
        assert!(ready_validator.is_valid(&Value::Object(production_ready)));

        static SETTING_WITH_POINTER: DevelopmentSetting = DevelopmentSetting {
            code: "breg.posture.example-a",
            key: "exampleA",
            summary: "example setting with pointer",
            production: "remove it in production",
        };
        static SETTING_WITHOUT_POINTER: DevelopmentSetting = DevelopmentSetting {
            code: "breg.posture.example-b",
            key: "exampleB",
            summary: "example setting without pointer",
            production: "remove it in production",
        };
        let mut dev_posture = PostureReport::new(DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        });
        dev_posture.record(FoundSetting {
            setting: &SETTING_WITH_POINTER,
            pointer: Some("/server/exampleA".to_owned()),
            position: None,
            origin: SettingOrigin::RuntimeFile,
        });
        dev_posture.record(FoundSetting {
            setting: &SETTING_WITHOUT_POINTER,
            pointer: None,
            position: None,
            origin: SettingOrigin::Combination,
        });
        let mut dev_ready = dev_posture.ready_member();
        dev_ready.insert("status".to_owned(), json!("ready"));
        assert!(ready_validator.is_valid(&Value::Object(dev_ready)));

        let mut dev_base = ready_example.clone();
        dev_base["posture"] = json!("development");
        for (base, key, value) in [
            (ready_example, "posture", json!("staging")),
            (ready_example, "extra", json!(1)),
            (&dev_base, "developmentSettings", json!([{}])),
            (
                &dev_base,
                "developmentSettings",
                json!([{"code": "x", "extra": 1}]),
            ),
            (ready_example, "status", json!("alive")),
        ] {
            let mut invalid = base.clone();
            invalid[key] = value;
            assert!(
                !ready_validator.is_valid(&invalid),
                "ReadyStatus unexpectedly accepted {invalid}"
            );
        }

        let not_ready_validator = compile_openapi_response_schema(
            &document,
            "/ready",
            "get",
            "503",
            "application/problem+json",
        );
        let problem_validator = compile_problem_schema(&document);
        let not_ready_examples = document["paths"]["/ready"]["get"]["responses"]["503"]["content"]
            ["application/problem+json"]["examples"]
            .as_object()
            .expect("503 examples object");
        assert_eq!(
            not_ready_examples
                .keys()
                .map(String::as_str)
                .collect::<Vec<_>>(),
            vec!["runtime.not-ready"]
        );
        let not_ready_example = &not_ready_examples["runtime.not-ready"]["value"];
        assert!(problem_validator.is_valid(not_ready_example));
        assert!(not_ready_validator.is_valid(not_ready_example));
        let mut wrong_status = not_ready_example.clone();
        wrong_status["status"] = json!(500);
        assert!(!problem_validator.is_valid(&wrong_status));
        assert!(!not_ready_validator.is_valid(&wrong_status));
        let mut wrong_type = not_ready_example.clone();
        wrong_type["type"] = json!(crate::problem::ProblemCode::ServiceUnavailable.type_uri());
        assert!(!problem_validator.is_valid(&wrong_type));
        assert!(!not_ready_validator.is_valid(&wrong_type));
        assert!(!not_ready_validator.is_valid(&problem_example(
            "503",
            "service.unavailable",
            crate::problem::ProblemCode::ServiceUnavailable.description(),
        )));
    }
}

#[cfg(test)]
mod discovery_openapi_tests {
    use super::*;
    use crate::ingestion_artifacts::test_support::{
        assert_closed_schema_refs, compile_entry_project, profile_spec, static_openapi,
    };

    fn metadata_bad_request_schema(document: &Value, path: &str) -> jsonschema::JSONSchema {
        use crate::problem::ProblemCode;

        let schema = compile_openapi_response_schema(
            document,
            path,
            "get",
            "400",
            "application/problem+json",
        );
        for code in [
            ProblemCode::CallContextRequired,
            ProblemCode::RequestActingForStatementRequired,
        ] {
            assert!(!schema.is_valid(&problem_example("400", code.code(), code.description())));
        }
        schema
    }

    fn contains_key(value: &Value, needle: &str) -> bool {
        match value {
            Value::Object(map) => {
                map.contains_key(needle) || map.values().any(|child| contains_key(child, needle))
            }
            Value::Array(items) => items.iter().any(|child| contains_key(child, needle)),
            _ => false,
        }
    }

    #[test]
    fn static_openapi_emits_discovery_routes() {
        let registry = compile_reader_entry_registry();
        let document = static_openapi(&registry);
        assert_closed_schema_refs(&document);
        assert_unique_operation_ids(&document);

        let problem_validator = compile_problem_schema(&document);

        let mut summaries = BTreeSet::new();
        for (path, expected_schema_name, expected_param_names, expected_503_codes) in [
            (
                "/openapi.json",
                "OpenApiDocument",
                vec![("header", "traceparent"), ("query", "accessProfile")],
                vec!["service.unavailable", "source.unavailable"],
            ),
            (
                "/v1/registry",
                "RegistryMetadata",
                vec![("header", "traceparent"), ("query", "accessProfile")],
                vec!["service.unavailable"],
            ),
            (
                "/v1/schemas/{record_type_id}",
                "RecordTypeSchema",
                vec![
                    ("path", "record_type_id"),
                    ("header", "traceparent"),
                    ("query", "accessProfile"),
                ],
                vec!["service.unavailable"],
            ),
        ] {
            let item = document["paths"][path]
                .as_object()
                .unwrap_or_else(|| panic!("missing discovery path {path}"));
            assert_eq!(
                item.keys().map(String::as_str).collect::<Vec<_>>(),
                vec!["get"],
                "{path} serves GET only"
            );
            let op = &item["get"];
            assert_eq!(op["security"], json!([{"bearerAuth": []}]), "{path}");
            assert!(
                op.get("x-registry-accessProfile").is_none()
                    && op.get("x-registry-accessProfiles").is_none(),
                "{path} must not invent a single access profile"
            );
            let summary = op["summary"].as_str().expect("discovery operation summary");
            assert!(!summary.is_empty());
            assert!(summaries.insert(summary.to_owned()), "duplicate summary");

            let params = op["parameters"].as_array().expect("parameters array");
            let actual_params: Vec<(&str, &str)> = params
                .iter()
                .map(|param| {
                    (
                        param["in"].as_str().expect("param in"),
                        param["name"].as_str().expect("param name"),
                    )
                })
                .collect();
            assert_eq!(actual_params, expected_param_names, "{path} parameters");

            let access_profile = params
                .iter()
                .find(|param| param["name"] == "accessProfile")
                .expect("accessProfile query parameter");
            assert_eq!(access_profile["required"], false);
            assert_eq!(access_profile["explode"], false);
            assert_eq!(
                access_profile["schema"],
                json!({
                    "type": "string",
                    "minLength": 1,
                    "maxLength": crate::query::MAX_IDENTIFIER_BYTES,
                    "pattern": "^[a-z_][a-z0-9_.-]*$"
                })
            );
            if path == "/v1/schemas/{record_type_id}" {
                let record_type_id = params
                    .iter()
                    .find(|param| param["name"] == "record_type_id")
                    .expect("record_type_id path parameter");
                assert_eq!(record_type_id["required"], true);
                assert!(record_type_id["schema"].get("enum").is_none());
                assert_eq!(
                    record_type_id["schema"],
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "pattern": "^[a-z][a-z0-9_-]*$"
                    })
                );
            }

            let responses = op["responses"].as_object().expect("responses object");
            assert_eq!(
                responses.keys().map(String::as_str).collect::<Vec<_>>(),
                vec!["200", "400", "401", "403", "404", "503"],
                "{path} status codes"
            );
            assert_eq!(
                responses["200"]["content"]["application/json"]["schema"]["$ref"],
                format!("#/components/schemas/{expected_schema_name}")
            );
            assert_no_store_and_traceparent_headers(&responses["200"]);
            if path == "/v1/registry" {
                assert_eq!(
                    responses["200"]["headers"]["Registry-Engine-Version"]["schema"],
                    json!({
                        "type": "string",
                        "minLength": 1,
                        "maxLength": 64,
                        "pattern": "^[A-Za-z0-9.+-]+$"
                    })
                );
            } else {
                assert!(responses["200"]["headers"]
                    .get("Registry-Engine-Version")
                    .is_none());
            }
            assert_eq!(
                responses["401"]["headers"]["WWW-Authenticate"]["schema"]["const"],
                "Bearer"
            );

            for (status, expected_codes) in [
                (
                    "400",
                    vec![
                        "call-context.invalid",
                        "request.acting-for-invalid",
                        "request.acting-for-not-applicable",
                        "request.acting-for-statement-not-accepted",
                    ],
                ),
                ("401", vec!["authentication.refused"]),
                ("403", vec!["profile.not-authorized"]),
                ("404", vec!["resource.not-found"]),
                ("503", expected_503_codes),
            ] {
                let response = &responses[status];
                assert_no_store_and_traceparent_headers(response);
                assert!(
                    response["headers"].get("Registry-Engine-Version").is_none(),
                    "{path} {status} must not advertise Registry-Engine-Version"
                );
                assert_eq!(
                    response["content"]["application/problem+json"]["schema"]["allOf"][1]
                        ["properties"]["code"]["enum"],
                    json!(expected_codes),
                    "{path} {status} code enum"
                );
                let validator = compile_openapi_response_schema(
                    &document,
                    path,
                    "get",
                    status,
                    "application/problem+json",
                );
                let examples = response["content"]["application/problem+json"]["examples"]
                    .as_object()
                    .expect("problem examples");
                assert_eq!(
                    examples.keys().map(String::as_str).collect::<Vec<_>>(),
                    expected_codes,
                    "{path} {status} examples"
                );
                for example in examples.values() {
                    let body = &example["value"];
                    assert!(problem_validator.is_valid(body), "{path} {status} {body}");
                    assert!(validator.is_valid(body), "{path} {status} {body}");
                }
            }

            let bad_400 = metadata_bad_request_schema(&document, path);
            assert!(!bad_400.is_valid(&problem_example(
                "400",
                "query.invalid",
                crate::problem::ProblemCode::QueryInvalid.description(),
            )));
            assert!(!bad_400.is_valid(&problem_example(
                "400",
                "access-profile.ambiguous",
                crate::problem::ProblemCode::AccessProfileAmbiguous.description(),
            )));

            let schema = &document["components"]["schemas"][expected_schema_name];
            assert!(
                !contains_key(schema, "$ref"),
                "{expected_schema_name} must avoid recursive or external $ref"
            );
            let rendered_schema = schema.to_string();
            for hidden in ["entry", "entries", "hidden-secret", "hiddenSecret", "label"] {
                if expected_schema_name == "RegistryMetadata" && hidden == "label" {
                    continue;
                }
                assert!(
                    !rendered_schema.contains(hidden),
                    "{expected_schema_name} must not leak {hidden}"
                );
            }
        }

        let openapi_validator = compile_openapi_response_schema(
            &document,
            "/openapi.json",
            "get",
            "200",
            "application/json",
        );
        let mut served_doc = document.clone();
        served_doc["servers"] = json!([{"url": "/"}]);
        assert!(openapi_validator.is_valid(&served_doc));
        assert!(
            !openapi_validator.is_valid(&document),
            "OpenApiDocument unexpectedly accepted document without servers"
        );
        for (key, value) in [
            ("openapi", json!("3.0.0")),
            ("servers", json!([])),
            ("components", json!({"schemas": {}})),
            ("extra", json!(true)),
        ] {
            let mut invalid = served_doc.clone();
            invalid[key] = value;
            assert!(
                !openapi_validator.is_valid(&invalid),
                "OpenApiDocument unexpectedly accepted mutated {key}: {invalid}"
            );
        }

        let record_schema_validator = compile_openapi_response_schema(
            &document,
            "/v1/schemas/{record_type_id}",
            "get",
            "200",
            "application/json",
        );
        let compiled_entity_schema: Value = serde_json::from_slice(
            &registry
                .artifacts()
                .get("generated/schemas/entry.schema.json")
                .expect("entry schema")
                .bytes,
        )
        .expect("entry schema JSON");
        assert!(record_schema_validator.is_valid(&compiled_entity_schema));
        let mut with_optional = compiled_entity_schema.clone();
        with_optional["x-registry-mutationPolicy"] = json!({"patch": "proposal-required"});
        with_optional["x-registry-temporal"] = json!({
            "startProperty": "validFrom",
            "endProperty": "validTo",
            "valueKind": "date",
            "semantics": "start-inclusive-end-exclusive",
            "route": "entries",
            "nonOverlapScopeProperties": [["label"]]
        });
        assert!(record_schema_validator.is_valid(&with_optional));
        for (key, value) in [
            ("$schema", json!("https://json-schema.org/draft-07/schema#")),
            ("$id", json!("urn:other:entry")),
            ("additionalProperties", json!(true)),
            ("x-registry-mutationMode", json!("invalid")),
            ("extra", json!(1)),
        ] {
            let mut invalid = compiled_entity_schema.clone();
            invalid[key] = value;
            assert!(
                !record_schema_validator.is_valid(&invalid),
                "RecordTypeSchema unexpectedly accepted mutated {key}: {invalid}"
            );
        }
    }

    #[test]
    fn registry_metadata_schema_matches_emitted_builders_and_rejects_mutations() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/minimal/registry.yaml"
        ))
        .expect("minimal example parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("minimal example compiles");
        let document = static_openapi(&registry);
        let validator = compile_openapi_response_schema(
            &document,
            "/v1/registry",
            "get",
            "200",
            "application/json",
        );

        let minimal = json!({
            "id": registry.registry_id(),
            "version": registry.version(),
            "revision": registry.revision(),
            "metadataVersion": "2",
            "recordTypes": [],
            "operations": []
        });
        assert!(
            validator.is_valid(&minimal),
            "RegistryMetadata must allow empty recordTypes and operations"
        );

        let mut built_actions = Vec::new();
        for action in &registry.actions().actions {
            let profile = action_profile_ids(action)
                .into_iter()
                .next()
                .expect("compiled action has a profile");
            let mut entry =
                public_action_metadata_entry(action, registry.entities(), Some(&profile));
            entry["accessProfiles"] = json!([profile]);
            built_actions.push(entry);
            if action.execution.is_proposal() {
                // Mirror the GET-only Proposal action projection without routes or accessProfiles.
                let mut get_only =
                    public_action_metadata_entry(action, registry.entities(), Some(&profile));
                get_only["routes"] = json!({});
                get_only["requiredConditionKeys"] = json!([]);
                get_only["writableInputs"] = json!([]);
                get_only.as_object_mut().unwrap().remove("route");
                get_only.as_object_mut().unwrap().remove("conditionRoute");
                built_actions.push(get_only);
            }
        }
        let populated = json!({
            "id": registry.registry_id(),
            "version": registry.version(),
            "revision": registry.revision(),
            "metadataVersion": "2",
            "recordTypes": [],
            "operations": [],
            "actions": built_actions,
            "proposals": {
                "method": "GET",
                "path": "/v1/proposals",
                "accessProfiles": [],
                "get": {
                    "method": "GET",
                    "path": "/v1/proposals/{proposal_id}",
                    "accessProfiles": []
                },
                "actions": [{
                    "actionId": "register-contact",
                    "accessProfile": "contact-writer",
                    "party": "owner",
                    "operations": ["get"],
                    "readableInputs": [],
                    "writableInputs": [],
                    "readableContextFields": []
                }]
            },
            "statisticalDatasets": [{
                "id": "counts",
                "unitType": "contact",
                "periodKind": "flow",
                "granularity": "month",
                "firstPeriod": "2025-01",
                "dimensions": [{"field": "kind", "vocabulary": "boolean", "codes": ["true", "false"]}],
                "measures": [{"id": "count", "type": "count"}],
                "disclosure": {"method": "exact-public-values"},
                "definitionDigest": registry.revision(),
                "operations": ["list-releases", "read-latest-release", "read-release-version", "read-released-series"]
            }]
        });
        assert!(
            validator.is_valid(&populated),
            "RegistryMetadata rejected builder-derived metadata: {populated}"
        );

        for (key, value) in [
            ("metadataVersion", json!("1")),
            ("revision", json!("not-a-digest")),
            ("actions", json!([])),
            ("statisticalDatasets", json!([])),
            ("extra", json!(true)),
        ] {
            let mut invalid = populated.clone();
            invalid[key] = value;
            assert!(
                !validator.is_valid(&invalid),
                "RegistryMetadata unexpectedly accepted mutated {key}: {invalid}"
            );
        }
        let mut dry_run_stats = populated.clone();
        dry_run_stats["statisticalDatasets"][0]["operations"] = json!(["dry-run-release"]);
        assert!(
            !validator.is_valid(&dry_run_stats),
            "RegistryMetadata must reject dry-run-release in statisticalDatasets.operations"
        );
        let mut empty_proposal_actions = populated.clone();
        empty_proposal_actions["proposals"]["actions"] = json!([]);
        assert!(!validator.is_valid(&empty_proposal_actions));
        let mut bad_action_bounds = populated.clone();
        bad_action_bounds["actions"][0]["bounds"]["maximumTargets"] = json!(0);
        assert!(!validator.is_valid(&bad_action_bounds));
        let mut bad_action_mode = populated.clone();
        bad_action_mode["actions"][0]["execution"]["mode"] = json!("unknown");
        assert!(!validator.is_valid(&bad_action_mode));
        let mut missing_operations = minimal.clone();
        missing_operations
            .as_object_mut()
            .unwrap()
            .remove("operations");
        assert!(!validator.is_valid(&missing_operations));
    }

    #[test]
    fn static_openapi_omits_record_schema_and_registry_metadata_for_import_only_project() {
        let registry = compile_entry_project(
            Some((5, 8192)),
            &[("label", true)],
            [(
                "loader",
                profile_spec(true, &["import"], &[], &["label"], false),
            )],
        );
        let document = static_openapi(&registry);
        assert_closed_schema_refs(&document);
        assert!(document["paths"]["/openapi.json"]["get"].is_object());
        assert!(document["components"]["schemas"]["OpenApiDocument"].is_object());
        assert!(document["paths"].get("/v1/registry").is_none());
        assert!(document["components"]["schemas"]
            .get("RegistryMetadata")
            .is_none());
        assert!(document["paths"]
            .get("/v1/schemas/{record_type_id}")
            .is_none());
        assert!(document["components"]["schemas"]
            .get("RecordTypeSchema")
            .is_none());
        for path in [
            "/v1/gis",
            "/v1/gis/api",
            "/v1/gis/conformance",
            "/v1/gis/collections",
        ] {
            assert!(
                document["paths"][path]["get"].is_object(),
                "import-only OpenAPI includes unconditional GIS metadata route {path}"
            );
        }
    }

    #[test]
    fn static_openapi_emits_registry_metadata_without_record_schema_for_action_only_project() {
        let yaml = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: action-only-discovery
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://action-only.example.test
  timezone: UTC
datasets:
  ds: {}
recordTypes:
  entry:
    primaryDataset: ds
    route: entries
    mutationMode: mutable
    fields:
      - {id: label, type: string, maximumLength: 64, required: true, classification: internal}
actions:
  create-entry:
    execution: {mode: immediate}
    inputs:
      - {id: label, type: string, maximumLength: 64, required: true, classification: internal}
    plan:
      type: fixed
      effects:
        - id: created
          target:
            recordType: entry
          operation: create
          set:
            label: {fromInput: label}
accessProfiles:
  creator:
    principalClaim: registry_principal
    requiredScopes: [actions.write]
    permissions:
      actions:
        - action: create-entry
          operations: [invoke]
          targets:
            - recordType: entry
              rowBoundaries: unrestricted
          results: [created]
"#;
        let project = crate::contract::parse_project_yaml(yaml.as_bytes()).expect("parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("compiles");
        let document = static_openapi(&registry);
        assert_closed_schema_refs(&document);
        assert!(document["paths"]["/openapi.json"]["get"].is_object());
        assert!(document["paths"]["/v1/registry"]["get"].is_object());
        assert!(document["components"]["schemas"]["RegistryMetadata"].is_object());
        assert!(document["paths"]
            .get("/v1/schemas/{record_type_id}")
            .is_none());
        assert!(document["components"]["schemas"]
            .get("RecordTypeSchema")
            .is_none());
        for path in [
            "/v1/gis",
            "/v1/gis/api",
            "/v1/gis/conformance",
            "/v1/gis/collections",
        ] {
            assert!(
                document["paths"][path]["get"].is_object(),
                "action-only OpenAPI includes unconditional GIS metadata route {path}"
            );
        }
    }

    #[test]
    fn static_openapi_emits_unconditional_gis_metadata_routes() {
        let registry = compile_reader_entry_registry();
        let document = static_openapi(&registry);
        assert_closed_schema_refs(&document);
        assert_unique_operation_ids(&document);

        assert!(
            document["paths"]
                .get("/v1/gis/collections/{collection}")
                .is_none(),
            "per-collection route is not part of unconditional GIS metadata"
        );
        assert!(
            document["paths"]
                .get("/v1/gis/collections/{collection}/items")
                .is_none(),
            "per-collection items route is not part of unconditional GIS metadata"
        );

        let problem_validator = compile_problem_schema(&document);
        let mut summaries = BTreeSet::new();

        for (path, expected_schema_name, expected_media_type) in [
            ("/v1/gis", "GisLandingDocument", "application/json"),
            (
                "/v1/gis/api",
                "GisServiceDescription",
                "application/vnd.oai.openapi+json;version=3.0",
            ),
            (
                "/v1/gis/conformance",
                "GisConformanceDocument",
                "application/json",
            ),
            (
                "/v1/gis/collections",
                "GisCollectionsDocument",
                "application/json",
            ),
        ] {
            let item = document["paths"][path]
                .as_object()
                .unwrap_or_else(|| panic!("missing GIS metadata path {path}"));
            assert_eq!(
                item.keys().map(String::as_str).collect::<Vec<_>>(),
                vec!["get"],
                "{path} serves GET only"
            );
            let op = &item["get"];
            assert_eq!(op["security"], json!([{"bearerAuth": []}]), "{path}");
            assert!(
                op.get("x-registry-accessProfile").is_none()
                    && op.get("x-registry-accessProfiles").is_none(),
                "{path} must not invent an access profile"
            );
            let summary = op["summary"].as_str().expect("GIS operation summary");
            assert!(!summary.is_empty());
            assert!(summaries.insert(summary.to_owned()), "duplicate summary");

            let params = op["parameters"].as_array().expect("parameters array");
            let actual_params: Vec<(&str, &str)> = params
                .iter()
                .map(|param| {
                    (
                        param["in"].as_str().expect("param in"),
                        param["name"].as_str().expect("param name"),
                    )
                })
                .collect();
            assert_eq!(
                actual_params,
                vec![("header", "traceparent"), ("query", "f")],
                "{path} parameters"
            );
            let format_param = params
                .iter()
                .find(|param| param["name"] == "f")
                .expect("f query parameter");
            assert_eq!(format_param["required"], false);
            assert_eq!(format_param["explode"], false);
            assert_eq!(
                format_param["schema"],
                json!({"type": "string", "enum": ["json"]})
            );

            let responses = op["responses"].as_object().expect("responses object");
            assert_eq!(
                responses.keys().map(String::as_str).collect::<Vec<_>>(),
                vec!["200", "400", "401", "403", "503"],
                "{path} status codes"
            );
            let ok_content = responses["200"]["content"]
                .as_object()
                .expect("200 content object");
            assert_eq!(
                ok_content.keys().map(String::as_str).collect::<Vec<_>>(),
                vec![expected_media_type],
                "{path} 200 media types"
            );
            assert_eq!(
                ok_content[expected_media_type]["schema"]["$ref"],
                format!("#/components/schemas/{expected_schema_name}")
            );
            assert_no_store_and_traceparent_headers(&responses["200"]);
            assert_eq!(
                responses["200"]["headers"]["Vary"]["schema"],
                json!({"type": "string", "const": "authorization, accept"})
            );
            assert!(responses["200"]["headers"]
                .get("Registry-Engine-Version")
                .is_none());
            assert_eq!(
                responses["401"]["headers"]["WWW-Authenticate"]["schema"]["const"],
                "Bearer"
            );

            for (status, expected_codes) in [
                (
                    "400",
                    vec![
                        "call-context.invalid",
                        "query.invalid",
                        "request.acting-for-invalid",
                        "request.acting-for-not-applicable",
                        "request.acting-for-statement-not-accepted",
                    ],
                ),
                ("401", vec!["authentication.refused"]),
                ("403", vec!["profile.not-authorized"]),
                ("503", vec!["service.unavailable", "source.unavailable"]),
            ] {
                let response = &responses[status];
                assert_no_store_and_traceparent_headers(response);
                assert!(response["headers"].get("Vary").is_none());
                assert_eq!(
                    response["content"]["application/problem+json"]["schema"]["allOf"][1]
                        ["properties"]["code"]["enum"],
                    json!(expected_codes),
                    "{path} {status} code enum"
                );
                let validator = compile_openapi_response_schema(
                    &document,
                    path,
                    "get",
                    status,
                    "application/problem+json",
                );
                let examples = response["content"]["application/problem+json"]["examples"]
                    .as_object()
                    .expect("problem examples");
                assert_eq!(
                    examples.keys().map(String::as_str).collect::<Vec<_>>(),
                    expected_codes,
                    "{path} {status} examples"
                );
                for example in examples.values() {
                    let body = &example["value"];
                    assert!(problem_validator.is_valid(body), "{path} {status} {body}");
                    assert!(validator.is_valid(body), "{path} {status} {body}");
                }
            }

            let bad_400 = metadata_bad_request_schema(&document, path);
            assert!(!bad_400.is_valid(&problem_example(
                "400",
                "access-profile.ambiguous",
                crate::problem::ProblemCode::AccessProfileAmbiguous.description(),
            )));

            let schema = &document["components"]["schemas"][expected_schema_name];
            assert!(
                !contains_key(schema, "$ref"),
                "{expected_schema_name} must avoid recursive or external $ref"
            );
            let rendered_schema = schema.to_string();
            for hidden in ["entry", "entries", "hidden-secret", "hiddenSecret", "label"] {
                assert!(
                    !rendered_schema.contains(hidden),
                    "{expected_schema_name} must not leak {hidden}"
                );
            }
        }

        let landing_validator =
            compile_openapi_response_schema(&document, "/v1/gis", "get", "200", "application/json");
        let valid_landing = json!({
            "title": "example-registry",
            "description": "Bounded Registry GIS adapter for authorized CRS84 Point bbox reads.",
            "links": [
                {"rel": "self", "type": "application/json", "href": "https://registry.example.test/v1/gis"},
                {"rel": "data", "type": "application/json", "href": "https://registry.example.test/v1/gis/collections"},
                {"rel": "conformance", "type": "application/json", "href": "https://registry.example.test/v1/gis/conformance"},
                {"rel": "service-desc", "type": "application/vnd.oai.openapi+json;version=3.0", "href": "https://registry.example.test/v1/gis/api"}
            ],
            "registry": {
                "profile": "breg-gis-bounded-crs84-point-bbox-v1",
                "collections": 0
            }
        });
        assert!(landing_validator.is_valid(&valid_landing));
        let mut polygon_landing = valid_landing.clone();
        polygon_landing["registry"]["profile"] = json!("breg-gis-bounded-crs84-geometry-bbox-v1");
        polygon_landing["registry"]["collections"] = json!(2);
        assert!(landing_validator.is_valid(&polygon_landing));
        for (key, value) in [("links", json!([])), ("extra", json!(true))] {
            let mut invalid = valid_landing.clone();
            invalid[key] = value;
            assert!(!landing_validator.is_valid(&invalid), "landing {key}");
        }
        let mut bad_profile = valid_landing.clone();
        bad_profile["registry"]["profile"] = json!("unknown-profile");
        assert!(!landing_validator.is_valid(&bad_profile));

        let api_validator = compile_openapi_response_schema(
            &document,
            "/v1/gis/api",
            "get",
            "200",
            "application/vnd.oai.openapi+json;version=3.0",
        );
        let valid_api = json!({
            "openapi": "3.0.0",
            "info": {"title": "example-registry GIS adapter", "version": "1"},
            "servers": [{"url": "https://registry.example.test"}],
            "paths": {},
            "components": {
                "securitySchemes": {
                    "bearerAuth": {
                        "type": "http",
                        "scheme": "bearer",
                        "bearerFormat": "JWT"
                    }
                },
                "schemas": {
                    "FeatureCollection": {"type": "object"},
                    "Feature": {"type": "object"}
                }
            }
        });
        assert!(api_validator.is_valid(&valid_api));
        for (key, value) in [
            ("openapi", json!("3.1.0")),
            ("servers", json!([])),
            ("extra", json!(true)),
        ] {
            let mut invalid = valid_api.clone();
            invalid[key] = value;
            assert!(!api_validator.is_valid(&invalid), "gis api {key}");
        }
        let mut missing_scheme = valid_api.clone();
        missing_scheme["components"]["securitySchemes"] = json!({});
        assert!(!api_validator.is_valid(&missing_scheme));

        let conformance_validator = compile_openapi_response_schema(
            &document,
            "/v1/gis/conformance",
            "get",
            "200",
            "application/json",
        );
        assert!(conformance_validator.is_valid(&json!({"conformsTo": []})));
        assert!(!conformance_validator.is_valid(&json!({"conformsTo": ["http://example.test/c"]})));
        assert!(!conformance_validator.is_valid(&json!({"conformsTo": [], "extra": true})));

        let collections_validator = compile_openapi_response_schema(
            &document,
            "/v1/gis/collections",
            "get",
            "200",
            "application/json",
        );
        let empty_collections = json!({
            "links": [
                {"rel": "self", "type": "application/json", "href": "https://registry.example.test/v1/gis/collections"}
            ],
            "collections": []
        });
        assert!(collections_validator.is_valid(&empty_collections));
        let populated_collections = json!({
            "links": [
                {"rel": "self", "type": "application/json", "href": "https://registry.example.test/v1/gis/collections"}
            ],
            "collections": [{
                "id": "parcel.reader",
                "title": "parcel.reader",
                "itemType": "feature",
                "links": [
                    {"rel": "self", "type": "application/json", "href": "https://registry.example.test/v1/gis/collections/parcel.reader"},
                    {"rel": "items", "type": "application/geo+json", "href": "https://registry.example.test/v1/gis/collections/parcel.reader/items"}
                ],
                "registry": {
                    "entity": "parcel",
                    "accessProfile": "reader",
                    "geometryField": "boundary",
                    "pageLimitMaximum": 100,
                    "profile": "bounded-crs84-polygon-bbox",
                    "fields": [
                        {"name": "code", "type": "string"},
                        {"name": "active", "type": "boolean"},
                        {"name": "count", "type": "integer"},
                        {"name": "area", "type": "number"},
                        {"name": "recordedOn", "type": "date"},
                        {"name": "updatedAt", "type": "dateTime"},
                        {"name": "secondaryShape", "type": "geometry"},
                        {"name": "tags", "type": "array"},
                        {"name": "attributes", "type": "object"}
                    ]
                }
            }]
        });
        assert!(collections_validator.is_valid(&populated_collections));
        let mut bad_collection_id = populated_collections.clone();
        bad_collection_id["collections"][0]["id"] = json!("missing-dot");
        assert!(!collections_validator.is_valid(&bad_collection_id));
        let mut bad_field_type = populated_collections.clone();
        bad_field_type["collections"][0]["registry"]["fields"][0]["type"] = json!("binary");
        assert!(!collections_validator.is_valid(&bad_field_type));
        let mut zero_page_limit = populated_collections.clone();
        zero_page_limit["collections"][0]["registry"]["pageLimitMaximum"] = json!(0);
        assert!(!collections_validator.is_valid(&zero_page_limit));
    }

    fn compile_yaml_openapi(yaml: &str) -> Value {
        let project = crate::contract::parse_project_yaml(yaml.as_bytes()).expect("parses");
        let registry = crate::compiler::compile_project(
            &project,
            &[],
            crate::compiler::CompileProfile::Authoring,
        )
        .expect("compiles");
        let document = static_openapi(&registry);
        assert_closed_schema_refs(&document);
        assert_unique_operation_ids(&document);
        document
    }

    fn parameter_signatures(op: &Value) -> Vec<(&str, &str, bool)> {
        op["parameters"]
            .as_array()
            .expect("parameters array")
            .iter()
            .map(|param| {
                (
                    param["in"].as_str().expect("param in"),
                    param["name"].as_str().expect("param name"),
                    param["required"].as_bool().expect("param required"),
                )
            })
            .collect()
    }

    fn assert_narrowed_problem_responses(
        document: &Value,
        path: &str,
        status_codes: &[(&str, &[&str])],
        problem_validator: &jsonschema::JSONSchema,
    ) {
        let responses = document["paths"][path]["get"]["responses"]
            .as_object()
            .expect("responses object");
        for (status, expected_codes) in status_codes {
            let response = &responses[*status];
            assert_no_store_and_traceparent_headers(response);
            assert!(response["headers"].get("Vary").is_none());
            assert_eq!(
                response["content"]["application/problem+json"]["schema"]["allOf"][1]["properties"]
                    ["code"]["enum"],
                json!(expected_codes),
                "{path} {status} code enum"
            );
            let validator = compile_openapi_response_schema(
                document,
                path,
                "get",
                status,
                "application/problem+json",
            );
            let examples = response["content"]["application/problem+json"]["examples"]
                .as_object()
                .expect("problem examples");
            assert_eq!(
                examples.keys().map(String::as_str).collect::<Vec<_>>(),
                *expected_codes,
                "{path} {status} examples"
            );
            for example in examples.values() {
                let body = &example["value"];
                assert!(problem_validator.is_valid(body), "{path} {status} {body}");
                assert!(validator.is_valid(body), "{path} {status} {body}");
            }
        }
    }

    #[test]
    fn static_openapi_lists_field_rule_and_hierarchy_refusals_on_every_write_that_can_answer_them()
    {
        let source = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: write-refusals, version: "1", defaultLanguage: en, canonicalBaseIri: https://write-refusals.example.test, timezone: UTC}
datasets: {ds: {}}
recordTypes:
  unit:
    primaryDataset: ds
    route: units
    mutationMode: mutable
    classification: internal
    accessLog: {subjectField: name}
    batch: {maximumItems: 5, maximumBytes: 65536}
    hierarchy: {parent: parent-unit}
    fields:
      - {id: name, type: string, maximumLength: 64, required: true, classification: internal}
      - {id: parent-unit, type: reference, target: unit, classification: internal}
      - {id: closed-reason, type: string, maximumLength: 64, classification: internal, allowedWhen: {field: name, isNull: false}}
  remark:
    primaryDataset: ds
    route: remarks
    mutationMode: create-only
    classification: internal
    fields:
      - {id: text, type: string, maximumLength: 64, classification: internal}
actions:
  open-unit:
    execution: {mode: immediate}
    inputs:
      - {id: name, type: string, maximumLength: 64, required: true, classification: internal}
      - {id: reason, type: string, maximumLength: 64, required: true, classification: internal}
    plan:
      type: fixed
      effects:
        - {id: opened, target: {recordType: unit}, operation: create, set: {name: {fromInput: name}, closed-reason: {fromInput: reason}}}
  rename-unit:
    execution:
      mode: proposal
      proposal:
        review: {type: none}
        application: {mode: manual}
        retention: {mode: retain}
    commitGuards: {targets: [{input: unit, revision: unchanged}]}
    inputs:
      - {id: unit, type: reference, target: unit, required: true, classification: internal}
      - {id: name, type: string, maximumLength: 64, required: true, classification: internal}
      - {id: reason, type: string, maximumLength: 64, required: true, classification: internal}
    plan:
      type: fixed
      effects:
        - {id: renamed, target: {fromInput: unit}, operation: patch, set: {name: {fromInput: name}, closed-reason: {fromInput: reason}}}
accessProfiles:
  officer:
    default: true
    principalClaim: registry_principal
    requiredPurposes: [upkeep]
    requiredScopes: ['units:write']
    requireAccessReason: true
    permissions:
      records:
        - recordType: unit
          operations: [get, create, patch, batch]
          readableFields: [name, parent-unit, closed-reason]
          writableFields: [name, parent-unit, closed-reason]
          rowBoundaries: unrestricted
        - {recordType: remark, operations: [create], readableFields: [text], writableFields: [text], rowBoundaries: unrestricted}
      actions:
        - {action: open-unit, operations: [invoke], targets: [{recordType: unit, rowBoundaries: unrestricted}]}
        - {action: rename-unit, operations: [start], targets: [{recordType: unit, rowBoundaries: unrestricted}]}
      proposals:
        - {action: rename-unit, party: owner, operations: [get, submit, apply], readableInputs: [unit, name, reason], targets: [{recordType: unit, rowBoundaries: unrestricted}]}
"#;
        let document = compile_yaml_openapi(source);
        // A Record route names its codes as examples, an Action route in its
        // schema.
        let codes_in = |document: &Value, path: &str, method: &str, status: &str| {
            let content = &document["paths"][path][method]["responses"][status]["content"]
                ["application/problem+json"];
            let listed = content["schema"]["allOf"][1]["properties"]["code"]["enum"]
                .as_array()
                .into_iter()
                .flatten()
                .map(|code| code.as_str().expect("code").to_owned());
            let shown = content["examples"]
                .as_object()
                .into_iter()
                .flat_map(|examples| examples.values())
                .map(|example| example["value"]["code"].as_str().expect("code").to_owned());
            listed.chain(shown).collect::<BTreeSet<_>>()
        };
        let codes =
            |path: &str, method: &str, status: &str| codes_in(&document, path, method, status);
        let rule = BTreeSet::from(["field.rule-failed".to_owned()]);
        let hierarchy = [
            "hierarchy.cycle",
            "hierarchy.move-too-large",
            "hierarchy.too-deep",
        ];
        for (path, method) in [
            ("/v1/records/units", "post"),
            ("/v1/records/units/{record_id}", "patch"),
            ("/v1/records/units:batch", "post"),
            ("/v1/actions/open-unit", "post"),
            ("/v1/proposals/{proposal_id}/apply", "post"),
        ] {
            assert_eq!(codes(path, method, "422"), rule, "{method} {path}");
            let conflicts = codes(path, method, "409");
            for code in hierarchy {
                assert!(conflicts.contains(code), "{method} {path} lists {code}");
            }
        }
        assert_eq!(
            codes("/v1/proposals/{proposal_id}/submit", "post", "422"),
            rule
        );
        assert!(document["paths"]["/v1/records/remarks"]["post"]["responses"]["201"].is_object());
        assert!(codes("/v1/records/remarks", "post", "422").is_empty());
        assert!(codes("/v1/records/units/{record_id}", "get", "422").is_empty());

        // Submit leaves a stored pattern to Apply.
        let stored = compile_yaml_openapi(&source.replace(
            ", allowedWhen: {field: name, isNull: false}",
            ", pattern: '^[A-Z]+$'",
        ));
        let lifecycle = |operation: &str| {
            codes_in(
                &stored,
                &format!("/v1/proposals/{{proposal_id}}/{operation}"),
                "post",
                "422",
            )
        };
        assert_eq!(lifecycle("apply"), rule);
        assert!(!lifecycle("submit").contains("field.rule-failed"));
    }

    #[test]
    fn static_openapi_emits_per_collection_gis_routes_for_applicable_spatial_collections() {
        let document = compile_yaml_openapi(
            r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: gis-spatial-openapi, version: "1", defaultLanguage: en, canonicalBaseIri: https://gis-spatial.example.test, timezone: UTC}
datasets: {ds: {}}
recordTypes:
  point-record:
    primaryDataset: ds
    route: point-records
    mutationMode: create-only
    geojson: {geometryField: location}
    fields:
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: label, type: string, maximumLength: 80, classification: public}
      - {id: hidden-note, type: string, maximumLength: 80, classification: internal}
      - {id: location, type: crs84-point, precision: 6, classification: public}
  polygon-record:
    primaryDataset: ds
    route: polygon-records
    mutationMode: create-only
    geojson: {geometryField: boundary}
    fields:
      - {id: code, type: string, maximumLength: 32, classification: public, required: true}
      - {id: boundary, type: crs84-polygon, precision: 6, maximumPositions: 1000, classification: public}
accessProfiles:
  point-reader:
    default: true
    principalClaim: principal
    requiredScopes: [gis.point.read]
    permissions:
      records:
        - recordType: point-record
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, label, location]
          spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}
  get-only:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - {recordType: point-record, rowBoundaries: unrestricted, operations: [get], readableFields: [code, location]}
  no-bbox:
    principalClaim: principal
    requiredScopes: unrestricted
    permissions:
      records:
        - {recordType: point-record, rowBoundaries: unrestricted, operations: [get, list], readableFields: [code, location]}
  polygon-reader:
    principalClaim: principal
    requiredScopes: [gis.polygon.read]
    permissions:
      records:
        - recordType: polygon-record
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, boundary]
          spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}
"#,
        );
        assert_eq!(document["openapi"], "3.1.0");

        let problem_validator = compile_problem_schema(&document);
        let expected_ids = json!(["point-record.point-reader", "polygon-record.polygon-reader"]);
        let routes = [
            (
                "/v1/gis/collections/{collection}",
                "getGisCollection",
                "application/json",
                "GisCollectionDocument",
                &[
                    ("path", "collection", true),
                    ("header", "traceparent", false),
                    ("query", "f", false),
                ][..],
                &[
                    "call-context.invalid",
                    "query.invalid",
                    "request.acting-for-invalid",
                    "request.acting-for-not-applicable",
                    "request.acting-for-statement-not-accepted",
                ][..],
            ),
            (
                "/v1/gis/collections/{collection}/items",
                "listGisCollectionItems",
                "application/geo+json",
                "GisFeatureCollection",
                &[
                    ("path", "collection", true),
                    ("header", "traceparent", false),
                    ("query", "f", false),
                    ("query", "bbox", false),
                    ("query", "limit", false),
                    ("query", "cursor", false),
                ][..],
                &[
                    "call-context.invalid",
                    "query.cursor-invalid",
                    "query.invalid",
                    "request.acting-for-invalid",
                    "request.acting-for-not-applicable",
                    "request.acting-for-statement-not-accepted",
                ][..],
            ),
        ];

        for (
            path,
            expected_op_id,
            expected_media_type,
            expected_schema_name,
            expected_params,
            expected_400_codes,
        ) in routes
        {
            let item = document["paths"][path]
                .as_object()
                .unwrap_or_else(|| panic!("missing per-collection GIS path {path}"));
            assert_eq!(
                item.keys().map(String::as_str).collect::<Vec<_>>(),
                vec!["get"],
                "{path} serves GET only"
            );
            let op = &item["get"];
            assert_eq!(op["operationId"], expected_op_id);
            assert_eq!(op["security"], json!([{"bearerAuth": []}]), "{path}");
            assert!(
                op.get("x-registry-accessProfile").is_none()
                    && op.get("x-registry-accessProfiles").is_none(),
                "{path} must not invent an access profile"
            );
            assert_eq!(parameter_signatures(op), expected_params, "{path} params");

            let collection_param = op["parameters"]
                .as_array()
                .expect("parameters")
                .iter()
                .find(|param| param["name"] == "collection")
                .expect("collection path parameter");
            assert_eq!(collection_param["schema"]["enum"], expected_ids);
            assert_eq!(collection_param["schema"]["minLength"], 3);
            assert_eq!(collection_param["schema"]["maxLength"], 129);
            assert_eq!(
                collection_param["schema"]["pattern"],
                "^[a-z][a-z0-9_-]{0,63}\\.[a-z][a-z0-9_-]{0,63}$"
            );

            let responses = op["responses"].as_object().expect("responses object");
            assert_eq!(
                responses.keys().map(String::as_str).collect::<Vec<_>>(),
                vec!["200", "400", "401", "403", "404", "503"],
                "{path} status codes"
            );
            let ok_content = responses["200"]["content"]
                .as_object()
                .expect("200 content");
            assert_eq!(
                ok_content.keys().map(String::as_str).collect::<Vec<_>>(),
                vec![expected_media_type],
                "{path} 200 media types"
            );
            assert_eq!(
                ok_content[expected_media_type]["schema"]["$ref"],
                format!("#/components/schemas/{expected_schema_name}")
            );
            assert_no_store_and_traceparent_headers(&responses["200"]);
            assert_eq!(
                responses["200"]["headers"]["Vary"]["schema"],
                json!({"type": "string", "const": "authorization, accept"})
            );
            for forbidden_header in ["ETag", "Link", "Registry-Engine-Version"] {
                assert!(
                    responses["200"]["headers"].get(forbidden_header).is_none(),
                    "{path} 200 must omit {forbidden_header}"
                );
            }
            assert_eq!(
                responses["401"]["headers"]["WWW-Authenticate"]["schema"]["const"],
                "Bearer"
            );
            assert_narrowed_problem_responses(
                &document,
                path,
                &[
                    ("400", expected_400_codes),
                    ("401", &["authentication.refused"]),
                    ("403", &["profile.not-authorized"]),
                    ("404", &["resource.not-found"]),
                    ("503", &["service.unavailable", "source.unavailable"]),
                ],
                &problem_validator,
            );
            metadata_bad_request_schema(&document, path);

            let schema = &document["components"]["schemas"][expected_schema_name];
            assert!(
                !contains_key(schema, "nullable"),
                "{expected_schema_name} must use OpenAPI 3.1, not OpenAPI 3.0 nullable"
            );
            assert!(
                !contains_key(schema, "$ref"),
                "{expected_schema_name} must avoid recursive or external $ref"
            );
            assert!(
                !schema.to_string().contains("hiddenNote")
                    && !schema.to_string().contains("hidden-note"),
                "{expected_schema_name} must not leak unreadable field"
            );
        }

        let items_params = document["paths"]["/v1/gis/collections/{collection}/items"]["get"]
            ["parameters"]
            .as_array()
            .expect("items parameters");
        let param_by_name = |name: &str| {
            items_params
                .iter()
                .find(|param| param["name"] == name)
                .unwrap_or_else(|| panic!("missing {name} param"))
        };
        assert_eq!(
            param_by_name("limit")["schema"],
            json!({"type": "integer", "minimum": 1, "maximum": MAX_GIS_LIMIT})
        );
        let cursor_param = param_by_name("cursor");
        assert_eq!(
            cursor_param["schema"],
            json!({"type": "string", "minLength": 1, "maxLength": crate::query::MAX_CURSOR_TOKEN_BYTES})
        );
        let cursor_desc = cursor_param["description"]
            .as_str()
            .expect("cursor description");
        assert!(cursor_desc.contains("bbox") && cursor_desc.contains("limit"));
        let bbox_param = param_by_name("bbox");
        assert_eq!(bbox_param["schema"]["type"], "string");
        assert_eq!(
            bbox_param["schema"]["maxLength"],
            crate::query::MAX_BBOX_PARAMETER_BYTES
        );

        let collection_validator = compile_openapi_response_schema(
            &document,
            "/v1/gis/collections/{collection}",
            "get",
            "200",
            "application/json",
        );
        assert!(collection_validator.is_valid(&json!({
            "id": "point-record.point-reader",
            "title": "point-record.point-reader",
            "itemType": "feature",
            "links": [
                {"rel": "self", "type": "application/json", "href": "https://registry.example.test/v1/gis/collections/point-record.point-reader"},
                {"rel": "items", "type": "application/geo+json", "href": "https://registry.example.test/v1/gis/collections/point-record.point-reader/items"}
            ],
            "registry": {
                "entity": "point-record",
                "accessProfile": "point-reader",
                "geometryField": "location",
                "pageLimitMaximum": 100,
                "profile": "bounded-crs84-point-bbox",
                "fields": [{"name": "code", "type": "string"}, {"name": "label", "type": "string"}]
            }
        })));

        let items_validator = compile_openapi_response_schema(
            &document,
            "/v1/gis/collections/{collection}/items",
            "get",
            "200",
            "application/geo+json",
        );
        for valid in [
            json!({
                "type": "FeatureCollection",
                "features": [{
                    "type": "Feature",
                    "id": "00000000-0000-4000-8000-000000000001",
                    "geometry": {"type": "Point", "coordinates": [100.5, 13.7]},
                    "properties": {"code": "PT-1", "label": "Alpha"},
                    "registry": {"revision": 1}
                }],
                "numberReturned": 1,
                "registry": {"pageInfo": {"nextCursor": null}}
            }),
            json!({
                "type": "FeatureCollection",
                "features": [{
                    "type": "Feature",
                    "id": "00000000-0000-4000-8000-000000000002",
                    "geometry": {
                        "type": "Polygon",
                        "coordinates": [[[100.0, 13.0], [100.5, 13.0], [100.5, 13.5], [100.0, 13.0]]]
                    },
                    "properties": {"code": "POLY-1"},
                    "registry": {"revision": 2}
                }],
                "numberReturned": 1,
                "registry": {"pageInfo": {"nextCursor": "opaque-cursor"}},
                "links": [{
                    "rel": "next",
                    "type": "application/geo+json",
                    "href": "https://registry.example.test/v1/gis/collections/polygon-record.polygon-reader/items?cursor=opaque-cursor"
                }]
            }),
            json!({
                "type": "FeatureCollection",
                "features": [{
                    "type": "Feature",
                    "id": "00000000-0000-4000-8000-000000000003",
                    "geometry": null,
                    "properties": {"code": "PT-NULL"},
                    "registry": {"revision": 1}
                }],
                "numberReturned": 1,
                "registry": {"pageInfo": {"nextCursor": null}}
            }),
        ] {
            assert!(
                items_validator.is_valid(&valid),
                "valid FeatureCollection failed schema: {valid}"
            );
        }
        for invalid in [
            json!({
                "type": "FeatureCollection",
                "features": [],
                "numberReturned": 0,
                "registry": {"pageInfo": {"nextCursor": null}, "count": 0}
            }),
            json!({
                "type": "FeatureCollection",
                "features": [],
                "numberReturned": 0,
                "registry": {"pageInfo": {"nextCursor": null}},
                "links": []
            }),
            json!({
                "type": "FeatureCollection",
                "features": [{
                    "type": "Feature",
                    "id": "00000000-0000-4000-8000-000000000001",
                    "geometry": null,
                    "properties": {"code": "PT-1", "hiddenNote": "leak"},
                    "registry": {"revision": 1}
                }],
                "numberReturned": 1,
                "registry": {"pageInfo": {"nextCursor": null}}
            }),
        ] {
            assert!(
                !items_validator.is_valid(&invalid),
                "invalid FeatureCollection must fail schema: {invalid}"
            );
        }
    }

    #[test]
    fn static_openapi_gis_items_emits_conditional_attribution_required_filter_and_encryption_contract(
    ) {
        let document = compile_yaml_openapi(
            r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: gis-attributed-openapi, version: "1", defaultLanguage: en, canonicalBaseIri: https://gis-attributed.example.test, timezone: UTC}
datasets: {ds: {}}
recordTypes:
  governed-point:
    primaryDataset: ds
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
  attributed-reader:
    principalClaim: principal
    requiredScopes: [gis.attributed.read]
    requireAccessReason: true
    permissions:
      records:
        - recordType: governed-point
          rowBoundaries: unrestricted
          operations: [get, list]
          readableFields: [code, secret-tag, location]
          filterableFields: [code]
          requiredFilters: [{fields: [code]}]
          spatialQueries: {bbox: {maximumLongitudeSpanDegrees: 2, maximumLatitudeSpanDegrees: 2}}
"#,
        );

        let path = "/v1/gis/collections/{collection}/items";
        let items = &document["paths"][path]["get"];
        assert_eq!(
            parameter_signatures(items),
            vec![
                ("path", "collection", true),
                ("header", "traceparent", false),
                ("header", "Registry-Access-Reason", true),
                ("header", "Registry-Access-Requester", false),
                ("header", "Registry-Access-Purpose", false),
                ("query", "f", false),
                ("query", "bbox", false),
                ("query", "limit", false),
                ("query", "cursor", false),
            ]
        );
        let params = items["parameters"].as_array().expect("items parameters");
        for header_name in [
            "Registry-Access-Reason",
            "Registry-Access-Requester",
            "Registry-Access-Purpose",
        ] {
            let param = params
                .iter()
                .find(|param| param["name"] == header_name)
                .unwrap_or_else(|| panic!("missing {header_name}"));
            assert_eq!(param["schema"], gis_access_attribution_header_schema());
        }

        let problem_validator = compile_problem_schema(&document);
        assert_narrowed_problem_responses(
            &document,
            path,
            &[
                (
                    "400",
                    &[
                        "call-context.invalid",
                        "query.cursor-invalid",
                        "query.filter-required",
                        "query.invalid",
                        "request.access-reason-required",
                        "request.acting-for-invalid",
                        "request.acting-for-not-applicable",
                        "request.acting-for-statement-not-accepted",
                    ],
                ),
                (
                    "503",
                    &[
                        "runtime.field-encryption.unavailable",
                        "service.unavailable",
                        "source.unavailable",
                    ],
                ),
            ],
            &problem_validator,
        );
        metadata_bad_request_schema(&document, path);
        assert_eq!(
            items["responses"]["400"]["content"]["application/problem+json"]["examples"]
                ["query.filter-required"]["value"]["requiredFilters"],
            json!([{"fields": ["code"]}])
        );
    }
}
