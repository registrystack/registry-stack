// SPDX-License-Identifier: Apache-2.0

//! Whether a compiled register reads a stored field of a Record type.
//!
//! A field that nothing reads decides no write, no access and no event. The
//! answer comes from the serialized model, not from a list of its members, so
//! a member added to the model counts as a reader until it is cleared here.
//! The search cannot tell a field name from another word of the model. A
//! field named like one counts as read, which is the safe answer.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

use crate::contract::Operation;
use crate::derived_sql::{compiled_source_columns, derived_sql_source_columns};
use crate::model::{CompiledAction, CompiledActionExecution, CompiledEntity, CompiledStoredField};

/// Whether `entity` itself reads its stored `field`. Its declaration, the
/// module it came from, indexes, relationships and the field lists of access
/// profiles are no readers: they store, publish or admit the field, and none
/// of them judges its value.
pub(crate) fn record_type_reads_field(
    entities: &BTreeMap<String, CompiledEntity>,
    entity: &CompiledEntity,
    field: &CompiledStoredField,
) -> bool {
    let mut rest = entity.clone();
    remove_field(&mut rest, &field.logical.id);
    rest.module_origins = Default::default();
    rest.indexes.clear();
    rest.relationships.clear();
    mentions(&serialized(&rest), &names(field))
        || derived_sql_reads_field(entities, entity, entity, field)
}

/// Removes the declaration of a stored field and its entries in the field
/// lists of access profiles. What reads the field stays.
pub(crate) fn remove_field(entity: &mut CompiledEntity, id: &str) {
    entity.fields.remove(id);
    entity
        .stored_fields
        .retain(|stored| stored.logical.id != id);
    entity
        .source_relation
        .stored_fields
        .retain(|stored| stored != id);
    for profile in entity.access_profiles.values_mut() {
        profile.readable_fields.remove(id);
        profile.writable_fields.remove(id);
        profile.filterable_fields.remove(id);
        profile.sortable_fields.remove(id);
    }
}

/// Whether another Record type reads the stored `field` of `entity`: a rule
/// that names `entity`, such as a membership boundary or a read path through
/// it, or derived SQL. Statistical datasets are not Record types and are not
/// asked.
pub(crate) fn other_record_type_reads_field(
    entities: &BTreeMap<String, CompiledEntity>,
    entity: &CompiledEntity,
    field: &CompiledStoredField,
) -> bool {
    let names = names(field);
    entities
        .values()
        .filter(|other| other.id != entity.id)
        .any(|other| {
            // The inverse name of a reference only names the way back.
            let mut rest = other.clone();
            rest.relationships.clear();
            // The type's own members are searched one by one, because its
            // dataset or route may be spelled like `entity`.
            serialized(&rest)
                .as_object()
                .into_iter()
                .flat_map(Map::values)
                .any(|member| rule_on_record_type_mentions(member, &entity.id, &names))
                || derived_sql_reads_field(entities, other, entity, field)
        })
}

/// Whether `action` reads the stored `field` of `record_type`: a commit guard, a
/// boundary on its targets or on those of a grant on its Proposals, or a Record
/// it reads. The compiler lists the fields of such a Record as a Get target:
/// those an approval covers, those Evidence gets, the subject of a Proposal and
/// what its reviewer sees. What the Action writes to the field is no reader.
pub(crate) fn action_reads_field(
    action: &CompiledAction,
    record_type: &str,
    field: &CompiledStoredField,
) -> bool {
    let reads = action
        .target_uses
        .iter()
        .filter(|target| target.operation == Operation::Get)
        .any(|target| target.entity_id == record_type && target.fields.contains(&field.logical.id));
    let handling = match &action.execution {
        CompiledActionExecution::Immediate => None,
        CompiledActionExecution::Proposal { proposal } => Some(&proposal.permissions),
    };
    let boundaries = handling
        .into_iter()
        .flatten()
        .map(|grant| &grant.targets)
        .collect::<Vec<_>>();
    let checks = serde_json::to_value((&action.requires, &action.permissions, boundaries))
        .expect("the checks of a compiled Action serialize");
    reads || rule_on_record_type_mentions(&checks, record_type, &names(field))
}

/// The spellings under which the compiled model names one field.
fn names(field: &CompiledStoredField) -> [&str; 4] {
    [
        &field.logical.id,
        &field.logical.api_name,
        &field.logical.sql_name,
        &field.physical_name,
    ]
}

fn serialized(entity: &CompiledEntity) -> Value {
    serde_json::to_value(entity).expect("a compiled Record type serializes")
}

/// Whether a key or a string in `value` is one of `names`.
fn mentions(value: &Value, names: &[&str]) -> bool {
    match value {
        Value::String(text) => names.contains(&text.as_str()),
        Value::Array(items) => items.iter().any(|item| mentions(item, names)),
        Value::Object(members) => members
            .iter()
            .any(|(key, member)| names.contains(&key.as_str()) || mentions(member, names)),
        Value::Null | Value::Bool(_) | Value::Number(_) => false,
    }
}

/// Whether an object that names `record_type` in one of its members mentions
/// one of `names`. A field of another type may have the same name, so a name
/// outside such an object says nothing.
fn rule_on_record_type_mentions(value: &Value, record_type: &str, names: &[&str]) -> bool {
    match value {
        Value::Object(members) => {
            let names_record_type = members
                .values()
                .any(|member| member.as_str() == Some(record_type));
            (names_record_type && mentions(value, names))
                || members
                    .values()
                    .any(|member| rule_on_record_type_mentions(member, record_type, names))
        }
        Value::Array(items) => items
            .iter()
            .any(|item| rule_on_record_type_mentions(item, record_type, names)),
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => false,
    }
}

/// Whether derived SQL of `reader` reads the column of `field` of `entity`.
/// The model holds that SQL as bytes, so the search does not see its names.
fn derived_sql_reads_field(
    entities: &BTreeMap<String, CompiledEntity>,
    reader: &CompiledEntity,
    entity: &CompiledEntity,
    field: &CompiledStoredField,
) -> bool {
    reader.derived_relations.values().any(|relation| {
        derived_sql_source_columns(&relation.sql_bytes, &compiled_source_columns(entities))
            .get(&entity.source_relation.sql_name)
            .is_some_and(|columns| columns.contains(&field.logical.sql_name))
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::compiler::{compile_project_with_assets, CompileProfile};
    use crate::contract::{parse_project_json, parse_project_yaml, ModuleAssetSource};
    use crate::model::CompiledRegistry;

    const FIELD: &str = "follow-up-note";
    const SITE_SQL: &str = "SELECT s.id AS id, s.follow_up_note IS NOT NULL AS noted \
                            FROM registry_source.site s";
    const REGION_SQL: &str = "SELECT r.id AS id, count(s.follow_up_note) AS noted \
                              FROM registry_source.region r \
                              LEFT JOIN registry_source.site s ON s.region = r.id \
                              GROUP BY r.id";

    /// A site whose optional follow-up note stands only in the field lists of
    /// a profile, and a membership that limits sites by region.
    fn project() -> Value {
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "unread-field-test", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://unread-field.example.test"},
            "datasets": {"site": {}},
            "vocabularies": {"status": {"values": ["open", "closed"]}},
            "recordTypes": {
                "region": {"primaryDataset": "site", "route": "regions", "mutationMode": "mutable",
                    "hierarchy": {"parent": "parent"},
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "public"},
                        {"id": "parent", "type": "reference", "target": "region",
                            "classification": "public"},
                        {"id": "former-parent", "type": "reference", "target": "region",
                            "relationship": {"inverseName": "formerChildren"},
                            "classification": "public"},
                        {"id": "follow-up-note", "type": "string", "maximumLength": 40,
                            "classification": "public"}
                    ]},
                "assignment": {"primaryDataset": "site", "route": "assignments",
                    "mutationMode": "mutable",
                    "membership": {"key": "region", "principal": "subject", "active": "active",
                        "profiles": ["clerk"]},
                    "fields": [
                        {"id": "region", "type": "reference", "target": "region", "required": true,
                            "classification": "internal"},
                        {"id": "subject", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "internal"},
                        {"id": "active", "type": "boolean", "required": true,
                            "classification": "internal"},
                        {"id": "follow-up-note", "type": "string", "maximumLength": 40,
                            "classification": "internal"}
                    ]},
                "site": {"primaryDataset": "site", "route": "sites", "mutationMode": "mutable",
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "internal"},
                        {"id": "status", "type": "vocabulary-code", "vocabulary": "status",
                            "classification": "internal"},
                        {"id": "region", "type": "reference", "target": "region",
                            "required": true, "classification": "internal"},
                        {"id": "follow-up-note", "apiName": "nextStep", "type": "string",
                            "maximumLength": 40, "classification": "internal"},
                        {"id": "former-region", "type": "reference", "target": "region",
                            "relationship": {"inverseName": "formerSites"},
                            "classification": "internal"}
                    ]}
            },
            "accessProfiles": {
                "clerk": {"default": true, "principalClaim": "sub",
                    "requiredScopes": ["sites:write"],
                    "permissions": {"records": [
                        {"recordType": "site", "operations": ["create", "get", "list"],
                            "readableFields": ["name", "status", "follow-up-note"],
                            "writableFields": ["name", "status", "region", "follow-up-note"],
                            "filterableFields": ["name", "follow-up-note"],
                            "sortableFields": ["name", "follow-up-note"],
                            "rowBoundaries": [{"within": "region", "fields": ["region"],
                                "membership": "assignment"}]},
                        {"recordType": "region", "operations": ["get"],
                            "readableFields": ["name"], "rowBoundaries": "unrestricted"}
                    ]}},
                "auditor": {"principalClaim": "sub", "requiredScopes": ["sites:read"],
                    "permissions": {"records": [
                        {"recordType": "site", "operations": ["get"], "readableFields": ["name"],
                            "rowBoundaries": "unrestricted"}
                    ]}}
            }
        })
    }

    fn compile(project: &Value) -> CompiledRegistry {
        let project = parse_project_json(&serde_json::to_vec(project).expect("serializes"))
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()));
        let assets = [("site.sql", SITE_SQL), ("region.sql", REGION_SQL)]
            .into_iter()
            .filter(|(path, _)| {
                project
                    .entities
                    .iter()
                    .flat_map(|entity| &entity.derived)
                    .any(|derived| derived.sql == *path)
            })
            .map(|(path, sql)| ModuleAssetSource {
                module: None,
                path: path.to_owned(),
                bytes: sql.as_bytes().to_vec(),
            })
            .collect::<Vec<_>>();
        compile_project_with_assets(&project, &[], &assets, CompileProfile::Authoring)
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()))
    }

    fn stored<'a>(entity: &'a CompiledEntity, field: &str) -> &'a CompiledStoredField {
        entity
            .stored_fields
            .iter()
            .find(|stored| stored.logical.id == field)
            .expect("the stored field")
    }

    fn read_by_own_type(registry: &CompiledRegistry, record_type: &str, field: &str) -> bool {
        let entity = &registry.entities()[record_type];
        record_type_reads_field(registry.entities(), entity, stored(entity, field))
    }

    fn read_by_another_type(registry: &CompiledRegistry, record_type: &str, field: &str) -> bool {
        let entity = &registry.entities()[record_type];
        other_record_type_reads_field(registry.entities(), entity, stored(entity, field))
    }

    #[test]
    fn a_field_only_profiles_list_is_unread() {
        let registry = compile(&project());
        assert!(!read_by_own_type(&registry, "site", FIELD));
        assert!(!read_by_another_type(&registry, "site", FIELD));
        // The boundary of the clerk reads this one.
        assert!(read_by_own_type(&registry, "site", "region"));
    }

    #[test]
    fn an_index_is_no_reader() {
        let mut project = project();
        project["recordTypes"]["site"]["indexes"] =
            json!([{"id": "by-note", "fields": ["follow-up-note"]}]);
        assert!(!read_by_own_type(&compile(&project), "site", FIELD));
    }

    #[test]
    fn an_optional_reference_with_an_inverse_name_is_unread() {
        let registry = compile(&project());
        for (record_type, field) in [("region", "former-parent"), ("site", "former-region")] {
            assert!(!read_by_own_type(&registry, record_type, field), "{field}");
            assert!(
                !read_by_another_type(&registry, record_type, field),
                "{field}"
            );
        }
    }

    #[test]
    fn a_reader_is_found_by_each_name_of_the_field() {
        let registry = compile(&project());
        let entity = &registry.entities()["site"];
        let field = stored(entity, FIELD);
        let names = names(field);
        for (position, name) in names.iter().enumerate() {
            assert!(!names[..position].contains(name), "{names:?} repeat a name");
            let mut read = entity.clone();
            read.external_link_fields.insert((*name).to_owned());
            assert!(
                record_type_reads_field(registry.entities(), &read, field),
                "{name}"
            );
        }
    }

    #[test]
    fn each_rule_of_the_type_that_names_the_field_reads_it() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 7] = [
            ("unique rule", |project| {
                project["recordTypes"]["site"]["constraints"] =
                    json!([{"type": "unique", "fields": ["follow-up-note"]}]);
            }),
            ("compare rule", |project| {
                let site = &mut project["recordTypes"]["site"];
                site["fields"][3] = json!({"id": "follow-up-note", "type": "int64",
                    "classification": "internal"});
                let ceiling = json!({"id": "ceiling", "type": "int64",
                    "classification": "internal"});
                site["fields"].as_array_mut().expect("fields").push(ceiling);
                site["constraints"] = json!([{"id": "below-ceiling", "type": "compare",
                    "left": "follow-up-note", "operator": "less-than", "right": "ceiling"}]);
            }),
            ("row boundary", |project| {
                project["accessProfiles"]["auditor"]["permissions"]["records"][0]
                    ["rowBoundaries"] = json!([{"field": "follow-up-note", "claim": "note",
                    "operator": "equals"}]);
            }),
            ("disclosure condition", |project| {
                project["recordTypes"]["site"]["disclosureConditions"] = json!({"closed": {
                    "when": {"field": "status", "equals": "closed"},
                    "withhold": "fields", "fields": ["follow-up-note"],
                    "exemptProfiles": ["clerk"]}});
            }),
            ("lookup", |project| {
                project["recordTypes"]["site"]["lookups"] =
                    json!([{"id": "by-note", "fields": ["follow-up-note"]}]);
            }),
            ("hook", |project| {
                project["recordTypes"]["site"]["hooks"] = json!([{"id": "created",
                    "phase": "after", "trigger": "created", "projection": ["follow-up-note"],
                    "handler": {"type": "url", "destinationId": "partner"}}]);
            }),
            ("derived SQL", |project| {
                project["recordTypes"]["site"]["derived"] = json!([{"id": "notes",
                    "sql": "site.sql", "key": "id", "fields": [{"id": "noted",
                        "type": "boolean", "classification": "internal"}]}]);
            }),
        ];
        for (name, change) in changes {
            let mut changed = project();
            change(&mut changed);
            assert!(
                read_by_own_type(&compile(&changed), "site", FIELD),
                "{name}"
            );
        }
    }

    #[test]
    fn a_hierarchy_and_a_membership_read_their_fields() {
        let registry = compile(&project());
        assert!(read_by_own_type(&registry, "region", "parent"));
        for field in ["region", "subject", "active"] {
            assert!(
                read_by_own_type(&registry, "assignment", field),
                "membership {field}"
            );
        }
        assert!(!read_by_own_type(&registry, "assignment", FIELD));
    }

    /// A clerk reaches a site through an assignment and the tree of regions,
    /// so the boundary of the site reads fields of both.
    #[test]
    fn a_membership_boundary_of_another_type_reads_its_fields() {
        let registry = compile(&project());
        for field in ["region", "subject", "active"] {
            assert!(
                read_by_another_type(&registry, "assignment", field),
                "{field}"
            );
        }
        assert!(read_by_another_type(&registry, "region", "parent"));
        // The site has a field of the same name, which is not this one.
        assert!(!read_by_another_type(&registry, "assignment", FIELD));
        assert!(!read_by_another_type(&registry, "region", FIELD));
    }

    #[test]
    fn a_read_path_of_another_type_reads_the_references_it_follows() {
        let project = parse_project_yaml(include_bytes!("../tests/fixtures/consent-access.yaml"))
            .expect("the fixture parses");
        let registry = compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring)
            .expect("the fixture compiles");
        for field in ["person", "household"] {
            assert!(
                read_by_another_type(&registry, "household-member", field),
                "{field}"
            );
        }
        assert!(!read_by_another_type(&registry, "enrolment", "programme"));
    }

    #[test]
    fn derived_sql_of_another_type_reads_the_columns_it_names() {
        let mut project = project();
        project["recordTypes"]["region"]["derived"] = json!([{"id": "notes",
            "sql": "region.sql", "key": "id", "fields": [{"id": "noted",
                "type": "int64", "classification": "internal"}]}]);
        let registry = compile(&project);
        assert!(read_by_another_type(&registry, "site", FIELD));
        assert!(!read_by_another_type(&registry, "site", "name"));
        assert!(!read_by_own_type(&registry, "site", FIELD));
    }

    #[test]
    fn an_action_reads_what_its_approval_covers() {
        let project = parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/event-permits/registry.yaml"
        ))
        .expect("the example parses");
        let registry = compile_project_with_assets(&project, &[], &[], CompileProfile::Authoring)
            .expect("the example compiles");
        let application = &registry.entities()["application"];
        let action = |id: &str| {
            registry
                .actions()
                .actions
                .iter()
                .find(|action| action.id == id)
                .expect("the Action")
        };
        for (name, field, expected) in [
            ("issue_permit", "venue", true),
            ("issue_permit", "first-submitted-at", true),
            ("issue_permit", "replaces-revision", false),
            // It only writes them.
            ("submit_application", "venue", false),
            ("submit_application", "first-submitted-at", false),
        ] {
            assert_eq!(
                action_reads_field(action(name), "application", stored(application, field)),
                expected,
                "{name} {field}"
            );
        }
        // The permit has a type of its own.
        let band = stored(&registry.entities()["permit"], "band");
        assert!(!action_reads_field(action("issue_permit"), "permit", band));
    }

    /// Evidence gets the number of the farmer, and the correction writes the
    /// name.
    #[test]
    fn an_action_reads_what_it_hands_to_evidence() {
        let project = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "evidence-value-test", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://evidence-value.example.test"},
            "datasets": {"main": {}},
            "evidenceProviders": {"farmer-registry": {
                "contracts": "evidence/farmer-contracts.json",
                "subjectResolution": "trusted-provider-exact-selector"}},
            "recordTypes": {"farmer": {"primaryDataset": "main", "route": "farmers",
                "mutationMode": "mutable", "mutationPolicy": {"patch": "proposal-required"},
                "fields": [
                    {"id": "name", "type": "string", "required": true, "maximumLength": 64,
                        "classification": "internal"},
                    {"id": "farmer-number", "apiName": "farmerNumber", "type": "string",
                        "required": true, "minimumLength": 3, "maximumLength": 77,
                        "classification": "restricted"}
                ]}},
            "actions": {"correct-name": {
                "execution": {"mode": "proposal", "proposal": {"review": {"type": "none"},
                    "application": {"mode": "manual"}, "retention": {"mode": "operator-erase"}}},
                "inputs": [
                    {"id": "farmer", "type": "reference", "target": "farmer", "required": true,
                        "classification": "internal"},
                    {"id": "value", "type": "string", "required": true, "maximumLength": 64,
                        "classification": "internal"}
                ],
                "commitGuards": {"evidence": [{"id": "farmer-status",
                    "provider": "farmer-registry",
                    "requirement": "urn:example:farmer:status-v1",
                    "subjects": {"farmer": {"profile": "farmer-number-v1", "selectors": {
                        "farmer-number": {"type": "target-field", "input": "farmer",
                            "field": "farmer-number"}}}},
                    "when": {"output": "active", "equals": true},
                    "maximumObservationAgeSeconds": 60}]},
                "plan": {"type": "fixed", "effects": [{"id": "name",
                    "target": {"fromInput": "farmer"}, "operation": "patch",
                    "set": {"name": {"fromInput": "value"}}}]}
            }},
            "accessProfiles": {"clerk": {"default": true, "principalClaim": "sub",
                "requiredScopes": ["farmers:correct"], "permissions": {
                    "records": [{"recordType": "farmer", "operations": ["get"],
                        "readableFields": ["name"], "rowBoundaries": "unrestricted"}],
                    "actions": [{"action": "correct-name", "operations": ["start"],
                        "targets": [{"recordType": "farmer", "rowBoundaries": "unrestricted"}]}],
                    "proposals": [{"action": "correct-name", "party": "owner",
                        "operations": ["get", "list", "edit", "submit", "cancel", "apply"],
                        "readableInputs": ["farmer", "value"],
                        "targets": [{"recordType": "farmer", "rowBoundaries": "unrestricted"}]}]
                }}}
        });
        let project = parse_project_json(&serde_json::to_vec(&project).expect("serializes"))
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()));
        let contracts = ModuleAssetSource {
            module: None,
            path: "evidence/farmer-contracts.json".to_owned(),
            bytes: include_bytes!(
                "../../../products/breg/acceptance/farmer-landholding-evidence/evidence/farmer-contracts.json"
            )
            .to_vec(),
        };
        let registry =
            compile_project_with_assets(&project, &[], &[contracts], CompileProfile::Authoring)
                .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()));
        let farmer = &registry.entities()["farmer"];
        let action = &registry.actions().actions[0];
        assert!(action_reads_field(
            action,
            "farmer",
            stored(farmer, "farmer-number")
        ));
        assert!(!action_reads_field(
            action,
            "farmer",
            stored(farmer, "name")
        ));
    }
}
