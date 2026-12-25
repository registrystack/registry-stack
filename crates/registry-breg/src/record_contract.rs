// SPDX-License-Identifier: Apache-2.0

//! The identity of what one access profile's write means.
//!
//! Work that spans an activation, such as an exact retry or an import run,
//! binds this reference instead of the package. It continues while the
//! contract it was admitted under is unchanged and stops when it changed.
//!
//! A Record contract covers the whole compiled Record type, the hook deliveries
//! its writes and its timers capture, and the one access profile the work runs
//! under. A new member of the compiled model is covered until it is cleared
//! here. What is cleared decides neither a write nor its answer: labels,
//! grouping and event record descriptors, the module that declared a member,
//! database indexes, the schedule on which a captured delivery is sent, and the
//! grants of other profiles.

use std::collections::BTreeSet;

use registry_platform_canonical_json::canonicalize_json;
use serde_json::json;

use crate::model::{
    CompiledAction, CompiledEntity, CompiledEventDelivery, CompiledEventDeliveryInventory,
    CompiledEventOwner, CompiledHookRetryProfile, CompiledRegistry, CompiledStatisticalDataset,
};

const RECORD_CONTRACT_DOMAIN: &str = "breg-record-contract-v1";
const ACTION_CONTRACT_DOMAIN: &str = "breg-action-contract-v1";
const DATASET_CONTRACT_DOMAIN: &str = "breg-dataset-contract-v1";

/// The contract reference of `entity_id` under `profile_id`, or `None` when
/// the registry no longer declares the Record type or the profile holds no
/// grant on it.
pub(crate) fn registry_record_contract(
    registry: &CompiledRegistry,
    entity_id: &str,
    profile_id: &str,
) -> Option<String> {
    let entity = registry.entities().get(entity_id)?;
    entity.access_profiles.contains_key(profile_id).then(|| {
        let deliveries = contract_deliveries(registry.event_deliveries(), entity);
        record_contract(entity, &deliveries, profile_id)
    })
}

/// The compiled hook deliveries the contract of `entity` covers: those of the
/// Record type itself, and those the Actions of its timers may capture on
/// other Record types.
pub(crate) fn contract_deliveries(
    inventory: &CompiledEventDeliveryInventory,
    entity: &CompiledEntity,
) -> Vec<CompiledEventDelivery> {
    let timed = entity
        .timers
        .values()
        .flat_map(|timer| &timer.event_deliveries)
        .collect::<BTreeSet<_>>();
    inventory
        .deliveries
        .iter()
        .filter(|delivery| {
            record_type_of(delivery) == Some(entity.id.as_str()) || timed.contains(&delivery.id)
        })
        .cloned()
        .collect()
}

/// The contract reference of `entity` under `profile_id`. `deliveries` are
/// the ones [`contract_deliveries`] names.
pub(crate) fn record_contract(
    entity: &CompiledEntity,
    deliveries: &[CompiledEventDelivery],
    profile_id: &str,
) -> String {
    let mut entity = entity.clone();
    entity.source_module = None;
    entity.module_origins = Default::default();
    entity.display = Default::default();
    entity.grouping = None;
    entity.event_record = None;
    entity.indexes.clear();
    for field in entity.fields.values_mut() {
        field.display = Default::default();
    }
    for field in entity.derived_fields.values_mut() {
        field.display = Default::default();
    }
    for relation in entity.derived_relations.values_mut() {
        // The digest beside them covers the bytes.
        relation.sql_bytes.clear();
    }
    for timer in entity.timers.values_mut() {
        timer.source_module = None;
        // The revision covers whole compiled deliveries, also constants of
        // their schedule. All else it covers stays in the reference: the anchor,
        // deadline, rearm field, condition, input, Action with its revision
        // and grant are the timer's own members, and the deliveries it names
        // are among `hookDeliveries`.
        timer.definition_revision.clear();
    }
    for hook in entity.hooks.values_mut() {
        hook.label = None;
        hook.description = None;
    }
    entity
        .access_profiles
        .retain(|candidate, _| candidate == profile_id);
    if let Some(profile) = entity.access_profiles.get_mut(profile_id) {
        profile.display = Default::default();
    }
    entity
        .membership_boundaries
        .retain(|candidate, _| candidate == profile_id);
    entity
        .consent_requirements
        .retain(|candidate, _| candidate == profile_id);
    reference(
        RECORD_CONTRACT_DOMAIN,
        &json!({
            "recordType": entity,
            "hookDeliveries": deliveries.iter().map(contract_delivery).collect::<Vec<_>>(),
            "accessProfile": profile_id,
        }),
    )
}

/// The contract reference of an immediate Action under `profile_id`: the
/// Action revision, which covers its plan, its guards and the fields it
/// writes, the caller's own permission, and the hook deliveries its writes
/// capture. A built-in executor holds no permission.
pub(crate) fn action_contract(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    profile_id: &str,
) -> String {
    action_contract_at(registry, action, &action.definition_revision, profile_id)
}

/// The contract reference `action` had under the revision `action_revision` it
/// continues from. The permission and the hook deliveries are those of today.
pub(crate) fn action_contract_at(
    registry: &CompiledRegistry,
    action: &CompiledAction,
    action_revision: &str,
    profile_id: &str,
) -> String {
    let written = action
        .target_uses
        .iter()
        .map(|target| target.entity_id.as_str())
        .collect::<BTreeSet<_>>();
    let deliveries = registry
        .event_deliveries()
        .deliveries
        .iter()
        .filter(|delivery| {
            record_type_of(delivery).is_some_and(|record_type| written.contains(record_type))
        })
        .map(contract_delivery)
        .collect::<Vec<_>>();
    reference(
        ACTION_CONTRACT_DOMAIN,
        &json!({
            "actionRevision": action_revision,
            "permission": action
                .permissions
                .iter()
                .find(|permission| permission.profile_id == profile_id),
            "hookDeliveries": deliveries,
        }),
    )
}

/// The contract reference of a statistical release operation under
/// `profile_id`. The definition digest covers what a release computes. The
/// first period and the dominance limit of sums are outside that digest and
/// still decide whether a release is accepted, so they are named beside it.
/// The dataset's release hooks are left out, because a hook changes who is
/// told and never what a release means. Member codes are left out, because
/// another code keeps the release series.
pub(crate) fn dataset_contract(dataset: &CompiledStatisticalDataset, profile_id: &str) -> String {
    let permission = dataset.access_profiles.get(profile_id).map(|profile| {
        let mut profile = profile.clone();
        profile.display = Default::default();
        profile
    });
    reference(
        DATASET_CONTRACT_DOMAIN,
        &json!({
            "definitionDigest": dataset.definition_digest,
            "period": dataset.period,
            "sumDisclosure": dataset.sum_disclosure,
            "permission": permission,
        }),
    )
}

fn record_type_of(delivery: &CompiledEventDelivery) -> Option<&str> {
    match &delivery.owner {
        CompiledEventOwner::RecordType { record_type, .. } => Some(record_type),
        CompiledEventOwner::ProposalAction { .. }
        | CompiledEventOwner::StatisticalDataset { .. } => None,
    }
}

/// What a delivery means for the write that captures it: when it is captured,
/// what it carries and to whom. Left out are the module that declared the
/// program, and the compiler's constants for how often a captured delivery is
/// sent and what becomes of one that never arrives. The payload bound stays,
/// because a write whose event exceeds it is refused.
fn contract_delivery(delivery: &CompiledEventDelivery) -> CompiledEventDelivery {
    let mut delivery = delivery.clone();
    delivery.retry_profile = CompiledHookRetryProfile::RegistryV1;
    delivery.attempt_timeout_ms = 0;
    delivery.initial_backoff_ms = 0;
    delivery.maximum_backoff_ms = 0;
    delivery.exponential_backoff_multiplier = 0;
    delivery.maximum_attempts = 0;
    delivery.retry_delays_ms.clear();
    delivery.dead_letter = crate::contract::HookDeadLetterMode::Required;
    delivery.operator_replay = false;
    if let Some(handler) = &mut delivery.handler {
        handler.source_module = None;
    }
    delivery
}

fn reference(domain: &str, contract: &serde_json::Value) -> String {
    let canonical = canonicalize_json(contract).expect("compiled contract canonicalizes");
    let canonical = std::str::from_utf8(&canonical).expect("canonical JSON is UTF-8");
    crate::idempotency::sha256_reference(domain, &[canonical])
}

#[cfg(test)]
mod tests {
    use serde_json::{json, Value};

    use super::*;
    use crate::compiler::{compile_project, CompileProfile};
    use crate::contract::parse_project_json;

    fn project() -> Value {
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "contract-test", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://contract.example.test"},
            "datasets": {"main": {}},
            "vocabularies": {"status": {"values": ["open", "closed"]}},
            "recordTypes": {
                "region": {"primaryDataset": "main", "route": "regions", "mutationMode": "mutable",
                    "fields": [{"id": "name", "type": "string", "maximumLength": 40,
                        "required": true, "classification": "public"}]},
                "district": {"primaryDataset": "main", "route": "districts",
                    "mutationMode": "mutable",
                    "fields": [{"id": "name", "type": "string", "maximumLength": 40,
                        "required": true, "classification": "public"}]},
                "site": {"primaryDataset": "main", "route": "sites", "mutationMode": "mutable",
                    "fields": [
                        {"id": "name", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "internal"},
                        {"id": "area", "type": "string", "maximumLength": 40, "required": true,
                            "classification": "internal"},
                        {"id": "status", "type": "vocabulary-code", "vocabulary": "status",
                            "classification": "internal"},
                        {"id": "region", "type": "reference", "target": "region",
                            "classification": "internal"},
                        {"id": "note", "type": "string", "maximumLength": 40,
                            "classification": "internal"}
                    ],
                    "hooks": [{"id": "created", "phase": "after", "trigger": "created",
                        "projection": ["name"],
                        "handler": {"type": "url", "destinationId": "partner"}}]}
            },
            "accessProfiles": {
                "clerk": {"default": true, "principalClaim": "sub",
                    "requiredScopes": ["sites:write"],
                    "permissions": {"records": [
                        {"recordType": "site", "operations": ["create", "get"],
                            "readableFields": ["name", "status", "note"],
                            "writableFields": ["name", "area", "status", "region", "note"],
                            "rowBoundaries": [{"field": "area", "claim": "area",
                                "operator": "equals"}]},
                        {"recordType": "region", "operations": ["get"],
                            "readableFields": ["name"], "rowBoundaries": "unrestricted"},
                        {"recordType": "district", "operations": ["get"],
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

    fn contract(project: &Value) -> String {
        let project = parse_project_json(&serde_json::to_vec(project).expect("project serializes"))
            .expect("project parses");
        let registry =
            compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
        registry_record_contract(&registry, "site", "clerk").expect("the clerk writes sites")
    }

    #[test]
    fn a_rule_of_the_write_or_its_answer_changes_the_contract() {
        type Change = fn(&mut Value);
        let site = "/recordTypes/site";
        let changes: [(&str, Change); 13] = [
            ("field type bound", |site| {
                site["fields"][0]["maximumLength"] = json!(41);
            }),
            ("field pattern", |site| {
                site["fields"][0]["pattern"] = json!("^[A-Z].*$");
            }),
            ("requiredness", |site| {
                site["fields"][4]["required"] = json!(true);
            }),
            ("conditional requirement", |site| {
                site["fields"][4]["requiredWhen"] = json!({"field": "status", "equals": "closed"});
            }),
            ("classification", |site| {
                site["fields"][1]["classification"] = json!("restricted");
            }),
            ("reference target", |site| {
                site["fields"][3]["target"] = json!("district");
            }),
            ("mutation mode", |site| {
                site["mutationMode"] = json!("create-only");
            }),
            ("unique constraint", |site| {
                site["constraints"] = json!([{"type": "unique", "fields": ["name"]}]);
            }),
            ("generated value", |site| {
                let generated = json!({"id": "code", "type": "string", "maximumLength": 40,
                    "classification": "internal",
                    "generate": {"type": "sequence", "minimumDigits": 4}});
                site["fields"].as_array_mut().unwrap().push(generated);
            }),
            ("new field", |site| {
                let added = json!({"id": "extra", "type": "string", "maximumLength": 40,
                    "classification": "internal"});
                site["fields"].as_array_mut().unwrap().push(added);
            }),
            ("disclosure condition", |site| {
                site["disclosureConditions"] = json!({"closed": {
                    "when": {"field": "status", "equals": "closed"},
                    "withhold": "fields", "fields": ["note"],
                    "exemptProfiles": ["auditor"]}});
            }),
            ("hook projection", |site| {
                site["hooks"][0]["projection"] = json!(["name", "note"]);
            }),
            ("hook destination", |site| {
                site["hooks"][0]["handler"]["destinationId"] = json!("another-partner");
            }),
        ];
        let base = contract(&project());
        for (name, change) in changes {
            let mut changed = project();
            change(changed.pointer_mut(site).expect("site declaration"));
            assert_ne!(contract(&changed), base, "{name}");
        }
        // Only a restricted field may be encrypted, so the classification is
        // the same on both sides.
        let mut restricted = project();
        restricted["recordTypes"]["site"]["fields"][4]["classification"] = json!("restricted");
        let mut encrypted = restricted.clone();
        encrypted["recordTypes"]["site"]["fields"][4]["encrypted"] = json!(true);
        assert_ne!(contract(&encrypted), contract(&restricted), "encryption");
    }

    #[test]
    fn a_vocabulary_and_the_callers_own_grant_belong_to_the_contract() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 6] = [
            ("vocabulary values", |project| {
                project["vocabularies"]["status"]["values"] = json!(["open", "closed", "held"]);
            }),
            ("readable field", |project| {
                project["accessProfiles"]["clerk"]["permissions"]["records"][0]["readableFields"] =
                    json!(["name"]);
            }),
            ("writable field", |project| {
                project["accessProfiles"]["clerk"]["permissions"]["records"][0]["writableFields"] =
                    json!(["name", "area", "status", "region"]);
            }),
            ("row boundary", |project| {
                project["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"]
                    [0]["claim"] = json!("other-area");
            }),
            ("required scope", |project| {
                project["accessProfiles"]["clerk"]["requiredScopes"] = json!(["sites:other"]);
            }),
            ("operations", |project| {
                project["accessProfiles"]["clerk"]["permissions"]["records"][0]["operations"] =
                    json!(["create", "get", "patch"]);
            }),
        ];
        let base = contract(&project());
        for (name, change) in changes {
            let mut changed = project();
            change(&mut changed);
            assert_ne!(contract(&changed), base, "{name}");
        }
    }

    #[test]
    fn what_decides_no_write_leaves_the_contract_unchanged() {
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 6] = [
            ("project version", |project| {
                project["project"]["version"] = json!("2");
            }),
            ("labels", |project| {
                project["recordTypes"]["site"]["label"] = json!("Site");
                project["recordTypes"]["site"]["fields"][0]["label"] = json!("Site name");
                project["recordTypes"]["site"]["hooks"][0]["label"] = json!("Tell the partner");
                project["accessProfiles"]["clerk"]["label"] = json!("Clerk");
            }),
            ("index", |project| {
                project["recordTypes"]["site"]["indexes"] =
                    json!([{"id": "by-name", "fields": ["name"]}]);
            }),
            ("another profile's grant", |project| {
                project["accessProfiles"]["auditor"]["permissions"]["records"][0]
                    ["readableFields"] = json!(["name", "area"]);
            }),
            ("another Record type", |project| {
                project["recordTypes"]["district"]["fields"][0]["maximumLength"] = json!(80);
            }),
            ("another Record type's hook", |project| {
                project["recordTypes"]["district"]["hooks"] = json!([{"id": "district-created",
                    "phase": "after", "trigger": "created", "projection": ["name"],
                    "handler": {"type": "url", "destinationId": "partner"}}]);
            }),
        ];
        let base = contract(&project());
        for (name, change) in changes {
            let mut changed = project();
            change(&mut changed);
            assert_eq!(contract(&changed), base, "{name}");
        }
    }

    /// The definition digest names what a release computes. The first period
    /// and the dominance limit are outside it and still decide whether a
    /// release is accepted.
    #[test]
    fn a_rule_of_a_publication_outside_its_definition_changes_the_dataset_contract() {
        type Change = fn(&mut Value);
        let source = json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "dataset-contract-test", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://contract.example.test", "timezone": "UTC"},
            "datasets": {"main": {}},
            "recordTypes": {"visit": {"primaryDataset": "main", "route": "visits",
                "mutationMode": "mutable", "fields": [
                    {"id": "active", "type": "boolean", "required": true,
                        "classification": "internal"},
                    {"id": "visited-on", "type": "date", "required": true,
                        "classification": "internal"}]}},
            "accessProfiles": {
                "publisher": {"principalClaim": "sub", "requiredScopes": "unrestricted",
                    "permissions": {
                        "records": [{"recordType": "visit", "operations": ["list"],
                            "allowCount": true, "rowBoundaries": "unrestricted",
                            "readableFields": ["active", "visited-on"],
                            "filterableFields": ["active", "visited-on"]}],
                        "datasets": [{"dataset": "visit-counts",
                            "operations": ["publish", "read-releases"]}]}},
                "reader": {"principalClaim": "sub", "requiredScopes": "unrestricted",
                    "permissions": {"datasets": [{"dataset": "visit-counts",
                        "operations": ["read-releases"]}]}}
            },
            "statisticalDatasets": {"visit-counts": {"recordType": "visit",
                "population": {"field": "active", "isNull": false},
                "period": {"type": "flow", "field": "visited-on", "granularity": "month",
                    "firstPeriod": "2025-01"},
                "dimensions": ["active"],
                "disclosure": {"type": "minimum-count-and-rounding", "minimumCount": 5,
                    "roundingBase": 5, "contributor": {"type": "each-record"}}}}
        });
        let dataset = |change: Change| {
            let mut source = source.clone();
            change(&mut source);
            let project =
                parse_project_json(&serde_json::to_vec(&source).expect("project serializes"))
                    .expect("project parses");
            compile_project(&project, &[], CompileProfile::Authoring)
                .expect("project compiles")
                .statistical_datasets()["visit-counts"]
                .clone()
        };
        let base = dataset(|_| {});
        let contract = dataset_contract(&base, "publisher");

        let moved = dataset(|project| {
            project["statisticalDatasets"]["visit-counts"]["period"]["firstPeriod"] =
                json!("2025-06");
        });
        assert_eq!(moved.definition_digest, base.definition_digest);
        assert_ne!(dataset_contract(&moved, "publisher"), contract);

        let sums = |dominance_percent| {
            let mut dataset = base.clone();
            dataset.sum_disclosure = Some(crate::statistics::SumDisclosure {
                dominance_percent,
                integer_sums: Default::default(),
            });
            dataset_contract(&dataset, "publisher")
        };
        assert_ne!(sums(70), sums(80));

        let unchanged: [(&str, Change); 2] = [
            ("labels", |project| {
                project["statisticalDatasets"]["visit-counts"]["label"] = json!("Visits");
                project["accessProfiles"]["publisher"]["label"] = json!("Publisher");
            }),
            ("another profile's grant", |project| {
                project["accessProfiles"]["reader"]["requiredScopes"] = json!(["visits:read"]);
            }),
        ];
        for (name, change) in unchanged {
            assert_eq!(
                dataset_contract(&dataset(change), "publisher"),
                contract,
                "{name}"
            );
        }
    }

    /// A `rhai` hook runs inside the registry, so another reviewed program
    /// changes what a write leads to.
    #[test]
    fn another_local_hook_program_changes_the_contract() {
        let project =
            parse_project_json(&serde_json::to_vec(&project()).expect("project serializes"))
                .expect("project parses");
        let registry =
            compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
        let contract = |digest: &str, module: Option<&str>| {
            let mut delivery = registry.event_deliveries().deliveries[0].clone();
            delivery.destination_id = None;
            delivery.handler = Some(crate::model::CompiledHookHandler {
                kind: crate::model::CompiledHookHandlerKind::Rhai,
                abi: "hook-v1".to_owned(),
                source_module: module.map(str::to_owned),
                source_path: "hooks/created.rhai".to_owned(),
                digest: digest.to_owned(),
                bytes: Vec::new(),
            });
            record_contract(&registry.entities()["site"], &[delivery], "clerk")
        };
        assert_ne!(
            contract("sha256:first", None),
            contract("sha256:second", None)
        );
        assert_eq!(
            contract("sha256:first", None),
            contract("sha256:first", Some("core"))
        );
    }

    /// The compiled members of a delivery that say when a captured event is
    /// sent, not what a write captures.
    fn reschedule(delivery: &mut Value) {
        for (member, value) in [
            ("attemptTimeoutMs", json!(9_000)),
            ("initialBackoffMs", json!(3_000)),
            ("maximumBackoffMs", json!(60_000)),
            ("exponentialBackoffMultiplier", json!(3)),
            ("maximumAttempts", json!(9)),
            ("retryDelaysMs", json!([3_000, 9_000])),
            ("operatorReplay", json!(false)),
        ] {
            let previous = delivery[member].take();
            assert!(!previous.is_null() && previous != value, "{member}");
            delivery[member] = value;
        }
    }

    /// Applies `change` to the serialized model and reads it back.
    fn changed_model(
        registry: &CompiledRegistry,
        change: impl FnOnce(&mut Value),
    ) -> CompiledRegistry {
        let mut model = serde_json::to_value(registry).expect("the compiled model serializes");
        change(&mut model);
        serde_json::from_value(model).expect("the changed model is read")
    }

    const DELIVERY: &str = "/eventDeliveryInventory/deliveries/0";

    #[test]
    fn the_schedule_of_a_hook_delivery_leaves_the_record_and_action_contract_unchanged() {
        let mut project = project();
        project["actions"] = json!({"register-site": {
            "execution": {"mode": "immediate"},
            "inputs": [{"id": "name", "type": "string", "maximumLength": 40, "required": true,
                "classification": "internal"}],
            "plan": {"type": "fixed", "effects": [{"id": "site", "target": {"recordType": "site"},
                "operation": "create",
                "set": {"name": {"fromInput": "name"}, "area": {"value": "north"}}}]}
        }});
        project["accessProfiles"]["clerk"]["permissions"]["actions"] = json!([{
            "action": "register-site", "operations": ["invoke"], "results": ["site"],
            "targets": [{"recordType": "site", "rowBoundaries": "unrestricted"}]}]);
        let project = parse_project_json(&serde_json::to_vec(&project).expect("serializes"))
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()));
        let registry = compile_project(&project, &[], CompileProfile::Authoring)
            .unwrap_or_else(|failure| panic!("{:#?}", failure.diagnostics()));
        let contracts = |registry: &CompiledRegistry| {
            (
                registry_record_contract(registry, "site", "clerk").expect("the clerk writes"),
                action_contract(registry, &registry.actions().actions[0], "clerk"),
            )
        };
        let base = contracts(&registry);
        let rescheduled = changed_model(&registry, |model| {
            reschedule(model.pointer_mut(DELIVERY).expect("the site hook"));
        });
        assert_eq!(contracts(&rescheduled), base);

        type Change = fn(&mut Value);
        let changes: [(&str, Change); 4] = [
            ("destination", |delivery| {
                delivery["destinationId"] = json!("another-partner");
            }),
            ("condition", |delivery| {
                delivery["when"] = json!({"changed": ["name"]});
            }),
            ("projection", |delivery| {
                delivery["projectionFields"] = json!(["name", "note"]);
            }),
            ("payload bound", |delivery| {
                delivery["maximumPayloadBytes"] = json!(64);
            }),
        ];
        for (name, change) in changes {
            let changed = contracts(&changed_model(&registry, |model| {
                change(model.pointer_mut(DELIVERY).expect("the site hook"));
            }));
            assert_ne!(changed.0, base.0, "{name}");
            assert_ne!(changed.1, base.1, "{name}");
        }
    }

    /// A timer's revision covers the deliveries its Action captures as
    /// compiled, so the schedule would reach the contract through it.
    #[test]
    fn the_schedule_does_not_reach_the_contract_through_a_timer() {
        let project = crate::contract::parse_project_yaml(include_bytes!(
            "../../../products/breg/examples/future-activation/registry.yaml"
        ))
        .expect("the example parses");
        let registry = compile_project(&project, &[], CompileProfile::Authoring)
            .expect("the example compiles");
        const TIMER: &str = "/entities/service/timers/activate";
        let contract = |registry: &CompiledRegistry| {
            registry_record_contract(registry, "service", "service-editor")
                .expect("the editor writes services")
        };
        let another_revision = |timer: &mut Value| {
            timer["definitionRevision"] = json!(format!("sha256:{}", "0".repeat(64)));
        };
        let base = contract(&registry);
        let rescheduled = changed_model(&registry, |model| {
            reschedule(model.pointer_mut(DELIVERY).expect("the service hook"));
            another_revision(model.pointer_mut(TIMER).expect("the timer"));
        });
        assert_eq!(contract(&rescheduled), base);

        type Change = fn(&mut Value);
        let changes: [(&str, Change); 8] = [
            ("anchor", |timer| {
                timer["at"] = json!("activation-not-after")
            }),
            ("deadline", |timer| {
                timer["notAfter"] = json!("activates-at")
            }),
            ("rearm field", |timer| {
                timer["rearmOn"] = json!("activates-at")
            }),
            ("condition", |timer| {
                timer.as_object_mut().expect("a timer").remove("when");
            }),
            ("input", |timer| {
                timer["input"]
                    .as_object_mut()
                    .expect("inputs")
                    .remove("intended-at");
            }),
            ("Action", |timer| timer["invoke"] = json!("another-action")),
            ("Action revision", |timer| {
                timer["actionRevision"] = json!("sha256:other")
            }),
            ("grant", |timer| timer["systemGrant"]["targets"] = json!([])),
        ];
        for (name, change) in changes {
            let changed = changed_model(&registry, |model| {
                change(model.pointer_mut(TIMER).expect("the timer"));
            });
            assert_ne!(contract(&changed), base, "{name}");
        }

        // The timer's Action may write another Record type, whose hook is not
        // among the deliveries of this one.
        let elsewhere = |change: fn(&mut Value)| {
            contract(&changed_model(&registry, |model| {
                let delivery = model.pointer_mut(DELIVERY).expect("the service hook");
                delivery["owner"]["recordType"] = json!("ledger");
                change(delivery);
                another_revision(model.pointer_mut(TIMER).expect("the timer"));
            }))
        };
        let base = elsewhere(|_| {});
        assert_eq!(elsewhere(reschedule), base);
        assert_ne!(
            elsewhere(|delivery| delivery["destinationId"] = json!("another-partner")),
            base
        );
        assert_ne!(
            elsewhere(|delivery| delivery["projectionFields"] = json!(["status"])),
            base
        );
    }

    #[test]
    fn another_tree_behind_a_boundary_changes_the_contract() {
        let mut project = project();
        let reference = |id: &str| {
            json!({"id": id, "type": "reference", "target": "region",
                "classification": "public"})
        };
        let region = &mut project["recordTypes"]["region"];
        region["hierarchy"] = json!({"parent": "parent"});
        let fields = region["fields"].as_array_mut().expect("region fields");
        fields.extend([reference("parent"), reference("former-parent")]);
        project["recordTypes"]["assignment"] = json!({
            "primaryDataset": "main", "route": "assignments", "mutationMode": "mutable",
            "membership": {"key": "region", "principal": "subject", "active": "active",
                "profiles": ["clerk"]},
            "fields": [
                {"id": "region", "type": "reference", "target": "region", "required": true,
                    "classification": "internal"},
                {"id": "subject", "type": "string", "maximumLength": 40, "required": true,
                    "classification": "internal"},
                {"id": "active", "type": "boolean", "required": true,
                    "classification": "internal"}
            ]
        });
        project["recordTypes"]["site"]["fields"][3]["required"] = json!(true);
        project["accessProfiles"]["clerk"]["permissions"]["records"][0]["rowBoundaries"] =
            json!([{"within": "region", "fields": ["region"], "membership": "assignment"}]);
        let before = contract(&project);
        project["recordTypes"]["region"]["hierarchy"]["parent"] = json!("former-parent");
        assert_ne!(contract(&project), before);
    }

    #[test]
    fn a_profile_without_a_grant_has_no_contract() {
        let project =
            parse_project_json(&serde_json::to_vec(&project()).expect("project serializes"))
                .expect("project parses");
        let registry =
            compile_project(&project, &[], CompileProfile::Authoring).expect("project compiles");
        assert!(registry_record_contract(&registry, "region", "auditor").is_none());
        assert!(registry_record_contract(&registry, "absent", "clerk").is_none());
    }
}
