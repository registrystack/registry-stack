// SPDX-License-Identifier: Apache-2.0
//! Native authority and synthetic journeys for the issued-permission seed.

use std::collections::BTreeSet;

use registry_breg::logical_names::default_api_name;
use serde_json::{json, Map, Value};

use super::super::resolve::{FieldKind, Plan, PlannedEntity, JURISDICTION};
use super::{example_value, field_source, fixture_id, Yaml, READER_PROFILE};

pub(super) const RECORDER_PROFILE: &str = "recorder";
const BOUNDARY: &str = "same-jurisdiction";
const JOURNEY: &str = "issued-permissions";
const FIXTURE_CODE: &str = "issued-code";

#[derive(Clone, Copy)]
struct Profile {
    name: &'static str,
    verb: &'static str,
    purpose: &'static str,
}

impl Profile {
    fn scope(self, plan: &Plan) -> String {
        format!("registry:{}:{}", plan.registry_id, self.verb)
    }

    fn write(self, yaml: &mut Yaml, plan: &Plan) {
        yaml.block_key(1, self.name);
        yaml.line(2, "principalClaim: registry_principal");
        yaml.string_list(2, "requiredScopes", &[&self.scope(plan)]);
        yaml.string_list(2, "requiredPurposes", &[self.purpose]);
        yaml.line(2, "permissions:");
    }
}

const RECORDER: Profile = Profile {
    name: RECORDER_PROFILE,
    verb: "record",
    purpose: "record-issued-permission",
};
const READER: Profile = Profile {
    name: READER_PROFILE,
    verb: "read",
    purpose: "read-issued-permission",
};

#[derive(Clone, Copy)]
struct Actor {
    name: &'static str,
    profile: Profile,
    jurisdiction: &'static str,
}

impl Actor {
    fn subject(self) -> String {
        format!("synthetic-{}", self.name)
    }
}

const LOCAL_RECORDER: Actor = Actor {
    name: "recorder",
    profile: RECORDER,
    jurisdiction: "zone-a",
};
const FOREIGN_RECORDER: Actor = Actor {
    name: "foreign-recorder",
    jurisdiction: "zone-b",
    ..LOCAL_RECORDER
};
const LOCAL_READER: Actor = Actor {
    name: "reader",
    profile: READER,
    jurisdiction: LOCAL_RECORDER.jurisdiction,
};
const FOREIGN_READER: Actor = Actor {
    name: "foreign-reader",
    jurisdiction: FOREIGN_RECORDER.jurisdiction,
    ..LOCAL_READER
};

pub(super) fn development_people(yaml: &mut Yaml) {
    for actor in [
        LOCAL_RECORDER,
        FOREIGN_RECORDER,
        LOCAL_READER,
        FOREIGN_READER,
    ] {
        yaml.block_key(1, actor.name);
        yaml.entry(2, "subject", &actor.subject());
        yaml.entry(2, "client", actor.profile.name);
        yaml.string_list(2, "roles", &[actor.profile.name]);
        yaml.line(2, "claims:");
        yaml.line(3, "breg:");
        yaml.entry(4, JURISDICTION, actor.jurisdiction);
        yaml.line(2, "purposes:");
        yaml.entry(3, "breg", actor.profile.purpose);
    }
}

pub(super) fn registry_sections(yaml: &mut Yaml, plan: &Plan) {
    yaml.comment(
        0,
        "Each immediate Action records one already-issued permission or its reference data. \
         Review the authority values and recording policy before use.",
    );
    yaml.line(0, "actions:");
    for entity in &plan.entities {
        yaml.block_key(1, &action_id(entity));
        yaml.line(2, "execution:");
        yaml.line(3, "mode: immediate");
        yaml.line(2, "inputs:");
        for field in entity.all_fields() {
            field_source(yaml, 3, field);
        }
        yaml.line(2, "plan:");
        yaml.line(3, "type: fixed");
        yaml.line(3, "effects:");
        yaml.list_entry(4, "id", "record");
        yaml.line(5, "target:");
        yaml.entry(6, "recordType", &entity.id);
        yaml.line(5, "operation: create");
        yaml.line(5, "set:");
        for field in entity.all_fields() {
            yaml.block_key(6, &field.id);
            yaml.entry(7, "fromInput", &field.id);
        }
    }
    yaml.blank();

    yaml.comment(
        0,
        "The verified jurisdiction claim bounds both the Record being created and \
         every local reference used by the Action.",
    );
    yaml.line(0, "rowBoundarySets:");
    yaml.block_key(1, BOUNDARY);
    yaml.list_entry(2, "field", JURISDICTION);
    yaml.entry(3, "claim", JURISDICTION);
    yaml.line(3, "operator: equals");
    yaml.blank();

    yaml.line(0, "accessProfiles:");
    RECORDER.write(yaml, plan);
    yaml.line(3, "actions:");
    for entity in &plan.entities {
        yaml.list_entry(4, "action", &action_id(entity));
        yaml.string_list(5, "operations", &["invoke"]);
        yaml.line(5, "targets:");
        let mut targets = BTreeSet::from([entity.id.as_str()]);
        targets.extend(entity.fields.iter().filter_map(|field| match &field.kind {
            FieldKind::Reference { target } => Some(target.as_str()),
            _ => None,
        }));
        for target in targets {
            yaml.list_entry(6, "recordType", target);
            row_boundary(yaml, 7);
        }
        yaml.string_list(5, "results", &["record"]);
    }
    yaml.blank();
    READER.write(yaml, plan);
    yaml.line(3, "records:");
    for entity in &plan.entities {
        yaml.list_entry(4, "recordType", &entity.id);
        yaml.string_list(5, "operations", &["get", "list"]);
        let readable = entity
            .all_fields()
            .map(|field| field.id.as_str())
            .collect::<Vec<_>>();
        yaml.string_list(5, "readableFields", &readable);
        row_boundary(yaml, 5);
    }
}

fn row_boundary(yaml: &mut Yaml, indent: usize) {
    yaml.line(indent, "rowBoundaries:");
    yaml.entry(indent + 1, "rowBoundarySet", BOUNDARY);
}

fn action_id(entity: &PlannedEntity) -> String {
    fixture_id("record-", &entity.id)
}

fn capture(record_type: &str, jurisdiction: &str) -> String {
    fixture_id("created-", &format!("{record_type}-{jurisdiction}"))
}

fn recording_input(
    plan: &Plan,
    entity: &PlannedEntity,
    code: &str,
    jurisdiction: &str,
    created: &BTreeSet<&str>,
) -> Map<String, Value> {
    entity
        .all_fields()
        .filter_map(|field| {
            let value = match &field.kind {
                FieldKind::Reference { target } if created.contains(target.as_str()) => {
                    json!({"recordCapture": capture(target, jurisdiction)})
                }
                _ if field.id == JURISDICTION => json!(jurisdiction),
                _ => example_value(plan, field, code, created)?,
            };
            Some((default_api_name(&field.id), value))
        })
        .collect()
}

/// Render the same proof through the native fixture runner and the Stack HTTP
/// startup journey. A fresh candidate is read back under both jurisdictions
/// after attempting its unauthorized writes.
pub(super) fn journeys(plan: &Plan) -> (String, String) {
    let ordered = plan.creation_order();
    let mut created = BTreeSet::new();
    let mut proof = Proof {
        plan,
        native: Vec::new(),
        http: Vec::new(),
    };
    for entity in &ordered {
        for actor in [LOCAL_RECORDER, FOREIGN_RECORDER] {
            let id = capture(&entity.id, actor.jurisdiction);
            let input = recording_input(plan, entity, FIXTURE_CODE, actor.jurisdiction, &created);
            proof.record(entity, actor, &id, input, Ok(&id));
        }
        created.insert(entity.id.as_str());
    }

    let (observed, reference) = ordered
        .iter()
        .find_map(|entity| {
            entity.fields.iter().find_map(|field| match &field.kind {
                FieldKind::Reference { target } => Some((*entity, Some((field, target)))),
                _ => None,
            })
        })
        .unwrap_or_else(|| (ordered[0], None));
    let local_capture = capture(&observed.id, LOCAL_READER.jurisdiction);
    proof.read(
        observed,
        LOCAL_READER,
        "read-recorded",
        &local_capture,
        true,
    );
    proof.read(
        observed,
        FOREIGN_READER,
        "conceal-foreign",
        &local_capture,
        false,
    );

    let mut foreign_row = recording_input(
        plan,
        observed,
        "refused-jurisdiction",
        LOCAL_RECORDER.jurisdiction,
        &created,
    );
    foreign_row.insert(JURISDICTION.to_owned(), json!(FOREIGN_READER.jurisdiction));
    proof.record(
        observed,
        LOCAL_RECORDER,
        "refuse-foreign-jurisdiction",
        foreign_row,
        Err((403, "write.outside-boundary")),
    );
    if let Some((field, target)) = reference {
        let mut foreign_reference = recording_input(
            plan,
            observed,
            "refused-reference",
            LOCAL_RECORDER.jurisdiction,
            &created,
        );
        foreign_reference.insert(
            default_api_name(&field.id),
            json!({"recordCapture": capture(target, FOREIGN_READER.jurisdiction)}),
        );
        proof.record(
            observed,
            LOCAL_RECORDER,
            "refuse-foreign-reference",
            foreign_reference,
            Err((412, "precondition.failed")),
        );
    }
    proof.list(observed, LOCAL_READER, "readback-local");
    proof.list(observed, FOREIGN_READER, "readback-foreign");

    (
        document("breg", "v1", "BRegJourneys", proof.native),
        document("rstack", "v1alpha1", "RStackJourneys", proof.http),
    )
}

struct Proof<'a> {
    plan: &'a Plan,
    native: Vec<Value>,
    http: Vec<Value>,
}

impl Proof<'_> {
    fn native_actor(&self, actor: Actor, id: &str) -> Value {
        json!({
            "id": id, "actor": actor.name, "accessProfile": actor.profile.name,
            "claims": {
                "principal": actor.subject(),
                "scopes": [actor.profile.scope(self.plan)],
                "purpose": actor.profile.purpose,
                "directClaims": {(JURISDICTION): actor.jurisdiction}
            }
        })
    }

    fn record(
        &mut self,
        entity: &PlannedEntity,
        actor: Actor,
        id: &str,
        input: Map<String, Value>,
        result: Result<&str, (u16, &str)>,
    ) {
        let action = action_id(entity);
        let mut native = self.native_actor(actor, id);
        let mut stack = json!({
            "id": id, "product": "breg", "as": actor.name, "method": "POST",
            "path": format!("/v1/actions/{action}"), "headers": {"Idempotency-Key": id}
        });
        native["action"] = json!(action);
        let mut wire = input.clone();
        for value in wire.values_mut() {
            if let Some(name) = value.get("recordCapture").and_then(Value::as_str) {
                *value = json!(format!("{{{{{name}}}}}"));
            }
        }
        native["request"] = json!({"type": "invoke", "idempotencyKey": id, "input": input});
        stack["body"] = json!({"input": wire});
        match result {
            Ok(name) => {
                native["expect"] = json!({"outcome": "success", "status": 200});
                native["captureResults"] = json!({"record": name});
                stack["expect"] = json!({"status": 200});
                stack["capture"] =
                    json!({(name): {"type": "pointer", "pointer": "/results/record/recordId"}});
            }
            Err((status, code)) => {
                native["expect"] =
                    json!({"outcome": "refusal", "status": status, "problemCode": code});
                stack["expect"] = json!({"status": status, "code": code});
            }
        }
        self.native.push(native);
        self.http.push(stack);
    }

    fn read(
        &mut self,
        entity: &PlannedEntity,
        actor: Actor,
        id: &str,
        captured: &str,
        authorized: bool,
    ) {
        let mut native = self.native_actor(actor, id);
        native["recordType"] = json!(entity.id);
        native["request"] = json!({"type": "get", "recordCapture": captured});
        let mut stack = json!({
            "id": id, "product": "breg", "as": actor.name, "method": "GET",
            "path": format!("/v1/records/{}/{{{{{captured}}}}}", entity.route)
        });
        if authorized {
            native["expect"] = json!({
                "outcome": "success", "status": 200,
                "fields": {(&entity.identifier.id): FIXTURE_CODE, (JURISDICTION): actor.jurisdiction}
            });
            let identifier_pointer = format!(
                "/data/domainData/{}",
                default_api_name(&entity.identifier.id)
            );
            stack["expect"] = json!({
                "status": 200, "json": {
                    (identifier_pointer): FIXTURE_CODE, "/data/domainData/jurisdiction": actor.jurisdiction
                }
            });
        } else {
            native["expect"] =
                json!({"outcome": "refusal", "status": 404, "problemCode": "resource.not-found"});
            stack["expect"] = json!({"status": 404, "code": "resource.not-found"});
        }
        self.native.push(native);
        self.http.push(stack);
    }

    fn list(&mut self, entity: &PlannedEntity, actor: Actor, id: &str) {
        let captured = capture(&entity.id, actor.jurisdiction);
        let mut native = self.native_actor(actor, id);
        native["recordType"] = json!(entity.id);
        native["request"] = json!({"type": "list"});
        native["expect"] = json!({
            "outcome": "success", "status": 200, "count": 1, "members": {(&captured): {}}
        });
        self.native.push(native);
        self.http.push(json!({
            "id": id, "product": "breg", "as": actor.name, "method": "GET",
            "path": format!("/v1/records/{}", entity.route),
            "expect": {"status": 200,
                "json": {"/items/0/recordId": format!("{{{{{captured}}}}}")},
                "checks": [{"pointer": "/items", "length": 1}]
            }
        }));
    }
}

fn document(product: &str, version: &str, kind: &str, steps: Vec<Value>) -> String {
    let yaml = serde_norway::to_string(&json!({
        "apiVersion": format!("id.registrystack.org/formats/{product}/journeys/{version}"),
        "kind": kind,
        "journeys": [{"id": JOURNEY, "steps": steps}]
    }))
    .expect("generated journeys serialize");
    format!(
        "# yaml-language-server: $schema=https://id.registrystack.org/schemas/{product}/journeys/journeys.{version}.schema.json\n{yaml}"
    )
}
