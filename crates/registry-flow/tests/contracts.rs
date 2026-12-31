// SPDX-License-Identifier: Apache-2.0
#![cfg(feature = "schema")]

#[test]
fn only_operational_probes_allow_anonymous_access() {
    use registry_platform_httputil::probe::{HEALTH_PATH, READY_PATH};
    use serde_json::{json, Value};
    let docs = registry_flow::schema::documents().unwrap();
    let api: Value = serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    assert_eq!(api["security"], json!([{"machine":[]}]));
    for (path, status) in [(HEALTH_PATH, "ok"), (READY_PATH, "ready")] {
        let operation = &api["paths"][path]["get"];
        assert_eq!(operation["security"], json!([]), "{path}");
        let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
        assert_eq!(schema["properties"]["status"]["const"], status);
        assert_eq!(schema["additionalProperties"], false);
        assert_eq!(schema["required"], json!(["status"]));
        assert_eq!(
            schema["properties"].get("connections").is_some(),
            path == READY_PATH
        );
        assert_eq!(
            operation["responses"].get("503").is_some(),
            path == READY_PATH
        );
    }
    for (path, methods) in api["paths"].as_object().unwrap() {
        for operation in methods.as_object().unwrap().values() {
            assert_eq!(
                operation["security"] == json!([]),
                matches!(path.as_str(), HEALTH_PATH | READY_PATH),
                "{path}"
            );
        }
    }
}

#[test]
fn contracts_match_the_served_routes_and_shared_blocks() {
    let docs = registry_flow::schema::documents().unwrap();
    let folder = std::path::Path::new("../../products/flow/generated");
    for (name, bytes) in &docs {
        assert_eq!(&std::fs::read(folder.join(name)).unwrap(), bytes, "{name}");
    }
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    assert_eq!(
        api["paths"]["/v1/flows/{flow}/runs"]["post"]["responses"]["202"]["content"]
            ["application/json"]["schema"]["$ref"],
        "#/components/schemas/Admission"
    );
    let runtime: serde_json::Value =
        serde_json::from_slice(&docs["runtime/runtime.v1alpha1.schema.json"]).unwrap();
    assert!(runtime["properties"].get("issuer").is_none());
    assert!(runtime["properties"]["listener"]["description"]
        .as_str()
        .unwrap()
        .contains("operator-controlled-upstream"));
    assert!(runtime["properties"]["database"]["description"]
        .as_str()
        .unwrap()
        .contains("separate"));
    for key in ["database", "authentication"] {
        assert_eq!(runtime["properties"][key]["unevaluatedProperties"], false);
    }
    let keys = &runtime["properties"]["authentication"]["allOf"][1]["properties"]["jwksSource"];
    assert_eq!(keys["additionalProperties"], false);
    assert_eq!(
        keys["properties"]["documentRef"]["$ref"],
        "#/$defs/SecretReference"
    );
    assert_eq!(
        runtime["properties"]["authentication"]["allOf"][1]["properties"]["callContext"]["$ref"],
        "#/$defs/CallContextVerifierConfig"
    );
    assert_eq!(
        runtime["$defs"]["ClientAccess"]["properties"]["mayNamePerson"]["default"],
        false
    );
    let shared: serde_json::Value =
        serde_json::from_str(&registry_platform_config::schema::shared_blocks_document().unwrap())
            .unwrap();
    for name in [
        "DatabaseConfig",
        "SecretProvidersConfig",
        "AuditKeyConfig",
        "PrivateListenerConfig",
        "PackageConfig",
        "CallContextVerifierConfig",
    ] {
        assert_eq!(runtime["$defs"][name], shared["$defs"][name], "{name}");
    }
    // The members of the issuer block stand beside the declared kinds.
    let issuer = &shared["$defs"]["OidcIssuerConfig"];
    let authentication = &runtime["$defs"]["AuthenticationConfig"];
    assert_eq!(authentication["required"], issuer["required"]);
    for key in ["actorKind", "callContext", "clientActorKinds"] {
        assert!(
            authentication["properties"][key].get("default").is_none(),
            "{key}"
        );
    }
    assert!(runtime["$defs"]["ClientAccess"]["properties"]["role"]
        .get("default")
        .is_none());
    assert_eq!(
        runtime["properties"]["authentication"]["allOf"][1]["properties"]["clientActorKinds"]
            ["propertyNames"]["$ref"],
        "#/$defs/ExternalId"
    );
    for (name, member) in issuer["properties"].as_object().unwrap() {
        assert_eq!(&authentication["properties"][name], member, "{name}");
    }
}

#[test]
fn a_page_finds_its_own_routes_in_the_document() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let schemas = &api["components"]["schemas"];
    let list = &api["paths"]["/v1/runs"]["get"];
    let param = |op: &serde_json::Value, name: &str| {
        let params = op["parameters"].as_array().unwrap();
        params.iter().find(|p| p["name"] == name).unwrap().clone()
    };
    assert_eq!(param(list, "Txn-Token")["required"], true);
    assert_eq!(param(list, "cursor")["in"], "query");
    assert_eq!(schemas["OwnRuns"]["properties"]["items"]["maxItems"], 64);
    let status = &api["paths"]["/v1/runs/{run}"]["get"];
    assert_eq!(param(status, "Txn-Token")["required"], false);
    // What a page may show. Everything about the work inside stays out.
    let mut shown: Vec<_> = schemas["OwnRun"]["properties"]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    shown.sort_unstable();
    assert_eq!(
        shown,
        [
            "admittedAt",
            "flow",
            "outcome",
            "output",
            "run",
            "state",
            "statusLink",
            "stopping",
            "version"
        ]
    );
    let start = &api["paths"]["/v1/flows/{flow}/runs"]["post"];
    assert!(start["responses"]["403"]["description"]
        .as_str()
        .unwrap()
        .contains("flow.start.role-required"));
}

#[test]
fn start_declares_the_idempotency_key_bounds_and_refusal() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let start = &api["paths"]["/v1/flows/{flow}/runs"]["post"];
    let key = start["parameters"]
        .as_array()
        .unwrap()
        .iter()
        .find(|param| param["name"] == "Idempotency-Key")
        .unwrap();
    assert_eq!(key["in"], "header");
    assert_eq!(key["required"], true);
    assert_eq!(key["schema"]["minLength"], 1);
    assert_eq!(key["schema"]["maxLength"], 256);
    assert_eq!(key["schema"]["pattern"], "^[!-~]+$");
    assert!(start["responses"]["400"]["description"]
        .as_str()
        .unwrap()
        .contains("idempotency.key-invalid"));
}

#[test]
fn installed_wire_hook_has_an_empty_ack_and_event_receipts_remain_available() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let submit = &api["paths"]["/v1/triggers/{trigger}/events"]["post"];
    let hook = &api["paths"]["/v1/triggers/{trigger}/hooks"]["post"];
    assert_eq!(
        submit["responses"]["202"]["content"]["application/json"]["schema"]["$ref"],
        "#/components/schemas/Admission"
    );
    assert!(hook["responses"]["204"].is_object());
    assert!(hook["responses"]["204"].get("content").is_none());
    for name in ["parameters", "requestBody", "security"] {
        assert_eq!(hook[name], submit[name]);
    }
}

#[test]
fn operator_occurrence_details_are_optional_and_bounded_on_the_status_route() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let types = &api["components"]["schemas"];
    let details = &types["OccurrenceSummary"]["properties"]["details"];
    assert_eq!(
        details["maxProperties"],
        registry_flow_core::Bounds::LIMITS.requests
    );
    assert_eq!(
        details["propertyNames"]["pattern"],
        "^(hmac-)?sha256:[0-9a-f]{64}$"
    );
    assert_eq!(
        details["additionalProperties"]["$ref"],
        "#/components/schemas/OccurrenceStatus"
    );
    let status = &types["Status"];
    assert!(status["properties"]["occurrences"].is_object());
    assert!(!status["required"]
        .as_array()
        .unwrap()
        .iter()
        .any(|name| name == "occurrences"));
    assert_eq!(types["OccurrenceStatus"]["additionalProperties"], false);
    assert_eq!(
        api["paths"]["/v1/runs/{run}"]["get"]["responses"]["200"]["content"]["application/json"]
            ["schema"]["$ref"],
        "#/components/schemas/RunResponse"
    );
    // A program gets the whole status, and a person on a page a short one.
    assert_eq!(
        types["RunResponse"]["oneOf"],
        serde_json::json!([{"$ref":"#/components/schemas/Status"},
            {"$ref":"#/components/schemas/OwnRun"}])
    );
}

#[test]
fn legacy_status_with_a_named_last_step_round_trips_without_new_fields() {
    let value = serde_json::json!({
        "statusLink":"/v1/runs/00000000-0000-0000-0000-000000000001",
        "waitingFor":"office","lastConfirmedAt":null,
        "run":"00000000-0000-0000-0000-000000000001","revision":5,"version":"1",
        "state":"waiting","reason":null,"outcome":null,"lastConfirmedStep":"read",
        "admittedAt":"2026-03-04T00:00:00Z","checkedAt":null,"checkExpectedAt":null,
        "dueAt":null,"receipt":null,"nextAction":"await-owner"
    });
    let wire: registry_flow::Status = serde_json::from_value(value.clone()).unwrap();
    assert_eq!(serde_json::to_value(wire).unwrap(), value);
}

#[test]
fn the_largest_pending_summary_fits_the_existing_machine_client() {
    use registry_flow::{
        decode_reply, OccurrenceAction, OccurrenceState, OccurrenceStatus, OccurrenceSummary,
    };
    let limit = registry_flow_core::Bounds::LIMITS.requests;
    let summary = OccurrenceSummary {
        by_state: [(OccurrenceState::Retryable, limit as u32)].into(),
        by_disposition: Default::default(),
        details: (0..limit)
            .map(|id| {
                (
                    format!("hmac-sha256:{id:064x}"),
                    OccurrenceStatus {
                        step: Some("a".repeat(64)),
                        round: Some(["round 2 of 2"; 12].join(" / ")),
                        state: OccurrenceState::Retryable,
                        disposition: None,
                        next_action: Some(OccurrenceAction::AwaitDispatch),
                        action_from: None,
                        document: None,
                        access: None,
                        cutoff: Some("2036-12-27T22:52:00.123456Z".parse().unwrap()),
                        send_again: Some(registry_flow::SendAgain {
                            risk: registry_flow::SendRisk::KeyMayBeForgotten,
                            connection: "a".repeat(64),
                            first_sent_at: Some("2026-12-27T22:52:00.123456Z".parse().unwrap()),
                        }),
                        limit: Some(registry_flow::LimitStatus {
                            name: registry_flow::Limit::Recipient,
                            until: "2026-12-28T22:52:00.123456Z".parse().unwrap(),
                        }),
                    },
                )
            })
            .collect(),
        unanswered: Default::default(),
    };
    let envelope = serde_json::json!({
        "statusLink":"/v1/runs/00000000-0000-0000-0000-000000000001",
        "run":"00000000-0000-0000-0000-000000000001","revision":5,"version":"2",
        "state":"waiting","waitingFor":"owner","admittedAt":"2026-03-04T00:00:00Z",
        "occurrences":summary,
    });
    let wire = serde_json::to_vec(&envelope).unwrap();
    let decoded: registry_flow::Status =
        serde_json::from_value(decode_reply(&wire).unwrap()).unwrap();
    assert_eq!(decoded.occurrences.unwrap().details.len() as u64, limit);
}

#[test]
fn authenticated_wake_only_accepts_a_delivery_identifier() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let wake = &api["paths"]["/v1/runs/{run}/wake"]["post"];
    assert_eq!(wake["operationId"], "wakeRun");
    assert!(wake["responses"]["204"].get("content").is_none());
    let schema = &api["components"]["schemas"]["Wake"];
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(schema["properties"]["eventId"]["format"], "uuid");
    assert_eq!(schema["required"], serde_json::json!(["eventId"]));
}

#[test]
fn a_refused_start_can_name_the_input_field() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let problem = &api["components"]["schemas"]["Problem"];
    assert_eq!(problem["properties"]["fieldPath"]["type"], "string");
    assert!(!problem["required"]
        .as_array()
        .unwrap()
        .contains(&"fieldPath".into()));
    let refused = &api["paths"]["/v1/flows/{flow}/runs"]["post"]["responses"]["422"];
    assert!(refused["description"]
        .as_str()
        .unwrap()
        .contains("fieldPath"));
}

#[test]
fn a_refused_reconcile_can_name_the_held_steps_and_their_reasons() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let schemas = &api["components"]["schemas"];
    let named = "#/components/schemas/NotAsked";
    assert_eq!(
        schemas["Problem"]["properties"]["notAsked"]["items"]["$ref"],
        named
    );
    assert_eq!(
        schemas["Reconciled"]["properties"]["notAsked"]["items"]["$ref"],
        named
    );
    // Only a caller with read-all sees the steps.
    let required = &schemas["NotAsked"]["required"];
    assert_eq!(required, &serde_json::json!(["reason"]));
}

#[test]
fn lookup_offers_complete_arrays_or_bounded_pages_of_status_links() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let op = &api["paths"]["/v1/runs/lookup"]["post"];
    let schemas = &api["components"]["schemas"];
    assert!(schemas["Reference"]["properties"].get("page").is_none());
    assert_eq!(schemas["LookupResult"]["maxItems"], 64);
    assert_eq!(schemas["LookupPage"]["properties"]["items"]["maxItems"], 64);
    assert!(schemas["LookupPage"]["properties"]["nextCursor"]["maxLength"].is_number());
    for field in ["output", "occurrences"] {
        assert!(schemas["LookupSummary"]["properties"].get(field).is_none());
    }
    assert!(schemas["LookupSummary"]["properties"]["statusLink"].is_object());
    assert!(op["responses"]["422"]["description"]
        .as_str()
        .unwrap()
        .contains("flow.lookup.page-required"));
    for op in [op, &api["paths"]["/v1/runs/{run}"]["get"]] {
        assert_eq!(
            op["responses"]["200"]["headers"]["Cache-Control"]["schema"]["const"],
            "no-store"
        );
    }
}

#[test]
fn operator_calendar_history_has_a_bounded_date_cursor_and_no_run_payload() {
    let docs = registry_flow::schema::documents().unwrap();
    let api: serde_json::Value =
        serde_json::from_slice(&docs["registry-flow.openapi.json"]).unwrap();
    let path = &api["paths"]["/v1/schedules/history"]["post"];
    assert_eq!(path["operationId"], "scheduleHistory");
    let schemas = &api["components"]["schemas"];
    let request = &schemas["ScheduleQuery"];
    assert_eq!(request["additionalProperties"], false);
    assert_eq!(request["required"], serde_json::json!(["scheduleId"]));
    let slots = &schemas["ScheduleHistory"]["properties"]["slots"];
    assert_eq!(slots["maxItems"], 64);
    let slot = &schemas["HistorySlot"]["properties"];
    for field in [
        "localDate",
        "offsetSeconds",
        "outcome",
        "blockingRun",
        "nextAction",
    ] {
        assert!(slot.get(field).is_some(), "{field}");
    }
    for field in ["input", "output", "receipt", "subject"] {
        assert!(slot.get(field).is_none());
    }
}
