// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::target::{compare, read, Status};

#[test]
fn a_requested_check_cannot_pass_without_both_inputs() {
    assert_eq!(compare(None, None, false).status, Status::NotChecked);
    assert_eq!(compare(None, None, true).status, Status::Unresolved);
    let plan = registry_flow_core::load("../../products/flow/examples/permit")
        .unwrap()
        .plan;
    assert_eq!(compare(Some(&plan), None, true).status, Status::Unresolved);
    assert!(read(b"{}").is_err());
}
use registry_flow_core::{
    load,
    target::{self, Handler, Requirement},
    Plan, Work,
};
use serde_json::{json, Value};

fn check(plan: &Plan, offer: &Value) -> target::Comparison {
    let target = read(&serde_json::to_vec(offer).unwrap()).unwrap();
    compare(Some(plan), Some(&target), true)
}

#[test]
fn a_complete_request_needs_a_machine_role_and_live_checks_remain() {
    let quote = load("../../products/flow/examples/quote").unwrap();
    let mut doc = target::example();
    let target = read(&serde_json::to_vec(&doc).unwrap()).unwrap();
    assert_eq!(serde_json::to_value(&target).unwrap(), doc);
    assert_eq!(
        compare(None, Some(&target), true).status,
        Status::Unresolved
    );
    let result = check(&quote.plan, &doc);
    assert_eq!(result.status, Status::Match);
    assert!(!result.live_checks.is_empty());
    assert!(result.findings.is_empty());
    assert_eq!(
        serde_json::to_value(compare(Some(&quote.plan), Some(&target), false)).unwrap()["status"],
        "not-checked"
    );
    doc["unresolved"] = json!([{"requirement":"owner-profile","scope":"installation"}]);
    assert_eq!(check(&quote.plan, &doc).status, Status::Unresolved);
    doc["callerRoles"] = json!([]);
    let refused = check(&quote.plan, &doc);
    assert_eq!(refused.status, Status::Mismatch);
    assert!(refused
        .findings
        .iter()
        .any(|f| f.requirement == Requirement::CallerRole && f.remedy.contains("operator")));
    assert!(refused
        .findings
        .iter()
        .any(|f| f.status == Status::Unresolved));
}

#[test]
fn the_envelope_precedes_body_diagnostics_and_rejected_values_stay_private() {
    let doc = target::example();
    for (field, value) in [
        ("kind", json!("FlowProject")),
        ("apiVersion", json!("bad")),
        ("build", json!("secret:env/CANARY")),
        ("installationRevision", json!("sha256:CANARY")),
        ("callerRoles", json!(["a", "a"])),
        ("callerRoles", json!(["secret:env/CANARY"])),
        ("projectVersions", json!([])),
        ("projectVersions", json!(["v1alpha1", "v1alpha1"])),
        ("callerRoles", json!(null)),
        (
            "unresolved",
            json!([{"scope":"installation","requirement":"CANARY"}]),
        ),
        ("endpoint", json!("https://CANARY.invalid")),
        ("secret:env/CANARY", json!(true)),
    ] {
        let mut bad = doc.clone();
        bad[field] = value;
        let errors = read(&serde_json::to_vec(&bad).unwrap()).unwrap_err();
        assert!(!serde_json::to_string(&errors).unwrap().contains("CANARY"));
    }
    let mut bad = doc.clone();
    bad["kind"] = json!("wrong");
    bad["callerRoles"] = json!(false);
    assert_eq!(
        read(&serde_json::to_vec(&bad).unwrap()).unwrap_err()[0].code,
        "config.wrong-kind"
    );
    let text = serde_json::to_string(&doc).unwrap();
    let duplicate = text.replacen('{', r#"{"build":"1.2.3","#, 1);
    assert!(read(duplicate.as_bytes()).is_err());
    assert!(read(format!("{}#", text).as_bytes()).is_err());
    let yaml = text.replacen("\"kind\"", "kind", 1);
    assert!(read(yaml.as_bytes()).is_err());
    let mut padded = text.into_bytes();
    padded.resize(target::MAXIMUM_BYTES, b' ');
    read(&padded).unwrap();
    padded.push(b' ');
    assert_eq!(read(&padded).unwrap_err()[0].code, "yaml.too-large");
    let deep = format!("{}0{}", "[".repeat(129), "]".repeat(129));
    assert!(read(deep.as_bytes()).is_err());
    let mut overflow = doc;
    overflow["callerRoles"] = json!((0..=target::MAXIMUM_ROLES)
        .map(|n| format!("r{n}"))
        .collect::<Vec<_>>());
    assert!(read(&serde_json::to_vec(&overflow).unwrap()).is_err());
}

fn reviewed(plan: &Plan) -> Value {
    let mut doc = target::example();
    doc["hooks"]["permit_issue"] = json!({"provider":"register","eventType":"application_submitted","version":"1","fields":["revision","recordId"]});
    for (alias, p) in &plan.contracts {
        let mut grants = json!({});
        for (name, ops) in &p.operations {
            grants[name] = json!({"role":"permit-worker","attemptTimeoutMilliseconds":5000,
                "variants":ops.iter().map(|op|target::variant(op,Handler::Reviewed)).collect::<Vec<_>>()});
        }
        doc["providers"][alias] = json!({"provider":p.provider,"expectedDigest":plan.provider_digests[alias],"operations":grants});
    }
    doc
}

#[test]
fn compare_aliases_identities_digests_grants_hooks_and_tuples_independently() {
    let plan = load("../../products/flow/examples/permit").unwrap().plan;
    let doc = reviewed(&plan);
    let result = check(&plan, &doc);
    assert_eq!(result.status, Status::Match, "{result:?}");
    for (path, replacement, requirement) in [
        (
            "/projectVersions",
            json!(["v1alpha2"]),
            Requirement::ProjectVersion,
        ),
        (
            "/capabilities/capabilityVersion",
            json!(2),
            Requirement::CapabilityVersion,
        ),
        (
            "/providers/register/provider",
            json!("breg.other"),
            Requirement::Provider,
        ),
        (
            "/providers/offices/expectedDigest",
            json!(registry_platform_config::sha256_uri(b"changed")),
            Requirement::ProviderDigest,
        ),
        (
            "/providers/register/operations/read/role",
            json!("other"),
            Requirement::ServiceRole,
        ),
        (
            "/providers/offices/operations",
            json!({}),
            Requirement::Operation,
        ),
        (
            "/providers/register/operations/read/variants/0/settings",
            json!({"projection":"other"}),
            Requirement::Settings,
        ),
        (
            "/providers/register/operations/read/variants/0/handler",
            json!("simulation-only"),
            Requirement::Handler,
        ),
        (
            "/providers/register/operations/read/variants/0/maximumRecoverySeconds",
            json!(1),
            Requirement::Recovery,
        ),
        ("/hooks", json!({}), Requirement::Trigger),
        (
            "/hooks/permit_issue/version",
            json!("2"),
            Requirement::Trigger,
        ),
        (
            "/hooks/permit_issue/eventType",
            json!("different"),
            Requirement::Trigger,
        ),
        (
            "/hooks/permit_issue/provider",
            json!("offices"),
            Requirement::Trigger,
        ),
        (
            "/hooks/permit_issue/fields",
            json!(["recordId"]),
            Requirement::Projection,
        ),
    ] {
        let mut bad = doc.clone();
        *bad.pointer_mut(path).unwrap() = replacement;
        let result = check(&plan, &bad);
        assert_eq!(result.status, Status::Mismatch, "{path}");
        assert!(
            result.findings.iter().any(|f| f.requirement == requirement),
            "{path}"
        );
    }
    let mut extra = doc.clone();
    extra["providers"]["additional"] = json!({"provider":"extra.source","expectedDigest":registry_platform_config::sha256_uri(b"extra"),"operations":{}});
    assert_eq!(check(&plan, &extra).status, Status::Mismatch);
    let mut stale = doc.clone();
    stale["build"] = json!("0.0.1");
    assert_eq!(check(&plan, &stale).status, Status::Unresolved);
    let mut renamed = doc.clone();
    let moved = renamed["providers"]
        .as_object_mut()
        .unwrap()
        .remove("offices")
        .unwrap();
    renamed["providers"]["desk"] = moved;
    assert_eq!(check(&plan, &renamed).status, Status::Mismatch);
}

#[test]
fn the_snapshot_does_not_contain_a_language_for_policy_or_routing() {
    let plan = load("../../products/flow/examples/permit").unwrap().plan;
    for (path, value) in [
        (
            "/providers/register/operations/read/variants/0/settings",
            json!({"code":"CANARY"}),
        ),
        (
            "/providers/register/operations/read/variants/0/settings",
            json!({"projection":"secret:env/CANARY"}),
        ),
        (
            "/providers/register/provider",
            json!("https://CANARY.invalid"),
        ),
        ("/hooks/permit_issue/fields", json!(["secret:env/CANARY"])),
        ("/hooks/permit_issue/fields", json!(["id", "id"])),
        (
            "/providers/register/operations/read/attemptTimeoutMilliseconds",
            json!(60001),
        ),
        ("/providers/register/operations/read/variants", json!([])),
        (
            "/unresolved",
            json!([{"requirement":"trigger","scope":"provider","provider":"unknown"}]),
        ),
    ] {
        let mut doc = reviewed(&plan);
        *doc.pointer_mut(path).unwrap() = value;
        let errors = read(&serde_json::to_vec(&doc).unwrap()).unwrap_err();
        assert!(!format!("{errors:?}").contains("CANARY"));
    }
}

#[test]
fn composed_depth_includes_the_child_and_uses_the_checked_bounds() {
    let plan = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .plan;
    let mut doc = target::example();
    doc["projectVersions"] = json!(["v1alpha2"]);
    doc["callerRoles"] = json!(["intake"]);
    doc["capabilities"] = target::capabilities(plan.capability_version, Some(Work::MAX), true);
    doc["providers"]["office"] = json!({"provider":"desk.incoming","expectedDigest":plan.provider_digests["office"],"operations":{}});
    let matched = check(&plan, &doc);
    assert_eq!(matched.status, Status::Match, "{matched:?}");
    doc["capabilities"]["execution"]["maximumDepth"] = json!(1);
    let result = check(&plan, &doc);
    assert_eq!(result.status, Status::Mismatch);
    assert!(result
        .findings
        .iter()
        .any(|f| f.requirement == Requirement::Execution
            && f.process.as_deref() == Some("accept")
            && f.field == "maximumDepth"
            && f.limit.is_some_and(|b| b.get() == 1)));
}

#[cfg(feature = "schema")]
#[test]
fn closed_schema_tracks_the_reader_and_fixed_envelope() {
    let bytes = target::schema().unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        doc["properties"]["apiVersion"]["const"],
        target::API_VERSION
    );
    assert_eq!(doc["properties"]["kind"]["const"], target::KIND);
    assert_eq!(doc["x-registry-maximum-bytes"], target::MAXIMUM_BYTES);
    assert_eq!(doc["additionalProperties"], false);
    let selections = &doc["$defs"]["Variant"]["properties"]["settings"];
    assert_eq!(selections["propertyNames"]["$ref"], "#/$defs/ExternalId");
    assert!(selections["propertyNames"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("expiryHours")));
    assert_eq!(selections["additionalProperties"]["type"], "string");
    assert_eq!(
        selections["additionalProperties"]["pattern"],
        "^[a-zA-Z0-9_.-]{1,64}$"
    );
    assert_eq!(
        doc["properties"]["providers"]["propertyNames"]["$ref"],
        "#/$defs/LocalId"
    );
    assert_eq!(
        doc["$defs"]["ExecutionLimits"]["properties"]["maximumDepth"]["maximum"],
        16
    );
    assert_eq!(target::schema().unwrap(), bytes);
}

#[cfg(feature = "schema")]
#[test]
fn report_type_and_explanations_are_specific_to_target() {
    let schema = schemars::schema_for!(target::Comparison);
    assert_eq!(schema.get("title").unwrap(), "TargetComparison");
}

#[test]
fn mismatch_includes_both_revisions_and_limits_and_safe_grant_remedy() {
    let plan = load("../../products/flow/examples/permit").unwrap().plan;
    let mut doc = reviewed(&plan);
    let another = registry_platform_config::sha256_uri(b"revised");
    doc["providers"]["offices"]["expectedDigest"] = json!(another);
    doc["providers"]["offices"]["operations"] = json!({});
    doc["providers"]["register"]["operations"]["read"]["variants"][0]["maximumRecoverySeconds"] =
        json!(1);
    let report = check(&plan, &doc);
    let grant = report
        .findings
        .iter()
        .find(|f| f.requirement == Requirement::Operation && f.step.is_some())
        .unwrap();
    assert_eq!(
        grant.remedy,
        "Not offered to this service. Ask the operator to check the grant and installed support."
    );
    let revision = report
        .findings
        .iter()
        .find(|f| f.requirement == Requirement::ProviderDigest)
        .unwrap();
    let value = serde_json::to_value(revision).unwrap();
    assert_eq!(value["revision"], another);
    assert_eq!(value["requiredRevision"], plan.provider_digests["offices"]);
    let ceiling = report
        .findings
        .iter()
        .find(|f| f.field == "maximumRecoverySeconds")
        .unwrap();
    let value = serde_json::to_value(ceiling).unwrap();
    assert_eq!(value["limit"], 1);
    assert_eq!(
        value["required"],
        plan.contracts["register"].operations["read"][0]
            .recovery
            .window_seconds
            .get()
    );
}

#[test]
fn controls_are_checked_individually_in_child_processes() {
    let plan = load("../../products/flow/examples/waiting-room")
        .unwrap()
        .plan;
    let mut doc = target::example();
    doc["projectVersions"] = json!(["v1alpha2"]);
    doc["callerRoles"] = json!(["intake"]);
    doc["capabilities"] = target::capabilities(plan.capability_version, Some(Work::MAX), true);
    doc["providers"]["office"] = json!({"provider":"desk.incoming","expectedDigest":plan.provider_digests["office"],"operations":{}});
    let controls = doc["capabilities"]["controls"]
        .as_array_mut()
        .expect("installed control capabilities");
    assert!(controls.contains(&json!("wait")));
    assert!(controls.contains(&json!("call")));
    controls.retain(|v| v != "wait");
    let report = check(&plan, &doc);
    assert_eq!(report.status, Status::Mismatch);
    assert!(report
        .findings
        .iter()
        .any(|f| f.field == "capabilities.controls.wait" && f.step.is_some()));
}

#[cfg(feature = "schema")]
#[test]
fn the_target_schema_lists_exactly_the_controls_the_interpreter_reports() {
    let version = registry_platform_yaml::BoundedU32::new(2).unwrap();
    let mut offer = target::example();
    offer["projectVersions"] = json!(["v1alpha2"]);
    offer["capabilities"] = target::capabilities(Some(version), Some(Work::MAX), true);
    read(&serde_json::to_vec(&offer).unwrap()).unwrap();
    let reported = offer["capabilities"]["controls"].as_array().unwrap();
    assert!(reported.contains(&json!("local-script")));
    assert!(reported.contains(&json!("recheck")));

    let schema: Value = serde_json::from_slice(&target::schema().unwrap()).unwrap();
    let controls = &schema["$defs"]["Capabilities"]["properties"]["controls"];
    assert_eq!(controls["items"]["$ref"], "#/$defs/Control");
    assert_eq!(controls["uniqueItems"], true);
    assert_eq!(controls["maxItems"], reported.len());
    let allowed = schema["$defs"]["Control"]["enum"].as_array().unwrap();
    for control in reported {
        assert!(allowed.contains(control), "missing {control}");
    }
    assert_eq!(allowed.len(), reported.len());
}

#[cfg(feature = "schema")]
#[test]
fn the_scalar_target_does_not_allow_local_scripts() {
    let mut offer = target::example();
    offer["capabilities"]["controls"]
        .as_array_mut()
        .unwrap()
        .push(json!("local-script"));
    assert!(read(&serde_json::to_vec(&offer).unwrap()).is_err());

    let schema: Value = serde_json::from_slice(&target::schema().unwrap()).unwrap();
    let capabilities = &schema["$defs"]["Capabilities"];
    assert_eq!(
        capabilities["if"]["properties"]["capabilityVersion"]["const"],
        1
    );
    assert_eq!(
        capabilities["then"]["properties"]["controls"]["items"]["not"]["const"],
        "local-script"
    );
}

#[cfg(feature = "schema")]
#[test]
fn the_target_schema_includes_fixed_read_grants() {
    let doc: Value = serde_json::from_slice(&target::schema().unwrap()).unwrap();
    assert!(doc["$defs"]["Activity"]["enum"]
        .as_array()
        .unwrap()
        .contains(&json!("call-external")));
}

#[test]
fn a_scheduled_start_needs_its_grant_and_an_ended_schedule_is_not_an_extra_trigger() {
    let plan = load("tests/fixtures/calendar-start").unwrap().plan;
    let mut doc = target::example();
    doc["projectVersions"] = json!(["v1alpha2"]);
    doc["callerRoles"] = json!(["clerk"]);
    doc["capabilities"] = target::capabilities(plan.capability_version, Some(Work::MAX), true);
    let missing = check(&plan, &doc);
    assert!(missing
        .findings
        .iter()
        .any(|f| f.field == "schedules.due_licences"));
    for state in ["enabled", "paused", "retired"] {
        doc["schedules"] = json!({"due_licences":state,"earlier":"retired"});
        let comparison = check(&plan, &doc);
        assert!(comparison
            .findings
            .iter()
            .all(|f| !f.field.starts_with("schedules.")));
    }
    doc["schedules"]["earlier"] = json!("enabled");
    assert!(check(&plan, &doc)
        .findings
        .iter()
        .any(|f| f.field == "schedules.earlier"));
    doc["schedules"]["earlier"] = json!("anything");
    assert!(read(&serde_json::to_vec(&doc).unwrap()).is_err());
}

#[test]
fn the_operation_grant_includes_both_sites_and_the_independent_file_branch() {
    let plan = load("../../products/flow/examples/renewal-sites")
        .unwrap()
        .plan;
    let mut doc = reviewed(&plan);
    doc["projectVersions"] = json!(["v1alpha2"]);
    doc["capabilities"] = target::capabilities(plan.capability_version, Some(Work::MAX), true);
    let path = "providers.offices.operations.ask.maximumConcurrent";
    doc["providers"]["offices"]["operations"]["ask"]["maximumConcurrent"] = json!(2);
    let report = check(&plan, &doc);
    let finding = report
        .findings
        .iter()
        .find(|f| f.field == path)
        .expect("two item slots plus the file check");
    assert_eq!(finding.requirement, Requirement::Execution);
    assert_eq!(finding.process.as_deref(), Some("renewal"));
    assert_eq!(finding.limit.unwrap().get(), 2);
    assert_eq!(finding.required_limit.unwrap().get(), 3);
    doc["providers"]["offices"]["operations"]["ask"]["maximumConcurrent"] = json!(3);
    assert!(check(&plan, &doc).findings.iter().all(|f| f.field != path));
    for n in [0, 257] {
        doc["providers"]["offices"]["operations"]["ask"]["maximumConcurrent"] = json!(n);
        assert!(read(&serde_json::to_vec(&doc).unwrap()).is_err());
    }
}

#[path = "support/dates.rs"]
mod dates;
#[path = "support/recovery.rs"]
mod recovery;

#[test]
fn absolute_waits_in_a_reused_child_charge_only_the_admitted_run_horizon() {
    for date in ["1970-01-01T00:01:00Z", "start.readyAt"] {
        let files = dates::question(date);
        let source = registry_flow_core::load_sources(files.clone()).unwrap();
        let plan = &source.plan;
        let bounds = &plan.composition.as_ref().unwrap().bounds;
        let root = bounds["accept"];
        assert_eq!(root.duration_seconds, 2 * 86400);
        assert_eq!(
            (root.requests, root.attempts, root.recovery_seconds),
            (1, 2, 3600)
        );
        assert_eq!((bounds["classify"].steps, bounds["classify"].waits), (4, 1));
        assert_eq!(root.steps, 5 + 2 * 4);
        let mut doc = reviewed(plan);
        doc["projectVersions"] = json!(["v1alpha2"]);
        doc["callerRoles"] = json!(["intake"]);
        doc["hooks"] = json!({});
        doc["providers"]["office"]["operations"]["check"]["role"] = json!("worker");
        doc["providers"]["office"]["operations"]["check"]["variants"][0]["handler"] =
            json!(Handler::Independent);
        doc["capabilities"] = target::capabilities(plan.capability_version, Some(Work::MAX), true);
        doc["capabilities"]["execution"]["maximumRunningTimeSeconds"] = json!(172800);
        let matched = check(plan, &doc);
        assert_eq!(matched.status, Status::Match, "{matched:?}");
        doc["capabilities"]["execution"]["maximumRunningTimeSeconds"] = json!(172799);
        let refused = check(plan, &doc);
        assert_eq!(refused.status, Status::Mismatch);
        assert_eq!(refused.findings.len(), 1);
        let f = &refused.findings[0];
        assert_eq!(f.process.as_deref(), Some("accept"));
        assert_eq!(f.field, "maximumRunningTimeSeconds");
        assert_eq!(f.required_limit.unwrap().get(), 172800);

        let mut files = files;
        let manifest = std::str::from_utf8(&files["flow.yaml"])
            .unwrap()
            .replace("    runDeadlineDays: 2\n", "");
        files.insert("flow.yaml".into(), manifest.into_bytes());
        let plan = registry_flow_core::load_sources(files).unwrap().plan;
        assert_eq!(
            plan.composition.unwrap().bounds["accept"].duration_seconds,
            registry_flow_core::Bounds::LIMITS.duration_seconds
        );
    }
}
