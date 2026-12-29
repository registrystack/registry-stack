//! Compiler proofs for the one ReviewPolicy model and immutable closure.
use registry_casework_core::*;
use serde_json::{json, Value};

fn project_value() -> Value {
    json!({
        "apiVersion":CASEWORK_API_VERSION,"kind":CASEWORK_KIND,
        "project":{"id":"review-project","version":"1"},
        "accessProfiles":{
            "reviewer":{"actsAs":"staff","principalClaim":"principal","requiredScopes":["casework:review"]},
            "supervisor":{"actsAs":"supervisor","principalClaim":"principal","requiredScopes":["casework:supervise"]},
            "administrator":{"actsAs":"administrator","principalClaim":"principal","requiredScopes":["casework:admin"]},
            "producer":{"actsAs":"requester","principalClaim":"principal","requiredScopes":["casework:request"]}
        },
        "queues":{"reviews":{"label":"Reviews"},"north":{"label":"North reviews"}},
        "teams":{"review-team":{"label":"Review team","serves":["reviews","north"],"memberProfiles":["reviewer"],"supervisorProfiles":["supervisor"]}},
        "clocks":{"decision-due":{"type":"subject","anchor":{"type":"request-accepted"},"after":{"hours":48}}},
        "reviewPolicies":{"notice-review":{
            "version":"1","purpose":"approval","context":{"mode":"submitted"},
            "stages":[{"id":"review","queue":"reviews","decidingProfiles":["reviewer"],"requiredApprovals":2,"excludeInitiator":true}],
            "clocks":["decision-due"],"retention":{"terminalRetentionDays":30,"accountabilityRetentionDays":90},
            "outcomes":{"approved":{"label":"Approve","settlement":"approved","reasonRequired":false,"publicReason":"optional"},"rejected":{"label":"Reject","settlement":"rejected","reasonRequired":true,"publicReason":"required"}},
            "displaySchema":{"type":"object","additionalProperties":false,"required":["title"],"properties":{"title":{"type":"string","maxLength":160},"region":{"type":"string","maxLength":20}}}
        }},
        "trustedProducers":{"notice-service":{"profile":"producer","issuer":"https://issuer.example","subject":"notice-service","trustedInitiatorIssuer":"https://people.example","trustedInitiatorPrincipalClaim":"principal","sourceNamespaces":["notice-source"],"reviewPolicies":["notice-review"],"retention":{"receiptRetentionDays":7}}}
    })
}
fn decode(value: Value) -> CaseworkProject {
    CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).unwrap()
}
fn source_value() -> Value {
    let mut value = project_value();
    let digest = ContentDigest::for_bytes(b"contract");
    value["reviewPolicies"]["notice-review"]["context"] = json!({"mode":"current-source","provider":"notice-context","contract":{"id":"notice-context-v1","revision":digest,"schemaDigest":ContentDigest::for_bytes(&registry_platform_canonical_json::canonicalize_json(&value["reviewPolicies"]["notice-review"]["displaySchema"]).unwrap())}});
    value["contextProviders"] = json!({"notice-context":{"capabilities":["human-display","service-status"],"sourceNamespace":"notice-source","deploymentRef":"notice-service","serviceProfiles":{"service-status":"status-reader"}}});
    value
}
/// The template as the one entry of an id-keyed taskTemplates mapping.
fn templates(template: &Value) -> Value {
    let mut body = template.clone();
    let id = body.as_object_mut().unwrap().remove("id").unwrap();
    json!({ id.as_str().unwrap(): body })
}
fn task_template() -> Value {
    json!({"id":"summary","version":"1","label":"Prepare summary","eligibleTeams":["review-team"],"eligibleProfiles":["reviewer"],"source":"notice-source","reviewPolicies":["notice-review"],"agent":{"issuer":"https://agent.example","subject":"summary-agent"},"client":"summary-client","resource":"urn:registry:records","scopes":["records:get"],"purpose":"prepare-summary","bounds":{"type":"breg","permissions":[{"collection":"records","operations":["get"]}]},"subjects":{"region":"region"},"lifetimeSeconds":900})
}
#[test]
fn fixed_review_grants_need_status_without_disclosing_source_claims() {
    let mut value = source_value();
    let mut template = task_template();
    template["subjects"] = json!({});
    value["taskTemplates"] = templates(&template);
    let project = decode(value.clone());
    project.compile_policy("notice-review").unwrap();
    assert_eq!(
        project.required_context_capabilities(&project.review_policies[0]),
        std::collections::BTreeSet::from([
            ReviewContextCapability::HumanDisplay,
            ReviewContextCapability::ServiceStatus,
        ])
    );
    let decoded: TaskTemplate = serde_json::from_value(template.clone()).unwrap();
    assert!(decoded
        .disclosed_subjects(&Default::default())
        .unwrap()
        .is_empty());
    template["reviewPolicies"] = json!([]);
    let legacy: TaskTemplate = serde_json::from_value(template.clone()).unwrap();
    assert!(legacy
        .findings(&project)
        .iter()
        .any(|finding| finding.code == "casework.task-template.subjects-out-of-range"));
    template["reviewPolicies"] = json!(["notice-review"]);
    template["subjects"] = Value::Object(
        (0..32)
            .map(|index| (format!("claim-{index}"), json!("region")))
            .collect(),
    );
    let maximum: TaskTemplate = serde_json::from_value(template.clone()).unwrap();
    assert!(!maximum
        .findings(&project)
        .iter()
        .any(|finding| finding.code == "casework.task-template.subjects-out-of-range"));
    template["subjects"]["claim-32"] = json!("region");
    let oversized: TaskTemplate = serde_json::from_value(template).unwrap();
    assert!(oversized
        .findings(&project)
        .iter()
        .any(|finding| finding.code == "casework.task-template.subjects-out-of-range"));
}
#[test]
fn submitted_context_compiles_without_a_provider_and_pins_clocks_and_authority() {
    let project = decode(project_value());
    let closure = project.compile_policy("notice-review").unwrap();
    assert!(closure.dependencies.context_provider.is_none());
    assert_eq!(closure.dependencies.clocks.len(), 1);
    assert_eq!(closure.dependencies.trusted_producers.len(), 1);
    closure.verify().unwrap();
    let restored: ReviewPolicyClosure =
        serde_json::from_value(serde_json::to_value(&closure).unwrap()).unwrap();
    assert_eq!(restored.binding(), closure.binding());
    restored.verify().unwrap();
    let mut active = project.clone();
    let ClockPolicy::Subject { after, .. } = &mut active.clocks[0] else {
        panic!("elapsed clock")
    };
    *after = ElapsedDuration::Hours(24);
    assert_ne!(
        active
            .compile_policy("notice-review")
            .unwrap()
            .identity
            .digest,
        closure.identity.digest
    );
    closure.verify().unwrap();
    let mut tampered = closure;
    tampered.dependencies.access_profiles[0]
        .required_scopes
        .push("other:review".into());
    assert_eq!(tampered.verify(), Err(ReviewPolicyError::DigestMismatch));
}
#[test]
fn contract_identity_provider_authority_and_routing_are_in_the_digest() {
    let original = decode(source_value())
        .compile_policy("notice-review")
        .unwrap();
    for field in ["id", "revision"] {
        let mut value = source_value();
        value["reviewPolicies"]["notice-review"]["context"]["contract"][field] = if field == "id" {
            json!("changed-contract")
        } else {
            json!(ContentDigest::for_bytes(b"changed"))
        };
        assert_ne!(
            decode(value)
                .compile_policy("notice-review")
                .unwrap()
                .identity
                .digest,
            original.identity.digest
        );
    }
    let mut value = source_value();
    value["contextProviders"]["notice-context"]["serviceProfiles"]["service-status"] =
        json!("other-status-reader");
    assert_ne!(
        decode(value)
            .compile_policy("notice-review")
            .unwrap()
            .identity
            .digest,
        original.identity.digest
    );
}
#[test]
fn only_capabilities_used_by_the_policy_are_required() {
    decode(source_value())
        .compile_policy("notice-review")
        .unwrap();
    for capability in ["human-display", "service-status"] {
        let mut value = source_value();
        value["contextProviders"]["notice-context"]["capabilities"]
            .as_array_mut()
            .unwrap()
            .retain(|item| item != capability);
        assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let mut routed = source_value();
    routed["reviewPolicies"]["notice-review"]["routing"] = json!([{"id":"north","because":"Review north notices locally","when":{"fields":{"region":{"equals":"north"}}},"queue":"north"}]);
    assert!(CaseworkProject::from_slice(&serde_json::to_vec(&routed).unwrap()).is_err());
    routed["contextProviders"]["notice-context"]["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("routing-context"));
    routed["contextProviders"]["notice-context"]["serviceProfiles"]["routing-context"] =
        json!("routing-reader");
    let project = decode(routed);
    assert_eq!(project.review_policies[0].routing_fields(), vec!["region"]);
    project.compile_policy("notice-review").unwrap();
    let mut submitted = project_value();
    submitted["reviewPolicies"]["notice-review"]["routing"] = json!([{"id":"north","because":"Review north notices locally","when":{"fields":{"region":{"equals":"north"}}},"queue":"north"}]);
    decode(submitted).compile_policy("notice-review").unwrap();
}
#[test]
fn field_derived_grants_require_their_own_capability() {
    let mut value = source_value();
    value["taskTemplates"] = templates(&task_template());
    let Err(registry_casework_core::ConfigLoadError::Refused(report)) =
        CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
    else {
        panic!("subjects need the provider's task-grant-context capability");
    };
    let [finding] = report.diagnostics() else {
        panic!("one finding names the template: {report:?}");
    };
    assert_eq!(finding.code, "casework.task-template.provider-capability");
    assert_eq!(finding.path, "/taskTemplates/summary/subjects");
    assert_eq!(
        finding.message,
        "task template summary declares subjects, which need the task-grant-context \
         capability, and context provider notice-context does not declare it with a service \
         profile"
    );
    assert_eq!(
        finding.suggested_action,
        "Remove `subjects` from task template summary, or bind the template to review \
         policies whose source serves task-grant context."
    );
    value["contextProviders"]["notice-context"]["capabilities"]
        .as_array_mut()
        .unwrap()
        .push(json!("task-grant-context"));
    value["contextProviders"]["notice-context"]["serviceProfiles"]["task-grant-context"] =
        json!("grant-reader");
    let closure = decode(value).compile_policy("notice-review").unwrap();
    assert_eq!(closure.dependencies.task_templates.len(), 1);
    let mut invalid = task_template();
    invalid["itemKinds"] = json!(["request"]);
    assert!(serde_json::from_value::<TaskTemplate>(invalid).is_err());
    let template: TaskTemplate = serde_json::from_value(task_template()).unwrap();
    assert!(template
        .disclosed_subjects(&std::collections::BTreeMap::new())
        .is_err());
}
#[test]
fn local_schema_checks_exact_export_bytes_and_drift_before_compilation() {
    let directory = std::env::temp_dir().join(format!("casework-schema-{}", uuid::Uuid::new_v4()));
    std::fs::create_dir(&directory).unwrap();
    let mut value = source_value();
    let bytes =
        serde_json::to_vec_pretty(&value["reviewPolicies"]["notice-review"]["displaySchema"])
            .unwrap();
    value["reviewPolicies"]["notice-review"]["displaySchema"] =
        json!({"$ref":"display.schema.json"});
    value["reviewPolicies"]["notice-review"]["context"]["contract"]["schemaDigest"] =
        json!(ContentDigest::for_bytes(&bytes));
    std::fs::write(directory.join("display.schema.json"), &bytes).unwrap();
    std::fs::write(
        directory.join("casework.yaml"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    let project = CaseworkProject::load(directory.join("casework.yaml")).unwrap();
    project.compile_policy("notice-review").unwrap();
    assert!(project.review_policies[0]
        .display_schema
        .get("$ref")
        .is_none());
    let mut drifted = bytes;
    drifted.push(b'\n');
    std::fs::write(directory.join("display.schema.json"), drifted).unwrap();
    assert!(CaseworkProject::load(directory.join("casework.yaml")).is_err());
    value["reviewPolicies"]["notice-review"]["displaySchema"] = json!({"$ref":"../outside.json"});
    std::fs::write(
        directory.join("casework.yaml"),
        serde_json::to_vec(&value).unwrap(),
    )
    .unwrap();
    assert!(CaseworkProject::load(directory.join("casework.yaml")).is_err());
    std::fs::remove_dir_all(directory).unwrap();
}
#[test]
fn retired_authoring_shapes_and_invalid_approval_outcomes_are_refused() {
    for key in ["sources", "reviewKinds", "reviewProducers"] {
        let mut value = project_value();
        value[key] = json!([]);
        assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["outcomes"]["approved"]["reasonRequired"] =
        json!(true);
    assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["outcomes"]["approved"]["settlement"] =
        json!("rejected");
    assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = project_value();
    value["clocks"]["decision-due"]["pauseWhile"] = json!(["awaiting-applicant"]);
    assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
}

#[test]
fn captured_schema_bytes_are_the_only_compiler_inputs() {
    let mut value = source_value();
    let bytes =
        serde_json::to_vec_pretty(&value["reviewPolicies"]["notice-review"]["displaySchema"])
            .unwrap();
    value["reviewPolicies"]["notice-review"]["displaySchema"] =
        json!({"$ref":"schemas/display.json"});
    value["reviewPolicies"]["notice-review"]["context"]["contract"]["schemaDigest"] =
        json!(ContentDigest::for_bytes(&bytes));
    let document = serde_json::to_vec(&value).unwrap();
    assert_eq!(
        CaseworkProject::schema_references("casework.yaml", &document).unwrap(),
        vec!["schemas/display.json"]
    );
    let captured = std::collections::BTreeMap::from([("schemas/display.json".to_owned(), bytes)]);
    let parsed =
        CaseworkProject::read_with_schemas("/absent/project/casework.yaml", &document, &captured)
            .unwrap();
    parsed.value.compile_policy("notice-review").unwrap();
    assert!(CaseworkProject::read_with_schemas(
        "casework.yaml",
        &document,
        &std::collections::BTreeMap::new()
    )
    .is_err());
    let mut warning_value = value.clone();
    warning_value["queues"]["north"]["label"] = json!("reviews");
    let warning_document = serde_json::to_vec(&warning_value).unwrap();
    let report = CaseworkProject::read_with_schemas(
        "casework.yaml",
        &warning_document,
        &std::collections::BTreeMap::new(),
    )
    .expect_err("the absent display schema refuses the project");
    for code in [
        "casework.project.duplicate-queue-label",
        "casework.review-policy.schema-artifact",
    ] {
        assert!(
            report
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "missing {code}: {report:#?}"
        );
    }
    assert_eq!(
        report
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.code == "casework.project.duplicate-queue-label")
            .count(),
        1,
        "the reader warning is reported exactly once"
    );
    let mut changed = captured;
    changed.get_mut("schemas/display.json").unwrap().push(b'\n');
    assert!(CaseworkProject::read_with_schemas("casework.yaml", &document, &changed).is_err());
}

#[test]
fn historical_booking_bounds_round_trip_but_cannot_authorize_new_templates() {
    let stored = json!({"type":"scheduling","permissions":[{
        "service":"permit","location":"office","actions":["appointment.book"]
    }]});
    let previous: TaskGrantBounds = serde_json::from_value(stored.clone()).expect("retained grant");
    assert_eq!(serde_json::to_value(&previous).unwrap(), stored);
    let findings = previous.findings();
    assert_eq!(findings.len(), 1);
    assert_eq!(findings[0].pointer, "/type");
    assert!(findings[0].suggested_action.contains("booking"));

    let mut current = stored;
    current["type"] = json!("booking");
    let bounds: TaskGrantBounds = serde_json::from_value(current.clone()).expect("new grant");
    bounds.check().expect("unchanged permissions");
    assert_eq!(serde_json::to_value(bounds).unwrap(), current);
}

#[test]
fn grants_refuse_unknown_fields_teams_namespaces_and_nonportable_subjects() {
    for (field, replacement) in [
        ("eligibleTeams", json!(["missing-team"])),
        ("source", json!("other-source")),
        ("subjects", json!({"region":"missing-field"})),
    ] {
        let mut value = project_value();
        let mut template = task_template();
        template[field] = replacement;
        value["taskTemplates"] = templates(&template);
        assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    }
    let template: TaskTemplate = serde_json::from_value(task_template()).unwrap();
    let disclosed = std::collections::BTreeMap::from([(
        "region".into(),
        json!(MAXIMUM_PORTABLE_JSON_INTEGER + 1),
    )]);
    assert!(template.disclosed_subjects(&disclosed).is_err());
    for bounds in [
        json!({"type":"evidence","requirement":"*"}),
        json!({"type":"breg","permissions":[]}),
        json!({"type":"breg","permissions":[{"collection":"records","operations":["get","get"]}]}),
        json!({"type":"booking","permissions":[{"service":"service","location":"office","actions":["*"]}]}),
    ] {
        assert!(serde_json::from_value::<TaskGrantBounds>(bounds)
            .unwrap()
            .check()
            .is_err());
    }
}

#[test]
fn decision_and_draft_bounds_are_checked_without_a_runtime() {
    let invalid = DecisionKind::Reject {
        outcome: "rejected".into(),
        reason: Some("x".repeat(MAXIMUM_REVIEW_REASON_BYTES + 1)),
        public_reason: None,
        result: None,
    };
    assert_eq!(
        invalid.check_input().unwrap_err().reason,
        ReviewValidationReason::MaximumBytesExceeded
    );
    let invalid = DecisionKind::Answer {
        outcome: "answered".into(),
        reason: None,
        public_reason: None,
        result: Some(json!(null)),
    };
    assert_eq!(
        invalid.check_input().unwrap_err().reason,
        ReviewValidationReason::ObjectRequired
    );
    let invalid = DecisionKind::Answer {
        outcome: "answered".into(),
        reason: None,
        public_reason: None,
        result: Some(json!({"value":MAXIMUM_PORTABLE_JSON_INTEGER+1})),
    };
    assert_eq!(
        invalid.check_input().unwrap_err().reason,
        ReviewValidationReason::SchemaMismatch
    );
    let draft = ReviewTaskDraftInput {
        body: json!({"text":"x".repeat(MAXIMUM_REVIEW_DRAFT_BYTES)}),
    };
    assert_eq!(
        draft.check().unwrap_err().reason,
        ReviewValidationReason::MaximumBytesExceeded
    );
    let mut nested = json!({});
    for _ in 0..MAXIMUM_REVIEW_VALUE_DEPTH {
        nested = json!({"child":nested});
    }
    assert_eq!(
        ReviewTaskDraftInput { body: nested }
            .check()
            .unwrap_err()
            .reason,
        ReviewValidationReason::MaximumDepthExceeded
    );
    assert!(DecisionKind::Approve {
        outcome: "approved".into(),
        public_reason: None,
    }
    .check_input()
    .is_ok());
    let invalid = DecisionKind::Approve {
        outcome: "approved".into(),
        public_reason: Some("x".repeat(MAXIMUM_PUBLIC_REASON_BYTES + 1)),
    };
    let error = invalid.check_input().unwrap_err();
    assert_eq!(
        (error.path.as_str(), error.reason),
        (
            "$.publicReason",
            ReviewValidationReason::MaximumBytesExceeded
        )
    );
    assert!(ReviewTaskDraftInput {
        body: json!({"note":"private draft"})
    }
    .check()
    .is_ok());
}

#[test]
fn routing_uses_selected_context_fields_and_accepts_native_property_names() {
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["displaySchema"]["properties"]["display name"] =
        json!({"type":"string","maxLength":160});
    decode(value.clone());
    value["reviewPolicies"]["notice-review"]["routing"] = json!([{"id":"north","because":"Route by native display name","when":{"fields":{"display name":{"equals":"north"}}},"queue":"north"}]);
    let project = decode(value);
    assert_eq!(
        project.review_policies[0].routing_fields(),
        vec!["display name"]
    );
    project.compile_policy("notice-review").unwrap();
}

#[test]
fn presentation_changes_preserve_behavior_binding_and_closure_keeps_them() {
    let mut original = source_value();
    original["contextProviders"]["notice-context"]["description"] =
        json!("context-providers/original.json");
    let before = decode(original.clone())
        .compile_policy("notice-review")
        .unwrap();
    let mut renamed = original.clone();
    renamed["queues"]["reviews"]["label"] = json!("Decision queue");
    renamed["teams"]["review-team"]["label"] = json!("Decision team");
    renamed["reviewPolicies"]["notice-review"]["outcomes"]["approved"]["label"] = json!("Accept");
    let profile = "reviewer".to_owned();
    renamed["accessProfiles"][&profile]["label"] = json!("Reviewer access");
    renamed["accessProfiles"][&profile]["description"] = json!("Who may decide notices");
    renamed["contextProviders"]["notice-context"]["description"] =
        json!("context-providers/relocated.json");
    let after = decode(renamed.clone())
        .compile_policy("notice-review")
        .unwrap();
    assert_eq!(before.binding(), after.binding());
    assert_ne!(
        serde_json::to_value(&before).unwrap(),
        serde_json::to_value(&after).unwrap()
    );
    after.verify().unwrap();
    assert_eq!(after.outcomes[0].label, "Accept");
    let kept = after
        .dependencies
        .access_profiles
        .iter()
        .find(|candidate| candidate.id == profile)
        .expect("the profile is in the closure");
    assert_eq!(kept.label.as_deref(), Some("Reviewer access"));
    assert_eq!(kept.description.as_deref(), Some("Who may decide notices"));
    assert_ne!(
        ContentDigest::for_bytes(&serde_json::to_vec(&original).unwrap()),
        ContentDigest::for_bytes(&serde_json::to_vec(&renamed).unwrap())
    );
    renamed["reviewPolicies"]["notice-review"]["stages"][0]["requiredApprovals"] = json!(1);
    assert_ne!(
        decode(renamed)
            .compile_policy("notice-review")
            .unwrap()
            .binding(),
        before.binding()
    );
}

#[test]
fn policy_stage_and_routing_labels_are_presentation_only() {
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["routing"] = json!([{
        "id":"north","because":"Route notices locally",
        "when":{"fields":{"region":{"equals":"north"}}},"queue":"north"
    }]);
    let before = decode(value.clone())
        .compile_policy("notice-review")
        .unwrap();

    value["reviewPolicies"]["notice-review"]["label"] = json!("Notice review");
    value["reviewPolicies"]["notice-review"]["stages"][0]["label"] = json!("Technical review");
    value["reviewPolicies"]["notice-review"]["routing"][0]["label"] = json!("Northern notices");
    let after = decode(value).compile_policy("notice-review").unwrap();

    assert_eq!(before.binding(), after.binding());
    assert_eq!(after.label.as_deref(), Some("Notice review"));
    assert_eq!(after.stages[0].label.as_deref(), Some("Technical review"));
    assert_eq!(after.routing[0].label.as_deref(), Some("Northern notices"));
    after.verify().unwrap();
}

#[test]
fn new_peer_labels_warn_when_they_are_visually_indistinguishable() {
    let mut value = project_value();
    let policy = &mut value["reviewPolicies"]["notice-review"];
    policy["label"] = json!("Notice review");
    policy["stages"][0]["label"] = json!("Technical review");
    let mut second_stage = policy["stages"][0].clone();
    second_stage["id"] = json!("authorization");
    second_stage["label"] = json!("technical review");
    policy["stages"].as_array_mut().unwrap().push(second_stage);
    policy["routing"] = json!([
        {"id":"north","label":"Regional route","because":"Route north","when":{"fields":{"region":{"equals":"north"}}},"queue":"north"},
        {"id":"elsewhere","label":"regional route","because":"Route elsewhere","when":{"fields":{"region":{"equals":"south"}}},"queue":"reviews"}
    ]);
    let mut copy = policy.clone();
    copy["label"] = json!("notice review");
    value["reviewPolicies"]["notice-review-copy"] = copy;
    value["trustedProducers"]["notice-service"]["reviewPolicies"] =
        json!(["notice-review", "notice-review-copy"]);

    let bytes = serde_json::to_vec(&value).unwrap();
    let decoded = CaseworkProject::read("casework.json", &bytes)
        .unwrap_or_else(|report| panic!("{}", report.render_human()));
    let warnings = decoded.document.warnings();
    for code in [
        "casework.project.duplicate-review-policy-label",
        "casework.review-policy.duplicate-stage-label",
        "casework.review-policy.duplicate-routing-label",
    ] {
        assert!(
            warnings
                .diagnostics()
                .iter()
                .any(|diagnostic| diagnostic.code == code),
            "missing {code}: {warnings:#?}"
        );
    }
}

#[test]
fn provider_description_keeps_path_text_semantics() {
    let mut value = source_value();
    let description = "context-providers/\u{202e}provider.json";
    value["contextProviders"]["notice-context"]["description"] = json!(description);
    let project = decode(value.clone());
    assert_eq!(
        project.context_providers[0].description.as_deref(),
        Some(description)
    );

    value["queues"]["reviews"]["label"] = json!("Reviews\u{202e}");
    let Err(ConfigLoadError::Refused(report)) =
        CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
    else {
        panic!("a genuine display label must still be refused");
    };
    assert!(report
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.path == "/queues/reviews/label"));
}

#[test]
fn programmatic_project_check_enforces_display_text() {
    const EXAMPLE: &str = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/casework/examples/multi-stage-routing-clocks/casework.yaml"
    ));
    let mut project = CaseworkProject::read("casework.yaml", EXAMPLE.as_bytes())
        .unwrap()
        .value;
    project.task_templates.push(
        serde_json::from_value(json!({
            "id":"summary","version":"1","label":"Prepare summary",
            "eligibleTeams":["regional-team"],"eligibleProfiles":["staff"],
            "source":"regional-register","reviewPolicies":["regional-review"],
            "agent":{"issuer":"https://agent.example","subject":"summary-agent"},
            "client":"summary-client","resource":"urn:registry:records",
            "scopes":["records:get"],"purpose":"prepare-summary",
            "bounds":{"type":"breg","permissions":[{"collection":"records","operations":["get"]}]},
            "subjects":{},"lifetimeSeconds":900
        }))
        .unwrap(),
    );

    let refused = "Refused\u{202e}".to_owned();
    project.queues[0].label.clone_from(&refused);
    project.teams[0].label.clone_from(&refused);
    project.review_policies[0].outcomes[0]
        .label
        .clone_from(&refused);
    project.review_policies[0].routing[0]
        .because
        .clone_from(&refused);
    project.task_templates[0].label.clone_from(&refused);
    let stage_clock = project
        .clocks
        .iter_mut()
        .find_map(|clock| match clock {
            ClockPolicy::Stage { steps, .. } => Some(steps),
            ClockPolicy::Subject { .. } => None,
        })
        .expect("the example has a stage clock");
    stage_clock[0].because.clone_from(&refused);

    let findings = project.findings();
    for path in [
        "/queues/northern-review/label",
        "/teams/regional-team/label",
        "/reviewPolicies/regional-review/outcomes/approved/label",
        "/reviewPolicies/regional-review/routing/0/because",
        "/taskTemplates/summary/label",
        "/clocks/review-deadline/steps/0/because",
    ] {
        assert_eq!(
            findings
                .iter()
                .filter(|finding| finding.pointer == path)
                .count(),
            1,
            "expected one DisplayText finding at {path}: {findings:#?}"
        );
    }

    let multilingual = "می\u{200c}خواهم العربية \u{200f}Latin".to_owned();
    project.queues[0].label.clone_from(&multilingual);
    project.teams[0].label.clone_from(&multilingual);
    project.review_policies[0].outcomes[0]
        .label
        .clone_from(&multilingual);
    project.review_policies[0].routing[0]
        .because
        .clone_from(&multilingual);
    project.task_templates[0].label.clone_from(&multilingual);
    let stage_clock = project
        .clocks
        .iter_mut()
        .find_map(|clock| match clock {
            ClockPolicy::Stage { steps, .. } => Some(steps),
            ClockPolicy::Subject { .. } => None,
        })
        .expect("the example has a stage clock");
    stage_clock[0].because.clone_from(&multilingual);
    project
        .check()
        .expect("multilingual display text remains valid");
}

#[test]
fn programmatic_project_check_refuses_separator_lookalike_definitions() {
    let mut project = decode(project_value());
    project
        .queues
        .iter_mut()
        .find(|queue| queue.id == "reviews")
        .unwrap()
        .id = "review-queue".to_owned();
    project
        .queues
        .iter_mut()
        .find(|queue| queue.id == "north")
        .unwrap()
        .id = "review_queue".to_owned();
    project.teams[0].serves = vec!["review-queue".to_owned(), "review_queue".to_owned()];

    let policy = &mut project.review_policies[0];
    policy.stages[0].queue = "review-queue".to_owned();
    policy.stages[0].id = "first-stage".to_owned();
    let mut second_stage = policy.stages[0].clone();
    second_stage.id = "first_stage".to_owned();
    policy.stages.push(second_stage);

    let error = project
        .check()
        .expect_err("separator-lookalike definitions are refused");
    for (code, pointer, related) in [
        (
            "casework.project.queue-id-collision",
            "/queues/review-queue",
            "/queues/review_queue",
        ),
        (
            "casework.review-policy.stage-id-collision",
            "/reviewPolicies/notice-review/stages/1/id",
            "/reviewPolicies/notice-review/stages/0/id",
        ),
    ] {
        let finding = error
            .findings()
            .iter()
            .find(|finding| finding.code == code)
            .unwrap_or_else(|| panic!("missing {code}: {error:#?}"));
        assert_eq!(finding.pointer, pointer);
        assert_eq!(finding.related.as_ref().unwrap().pointer, related);
    }
}

#[test]
fn routing_explanation_and_grant_label_are_presentation_only() {
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["routing"] = json!([{"id":"north","because":"Route notices locally","when":{"fields":{"region":{"equals":"north"}}},"queue":"north"}]);
    value["taskTemplates"] = templates(&task_template());
    let before = decode(value.clone())
        .compile_policy("notice-review")
        .unwrap();
    value["reviewPolicies"]["notice-review"]["routing"][0]["because"] =
        json!("Use the north queue");
    value["taskTemplates"]["summary"]["label"] = json!("Create a summary");
    let after = decode(value.clone())
        .compile_policy("notice-review")
        .unwrap();
    assert_eq!(before.binding(), after.binding());
    after.verify().unwrap();
    value["reviewPolicies"]["notice-review"]["routing"][0]["queue"] = json!("reviews");
    assert_ne!(
        before.binding(),
        decode(value)
            .compile_policy("notice-review")
            .unwrap()
            .binding()
    );
}

#[test]
fn clock_step_explanation_is_presentation_and_effect_is_behavior() {
    let mut value = project_value();
    value["calendars"] = json!({"office":{"timezone":"UTC","workingWeekdays":["monday"],"holidaySet":"office-holidays"}});
    value["clocks"] = json!({"decision-due":{"type":"stage","anchor":{"type":"stage-entered"},"calendar":"office","after":{"workingDays":1},"dueTime":"17:00","reminders":{},"steps":[{"id":"overdue","because":"Escalate an overdue review","at":"due","action":{"reassign":{"queue":"north"}}}]}});
    let before = decode(value.clone())
        .compile_policy("notice-review")
        .unwrap();
    value["clocks"]["decision-due"]["steps"][0]["because"] =
        json!("Move overdue reviews to the north queue");
    let after = decode(value.clone())
        .compile_policy("notice-review")
        .unwrap();
    assert_eq!(before.binding(), after.binding());
    assert_ne!(before.dependencies.clocks, after.dependencies.clocks);
    value["clocks"]["decision-due"]["steps"][0]["action"]["reassign"]["queue"] = json!("reviews");
    assert_ne!(
        before.binding(),
        decode(value)
            .compile_policy("notice-review")
            .unwrap()
            .binding()
    );
}

#[test]
fn every_outcome_states_whether_a_public_reason_is_given() {
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["outcomes"]["approved"]
        .as_object_mut()
        .unwrap()
        .remove("publicReason");
    assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["outcomes"]["approved"]["publicReason"] =
        json!("sometimes");
    assert!(CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap()).is_err());
    for rule in ["required", "optional", "none"] {
        let mut value = project_value();
        value["reviewPolicies"]["notice-review"]["outcomes"]["approved"]["publicReason"] =
            json!(rule);
        decode(value).compile_policy("notice-review").unwrap();
    }
}

#[test]
fn approval_decisions_name_an_approved_outcome_on_the_wire() {
    // A decision without `outcome` reaches the policy check, which refuses it
    // with the declared outcomes; the input check lets it through.
    let missing: ReviewTaskDecisionRequest =
        serde_json::from_value(json!({"decision":{"type":"approve"}})).unwrap();
    assert_eq!(
        missing.decision,
        DecisionKind::Approve {
            outcome: String::new(),
            public_reason: None,
        }
    );
    assert_eq!(missing.decision.check_input(), Ok(()));
    assert!(serde_json::from_value::<ReviewTaskDecisionRequest>(
        json!({"decision":{"type":"approve","outcome":"approved","reason":"private"}})
    )
    .is_err());
    let decoded: ReviewTaskDecisionRequest = serde_json::from_value(json!({
        "decision":{"type":"approve","outcome":"approved","publicReason":"Your registration is approved."}
    }))
    .unwrap();
    assert_eq!(
        decoded.decision,
        DecisionKind::Approve {
            outcome: "approved".into(),
            public_reason: Some("Your registration is approved.".into()),
        }
    );
    assert_eq!(
        serde_json::to_value(&decoded).unwrap(),
        json!({"decision":{"type":"approve","outcome":"approved","publicReason":"Your registration is approved."}})
    );
}

#[test]
fn a_producer_names_its_review_policies_in_its_findings() {
    let refused = |value: Value| {
        let Err(ConfigLoadError::Refused(report)) =
            CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
        else {
            panic!("the project must be refused");
        };
        report
    };
    let mut value = project_value();
    value["trustedProducers"]["notice-service"]["reviewPolicies"] = json!([]);
    assert!(refused(value)
        .diagnostics()
        .iter()
        .any(|item| item.code == "casework.review-producer.no-policies"
            && item.path == "/trustedProducers/notice-service/reviewPolicies"));
    let mut value = project_value();
    value["trustedProducers"]["notice-service"]["reviewPolicies"] =
        json!(["notice-review", "notice-review"]);
    assert!(refused(value)
        .diagnostics()
        .iter()
        .any(|item| item.code == "casework.review-producer.duplicate-policy"));
}

#[test]
fn a_producer_names_its_receipt_retention_in_its_findings() {
    let retention = "/trustedProducers/notice-service/retention/receiptRetentionDays";
    let mut project = CaseworkProject::from_slice(&serde_json::to_vec(&project_value()).unwrap())
        .expect("the fixture project loads");
    // The reader bounds the value first; the model check holds the same bound
    // for a project built in code.
    project.trusted_producers[0]
        .retention
        .receipt_retention_days = 0;
    assert!(project.findings().iter().any(|finding| finding.code
        == "casework.review-producer.receipt-retention-out-of-range"
        && finding.pointer == retention));
    let mut value = project_value();
    value["trustedProducers"]["notice-service"]["retention"]["receiptRetentionDays"] = json!(31);
    let Err(ConfigLoadError::Refused(report)) =
        CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
    else {
        panic!("the project must be refused");
    };
    assert!(report.diagnostics().iter().any(|item| item.code
        == "casework.review-producer.receipt-retention-exceeds-result-retention"
        && item.path == retention));
}

#[test]
fn a_stage_that_asks_needs_every_producer_of_the_policy_to_read_asks() {
    let mut value = project_value();
    value["reviewPolicies"]["notice-review"]["stages"][0]["asks"] = json!({});
    let Err(ConfigLoadError::Refused(report)) =
        CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
    else {
        panic!("the project must be refused");
    };
    assert!(report
        .diagnostics()
        .iter()
        .any(|item| item.code == "casework.review-producer.asks-not-read"
            && item.path == "/trustedProducers/notice-service/readsAsks"));

    value["trustedProducers"]["notice-service"]["readsAsks"] = json!(true);
    CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
        .expect("a producer that reads asks may submit to a policy that asks");
}

#[test]
fn a_producer_that_does_not_read_asks_is_named_once_however_many_policies_ask() {
    let mut value = project_value();
    let mut second = value["reviewPolicies"]["notice-review"].clone();
    second["label"] = json!("notice review copy");
    value["reviewPolicies"]["notice-review"]["stages"][0]["asks"] = json!({});
    second["stages"][0]["asks"] = json!({});
    value["reviewPolicies"]["notice-review-copy"] = second;
    value["trustedProducers"]["notice-service"]["reviewPolicies"] =
        json!(["notice-review", "notice-review-copy"]);
    let Err(ConfigLoadError::Refused(report)) =
        CaseworkProject::from_slice(&serde_json::to_vec(&value).unwrap())
    else {
        panic!("the project must be refused");
    };
    let named = report
        .diagnostics()
        .iter()
        .filter(|item| item.code == "casework.review-producer.asks-not-read")
        .count();
    assert_eq!(named, 1);
}

const INBOX_CONTINUATION_FLOOR_REASON: &str = "rechecking a current continuation anchor uses one source read and the next current task needs another";

#[test]
fn inbox_budgets_enforce_continuation_floor_across_project_and_sealed_decoding() {
    let empty_schemas = std::collections::BTreeMap::new();

    // Omitted inbox uses the unchanged defaults.
    let omitted = decode(project_value());
    assert_eq!(omitted.inbox, InboxPolicy::default());
    assert_eq!(omitted.inbox.default_page_size, 25);
    assert_eq!(omitted.inbox.maximum_candidate_scan, 100);
    assert_eq!(omitted.inbox.maximum_source_reads, 25);
    assert_eq!(omitted.inbox.maximum_concurrent_source_reads, 4);
    assert_eq!(omitted.inbox.page_deadline_milliseconds, 2_000);

    // Floor 2 with a one-row page and upper edge 10000 succeed for both authored and sealed decoding.
    for (page, scan, reads) in [(1, 2, 2), (100, 10_000, 10_000)] {
        let mut authored = project_value();
        authored["inbox"] = json!({
            "defaultPageSize": page,
            "maximumCandidateScan": scan,
            "maximumSourceReads": reads,
        });
        let loaded = decode(authored.clone());
        assert_eq!(loaded.inbox.default_page_size, page);
        assert_eq!(loaded.inbox.maximum_candidate_scan, scan);
        assert_eq!(loaded.inbox.maximum_source_reads, reads);

        authored["apiVersion"] = json!(SEALED_V052_PROJECT_API_VERSION);
        let sealed = CaseworkProject::read_sealed_with_schemas(
            CASEWORK_PROJECT_FILE,
            &serde_json::to_vec(&authored).unwrap(),
            &empty_schemas,
        )
        .expect("valid inbox bounds read through sealed decoding")
        .value;
        assert_eq!(sealed.inbox, loaded.inbox);
    }

    // 0, 1, and 10001 are refused with config.out-of-range, standard bounds, location, and anchor reason.
    for (field, pointer) in [
        ("maximumSourceReads", "/inbox/maximumSourceReads"),
        ("maximumCandidateScan", "/inbox/maximumCandidateScan"),
    ] {
        for invalid in [0_u64, 1, 10_001] {
            let mut value = project_value();
            value["inbox"] = json!({
                "defaultPageSize": 1,
                "maximumCandidateScan": 2,
                "maximumSourceReads": 2,
            });
            value["inbox"][field] = json!(invalid);

            let yaml = serde_norway::to_string(&value).unwrap();
            let authored_report = CaseworkProject::read("casework.yaml", yaml.as_bytes())
                .expect_err("authored decoding refuses out-of-range inbox budget");
            let mut sealed_value = value.clone();
            sealed_value["apiVersion"] = json!(SEALED_V052_PROJECT_API_VERSION);
            let sealed_report = CaseworkProject::read_sealed_with_schemas(
                "sealed/casework.yaml",
                &serde_json::to_vec(&sealed_value).unwrap(),
                &empty_schemas,
            )
            .expect_err("sealed decoding refuses out-of-range inbox budget");

            for (expected_file, report) in [
                ("casework.yaml", authored_report),
                ("sealed/casework.yaml", sealed_report),
            ] {
                let diagnostic = report
                    .diagnostics()
                    .iter()
                    .find(|item| item.path == pointer)
                    .unwrap_or_else(|| panic!("{field}={invalid}: {report:?}"));
                assert_eq!(diagnostic.code, "config.out-of-range");
                assert!(
                    diagnostic.message.contains("from 2 to 10000"),
                    "{}",
                    diagnostic.message
                );
                assert!(
                    diagnostic.message.contains(INBOX_CONTINUATION_FLOOR_REASON),
                    "{}",
                    diagnostic.message
                );
                assert_eq!(
                    diagnostic.suggested_action,
                    "Write a whole number from 2 to 10000."
                );
                let source = diagnostic.source.as_ref().expect("source location kept");
                assert_eq!(source.file, expected_file);
                assert!(source.line.is_some() && source.column.is_some());
            }
        }
    }

    // Unrelated diagnostics and unrelated inbox fields keep standard messages without the anchor note.
    let mut mixed_yaml = serde_norway::to_string(&project_value()).unwrap();
    let base_lines = mixed_yaml.lines().count();
    mixed_yaml.push_str("inbox:\n  extraBudget: 1\n  defaultPageSize: 1\n  maximumCandidateScan: 2\n  maximumSourceReads: 1\n");
    let mixed_report = CaseworkProject::read("casework.yaml", mixed_yaml.as_bytes())
        .expect_err("unknown key and out-of-range read budget are both reported");
    let unknown = mixed_report
        .diagnostics()
        .iter()
        .find(|item| item.code == "config.unknown-key" && item.path == "/inbox/extraBudget")
        .expect("unknown key diagnostic preserved");
    assert!(!unknown.message.contains(INBOX_CONTINUATION_FLOOR_REASON));
    let out_of_range = mixed_report
        .diagnostics()
        .iter()
        .find(|item| item.code == "config.out-of-range" && item.path == "/inbox/maximumSourceReads")
        .expect("out-of-range diagnostic enriched");
    assert!(out_of_range
        .message
        .contains(INBOX_CONTINUATION_FLOOR_REASON));
    let source = out_of_range.source.as_ref().expect("exact YAML location");
    assert_eq!(source.file, "casework.yaml");
    assert_eq!(source.line, Some(base_lines + 5));
    assert_eq!(source.column, Some(23));

    let mut wrong_type = project_value();
    wrong_type["inbox"] = json!({"maximumSourceReads": "1"});
    let wrong_type_report =
        CaseworkProject::read("casework.yaml", &serde_json::to_vec(&wrong_type).unwrap())
            .expect_err("quoted integer is refused as config.expected-integer");
    assert!(wrong_type_report.diagnostics().iter().any(|item| {
        item.code == "config.expected-integer"
            && item.path == "/inbox/maximumSourceReads"
            && !item.message.contains(INBOX_CONTINUATION_FLOOR_REASON)
    }));

    for (field, invalid, pointer, expected_bounds) in [
        (
            "defaultPageSize",
            0_u64,
            "/inbox/defaultPageSize",
            "from 1 to 100",
        ),
        (
            "maximumConcurrentSourceReads",
            0,
            "/inbox/maximumConcurrentSourceReads",
            "from 1 to 32",
        ),
        (
            "pageDeadlineMilliseconds",
            99,
            "/inbox/pageDeadlineMilliseconds",
            "from 100 to 30000",
        ),
    ] {
        let mut unrelated = project_value();
        unrelated["inbox"] = json!({ field: invalid });
        let report =
            CaseworkProject::read("casework.yaml", &serde_json::to_vec(&unrelated).unwrap())
                .expect_err("unrelated out-of-range inbox field is refused");
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|item| item.path == pointer)
            .unwrap_or_else(|| panic!("{field}={invalid}: {report:?}"));
        assert_eq!(diagnostic.code, "config.out-of-range");
        assert!(diagnostic.message.contains(expected_bounds));
        assert!(!diagnostic.message.contains(INBOX_CONTINUATION_FLOOR_REASON));
    }

    // Cross-field checks remain enforced.
    for (inbox, pointer, related_pointer) in [
        (
            json!({"defaultPageSize": 3, "maximumCandidateScan": 2, "maximumSourceReads": 2}),
            "/inbox/maximumCandidateScan",
            "/inbox/defaultPageSize",
        ),
        (
            json!({"defaultPageSize": 1, "maximumCandidateScan": 2, "maximumSourceReads": 3}),
            "/inbox/maximumSourceReads",
            "/inbox/maximumCandidateScan",
        ),
        (
            json!({"maximumCandidateScan": 2, "maximumSourceReads": 2}),
            "/inbox/maximumCandidateScan",
            "/inbox/defaultPageSize",
        ),
        (
            json!({"defaultPageSize": 1, "maximumCandidateScan": 2}),
            "/inbox/maximumSourceReads",
            "/inbox/maximumCandidateScan",
        ),
    ] {
        let mut coupled = project_value();
        coupled["inbox"] = inbox;
        let report = CaseworkProject::read("casework.yaml", &serde_json::to_vec(&coupled).unwrap())
            .expect_err("inconsistent inbox bounds are refused");
        let diagnostic = report
            .diagnostics()
            .iter()
            .find(|item| item.code == "casework.inbox.inconsistent-bounds" && item.path == pointer)
            .unwrap_or_else(|| panic!("expected inconsistent-bounds at {pointer}: {report:?}"));
        assert!(diagnostic
            .related
            .iter()
            .any(|note| note.path == related_pointer));
    }
}

#[test]
fn programmatic_inbox_check_enforces_continuation_and_coupled_bounds() {
    let base = decode(project_value());

    for (page, scan, reads) in [(1, 2, 2), (100, 10_000, 10_000)] {
        let mut project = base.clone();
        project.inbox.default_page_size = page;
        project.inbox.maximum_candidate_scan = scan;
        project.inbox.maximum_source_reads = reads;
        assert_eq!(project.check(), Ok(()));
    }

    for invalid in [0, 1, 10_001] {
        let scan_for_bad_reads = if invalid > 10_000 { 10_000 } else { 2 };
        for (scan, reads, pointer) in [
            (scan_for_bad_reads, invalid, "/inbox/maximumSourceReads"),
            (invalid, 2, "/inbox/maximumCandidateScan"),
        ] {
            let mut project = base.clone();
            project.inbox.default_page_size = 1;
            project.inbox.maximum_candidate_scan = scan;
            project.inbox.maximum_source_reads = reads;
            let error = project
                .check()
                .expect_err("programmatic check refuses out-of-range inbox budget");
            let finding = error
                .findings()
                .iter()
                .find(|item| item.code == "casework.inbox.out-of-range" && item.pointer == pointer)
                .unwrap_or_else(|| panic!("{pointer}={invalid}: {error:?}"));
            assert!(finding.message.contains("from 2 to 10000"));
            assert!(finding.message.contains(INBOX_CONTINUATION_FLOOR_REASON));
        }
    }

    let mut unrelated = base.clone();
    unrelated.inbox.default_page_size = 0;
    unrelated.inbox.maximum_concurrent_source_reads = 0;
    unrelated.inbox.page_deadline_milliseconds = 99;
    let error = unrelated
        .check()
        .expect_err("programmatic check keeps unrelated inbox bounds");
    for pointer in [
        "/inbox/defaultPageSize",
        "/inbox/maximumConcurrentSourceReads",
        "/inbox/pageDeadlineMilliseconds",
    ] {
        let finding = error
            .findings()
            .iter()
            .find(|item| item.code == "casework.inbox.out-of-range" && item.pointer == pointer)
            .unwrap_or_else(|| panic!("missing finding at {pointer}: {error:?}"));
        assert!(!finding.message.contains(INBOX_CONTINUATION_FLOOR_REASON));
    }

    let mut coupled = base.clone();
    coupled.inbox.default_page_size = 3;
    coupled.inbox.maximum_candidate_scan = 2;
    coupled.inbox.maximum_source_reads = 3;
    let error = coupled
        .check()
        .expect_err("programmatic check enforces coupled inbox bounds");
    assert!(error.findings().iter().any(|item| {
        item.code == "casework.inbox.inconsistent-bounds"
            && item.pointer == "/inbox/maximumCandidateScan"
    }));
    assert!(error.findings().iter().any(|item| {
        item.code == "casework.inbox.inconsistent-bounds"
            && item.pointer == "/inbox/maximumSourceReads"
    }));
}

/// A closure as the v0.60.0 release stored it: its compiled closure, as
/// PostgreSQL `jsonb` returns it. Stored once and never regenerated.
const RELEASED_CLOSURE: &str = include_str!(
    "../../registry-casework/tests/fixtures/v0.60.0-stored-closure/policy-snapshot.json"
);

fn released_closure() -> Value {
    serde_json::from_str(RELEASED_CLOSURE).unwrap()
}

#[test]
fn a_closure_the_previous_release_stored_reads_under_its_recorded_digest() {
    let document = released_closure();
    assert!(document.get("format").is_none());
    // The document holds what jsonb respells: a decimal, a number written
    // with an exponent and text outside ASCII.
    assert!(RELEASED_CLOSURE.contains(r#""maximum": 1500"#));
    assert!(RELEASED_CLOSURE.contains("Résumé"));
    let closure = ReviewPolicyClosure::from_stored(&document).unwrap();
    assert_eq!(closure.format, ReviewPolicyClosureFormat::V1);
    assert_eq!(closure.stages.len(), 2);
    assert!(closure.stages[0].exclude_initiator);
    assert_eq!(
        json!(closure.identity.digest),
        document["identity"]["digest"]
    );
    closure.verify().unwrap();
}

#[test]
fn an_unknown_member_anywhere_in_a_stored_closure_is_refused_by_name() {
    fn visit(value: &Value, at: &mut Vec<String>, found: &mut Vec<Vec<String>>) {
        // Schemas and maps keyed by an authored name are the only open objects.
        const OPEN: [&str; 6] = [
            "displaySchema",
            "resultSchema",
            "fields",
            "subjects",
            "serviceProfiles",
            "disclosures",
        ];
        match value {
            Value::Object(members) => {
                found.push(at.clone());
                for (name, member) in members {
                    if !OPEN.contains(&name.as_str()) {
                        at.push(name.clone());
                        visit(member, at, found);
                        at.pop();
                    }
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    at.push(index.to_string());
                    visit(item, at, found);
                    at.pop();
                }
            }
            _ => {}
        }
    }
    let mut value = source_value();
    value["reviewPolicies"]["notice-review"]["routing"] = json!([{"id":"north","because":"Review north notices locally","when":{"fields":{"region":{"equals":"north"}}},"queue":"north"}]);
    value["contextProviders"]["notice-context"]["capabilities"] = json!([
        "human-display",
        "service-status",
        "routing-context",
        "task-grant-context"
    ]);
    value["contextProviders"]["notice-context"]["serviceProfiles"] = json!({"service-status":"status-reader","routing-context":"routing-reader","task-grant-context":"grant-reader"});
    value["calendars"] = json!({"office":{"timezone":"UTC","workingWeekdays":["monday"],"holidaySet":"office-holidays"}});
    value["clocks"]["overdue"] = json!({"type":"stage","anchor":{"type":"stage-entered"},"calendar":"office","after":{"workingDays":2},"dueTime":"17:00","atRisk":{"before":{"workingDays":1}},"reminders":{"soon":{"before":{"workingDays":1}}},"steps":[{"id":"overdue","because":"Escalate an overdue review","at":"due","action":{"reassign":{"queue":"north"}}}]});
    value["reviewPolicies"]["notice-review"]["clocks"] = json!(["decision-due", "overdue"]);
    value["reviewPolicies"]["notice-review"]["stages"][0]["asks"] =
        json!({"answerWithin": {"hours": 72}, "pauseClocks": true});
    value["taskTemplates"] = templates(&task_template());
    value["trustedProducers"]["notice-service"]["readsAsks"] = json!(true);
    value["trustedProducers"]["notice-service"]["completion"] =
        json!({"destinationId":"notices","recipientBinding":"notice-service"});
    let current = serde_json::to_value(decode(value).compile_policy("notice-review").unwrap());
    for document in [released_closure(), current.unwrap()] {
        ReviewPolicyClosure::from_stored(&document).unwrap();
        let mut objects = Vec::new();
        visit(&document, &mut Vec::new(), &mut objects);
        assert!(objects.len() > 12, "{objects:?}");
        for path in objects {
            let mut changed = document.clone();
            let mut target = &mut changed;
            for step in &path {
                target = match step.parse::<usize>() {
                    Ok(index) => &mut target[index],
                    Err(_) => &mut target[step.as_str()],
                };
            }
            target["requireSecondOffice"] = json!(true);
            match ReviewPolicyClosure::from_stored(&changed) {
                Err(StoredClosureError::Unreadable(_)) => {}
                other => panic!("an unknown member under {path:?} was not refused: {other:?}"),
            }
        }
    }
    let mut document = released_closure();
    document["stages"][0]["requireSecondOffice"] = json!(true);
    assert_eq!(
        ReviewPolicyClosure::from_stored(&document)
            .unwrap_err()
            .to_string(),
        "its stored policy holds something this release does not read: unknown field `requireSecondOffice`"
    );
}

#[test]
fn an_unknown_or_relabelled_stored_form_is_refused() {
    let current = serde_json::to_value(
        decode(project_value())
            .compile_policy("notice-review")
            .unwrap(),
    )
    .unwrap();
    assert_eq!(current["format"], "registry-casework-review-policy/v2");
    let mut later = current.clone();
    later["format"] = json!("registry-casework-review-policy/v999");
    assert_eq!(
        ReviewPolicyClosure::from_stored(&later)
            .unwrap_err()
            .to_string(),
        "its stored policy uses the format registry-casework-review-policy/v999, which this release does not read"
    );
    let mut unnamed = current;
    unnamed.as_object_mut().unwrap().remove("format");
    assert_eq!(
        ReviewPolicyClosure::from_stored(&unnamed),
        Err(StoredClosureError::DigestMismatch)
    );
}

#[test]
fn configuration_a_policy_does_not_use_leaves_its_digest_alone() {
    let before = decode(project_value())
        .compile_policy("notice-review")
        .unwrap();
    let digest = |value: Value| {
        decode(value)
            .compile_policy("notice-review")
            .unwrap()
            .identity
            .digest
    };
    let mut queue = project_value();
    queue["queues"]["archive"] = json!({"label":"Archive"});
    queue["teams"]["review-team"]["serves"] = json!(["reviews", "north", "archive"]);
    queue["teams"]["archive-team"] = json!({"label":"Archive team","serves":["archive"],"memberProfiles":["archivist"],"supervisorProfiles":["supervisor"]});
    queue["accessProfiles"]["archivist"] = json!({"actsAs":"staff","principalClaim":"principal","requiredScopes":["casework:archive"]});
    assert_eq!(digest(queue), before.identity.digest);
    let mut inbox = project_value();
    inbox["inbox"] = json!({"defaultPageSize": 7});
    assert_eq!(digest(inbox), before.identity.digest);
    let mut policy = project_value();
    let mut other = policy["reviewPolicies"]["notice-review"].clone();
    other["version"] = json!("9");
    policy["reviewPolicies"]["other-review"] = other;
    policy["trustedProducers"]["notice-service"]["reviewPolicies"] =
        json!(["notice-review", "other-review"]);
    assert_eq!(digest(policy), before.identity.digest);
}

#[test]
fn everything_that_decides_who_may_approve_moves_the_digest() {
    let mut original = project_value();
    original["accessProfiles"]["second-reviewer"] =
        json!({"actsAs":"staff","principalClaim":"principal","requiredScopes":["casework:second"]});
    let digest = |value: Value| {
        decode(value)
            .compile_policy("notice-review")
            .unwrap()
            .identity
            .digest
    };
    let before = digest(original.clone());
    let stage = "/reviewPolicies/notice-review/stages/0";
    for (pointer, member, changed) in [
        (stage, "requiredApprovals", json!(1)),
        (stage, "excludeInitiator", json!(false)),
        (stage, "excludePreviousStageReviewers", json!(true)),
        (stage, "decidingProfiles", json!(["second-reviewer"])),
        (stage, "queue", json!("north")),
        (stage, "negativeDecisions", json!("settle")),
        (
            "/accessProfiles/reviewer",
            "requiredScopes",
            json!(["casework:other"]),
        ),
        (
            "/teams/review-team",
            "memberProfiles",
            json!(["reviewer", "second-reviewer"]),
        ),
        (
            "/trustedProducers/notice-service",
            "trustedInitiatorIssuer",
            json!("https://other.example"),
        ),
        (
            "/trustedProducers/notice-service",
            "subject",
            json!("another-service"),
        ),
    ] {
        let mut value = original.clone();
        value.pointer_mut(pointer).unwrap()[member] = changed.clone();
        if member == "negativeDecisions" {
            // `settle` is the default, so this one member must not move it.
            assert_eq!(digest(value), before, "{member}");
        } else {
            assert_ne!(digest(value), before, "{pointer}/{member}");
        }
    }
    // Every person profile shares one principal claim, so it changes for all.
    let mut claim = original.clone();
    for profile in ["reviewer", "supervisor", "administrator", "second-reviewer"] {
        claim["accessProfiles"][profile]["principalClaim"] = json!("person_id");
    }
    claim["trustedProducers"]["notice-service"]["trustedInitiatorPrincipalClaim"] =
        json!("person_id");
    assert_ne!(digest(claim), before);
}

#[test]
fn named_required_answers_must_match_the_pinned_office_work() {
    let project = CaseworkProject::from_slice(include_bytes!(
        "../../../products/casework/examples/municipal-review-cross-office/casework.yaml"
    ))
    .unwrap();
    let mut value = serde_json::to_value(project).unwrap();
    let policies = &mut value["reviewPolicies"];
    let mut answers = policies["street_event"]
        .as_object_mut()
        .unwrap()
        .remove("requiredAnswers")
        .unwrap();
    policies["fire_safety"]["displaySchema"]["x-registry-office"] =
        json!({"procedure":"permit","step":"inspect","corrections":true});
    let pin = decode(value.clone()).compile_policy("fire_safety").unwrap();
    answers["fire_safety"]["digest"] = json!(pin.identity.digest);
    // A whole-policy reference does not constrain the work.
    value["reviewPolicies"]["street_event"]["requiredAnswers"] = answers;
    decode(value.clone()).check().unwrap();

    let answers = &mut value["reviewPolicies"]["street_event"]["requiredAnswers"];
    answers["inspection"] = json!({
        "version":pin.identity.version, "digest":pin.identity.digest, "outcome":"found",
        "from":{"policy":"fire_safety","procedure":"permit","step":"inspect","untimed":true}
    });
    answers.as_object_mut().unwrap().remove("fire_safety");
    // An answer policy without office controls can serve any named work.
    answers["public_places"]["from"] =
        json!({"policy":"public_places","procedure":"permit","step":"reserve"});
    let approval = decode(value.clone())
        .compile_policy("street_event")
        .unwrap();
    let stored = serde_json::to_value(approval).unwrap();
    assert!(stored["requiredAnswers"]["inspection"]
        .get("expiresAfterSeconds")
        .is_none());
    for field in ["procedure", "step"] {
        let mut wrong = value.clone();
        wrong["reviewPolicies"]["street_event"]["requiredAnswers"]["inspection"]["from"][field] =
            json!("other");
        let Err(report) =
            CaseworkProject::read("casework.json", &serde_json::to_vec(&wrong).unwrap())
        else {
            panic!("accepted a mismatched office {field}");
        };
        let [finding] = report.diagnostics() else {
            panic!("expected one finding for {field}: {report:?}");
        };
        assert_eq!(
            finding.code,
            "casework.review-policy.unavailable-required-answer"
        );
        assert_eq!(
            finding.path,
            "/reviewPolicies/street_event/requiredAnswers/inspection"
        );
    }
}

#[test]
fn required_answers_pin_the_answer_policies_and_leave_prior_closures_unchanged() {
    let project = CaseworkProject::from_slice(include_bytes!(
        "../../../products/casework/examples/municipal-review-cross-office/casework.yaml"
    ))
    .unwrap();
    let old = CaseworkProject::from_slice(include_bytes!(
        "../../../products/casework/examples/municipal-review/casework.yaml"
    ))
    .unwrap();
    let fire = project.compile_policy("fire_safety").unwrap();
    assert_eq!(fire, old.compile_policy("fire_safety").unwrap());
    let approval = project.compile_policy("street_event").unwrap();
    approval.verify().unwrap();
    let stored = serde_json::to_value(&approval).unwrap();
    assert_eq!(stored["format"], "registry-casework-review-policy/v3");
    assert_eq!(
        stored["requiredAnswers"]["fire_safety"]["digest"],
        json!(fire.identity.digest)
    );
    assert_eq!(ReviewPolicyClosure::from_stored(&stored).unwrap(), approval);
    let mut wrong = stored.clone();
    wrong["requiredAnswers"]["fire_safety"]["outcome"] = json!("unable");
    assert!(ReviewPolicyClosure::from_stored(&wrong).is_err());
    let source = serde_json::to_value(&project).unwrap();
    for (path, value) in [
        (
            "/street_event/requiredAnswers/fire_safety/version",
            json!("2"),
        ),
        (
            "/street_event/requiredAnswers/fire_safety/outcome",
            json!("unable"),
        ),
        (
            "/street_event/requiredAnswers/fire_safety/expiresAfterSeconds",
            json!([0]),
        ),
        (
            "/street_event/requiredAnswers/public_places/digest",
            json!(fire.identity.digest),
        ),
        ("/street_event/requiredAnswers", json!({})),
        ("/street_event/stages/0/excludeInitiator", json!(false)),
        (
            "/fire_safety/resultSchema/properties/capacity/maximum",
            json!(10001),
        ),
    ] {
        let mut invalid = source.clone();
        *invalid["reviewPolicies"].pointer_mut(path).unwrap() = value;
        let result = CaseworkProject::from_slice(&serde_json::to_vec(&invalid).unwrap());
        assert!(
            !matches!(result,Ok(project) if project.check().is_ok()),
            "{path}"
        );
    }
}

/// A single answer policy may serve two independently pinned roles. The
/// selected result fields are projected for signers only after owner checks.
fn grouped_answers() -> Value {
    let mut source = project_value();
    let mut answer = source["reviewPolicies"]["notice-review"].clone();
    answer["purpose"] = json!("answer");
    answer["stages"][0]["requiredApprovals"] = json!(1);
    answer["outcomes"] = json!({
        "clear":{"label":"Clear","settlement":"answered","reasonRequired":false,"publicReason":"none","resultRequired":true},
        "blocked":{"label":"Blocked","settlement":"answered","reasonRequired":false,"publicReason":"none"},
        "revisit":{"label":"Revisit","settlement":"answered","reasonRequired":false,"publicReason":"none"}
    });
    answer["resultSchema"] = json!({"type":"object","additionalProperties":false,
        "required":["finding"],"properties":{"finding":{"type":"string","maxLength":160}}});
    source["reviewPolicies"]["assessment"] = answer;
    source["trustedProducers"]["notice-service"]["reviewPolicies"] =
        json!(["assessment", "notice-review"]);
    let pin = decode(source.clone())
        .compile_policy("assessment")
        .unwrap()
        .binding();
    source["reviewPolicies"]["notice-review"]["answerRoles"] = json!({
        "file":{"policy":pin,"procedure":"check_file","step":"ask","cardinality":"one",
                "outcomes":["clear"],"question":{"title":"title"},"result":{"finding":"finding"}},
        "sites":{"policy":pin,"procedure":"visit","step":"ask","cardinality":"each",
                 "relationship":"sites","maximumItems":2,"outcomes":["clear"],
                 "question":{"title":"title"},"result":{"finding":"finding"},
                 "revisit":{"outcome":"revisit","maximumPasses":3}}
    });
    source
}

#[test]
fn answer_roles_bind_final_outcomes_and_bounded_revisits_in_the_reviewed_closure() {
    let source = grouped_answers();
    let project = decode(source.clone());
    project.check().unwrap();
    let approval = project.compile_policy("notice-review").unwrap();
    let stored = serde_json::to_value(&approval).unwrap();
    assert_eq!(stored["format"], "registry-casework-review-policy/v6");
    assert_eq!(
        stored["answerRoles"],
        source["reviewPolicies"]["notice-review"]["answerRoles"]
    );
    assert_eq!(ReviewPolicyClosure::from_stored(&stored).unwrap(), approval);
    let mut changed = stored;
    changed["answerRoles"]["sites"]["maximumItems"] = json!(1);
    assert!(ReviewPolicyClosure::from_stored(&changed).is_err());
    let mut new_source = source.clone();
    new_source["reviewPolicies"]["notice-review"]["answerRoles"]["sites"]["maximumItems"] =
        json!(1);
    let replacement = decode(new_source).compile_policy("notice-review").unwrap();
    assert_ne!(approval.binding(), replacement.binding());
    for (path, value) in [
        ("/notice-review/answerRoles", json!({})),
        (
            "/notice-review/answerRoles/sites/policy/version",
            json!("2"),
        ),
        (
            "/notice-review/answerRoles/sites/policy/id",
            json!("notice-review"),
        ),
        ("/notice-review/answerRoles/sites/cardinality", json!("one")),
        ("/notice-review/answerRoles/sites/relationship", json!("")),
        ("/notice-review/answerRoles/sites/maximumItems", json!(0)),
        ("/notice-review/answerRoles/sites/maximumItems", json!(65)),
        ("/notice-review/answerRoles/sites/outcomes", json!([])),
        (
            "/notice-review/answerRoles/sites/outcomes",
            json!(["clear", "clear"]),
        ),
        (
            "/notice-review/answerRoles/sites/outcomes",
            json!(["unknown"]),
        ),
        (
            "/notice-review/answerRoles/sites/revisit/outcome",
            json!("clear"),
        ),
        (
            "/notice-review/answerRoles/sites/revisit/outcome",
            json!("unknown"),
        ),
        (
            "/notice-review/answerRoles/sites/revisit/maximumPasses",
            json!(1),
        ),
        ("/notice-review/answerRoles/file/cardinality", json!("each")),
        ("/notice-review/answerRoles/file/procedure", json!("visit")),
        (
            "/notice-review/answerRoles/file/result",
            json!({"unknown":"finding"}),
        ),
        (
            "/notice-review/answerRoles/file/question",
            json!({"title":"unknown"}),
        ),
        ("/notice-review/stages/0/excludeInitiator", json!(false)),
        ("/assessment/stages/0/excludeInitiator", json!(false)),
        (
            "/assessment/resultSchema/properties/finding/maxLength",
            json!(159),
        ),
    ] {
        let mut invalid = source.clone();
        *invalid["reviewPolicies"].pointer_mut(path).unwrap() = value;
        let result = CaseworkProject::from_slice(&serde_json::to_vec(&invalid).unwrap());
        assert!(
            !matches!(result,Ok(project) if project.check().is_ok()),
            "{path}"
        );
    }
}

#[test]
fn answer_role_names_cannot_differ_only_in_their_separator() {
    let mut project = decode(grouped_answers());
    let policy = project
        .review_policies
        .iter_mut()
        .find(|p| p.id == "notice-review")
        .unwrap();
    let role = policy.answer_roles.remove("file").unwrap();
    policy.answer_roles.insert("assigned-file".into(), role);
    let role = policy.answer_roles.remove("sites").unwrap();
    policy.answer_roles.insert("assigned_file".into(), role);
    assert!(project.findings().iter().any(|finding| finding.code
        == "casework.review-policy.answer-role-id-collision"
        && finding.pointer == "/reviewPolicies/notice-review/answerRoles/assigned_file"));
}
