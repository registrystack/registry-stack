// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_review_protocol::ReviewRequestAccepted;
use uuid::Uuid;

pub(crate) mod run_case;

#[test]
fn one_form_uses_only_the_authorized_subset_of_the_frozen_tree() {
    let row = json!({"type":"collection","basis":"confirmed","maximumItems":3,"maximumBytes":4096,
    "identity":"building","items":{
       "building":{"type":"reference","basis":"confirmed"},
       "name":{"type":"string","basis":"confirmed","maximumLength":24},
       "exits":{"type":"collection","basis":"confirmed","identity":"exit",
           "maximumItems":2,"maximumBytes":256,"items":{
               "exit":{"type":"reference","basis":"confirmed"},
               "label":{"type":"string","maximumLength":24,"basis":"confirmed"}
           }}
    }});
    let source: Field = serde_json::from_value(row.clone()).unwrap();
    let mut schema = row;
    schema.as_object_mut().unwrap().remove("identity");
    schema["items"].as_object_mut().unwrap().remove("building");
    let exits = &mut schema["items"]["exits"];
    exits.as_object_mut().unwrap().remove("identity");
    exits["items"].as_object_mut().unwrap().remove("exit");
    let target: Field = serde_json::from_value(schema).unwrap();
    let a = Uuid::new_v4();
    let b = Uuid::new_v4();
    let c = Uuid::new_v4();
    let raw = json!([
        {"building":a, "name":"A", "exits":[{"exit":"1","label":"A1"},{"exit":"2","label":"A2"}]},
        {"building":b, "name":"B", "exits":[{"exit":"1","label":"B1"}]},
        {"building":c, "name":"C", "exits":[]}
    ]);
    let display = json!([
        {"name":"A", "exits":[{"label":"A1"},{"label":"A2"}]},
        {"name":"B", "exits":[{"label":"B1"}]},
        {"name":"C", "exits":[]}
    ]);
    let proof = json!({"output":{"buildings":raw}, "evidence":{
        "snapshot":"pinned","projectionDigest":digest(&raw).unwrap(),"pages":3,"bytes":4096,
        "members":[{"recordId":a,"revision":3},{"recordId":b,"revision":4},{"recordId":c,"revision":7}]
    }});
    let check = |data: &Value, shown: &Value| {
        nested::matches_projection(&source, &target, data, "buildings", Some(shown))
    };
    check(&proof, &display).unwrap();
    assert!(check(&proof, &raw).is_err());
    let mut mixed = display.clone();
    mixed[1]["exits"][0] = display[0]["exits"][0].clone();
    assert!(check(&proof, &mixed).is_err());
    for (path, value) in [
        ("/evidence/snapshot", json!("")),
        ("/evidence/members/1/recordId", json!(a)),
        ("/evidence/members/0/revision", json!(0)),
        ("/output/buildings/0/exits/0/label", json!("new")),
        ("/output/buildings/0/exits/1/exit", json!("1")),
        ("/evidence/pages", json!(0)),
    ] {
        let mut bad = proof.clone();
        *bad.pointer_mut(path).unwrap() = value;
        assert!(check(&bad, &display).is_err(), "{path}");
    }
    let bytes = registry_platform_canonical_json::canonicalize_json(&raw)
        .unwrap()
        .len();
    let mut bounded = source;
    bounded.maximum_bytes = serde_json::from_value(json!(bytes)).unwrap();
    nested::matches_projection(&bounded, &target, &proof, "buildings", Some(&display)).unwrap();
    bounded.maximum_bytes = serde_json::from_value(json!(bytes - 1)).unwrap();
    assert!(
        nested::matches_projection(&bounded, &target, &proof, "buildings", Some(&display)).is_err()
    );
}

fn configuration() -> Config {
    serde_json::from_value(json!({
        "producerId":"water","source":"waterworks","subjectType":"well",
        "policy":{"id":"sampling","version":"4","digest":ContentDigest::for_bytes(b"sampling")},
        "initiatorIssuer":"https://id.example.test","initiatorClaim":"sub",
        "subject":"sourceHandle",
        "display":{"zone":"area"},
        "results":{"sampleDate":"collected","quality":"finding"},
        "outcomes":{"sampled":{"code":"ready","settlement":"answered"},"unreachable":{"code":"blocked","settlement":"answered"}},
        "outcome":"response","completedAt":"answeredAt"
    })).unwrap()
}

fn filing() -> (Value, Value) {
    let record = Uuid::new_v4();
    let submission = json!({
        "subject":{"source":"waterworks","type":"well","id":record,"version":"9","digest":ContentDigest::for_bytes(b"well")},
        "initiator":{"issuer":"https://id.example.test","principalClaim":"sub","subject":"staff-24"},
        "firstSubmittedAt":"2026-03-14T08:30:00Z"
    });
    let subject = digest(&submission).unwrap();
    let initiator = digest(&submission["initiator"]).unwrap();
    let proof = json!({"process":"test_water","initiator":initiator,
        "roles":{"source":"load.sourceHandle"},
        "steps":{"load":{"operation":"water.get","output":{"sourceHandle":subject,"actor":initiator,"zone":"33"},
            "evidence":{"recordId":record,"revision":9,"source":"waterworks","recordType":"well","submission":submission}}}
    });
    (json!({"sourceHandle":subject, "area":"33"}), proof)
}

fn body(step: &str, timer: Option<i64>) -> Body {
    let (values, protected) = filing();
    configuration()
        .body(step, "operation-key", timer, &values, &protected, "source")
        .unwrap()
}

#[test]
fn same_policy_distinct_steps_and_closed_display() {
    let config = configuration();
    let (values, proof) = filing();
    let mut submissions = BTreeSet::new();
    for step in ["first", "second", "third"] {
        let body = config
            .body(step, "operation-key", None, &values, &proof, "source")
            .unwrap();
        let request = body.request();
        assert_eq!(request.work.as_ref().unwrap().step, step);
        assert_eq!(request.work.as_ref().unwrap().procedure, "test_water");
        assert_eq!(
            request.context,
            ReviewContext::Submitted {
                snapshot: json!({"zone":"33"})
            }
        );
        assert_eq!(
            request.first_submitted_at,
            Some("2026-03-14T08:30:00Z".parse().unwrap())
        );
        assert!(submissions.insert(body.digest(&config).unwrap().to_string()));
    }
    for path in [
        "/roles/source",
        "/initiator",
        "/steps/load/evidence/recordId",
        "/steps/load/evidence/revision",
        "/steps/load/evidence/submission/firstSubmittedAt",
        "/steps/load/evidence/submission/subject/digest",
        "/steps/load/evidence/submission/initiator/issuer",
    ] {
        let mut changed = proof.clone();
        *changed.pointer_mut(path).unwrap() = json!("foreign");
        assert!(
            config
                .body("first", "operation-key", None, &values, &changed, "source")
                .is_err(),
            "{path}"
        );
    }
}

fn acceptance(config: &Config, request: &Body) -> ReviewAcceptance {
    let created_at = "2026-03-15T10:00:00Z".parse().unwrap();
    ReviewAcceptance {
        accepted: ReviewRequestAccepted {
            request_id: Uuid::new_v4(),
            subject: request.request().subject.clone(),
            policy: config.binding().unwrap(),
            submission_digest: request.digest(config).unwrap(),
        },
        created_at,
        due_at: request
            .seconds()
            .map(|n| created_at + chrono::TimeDelta::seconds(n.into())),
        recovery_deadline: "2026-03-18T10:00:00Z".parse().unwrap(),
        available_until: None,
    }
}

#[test]
fn exact_policy_submission_timer_and_result_correlation() {
    let config = configuration();
    for timer in [None, Some(3600)] {
        let request = body("question", timer);
        let receipt = acceptance(&config, &request);
        request.check(&config, &receipt).unwrap();
        let mut wrong = receipt.clone();
        wrong.accepted.policy.version = "5".into();
        assert!(request.check(&config, &wrong).is_err());
        let mut wrong = receipt.clone();
        wrong.due_at = Some(receipt.created_at + chrono::TimeDelta::seconds(1));
        assert!(request.check(&config, &wrong).is_err());
        let mut result = ReviewResult {
            request_id: receipt.accepted.request_id,
            result_id: Uuid::new_v4(),
            status: TimedReviewResultStatus::Review(ReviewResultStatus::Answered),
            subject: receipt.accepted.subject.clone(),
            policy: receipt.accepted.policy.clone(),
            submission_digest: receipt.accepted.submission_digest.clone(),
            outcome: Some("sampled".into()),
            public_reason: None,
            result: Some(json!({"quality":"safe","sampleDate":"2026-03-15"})),
            completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
            available_until: receipt.recovery_deadline,
        };
        check_result(&receipt, &result).unwrap();
        let output = config.project(&result, &operation().outputs).unwrap();
        assert_eq!(
            output,
            json!({"status":"ready","response":"sampled","answeredAt":"2026-03-15T10:00:45Z","finding":"safe","collected":"2026-03-15"})
        );
        result.outcome = Some("unmapped".into());
        assert!(config.project(&result, &operation().outputs).is_err());
        result.outcome = Some("unreachable".into());
        result.result = None;
        assert!(config
            .project(&result, &operation().outputs)
            .unwrap()
            .get("finding")
            .is_none());
        let mut different = result.clone();
        different.subject.version = "10".into();
        assert!(check_result(&receipt, &different).is_err());
        result.completed_at = receipt.created_at - chrono::TimeDelta::seconds(1);
        assert!(check_result(&receipt, &result).is_err());
        if let Some(due) = receipt.due_at {
            result.completed_at = due;
            assert!(check_result(&receipt, &result).is_err());
            result.status = TimedReviewResultStatus::Expired;
            result.outcome = None;
            check_result(&receipt, &result).unwrap();
        }
    }
}

fn settlement(status: ReviewResultStatus) -> ReviewResult {
    let receipt = acceptance(&configuration(), &body("question", None));
    let result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status,
        subject: receipt.accepted.subject.clone(),
        policy: receipt.accepted.policy.clone(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        outcome: (status == ReviewResultStatus::Answered).then(|| "sampled".into()),
        public_reason: None,
        result: None,
        completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
        available_until: receipt.recovery_deadline,
    };
    check_result(&receipt, &result).unwrap();
    result
}

#[test]
fn owner_cancellation_and_supersession_include_only_the_selected_settlement_time() {
    for (status, code) in [
        (ReviewResultStatus::Cancelled, "cancelled"),
        (ReviewResultStatus::Superseded, "superseded"),
    ] {
        let result = settlement(status);
        let mut config = configuration();
        assert_eq!(
            config.project(&result, &operation().outputs).unwrap(),
            json!({"status":code,"answeredAt":result.completed_at})
        );
        config.completed_at = None;
        assert_eq!(
            config.project(&result, &operation().outputs).unwrap(),
            json!({"status":code})
        );
    }
}

#[test]
fn office_result_instants_preserve_text_and_native_evidence() {
    let config = configuration();
    let mut op = operation();
    op.outputs.get_mut("collected").unwrap().kind = Type::Instant;
    op.outputs.insert(
        "finding".into(),
        serde_json::from_value(json!({
            "type":"string","basis":"confirmed","maximumLength":80,"on":["ready"]
        }))
        .unwrap(),
    );
    config.check_operation(&op).unwrap();
    let mut result = settlement(ReviewResultStatus::Answered);
    let stamp = "2030-01-05T00:01:02.012345+01:30";
    result.result = Some(json!({"sampleDate":stamp,"quality":stamp}));
    let output = config.project(&result, &op.outputs).unwrap();
    assert_eq!(output["collected"], "2030-01-04T22:31:02.012345Z");
    assert_eq!(output["finding"], stamp);
    assert_eq!(result.result.as_ref().unwrap()["sampleDate"], stamp);
    for invalid in [
        json!("2030-01-05T00:01:02.0000000001Z"),
        json!("2030-01-05T00:01:02"),
        json!(42),
    ] {
        result.result.as_mut().unwrap()["sampleDate"] = invalid;
        assert!(config.project(&result, &op.outputs).is_err());
    }
}

fn operation() -> Operation {
    serde_json::from_value(json!({
        "activity":"ask-an-office","recipient":"lab","purpose":"measurement",
        "settings":{"policy":"sampling","version":"4"},
        "inputs":{"sourceHandle":{"type":"reference","basis":"confirmed"},
            "area":{"type":"string","maximumLength":30,"basis":"confirmed"}},
        "outputs":{"status":{"type":"code","codes":["ready","blocked"],"basis":"confirmed"},
            "response":{"type":"code","codes":["sampled","unreachable"],"basis":"confirmed"},
            "answeredAt":{"type":"instant","basis":"confirmed"},
            "collected":{"type":"date","basis":"confirmed","on":["ready"]},
            "finding":{"type":"code","codes":["safe","unsafe"],"basis":"confirmed","on":["ready"]}},
        "origins":{},
        "recovery":{"method":"lookup","protection":"business-key","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":3600,"evidenceSeconds":3600}
    }))
    .unwrap()
}

#[test]
fn rejects_partial_incompatible_and_ambiguous_mappings() {
    let c = configuration();
    let op = operation();
    c.check_operation(&op).unwrap();
    let mut missing = op.clone();
    missing.outputs.remove("finding");
    assert!(c.check_operation(&missing).is_err());
    let mut changed = op.clone();
    changed.settings.insert("version".into(), "9".into());
    assert!(c.check_operation(&changed).is_err());
    let mut extra = c.clone();
    extra
        .display
        .insert("who".parse().unwrap(), c.subject.clone().unwrap());
    assert!(extra.check_operation(&op).is_err());
    let mut wrong = c.clone();
    wrong.outcomes.values_mut().next().unwrap().settlement = Settlement::Approved;
    assert!(wrong.check_operation(&op).is_err());
    let mut duplicate = c.clone();
    duplicate.receipt = c.outcome.clone();
    assert!(duplicate.check_operation(&op).is_err());
}

#[test]
fn projects_only_the_named_file_version_and_requires_a_complete_file_reference() {
    let mut config = configuration();
    config.file_versions =
        serde_json::from_value(json!({"page":{"field":"attachments","index":1}})).unwrap();
    let request = body("collect", None);
    let receipt = acceptance(&config, &request);
    let page = |id| {
        json!({"documentId":Uuid::new_v4(),"versionId":id,"digest":ContentDigest::for_bytes(b"sample"),
                        "mediaType":"application/pdf","byteSize":6})
    };
    let id = Uuid::new_v4();
    let mut result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status: ReviewResultStatus::Answered,
        subject: receipt.accepted.subject,
        policy: receipt.accepted.policy,
        submission_digest: receipt.accepted.submission_digest,
        outcome: Some("sampled".into()),
        public_reason: None,
        completed_at: receipt.created_at,
        available_until: receipt.recovery_deadline,
        result: Some(json!({"attachments":[page(Uuid::new_v4()),page(id)]})),
    };
    let projection = config.project(&result, &operation().outputs).unwrap();
    assert_eq!(projection["page"], json!(id));
    assert!(projection.get("attachments").is_none());
    result.result.as_mut().unwrap()["attachments"][1] = json!({"versionId":id});
    assert!(config.project(&result, &operation().outputs).is_err());
    result.result = Some(json!({"attachments":[page(Uuid::new_v4())]}));
    assert!(config
        .project(&result, &operation().outputs)
        .unwrap()
        .get("page")
        .is_none());
}

#[test]
fn proposal_filing_requires_the_exact_submission_and_effect_and_is_not_a_record() {
    let (mut values, mut proof) = filing();
    let mut config = configuration();
    config.subject_type = Some(ExternalId::new("proposal").unwrap());
    let evidence = &mut proof["steps"]["load"]["evidence"];
    let mut filing = evidence["submission"].clone();
    filing["subject"]["type"] = json!("proposal");
    filing["subject"]["version"] = json!("2");
    let handle = json!(digest(&filing).unwrap());
    values["sourceHandle"] = handle.clone();
    *evidence = json!({
        "source":"waterworks","action":"apply","actionRevision":ContentDigest::for_bytes(b"action"),
        "proposalId":filing["subject"]["id"],"revision":7,"submissionVersion":2,
        "effectDigest":filing["subject"]["digest"],"targetId":Uuid::new_v4(),
        "targetRevision":3,"filingDigest":ContentDigest::for_bytes(b"writer"),
        "submission":filing
    });
    proof["steps"]["load"]["output"]["sourceHandle"] = handle;
    let build =
        |evidence: &Value| config.body("inspect", "work-key", None, &values, evidence, "source");
    let body = build(&proof).unwrap();
    assert_eq!(body.request().subject.version, "2");
    for (field, wrong) in [
        ("revision", json!(0)),
        ("proposalId", json!(Uuid::new_v4())),
        ("submissionVersion", json!(7)),
        ("effectDigest", json!(ContentDigest::for_bytes(b"other"))),
        ("recordId", filing["subject"]["id"].clone()),
        ("targetId", json!(null)),
        ("targetRevision", json!(0)),
        ("filingDigest", json!("unknown")),
    ] {
        let mut changed = proof.clone();
        changed["steps"]["load"]["evidence"][field] = wrong;
        assert!(build(&changed).is_err(), "{field}");
    }
}

#[test]
fn separate_change_settlement_is_not_an_open_supplement() {
    for supported in ["approved", "rejected", "answered"] {
        assert!(serde_json::from_value::<Settlement>(json!(supported)).is_ok());
    }
    assert!(serde_json::from_value::<Settlement>(json!("supplement")).is_err());
}

#[test]
fn return_settlement_requires_the_exact_spelling() {
    for label in ["approved", "rejected", "answered", "changes-requested"] {
        let selected: Settlement = serde_json::from_value(json!(label)).unwrap();
        assert_eq!(json!(selected), label);
    }
    for label in [
        "changed",
        "returned",
        "changes_requested",
        "ChangesRequested",
    ] {
        assert!(serde_json::from_value::<Settlement>(json!(label)).is_err());
    }
    assert!(serde_json::from_value::<HumanOutcome>(json!({
        "settlement":"changes-requested", "code":"changes-requested"
    }))
    .is_ok());
}

fn returning() -> (Config, Operation) {
    let mut c = configuration();
    c.outcomes.clear();
    c.results.clear();
    for (name, settlement, code) in [
        ("pass", Settlement::Approved, "ok"),
        ("revise", Settlement::ChangesRequested, "changes-requested"),
    ] {
        c.outcomes.insert(
            name.parse().unwrap(),
            HumanOutcome {
                settlement,
                code: code.parse().unwrap(),
            },
        );
    }
    c.receipt = Some("approval".parse().unwrap());
    c.public_reason = Some("message".parse().unwrap());
    let mut op = operation();
    op.activity = Activity::RequestDecision;
    op.recovery.settlement = Some(registry_flow_core::Settlement::ByKey);
    op.recovery.reconciliation_interval_seconds = serde_json::from_value(json!(60)).unwrap();
    op.outputs = serde_json::from_value(json!({
        "status":{"type":"code","codes":["ok","changes-requested"],"basis":"confirmed"},
        "response":{"type":"code","codes":["pass","revise"],"basis":"confirmed"},
        "answeredAt":{"type":"instant","basis":"confirmed"},
        "message":{"type":"string","maximumLength":120,"on":["changes-requested"],"basis":"confirmed"},
        "approval":{"type":"reference","on":["ok"],"basis":"confirmed"}
    })).unwrap();
    (c, op)
}

#[test]
fn return_preflight_points_to_the_failed_binding_without_policy_or_subject_data() {
    let (config, _) = returning();
    let diagnostic = config.preflight_problem("offices.review").unwrap();
    assert_eq!(diagnostic.code, "flow.review.return-unavailable");
    assert_eq!(diagnostic.path, "/providers/offices/operations/review");
    assert!(diagnostic.suggested_action.contains("Casework"));
    assert!(diagnostic.suggested_action.contains("retention"));
    assert!(!json!(diagnostic)
        .to_string()
        .contains(config.policy.digest.as_str()));
    assert!(configuration()
        .preflight_problem("offices.question")
        .is_none());
}

#[test]
fn only_a_checked_by_key_decision_can_return_and_never_its_receipt_or_result() {
    let (c, op) = returning();
    c.check_operation(&op).unwrap();
    for issue in [
        "question",
        "legacy",
        "time",
        "outcome",
        "optional",
        "wrong branch",
        "renamed",
        "masquerading",
        "approval",
        "data",
        "correlation",
    ] {
        let (mut c, mut op) = returning();
        let change = "revise".parse::<LocalId>().unwrap();
        match issue {
            "question" => op.activity = Activity::AskAnOffice,
            "legacy" => op.recovery.settlement = None,
            "time" => {
                c.completed_at = None;
                op.outputs.remove("answeredAt");
            }
            "outcome" => {
                c.outcome = None;
                op.outputs.remove("response");
            }
            "optional" => op.outputs.get_mut("response").unwrap().optional = true,
            "wrong branch" => {
                op.outputs.get_mut("answeredAt").unwrap().on = op.outputs["approval"].on.clone()
            }
            "renamed" => {
                c.outcomes.get_mut(&change).unwrap().code = "revise".parse().unwrap();
                op.outputs.get_mut("status").unwrap().codes =
                    serde_json::from_value(json!(["ok", "revise"])).unwrap();
            }
            "masquerading" => {
                c.outcomes.get_mut(&change).unwrap().settlement = Settlement::Rejected
            }
            "approval" => {
                op.outputs.get_mut("approval").unwrap().on = op.outputs["message"].on.clone()
            }
            "data" => {
                c.results
                    .insert("private".parse().unwrap(), "data".parse().unwrap());
                op.outputs
                    .insert("data".into(), op.outputs["message"].clone());
            }
            "correlation" => {
                op.correlates
                    .insert("context".into(), "sourceHandle".into());
                op.outputs
                    .insert("context".into(), op.inputs["sourceHandle"].clone());
            }
            _ => unreachable!(),
        }
        assert!(c.check_operation(&op).is_err(), "{issue}");
    }
}

#[test]
fn returned_decision_releases_only_the_original_outcome_time_and_selected_public_reason() {
    let outputs = registry_flow_core::Fields::new();
    let (mut config, _) = returning();
    let request = body("inspect", None);
    let receipt = acceptance(&config, &request);
    let mut result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status: ReviewResultStatus::ChangesRequested,
        subject: receipt.accepted.subject.clone(),
        policy: receipt.accepted.policy.clone(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        outcome: Some("revise".into()),
        public_reason: Some("Confirm the date.".into()),
        result: Some(corrections()),
        completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
        available_until: receipt.recovery_deadline,
    };
    check_result(&receipt, &result).unwrap();
    config
        .results
        .insert("corrections".parse().unwrap(), "raw".parse().unwrap());
    let mut expected = json!({"status":"changes-requested","response":"revise",
        "answeredAt":"2026-03-15T10:00:45Z","message":"Confirm the date."});
    assert_eq!(config.project(&result, &outputs).unwrap(), expected);
    config.public_reason = None;
    expected.as_object_mut().unwrap().remove("message");
    assert_eq!(config.project(&result, &outputs).unwrap(), expected);
    result.outcome = Some("pass".into());
    assert!(config.project(&result, &outputs).is_err());
    result.status = ReviewResultStatus::Approved;
    result.result = None;
    assert_eq!(
        config.project(&result, &outputs).unwrap()["approval"],
        json!(result.result_id)
    );
}

fn corrections() -> Value {
    json!({"version":1,"corrections":[{"code":"day","instruction":"Correct the date.","example":"2027-06-02"}]})
}

fn return_policy(rule: &str) -> ReviewPolicyClosure {
    let mut project = registry_platform_yaml::Reader::new("casework.yaml")
        .scan(include_bytes!(
            "../../../../products/casework/fixtures/formal-return/casework.yaml"
        ))
        .unwrap()
        .unwrap()
        .to_json_value();
    let definition = &mut project["reviewPolicies"]["application"];
    definition["outcomes"]["revise"]["publicReason"] = json!(rule);
    if rule != "none" {
        definition["outcomes"]["revise"]["maximumPublicReasonLength"] = json!(4);
    }
    let mut policy = definition.clone();
    policy["id"] = json!("application");
    let policy: registry_casework_client::ReviewPolicy = serde_json::from_value(policy).unwrap();
    policy
        .compile(&serde_json::from_value(project).unwrap())
        .unwrap()
}

#[test]
fn returned_result_is_bound_to_the_casework_policy_and_its_release_rule() {
    for (rule, reason, valid) in [
        ("required", Some("Date"), true),
        ("required", None, false),
        ("optional", None, true),
        ("none", Some("Date"), false),
        ("required", Some("Dates"), false),
    ] {
        let policy = return_policy(rule);
        let mut receipt = acceptance(&configuration(), &body("inspect", None));
        receipt.accepted.policy = policy.binding();
        let mut result = ReviewResult {
            request_id: receipt.accepted.request_id,
            result_id: Uuid::new_v4(),
            status: ReviewResultStatus::ChangesRequested,
            subject: receipt.accepted.subject.clone(),
            policy: policy.binding(),
            submission_digest: receipt.accepted.submission_digest.clone(),
            outcome: Some("revise".into()),
            public_reason: reason.map(str::to_owned),
            result: Some(corrections()),
            completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
            available_until: receipt.recovery_deadline,
        };
        assert_eq!(
            dispatch::verify_release(&policy, &receipt, &result).is_ok(),
            valid,
            "{rule}"
        );
        result.outcome = Some("rejected".into());
        assert!(dispatch::verify_release(&policy, &receipt, &result).is_err());
        result.outcome = Some("revise".into());
        for field in ["code", "instruction", "example"] {
            let mut list = corrections();
            list["corrections"][0][field] = json!("unapproved");
            result.result = Some(list);
            assert!(dispatch::verify_release(&policy, &receipt, &result).is_err());
        }
        result.result = None;
        assert!(dispatch::verify_release(&policy, &receipt, &result).is_err());
        result.result = Some(corrections());
        result.result_id = Uuid::nil();
        assert!(dispatch::verify_release(&policy, &receipt, &result).is_err());
    }
}

#[test]
fn returned_work_binds_the_original_case_across_a_renamed_step() {
    let policy = return_policy("optional");
    let (mut config, _) = returning();
    config.policy = serde_json::from_value(json!(policy.binding())).unwrap();
    config.display =
        serde_json::from_value(json!({"venue":"venue","day":"day","category":"category"})).unwrap();
    let (_, mut proof) = filing();
    proof["workId"] = json!(Uuid::new_v4());
    proof["process"] = json!("service");
    proof["procedure"] = json!("service");
    proof["occurrence"] = json!({"run":Uuid::new_v4(),"scope":[],"step":"inspect"});
    proof["requesterReference"] = json!("first-key");
    proof["round"] = json!(1);
    proof["returnReview"] = json!({"version":1});
    proof["producer"] = json!({"source":"urn:water","eventId":"first","eventType":"filed",
        "schema":"v1","objectType":"well","reference":"signed","revision":9,
        "digest": ContentDigest::for_bytes(b"event"),"predecessor":"firstSubmission"});
    let fields = |proof: &mut Value, day: &str| {
        let revision = proof["producer"]["revision"].as_u64().unwrap();
        let e = &mut proof["steps"]["load"]["evidence"];
        e["facts"] = json!({"venue":"Town hall","day":day,"category":"event"});
        e["revision"] = json!(revision);
        e["filingDigest"] = json!(ContentDigest::for_bytes(b"selection"));
        e["submission"]["subject"]["version"] = json!(revision.to_string());
        e["submission"]["subject"]["digest"] = json!(crate::register::subject_digest(
            e["recordId"].as_str().unwrap(),
            revision,
            &e["facts"]
        )
        .unwrap());
        let mut values = e["facts"].clone();
        values["sourceHandle"] = json!(digest(&e["submission"]).unwrap());
        proof["initiator"] = json!(digest(&e["submission"]["initiator"]).unwrap());
        values
    };
    let values = fields(&mut proof, "2027-06-01");
    let first = config
        .body("inspect", "first-key", None, &values, &proof, "source")
        .unwrap();
    returns::validate(&policy, &first, &proof).unwrap();
    assert!(config
        .body("inspect", "different", None, &values, &proof, "source")
        .is_err());
    let receipt = acceptance(&config, &first);
    let result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status: ReviewResultStatus::ChangesRequested,
        subject: receipt.accepted.subject.clone(),
        policy: policy.binding(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        outcome: Some("revise".into()),
        public_reason: None,
        result: Some(corrections()),
        completed_at: receipt.created_at + chrono::TimeDelta::seconds(45),
        available_until: receipt.recovery_deadline,
    };
    let prior = json!({"procedure":"service","occurrence":proof["occurrence"],"operationKey":"first-key",
        "workId":proof["workId"],"round":1,"requesterReference":"first-key","returnReview":proof["returnReview"],
        "acceptance":{"binding":{"receipt":receipt}},"evidence":{"request":first,"result":result}});
    proof["returnPredecessor"] = prior;
    proof["returnReview"]["previous"] = json!({"requestId":result.request_id,
        "resultId":result.result_id,"submissionDigest":result.submission_digest,"subject":result.subject});
    proof["round"] = json!(2);
    proof["occurrence"] = json!({"run":Uuid::new_v4(),"scope":[],"step":"renewed"});
    proof["producer"]["revision"] = json!(10);
    proof["producer"]["predecessor"] = json!({"revision":9});
    let values = fields(&mut proof, "2027-06-02");
    let submit = |values: &Value, proof: &Value| {
        let body = config.body("renewed", "next-key", None, values, proof, "source")?;
        returns::validate(&policy, &body, proof)?;
        Ok::<_, Error>(body)
    };
    let next = submit(&values, &proof).unwrap();
    assert_eq!(json!(next)["workId"], proof["workId"]);
    assert_eq!(next.request().requester_reference, "first-key");
    assert_eq!(next.request().work.as_ref().unwrap().round, 2);
    let retained = json!({"procedure":"service","occurrence":proof["occurrence"],"operationKey":"next-key",
        "workId":proof["workId"],"round":2,"requesterReference":"first-key","returnReview":proof["returnReview"],
        "evidence":{"request":next}});
    Body::prior(&retained).unwrap();
    // The previous run has erased the display and the released instructions.
    // Its acceptance still lets this office look up the exact release.
    let mut erased = proof.clone();
    erased["returnPredecessor"] = json!({
        "operationKey":"first-key", "workId":proof["workId"], "requesterReference":"first-key",
        "work":first.request().work, "initiatorDigest":proof["initiator"],
        "firstSubmittedAt":first.request().first_submitted_at, "receipt":receipt,
        "resultId":result.result_id,"resultDigest":digest(&result).unwrap(),
        "availableUntil":result.available_until
    });
    let corrected = submit(&values, &erased).expect("reconstruct without the prior payload");
    assert_eq!(json!(corrected), json!(next));
    let lookup: returns::PredecessorProof =
        serde_json::from_value(erased["returnPredecessor"].clone()).unwrap();
    lookup
        .release(&config, &policy, &result, result.completed_at)
        .unwrap();
    assert!(lookup
        .release(&config, &policy, &result, result.available_until)
        .is_err());
    let mut changed_result = result.clone();
    changed_result.public_reason = Some("Date".into());
    dispatch::verify_release(&policy, &receipt, &changed_result).unwrap();
    assert!(lookup
        .release(&config, &policy, &changed_result, result.completed_at)
        .is_err());
    changed_result = result.clone();
    changed_result.result.as_mut().unwrap()["corrections"][0]["instruction"] = json!("private");
    assert!(lookup
        .release(&config, &policy, &changed_result, result.completed_at)
        .is_err());
    for (field, bad) in [
        ("operationKey", json!("next-key")),
        ("workId", json!(Uuid::new_v4())),
        ("requesterReference", json!("other")),
        ("initiatorDigest", json!(ContentDigest::for_bytes(b"other"))),
        ("firstSubmittedAt", json!("2026-03-14T08:30:01Z")),
        ("resultId", json!(Uuid::new_v4())),
        ("receipt", Value::Null),
        ("resultDigest", Value::Null),
    ] {
        let mut changed = erased.clone();
        changed["returnPredecessor"][field] = bad;
        assert!(submit(&values, &changed).is_err(), "{field}");
    }
    assert!(config
        .body("renewed", "first-key", None, &values, &proof, "source")
        .is_err());
    assert!(config
        .body("renewed", "next-key", Some(60), &values, &proof, "source")
        .is_err());
    for (path, value) in [
        ("/workId", json!(Uuid::new_v4())),
        ("/round", json!(3)),
        ("/requesterReference", json!("next-key")),
        ("/producer/predecessor/revision", json!(8)),
        ("/returnReview/version", json!(2)),
        ("/returnReview/previous/resultId", json!(Uuid::new_v4())),
        ("/returnPredecessor", Value::Null),
        (
            "/returnPredecessor/evidence/result/requestId",
            json!(Uuid::new_v4()),
        ),
        (
            "/returnPredecessor/evidence/result/result/corrections/0/instruction",
            json!("private"),
        ),
        (
            "/returnPredecessor/acceptance/binding/receipt/accepted/submissionDigest",
            json!(ContentDigest::for_bytes(b"other")),
        ),
        ("/steps/load/evidence/facts/day", json!("2027-06-03")),
    ] {
        let mut changed = proof.clone();
        *changed.pointer_mut(path).unwrap() = value;
        assert!(submit(&values, &changed).is_err(), "{path}");
    }
    for (path, value) in [
        ("/initiator/subject", "other"),
        ("/firstSubmittedAt", "2026-03-14T08:30:01Z"),
    ] {
        let mut changed = proof.clone();
        *changed["steps"]["load"]["evidence"]["submission"]
            .pointer_mut(path)
            .unwrap() = json!(value);
        let values = fields(&mut changed, "2027-06-02");
        assert!(submit(&values, &changed).is_err(), "{path}");
        changed["returnPredecessor"] = erased["returnPredecessor"].clone();
        assert!(submit(&values, &changed).is_err(), "{path}");
    }
}

#[test]
fn approval_reference_tracks_the_configured_settlement_only() {
    let mut op = operation();
    op.activity = Activity::RequestDecision;
    let mut config = configuration();
    for outcome in config.outcomes.values_mut() {
        outcome.settlement = if outcome.code.as_str() == "ready" {
            Settlement::Approved
        } else {
            Settlement::Rejected
        };
    }
    for name in ["receipt", "confirmation"] {
        let mut selected = op.clone();
        let mut projected = config.clone();
        projected.receipt = Some(name.parse().unwrap());
        for (code, valid) in [("ready", true), ("blocked", false), ("superseded", false)] {
            selected.outputs.insert(
                name.into(),
                serde_json::from_value(json!({
                    "type":"reference", "basis":"confirmed", "on":[code]
                }))
                .unwrap(),
            );
            assert_eq!(projected.check_operation(&selected).is_ok(), valid);
        }
    }
}

#[test]
fn independent_work_uses_the_frozen_id_and_allows_neither_a_legacy_nor_a_sibling_receipt() {
    let c = configuration();
    let (values, mut proof) = filing();
    let legacy = proof.clone();
    proof["occurrence"] = json!({"run":Uuid::new_v4(),"scope":[],"step":"sample"});
    proof["round"] = json!(1);
    let submit = |proof: &Value| c.body("sample", "owner-key", Some(60), &values, proof, "source");
    assert!(
        submit(&proof).is_err(),
        "an occurrence with no work ID must not fall through to legacy creation"
    );
    proof["workId"] = json!(Uuid::new_v4());
    let first = submit(&proof).unwrap();
    let accepted = acceptance(&c, &first);
    submit(&proof).unwrap().check(&c, &accepted).unwrap();
    let projected = json!(&first);
    assert_eq!(projected["workId"], proof["workId"]);
    assert_eq!(projected["expiresAfterSeconds"], 60);
    assert!(projected["request"].get("occurrence").is_none());
    assert_eq!(projected["request"]["work"]["round"], 1);
    let mut second = proof.clone();
    second["workId"] = json!(Uuid::new_v4());
    assert!(submit(&second).unwrap().check(&c, &accepted).is_err());
    assert!(submit(&legacy).unwrap().check(&c, &accepted).is_err());
    proof["round"] = json!(2);
    assert!(submit(&proof).is_err());
}

#[test]
fn retained_receipts_pin_the_owner_work_but_not_its_later_retention_timestamp() {
    let c = configuration();
    let (values, mut proof) = filing();
    proof["workId"] = json!(Uuid::new_v4());
    proof["round"] = json!(1);
    proof["occurrence"] = json!({"run":Uuid::new_v4(),"scope":[],"step":"sample"});
    for seconds in [None, Some(3600)] {
        let work = c
            .body("sample", "owner-key", seconds, &values, &proof, "source")
            .unwrap();
        let receipt = acceptance(&c, &work);
        let mut settled = receipt.clone();
        settled.available_until = Some(receipt.recovery_deadline);
        assert_eq!(work.stable_receipt(&receipt), work.stable_receipt(&settled));
        assert!(settled.available_until.is_some());
        let mut prior = json!({"operationKey":"owner-key","procedure":"test_water",
            "round":1,"workId":proof["workId"],"occurrence":proof["occurrence"],
            "evidence":{"request":work}});
        Body::prior(&prior).unwrap().check(&c, &receipt).unwrap();
        for (field, forged) in [
            ("workId", json!(Uuid::new_v4())),
            ("round", json!(2)),
            ("operationKey", json!("different")),
            ("procedure", json!("sibling")),
            ("occurrence", json!({"step":"sibling"})),
        ] {
            let mut changed = prior.clone();
            changed[field] = forged;
            assert!(Body::prior(&changed).is_err(), "{field}");
        }
        let direct = body("sample", seconds);
        assert_eq!(direct.stable_receipt(&settled), settled);
        prior["evidence"]["request"] = json!(direct);
        assert!(Body::prior(&prior).is_err());
        let legacy = json!({"evidence":{"request":direct}});
        assert!(Body::prior(&legacy).is_ok());
    }
}

#[test]
fn the_decision_sends_only_the_exact_permitted_answer_reference() {
    use registry_review_protocol::{ReviewGroupSnapshot, ReviewGroupWork};
    let config = configuration();
    let (values, mut protected) = filing();
    protected["occurrence"] = json!({"step":"ask"});
    protected["workId"] = json!(Uuid::new_v4());
    protected["round"] = json!(1);
    let mut approve = configuration();
    approve.policy.id = LocalId::new("licence").unwrap();
    let decision_policy = approve.binding().unwrap();
    let rule = json!({"policy":config.binding().unwrap(),"procedure":"test_water","step":"ask","cardinality":"one","outcomes":["sampled"]});
    let binding = group::Group::Question {
        decision_policy: decision_policy.clone(),
        role: "sample".to_owned(),
        rule: Box::new(serde_json::from_value(rule.clone()).unwrap()),
    };
    let raw = config
        .body("ask", "op-1", None, &values, &protected, "source")
        .unwrap();
    let mut unexpected = protected.clone();
    unexpected["member"] = json!({"key":Uuid::new_v4(),"version":1});
    let wrong = config
        .body("ask", "op-1", None, &values, &unexpected, "source")
        .unwrap();
    assert!(
        binding.bind(wrong, &config, &unexpected).is_err(),
        "an item-scoped visit cannot supply the file role"
    );
    let answer = binding.bind(raw, &config, &protected).unwrap();
    let receipt = acceptance(&config, &answer);
    let result = ReviewResult {
        request_id: receipt.accepted.request_id,
        result_id: Uuid::new_v4(),
        status: TimedReviewResultStatus::Review(ReviewResultStatus::Answered),
        subject: receipt.accepted.subject.clone(),
        policy: receipt.accepted.policy.clone(),
        submission_digest: receipt.accepted.submission_digest.clone(),
        outcome: Some("sampled".into()),
        public_reason: None,
        result: Some(json!({"quality":"safe","sampleDate":"2026-03-15"})),
        completed_at: receipt.created_at + chrono::TimeDelta::seconds(1),
        available_until: receipt.recovery_deadline,
    };
    let prior = json!({"evidence":{"request":answer,"result":result},"acceptance":{"binding":{"receipt":receipt}},
        "occurrence":protected["occurrence"],"procedure":"test_water","workId":protected["workId"],"round":1,"operationKey":"op-1"});
    protected["workId"] = json!(Uuid::new_v4());
    protected["process"] = json!("apply");
    protected["occurrence"] = json!({"step":"review"});
    protected["findings"] = json!({"sample":[prior]});
    let decision = group::Group::Decision(serde_json::from_value(json!({"sample":rule})).unwrap());
    let bind = |proof: &Value| {
        let raw = approve.body("review", "op-2", None, &values, proof, "source")?;
        decision.bind(raw, &approve, proof)
    };
    let body = bind(&protected).expect("a single exact verified answer");
    let ReviewContext::Submitted { snapshot } = &body.request().context else {
        panic!()
    };
    let group = ReviewGroupSnapshot::read(snapshot).unwrap();
    assert_eq!(group.decision_policy, decision_policy);
    assert_eq!(group.display, json!({"zone":"33"}));
    let ReviewGroupWork::Decision { answers } = group.work else {
        panic!()
    };
    let proof = &answers["sample"].entries[0].proof;
    assert_eq!(proof.request_id, result.request_id);
    assert_eq!(proof.result_id, result.result_id);
    assert!(!snapshot.to_string().contains("safe"));
    for pointer in [
        "/workId",
        "/evidence/result/requestId",
        "/evidence/result/resultId",
        "/evidence/result/outcome",
        "/evidence/request/request/context/snapshot/work/role",
        "/procedure",
        "/evidence/request/request/subject/version",
    ] {
        let mut bad = protected.clone();
        let slot = bad["findings"]["sample"][0].pointer_mut(pointer).unwrap();
        *slot = match pointer {
            "/evidence/result/resultId" => json!(Uuid::nil()),
            "/workId" | "/evidence/result/requestId" => json!(Uuid::new_v4()),
            _ => json!("other"),
        };
        assert!(bind(&bad).is_err(), "{pointer}");
    }
    let mut extra = protected.clone();
    extra["findings"]["sample"] = json!([prior, prior]);
    assert!(bind(&extra).is_err());
    protected["findings"] = json!({});
    assert!(bind(&protected).is_err());
}

/// Casework checks the account before it opens a review. A page of something in
/// between, or a lost answer, leaves open what Casework did.
#[tokio::test]
async fn only_casework_says_that_it_opened_no_review() {
    use registry_casework_client::{CaseworkProblemCode, CaseworkProtocolFailure};
    let opened = |error| dispatch::unopened(error);
    for (status, code) in [
        (401, CaseworkProblemCode::AuthenticationRefused),
        (403, CaseworkProblemCode::OperationNotAuthorized),
    ] {
        let refusal = CaseworkClientError::Problem {
            status,
            code,
            problem_type: None,
            detail: None,
            trace_id: None,
            validation: None,
        };
        let (answer, sign_in) = crate::judged(async { opened(refusal).unwrap() }).await;
        assert!(matches!(answer, Observation::Refused));
        assert_eq!(sign_in, status == 401);
        let page = CaseworkClientError::Protocol {
            status,
            failure: CaseworkProtocolFailure::Status,
            trace_id: None,
        };
        assert!(matches!(opened(page), Err(Error::Unavailable)));
    }
    let transport = |kind| CaseworkClientError::Transport { kind };
    assert!(matches!(
        opened(transport(TransportKind::Connect)),
        Ok(Observation::NotDispatched)
    ));
    assert!(matches!(
        opened(transport(TransportKind::Timeout)),
        Err(Error::Unavailable)
    ));
}
