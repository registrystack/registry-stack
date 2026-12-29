// SPDX-License-Identifier: Apache-2.0

use super::*;
use serde_json::json;

fn model() -> Value {
    json!({
        "accessProfiles": [
            {"id": "editor"}, {"id": "registrar"}, {"id": "review-status"}, {"id": "reviewer"}
        ],
        "recordTypes": [
            {"id": "facility", "route": "facilities", "constraints": {
                "facility-code-unique": {"type": "unique", "id": "code", "fields": ["code"]},
                "facility-dates": {"type": "compare", "fields": ["opened", "closed"]}
            }},
            {"id": "operator", "route": "operators"}
        ],
        "actions": [
            {
                "id": "change-operator",
                "commitGuards": [{
                    "input": "operator", "recordType": "operator", "revisionUnchanged": false,
                    "when": {"allOf": [
                        {"field": "status", "equals": "secret-status"},
                        {"field": "licence", "equals": {"input": "licence"}}
                    ]},
                    "fieldTypes": {"licence": {"type": "string"}, "status": {"type": "string"}}
                }, {
                    "input": "facility", "recordType": "facility", "revisionUnchanged": true
                }],
                "permissions": [],
                "execution": {"mode": "proposal", "proposal": {
                    "review": {"type": "required", "authority": "casework"},
                    "permissions": [
                        {"profileId": "registrar", "operations": ["start"], "targets": []},
                        {"profileId": "reviewer", "operations": ["get-review-context"]},
                        {"profileId": "review-status", "operations": ["get-review-status"]}
                    ]
                }}
            },
            {
                "id": "correct-address",
                "commitGuards": [],
                "permissions": [{"profileId": "registrar", "operations": ["execute"], "targets": [
                    {"operation": "get", "recordType": "operator", "rowBoundaries": []},
                    {"operation": "patch", "recordType": "facility", "rowBoundaries": [
                        {"field": "jurisdiction", "operator": "equals", "claim": "jurisdiction"}
                    ]}
                ]}],
                "execution": {"mode": "direct"}
            },
            {
                "id": "open-note", "commitGuards": [],
                "permissions": [{"profileId": "registrar", "operations": ["execute"], "targets": []}],
                "execution": {"mode": "direct"}
            }
        ]
    })
}

fn breg_rules() -> BregRules {
    let access = json!({"recordTypes": [{"id": "facility", "profiles": [{"id": "editor"}]}]});
    BregRules::from_reports(&access, &model()).unwrap()
}

fn plan() -> Plan {
    serde_json::from_value(json!({
        "issuer": "run",
        "products": [
            {"product": "breg", "project": "registry", "audience": "registry"},
            {"product": "casework", "project": "casework", "audience": "casework"}
        ],
        "people": {
            "clerk": {"subject": "clerk", "client": "clerk", "grants": {
                "breg": {"profile": "registrar", "scopes": []}
            }},
            "lead": {"subject": "lead", "client": "lead", "grants": {
                "breg": {"profile": "registrar", "additional_profiles": ["editor"], "scopes": []},
                "casework": {"profile": "staff", "scopes": []}
            }}
        },
        "journeyFile": "dev-journeys.yaml"
    }))
    .unwrap()
}

fn step(person: &str, method: &str, path: &str, expect: Value) -> Value {
    json!({
        "id": "step", "product": "breg", "as": person, "method": method, "path": path,
        "expect": expect
    })
}

fn journeys(steps: &[Value]) -> Vec<Journey> {
    vec![serde_json::from_value(json!({"id": "journey", "steps": steps})).unwrap()]
}

fn project_rules() -> (tempfile::TempDir, Rules) {
    let root = tempfile::tempdir().unwrap();
    let rules = Rules {
        breg: vec![BregProject {
            id: None,
            root: root.path().to_owned(),
            rules: breg_rules(),
        }],
        casework: CaseworkRules::default(),
    };
    (root, rules)
}

/// The listed rules as `kind id` text.
fn listed(plan: &Plan, steps: &[Value]) -> Vec<String> {
    let (_root, rules) = project_rules();
    names(&unrefused(plan, &journeys(steps), &rules).unwrap())
}

fn names(found: &[UnrefusedRule]) -> Vec<String> {
    found
        .iter()
        .map(|found| match &found.rule {
            Rule::ReviewStage {
                stage, excludes, ..
            } => format!("stage {stage} {excludes:?}"),
            Rule::Action { action, .. } => format!("action {action}"),
            Rule::UniqueConstraint { record_type, .. } => format!("unique {record_type}"),
            Rule::AccessProfile { profile } => format!("profile {profile}"),
        })
        .collect()
}

const ALL: [&str; 6] = [
    "action change-operator",
    "action correct-address",
    "unique facility",
    "profile editor",
    "profile registrar",
    "profile reviewer",
];

fn all_but(cleared: &[&str]) -> Vec<String> {
    ALL.iter()
        .filter(|name| !cleared.contains(name))
        .map(|name| (*name).to_owned())
        .collect()
}

#[test]
fn a_project_without_refusal_steps_lists_every_rule_once() {
    // An Action without a guard, boundary or review has no rule of its own, a
    // comparison is not a unique constraint, and the profile that only reports
    // a review status belongs to the review service.
    assert_eq!(listed(&plan(), &[]), ALL);
    assert_eq!(
        listed(
            &plan(),
            &[step(
                "clerk",
                "POST",
                "/v1/actions/correct-address",
                json!({"status": 200})
            )]
        ),
        ALL
    );
}

#[test]
fn a_missing_or_mixed_refusal_proves_nothing() {
    for expect in [
        json!({"status": 401}),
        json!({"status": [200, 403]}),
        json!({"status": [403, 503]}),
    ] {
        assert_eq!(
            listed(
                &plan(),
                &[step("clerk", "GET", "/v1/records/facilities", expect)]
            ),
            ALL
        );
    }
}

#[test]
fn a_refusal_counts_for_the_profile_the_request_uses() {
    let refused = json!({"status": 403});
    for (person, path, cleared) in [
        (
            "clerk",
            "/v1/records/facilities",
            &["profile registrar"][..],
        ),
        (
            "lead",
            "/v1/records/facilities?accessProfile=editor",
            &["profile editor"],
        ),
        // A person may ask for a profile outside their roles to see it refused.
        (
            "clerk",
            "/v1/records/facilities?accessProfile=editor",
            &["profile editor"],
        ),
        // GIS routes take no accessProfile, so either profile may be the one.
        (
            "lead",
            "/v1/gis/collections/facility",
            &["profile editor", "profile registrar"],
        ),
    ] {
        assert_eq!(
            listed(&plan(), &[step(person, "GET", path, refused.clone())]),
            all_but(cleared),
            "{person} {path}"
        );
    }
}

#[test]
fn a_guarded_action_needs_a_precondition_refusal() {
    let path = "/v1/actions/change-operator/proposals";
    for (expect, cleared) in [
        (json!({"status": 412}), true),
        (json!({"status": 412, "code": "action.guard-failed"}), true),
        (json!({"status": 412, "code": "review.stale"}), false),
        (json!({"status": 403}), false),
        (json!({"status": 400}), false),
    ] {
        let found = listed(&plan(), &[step("clerk", "POST", path, expect.clone())]);
        assert_eq!(
            !found.contains(&"action change-operator".to_owned()),
            cleared,
            "{expect}"
        );
    }
}

#[test]
fn an_action_that_no_caller_may_send_is_not_listed() {
    let mut model = model();
    model["actions"][1]["permissions"] = json!([]);
    model["actions"][1]["commitGuards"] = json!([{
        "input": "facility", "recordType": "facility", "revisionUnchanged": false,
        "when": {"field": "paused", "equals": false},
        "fieldTypes": {"paused": {"type": "boolean"}}
    }]);
    let (_root, mut rules) = project_rules();
    rules.breg[0].rules = BregRules::from_reports(&json!({"recordTypes": []}), &model).unwrap();
    let found = names(&unrefused(&plan(), &[], &rules).unwrap());
    assert!(
        found.contains(&"action change-operator".to_owned()),
        "{found:?}"
    );
    assert!(
        !found.contains(&"action correct-address".to_owned()),
        "{found:?}"
    );
}

#[test]
fn a_bounded_action_needs_a_refusal_of_a_caller_who_holds_it() {
    let path = "/v1/actions/correct-address";
    for (path, expect, cleared) in [
        (path.to_owned(), json!({"status": 412}), true),
        (path.to_owned(), json!({"status": 404}), true),
        (
            path.to_owned(),
            json!({"status": 403, "code": "profile.not-authorized"}),
            false,
        ),
        (
            path.to_owned(),
            json!({"status": 409, "code": "idempotency.key-reused"}),
            false,
        ),
        (
            path.to_owned(),
            json!({"status": 422, "code": "field.rule-failed"}),
            false,
        ),
        (
            format!("{path}?accessProfile=editor"),
            json!({"status": 403}),
            false,
        ),
    ] {
        let found = listed(&plan(), &[step("clerk", "POST", &path, expect.clone())]);
        assert_eq!(
            !found.contains(&"action correct-address".to_owned()),
            cleared,
            "{path} {expect}"
        );
    }
}

#[test]
fn a_proposal_step_counts_for_the_action_that_started_it() {
    let start = |action: &str| {
        let mut start = step(
            "clerk",
            "POST",
            &format!("/v1/actions/{action}/proposals"),
            json!({"status": 201}),
        );
        start["id"] = json!("start");
        start["capture"] = json!({"proposal": {"type": "pointer", "pointer": "/id"}});
        start
    };
    let apply = |proposal: &str| {
        step(
            "clerk",
            "POST",
            &format!("/v1/proposals/{proposal}/apply"),
            json!({"status": 412}),
        )
    };
    let guarded = "action change-operator".to_owned();
    assert!(
        !listed(&plan(), &[start("change-operator"), apply("{{proposal}}")]).contains(&guarded)
    );
    assert!(listed(&plan(), &[start("another"), apply("{{proposal}}")]).contains(&guarded));
    // Nothing says which Action this Proposal belongs to, so it may be this one.
    assert!(!listed(&plan(), &[apply("1f0c")]).contains(&guarded));
}

#[test]
fn a_unique_constraint_needs_a_conflict_on_a_write_of_its_type() {
    let conflict = json!({"status": 409});
    for (method, path, expect, cleared) in [
        ("POST", "/v1/records/facilities", conflict.clone(), true),
        ("PATCH", "/v1/records/facilities/1", conflict.clone(), true),
        (
            "POST",
            "/v1/records/facilities:batch",
            conflict.clone(),
            true,
        ),
        (
            "POST",
            "/v1/actions/correct-address",
            conflict.clone(),
            true,
        ),
        ("POST", "/v1/records/{{route}}", conflict.clone(), true),
        ("GET", "/v1/records/facilities", conflict.clone(), false),
        ("POST", "/v1/records/operators", conflict.clone(), false),
        ("POST", "/v1/actions/open-note", conflict, false),
        (
            "POST",
            "/v1/records/facilities",
            json!({"status": 409, "code": "idempotency.key-reused"}),
            false,
        ),
    ] {
        let found = listed(&plan(), &[step("clerk", method, path, expect.clone())]);
        assert_eq!(
            !found.contains(&"unique facility".to_owned()),
            cleared,
            "{method} {path} {expect}"
        );
    }
}

#[test]
fn the_registry_journeys_count_too() {
    let (root, rules) = project_rules();
    fs::create_dir(root.path().join("tests")).unwrap();
    fs::write(
        root.path().join("tests/journeys.yaml"),
        json!({"journeys": [{"id": "refusals", "steps": [
            {
                "id": "conflict", "accessProfile": "editor", "recordType": "facility",
                "request": {"type": "create"},
                "expect": {"status": 409, "problemCode": "mutation.conflict"}
            },
            {
                "id": "guard", "accessProfile": "registrar", "action": "change-operator",
                "request": {"type": "action"}, "expect": {"status": 412}
            }
        ]}]})
        .to_string(),
    )
    .unwrap();
    assert_eq!(
        names(&unrefused(&plan(), &[], &rules).unwrap()),
        all_but(&[
            "action change-operator",
            "unique facility",
            "profile editor",
            "profile registrar"
        ])
    );
}

fn casework_rules() -> CaseworkRules {
    CaseworkRules::from_report(&json!({
        "accessProfiles": [{"id": "staff"}],
        "reviewPolicies": [{"binding": {"id": "operator-change"}, "stages": [
            {"id": "first", "excludeInitiator": true, "excludePreviousStageReviewers": false},
            {"id": "second", "excludeInitiator": true, "excludePreviousStageReviewers": true},
            {"id": "open", "excludeInitiator": false, "excludePreviousStageReviewers": false}
        ]}]
    }))
    .unwrap()
}

#[test]
fn a_review_stage_needs_the_refusal_of_the_person_it_excludes() {
    let rules = Rules {
        breg: Vec::new(),
        casework: casework_rules(),
    };
    let decide = |expect: Value| {
        let mut step = step("lead", "POST", "/v1/review-tasks/{{task}}/claim", expect);
        step["product"] = json!("casework");
        names(&unrefused(&plan(), &journeys(&[step]), &rules).unwrap())
    };
    let both = [
        "stage first [Initiator]",
        "stage second [Initiator, PreviousStageReviewers]",
    ];
    assert_eq!(decide(json!({"status": 200})), both);
    assert_eq!(decide(json!({"status": 409})), both);
    assert_eq!(
        decide(json!({"status": 403, "code": "review.initiator-excluded"})),
        ["stage second [PreviousStageReviewers]"]
    );
    assert_eq!(
        decide(json!({"status": 403, "code": "operation.not-authorized"})),
        ["stage first [Initiator]", "stage second [Initiator]"]
    );
    assert!(decide(json!({"status": 403})).is_empty());
}

#[test]
fn a_rule_a_function_can_reach_says_its_tests_are_not_read() {
    let mut plan = plan();
    let identity = serde_json::from_value(json!({
        "subject": "function", "client": "function",
        "grants": {"breg": {"profile": "registrar", "scopes": []}}
    }))
    .unwrap();
    plan.function_identities
        .insert("record".to_owned(), identity);
    let (_root, rules) = project_rules();
    let found = unrefused(&plan, &[], &rules).unwrap();
    let reached: Vec<_> = found
        .iter()
        .filter(|found| found.reached_by_function)
        .collect();
    assert_eq!(reached.len(), 4, "{found:?}");
    let text = human(&found);
    assert!(
        text.contains("A function can reach change-operator, correct-address, facility, registrar. This check does not read a function's own tests."),
        "{text}"
    );
}

fn human(found: &[UnrefusedRule]) -> String {
    let mut output = Vec::new();
    write_human(found, &mut output).unwrap();
    String::from_utf8(output).unwrap()
}

#[test]
fn the_human_section_names_each_rule_and_no_compared_value() {
    let (_root, mut rules) = project_rules();
    rules.casework = casework_rules();
    let found = unrefused(&plan(), &[], &rules).unwrap();
    assert_eq!(
        human(&found),
        "No journey step expects a refusal for:\n  \
         Access profiles: editor, registrar, reviewer\n  \
         Casework review operator-change, stage first: the person who asked may not decide\n  \
         Casework review operator-change, stage second: the person who asked or a reviewer of an earlier stage may not decide\n  \
         Action change-operator: guards on facility revision, operator.licence, operator.status; no step calls it\n  \
         Action correct-address: row boundaries on facility; no step calls it\n  \
         Unique values of facility: code\n\
         To test a rule, add a journey step that breaks it and expects the 4xx status. A rule missing from this list is not proven tested.\n"
    );
    assert!(human(&[]).is_empty());
}

#[test]
fn the_human_section_is_capped_and_the_json_list_is_not() {
    let found: Vec<_> = (0..11)
        .map(|index| UnrefusedRule {
            project: None,
            rule: Rule::UniqueConstraint {
                record_type: format!("type-{index}"),
                fields: vec!["code".to_owned()],
            },
            reached_by_function: false,
        })
        .collect();
    let text = human(&found);
    assert_eq!(text.matches("Unique values").count(), PRINTED_RULES);
    assert!(
        text.contains("  3 more; --format json lists them all.\n"),
        "{text}"
    );
    assert_eq!(json!(found).as_array().unwrap().len(), 11);
}

#[test]
fn the_json_list_names_each_kind() {
    let (_root, rules) = project_rules();
    let found = json!(unrefused(&plan(), &[], &rules).unwrap());
    assert_eq!(
        found[0],
        json!({
            "kind": "action", "action": "change-operator", "guards": ["facility revision", "operator.licence", "operator.status"],
            "called": false, "reachedByFunction": false
        })
    );
    assert_eq!(
        found[1],
        json!({
            "kind": "action", "action": "correct-address", "boundedRecordTypes": ["facility"],
            "called": false, "reachedByFunction": false
        })
    );
    assert_eq!(
        found[2],
        json!({
            "kind": "unique-constraint", "recordType": "facility", "fields": ["code"],
            "reachedByFunction": false
        })
    );
}

#[test]
fn a_step_cannot_test_a_refusal_with_a_profile_nobody_declares() {
    let (_root, rules) = project_rules();
    let refusal = |profile: &str| {
        let path = format!("/v1/records/facilities?accessProfile={profile}");
        undeclared_profile(
            &plan(),
            &journeys(&[step("clerk", "GET", &path, json!({"status": 403}))]),
            &rules,
        )
        .map(|refusal| refusal.to_string())
    };
    assert_eq!(refusal("editor"), None);
    assert_eq!(refusal("registrar"), None);
    let text = refusal("editr").unwrap();
    assert!(text.contains("/journeys/0/steps/0/path"), "{text}");
    assert!(text.contains("does not declare"), "{text}");
}

#[test]
fn the_check_says_that_a_booking_run_issues_no_task_grant() {
    let render = |booking_without_grants: bool, machine: bool| {
        let service = plan::CheckedService {
            booking_without_grants,
            ..plan::CheckedService::default()
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let report = registry_platform_yaml::Report::new(Vec::new());
        let exit = crate::write_check_report(
            report,
            0,
            machine,
            &mut stdout,
            &mut stderr,
            false,
            &service,
        );
        assert_eq!(exit, 0);
        String::from_utf8(stdout).unwrap()
    };
    let text = render(true, false);
    assert!(
        text.contains("Nothing in this project issues a task grant"),
        "{text}"
    );
    assert!(text.contains("externalBooking.taskGrant"), "{text}");
    assert!(!render(false, false).contains("task grant"));
    let member = |text: String| {
        let report: Value = serde_json::from_str(&text).unwrap();
        report.get("bookingTaskGrants").cloned()
    };
    assert_eq!(member(render(true, true)), Some(json!("none-issued")));
    assert_eq!(member(render(false, true)), None);
}

#[test]
fn the_check_report_carries_the_list_without_changing_its_result() {
    let render = |rules: Option<Vec<UnrefusedRule>>, machine: bool| {
        let service = plan::CheckedService {
            rules_without_refusal_step: rules,
            ..plan::CheckedService::default()
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        let exit = crate::write_check_report(
            registry_platform_yaml::Report::new(Vec::new()),
            0,
            machine,
            &mut stdout,
            &mut stderr,
            false,
            &service,
        );
        assert_eq!(exit, 0);
        assert!(stderr.is_empty());
        String::from_utf8(stdout).unwrap()
    };
    let found = || {
        let (_root, rules) = project_rules();
        unrefused(&plan(), &[], &rules).unwrap()
    };
    let member = |text: &str| {
        let report: Value = serde_json::from_str(text).unwrap();
        assert_eq!(report["ok"], true);
        report.get("rulesWithoutRefusalStep").cloned()
    };
    assert_eq!(member(&render(None, true)), None);
    assert_eq!(member(&render(Some(Vec::new()), true)), Some(json!([])));
    assert_eq!(member(&render(Some(found()), true)), Some(json!(found())));
    assert!(render(Some(found()), false).contains("No journey step expects a refusal for:"));
    assert!(!render(Some(Vec::new()), false).contains("refusal"));
}
