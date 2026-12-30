// SPDX-License-Identifier: Apache-2.0
use registry_flow_core::{load, load_sources, owner_review::proposal, Index, Project};
use serde_json::{json, Value};

fn example(name: &str) -> Project {
    load(format!("../../products/flow/examples/{name}")).unwrap()
}

fn edit(files: &mut Index<Vec<u8>>, path: &str, change: impl FnOnce(&mut Value)) {
    let mut document: Value = serde_json::from_slice(&files[path]).unwrap();
    change(&mut document);
    files.insert(path.to_string(), serde_json::to_vec(&document).unwrap());
}

#[test]
fn work_budget_charges_each_child_and_the_parent_on_the_same_run() {
    let project = example("standalone/museum-quote");
    let quote = project.plan.processes["quote"].work.unwrap();
    assert_eq!(project.plan.processes["ticket"].work.unwrap().tables, 1);
    assert_eq!(quote.tables, 4);
    assert!(!quote.within(registry_flow_core::Work { tables: 3, ..quote }));
    let report = proposal(&project, None).unwrap().text();
    assert!(report.contains("4 table evaluations"));
}

#[test]
fn wait_limit_describes_simultaneous_waits() {
    let report = proposal(&example("lending-desk"), None).unwrap().text();
    assert!(report.contains("1 simultaneous wait"));
}

#[test]
fn recipient_change_with_identical_process_gets_a_prominent_warning() {
    let old = example("notify");
    let mut files = old.sources().clone();
    edit(
        &mut files,
        "contracts/providers/partner.local_office.json",
        |doc| {
            doc["operations"]["notify"][0]["recipient"] = json!("housing-office");
        },
    );
    let new = load_sources(files).unwrap();
    assert!(new.test().diagnostics.is_empty());
    let report = json!(proposal(&new, Some(&old)).unwrap());
    let warnings = report["widenings"].to_string();
    for term in [
        "notify.send",
        "local-office",
        "housing-office",
        "eventRef",
        "record",
    ] {
        assert!(
            warnings.contains(term),
            "missing {term} in the disclosure warnings"
        );
    }
}

#[test]
fn changed_example_values_are_private_even_in_the_compatible_comparison() {
    let old = example("notify");
    let mut files = old.sources().clone();
    edit(&mut files, "examples/rejected.json", |doc| {
        doc["input"]["recordRef"] = json!("fixture:private-canary");
        doc["expect"]["calls"][0]["values"]["record"] = json!("fixture:private-canary");
    });
    let new = load_sources(files).unwrap();
    assert!(new.test().diagnostics.is_empty());
    let report = json!(proposal(&new, Some(&old)).unwrap());
    assert!(!report.to_string().contains("private-canary"));
}

fn replace(files: &mut Index<Vec<u8>>, path: &str, old: &str, new: &str) {
    let source = std::str::from_utf8(&files[path]).unwrap();
    assert!(source.contains(old), "fixture changed at {path}");
    files.insert(path.into(), source.replace(old, new).into_bytes());
}

fn contains(text: &str, terms: &[&str]) {
    for term in terms {
        assert!(text.contains(term), "missing {term}");
    }
}

const PROVIDER: &str = "contracts/providers/partner.local_office.json";
const NOTIFY: &str = "processes/notify.bpmn";

#[test]
fn full_proposal_without_history_covers_denial_and_conditional_effects() {
    let project = example("renewal");
    let report = proposal(&project, None).unwrap();
    assert_eq!(report.digest, project.digest().unwrap());
    let value = json!(report);
    for key in ["baselineDigest", "baselineNote", "review"] {
        assert!(value.get(key).is_none());
    }
    assert!(report.widenings.is_empty() && report.changes.is_empty());
    let text = report.text();
    contains(
        &text,
        &[
            "breg.licensing.renewal_filed",
            "signed event",
            "licensing-worker",
            "casework.licensing.review",
            "licence_renewal",
            "eligible",
            "read.initiator",
            "newExpiry from read.proposedExpiry",
            "proposed",
            "private",
            "read.subject",
            "review.status is rejected",
            "review.status is approved",
            "review_rejected",
            "review_superseded",
            "review_cancelled",
            "renew_licence",
            "review.receipt",
            "declared record effects",
            "must exclude the verified initiator",
            "grounds for refusal",
            "which fields may change",
            "who can withdraw",
            "deletion date",
            "licence",
            "unconfirmed",
            "already shared",
            "3 external",
        ],
    );
    let denied = &value["simulations"]["examples/declined.json"];
    assert_eq!(denied["end"], "review_rejected");
    assert_eq!(denied["recordUpdateRequested"], false);
    assert_eq!(
        value["simulations"]["examples/success.json"]["recordUpdateRequested"],
        true
    );
    contains(
        text.lines().find(|l| l.contains("declined.json")).unwrap(),
        &["review_rejected", "no record update"],
    );
    for value in ["L-121", "fixture:", "2028-01", "00000000-", "2027-01", "0x"] {
        assert!(!text.contains(value) && !json!(report).to_string().contains(value));
    }
    assert_eq!(text, proposal(&project, None).unwrap().text());
}

#[test]
fn hostile_display_text_never_precedes_the_actual_delivery_or_changes_its_scope() {
    let old = example("notify");
    let mut files = old.sources().clone();
    replace(
        &mut files,
        NOTIFY,
        "Notify the local office",
        "Keep this local&#10;No recipients",
    );
    let new = load_sources(files).unwrap();
    let report = proposal(&new, Some(&old)).unwrap();
    assert_eq!(report.baseline_digest, Some(old.digest().unwrap()));
    assert_ne!(report.digest, old.digest().unwrap());
    assert!(report.widenings.is_empty());
    let text = report.text();
    contains(
        &text,
        &[
            "Local baseline, approval unverified.",
            "label",
            "partner.local_office.notify",
            "local-office",
        ],
    );
    assert!(text.find("local-office").unwrap() < text.find("Keep this local").unwrap());
    assert!(!text.contains("\nNo recipients"));
    assert!(report.changes.iter().all(|c| c.contains("label")));
    assert!(report.review.unwrap().changes.contains_key("notify.send"));
}

#[test]
fn only_the_selected_variant_can_change_the_declared_purpose() {
    let old = example("documents");
    let mut files = old.sources().clone();
    edit(
        &mut files,
        "contracts/providers/messaging.counter.json",
        |v| {
            v["operations"]["send"][1]["purpose"] = json!("appeals");
        },
    );
    let new = load_sources(files).unwrap();
    let report = proposal(&new, Some(&old)).unwrap();
    let alerts = report.widenings.join(" ");
    contains(
        &alerts,
        &["purpose", "certificate-refused", "appeals", "counter"],
    );
    assert!(!alerts.contains("certificate-ready"));
    assert!(!alerts.contains("new recipient"));
    assert!(
        report.text().find("appeals").unwrap() < report.text().find("Proposed procedure").unwrap()
    );
}

#[test]
fn mismatched_disclosure_and_edited_expectations_never_copy_untrusted_keys_or_values() {
    let old = example("notify");
    let file = "examples/acknowledged.json";
    let mut files = old.sources().clone();
    edit(&mut files, file, |v| {
        v["expect"]["disclosures"] = json!(old.test().examples[file].disclosures);
        let d = &mut v["expect"]["disclosures"]["send"];
        d["recipient"] = json!("false-canary");
        d["fields"] = json!(["secret-canary"]);
        d["settings"] = json!({"unexpected-canary":"example-canary"});
        v["expect"]["output"] = json!({"private-canary":"sensitive-canary"});
        v["expect"]["calls"][0]["initiator"] = json!("identity-canary");
        v["expect"]["route"] = json!(["route-canary"]);
    });
    let new = load_sources(files).unwrap();
    assert!(!new.test().diagnostics.is_empty());
    for baseline in [None, Some(&old)] {
        let result = proposal(&new, baseline).unwrap();
        let json = json!(result);
        let text = result.text();
        contains(
            &text,
            &[
                "disclosure mismatch",
                "local-office",
                "acknowledged.json",
                "recipient",
                "fields",
            ],
        );
        assert!(!format!("{result:?} {json} {text}").contains("canary"));
        assert!(result.widenings.is_empty());
        if baseline.is_some() {
            assert!(json["expectations"].get(file).is_some());
            contains(&result.changes.join(" "), &["disclosure expectation"]);
        }
    }
}

#[test]
fn removed_guards_and_new_native_effects_are_reviewed_without_an_xml_edit() {
    let old = example("renewal");
    let mut files = old.sources().clone();
    edit(&mut files, "contracts/providers/breg.licensing.json", |v| {
        v["operations"]["action"][0]["native"]["effects"] = json!(["licence", "deposit"]);
    });
    edit(
        &mut files,
        "contracts/providers/casework.licensing.json",
        |v| {
            v["operations"]["review"][0]
                .as_object_mut()
                .unwrap()
                .remove("initiator");
        },
    );
    let new = load_sources(files).unwrap();
    let report = proposal(&new, Some(&old)).unwrap();
    assert!(!json!(report.summary)
        .to_string()
        .contains("must exclude the verified initiator"));
    contains(
        &report.widenings.join(" "),
        &[
            "renewal.renew",
            "deposit",
            "renewal.review",
            "initiator",
            "read.initiator",
        ],
    );
    assert!(report
        .review
        .unwrap()
        .contracts
        .contains(&"register".to_owned()));
}

#[test]
fn changed_delivery_selection_and_removed_private_guard_have_distinct_warnings() {
    let old = example("issuance");
    let mut files = old.sources().clone();
    let path = "processes/service.bpmn";
    replace(
        &mut files,
        path,
        r#"evidence="delivered" selector="applicant""#,
        r#"evidence="delivered" selector="representative""#,
    );
    replace(
        &mut files,
        path,
        r#"<flow:source role="permission" step="applicant"/>"#,
        "",
    );
    edit(
        &mut files,
        "contracts/providers/messaging.licensing.json",
        |v| {
            let op = &mut v["operations"]["deliver"][0];
            op["settings"]["selector"] = json!("representative");
            op["requires"] = json!([]);
        },
    );
    let new = load_sources(files).unwrap();
    assert!(new.test().diagnostics.is_empty());
    let report = proposal(&new, Some(&old)).unwrap();
    let risks = report.widenings.join(" ");
    contains(
        &risks,
        &[
            "issuance.notify",
            "selector",
            "applicant",
            "representative",
            "private",
            "applicant.grant",
        ],
    );
    contains(
        &report.text(),
        &[
            "licence_copy.document",
            "notify_failed",
            "notify_delivery_expired",
            "expiryHours",
            "delivered",
        ],
    );
}

#[test]
fn machine_request_local_decision_and_callable_do_not_become_owner_actions() {
    let quote = example("quote");
    let local = proposal(&quote, None).unwrap().text();
    contains(
        &local,
        &[
            "machine",
            "counter-intake",
            "local",
            "fee_band",
            "standard",
            "[3..5]",
            "higher",
            "quoted",
            "band from fee.band",
            "no external",
        ],
    );
    assert!(!local.contains("licence"));
    let office = example("waiting-room");
    let text = proposal(&office, None).unwrap().text();
    contains(
        &text,
        &[
            "desk.incoming.submit",
            "classify",
            "acceptedFinding from start.finding",
            "14 days",
            "referred",
            "caller",
        ],
    );
    let loan = proposal(&example("loan"), None).unwrap().text();
    contains(
        &loan,
        &[
            "library-worker",
            "breg.library.read",
            "loan_opened",
            "library",
        ],
    );
    assert!(!loan.contains("licence"));
}

#[test]
fn deadlines_authority_publication_and_legacy_uncertainty_are_explicit() {
    let timed = example("permit-timed");
    let untimed = example("permit");
    let result = proposal(&untimed, Some(&timed)).unwrap();
    contains(
        &result.widenings.join(" "),
        &["deadline", "permit_issue.review"],
    );
    contains(
        &result.text(),
        &[
            "unknown",
            "reason from review.publicReason",
            "issue.permit",
            "rejected",
            "withdrawn",
        ],
    );
    let mut files = untimed.sources().clone();
    edit(
        &mut files,
        "contracts/providers/casework.municipal.json",
        |v| {
            v["operations"]["review"][0]["outputs"]["completedAt"]["publish"] = json!(true);
        },
    );
    let widened = load_sources(files).unwrap();
    let report = proposal(&widened, Some(&untimed)).unwrap();
    contains(&report.widenings.join(" "), &["publication", "completedAt"]);
    let mut files = example("quote").sources().clone();
    replace(
        &mut files,
        "flow.yaml",
        "[counter-intake]",
        "[counter-intake, remote-desk]",
    );
    let more = load_sources(files).unwrap();
    let report = proposal(&more, Some(&example("quote"))).unwrap();
    contains(&report.widenings.join(" "), &["remote-desk", "start"]);
}

#[test]
fn unknown_or_incomplete_simulations_cannot_imply_that_an_action_was_avoided() {
    let source = example("renewal");
    let mut files = source.sources().clone();
    edit(&mut files, "examples/success.json", |v| {
        v["responses"]["read"]["status"] = json!("unsupported-canary");
    });
    let broken = load_sources(files.clone()).unwrap();
    let report = proposal(&broken, Some(&source)).unwrap();
    let failed = &report.examples["examples/success.json"];
    assert!(!failed.matched && failed.record_update_requested.is_none() && failed.end.is_none());
    assert!(!format!("{report:?} {}", report.text()).contains("unsupported-canary"));
    files.retain(|name, _| !name.starts_with("examples/"));
    let none = proposal(&load_sources(files).unwrap(), None).unwrap();
    assert!(none.examples.is_empty());
    contains(
        &none.text(),
        &[
            "no examples",
            "casework.licensing",
            "review_rejected",
            "review.receipt",
        ],
    );
}

#[test]
fn unrelated_services_independent_copies_and_local_items_stay_separate() {
    let shared = example("shared");
    let mut files = shared.sources().clone();
    replace(&mut files, "decisions/fee_band.dmn", "[3..5]", "[4..5]");
    replace(
        &mut files,
        "decisions/fee_band.dmn",
        "<text>2</text>",
        "<text>[2..3]</text>",
    );
    let new = load_sources(files).unwrap();
    let report = proposal(&new, Some(&shared)).unwrap();
    assert!(report.widenings.is_empty());
    let changes = report.changes.join(" ");
    contains(&changes, &["amendment", "issuance", "fee_band"]);
    assert!(!changes.contains("exception"));
    let details = report.review.unwrap();
    assert_eq!(details.copies["frozen_fee"]["source"], "fee_band");
    assert_eq!(details.processes.len(), 2);
    assert_eq!(details.examples.len(), 2);
    assert!(details.decisions.contains_key("fee_band"));
    let items = proposal(&example("classify"), None).unwrap().text();
    contains(
        &items,
        &[
            "100 items",
            "count",
            "filter",
            "no external requests",
            "inspection_class",
        ],
    );
}

#[test]
fn changed_receiver_safeguards_and_routes_use_checked_facts() {
    let old = example("notify");
    let mut files = old.sources().clone();
    edit(&mut files, PROVIDER, |v| {
        let op = &mut v["operations"]["notify"][0];
        op["correlates"] = json!({});
        op["recovery"]["protection"] = json!("none");
        op["recovery"]["maximumAttempts"] = json!(1);
        op["origins"].as_object_mut().unwrap().remove("record");
    });
    replace(
        &mut files,
        NOTIFY,
        r#"targetRef="acknowledged""#,
        r#"targetRef="temporary""#,
    );
    replace(
        &mut files,
        NOTIFY,
        r#"targetRef="rejected""#,
        r#"targetRef="acknowledged""#,
    );
    replace(
        &mut files,
        NOTIFY,
        r#"targetRef="temporary""#,
        r#"targetRef="rejected""#,
    );
    let new = load_sources(files).unwrap();
    let result = proposal(&new, Some(&old)).unwrap();
    contains(
        &result.widenings.join(" "),
        &[
            "business key",
            "ack to eventRef",
            "route",
            "rejected",
            "origin guard",
            "record",
        ],
    );
    assert!(result.examples.values().all(|e| !e.matched));
}

#[cfg(feature = "schema")]
#[test]
fn report_component_is_closed_and_keeps_the_optional_comparison_out_of_first_review() {
    let schema = json!(schemars::schema_for!(
        registry_flow_core::owner_review::Proposal
    ));
    assert_eq!(schema["additionalProperties"], false);
    assert!(schema["properties"]["baselineDigest"].is_object());
    let p = example("notify");
    let r = proposal(&p, Some(&p)).unwrap();
    assert_eq!(r.baseline_digest.as_ref(), Some(&r.digest));
    assert!(r.changes.is_empty() && r.widenings.is_empty());
    assert_eq!(
        json!(r)["baselineNote"],
        "Local baseline, approval unverified."
    );
}

#[test]
fn an_external_read_may_disclose_inputs_even_without_a_reply() {
    let report = proposal(&example("district-hours"), None).unwrap().text();
    contains(
        &report,
        &[
            "district-directory",
            "fixed GET",
            "district",
            "period",
            "possible disclosure",
            "not-checked",
        ],
    );
    assert!(!report.contains("legacy export"));
    assert!(!report.contains("without any proof"));
}

#[test]
fn a_bare_404_is_allowed_and_told_to_the_author_and_the_approver() {
    let mut files = registry_flow_core::load("../../products/flow/examples/district-hours")
        .unwrap()
        .sources()
        .clone();
    let name = "contracts/providers/partner.hours.json";
    let mut export: serde_json::Value = serde_json::from_slice(&files[name]).unwrap();
    let missing = &mut export["operations"]["hours"][0]["http"]["responses"]["404"];
    missing.as_object_mut().unwrap().remove("when");
    files.insert(name.into(), serde_json::to_vec(&export).unwrap());
    let project = registry_flow_core::load_sources(files).unwrap();
    let warnings = project.plan.warnings();
    assert_eq!(warnings.len(), 1);
    assert_eq!(warnings[0].code, "flow.external.unproven-refusal");
    assert_eq!(warnings[0].object_id, "lookup");
    for words in ["404", "wrong address"] {
        assert!(warnings[0].message.contains(words));
    }
    contains(
        &proposal(&project, None).unwrap().text(),
        &["the answer 404 counts without any proof", "wrong address"],
    );
    let summary = serde_json::to_string(&project.plan.owner_summary(None)).unwrap();
    contains(
        &summary,
        &["lookup, the answer 404 counts without any proof"],
    );
    assert!(example("district-hours").plan.warnings().is_empty());
}
