// SPDX-License-Identifier: Apache-2.0
//! Two independent findings feed one authority answer under absolute limits.
//! An open review stays visible as an office handover at every limit that can
//! end the run. All data is synthetic and no product is called.
use chrono::{DateTime, Duration, Utc};
use registry_coordinator::definition::Definition;
use registry_coordinator::scenarios;
use serde_json::{json, Value};
use std::fs;

const DAY: i64 = 86_400;
const FILED: &str = "2026-03-01T00:00:00Z";
const STATUSES: [&str; 6] = [
    "approved",
    "rejected",
    "changes-requested",
    "answered",
    "cancelled",
    "superseded",
];
const MAIN: [&str; 4] = [
    "request-interview",
    "request-external",
    "await-interview",
    "await-external",
];
const HEADER: &str = r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL" xmlns:rs="https://id.registrystack.org/formats/coordinator/procedure/v1" targetNamespace="urn:duty">"#;

fn handover(outcome: &str) -> Value {
    json!({"type":"finish","outcome":outcome,
           "followUp":{"office":"intake","work":"Check every open finding request"}})
}

fn submit() -> Value {
    json!({"type":"call","operation":"request","input":{"type":"input"}})
}

fn wait(step: &str) -> Value {
    json!({"type":"wait-for","cutoff":"completedAt","completion":{"step":step,"name":"result"}})
}

fn project(operations: Value, bindings: Value, outcomes: &[&str]) -> String {
    let outcomes: serde_json::Map<_, _> = outcomes
        .iter()
        .map(|name| (name.to_string(), json!({"type":"null"})))
        .collect();
    json!({
        "apiVersion":"id.registrystack.org/formats/coordinator/project/v1",
        "kind":"CoordinatorProject",
        "project":{"id":"duty","version":"1"},
        "operations":operations,
        "workflow":{
            "input":{"operationInput":"request"},
            "deadlineSeconds":30 * DAY,
            "procedure":"procedure.bpmn",
            "processId":"duty",
            "workLists":{"intake":{"label":"Intake office"}},
            "deadlineFollowUp":{"office":"intake","work":"Check every open finding request"},
            "bindings":bindings,
            "outcomes":outcomes
        }
    })
    .to_string()
}

/// The external office has a Casework connection of its own.
fn workflow(expired: Value) -> String {
    let choose =
        |step: &str| json!({"type":"choose","choose":{"type":"step","step":step,"path":"/status"}});
    project(
        json!({
            "request":{"uses":"casework.submit-review-request/v1","connection":"review"},
            "request-outside":{"uses":"casework.submit-review-request/v1","connection":"external"},
            "read-fee":{"uses":"breg.read-record/v1","connection":"permits"}
        }),
        json!({
            "request-interview":submit(),
            "request-external":{"type":"call","operation":"request-outside","input":{"type":"input"}},
            "await-interview":wait("request-interview"),
            "await-external":wait("request-external"),
            "interview-finding":choose("await-interview"),
            "external-finding":choose("await-external"),
            "read-fee":{"type":"call","operation":"read-fee","input":{"type":"fields","fields":{
                "collection":{"type":"literal","value":"permit-applications"},
                "recordId":{"type":"literal","value":"00000000-0000-4000-8000-000000000001"}
            }}},
            "recorded":{"type":"finish","outcome":"recorded"},
            "declined":{"type":"finish","outcome":"declined"},
            "unanswered":handover("expired"),
            "expired":expired
        }),
        &["recorded", "declined", "expired"],
    )
}

fn flow(source: &str, target: &str) -> String {
    format!(
        r#"<sequenceFlow id="{source}-to-{target}" sourceRef="{source}" targetRef="{target}"/>"#
    )
}

/// The subprocess that receives the result of `request-{name}` as
/// `await-{name}`, with its interrupting timer routed to `expiry`.
fn review_wait(name: &str, expiry: &str) -> String {
    format!(
        r#"<subProcess id="await-{name}">
 <startEvent id="{name}-begin"/>
 <intermediateCatchEvent id="{name}-receive"><messageEventDefinition messageRef="request-{name}.result"/></intermediateCatchEvent>
 <endEvent id="{name}-received"/>
 {}{}
</subProcess>
<boundaryEvent id="{name}-timer" attachedToRef="await-{name}" cancelActivity="true">
 <timerEventDefinition><timeDuration>P29D</timeDuration></timerEventDefinition>
</boundaryEvent>{}"#,
        flow(&format!("{name}-begin"), &format!("{name}-receive")),
        flow(&format!("{name}-receive"), &format!("{name}-received")),
        flow(&format!("{name}-timer"), expiry),
    )
}

fn procedure(service_deadline: Option<i64>) -> String {
    let deadline = service_deadline.map_or_else(String::new, |seconds| {
        format!(r#"rs:serviceDeadlineSeconds="{seconds}" rs:onDeadline="expired""#)
    });
    let mut messages = String::new();
    let mut body = String::from(r#"<startEvent id="Start"/>"#);
    for name in ["interview", "external"] {
        messages += &format!(r#"<message id="request-{name}.result" name="{name} finding"/>"#);
        body += &format!(
            r#"<serviceTask id="request-{name}"/>{}<exclusiveGateway id="{name}-finding"/>"#,
            review_wait(name, "unanswered")
        );
    }
    body += r#"<serviceTask id="read-fee"/><endEvent id="recorded"/><endEvent id="declined"/><endEvent id="unanswered"/>"#;
    if service_deadline.is_some() {
        body += r#"<endEvent id="expired"/>"#;
    }
    let order = [&["Start"][..], &MAIN, &["interview-finding"]].concat();
    for pair in order.windows(2) {
        body += &flow(pair[0], pair[1]);
    }
    for (gateway, approved) in [
        ("interview-finding", "external-finding"),
        ("external-finding", "read-fee"),
    ] {
        for status in STATUSES {
            let target = if status == "approved" {
                approved
            } else {
                "declined"
            };
            body += &format!(
                r#"<sequenceFlow id="{gateway}-{status}" sourceRef="{gateway}" targetRef="{target}"><conditionExpression>{status}</conditionExpression></sequenceFlow>"#
            );
        }
    }
    body += &flow("read-fee", "recorded");
    format!(
        r#"{HEADER}{messages}<process id="duty" isExecutable="true" {deadline}>{body}</process></definitions>"#
    )
}

fn load(workflow: &str, procedure: &str) -> registry_coordinator::Result<Definition> {
    let root = tempfile::tempdir().unwrap();
    fs::write(root.path().join("workflow.yaml"), workflow).unwrap();
    fs::write(root.path().join("procedure.bpmn"), procedure).unwrap();
    Definition::load(root.path())
}

/// The workflow for a procedure with no service deadline, which binds no
/// `expired` ending.
fn workflow_without_service_deadline() -> Value {
    let mut project: Value = serde_json::from_str(&workflow(handover("expired"))).unwrap();
    project["workflow"]["bindings"]
        .as_object_mut()
        .unwrap()
        .remove("expired");
    project
}

fn definition(service_deadline: Option<i64>) -> Definition {
    let workflow = match service_deadline {
        Some(_) => workflow(handover("expired")),
        None => workflow_without_service_deadline().to_string(),
    };
    load(&workflow, &procedure(service_deadline)).unwrap()
}

#[test]
fn a_package_keeps_the_office_names_outside_the_revision() {
    let named = definition(None);
    let mut project = workflow_without_service_deadline();
    // An office without open work is still an office of this workflow.
    project["workflow"]["workLists"] =
        json!({"intake":{"label":"Front desk"},"archive":{"label":"Archive"}});
    let renamed = load(&project.to_string(), &procedure(None)).unwrap();
    let offices = |definition: &Definition| json!(definition.workflow.presentation.offices);
    assert_eq!(offices(&named), json!({"intake":"Intake office"}));
    assert_eq!(
        offices(&renamed),
        json!({"archive":"Archive","intake":"Front desk"})
    );
    assert_eq!(named.digest, renamed.digest);
}

fn digest(character: char) -> String {
    format!("sha256:{}", character.to_string().repeat(64))
}

fn input() -> Value {
    json!({
        "policy":{"id":"finding-review","version":"1","digest":digest('b')},
        "subject":{"source":"applications","type":"application","id":"application-7",
                   "version":"1","digest":digest('a')},
        "requesterReference":"filing-7",
        "context":{"mode":"submitted","snapshot":{"summary":"A synthetic application."}}
    })
}

/// One finding, decided `decided` seconds after filing. When `read` is set it
/// is first readable only then, as after an outage of the review source.
#[derive(Clone, Copy)]
struct Finding {
    status: &'static str,
    decided: i64,
    read: Option<i64>,
}

fn approved(decided: i64) -> Finding {
    Finding {
        status: "approved",
        decided,
        read: None,
    }
}

fn read_at(decided: i64, read: i64) -> Finding {
    Finding {
        read: Some(read),
        ..approved(decided)
    }
}

fn rejected(decided: i64) -> Finding {
    Finding {
        status: "rejected",
        ..approved(decided)
    }
}

fn request_id(number: u8) -> String {
    format!("00000000-0000-4000-8000-00000000001{number}")
}

/// The wait sample for review `number`; `None` is a review nobody answers.
fn sample(number: u8, filed: &str, finding: Option<Finding>) -> Value {
    let Some(finding) = finding else {
        return json!({"type":"timeout"});
    };
    let instant = |seconds: i64| {
        let filed: DateTime<Utc> = filed.parse().unwrap();
        (filed + Duration::seconds(seconds)).to_rfc3339()
    };
    let mut wait = json!({"type":"event","value":{
        "requestId":request_id(number),
        "subject":input()["subject"],
        "policy":input()["policy"],
        "submissionDigest":digest('c'),
        "resultId":format!("00000000-0000-4000-8000-00000000002{number}"),
        "status":finding.status,
        "outcome":finding.status,
        "completedAt":instant(finding.decided),
        "availableUntil":instant(90 * DAY)
    }});
    if let Some(read) = finding.read {
        wait["at"] = json!(instant(read));
        wait["finalReadAt"] = json!(instant(read));
    }
    wait
}

/// Where a case stops.
#[derive(Clone, Copy, Debug)]
enum End {
    /// Both findings approved, so the fee was read.
    Recorded,
    DeclinedAtInterview,
    DeclinedAtExternal,
    /// The service deadline or a wait timer handed over to the intake office.
    Expired,
    /// The run limit stopped the run and handed over to the intake office.
    RunLimit,
}

/// Run one case. The scenario engine refuses any difference in path, state,
/// outcome, elapsed time or handover office. `external` is absent when the run
/// never reaches that wait.
fn check(
    definition: &Definition,
    filed: &str,
    interview: Option<Finding>,
    external: Option<Option<Finding>>,
    end: End,
    elapsed: i64,
) {
    let mut waits = json!({"await-interview":sample(1, filed, interview)});
    if let Some(external) = external {
        waits["await-external"] = sample(2, filed, external);
    }
    let accepted = |number: u8| {
        json!([{"type":"success","value":{
            "requestId":request_id(number),
            "subject":input()["subject"],
            "policy":input()["policy"],
            "submissionDigest":digest('c')
        }}])
    };
    let mut replies = json!({"request-interview":accepted(1),"request-external":accepted(2)});
    let (tail, outcome): (&[&str], Option<&str>) = match end {
        End::Recorded => (
            &[
                "interview-finding",
                "external-finding",
                "read-fee",
                "recorded",
            ],
            Some("recorded"),
        ),
        End::DeclinedAtInterview => (&["interview-finding", "declined"], Some("declined")),
        End::DeclinedAtExternal => (
            &["interview-finding", "external-finding", "declined"],
            Some("declined"),
        ),
        End::Expired => (&["expired"], Some("expired")),
        End::RunLimit => (&[], None),
    };
    let visited = if external.is_some() { 4 } else { 3 };
    let mut expect = json!({
        "path":([&MAIN[..visited], tail].concat()),
        "state":if outcome.is_some() { "completed" } else { "deadline-exceeded" },
        "outcome":outcome.map_or_else(
            || json!({"type":"none"}),
            |value| json!({"type":"named","value":value})
        ),
        "workflowElapsedSeconds":elapsed
    });
    if matches!(end, End::Expired | End::RunLimit) {
        expect["followUp"] = json!("intake");
    } else {
        expect["followUpAbsent"] = json!(true);
    }
    if matches!(end, End::Recorded) {
        replies["read-fee"] = json!([{"type":"success","value":{
            "@context":"https://id.registrystack.org/contexts/registry-record/v1",
            "data":{"recordId":"00000000-0000-4000-8000-000000000001","revisionId":"1",
                    "domainData":{"activity":"Synthetic work","site":"Synthetic site",
                                  "office":"central","status":"submitted"}},
            "meta":{"registryId":"permit-register","datasetId":"applications",
                    "recordTypeId":"permit-application"}
        }}]);
    }
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("case.yaml");
    let case = json!({
        "apiVersion":scenarios::API_VERSION,
        "kind":scenarios::KIND,
        "id":"case",
        "admittedAt":filed,
        "input":input(),
        "replies":replies,
        "waits":waits,
        "expect":expect
    });
    fs::write(&path, case.to_string()).unwrap();
    let loaded = scenarios::load(&path).unwrap();
    if let Err(error) = scenarios::run(definition, &loaded.cases[0]) {
        panic!("{end:?} after {elapsed}s: {error:?}\n{case}");
    }
}

fn assert_handover_refused(workflow: &str, procedure: &str, field: &str) {
    let error = load(workflow, procedure)
        .err()
        .expect("a route drops an open review");
    assert_eq!(error.code, "coordinator.procedure.handover", "{error}");
    assert_eq!(error.field.as_deref(), Some(field), "{error}");
}

#[test]
fn a_service_deadline_cannot_close_a_run_over_an_open_review() {
    let silent = json!({"type":"finish","outcome":"expired"});
    assert_handover_refused(
        &workflow(silent),
        &procedure(Some(20 * DAY)),
        "/workflow/bindings/expired/followUp",
    );
}

/// One review whose operator cancel route goes to `target`.
fn cancellable(target: &str, cancelled: Value) -> (String, String) {
    let mut bindings = json!({
        "request-interview":submit(),
        "await-interview":wait("request-interview"),
        "recorded":{"type":"finish","outcome":"recorded"},
        "expired":handover("expired"),
        "cancelled":cancelled
    });
    let mut operations =
        json!({"request":{"uses":"casework.submit-review-request/v1","connection":"review"}});
    let mut reconciliation = String::new();
    if target == "withdraw" {
        operations["withdraw"] =
            json!({"uses":"casework.cancel-review-request/v1","connection":"review"});
        bindings["withdraw"] = json!({"type":"call","operation":"withdraw","input":{"type":"fields","fields":{
            "request":{"type":"step","step":"request-interview"},
            "reason":{"type":"literal","value":"The operator cancelled the run."}
        }}});
        reconciliation = format!(
            r#"<serviceTask id="withdraw"/>{}"#,
            flow("withdraw", "cancelled")
        );
    }
    let procedure = format!(
        r#"{HEADER}<message id="request-interview.result" name="finding"/><message id="Cancel" name="Run cancelled"/>
<process id="duty" isExecutable="true"><startEvent id="Start"/><serviceTask id="request-interview"/>{}
<boundaryEvent id="stop" attachedToRef="await-interview"><messageEventDefinition messageRef="Cancel"/></boundaryEvent>
<endEvent id="recorded"/><endEvent id="expired"/><endEvent id="cancelled"/>{reconciliation}{}{}{}</process></definitions>"#,
        review_wait("interview", "expired"),
        flow("Start", "request-interview"),
        flow("request-interview", "await-interview"),
        flow("await-interview", "recorded") + &flow("stop", target),
    );
    let outcomes = ["recorded", "expired", "cancelled"];
    (project(operations, bindings, &outcomes), procedure)
}

#[test]
fn an_operator_cancel_cannot_end_a_run_over_an_open_review() {
    let silent = json!({"type":"finish","outcome":"cancelled"});
    let (workflow, procedure) = cancellable("cancelled", silent.clone());
    assert_handover_refused(
        &workflow,
        &procedure,
        "/workflow/bindings/cancelled/followUp",
    );

    // A handover keeps the review visible, and an explicit withdrawal
    // reconciles it before an ordinary finish.
    for (target, ending) in [("cancelled", handover("cancelled")), ("withdraw", silent)] {
        let (workflow, procedure) = cancellable(target, ending);
        load(&workflow, &procedure).unwrap_or_else(|error| panic!("{target}: {error:?}"));
    }
}

#[test]
fn a_cancel_with_no_withdrawal_route_is_predicted_as_refused() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path().join("case.yaml");
    let accepted = |number: u8| {
        json!([{"type":"success","value":{
            "requestId":request_id(number),
            "subject":input()["subject"],
            "policy":input()["policy"],
            "submissionDigest":digest('c')
        }}])
    };
    let case = json!({
        "apiVersion":scenarios::API_VERSION,
        "kind":scenarios::KIND,
        "id":"case",
        "admittedAt":FILED,
        "input":input(),
        "replies":{"request-interview":accepted(1),"request-external":accepted(2)},
        "waits":{"await-interview":{"type":"cancel"}},
        "expect":{"path":MAIN[..3],"state":"cancelled","outcome":{"type":"none"},
                  "workflowElapsedSeconds":0}
    });
    fs::write(&path, case.to_string()).unwrap();
    let loaded = scenarios::load(&path).unwrap();
    let error = scenarios::run(&definition(None), &loaded.cases[0])
        .err()
        .expect("the cancel is refused");
    assert_eq!(error.code, "scenario.cancel-refused", "{error:?}");
}

#[test]
fn a_cancel_route_cannot_drop_a_second_open_review() {
    let mut workflow = workflow_without_service_deadline();
    workflow["workflow"]["bindings"]["cancelled"] = json!({"type":"finish","outcome":"declined"});
    // Cancelling the interview wait ends directly while the external review,
    // already requested, has no answer.
    let cancel = format!(
        r#"<boundaryEvent id="stop" attachedToRef="await-interview"><messageEventDefinition messageRef="Cancel"/></boundaryEvent><endEvent id="cancelled"/>{}</process>"#,
        flow("stop", "cancelled")
    );
    let procedure = procedure(None).replace("</process>", &cancel).replace(
        "<process ",
        r#"<message id="Cancel" name="Run cancelled"/><process "#,
    );
    assert_handover_refused(
        &workflow.to_string(),
        &procedure,
        "/workflow/bindings/cancelled/followUp",
    );
}

#[test]
fn the_fee_is_read_only_when_both_findings_land_inside_the_run_limit() {
    let definition = definition(None);
    let interview = Some(approved(12 * DAY));
    let external = |days: i64| Some(Some(approved((12 + days) * DAY)));
    check(
        &definition,
        FILED,
        interview,
        external(17),
        End::Recorded,
        29 * DAY,
    );
    for days in [18, 19] {
        check(
            &definition,
            FILED,
            interview,
            external(days),
            End::RunLimit,
            30 * DAY,
        );
    }
}

#[test]
fn an_answer_on_day_30_loses_the_tie_to_the_run_limit() {
    let definition = definition(None);
    let interview = Some(approved(DAY));
    for (decided, end) in [(30 * DAY - 1, End::Recorded), (30 * DAY, End::RunLimit)] {
        let external = Some(Some(approved(decided)));
        check(&definition, FILED, interview, external, end, decided);
    }
}

#[test]
fn the_authority_limit_judges_the_decision_time_and_not_the_read_time() {
    let definition = definition(Some(20 * DAY));
    let interview = Some(approved(5 * DAY));
    for (decided, end) in [
        (20 * DAY - 1, End::Recorded),
        (20 * DAY, End::Recorded),
        (20 * DAY + 1, End::Expired),
    ] {
        let external = Some(Some(read_at(decided, 22 * DAY)));
        check(&definition, FILED, interview, external, end, 22 * DAY);
    }
    // No decision at all: the handover is taken at the limit.
    check(
        &definition,
        FILED,
        interview,
        Some(None),
        End::Expired,
        20 * DAY,
    );
}

/// Rehearse a case that stops at the first request or its wait.
fn stop(
    definition: &Definition,
    replies: Value,
    waits: Value,
    state: &str,
    office: Value,
) -> registry_coordinator::Result<Option<String>> {
    let path: &[&str] = if waits == json!({}) {
        &MAIN[..1]
    } else {
        &["request-interview", "request-external", "await-interview"]
    };
    let mut expect = json!({"path":path,"state":state,"outcome":{"type":"none"}});
    expect
        .as_object_mut()
        .unwrap()
        .extend(office.as_object().unwrap().clone());
    let case = json!({
        "apiVersion":scenarios::API_VERSION, "kind":scenarios::KIND, "id":"stopped",
        "admittedAt":FILED, "input":input(), "replies":replies, "waits":waits, "expect":expect
    });
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("case.yaml");
    fs::write(&file, case.to_string()).unwrap();
    let loaded = scenarios::load(&file).unwrap();
    scenarios::run(definition, &loaded.cases[0]).map(|report| report.follow_up)
}

#[test]
fn a_stopped_case_names_the_office_of_the_run_limit() {
    let owned = definition(None);
    let mut snapshot: Value = serde_json::from_str(&owned.snapshot().unwrap()).unwrap();
    snapshot["workflow"]["steps"]["await-interview"]
        .as_object_mut()
        .unwrap()
        .remove("onTimeout");
    let unrouted = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    let accepted = |number: u8| {
        json!([{"type":"success","value":{
            "requestId":request_id(number), "subject":input()["subject"],
            "policy":input()["policy"], "submissionDigest":digest('c')
        }}])
    };
    let first = |reply: Value| json!({"request-interview":[reply]});
    for (definition, replies, waits, state) in [
        (
            &owned,
            first(json!({"type":"uncertain","code":"response-lost"})),
            json!({}),
            "uncertain",
        ),
        (
            &owned,
            first(json!({"type":"refused","code":"product-forbidden"})),
            json!({}),
            "refused",
        ),
        (
            &owned,
            first(json!({"type":"retryable","code":"service-unavailable"})),
            json!({}),
            "retryable",
        ),
        (
            &unrouted,
            json!({"request-interview":accepted(1),"request-external":accepted(2)}),
            json!({"await-interview":{"type":"timeout"}}),
            "timed-out",
        ),
    ] {
        let named = stop(
            definition,
            replies.clone(),
            waits.clone(),
            state,
            json!({"followUp":"intake"}),
        );
        assert_eq!(named.unwrap().as_deref(), Some("intake"), "{state}");
        let denied = stop(
            definition,
            replies,
            waits,
            state,
            json!({"followUpAbsent":true}),
        );
        assert_eq!(
            denied.unwrap_err().field.as_deref(),
            Some("/expect/followUpAbsent"),
            "{state}"
        );
    }
    snapshot["workflow"]
        .as_object_mut()
        .unwrap()
        .remove("deadlineFollowUp");
    let nobody = Definition::from_snapshot(&snapshot.to_string()).unwrap();
    let refused = first(json!({"type":"refused","code":"product-forbidden"}));
    let unowned = stop(
        &nobody,
        refused,
        json!({}),
        "refused",
        json!({"followUpAbsent":true}),
    );
    assert_eq!(unowned.unwrap(), None);
}

#[test]
fn a_source_outage_keeps_the_open_review_handed_over() {
    let definition = definition(Some(20 * DAY));
    let interview = Some(approved(5 * DAY));
    // The source returns after the limit with a late decision.
    let late = Some(Some(read_at(21 * DAY, 25 * DAY)));
    check(&definition, FILED, interview, late, End::Expired, 25 * DAY);
    // It stays out through the run limit. Even a timely decision is not
    // assumed, and the run limit hands the open work over.
    let unread = Some(Some(read_at(19 * DAY, 30 * DAY)));
    check(
        &definition,
        FILED,
        interview,
        unread,
        End::RunLimit,
        30 * DAY,
    );
}

#[test]
fn the_authority_answer_does_not_depend_on_which_finding_lands_first() {
    let definition = definition(Some(20 * DAY));
    for (first, second) in [(3 * DAY, 7 * DAY), (7 * DAY, 3 * DAY)] {
        for (interview, external, end) in [
            (approved(first), approved(second), End::Recorded),
            (approved(first), rejected(second), End::DeclinedAtExternal),
        ] {
            let external = Some(Some(external));
            check(&definition, FILED, Some(interview), external, end, 7 * DAY);
        }
        // A rejected interview does not end the run over an unanswered
        // external review: that review is handed over at the service deadline.
        let interview = Some(rejected(first));
        check(
            &definition,
            FILED,
            interview,
            Some(None),
            End::Expired,
            20 * DAY,
        );
        // A rejected interview ends the run without reading the fee.
        let external = Some(Some(approved(second)));
        check(
            &definition,
            FILED,
            Some(rejected(first)),
            external,
            End::DeclinedAtInterview,
            7 * DAY,
        );
    }
}

#[test]
fn each_filing_keeps_its_own_due_day() {
    let definition = definition(Some(10 * DAY));
    // Filed on days 1 and 14, so due on days 11 and 24.
    for filed in ["2026-03-01T00:00:00Z", "2026-03-14T00:00:00Z"] {
        check(&definition, filed, None, None, End::Expired, 10 * DAY);
    }
}

#[test]
fn a_concurrent_join_is_refused_before_anything_can_run() {
    let linear = procedure(None);
    let next = flow("request-interview", "request-external");
    let split = linear.replace(
        &next,
        &format!(r#"{next}<sequenceFlow id="also" sourceRef="request-interview" targetRef="await-interview"/>"#),
    );
    let gateway = linear.replace(
        r#"<serviceTask id="read-fee"/>"#,
        r#"<parallelGateway id="both"/><serviceTask id="read-fee"/>"#,
    );
    for xml in [split, gateway] {
        assert_ne!(xml, linear);
        let error = load(&workflow(handover("expired")), &xml)
            .err()
            .expect("no concurrent routes");
        assert_eq!(error.code, "coordinator.procedure.invalid", "{error}");
    }
}
