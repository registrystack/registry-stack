// SPDX-License-Identifier: Apache-2.0
//! A register answers with the record that was asked for, or the procedure
//! stops. The read has one successor and decides nothing.
use super::{
    officer_decision::{alone, install, installation, promote, read_yaml, try_example, vary},
    plan, run, save, workflow_file,
};
use serde_json::{json, Value};
use std::fs;

const RECORD: &str = "00000000-0000-4000-8000-000000000021";
const OTHER: &str = "00000000-0000-4000-8000-000000000022";
const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";

// The event names a record and nothing else. The register, this service and
// the office's policy each use their own names for the same facts.
pub(super) fn register(service: &mut Value) {
    let reference = json!({"title":"Application reference","type":"string","format":"uuid"});
    service["types"]["application-reference"] = json!({"title":"Application reference",
        "type":"object","additionalProperties":false,"required":["application"],
        "properties":{"application":reference}});
    let facts = &mut service["types"]["submitted-application"];
    facts["properties"]["stage"] = json!({"type":"string","const":"submitted"});
    facts["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("stage"));
    let start = &mut service["starts"]["submitted"];
    start["event"] = json!({"type":"object","required":["subject"],"properties":{"subject":{
        "type":"object","required":["recordReference"],"properties":{"recordReference":reference}}}});
    start["input"] = json!({"type":"fields","fields":{
        "application":{"type":"input","path":"/subject/recordReference"}}});
    start["produces"] = json!("application-reference");
    service["operations"]["read-application"] =
        json!({"uses":"breg.read-record/v1","connection":"applications"});
    service["offers"]["application"] = json!({
        "label":"Read the submitted application","kind":"action","operation":"read-application",
        "inputs":{"reference":"application-reference"},
        "record":{"collection":"permit-applications",
            "idFrom":{"slot":"reference","field":"application"},
            "facts":{
                "application":"/data/recordId",
                "version":"/data/revisionId",
                "contentDigest":"/data/domainData/fingerprint",
                "activity":"/data/domainData/trade",
                "location":"/data/domainData/site",
                "stage":"/data/domainData/status"},
            "produces":"submitted-application"}});
    service["offers"]["decision"]["review"]["show"] = json!({
        "businessActivity":{"slot":"application","field":"activity"},
        "workSite":{"slot":"application","field":"location"}});
}

fn registered() -> tempfile::TempDir {
    let temp = installation();
    vary(temp.path(), register);
    temp
}

fn ending(id: &str, from: &str, exit: &str, label: &str) -> Value {
    json!({"id":id,"from":from,"exit":exit,"label":label,"meaning":super::meaning(exit),
        "followUp":{"office":"intake","work":"Follow up the application."}})
}

fn journey() -> Value {
    json!({"start":"permits.submitted","limitSeconds":2_592_000,
        "deadlineFollowUp":{"office":"intake","work":"Review the unfinished application."},
        "placements":[
            {"id":"work-1","offer":"permits.application","from":"start","exit":"next"},
            {"id":"work-2","offer":"permits.decision","from":"work-1","exit":"next",
                "office":"central","waitSeconds":1_209_600},
            {"id":"work-3","offer":"permits.fee","from":"work-2","exit":"approved"}],
        "endings":[
            ending("end-1","work-3","paid","Ready to issue"),
            ending("end-2","work-3","unpaid","Fee outstanding"),
            ending("end-3","work-2","rejected","Refused"),
            ending("end-4","work-2","changes-requested","Corrections requested"),
            ending("end-5","work-2","cancelled","Request cancelled"),
            ending("end-6","work-2","superseded","Newer version submitted"),
            ending("end-7","work-2","pending-at-limit","No decision in time")]})
}

fn example(id: &str, results: &[&str], end: &str) -> Value {
    let mut reads = vec![
        json!({"id":"work-1","query":{"recordId":RECORD},"result":"next",
        "output":{"application":RECORD,"version":"3","contentDigest":DIGEST,
            "activity":"street-market","location":"harbour-square","stage":"submitted"}}),
    ];
    let shown = [
        json!({"businessActivity":"street-market","workSite":"harbour-square"}),
        json!({"application":RECORD}),
    ];
    for (n, result) in results.iter().enumerate() {
        reads.push(json!({"id":format!("work-{}",n+2),"query":shown[n],"result":result}));
    }
    json!({"id":id,"start":{"application":RECORD},
        "events":{"permits.submitted":{"/subject/recordReference":RECORD}},
        "reads":reads,"ending":end,"office":"intake"})
}

fn examples() -> Vec<Value> {
    vec![
        example("approved", &["approved", "paid"], "end-1"),
        example("unpaid", &["approved", "unpaid"], "end-2"),
        example("rejected", &["rejected"], "end-3"),
        example("changes", &["changes-requested"], "end-4"),
        example("cancelled", &["cancelled"], "end-5"),
        example("superseded", &["superseded"], "end-6"),
        example("undecided", &["pending-at-limit"], "end-7"),
    ]
}

fn activity(id: &str, offer: &str, from: &str, exit: &str) -> Value {
    json!({"id":id,"offer":format!("permits.{offer}"),"from":from,"exit":exit})
}

fn decision(id: &str, from: &str, exit: &str, source: &str) -> Value {
    let mut decision = activity(id, "decision", from, exit);
    decision["office"] = json!("central");
    decision["waitSeconds"] = json!(1_209_600);
    decision["sources"] = json!([{"role":"submitted-application","from":source}]);
    decision
}

fn endings(from: &str) -> Value {
    json!([
        ending("end-1", from, "approved", "Ready to issue"),
        ending("end-2", from, "rejected", "Refused"),
        ending("end-3", from, "changes-requested", "Corrections requested"),
        ending("end-4", from, "cancelled", "Request cancelled"),
        ending("end-5", from, "superseded", "Newer version submitted"),
        ending("end-6", from, "pending-at-limit", "No decision in time")
    ])
}

/// An unpaid application is read again. That read shares the ending of a
/// refusal, and nothing uses its facts.
fn unpaid_read() -> Value {
    let mut choices = journey();
    choices["placements"] = json!([
        activity("work-1", "application", "start", "next"),
        activity("work-2", "fee", "work-1", "next"),
        decision("work-3", "work-2", "paid", "work-1"),
        activity("work-4", "application", "work-2", "unpaid")
    ]);
    choices["endings"] = endings("work-3");
    choices["joins"] = json!([{"from":"work-4","exit":"next","to":"end-2"}]);
    choices
}

fn read(id: &str) -> Value {
    let mut read = example("x", &[], "end-1")["reads"][0].clone();
    read["id"] = json!(id);
    read
}

fn charged(result: &str) -> Value {
    json!({"id":"work-2","query":{"application":RECORD},"result":result})
}

fn decided(id: &str, result: &str) -> Value {
    json!({"id":id,"query":{"businessActivity":"street-market",
        "workSite":"harbour-square"},"result":result})
}

#[test]
fn an_owner_reads_the_record_before_an_office_decides_on_it() {
    let temp = registered();
    let root = temp.path();
    let offered = run(root, "author", &["--draft"], true);
    let read = offered["activities"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["id"] == "permits.application")
        .unwrap();
    // One way on, and no result to choose from.
    assert_eq!(read["exits"], json!(["next"]));
    assert_eq!(read["wait"], Value::Null);

    let report = plan(root, &journey(), true);
    assert!(report.get("rehearsalBlocker").is_none(), "{report}");
    let bindings = &workflow_file(&report)["workflow"]["bindings"];
    let fields = &bindings["work-2"]["input"]["fields"];
    let fact = |path: &str| json!({"type":"step","step":"work-1","path":path});
    assert_eq!(fields["subject"]["fields"]["id"], fact("/data/recordId"));
    assert_eq!(
        fields["subject"]["fields"]["version"],
        fact("/data/revisionId")
    );
    assert_eq!(
        fields["context"]["fields"]["snapshot"]["fields"],
        json!({"businessActivity":fact("/data/domainData/trade"),
            "workSite":fact("/data/domainData/site")})
    );
    assert!(!report["files"]["procedure.bpmn"]
        .as_str()
        .unwrap()
        .contains("result-work-1"));
    save(root, &report);
    let reopened = run(root, "author", &["--draft"], true);
    assert_eq!(reopened["files"], report["files"]);
    assert_eq!(reopened["choices"], report["choices"]);

    for input in examples() {
        let tried = try_example(root, &input, true);
        assert_eq!(tried["case"]["outcome"], input["ending"], "{input}");
    }
    let promoted = promote(root, &examples(), true);
    let workflow = &workflow_file(&promoted)["workflow"];
    assert_eq!(
        workflow["activities"]["work-1"],
        json!({"kind":"action","label":"Read the submitted application","elements":["work-1"]})
    );
    let checked = install(&promoted["files"]);
    let root = checked.path();
    for name in [
        "dependencies.yaml",
        "packs/permits/pack.yaml",
        "packs/permits/service.yaml",
    ] {
        fs::copy(temp.path().join(name), root.join(name)).unwrap();
    }
    run(root, "check", &["--deny-warnings", "--explain"], true);
    let tests = run(root, "test", &[], true);
    assert_eq!(tests["fixtures"].as_array().unwrap().len(), 7, "{tests}");
    let revised = run(root, "author", &["--draft"], true);
    let mut expected = report["choices"].clone();
    expected["examples"] = json!(examples());
    assert_eq!(revised["choices"], expected);
    assert_eq!(
        revised["files"]["procedure.bpmn"],
        report["files"]["procedure.bpmn"]
    );
}

fn message(report: &Value) -> &str {
    report["diagnostics"][0]["message"].as_str().unwrap()
}

fn place(report: &Value) -> (&str, &str) {
    let finding = &report["diagnostics"][0];
    (
        finding["source"]["file"].as_str().unwrap_or_default(),
        finding["path"].as_str().unwrap(),
    )
}

// The register answers for itself. The checked procedure must stop at the
// step that would rely on a wrong record, a missing fact or a value the
// service does not accept, and must not repeat that value.
#[test]
fn an_unexpected_record_never_reaches_the_office() {
    let temp = registered();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    let answers: [(&str, &str, Value); 7] = [
        ("another record", "/recordId", json!(OTHER)),
        ("no revision", "/revisionId", Value::Null),
        ("a draft", "/domainData/status", json!("withdrawn-draft")),
        ("a hidden fact", "/domainData/site", Value::Null),
        (
            "a hidden fact that is not sent",
            "/domainData/status",
            Value::Null,
        ),
        (
            "more than text",
            "/domainData/site",
            json!({"private":"withdrawn-draft"}),
        ),
        (
            "another digest",
            "/domainData/fingerprint",
            json!("withdrawn-draft"),
        ),
    ];
    for (case, field, value) in answers {
        let checked = alone(&files);
        let path = checked.path().join("fixtures/approved.yaml");
        let mut fixture = read_yaml(&path);
        let data = &mut fixture["replies"]["work-1"][0]["value"]["data"];
        let (parent, key) = field.rsplit_once('/').unwrap();
        let parent = data.pointer_mut(parent).unwrap().as_object_mut().unwrap();
        if value.is_null() {
            parent.remove(key);
        } else {
            parent.insert(key.to_owned(), value);
        }
        fs::write(&path, fixture.to_string()).unwrap();
        let refused = run(checked.path(), "test", &[], false);
        let diagnostics = refused["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1, "{case}: {refused}");
        assert!(!refused.to_string().contains("withdrawn-draft"), "{case}");
        let (code, path) = match case {
            "another record" => ("coordinator.scenario.reply", "/replies/work-1/0"),
            "no revision" => (
                "coordinator.scenario.reply-output",
                "/replies/work-1/0/value/data",
            ),
            _ => (
                "coordinator.transform.input",
                "/workflow/bindings/work-2/input",
            ),
        };
        assert_eq!(diagnostics[0]["code"], code, "{case}: {refused}");
        assert_eq!(diagnostics[0]["path"], path, "{case}: {refused}");
    }
}

#[test]
fn a_predicted_record_must_be_the_one_the_procedure_asks_for() {
    let temp = registered();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let refused = |edit: &dyn Fn(&mut Value)| {
        let mut input = example("approved", &["approved", "paid"], "end-1");
        edit(&mut input["reads"][0]);
        try_example(root, &input, false)
    };
    let asked = refused(&|read| read["query"]["recordId"] = json!(OTHER));
    assert_eq!(
        place(&asked),
        ("example.json", "/expect/reads/0/query/recordId")
    );
    assert_eq!(
        message(&asked),
        "The procedure asks the register for a different record."
    );
    let answered = refused(&|read| read["output"]["application"] = json!(OTHER));
    assert_eq!(
        place(&answered),
        ("example.json", "/expect/reads/0/output/application")
    );
    assert!(
        message(&answered).contains("different record"),
        "{answered}"
    );
    for edit in [
        &|read: &mut Value| read["echo"] = json!({"recordId":RECORD}),
        &|read: &mut Value| read["pending"] = json!(1),
        &|read: &mut Value| read["result"] = json!("approved"),
        &|read: &mut Value| {
            read.as_object_mut().unwrap().remove("output");
        },
    ] as [&dyn Fn(&mut Value); 4]
    {
        refused(edit);
    }
}

#[test]
fn a_service_must_describe_the_whole_record_it_supplies() {
    let refused = |edit: &dyn Fn(&mut Value)| {
        let temp = installation();
        vary(temp.path(), |service| {
            register(service);
            edit(service);
        });
        run(temp.path(), "author", &["--draft"], false)
    };
    let offer = "/offers/application";
    let cases: [(&str, Value, &str, &str); 12] = [
        (
            "record/facts/version",
            Value::Null,
            "/record/facts",
            "must match the fields",
        ),
        (
            "record/facts/version",
            json!("/data/recordId"),
            "/record/facts",
            "its own field",
        ),
        (
            "record/facts/version",
            json!("/meta/registryId"),
            "/record/facts",
            "its own field",
        ),
        (
            "record/facts/version",
            json!("/data/domainData/a/b"),
            "/record/facts",
            "its own field",
        ),
        (
            "record/facts/version",
            json!("/data/domainData/version"),
            "/record/facts",
            "revision of the record",
        ),
        (
            "record/facts/extra",
            json!("/data/domainData/extra"),
            "/record/facts",
            "must match the fields",
        ),
        ("kind", json!("ask-for-decision"), "/record", "kind action"),
        (
            "decision",
            json!("/data/domainData/status"),
            "/record",
            "kind action",
        ),
        (
            "query",
            json!({"application":{"slot":"reference","field":"application"}}),
            "/record",
            "kind action",
        ),
        (
            "expose",
            json!({"onExit":"next","path":"/data","produces":"submitted-application"}),
            "/record",
            "kind action",
        ),
        ("operation", json!("read-fee"), "/record", "kind action"),
        ("record", Value::Null, "/record", "kind action"),
    ];
    for (member, value, field, expected) in cases {
        let report = refused(&|service| {
            let (parent, key) = match member.rsplit_once('/') {
                Some((parent, key)) => (format!("{offer}/{parent}"), key),
                None => (offer.to_owned(), member),
            };
            let parent = service
                .pointer_mut(&parent)
                .unwrap()
                .as_object_mut()
                .unwrap();
            if value.is_null() {
                parent.remove(key);
            } else {
                parent.insert(key.to_owned(), value.clone());
            }
        });
        assert!(message(&report).contains(expected), "{member}: {report}");
        assert_eq!(
            place(&report),
            (
                "packs/permits/service.yaml",
                format!("{offer}{field}").as_str()
            ),
            "{member}"
        );
    }
    let untyped = refused(&|service| {
        for field in [
            "/types/application-reference/properties/application",
            "/starts/submitted/event/properties/subject/properties/recordReference",
        ] {
            let field = service.pointer_mut(field).unwrap().as_object_mut().unwrap();
            field.remove("format");
        }
    });
    assert!(message(&untyped).contains("format uuid"), "{untyped}");
    let numeric = refused(&|service| {
        service["types"]["submitted-application"]["properties"]["activity"] =
            json!({"type":"integer"});
    });
    assert!(!message(&numeric).is_empty());
    let open = refused(&|service| {
        service["types"]["submitted-application"]["additionalProperties"] = json!(true);
    });
    assert!(message(&open).contains("must match the fields"), "{open}");
    refused(&|service| {
        service["operations"]["read-application"]["path"] = json!("applications/one");
    });
}

// The step that uses a record checks its facts. Until there is one, the owner
// can keep the draft but not rehearse or share it.
#[test]
fn a_read_names_the_very_record_and_revision_it_returned() {
    let subject =
        json!({"source":"permits","type":"permit-application","referenceField":"location"});
    for (member, field, accepted) in [
        ("idField", None, true),
        ("idField", Some("application"), true),
        ("versionField", Some("version"), true),
        ("idField", Some("location"), false),
        ("versionField", Some("activity"), false),
        ("referenceField", Some("caretaker"), false),
    ] {
        let temp = registered();
        vary(temp.path(), |service| {
            let record = &mut service["offers"]["application"]["record"];
            record["subject"] = subject.clone();
            if let Some(field) = field {
                record["subject"][member] = json!(field);
            }
        });
        let report = run(temp.path(), "author", &["--draft"], accepted);
        if !accepted {
            assert_eq!(
                report["diagnostics"][0]["path"],
                format!("/offers/application/record/subject/{member}"),
                "{report}"
            );
        }
    }
}

#[test]
fn a_record_that_nothing_uses_stays_a_draft() {
    let temp = registered();
    let root = temp.path();
    let mut choices = journey();
    choices["placements"].as_array_mut().unwrap().truncate(1);
    choices["endings"] = json!([ending("end-1", "work-1", "next", "Record found")]);
    let report = plan(root, &choices, true);
    assert_eq!(report["rehearsalBlocker"], "record-use", "{report}");
    save(root, &report);
    let refused = try_example(root, &example("found", &[], "end-1"), false);
    assert!(
        message(&refused).contains("Nothing uses the facts of this record"),
        "{refused}"
    );
}

#[test]
fn a_record_read_is_not_shared_with_other_procedures() {
    let temp = registered();
    let root = temp.path();
    save(root, &plan(root, &journey(), true));
    let files = promote(root, &examples(), true)["files"].clone();
    fs::create_dir_all(root.join("fixtures")).unwrap();
    for (name, body) in files.as_object().unwrap() {
        fs::write(root.join(name), body.as_str().unwrap()).unwrap();
    }
    for name in ["workflow.yaml", "procedure.bpmn"] {
        fs::remove_file(root.join("draft").join(name)).unwrap();
    }
    fs::write(
        root.join("export.json"),
        json!({"publisher":"permits-office","id":"read","version":"1.0.0",
            "placements":["work-1","work-2"]})
        .to_string(),
    )
    .unwrap();
    let refused = run(root, "author", &["--export-activity"], false);
    assert!(
        message(&refused).contains("belongs to the register of this procedure"),
        "{refused}"
    );
}

// Routes can meet at a record read, and a record read can meet another route.
#[test]
fn a_record_read_takes_part_in_shared_routes() {
    // Both fee results lead to a fresh read, and the decision relies on it.
    let mut into = journey();
    into["placements"] = json!([
        activity("work-1", "application", "start", "next"),
        activity("work-2", "fee", "work-1", "next"),
        activity("work-3", "application", "work-2", "paid"),
        decision("work-4", "work-3", "next", "work-3")
    ]);
    into["endings"] = endings("work-4");
    into["joins"] = json!([{"from":"work-2","exit":"unpaid","to":"work-3"}]);
    let out = unpaid_read();
    // The record changed between the two reads.
    let mut newer = read("work-3");
    newer["output"]["version"] = json!("4");
    newer["output"]["contentDigest"] = json!(DIGEST.replace("01", "02"));
    newer["output"]["location"] = json!("old-mill");
    let mut redecided = decided("work-4", "approved");
    redecided["query"]["workSite"] = json!("old-mill");
    for (choices, visits, end) in [
        (
            &into,
            json!([read("work-1"), charged("unpaid"), newer, redecided]),
            "end-1",
        ),
        (
            &out,
            json!([
                read("work-1"),
                charged("paid"),
                decided("work-3", "rejected")
            ]),
            "end-2",
        ),
        (
            &out,
            json!([read("work-1"), charged("unpaid"), read("work-4")]),
            "end-2",
        ),
    ] {
        let temp = registered();
        let root = temp.path();
        let report = plan(root, choices, true);
        let blocker = report.get("rehearsalBlocker");
        assert!(blocker.is_none(), "{blocker:?} {}", report["suppliers"]);
        save(root, &report);
        let mut input = example("shared", &[], end);
        input["reads"] = visits;
        try_example(root, &input, true);
        let reopened = run(root, "author", &["--draft"], true);
        assert_eq!(reopened["files"], report["files"]);
        if *choices == into {
            let bindings = &workflow_file(&reopened)["workflow"]["bindings"];
            assert_subject(&bindings["work-4"]["input"], "work-3");
        }
    }
}

/// The office receives the identifier and revision of one record read.
fn assert_subject(input: &Value, read: &str) {
    let subject = &input["fields"]["subject"]["fields"];
    for (part, path) in [("id", "/data/recordId"), ("version", "/data/revisionId")] {
        assert_eq!(
            subject[part],
            json!({"type":"step","step":read,"path":path}),
            "{part}"
        );
    }
}

// A second register keeps the site. Its facts can support a decision about
// the application, but never stand in for the application itself.
fn with_site(service: &mut Value) {
    let reference = json!({"title":"Application reference","type":"string","format":"uuid"});
    service["types"]["submitted-application"]["properties"]["application"] = reference.clone();
    service["types"]["site"] = json!({"title":"Site","type":"object",
        "additionalProperties":false,"required":["site","revision","fingerprint","street"],
        "properties":{"site":reference,"revision":{"type":"string"},
            "fingerprint":{"type":"string","pattern":"^sha256:[0-9a-f]{64}$"},
            "street":{"type":"string"}}});
    service["operations"]["read-site"] =
        json!({"uses":"breg.read-record/v1","connection":"applications"});
    service["offers"]["site"] = json!({"label":"Read the site","kind":"action",
        "operation":"read-site","inputs":{"application":"submitted-application"},
        "record":{"collection":"sites","idFrom":{"slot":"application","field":"application"},
            "facts":{"site":"/data/recordId","revision":"/data/revisionId",
                "fingerprint":"/data/domainData/fingerprint","street":"/data/domainData/street"},
            "produces":"site"}});
    let decision = &mut service["offers"]["decision"];
    decision["inputs"]["site"] = json!("site");
    decision["review"]["reference"] = json!({"slot":"site","field":"site"});
    decision["review"]["show"]["street"] = json!({"slot":"site","field":"street"});
}

/// The event also carries a digest, next to the reference.
fn event_digest(service: &mut Value) {
    let digest = json!({"type":"string","pattern":"^sha256:[0-9a-f]{64}$"});
    let start = &mut service["starts"]["submitted"];
    start["input"]["fields"]["fingerprint"] = json!({"type":"input","path":"/data/fingerprint"});
    start["event"]["required"] = json!(["subject", "data"]);
    start["event"]["properties"]["data"] = json!({"type":"object",
        "required":["fingerprint"],"properties":{"fingerprint":digest}});
    let reference = &mut service["types"]["application-reference"];
    reference["required"] = json!(["application", "fingerprint"]);
    reference["properties"]["fingerprint"] = digest;
}

/// The fee service returns a digest of its own.
fn fee_digest(service: &mut Value) {
    let receipt = json!({"type":"object","additionalProperties":false,
        "required":["fingerprint"],"properties":{"fingerprint":{
            "type":"string","pattern":"^sha256:[0-9a-f]{64}$"}}});
    service["types"]["receipt"] = receipt.clone();
    let body = &mut service["operations"]["read-fee"]["responseSchema"]["properties"]["body"];
    body["properties"]["receipt"] = receipt;
    body["required"]
        .as_array_mut()
        .unwrap()
        .push(json!("receipt"));
    service["offers"]["fee"]["expose"] =
        json!({"onExit":"paid","path":"/body/receipt","produces":"receipt"});
}

fn site_read(id: &str) -> Value {
    json!({"id":id,"query":{"recordId":RECORD},"result":"next",
        "output":{"site":RECORD,"revision":"7","fingerprint":DIGEST,"street":"Harbour Road"}})
}

fn site_journey() -> Value {
    let mut choices = journey();
    choices["placements"] = json!([
        activity("work-1", "application", "start", "next"),
        activity("work-2", "site", "work-1", "next"),
        decision("work-3", "work-2", "next", "work-1")
    ]);
    choices["endings"] = endings("work-3");
    choices
}

#[test]
fn an_office_decides_on_the_record_and_revision_that_were_read() {
    type Edit = &'static dyn Fn(&mut Value);
    let source = |slot: &str, field: &str| json!({"slot":slot,"field":field});
    let cases = [
        ("version", source("application", "stage"), "version"),
        ("version", source("application", "location"), "version"),
        ("id", source("application", "activity"), "id"),
        // Another record has an identifier and a revision of its own.
        ("version", source("site", "revision"), "version"),
        ("id", source("site", "site"), "version"),
        ("digest", source("site", "fingerprint"), "digest"),
        // The event asked for the record. Only the read confirms it.
        ("id", source("reference", "application"), "id"),
        // Nothing shows which revision a digest from elsewhere describes.
        ("digest", source("reference", "fingerprint"), "digest"),
        ("digest", source("receipt", "fingerprint"), "digest"),
    ];
    let question: Edit = &|service| {
        let offer = &mut service["offers"]["decision"];
        let mut question = offer["review"].take();
        question.as_object_mut().unwrap().remove("decisions");
        question["answers"] = json!({"yes":{"label":"Yes"}});
        offer.as_object_mut().unwrap().remove("review");
        offer["question"] = question;
        offer["kind"] = json!("ask-for-answer");
    };
    let refused = |part: &str, from: &Value, edit: Edit| {
        let temp = installation();
        vary(temp.path(), |service| {
            register(service);
            with_site(service);
            let decision = &mut service["offers"]["decision"];
            decision["review"]["subject"][format!("{part}From")] = from.clone();
            if from["slot"] == "reference" {
                decision["inputs"]["reference"] = json!("application-reference");
                event_digest(service);
            } else if from["slot"] == "receipt" {
                decision["inputs"]["receipt"] = json!("receipt");
                fee_digest(service);
            }
            edit(service);
        });
        let mut choices = site_journey();
        if from["slot"] == "receipt" {
            choices["placements"] = json!([
                activity("work-1", "application", "start", "next"),
                activity("work-2", "site", "work-1", "next"),
                activity("work-3", "fee", "work-2", "next"),
                decision("work-4", "work-3", "paid", "work-1")
            ]);
            choices["endings"] = endings("work-4");
        }
        plan(temp.path(), &choices, false)
    };
    let check = |report: Value, key: &str, part: &str| {
        assert!(
            message(&report).contains("from the same record read"),
            "{part}: {report}"
        );
        assert_eq!(
            place(&report),
            (
                "packs/permits/service.yaml",
                format!("/offers/decision/{key}/subject/{part}From").as_str()
            )
        );
    };
    for (part, from, at) in &cases {
        check(refused(part, from, &|_| {}), "review", at);
    }
    // A question names the exact version it concerns in the same way.
    let (part, from, at) = &cases[0];
    check(refused(part, from, question), "question", at);
}

#[test]
fn other_facts_can_support_a_decision_about_a_record() {
    let temp = installation();
    let root = temp.path();
    vary(root, |service| {
        register(service);
        with_site(service);
    });
    let report = plan(root, &site_journey(), true);
    let input = &workflow_file(&report)["workflow"]["bindings"]["work-3"]["input"];
    assert_subject(input, "work-1");
    let site = |path: &str| json!({"type":"step","step":"work-2","path":path});
    assert_eq!(
        input["fields"]["requesterReference"],
        site("/data/recordId")
    );
    assert_eq!(
        input["fields"]["context"]["fields"]["snapshot"]["fields"]["street"],
        site("/data/domainData/street")
    );
    save(root, &report);
    let mut approved = example("approved", &[], "end-1");
    let mut answer = decided("work-3", "approved");
    answer["query"]["street"] = json!("Harbour Road");
    approved["reads"] = json!([read("work-1"), site_read("work-2"), answer]);
    try_example(root, &approved, true);

    // The event can also supply the subject itself, with a register read in
    // support of the decision.
    let temp = installation();
    let root = temp.path();
    vary(root, |service| {
        with_site(service);
        let reference = service["types"]["site"]["properties"]["site"].clone();
        let subject = &mut service["starts"]["submitted"]["event"]["properties"]["subject"];
        subject["properties"]["recordReference"] = reference;
    });
    let mut choices = journey();
    choices["placements"] = json!([
        activity("work-1", "site", "start", "next"),
        decision("work-2", "work-1", "next", "start")
    ]);
    choices["endings"] = endings("work-2");
    let report = plan(root, &choices, true);
    let input = &workflow_file(&report)["workflow"]["bindings"]["work-2"]["input"];
    assert_eq!(
        input["fields"]["subject"]["fields"]["version"],
        json!({"type":"input","path":"/version"})
    );
    save(root, &report);
    let facts = json!({"application":RECORD,"version":"3","contentDigest":DIGEST,
        "activity":"street-market","location":"harbour-square"});
    let mut approved = example("approved", &[], "end-1");
    approved["events"]["permits.submitted"] = json!({"/subject/recordReference":RECORD,
        "/data/version":"3","/data/contentDigest":DIGEST,"/data/activity":"street-market",
        "/data/location":"harbour-square"});
    approved["start"] = facts;
    approved["reads"] = json!([site_read("work-1"), {"id":"work-2","result":"approved",
        "query":{"activity":"street-market","location":"harbour-square","street":"Harbour Road"}}]);
    try_example(root, &approved, true);
}

// The procedure may never use a record it read. The owner's prediction must
// still be a record that the service can supply.
#[test]
fn a_predicted_record_must_fit_the_facts_of_the_service() {
    let temp = installation();
    let root = temp.path();
    vary(root, |service| {
        register(service);
        service["types"]["submitted-application"]["properties"]["application"] =
            service["types"]["application-reference"]["properties"]["application"].clone();
    });
    save(root, &plan(root, &unpaid_read(), true));
    let mut unpaid = example("unpaid", &[], "end-2");
    unpaid["reads"] = json!([read("work-1"), charged("unpaid"), read("work-4")]);
    try_example(root, &unpaid, true);
    let service = read_yaml(&root.join("packs/permits/service.yaml"));
    // The decision uses the first read. Nothing uses the last one.
    for index in [0, 2] {
        for (field, value) in [
            ("stage", "withdrawn-draft"),
            ("contentDigest", "withdrawn-draft"),
            ("application", "withdrawn-draft"),
        ] {
            let mut input = unpaid.clone();
            input["reads"][index]["output"][field] = json!(value);
            let tried = try_example(root, &input, false);
            let path = format!("/reads/{index}/output/{field}");
            assert_eq!(
                place(&tried),
                ("example.json", format!("/expect{path}").as_str()),
                "{tried}"
            );
            assert_eq!(tried["diagnostics"][0]["source"]["line"], 1, "{tried}");
            let facts = &service["types"]["submitted-application"]["properties"];
            let label = facts[field]["title"].as_str().unwrap_or(field);
            assert!(message(&tried).contains(label), "{tried}");
            assert!(!tried.to_string().contains(value), "{tried}");
            let promoted = promote(root, &[input], false);
            assert_eq!(
                place(&promoted),
                ("examples.json", format!("/examples/0{path}").as_str()),
                "{promoted}"
            );
        }
        let mut input = unpaid.clone();
        let output = input["reads"][index]["output"].as_object_mut().unwrap();
        output.remove("version");
        let tried = try_example(root, &input, false);
        let path = format!("/expect/reads/{index}/output");
        assert_eq!(place(&tried), ("example.json", path.as_str()), "{tried}");
        assert!(message(&tried).contains("version"), "{tried}");
    }
}
