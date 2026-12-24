// SPDX-License-Identifier: Apache-2.0
//! Questions that the owner of a procedure wrote, on real Casework and
//! PostgreSQL. `coordinatorctl author` makes each procedure from the starter
//! `event-permission`, and writes the display schemas that Casework uses.
//!
//! Run by products/coordinator/scripts/test-office-answer.sh.
#![cfg(feature = "postgres-test")]

#[allow(dead_code)]
#[path = "support/office_answer/mod.rs"]
mod office_answer;

use office_answer::{
    casework::{CaseworkOfficeProfile, NativeCasework},
    coordinator::{CoordinatorSpec, NativeCoordinator},
    fixture::{build_connections_with_messaging, read_yaml, run_coordinatorctl},
    messaging::NativeMessaging,
    require_distinct_databases, EphemeralRoot, LocalDistrictIssuer, CASEWORK_PRODUCER_SUBJECT,
    DISTRICT_ISSUER, EVENT_SOURCE_ID, PRIVATE_CANARY,
};
use registry_casework_client::{DecisionKind, ReviewTask, ReviewTaskContextData, ReviewTaskState};
use registry_platform_config::sha256_uri;
use serde_json::{json, Value};
use std::{
    ffi::OsStr,
    fs,
    path::{Path, PathBuf},
    time::{Duration, Instant},
};
use uuid::Uuid;
use wiremock::{
    matchers::{method, path},
    Mock, MockServer, ResponseTemplate,
};

const DIGEST: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000001";
const DAY: u64 = 86_400;
const PLACES: &str = "public-places";
const SAFETY: &str = "fire-safety";
/// The notice of a step needs an address. Without Messaging nothing listens
/// here, and no test lets the notice become due.
const NOBODY: &str = "http://127.0.0.1:1";
const SOON: Duration = Duration::from_secs(20);

const OFFICES: [CaseworkOfficeProfile; 2] = [
    CaseworkOfficeProfile {
        queue: PLACES,
        team: "public-places-officers",
        staff_subject: "officer-places-1",
        policy_id: "office-question",
        policy_version: "1",
    },
    CaseworkOfficeProfile {
        queue: SAFETY,
        team: "fire-safety-officers",
        staff_subject: "officer-safety-1",
        policy_id: "fire-safety-question",
        policy_version: "1",
    },
];

/// The starter as the person who runs the installation left it. The permits
/// office has a prepared notice.
fn install(dest: &Path) {
    let source = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/coordinator/starters/event-permission");
    fs::create_dir_all(dest.join("packs/events")).unwrap();
    for name in ["packs/events/pack.yaml", "packs/events/service.yaml"] {
        fs::copy(source.join(name), dest.join(name)).unwrap();
    }
    let mut all = read_yaml(&source.join("dependencies.yaml"));
    all["workLists"]["permits"]["reminder"] = json!({
        "connection":"notices","senderProfile":"transactional",
        "to":{"email":"permits@example.invalid"},"locale":"en",
        "template":{"id":"check-current-reviews","version":"1"}
    });
    fs::write(dest.join("dependencies.yaml"), all.to_string()).unwrap();
}

/// Install a changed service under its own verified pins.
fn vary(root: &Path, edit: &dyn Fn(&mut Value)) {
    let dir = root.join("packs/events");
    let mut service = read_yaml(&dir.join("service.yaml"));
    edit(&mut service);
    let service = service.to_string();
    let mut pack = read_yaml(&dir.join("pack.yaml"));
    pack["members"]["service.yaml"] = json!(sha256_uri(service.as_bytes()));
    let pack = pack.to_string();
    let mut all = read_yaml(&root.join("dependencies.yaml"));
    all["releases"]["events"]["digest"] = json!(sha256_uri(pack.as_bytes()));
    fs::write(dir.join("service.yaml"), service).unwrap();
    fs::write(dir.join("pack.yaml"), pack).unwrap();
    fs::write(root.join("dependencies.yaml"), all.to_string()).unwrap();
}

fn author(root: &Path, args: &[&str]) -> Value {
    let mut all = vec![OsStr::new("author")];
    all.extend(args.iter().map(|arg| OsStr::new(*arg)));
    all.push(root.as_os_str());
    let (ok, report, stderr) = run_coordinatorctl(&all);
    assert!(ok, "author {args:?}: {report} {stderr}");
    report
}

fn write(root: &Path, files: &Value) {
    for (name, body) in files.as_object().unwrap() {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, body.as_str().unwrap()).unwrap();
    }
}

/// The general policies of the two offices. The display schemas are the ones
/// that the tool writes for this installation.
fn casework_project(edit: impl FnOnce(&mut Value)) -> Vec<u8> {
    let root = EphemeralRoot::new("owner-question-policies-");
    install(root.path());
    let schemas = author(root.path(), &["--office-policies"])["files"].clone();
    let policy = |office: &str| {
        let schema = schemas[format!("{office}.schema.json")].as_str().unwrap();
        json!({"version":"1","purpose":"answer","context":{"mode":"submitted"},
            "stages":[{"id":"answer","queue":office,"decidingProfiles":["staff"],
                "excludeInitiator":false,"requiredApprovals":1}],
            "retention":{"terminalRetentionDays":90,"accountabilityRetentionDays":365},
            "displaySchema":serde_json::from_str::<Value>(schema).unwrap(),
            "resultSchema":{"type":"object","additionalProperties":false,"required":["result"],
                "properties":{"result":{"type":"string","minLength":1,"maxLength":128}}},
            "outcomes":{
                "done":{"label":"Done","settlement":"answered","reasonRequired":false,
                    "publicReason":"optional","resultRequired":true},
                "could-not-do":{"label":"Could not do it","settlement":"answered",
                    "reasonRequired":false,"publicReason":"required"}}})
    };
    let profile = |scope: &str, acts: &str| json!({"principalClaim":"sub","requiredScopes":[scope],"actsAs":acts});
    let mut project = json!({
        "apiVersion":"id.registrystack.org/formats/casework/project/v1",
        "kind":"CaseworkProject","project":{"id":"event-questions","version":"1"},
        "accessProfiles":{
            "staff":profile("casework:staff","staff"),
            "supervisor":profile("casework:supervisor","supervisor"),
            "administrator":profile("casework:admin","administrator"),
            "requester":profile("casework:request","requester")},
        "queues":{PLACES:{"label":"Public places office"},SAFETY:{"label":"Fire safety office"}},
        "reviewPolicies":{"office-question":policy(PLACES),"fire-safety-question":policy(SAFETY)},
        "trustedProducers":{"coordinator":{"profile":"requester","issuer":DISTRICT_ISSUER,
            "subject":CASEWORK_PRODUCER_SUBJECT,"sourceNamespaces":["events"],
            "reviewPolicies":["office-question","fire-safety-question"],
            "retention":{"receiptRetentionDays":30}}}
    });
    edit(&mut project);
    project.to_string().into_bytes()
}

fn ending(id: &str, from: &str, exit: &str, label: &str) -> Value {
    json!({"id":id,"from":from,"exit":exit,"label":label,"meaning":"other",
        "followUp":{"office":"permits","work":"Tell the applicant."}})
}

/// One question to the office for public places. The step keeps waiting.
fn one_question(step: &str, question: &str) -> Value {
    json!({"start":"events.submitted","limitSeconds":60 * DAY,
        "deadlineFollowUp":{"office":"permits","work":"Review the unfinished application."},
        "placements":[{"id":step,"label":"Check the place","from":"start","exit":"next",
            "ask":{"question":question,"instructions":"If nobody answers, call the caretaker.",
                "facts":["place","day"],
                "answers":[{"id":"free","label":"Yes, it is free"},
                    {"id":"taken","label":"No, it is taken"}]},
            "office":PLACES,"reminderAfterSeconds":10 * DAY,
            "whenLate":{"type":"keep-waiting","tell":"permits"}}],
        "endings":[
            ending("end-1",step,"free","Place free"),
            ending("end-2",step,"taken","Place taken"),
            ending("end-3",step,"could-not-do","Place not checked"),
            ending("end-4",step,"closed-without-answer","Question closed")]})
}

fn shown() -> Value {
    json!({"place":"Harbour square","day":"2027-05-08"})
}

fn example(id: &str, reads: Vec<Value>, end: &str) -> Value {
    json!({"id":id,
        "start":{"application":"application-7","version":"3","contentDigest":DIGEST,
            "event":"Harbour concert","place":"Harbour square","date":"2027-05-08"},
        "events":{"events.submitted":{"/subject/recordReference":"application-7",
            "/data/version":"3","/data/contentDigest":DIGEST,"/data/event":"Harbour concert",
            "/data/place":"Harbour square","/data/date":"2027-05-08"}},
        "reads":reads,"ending":end,"office":"permits"})
}

fn answer(step: &str, result: &str) -> Value {
    let mut read = json!({"id":step,"query":shown(),"result":result});
    if result == "could-not-do" {
        read["output"] = json!({"publicReason":"The book is lost."});
    }
    read
}

fn one_question_examples(step: &str) -> Vec<Value> {
    let results = ["free", "taken", "could-not-do", "closed-without-answer"];
    let all = results.iter().enumerate();
    all.map(|(index, result)| {
        let end = format!("end-{}", index + 1);
        example(result, vec![answer(step, result)], &end)
    })
    .collect()
}

/// A checked procedure, made as an owner makes it.
struct Procedure {
    dir: PathBuf,
    workflow: Value,
    _root: EphemeralRoot,
}

impl Procedure {
    fn new(id: &str, choices: &Value, examples: &[Value]) -> Self {
        Self::with_service(id, choices, examples, &|_| {})
    }

    fn with_service(
        id: &str,
        choices: &Value,
        examples: &[Value],
        edit: &dyn Fn(&mut Value),
    ) -> Self {
        let root = EphemeralRoot::new("owner-question-");
        let draft = root.path().join("draft");
        install(&draft);
        vary(&draft, edit);
        fs::write(draft.join("choices.json"), choices.to_string()).unwrap();
        let planned = author(&draft, &["--plan"]);
        write(&draft.join("draft"), &planned["files"]);
        let collection = json!({"project":{"id":id,"label":"Permission for an event"},
            "examples":examples});
        fs::write(draft.join("examples.json"), collection.to_string()).unwrap();
        let checked = author(&draft, &["--promote"]);
        let dir = root.path().join("checked");
        install(&dir);
        vary(&dir, edit);
        write(&dir, &checked["files"]);
        Self {
            workflow: read_yaml(&dir.join("workflow.yaml")),
            dir,
            _root: root,
        }
    }

    fn asking(id: &str, step: &str, question: &str) -> Self {
        let choices = one_question(step, question);
        Self::new(id, &choices, &one_question_examples(step))
    }

    async fn start(
        &self,
        issuer: &LocalDistrictIssuer,
        casework: &NativeCasework,
        messaging: Option<&NativeMessaging>,
    ) -> NativeCoordinator {
        self.start_beside(NOBODY, issuer, casework, messaging).await
    }

    /// Start with a register that the procedure reads from.
    async fn start_beside(
        &self,
        register: &str,
        issuer: &LocalDistrictIssuer,
        casework: &NativeCasework,
        messaging: Option<&NativeMessaging>,
    ) -> NativeCoordinator {
        let notices = messaging.map_or(NOBODY, |messaging| messaging.origin.as_str());
        let trigger = &self.workflow["workflow"]["eventTriggers"]["start"];
        let spec = CoordinatorSpec {
            workflow_id: self.workflow["project"]["id"].as_str().unwrap().into(),
            event_source_key: "events".into(),
            event_source: EVENT_SOURCE_ID.into(),
            trigger_id: "start".into(),
            event_type: trigger["eventType"].as_str().unwrap().into(),
            data_schema: trigger["dataSchema"].as_str().unwrap().into(),
            project_dir: self.dir.clone(),
            connections: build_connections_with_messaging(
                &self.workflow,
                register,
                &casework.origin,
                Some(notices),
                issuer,
            ),
        };
        NativeCoordinator::start(issuer, spec).await
    }
}

async fn submit(coordinator: &NativeCoordinator, application: &str, version: u64) -> Uuid {
    submit_data(coordinator, application, version, submitted(version)).await
}

fn submitted(version: u64) -> Value {
    json!({"version":version.to_string(),"contentDigest":DIGEST,
        "event":"Harbour concert","place":"Harbour square","date":"2027-05-08"})
}

async fn submit_data(
    coordinator: &NativeCoordinator,
    application: &str,
    version: u64,
    data: Value,
) -> Uuid {
    // Each submission is its own event, also when the record is the same.
    let event = Uuid::new_v4().to_string();
    coordinator
        .admit_signed_event_with_data(&event, application, version, data)
        .await
}

async fn office_answers(casework: &NativeCasework, office: &str, task: &ReviewTask, with: Value) {
    let key = task.task_id.to_string();
    let claimed = casework
        .claim(office, task.task_id, task.revision, &format!("claim-{key}"))
        .await;
    let decision: DecisionKind = serde_json::from_value(with).unwrap();
    casework
        .decide(
            office,
            claimed.task_id,
            claimed.revision,
            &format!("answer-{key}"),
            decision,
        )
        .await
        .unwrap();
}

fn done(result: &str) -> Value {
    json!({"type":"answer","outcome":"done","result":{"result":result}})
}

async fn finished(coordinator: &NativeCoordinator, run: Uuid, step: &str) -> String {
    coordinator.advance_wait_not_before(run, step).await;
    let ended = coordinator.wait_for_state(run, "finished", SOON).await;
    ended["outcome"].as_str().unwrap().to_owned()
}

// Test 18.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn two_procedures_ask_one_office_about_one_record_and_both_finish() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let mut casework =
        NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let place = Procedure::asking(
        "event-permission",
        "work-1",
        "Is the place free on this day?",
    );
    let noise = Procedure::asking("noise-permission", "work-1", "Is music allowed there?");
    let place = place.start(&issuer, &casework, None).await;
    let noise = noise.start(&issuer, &casework, None).await;

    let mut waiting = Vec::new();
    for coordinator in [&place, &noise] {
        let run = submit(coordinator, "application-7", 3).await;
        coordinator
            .wait_for_active_wait(run, "wait-work-1", SOON)
            .await;
        waiting.push((coordinator, run));
    }
    let titles = ["Is the place free on this day?", "Is music allowed there?"];
    let open = casework.supervisory_tasks(Some(PLACES)).await;
    assert_eq!(open.len(), 2, "one task for each procedure");

    // The office gets an unrelated queue while both questions are open.
    casework
        .reapply(&casework_project(|project| {
            project["project"]["version"] = json!("2");
            project["queues"]["lost-property"] = json!({"label":"Lost property"});
        }))
        .await;

    for ((coordinator, run), (title, result, end)) in waiting
        .into_iter()
        .zip([(titles[0], "free", "end-1"), (titles[1], "taken", "end-2")])
    {
        let task = task_with_title(&casework, title).await;
        let context = casework.read_context(PLACES, task.task_id).await;
        assert_eq!(context.title.as_deref(), Some(title));
        let ReviewTaskContextData::Submitted { snapshot } = &context.context else {
            panic!("the question shows submitted facts");
        };
        assert_eq!(
            *snapshot,
            json!({"place":"Harbour square","day":"2027-05-08",
                "instructions":"If nobody answers, call the caretaker. Please answer within 10 days of the date of this request."})
        );
        let offered = context.result_constraints.unwrap();
        assert_eq!(
            offered,
            json!({"result":{"oneOf":[
                {"const":"free","title":"Yes, it is free"},
                {"const":"taken","title":"No, it is taken"}]}})
        );
        office_answers(&casework, PLACES, &task, done(result)).await;
        assert_eq!(finished(coordinator, run, "wait-work-1").await, end);
    }
    drop((place, noise, casework));
    issuer.stop().await;
}

// Two cases can say the same about one place. Each application has its own
// answer, and only a case about the same version finds the earlier one again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn each_application_has_its_own_answer_and_a_case_started_again_finds_it() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let casework = NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let procedure = Procedure::asking("event-permission", "work-1", "Is the place free?");
    let coordinator = procedure.start(&issuer, &casework, None).await;

    let applications = [
        ("application-7", "taken", "end-2"),
        ("application-8", "free", "end-1"),
    ];
    let mut waiting = Vec::new();
    for (application, ..) in applications {
        let run = submit(&coordinator, application, 3).await;
        coordinator
            .wait_for_active_wait(run, "wait-work-1", SOON)
            .await;
        waiting.push(run);
    }
    assert_eq!(casework.supervisory_tasks(Some(PLACES)).await.len(), 2);
    for (run, (application, result, end)) in waiting.into_iter().zip(applications) {
        let task = casework
            .wait_for_open_task_in_queue(PLACES, application, SOON)
            .await;
        office_answers(&casework, PLACES, &task, done(result)).await;
        assert_eq!(finished(&coordinator, run, "wait-work-1").await, end);
    }

    // The same version again: the office is not asked a second time.
    let again = submit(&coordinator, "application-7", 3).await;
    let ended = coordinator.wait_for_state(again, "finished", SOON).await;
    assert_eq!(ended["outcome"], "end-2", "{ended}");
    // Only the two answered tasks. The list keeps them.
    assert_eq!(casework.supervisory_tasks(Some(PLACES)).await.len(), 2);
    drop((coordinator, casework));
    issuer.stop().await;
}

const GUARDIAN: &str = "00000000-0000-4000-8000-000000000009";

/// The start names the applicant. A step then reads the guardian, who is a
/// person of the same register.
fn read_the_guardian(service: &mut Value) {
    let id = json!({"title":"Guardian","type":"string","format":"uuid"});
    let text = json!({"title":"Name","type":"string","minLength":1,"maxLength":128});
    for fields in [
        "/types/event-application",
        "/starts/submitted/event/properties/data",
    ] {
        let fields = service.pointer_mut(fields).unwrap();
        fields["properties"]["guardian"] = id.clone();
        let required = fields["required"].as_array_mut().unwrap();
        required.push(json!("guardian"));
    }
    let start = &mut service["starts"]["submitted"];
    start["input"]["fields"]["guardian"] = json!({"type":"input","path":"/data/guardian"});
    start["subject"]["type"] = json!("person");
    service["types"]["guardian"] = json!({"title":"Guardian","type":"object",
        "additionalProperties":false,"required":["record","revision","name"],
        "properties":{"record":id,"revision":text,"name":text}});
    service["operations"]["read-person"] =
        json!({"uses":"breg.read-record/v1","connection":"register"});
    service["offers"]["guardian"] = json!({
        "label":"Read the guardian","kind":"action","operation":"read-person",
        "inputs":{"application":"event-application"},
        "record":{"collection":"people",
            "idFrom":{"slot":"application","field":"guardian"},
            "facts":{"record":"/data/recordId","revision":"/data/revisionId",
                "name":"/data/domainData/name"},
            "produces":"guardian",
            "subject":{"source":"events","type":"person","referenceField":"name"}}});
}

/// A register that holds the guardian.
async fn register_of_people() -> MockServer {
    let register = MockServer::start().await;
    let person = json!({
        "data":{"recordId":GUARDIAN,"revisionId":"5","domainData":{"name":"Synthetic Guardian"}},
        "meta":{"registryId":"registry","datasetId":"dataset","recordTypeId":"person"}
    });
    Mock::given(method("GET"))
        .and(path(format!("/v1/records/people/{GUARDIAN}")))
        .respond_with(
            ResponseTemplate::new(200)
                .insert_header(
                    "traceparent",
                    "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01",
                )
                .insert_header("link", "<https://id.registrystack.org/profiles/registry-record/v1>; rel=\"profile\", </v1/schemas/person>; rel=\"describedby\"")
                .insert_header("etag", "\"breg-record-000000000001\"")
                .set_body_json(person),
        )
        .mount(&register)
        .await;
    register
}

// Two applicants have one guardian, and the procedure reads the guardian before
// it asks. Both records are persons, but the question stays about the applicant.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn two_applicants_with_one_guardian_have_their_own_answers() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let casework = NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let register = register_of_people().await;
    let mut choices = one_question("work-2", "Is the place free?");
    choices["placements"][0]["from"] = json!("work-1");
    choices["placements"].as_array_mut().unwrap().insert(
        0,
        json!({"id":"work-1","offer":"events.guardian","from":"start","exit":"next"}),
    );
    let mut examples = one_question_examples("work-2");
    for example in &mut examples {
        example["start"]["guardian"] = json!(GUARDIAN);
        example["events"]["events.submitted"]["/data/guardian"] = json!(GUARDIAN);
        example["reads"].as_array_mut().unwrap().insert(
            0,
            json!({"id":"work-1","query":{"recordId":GUARDIAN},"result":"next",
                "output":{"record":GUARDIAN,"revision":"5","name":"Synthetic Guardian"}}),
        );
    }
    let procedure =
        Procedure::with_service("event-permission", &choices, &examples, &read_the_guardian);
    let coordinator = procedure
        .start_beside(&register.uri(), &issuer, &casework, None)
        .await;

    let applicants = [
        ("applicant-7", "taken", "end-2"),
        ("applicant-8", "free", "end-1"),
    ];
    let mut waiting = Vec::new();
    for (applicant, ..) in applicants {
        let mut data = submitted(3);
        data["guardian"] = json!(GUARDIAN);
        let run = submit_data(&coordinator, applicant, 3, data).await;
        coordinator
            .wait_for_active_wait(run, "wait-work-2", SOON)
            .await;
        waiting.push(run);
    }
    assert_eq!(casework.supervisory_tasks(Some(PLACES)).await.len(), 2);
    for (run, (applicant, result, end)) in waiting.into_iter().zip(applicants) {
        let task = casework
            .wait_for_open_task_in_queue(PLACES, applicant, SOON)
            .await;
        office_answers(&casework, PLACES, &task, done(result)).await;
        assert_eq!(finished(&coordinator, run, "wait-work-2").await, end);
    }
    drop((coordinator, casework, register));
    issuer.stop().await;
}

/// The open task that asks this question. The two procedures use one record.
async fn task_with_title(casework: &NativeCasework, title: &str) -> ReviewTask {
    for entry in casework.supervisory_tasks(Some(PLACES)).await {
        let task = casework.task(PLACES, entry.task_id).await;
        if task.title.as_deref() == Some(title) && matches!(task.state, ReviewTaskState::Open) {
            return task;
        }
    }
    panic!("no open task asks {title}");
}

// The runtime part of test 16.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn a_changed_policy_holds_the_case_until_it_is_restored() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    // The policy no longer takes the answers that the procedure offers.
    let changed = casework_project(|project| {
        let policy = &mut project["reviewPolicies"]["office-question"];
        policy["resultSchema"]["required"] = json!(["finding"]);
        policy["resultSchema"]["properties"] = json!({"finding":{"type":"string","maxLength":128}});
    });
    let mut casework = NativeCasework::start_custom(&issuer, &changed, &OFFICES).await;
    let procedure = Procedure::asking("event-permission", "work-1", "Is the place free?");
    let coordinator = procedure.start(&issuer, &casework, None).await;
    let run = submit(&coordinator, "application-7", 3).await;
    let held = coordinator.wait_for_state(run, "attention", SOON).await;
    assert!(held.to_string().contains("office-policy-changed"), "{held}");
    assert!(casework.supervisory_tasks(Some(PLACES)).await.is_empty());

    casework
        .reapply(&casework_project(|project| {
            project["project"]["version"] = json!("2");
            project["reviewPolicies"]["office-question"]["version"] = json!("2");
        }))
        .await;
    coordinator
        .retry_same(run, "receiver-recovered", "owner-question-policy")
        .await;
    coordinator
        .wait_for_active_wait(run, "wait-work-1", SOON)
        .await;
    let task = casework
        .wait_for_open_task_in_queue(PLACES, "application-7", SOON)
        .await;
    office_answers(&casework, PLACES, &task, done("free")).await;
    assert_eq!(finished(&coordinator, run, "wait-work-1").await, "end-1");
    drop((coordinator, casework));
    issuer.stop().await;
}

// Test 17: a corrected question on one record version, and both ways out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn a_corrected_question_needs_another_record_version_or_another_step() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let casework = NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let first = Procedure::asking("event-permission", "work-1", "Is the place fre?");
    let first = first.start(&issuer, &casework, None).await;
    let run = submit(&first, "application-7", 3).await;
    first.wait_for_active_wait(run, "wait-work-1", SOON).await;

    let corrected = Procedure::asking("event-permission", "work-1", "Is the place free?");
    let corrected = corrected.start(&issuer, &casework, None).await;
    let run = submit(&corrected, "application-7", 3).await;
    let held = corrected.wait_for_state(run, "attention", SOON).await;
    assert!(held.to_string().contains("question-changed"), "{held}");

    // The record is saved again and has a new version.
    let run = submit(&corrected, "application-7", 4).await;
    corrected
        .wait_for_active_wait(run, "wait-work-1", SOON)
        .await;
    let task = casework
        .wait_for_open_task_for_version(PLACES, "application-7", "4", SOON)
        .await;
    office_answers(&casework, PLACES, &task, done("free")).await;
    assert_eq!(finished(&corrected, run, "wait-work-1").await, "end-1");

    // Or the corrected question is a step of its own, on the same version.
    let moved = Procedure::asking("event-permission", "work-2", "Is the place free?");
    let moved = moved.start(&issuer, &casework, None).await;
    let run = submit(&moved, "application-7", 3).await;
    moved.wait_for_active_wait(run, "wait-work-2", SOON).await;
    let task = task_with_title(&casework, "Is the place free?").await;
    office_answers(&casework, PLACES, &task, done("taken")).await;
    assert_eq!(finished(&moved, run, "wait-work-2").await, "end-2");
    drop((first, corrected, moved, casework));
    issuer.stop().await;
}

// `question-changed` proves that the run has no open request, because
// Casework never erases an open one. An ended one that was erased leaves its
// place to another question.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn casework_erases_only_questions_that_ended() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let casework = NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let first = Procedure::asking("event-permission", "work-1", "Is the place fre?");
    let first = first.start(&issuer, &casework, None).await;
    let open = submit(&first, "application-7", 3).await;
    first.wait_for_active_wait(open, "wait-work-1", SOON).await;
    let answered = submit(&first, "application-8", 3).await;
    first
        .wait_for_active_wait(answered, "wait-work-1", SOON)
        .await;
    let task = casework
        .wait_for_open_task_in_queue(PLACES, "application-8", SOON)
        .await;
    office_answers(&casework, PLACES, &task, done("free")).await;
    assert_eq!(finished(&first, answered, "wait-work-1").await, "end-1");

    casework.pass_retention().await;

    // The office still works on the first question, but Casework no longer
    // repeats its acceptance to another case about the same version.
    let run = submit(&first, "application-7", 3).await;
    let held = first.wait_for_state(run, "attention", SOON).await;
    assert!(held.to_string().contains("review-result-expired"), "{held}");
    assert_eq!(casework.supervisory_tasks(Some(PLACES)).await.len(), 1);

    let corrected = Procedure::asking("event-permission", "work-1", "Is the place free?");
    let corrected = corrected.start(&issuer, &casework, None).await;
    let run = submit(&corrected, "application-7", 3).await;
    let held = corrected.wait_for_state(run, "attention", SOON).await;
    assert!(held.to_string().contains("question-changed"), "{held}");
    let run = submit(&corrected, "application-8", 3).await;
    corrected
        .wait_for_active_wait(run, "wait-work-1", SOON)
        .await;
    let mut titles = Vec::new();
    for task in casework.supervisory_tasks(Some(PLACES)).await {
        titles.push(casework.task(PLACES, task.task_id).await.title);
    }
    titles.sort();
    let expected = ["Is the place fre?", "Is the place free?"];
    assert_eq!(titles, expected.map(|title| Some(title.to_owned())));
    drop((first, corrected, casework));
    issuer.stop().await;
}

/// The office for public places answers, and the fire safety office reads it.
fn two_offices() -> Value {
    let mut choices = one_question("work-1", "Is the place free on this day?");
    let mut next = choices["placements"][0].clone();
    next["id"] = json!("work-2");
    next["label"] = json!("Check the exits");
    next["from"] = json!("work-1");
    next["exit"] = json!("could-not-do");
    next["office"] = json!(SAFETY);
    next["ask"] = json!({"question":"Are the exits wide enough?",
        "facts":["place","place-reason"],"answers":[{"id":"wide","label":"Yes, they are"}]});
    next["sources"] = json!([
        {"pack":"events","role":"event-application","from":"start"},
        {"pack":"@public-places","role":"reason","from":"work-1"}]);
    choices["placements"].as_array_mut().unwrap().push(next);
    choices["endings"][2] = ending("end-3", "work-2", "wide", "Exits checked");
    let endings = choices["endings"].as_array_mut().unwrap();
    endings.push(ending(
        "end-5",
        "work-2",
        "could-not-do",
        "Exits not checked",
    ));
    endings.push(ending(
        "end-6",
        "work-2",
        "closed-without-answer",
        "Second question closed",
    ));
    choices
}

fn two_offices_examples() -> Vec<Value> {
    let mut all = one_question_examples("work-1");
    let first = all.remove(2)["reads"][0].clone();
    let reason = &first["output"]["publicReason"];
    for (result, end) in [
        ("wide", "end-3"),
        ("could-not-do", "end-5"),
        ("closed-without-answer", "end-6"),
    ] {
        let mut second = json!({"id":"work-2","result":result,
            "query":{"place":"Harbour square","place-reason":reason}});
        if result == "could-not-do" {
            second["output"] = json!({"publicReason":"The gate is locked."});
        }
        all.push(example(
            &format!("exits-{result}"),
            vec![first.clone(), second],
            end,
        ));
    }
    all
}

// The public reason goes on. The private one never leaves its office.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework binaries and disposable databases; run products/coordinator/scripts/test-office-answer.sh"]
async fn the_next_office_reads_the_public_reason_and_never_the_private_one() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let casework = NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let procedure = Procedure::new("event-permission", &two_offices(), &two_offices_examples());
    let coordinator = procedure.start(&issuer, &casework, None).await;
    let run = submit(&coordinator, "application-7", 3).await;
    coordinator
        .wait_for_active_wait(run, "wait-work-1", SOON)
        .await;
    let task = casework
        .wait_for_open_task_in_queue(PLACES, "application-7", SOON)
        .await;
    let could_not = json!({"type":"answer","outcome":"could-not-do",
        "reason":PRIVATE_CANARY,"publicReason":"The book is lost."});
    office_answers(&casework, PLACES, &task, could_not).await;
    coordinator
        .advance_wait_not_before(run, "wait-work-1")
        .await;

    let task = casework
        .wait_for_open_task_in_queue(SAFETY, "application-7", SOON)
        .await;
    let context = casework.read_context(SAFETY, task.task_id).await;
    let ReviewTaskContextData::Submitted { snapshot } = &context.context else {
        panic!("the question shows submitted facts");
    };
    assert_eq!(snapshot["place-reason"], "The book is lost.");
    let context = serde_json::to_string(&context).unwrap();
    assert!(!context.contains(PRIVATE_CANARY));
    coordinator
        .wait_for_active_wait(run, "wait-work-2", SOON)
        .await;
    office_answers(&casework, SAFETY, &task, done("wide")).await;
    assert_eq!(finished(&coordinator, run, "wait-work-2").await, "end-3");

    let seen = [
        coordinator.status(run).await.to_string(),
        coordinator.inspect(run).await.to_string(),
        coordinator.list_by_office("permits").await.to_string(),
        coordinator.written(),
    ];
    for text in seen {
        assert!(!text.contains(PRIVATE_CANARY), "a private reason leaked");
    }
    drop((coordinator, casework));
    issuer.stop().await;
}

// Test 32 on real services. The notice is not due before the answer is read,
// because the days pass only after the office answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires built Casework and Messaging binaries and three disposable databases; run products/coordinator/scripts/test-office-answer.sh --reminder"]
async fn late_answers_count_and_one_notice_goes_to_the_named_office() {
    require_distinct_databases();
    let issuer = LocalDistrictIssuer::start().await;
    let casework = NativeCasework::start_custom(&issuer, &casework_project(|_| {}), &OFFICES).await;
    let messaging = NativeMessaging::start(&issuer).await;
    // Test 32 has ten days and an answer on day 15. Test 34 waits up to 300
    // days and tells the office on day 200.
    for (id, limit, notice, answered) in [
        ("event-permission", 60, 10, 15),
        ("festival-permission", 300, 200, 290),
    ] {
        let before = messaging.accepted_message_count().await;
        let mut choices = one_question("work-1", "Is the place free on this day?");
        choices["limitSeconds"] = json!(limit * DAY);
        choices["placements"][0]["reminderAfterSeconds"] = json!(notice * DAY);
        let procedure = Procedure::new(id, &choices, &one_question_examples("work-1"));
        let mut coordinator = procedure.start(&issuer, &casework, Some(&messaging)).await;
        let run = submit(&coordinator, id, 1).await;
        coordinator
            .wait_for_active_wait(run, "wait-work-1", SOON)
            .await;

        let days = |count: u64| i32::try_from(count).unwrap();
        coordinator
            .pass_days(run, "wait-work-1", days(notice) - 1)
            .await;
        settled(&coordinator, run, 0).await;
        assert_eq!(messaging.accepted_message_count().await, before);
        coordinator.pass_days(run, "wait-work-1", 1).await;
        settled(&coordinator, run, 1).await;

        // The worker starts again between the notice and the answer.
        coordinator.stop_process();
        coordinator.restart_process().await;
        coordinator
            .pass_days(run, "wait-work-1", days(answered - notice))
            .await;
        settled(&coordinator, run, 1).await;
        assert_eq!(coordinator.status(run).await["state"], "running");
        assert_eq!(messaging.accepted_message_count().await, before + 1);

        let task = casework.wait_for_open_task_in_queue(PLACES, id, SOON).await;
        office_answers(&casework, PLACES, &task, done("taken")).await;
        assert_eq!(finished(&coordinator, run, "wait-work-1").await, "end-2");
        assert_eq!(messaging.accepted_message_count().await, before + 1);
    }
    let sent = messaging.recorded_submissions();
    for call in &sent {
        let body: Value = serde_json::from_slice(&call.body).unwrap();
        assert_eq!(body["to"], json!({"email":"permits@example.invalid"}));
        assert_eq!(body["data"], json!({}));
    }
    drop((messaging, casework));
    issuer.stop().await;
}

/// Wait until the worker looked again after the last change of the times, and
/// this many notices were accepted.
async fn settled(coordinator: &NativeCoordinator, run: Uuid, notices: usize) {
    let limit = Instant::now() + SOON;
    loop {
        let seen = coordinator.inspect(run).await;
        let sent = seen["reminders"].as_array().map_or(0, |all| {
            all.iter().filter(|one| one["state"] == "accepted").count()
        });
        let next = seen["waits"][0]["nextObservationAt"].as_str();
        let ahead = next
            .and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok())
            .is_some_and(|at| at > chrono::Utc::now());
        if ahead && sent == notices {
            return;
        }
        assert!(Instant::now() < limit, "{notices} notices: {seen}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
