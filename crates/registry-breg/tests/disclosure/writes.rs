// SPDX-License-Identifier: Apache-2.0

//! Write canaries. A profile that a condition binds may not overwrite a field
//! the condition withholds from it, nor lift the mark that withholds it, on any
//! write path: Patch, batch, an immediate Action and a Proposal apply. Nor may
//! it tombstone a record the condition matches. It may still set a mark and
//! write a field no condition names. A profile the condition exempts writes as
//! before.

use super::*;

const SHIELDED_EMAIL: &str = "shielded@example.invalid";
const SHIELDED_PHONE: &str = "555-0199";
const REDIRECTED_EMAIL: &str = "redirected@example.invalid";

/// The history fixture, with person patches, batches and tombstones and
/// residence tombstones for every profile, and three Actions that set a
/// person's email: an immediate one, a Proposal one applied by hand and a
/// Proposal one applied automatically.
fn writes_source() -> Value {
    let mut source = history_source();
    source["recordTypes"]["residence"]["tombstone"] = json!(true);
    let inputs = json!([
        {"id": "person", "apiName": "personId", "type": "reference", "target": "person",
         "required": true, "classification": "internal"},
        {"id": "email", "apiName": "email", "type": "string", "maximumLength": 128,
         "required": true, "classification": "internal"}]);
    let plan = json!({"type": "fixed", "effects": [
        {"id": "contact", "target": {"fromInput": "person"}, "operation": "patch",
         "set": {"email-address": {"fromInput": "email"}}}]});
    let guards = json!({"targets": [{"input": "person", "revision": "unchanged"}]});
    source["actions"].as_object_mut().unwrap().extend([
        (
            "set-person-email".to_owned(),
            json!({"inputs": inputs, "plan": plan,
            "execution": {"mode": "immediate"}}),
        ),
        (
            "propose-person-email".to_owned(),
            json!({"inputs": inputs, "plan": plan,
            "commitGuards": guards, "execution": proposal_execution(json!({"mode": "manual"}))}),
        ),
        (
            "correct-person-email".to_owned(),
            json!({"inputs": inputs, "plan": plan,
            "commitGuards": guards,
            "execution": proposal_execution(json!({"mode": "automatic", "maximumAttempts": 1}))}),
        ),
    ]);
    let targets = json!([{"recordType": "person", "rowBoundaries": "unrestricted"}]);
    let lifecycle = proposal_lifecycle();
    for (id, profile) in source["accessProfiles"].as_object_mut().unwrap() {
        let writer = id == WRITER;
        profile["requiredScopes"] = json!(["records:write"]);
        let permissions = &mut profile["permissions"];
        if !writer {
            let grant = &mut permissions["records"][0];
            assert_eq!(grant["recordType"], "person");
            grant["operations"] = json!([
                "get",
                "list",
                "patch",
                "batch",
                "tombstone",
                "snapshot",
                "revisions"
            ]);
            grant["writableFields"] = json!(PERSON_FIELDS);
            let residence = &mut permissions["records"][1];
            assert_eq!(residence["recordType"], "residence");
            residence["operations"]
                .as_array_mut()
                .unwrap()
                .push(json!("tombstone"));
        }
        for list in ["actions", "proposals"] {
            if permissions[list].is_null() {
                permissions[list] = json!([]);
            }
        }
        permissions["actions"].as_array_mut().unwrap().extend([
            json!({"action": "set-person-email", "operations": ["invoke"], "targets": targets}),
            json!({"action": "propose-person-email", "operations": ["start"], "targets": targets}),
            json!({"action": "correct-person-email", "operations": ["start"], "targets": targets}),
        ]);
        permissions["proposals"].as_array_mut().unwrap().extend([
            json!({"action": "propose-person-email", "party": "owner",
                "operations": lifecycle, "targets": targets}),
            json!({"action": "correct-person-email", "party": "owner",
                "operations": lifecycle, "targets": targets}),
        ]);
    }
    crate::fixture::grant_readable_inputs(&mut source);
    source
}

/// A Proposal execution with no review, applied as `application` says.
fn proposal_execution(application: Value) -> Value {
    json!({"mode": "proposal", "proposal": {"review": {"type": "none"},
        "application": application, "retention": {"mode": "operator-erase"}}})
}

/// Every Proposal lifecycle operation a caller holds on its own Proposals.
fn proposal_lifecycle() -> Value {
    json!(["get", "list", "edit", "submit", "revise", "rebase", "retry", "cancel", "apply"])
}

/// The write fixture, with person constraints that tie fields the contacts
/// condition does not withhold to fields it does: `group-code` shares a
/// uniqueness constraint with the phone number, `status` decides a partial
/// uniqueness constraint on the email address, and `listed-on` is compared
/// with the withheld `contact-since`.
fn tied_source() -> Value {
    let mut source = writes_source();
    let tied = ["group-code", "status", "listed-on", "contact-since"];
    for (id, record) in source["recordTypes"].as_object_mut().unwrap() {
        if id != "person" {
            continue;
        }
        record["fields"].as_array_mut().unwrap().extend([
            json!({"id": "group-code", "type": "string", "maximumLength": 16, "classification": "internal"}),
            json!({"id": "status", "type": "string", "maximumLength": 16, "classification": "internal"}),
            json!({"id": "listed-on", "type": "date", "classification": "internal"}),
            json!({"id": "contact-since", "type": "date", "classification": "internal"}),
        ]);
        let contacts = &mut record["disclosureConditions"]["hide-contacts"];
        contacts["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!("contact-since"));
        record["constraints"] = json!([
            {"id": "group-phone", "type": "unique", "fields": ["group-code", "phone-number"]},
            {"id": "active-email", "type": "unique", "fields": ["email-address"],
             "when": {"field": "status", "equals": "active"}},
            {"id": "listed-before-contact", "type": "compare", "left": "listed-on",
             "operator": "less-than-or-equal", "right": "contact-since"}]);
    }
    for profile in source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        for grant in profile["permissions"]["records"].as_array_mut().unwrap() {
            if grant["recordType"] != "person" {
                continue;
            }
            for member in ["readableFields", "writableFields"] {
                if let Some(fields) = grant[member].as_array_mut() {
                    fields.extend(tied.map(|field| json!(field)));
                }
            }
        }
    }
    source
}

async fn start() -> History {
    start_with(writes_source()).await
}

async fn start_with(source: Value) -> History {
    let project =
        parse_project_json(&serde_json::to_vec(&source).unwrap()).expect("write fixture parses");
    let registry = compile_project(&project, &[], CompileProfile::Authoring)
        .unwrap_or_else(|errors| panic!("write fixture compiles: {errors:#?}"));
    History {
        fixture: ClientFixture::start(registry, claims()).await,
        http: registry_platform_httputil::reqwest_client(),
        keys: std::cell::Cell::new(0),
    }
}

fn person(id: &str) -> String {
    format!("/v1/records/people/{id}")
}

fn residence(id: &str) -> String {
    format!("/v1/records/residences/{id}")
}

/// The entity tag `profile` reads for a person.
async fn etag_as(history: &History, profile: &str, id: &str) -> String {
    etag_at(history, profile, &person(id)).await
}

/// The entity tag `profile` reads for the record at `record`.
async fn etag_at(history: &History, profile: &str, record: &str) -> String {
    let current = history.get(record, profile).await;
    assert_eq!(current.status, 200, "{}", current.text());
    current.etag.expect("a read carries an entity tag")
}

/// PATCH a person as `profile` against the entity tag it reads.
async fn patch_as(history: &History, profile: &str, id: &str, operations: Value) -> Reply {
    patch_at(history, profile, &person(id), operations).await
}

/// PATCH the record at `record` as `profile` against the entity tag it reads.
async fn patch_at(history: &History, profile: &str, record: &str, operations: Value) -> Reply {
    let etag = etag_at(history, profile, record).await;
    let key = history.key();
    history
        .send(
            Method::PATCH,
            record,
            profile,
            &[("idempotency-key", &key), ("if-match", &etag)],
            Some((
                "application/json-patch+json",
                serde_json::to_vec(&operations).unwrap(),
            )),
        )
        .await
}

/// POST one batch of person patches as `profile`, one item per `(id, patch)`.
async fn batch_as(history: &History, profile: &str, items: &[(&str, Value)]) -> Reply {
    let mut documents = Vec::new();
    for (id, patch) in items {
        let etag = etag_as(history, profile, id).await;
        documents.push(json!({"operation": "patch", "recordId": id,
            "ifMatch": etag, "patch": patch}));
    }
    let key = history.key();
    history
        .send(
            Method::POST,
            "/v1/records/people:batch",
            profile,
            &[("idempotency-key", &key)],
            Some((
                "application/json",
                serde_json::to_vec(&json!({ "items": documents })).unwrap(),
            )),
        )
        .await
}

/// Invoke the immediate Action that sets a person's email, as `profile`.
async fn set_email_as(history: &History, profile: &str, id: &str, email: &str) -> Reply {
    invoke_as(
        history,
        profile,
        "set-person-email",
        json!({"personId": id}),
        json!({"personId": id, "email": email}),
    )
    .await
}

/// Invoke the immediate Action `action` with `input`, as `profile`, against
/// the target conditions it reads for the references in `targets`.
async fn invoke_as(
    history: &History,
    profile: &str,
    action: &str,
    targets: Value,
    input: Value,
) -> Reply {
    let conditions = history
        .send(
            Method::POST,
            &format!("/v1/actions/{action}/target-conditions"),
            profile,
            &[],
            Some((
                "application/json",
                serde_json::to_vec(&json!({ "input": targets })).unwrap(),
            )),
        )
        .await;
    assert_eq!(conditions.status, 200, "{}", conditions.text());
    let key = history.key();
    history
        .send(
            Method::POST,
            &format!("/v1/actions/{action}"),
            profile,
            &[("idempotency-key", &key)],
            Some((
                "application/json",
                serde_json::to_vec(&json!({
                    "input": input,
                    "preconditions": conditions.body["preconditions"].clone()
                }))
                .unwrap(),
            )),
        )
        .await
}

/// Start and submit a Proposal of `action` that sets a person's email, as
/// `profile`.
async fn submit_as(
    history: &History,
    profile: &str,
    action: &str,
    id: &str,
    email: &str,
) -> registry_breg_client::BRegProposal {
    submit_input_as(
        history,
        profile,
        action,
        json!({"personId": id, "email": email}),
    )
    .await
}

/// Start and submit a Proposal of `action` with `input`, as `profile`.
async fn submit_input_as(
    history: &History,
    profile: &str,
    action: &str,
    input: Value,
) -> registry_breg_client::BRegProposal {
    let client = &history.fixture.http.client;
    let metadata = client.registry_contract(Some(profile)).await.unwrap();
    let action = metadata.value.select_action(action, profile).unwrap();
    let Value::Object(input) = input else {
        panic!("a Proposal input is an object")
    };
    let request = BRegActionInvocationRequest::new(&action, input, None).unwrap();
    let start_key = BRegIdempotencyKey::parse(history.key()).unwrap();
    let draft = client
        .start_proposal(&action, &request, &start_key)
        .await
        .unwrap()
        .value;
    let submit_key = BRegIdempotencyKey::parse(history.key()).unwrap();
    let submit = client
        .prepare_proposal(&draft, "submit", json!({}), &submit_key)
        .unwrap();
    let submitted = client.execute_proposal(&submit).await.unwrap().value;
    assert_eq!(submitted.state(), BRegProposalState::Submitted);
    submitted
}

/// Apply a submitted Proposal by hand.
async fn apply(
    history: &History,
    submitted: &registry_breg_client::BRegProposal,
) -> Result<registry_breg_client::BRegProposal, registry_breg_client::BaseRegistryClientError> {
    let client = &history.fixture.http.client;
    let key = BRegIdempotencyKey::parse(history.key()).unwrap();
    let apply = client
        .prepare_proposal(
            submitted,
            "apply",
            json!({"submissionVersion": submitted.submission_version(),
                "effectDigest": submitted.effect_digest().unwrap()}),
            &key,
        )
        .unwrap();
    client
        .execute_proposal(&apply)
        .await
        .map(|reply| reply.value)
}

/// DELETE a record of `route` as `profile`, against the entity tag `etag`.
async fn tombstone_as(
    history: &History,
    profile: &str,
    route: &str,
    id: &str,
    etag: &str,
) -> Reply {
    let key = history.key();
    history
        .send(
            Method::DELETE,
            &format!("/v1/records/{route}/{id}"),
            profile,
            &[("idempotency-key", &key), ("if-match", etag)],
            None,
        )
        .await
}

/// The person as the protection officer, exempt from every condition, reads it.
async fn stored(history: &History, id: &str) -> Value {
    let reply = history.get(&person(id), PROTECTION_OFFICER).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    reply.body["data"]["domainData"].clone()
}

/// Fail unless `reply` is the boundary refusal and carries no withheld value.
fn assert_refused(reply: &Reply, what: &str) {
    assert_eq!(reply.status, 403, "{what}: {}", reply.text());
    assert_eq!(reply.body["code"], "write.outside-boundary", "{what}");
    let text = reply.text();
    assert_no_sentinel(&text);
    assert!(!text.contains(SHIELDED_EMAIL), "{what}: {text}");
    assert!(!text.contains(SHIELDED_PHONE), "{what}: {text}");
}

fn replace(member: &str, value: Value) -> Value {
    json!([{"op": "replace", "path": format!("/data/{member}"), "value": value}])
}

/// The refused writes of the review: lift the contacts mark, lift the history
/// mark, redirect the email, clear the phone and write back the shown null.
fn refused_patches(seeded: &Seeded) -> Vec<(&'static str, String, Value)> {
    vec![
        (
            "lift protectionLevel",
            seeded.f.clone(),
            replace("protectionLevel", json!("none")),
        ),
        (
            "lift historyProtected",
            seeded.p.clone(),
            replace("historyProtected", json!(false)),
        ),
        (
            "replace email",
            seeded.f.clone(),
            replace("emailAddress", json!(REDIRECTED_EMAIL)),
        ),
        (
            "clear phone",
            seeded.f.clone(),
            json!([{"op": "remove", "path": "/data/phoneNumber"}]),
        ),
        (
            "write back null",
            seeded.p.clone(),
            replace("emailAddress", Value::Null),
        ),
    ]
}

/// Fail unless `p` and `f` still hold their seeded marks and contacts.
async fn assert_unchanged(history: &History, seeded: &Seeded) {
    let p = stored(history, &seeded.p).await;
    assert_eq!(p["protectionLevel"], "protected");
    assert_eq!(p["historyProtected"], true);
    assert_eq!(p["emailAddress"], CANARY_EMAIL);
    assert_eq!(p["phoneNumber"], CANARY_PHONE);
    let f = stored(history, &seeded.f).await;
    assert_eq!(f["protectionLevel"], "protected");
    assert_eq!(f["emailAddress"], SHIELDED_EMAIL);
    assert_eq!(f["phoneNumber"], SHIELDED_PHONE);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_patch_cannot_lift_a_mark_or_overwrite_a_withheld_field() {
    let history = start().await;
    let seeded = seed(&history).await;
    for (what, id, patch) in refused_patches(&seeded) {
        let reply = patch_as(&history, REGISTRAR, &id, patch).await;
        assert_refused(&reply, what);
    }
    assert_unchanged(&history, &seeded).await;
    assert_eq!(
        history
            .revisions("people", &seeded.p, REGISTRAR)
            .await
            .status,
        404,
        "the history mark still holds"
    );

    // The protection officer, whom both conditions exempt, makes every write.
    for (what, id, patch) in refused_patches(&seeded) {
        let reply = patch_as(&history, PROTECTION_OFFICER, &id, patch).await;
        assert_eq!(reply.status, 200, "{what}: {}", reply.text());
    }
    let f = stored(&history, &seeded.f).await;
    assert_eq!(f["protectionLevel"], "none");
    assert_eq!(f["emailAddress"], REDIRECTED_EMAIL);
    assert_eq!(f["phoneNumber"], Value::Null);
    let p = stored(&history, &seeded.p).await;
    assert_eq!(p["historyProtected"], false);
    assert_eq!(p["emailAddress"], Value::Null);
    history.fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_patch_still_sets_a_mark_and_writes_an_unnamed_field() {
    let history = start().await;
    let seeded = seed(&history).await;
    let renamed = patch_as(
        &history,
        REGISTRAR,
        &seeded.p,
        replace("familyName", json!("Renamed")),
    )
    .await;
    assert_eq!(renamed.status, 200, "{}", renamed.text());
    assert_no_sentinel(&renamed.text());
    assert_eq!(stored(&history, &seeded.p).await["familyName"], "Renamed");

    // Marking an open person, with the contacts it is marked for, is allowed.
    let marked = patch_as(
        &history,
        REGISTRAR,
        &seeded.open,
        json!([
            {"op": "replace", "path": "/data/protectionLevel", "value": "protected"},
            {"op": "replace", "path": "/data/historyProtected", "value": true},
            {"op": "replace", "path": "/data/emailAddress", "value": REDIRECTED_EMAIL}]),
    )
    .await;
    assert_eq!(marked.status, 200, "{}", marked.text());
    assert!(
        !marked.text().contains(REDIRECTED_EMAIL),
        "{}",
        marked.text()
    );
    let open = stored(&history, &seeded.open).await;
    assert_eq!(open["protectionLevel"], "protected");
    assert_eq!(open["emailAddress"], REDIRECTED_EMAIL);
    let read = history.get(&person(&seeded.open), REGISTRAR).await;
    assert_eq!(read.body["data"]["domainData"]["emailAddress"], Value::Null);
    assert_eq!(
        history
            .revisions("people", &seeded.open, REGISTRAR)
            .await
            .status,
        404
    );

    // Once marked, the registrar can no longer lift the mark it set.
    let lifted = patch_as(
        &history,
        REGISTRAR,
        &seeded.open,
        replace("protectionLevel", json!("none")),
    )
    .await;
    assert_refused(&lifted, "lift a mark the writer set");
    history.fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_is_refused_only_by_a_condition_that_binds_the_writer() {
    let history = start().await;
    let seeded = seed(&history).await;
    // The emergency registrar is exempt from the contacts condition but bound
    // by the history one.
    let email = patch_as(
        &history,
        EMERGENCY_REGISTRAR,
        &seeded.p,
        replace("emailAddress", json!(REDIRECTED_EMAIL)),
    )
    .await;
    assert_eq!(email.status, 200, "{}", email.text());
    assert_eq!(
        stored(&history, &seeded.p).await["emailAddress"],
        REDIRECTED_EMAIL
    );
    let lifted = patch_as(
        &history,
        EMERGENCY_REGISTRAR,
        &seeded.p,
        replace("historyProtected", json!(false)),
    )
    .await;
    assert_eq!(lifted.status, 403, "{}", lifted.text());
    assert_eq!(lifted.body["code"], "write.outside-boundary");
    assert_eq!(stored(&history, &seeded.p).await["historyProtected"], true);
    history.fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_batch_refuses_what_a_patch_refuses() {
    let history = start().await;
    let seeded = seed(&history).await;
    for (what, id, patch) in refused_patches(&seeded) {
        // Beside a harmless item, the whole batch is refused.
        let reply = batch_as(
            &history,
            REGISTRAR,
            &[
                (&seeded.open, replace("familyName", json!("Harmless"))),
                (&id, patch),
            ],
        )
        .await;
        assert_refused(&reply, what);
    }
    assert_unchanged(&history, &seeded).await;
    assert_eq!(stored(&history, &seeded.open).await["familyName"], "Open");

    for (what, id, patch) in refused_patches(&seeded) {
        let reply = batch_as(&history, PROTECTION_OFFICER, &[(&id, patch)]).await;
        assert_eq!(reply.status, 200, "{what}: {}", reply.text());
    }
    let f = stored(&history, &seeded.f).await;
    assert_eq!(f["protectionLevel"], "none");
    assert_eq!(f["emailAddress"], REDIRECTED_EMAIL);
    history.fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_immediate_action_refuses_what_a_patch_refuses() {
    let history = start().await;
    let seeded = seed(&history).await;
    let reply = set_email_as(&history, REGISTRAR, &seeded.f, REDIRECTED_EMAIL).await;
    assert_refused(&reply, "Action replaces email");
    assert_unchanged(&history, &seeded).await;

    let reply = set_email_as(&history, PROTECTION_OFFICER, &seeded.f, REDIRECTED_EMAIL).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        stored(&history, &seeded.f).await["emailAddress"],
        REDIRECTED_EMAIL
    );
    history.fixture.finish().await;
}

const ACTION_CLERK: &str = "action-clerk";

/// The write fixture with an `action-clerk` profile that holds no record grant,
/// only the immediate email Action on `person`. The contacts condition exempts
/// it when `exempt` holds.
fn action_clerk_source(exempt: bool) -> Value {
    let mut source = writes_source();
    source["accessProfiles"][ACTION_CLERK] = json!({
        "principalClaim": "registry_principal", "requiredScopes": ["records:write"],
        "permissions": {"actions": [
            {"action": "set-person-email", "operations": ["invoke"],
             "targets": [{"recordType": "person", "rowBoundaries": "unrestricted"}]}]}});
    if exempt {
        let contacts =
            &mut source["recordTypes"]["person"]["disclosureConditions"]["hide-contacts"];
        contacts["exemptProfiles"]
            .as_array_mut()
            .unwrap()
            .push(json!(ACTION_CLERK));
    }
    source
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_condition_exempts_a_profile_that_writes_only_through_an_action() {
    let history = start_with(action_clerk_source(false)).await;
    let seeded = seed(&history).await;
    let reply = set_email_as(&history, ACTION_CLERK, &seeded.f, REDIRECTED_EMAIL).await;
    assert_refused(&reply, "Action-only profile the condition binds");
    assert_unchanged(&history, &seeded).await;
    history.fixture.finish().await;

    let history = start_with(action_clerk_source(true)).await;
    let seeded = seed(&history).await;
    let reply = set_email_as(&history, ACTION_CLERK, &seeded.f, REDIRECTED_EMAIL).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(
        stored(&history, &seeded.f).await["emailAddress"],
        REDIRECTED_EMAIL
    );
    history.fixture.finish().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proposal_applied_by_a_bound_profile_is_refused() {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        REGISTRAR,
        "propose-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    let refusal = apply(&history, &submitted)
        .await
        .expect_err("a bound apply is refused");
    assert_eq!(
        refusal.problem_code(),
        Some(registry_breg_client::BRegProblemCode::WriteOutsideBoundary),
        "{refusal:?}"
    );
    assert_no_sentinel(&format!("{refusal:?}"));
    assert_unchanged(&history, &seeded).await;

    let submitted = submit_as(
        &history,
        PROTECTION_OFFICER,
        "propose-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    let applied = apply(&history, &submitted)
        .await
        .expect("an exempt apply succeeds");
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(
        stored(&history, &seeded.f).await["emailAddress"],
        REDIRECTED_EMAIL
    );
    history.fixture.finish().await;
}

/// Run one automatic application attempt and return the Proposal's
/// application status, as the protection officer reads it.
async fn run_automatic(history: &History, submitted: &registry_breg_client::BRegProposal) -> Value {
    run_automatic_with(history, &history.fixture.mutations, submitted).await
}

/// An automatic Proposal is checked against the profile that submitted it. An
/// exempt submitter's Proposal writes the withheld field.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_of_an_exempt_submitter_applies() {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        PROTECTION_OFFICER,
        "correct-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    let application = run_automatic(&history, &submitted).await;
    assert_eq!(application["state"], "applied", "{application}");
    assert_eq!(
        stored(&history, &seeded.f).await["emailAddress"],
        REDIRECTED_EMAIL
    );
    history.fixture.finish().await;
}

/// A bound submitter's automatic Proposal cannot write what a condition
/// withholds from the submitter.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_of_a_bound_submitter_is_blocked() {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        REGISTRAR,
        "correct-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    let application = run_automatic(&history, &submitted).await;
    assert_eq!(application["state"], "blocked", "{application}");
    assert_eq!(application["reason"], "attempts-exhausted", "{application}");
    assert_eq!(application["recovery"], "correct-input", "{application}");
    assert_no_sentinel(&application.to_string());
    assert_unchanged(&history, &seeded).await;
    history.fixture.finish().await;
}

/// The emergency registrar is exempt from the contacts condition, not from the
/// history condition. Its automatic Proposal on `p` writes the contact, which
/// only the contacts condition withholds from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_of_the_emergency_registrar_applies() {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        EMERGENCY_REGISTRAR,
        "correct-person-email",
        &seeded.p,
        REDIRECTED_EMAIL,
    )
    .await;
    let application = run_automatic(&history, &submitted).await;
    assert_eq!(application["state"], "applied", "{application}");
    let p = stored(&history, &seeded.p).await;
    assert_eq!(p["emailAddress"], REDIRECTED_EMAIL);
    assert_eq!(p["historyProtected"], true);
    history.fixture.finish().await;
}

/// Assert that one automatic attempt left the Proposal blocked for correction
/// and `f` unchanged.
async fn assert_automatic_refused(history: &History, seeded: &Seeded, application: &Value) {
    assert_eq!(application["state"], "blocked", "{application}");
    assert_eq!(application["reason"], "attempts-exhausted", "{application}");
    assert_eq!(application["recovery"], "correct-input", "{application}");
    assert_no_sentinel(&application.to_string());
    assert_unchanged(history, seeded).await;
}

/// Rewrite the stored snapshot of the protection officer's submitted version
/// with `snapshot`, an SQL expression over the stored `snapshot`. The
/// submitting profile lies outside the snapshot digest, so the version still
/// loads.
async fn rewrite_snapshot(
    history: &History,
    submitted: &registry_breg_client::BRegProposal,
    snapshot: &str,
) {
    let rewritten = history
        .fixture
        .database
        .admin
        .execute(
            &format!(
                "UPDATE registry_internal.registry_proposal_submissions SET snapshot = {snapshot}
                 WHERE proposal_id::text = $1 AND snapshot->>'submittedProfile' = $2"
            ),
            &[&submitted.id().to_string(), &PROTECTION_OFFICER],
        )
        .await
        .expect("the snapshot is rewritten");
    assert_eq!(rewritten, 1, "the submit recorded the protection officer");
}

/// A version that records no submitting profile is checked against the
/// system apply profile, which no condition exempts, so even an exempt
/// submitter's Proposal is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_whose_version_records_no_profile_is_blocked() {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        PROTECTION_OFFICER,
        "correct-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    rewrite_snapshot(&history, &submitted, "snapshot - 'submittedProfile'").await;
    let application = run_automatic(&history, &submitted).await;
    assert_automatic_refused(&history, &seeded, &application).await;
    history.fixture.finish().await;
}

/// The record timer is never withheld from, but a Proposal version that names
/// it as the submitter is checked against the system apply profile instead.
/// No submit records the timer, so the stored version is rewritten.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_whose_version_names_the_record_timer_is_blocked() {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        PROTECTION_OFFICER,
        "correct-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    rewrite_snapshot(
        &history,
        &submitted,
        "jsonb_set(snapshot, '{submittedProfile}', '\"system-record-timer\"')",
    )
    .await;
    let application = run_automatic(&history, &submitted).await;
    assert_automatic_refused(&history, &seeded, &application).await;
    history.fixture.finish().await;
}

/// A mutation service over the fixture's database that holds `source` as its
/// registry, as after an activation that changes only access profiles and
/// their exemptions. `person` declares no `record` condition, so its schema is
/// the one the fixture installed.
fn reconfigured_mutations(
    history: &History,
    source: Value,
) -> registry_breg::postgres::PostgresRecordMutationService {
    let project = parse_project_json(&serde_json::to_vec(&source).unwrap())
        .expect("the reconfigured fixture parses");
    let registry = compile_project(&project, &[], CompileProfile::Authoring)
        .unwrap_or_else(|errors| panic!("the reconfigured fixture compiles: {errors:#?}"));
    assert_eq!(
        registry.registry_id(),
        history.fixture.registry.registry_id()
    );
    let lock_key =
        registry_breg::postgres::RegistryLockKey::derive(registry.registry_id()).unwrap();
    let (audit, _capture) = registry_breg::audit::test_support::capturing(
        registry_platform_audit::AuditProfile::production_from_secret_bytes(vec![0x61; 32].into())
            .unwrap(),
    );
    registry_breg::postgres::PostgresRecordMutationService::new(
        history.fixture.pool.clone(),
        std::sync::Arc::new(registry),
        history.fixture.identity.clone(),
        "client-capability-test",
        lock_key,
        std::time::Duration::from_secs(2),
        audit,
    )
}

/// Run one automatic attempt through `mutations` and return the Proposal's
/// application status, as the protection officer reads it.
async fn run_automatic_with(
    history: &History,
    mutations: &registry_breg::postgres::PostgresRecordMutationService,
    submitted: &registry_breg_client::BRegProposal,
) -> Value {
    mutations
        .run_automatic_proposal_once_for_test()
        .await
        .expect("the automatic attempt runs");
    let proposal = history
        .get(
            &format!("/v1/proposals/{}", submitted.id()),
            PROTECTION_OFFICER,
        )
        .await;
    assert_eq!(proposal.status, 200, "{}", proposal.text());
    proposal.body["applicationStatus"].clone()
}

/// The write fixture with the protection officer removed from the
/// configuration: its profile and every exemption that names it.
fn without_protection_officer() -> Value {
    let mut source = writes_source();
    source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove(PROTECTION_OFFICER)
        .expect("the fixture holds the protection officer");
    for record in source["recordTypes"].as_object_mut().unwrap().values_mut() {
        for condition in record["disclosureConditions"]
            .as_object_mut()
            .unwrap()
            .values_mut()
        {
            condition["exemptProfiles"]
                .as_array_mut()
                .unwrap()
                .retain(|profile| profile != PROTECTION_OFFICER);
        }
    }
    source
}

/// The write fixture with the protection officer no longer exempt from the
/// contacts condition. It no longer filters on the email it would then not
/// read, as `bregctl check` requires.
fn protection_officer_bound_by_contacts() -> Value {
    let mut source = writes_source();
    source["recordTypes"]["person"]["disclosureConditions"]["hide-contacts"]["exemptProfiles"]
        .as_array_mut()
        .unwrap()
        .retain(|profile| profile != PROTECTION_OFFICER);
    let officer = &mut source["accessProfiles"][PROTECTION_OFFICER];
    let grant = &mut officer["permissions"]["records"][0];
    assert_eq!(grant["recordType"], "person");
    grant["filterableFields"] = json!(["family-name"]);
    source
}

/// Submit the protection officer's automatic Proposal on `f`, then run its
/// attempt under `source`. The exemption is read from the configuration that
/// applies the Proposal, not the one it was submitted under.
async fn assert_blocked_after_reconfiguration(source: Value) {
    let history = start().await;
    let seeded = seed(&history).await;
    let submitted = submit_as(
        &history,
        PROTECTION_OFFICER,
        "correct-person-email",
        &seeded.f,
        REDIRECTED_EMAIL,
    )
    .await;
    let mutations = reconfigured_mutations(&history, source);
    let application = run_automatic_with(&history, &mutations, &submitted).await;
    assert_automatic_refused(&history, &seeded, &application).await;
    history.fixture.finish().await;
}

/// A submitter removed from the configuration before the apply is bound by
/// every condition, so its automatic Proposal is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_of_a_removed_submitter_is_blocked() {
    assert_blocked_after_reconfiguration(without_protection_officer()).await;
}

/// A submitter the condition no longer exempts at the apply is bound, so its
/// automatic Proposal is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_automatic_proposal_of_a_submitter_no_longer_exempt_is_blocked() {
    assert_blocked_after_reconfiguration(protection_officer_bound_by_contacts()).await;
}

/// A bound profile may not tombstone a record that a `fields` or a `history`
/// condition marks. It still tombstones an unmarked record, and an exempt
/// profile tombstones a marked one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_profile_cannot_tombstone_a_marked_record() {
    let history = start().await;
    let seeded = seed(&history).await;
    // The registrar is bound by the contacts mark on `f`, the emergency
    // registrar only by the history mark on `p`.
    for (what, profile, id) in [
        ("fields mark", REGISTRAR, &seeded.f),
        ("history mark", EMERGENCY_REGISTRAR, &seeded.p),
    ] {
        let etag = etag_as(&history, profile, id).await;
        let reply = tombstone_as(&history, profile, "people", id, &etag).await;
        assert_refused(&reply, what);
    }
    assert_unchanged(&history, &seeded).await;

    let etag = etag_as(&history, REGISTRAR, &seeded.open).await;
    let reply = tombstone_as(&history, REGISTRAR, "people", &seeded.open, &etag).await;
    assert!(
        reply.status == 200 || reply.status == 204,
        "an unmarked record tombstones: {} {}",
        reply.status,
        reply.text()
    );
    let etag = etag_as(&history, PROTECTION_OFFICER, &seeded.f).await;
    let reply = tombstone_as(&history, PROTECTION_OFFICER, "people", &seeded.f, &etag).await;
    assert!(
        reply.status == 200 || reply.status == 204,
        "an exempt profile tombstones a marked record: {} {}",
        reply.status,
        reply.text()
    );
    for id in [&seeded.open, &seeded.f] {
        let gone = history.get(&person(id), PROTECTION_OFFICER).await;
        assert_eq!(gone.status, 404, "{}", gone.text());
    }
    history.fixture.finish().await;
}

/// A record a `record` condition withholds stays hidden from a bound
/// tombstone, which answers exactly as for an identifier that names nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_tombstone_of_a_withheld_record_answers_as_an_absent_one() {
    let history = start().await;
    let seeded = seed(&history).await;
    // The registrar cannot read `r`, so it sends the entity tag of a record
    // it can read.
    let etag = etag_as(&history, REGISTRAR, &seeded.open).await;
    let withheld = tombstone_as(&history, REGISTRAR, "residences", &seeded.r, &etag).await;
    let absent = tombstone_as(&history, REGISTRAR, "residences", ABSENT_ID, &etag).await;
    assert_ne!(withheld.status / 100, 2, "{}", withheld.text());
    assert_same_absence(&withheld.answer(), &absent.answer());
    assert_no_sentinel(&withheld.text());
    let kept = history
        .get(
            &format!("/v1/records/residences/{}", seeded.r),
            PROTECTION_OFFICER,
        )
        .await;
    assert_eq!(kept.status, 200, "{}", kept.text());
    history.fixture.finish().await;
}

/// A conflict on a constraint over a withheld field answers whether the hidden
/// value matches, so a bound Patch of a marked record may not change a field a
/// constraint ties to one. The exempt officer may, and so may anyone on a
/// record the condition does not match.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_patch_cannot_change_a_field_a_constraint_ties_to_a_withheld_field() {
    let history = start_with(tied_source()).await;
    let person_data = |level: &str, group: &str, email: &str, phone: &str| {
        json!({"familyName": "Tied", "protectionLevel": level, "historyProtected": false,
            "emailAddress": email, "phoneNumber": phone, "groupCode": group,
            "status": "inactive", "listedOn": "2020-01-01", "contactSince": "2021-01-01"})
    };
    let marked = history
        .create(
            "people",
            person_data("protected", "G1", SHIELDED_EMAIL, SHIELDED_PHONE),
        )
        .await;
    let unmarked = history
        .create(
            "people",
            person_data("none", "G2", "open@example.invalid", "555-0100"),
        )
        .await;
    let probes = [
        ("composite unique member", "groupCode", json!("G9")),
        ("partial unique when field", "status", json!("active")),
        ("compare side", "listedOn", json!("2020-06-01")),
    ];
    for (what, member, value) in &probes {
        let reply = patch_as(&history, REGISTRAR, &marked, replace(member, value.clone())).await;
        assert_refused(&reply, what);
    }
    let stored_marked = stored(&history, &marked).await;
    assert_eq!(stored_marked["groupCode"], "G1");
    assert_eq!(stored_marked["status"], "inactive");
    assert_eq!(stored_marked["listedOn"], "2020-01-01");

    for (what, member, value) in &probes {
        let reply = patch_as(
            &history,
            REGISTRAR,
            &unmarked,
            replace(member, value.clone()),
        )
        .await;
        assert_eq!(reply.status, 200, "unmarked {what}: {}", reply.text());
        let reply = patch_as(
            &history,
            PROTECTION_OFFICER,
            &marked,
            replace(member, value.clone()),
        )
        .await;
        assert_eq!(reply.status, 200, "officer {what}: {}", reply.text());
        assert_eq!(stored(&history, &marked).await[*member], *value, "{what}");
    }
    history.fixture.finish().await;
}

const RESIDENCE_ADDRESS: &str = "1 Open Street";

/// The write fixture, with residence protection-level patches for every
/// profile and three Actions that set a residence's protection level: an
/// immediate one, a Proposal one applied by hand and a Proposal one applied
/// automatically with a second attempt for an outage. Setting `protected`
/// sets the mark of the residence's `record` condition, which hides the
/// residence from a profile it binds.
fn residence_source() -> Value {
    let mut source = writes_source();
    let inputs = json!([
        {"id": "residence", "apiName": "residenceId", "type": "reference", "target": "residence",
         "required": true, "classification": "internal"},
        {"id": "level", "apiName": "level", "type": "string", "maximumLength": 32,
         "required": true, "classification": "internal"}]);
    let plan = json!({"type": "fixed", "effects": [
        {"id": "protect", "target": {"fromInput": "residence"}, "operation": "patch",
         "set": {"protection-level": {"fromInput": "level"}}}]});
    let guards = json!({"targets": [{"input": "residence", "revision": "unchanged"}]});
    source["actions"].as_object_mut().unwrap().extend([
        (
            "protect-residence".to_owned(),
            json!({"inputs": inputs, "plan": plan,
            "execution": {"mode": "immediate"}}),
        ),
        (
            "propose-residence-protection".to_owned(),
            json!({"inputs": inputs, "plan": plan,
            "commitGuards": guards, "execution": proposal_execution(json!({"mode": "manual"}))}),
        ),
        (
            "correct-residence-protection".to_owned(),
            json!({"inputs": inputs, "plan": plan,
            "commitGuards": guards,
            "execution": proposal_execution(json!({"mode": "automatic", "maximumAttempts": 2}))}),
        ),
    ]);
    let targets = json!([{"recordType": "residence", "rowBoundaries": "unrestricted"}]);
    for (id, profile) in source["accessProfiles"].as_object_mut().unwrap() {
        if id == WRITER {
            continue;
        }
        let permissions = &mut profile["permissions"];
        let residence = &mut permissions["records"][1];
        assert_eq!(residence["recordType"], "residence");
        residence["operations"]
            .as_array_mut()
            .unwrap()
            .push(json!("patch"));
        residence["writableFields"] = json!(["protection-level"]);
        permissions["actions"].as_array_mut().unwrap().extend([
            json!({"action": "protect-residence", "operations": ["invoke"], "targets": targets}),
            json!({"action": "propose-residence-protection", "operations": ["start"],
                "targets": targets}),
            json!({"action": "correct-residence-protection", "operations": ["start"],
                "targets": targets}),
        ]);
        permissions["proposals"].as_array_mut().unwrap().extend([
            json!({"action": "propose-residence-protection", "party": "owner",
                "operations": proposal_lifecycle(), "targets": targets}),
            json!({"action": "correct-residence-protection", "party": "owner",
                "operations": proposal_lifecycle(), "targets": targets}),
        ]);
    }
    crate::fixture::grant_readable_inputs(&mut source);
    source
}

/// Create, as the writer, a residence the residence condition does not mark.
async fn open_residence(history: &History) -> String {
    let resident = history
        .create(
            "people",
            json!({"familyName": "Resident", "protectionLevel": "none",
                "historyProtected": false, "emailAddress": "resident@example.invalid",
                "phoneNumber": "555-0101"}),
        )
        .await;
    history
        .create(
            "residences",
            json!({"personId": resident, "protectionLevel": "none", "address": RESIDENCE_ADDRESS}),
        )
        .await
}

/// The residence's protection level, as the protection officer reads it.
async fn residence_level(history: &History, id: &str) -> Value {
    let reply = history.get(&residence(id), PROTECTION_OFFICER).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    reply.body["data"]["domainData"]["protectionLevel"].clone()
}

/// Invoke the immediate Action that sets a residence's protection level, as
/// `profile`.
async fn protect_as(history: &History, profile: &str, id: &str, level: &str) -> Reply {
    invoke_as(
        history,
        profile,
        "protect-residence",
        json!({"residenceId": id}),
        json!({"residenceId": id, "level": level}),
    )
    .await
}

/// Setting a `record` mark hides the record from a writer the condition
/// binds, so an immediate Action that sets it is refused as a Patch is, and
/// the record stays readable and unchanged. An exempt profile sets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_immediate_action_cannot_set_a_record_mark() {
    let history = start_with(residence_source()).await;
    let id = open_residence(&history).await;
    let patch = patch_at(
        &history,
        REGISTRAR,
        &residence(&id),
        replace("protectionLevel", json!("protected")),
    )
    .await;
    assert_refused(&patch, "Patch sets a record mark");
    let reply = protect_as(&history, REGISTRAR, &id, "protected").await;
    assert_refused(&reply, "Action sets a record mark");
    assert_eq!(residence_level(&history, &id).await, "none");
    let read = history.get(&residence(&id), REGISTRAR).await;
    assert_eq!(read.status, 200, "{}", read.text());

    let reply = protect_as(&history, PROTECTION_OFFICER, &id, "protected").await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    assert_eq!(residence_level(&history, &id).await, "protected");
    history.fixture.finish().await;
}

/// The residence fixture, with creates and batches of residences for every
/// profile.
fn residence_writer_source() -> Value {
    let mut source = residence_source();
    source["recordTypes"]["residence"]["batch"] = json!({"maximumItems": 4, "maximumBytes": 8192});
    for profile in source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        let residence = &mut profile["permissions"]["records"][1];
        assert_eq!(residence["recordType"], "residence");
        let operations = residence["operations"].as_array_mut().unwrap();
        for operation in ["create", "batch"] {
            if !operations.iter().any(|held| held == operation) {
                operations.push(json!(operation));
            }
        }
        residence["writableFields"] = json!(["person-id", "protection-level", "address"]);
    }
    source
}

/// A repeated write returns its stored answer only while the profile may see
/// each written record. Once a `record` condition hides one, the repeat is
/// refused for a profile the condition binds, on a single write and on a
/// batch. An exempt profile, and a record the condition does not match, still
/// get the stored answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stored_write_of_a_residence_a_condition_hides_since_is_not_replayed() {
    let history = start_with(residence_writer_source()).await;
    let resident = history
        .create(
            "people",
            json!({"familyName": "Resident", "protectionLevel": "none"}),
        )
        .await;
    let data = json!({"personId": resident, "protectionLevel": "none",
        "address": RESIDENCE_ADDRESS});
    let single = ("/v1/records/residences", json!({ "data": data }));
    let batch = (
        "/v1/records/residences:batch",
        json!({"items": [{"operation": "create", "data": data}]}),
    );
    // The writes of a profile, and whether each written residence is marked.
    let writes = [
        (REGISTRAR, &single, true, "bound-single"),
        (REGISTRAR, &batch, true, "bound-batch"),
        (REGISTRAR, &single, false, "bound-single-open"),
        (REGISTRAR, &batch, false, "bound-batch-open"),
        (PROTECTION_OFFICER, &single, true, "exempt-single"),
        (PROTECTION_OFFICER, &batch, true, "exempt-batch"),
    ];
    let send = |profile: &'static str, write: &(&'static str, Value), key: &'static str| {
        let (path, body) = (write.0, serde_json::to_vec(&write.1).unwrap());
        let history = &history;
        async move {
            history
                .send(
                    Method::POST,
                    path,
                    profile,
                    &[("idempotency-key", key)],
                    Some(("application/json", body)),
                )
                .await
        }
    };
    let mut stored = Vec::new();
    for (profile, write, marked, key) in writes {
        let first = send(profile, write, key).await;
        assert!(matches!(first.status, 200 | 201), "{key}: {}", first.text());
        let repeated = send(profile, write, key).await;
        assert_eq!(repeated.status, first.status, "{key}");
        assert_eq!(repeated.body, first.body, "{key}");
        let id = first
            .body
            .pointer("/data/recordId")
            .or_else(|| first.body.pointer("/results/0/data/recordId"))
            .or_else(|| first.body.pointer("/results/0/record/recordId"))
            .and_then(Value::as_str)
            .unwrap_or_else(|| panic!("{key} names its record: {}", first.text()))
            .to_owned();
        if marked {
            let marking = patch_at(
                &history,
                WRITER,
                &residence(&id),
                replace("protectionLevel", json!("protected")),
            )
            .await;
            assert_eq!(marking.status, 200, "{key}: {}", marking.text());
        }
        stored.push(first);
    }
    for ((profile, write, marked, key), first) in writes.into_iter().zip(&stored) {
        let repeated = send(profile, write, key).await;
        if marked && profile == REGISTRAR {
            assert_eq!(repeated.status, 412, "{key}: {}", repeated.text());
            assert_eq!(repeated.body["code"], "precondition.failed", "{key}");
            assert!(!repeated.text().contains(RESIDENCE_ADDRESS), "{key}");
        } else {
            assert_eq!(repeated.status, first.status, "{key}");
            assert_eq!(repeated.body, first.body, "{key}");
        }
    }
    history.fixture.finish().await;
}

/// A Proposal applied by hand is checked against the applying profile, so a
/// bound profile's apply that would set a `record` mark is refused as its
/// Patch is. An exempt profile's apply sets it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_bound_proposal_apply_cannot_set_a_record_mark() {
    let history = start_with(residence_source()).await;
    let id = open_residence(&history).await;
    let input = json!({"residenceId": id, "level": "protected"});
    let submitted = submit_input_as(
        &history,
        REGISTRAR,
        "propose-residence-protection",
        input.clone(),
    )
    .await;
    let refusal = apply(&history, &submitted)
        .await
        .expect_err("a bound apply is refused");
    assert_eq!(
        refusal.problem_code(),
        Some(registry_breg_client::BRegProblemCode::WriteOutsideBoundary),
        "{refusal:?}"
    );
    assert_eq!(residence_level(&history, &id).await, "none");

    let submitted = submit_input_as(
        &history,
        PROTECTION_OFFICER,
        "propose-residence-protection",
        input,
    )
    .await;
    let applied = apply(&history, &submitted)
        .await
        .expect("an exempt apply succeeds");
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(residence_level(&history, &id).await, "protected");
    history.fixture.finish().await;
}

/// Pins a known limit, not the intended behaviour. The automatic apply writes
/// under the engine's own database profile, which no `record` condition
/// exempts, so the condition's row policy refuses the state even though the
/// exempt submitter's own check allows it. That refusal is final, not an
/// outage, so the Proposal ends blocked after one of its two attempts and the
/// record is unchanged. An immediate Action or a Proposal applied by hand sets
/// the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_limit_an_automatic_proposal_cannot_set_a_record_mark_even_for_an_exempt_submitter() {
    let history = start_with(residence_source()).await;
    let id = open_residence(&history).await;
    let submitted = submit_input_as(
        &history,
        PROTECTION_OFFICER,
        "correct-residence-protection",
        json!({"residenceId": id, "level": "protected"}),
    )
    .await;
    let application = run_automatic(&history, &submitted).await;
    assert_eq!(application["state"], "blocked", "{application}");
    assert_eq!(
        application["reason"], "application-refused",
        "{application}"
    );
    assert_eq!(application["recovery"], "revise", "{application}");
    assert_eq!(
        application["automaticRetry"]["attempts"], 1,
        "{application}"
    );
    assert_eq!(
        application["automaticRetry"]["scheduled"], false,
        "{application}"
    );
    assert_eq!(residence_level(&history, &id).await, "none");
    history.fixture.finish().await;
}

/// Pins a known limit, not the intended behaviour. The automatic apply reads
/// its target under the engine's own database profile, which no `record`
/// condition exempts, so a residence the condition already marks is absent to
/// it even though the submitter is exempt. The Proposal ends blocked after one
/// of its two attempts, with no retry scheduled and the record unchanged. The
/// exempt submitter can still apply it by hand.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn known_limit_an_automatic_proposal_cannot_patch_a_record_a_record_condition_hides() {
    let history = start_with(residence_source()).await;
    let id = open_residence(&history).await;
    let reply = protect_as(&history, PROTECTION_OFFICER, &id, "protected").await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    let submitted = submit_input_as(
        &history,
        PROTECTION_OFFICER,
        "correct-residence-protection",
        json!({"residenceId": id, "level": "substitute-address"}),
    )
    .await;
    let application = run_automatic(&history, &submitted).await;
    assert_eq!(application["state"], "blocked", "{application}");
    assert_eq!(
        application["reason"], "application-refused",
        "{application}"
    );
    assert_eq!(application["recovery"], "revise", "{application}");
    assert_eq!(
        application["automaticRetry"]["attempts"], 1,
        "{application}"
    );
    assert_eq!(
        application["automaticRetry"]["scheduled"], false,
        "{application}"
    );
    assert_eq!(residence_level(&history, &id).await, "protected");

    let applied = apply(&history, &submitted)
        .await
        .expect("the exempt submitter applies it by hand");
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_eq!(residence_level(&history, &id).await, "substitute-address");
    history.fixture.finish().await;
}

/// Bound disclosure refusals on immediate Actions and manual Proposal Apply
/// answer `403 write.outside-boundary` before the guards, whether the guard
/// passes or fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn immediate_action_and_proposal_disclosure_refusals_precede_the_guards() {
    let mut source = writes_source();
    for record_type in ["person", "residence"] {
        source["recordTypes"][record_type]["fields"]
            .as_array_mut()
            .unwrap()
            .push(json!({
                "id": "review-flag",
                "type": "string",
                "maximumLength": 16,
                "classification": "internal"
            }));
    }
    for profile in [PROTECTION_OFFICER, WRITER] {
        for grant in source["accessProfiles"][profile]["permissions"]["records"]
            .as_array_mut()
            .unwrap()
        {
            if matches!(grant["recordType"].as_str(), Some("person" | "residence")) {
                for key in ["readableFields", "writableFields"] {
                    if let Some(fields) = grant.get_mut(key).and_then(Value::as_array_mut) {
                        fields.push(json!("review-flag"));
                    }
                }
            }
        }
    }
    source["actions"]["set-person-email"]["commitGuards"] = json!({"targets": [{
        "input": "person",
        "when": {"field": "review-flag", "equals": "ready"},
        "reason": "not-ready"
    }]});
    source["actions"]["propose-person-email"]["inputs"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "id": "gate",
            "apiName": "gateId",
            "type": "reference",
            "target": "residence",
            "required": true,
            "classification": "internal"
        }));
    source["actions"]["propose-person-email"]["commitGuards"] = json!({
        "targets": [
            {"input": "person", "revision": "unchanged"},
            {"input": "gate", "when": {"field": "review-flag", "equals": "ready"}, "reason": "not-ready"}
        ]
    });
    for profile in source["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .values_mut()
    {
        for family in ["actions", "proposals"] {
            if let Some(grants) = profile["permissions"][family].as_array_mut() {
                for grant in grants {
                    if grant["action"] == "propose-person-email" {
                        grant["targets"].as_array_mut().unwrap().push(json!({
                            "recordType": "residence",
                            "rowBoundaries": "unrestricted"
                        }));
                        if let Some(inputs) = grant
                            .get_mut("readableInputs")
                            .and_then(Value::as_array_mut)
                        {
                            inputs.push(json!("gate"));
                        }
                    }
                }
            }
        }
    }
    let history = start_with(source).await;
    let seeded = seed(&history).await;
    let gate = open_residence(&history).await;

    let mut action_refusals = Vec::new();
    let mut proposal_refusals = Vec::new();
    for flag in ["ready", "blocked"] {
        let patch = patch_as(
            &history,
            PROTECTION_OFFICER,
            &seeded.f,
            json!([{"op": "add", "path": "/data/reviewFlag", "value": flag}]),
        )
        .await;
        assert_eq!(patch.status, 200, "{flag}: {}", patch.text());

        let action_reply = set_email_as(&history, REGISTRAR, &seeded.f, REDIRECTED_EMAIL).await;
        assert_eq!(action_reply.status, 403, "{flag}: {}", action_reply.text());
        assert_eq!(action_reply.body["code"], "write.outside-boundary");
        action_refusals.push((
            action_reply.status,
            action_reply.body["code"].clone(),
            action_reply.body["detail"].clone(),
        ));

        // Reset the unpatched gate record to ready so submit passes commitGuards,
        // then switch it to `flag` before apply so only apply hits the guard.
        let gate_ready = patch_at(
            &history,
            WRITER,
            &residence(&gate),
            json!([{"op": "add", "path": "/data/reviewFlag", "value": "ready"}]),
        )
        .await;
        assert_eq!(gate_ready.status, 200, "{flag}: {}", gate_ready.text());
        let submitted = submit_input_as(
            &history,
            REGISTRAR,
            "propose-person-email",
            json!({"personId": seeded.f, "email": REDIRECTED_EMAIL, "gateId": gate}),
        )
        .await;
        let gate_flag = patch_at(
            &history,
            WRITER,
            &residence(&gate),
            json!([{"op": "replace", "path": "/data/reviewFlag", "value": flag}]),
        )
        .await;
        assert_eq!(gate_flag.status, 200, "{flag}: {}", gate_flag.text());
        let refusal = apply(&history, &submitted)
            .await
            .expect_err("bound apply must be refused before the guard");
        assert_eq!(
            refusal.problem_code(),
            Some(registry_breg_client::BRegProblemCode::WriteOutsideBoundary),
            "{flag}: {refusal:?}"
        );
        proposal_refusals.push((refusal.status(), refusal.problem_code()));
    }
    assert_eq!(action_refusals[0], action_refusals[1]);
    assert_eq!(proposal_refusals[0], proposal_refusals[1]);
    history.fixture.finish().await;
}
