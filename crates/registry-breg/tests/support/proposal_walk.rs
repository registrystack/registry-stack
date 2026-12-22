// SPDX-License-Identifier: Apache-2.0
//! Every command on a Proposal in every state. [`TABLE`] is the one place
//! that says what each cell answers. For each cell the served link must say
//! it, and the command, posted with the link's own condition, must do it.
use super::*;
use Cell::{Absent, Open, Shut};

#[derive(Clone, Copy, Debug, PartialEq)]
enum Cell {
    /// The link is available and the command succeeds.
    Open,
    /// The link names this reason and recovery, and the command is refused.
    Shut(&'static str, &'static str),
    /// No link is served, and the command is refused with this answer.
    Absent(u16, &'static str),
}

const STATE: Cell = Shut("stale-revision", "receipt-only");
const APPLIED: Cell = Shut("already-applied", "receipt-only");
const REJECTED: Cell = Shut("review-rejected", "receipt-only");
const PENDING: Cell = Shut("pending-review", "refresh");
const WAITS: Cell = Shut("application-pending", "refresh");
const OUTAGE: Cell = Shut("dependency-outage", "retry");
const CHANGES: Cell = Shut("review-changes-requested", "revise");
const ENDED: Cell = Shut("review-ended", "revise");
const NO_WORK: Cell = Shut("invalid-input", "correct-input");
const PACKAGE: Cell = Shut("package-changed", "rebase");
const TARGET: Cell = Shut("stale-revision", "rebase");
const INPUT: Cell = Shut("invalid-input", "revise");
const PARTY: Cell = Shut("target-outside-party", "cancel");
const TRANSFER: Cell = Shut("transfer-refused", "cancel");
/// A question exists only on a submission under review.
const NO_ASK: Cell = Absent(412, "precondition.failed");
/// The Action without a review has no question, form or file slot, so its
/// grant holds neither operation and the routes conceal the Proposal.
const CONCEALED: Cell = Absent(404, "resource.not-found");

const COMMANDS: [&str; 11] = [
    "edit", "submit", "revise", "rebase", "cancel", "apply", "retry", "answer", "form", "message",
    "file",
];

/// How a row's Proposal reaches its state.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Setup {
    Draft,
    /// A draft an activation of an earlier release blocked and left behind.
    BlockedDraft,
    /// Submitted under the Action that needs no review.
    Unreviewed,
    Pending,
    Retrying,
    Failed,
    Decided(&'static str),
    Expired,
    /// Approved, then blocked by an Apply with this stored reason.
    Refused(&'static str),
    /// Approved under the Action the engine applies, whose job stopped with
    /// this error. A refusal Retry cannot cure also blocks the Proposal,
    /// with the stored reason; any other error leaves it unblocked.
    AutomaticStopped(&'static str, Option<&'static str>),
    /// Pending across an activation whose `openWork` states this mode.
    #[cfg_attr(not(feature = "tooling"), allow(dead_code))]
    Activated(&'static str),
    Applied,
    Cancelled,
}

/// The reason Get serves in this state: every block names one, and nothing
/// else does.
fn blocked_reason(setup: Setup) -> Option<&'static str> {
    match setup {
        Setup::BlockedDraft | Setup::Activated("resubmit") => Some("package-changed"),
        Setup::Decided("cancelled" | "superseded") => Some("review-ended"),
        Setup::Refused(reason) => Some(reason),
        Setup::AutomaticStopped(error, stored) => stored.or(Some(error)),
        Setup::Draft
        | Setup::Unreviewed
        | Setup::Pending
        | Setup::Retrying
        | Setup::Failed
        | Setup::Decided(_)
        | Setup::Expired
        | Setup::Activated(_)
        | Setup::Applied
        | Setup::Cancelled => None,
    }
}

#[rustfmt::skip]
const TABLE: [(&str, Setup, &str, [Cell; 11]); 26] = [
    // row, setup, served status
    //   edit     submit   revise   rebase   cancel   apply    retry    answer   form     message  file
    ("draft", Setup::Draft, "draft",
        [Open,    Open,    STATE,   Open,    Open,    STATE,   STATE,   NO_ASK,  STATE,   STATE,   STATE]),
    ("blocked draft", Setup::BlockedDraft, "draft",
        [PACKAGE, PACKAGE, STATE,   Open,    Open,    STATE,   STATE,   NO_ASK,  STATE,   STATE,   STATE]),
    ("review not required", Setup::Unreviewed, "processing",
        [STATE,   STATE,   WAITS,   WAITS,   Open,    Open,    NO_WORK, CONCEALED, CONCEALED, Open, CONCEALED]),
    ("review pending", Setup::Pending, "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    PENDING, Open,    Open,    Open,    Open,    Open]),
    ("review retrying", Setup::Retrying, "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    OUTAGE,  Open,    Open,    Open,    Open,    Open]),
    ("review failed", Setup::Failed, "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    ENDED,   ENDED,   ENDED,   ENDED,   Open,    ENDED]),
    ("approved", Setup::Decided("approved"), "approved",
        [STATE,   STATE,   WAITS,   WAITS,   Open,    Open,    NO_WORK, WAITS,   WAITS,   Open,    WAITS]),
    ("approval expired", Setup::Expired, "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    ENDED,   ENDED,   ENDED,   ENDED,   Open,    ENDED]),
    ("changes requested", Setup::Decided("changes-requested"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    CHANGES, CHANGES, CHANGES, CHANGES, Open,    CHANGES]),
    ("review answered", Setup::Decided("answered"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    ENDED,   ENDED,   ENDED,   ENDED,   Open,    ENDED]),
    ("review cancelled", Setup::Decided("cancelled"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    ENDED,   ENDED,   ENDED,   ENDED,   Open,    ENDED]),
    ("review superseded", Setup::Decided("superseded"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    ENDED,   ENDED,   ENDED,   ENDED,   Open,    ENDED]),
    ("blocked, target changed", Setup::Refused("application-rebase"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    TARGET,  TARGET,  TARGET,  TARGET,  Open,    TARGET]),
    ("blocked, input refused", Setup::Refused("application-refused"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    INPUT,   INPUT,   INPUT,   INPUT,   Open,    INPUT]),
    ("blocked, Evidence changed", Setup::Refused("evidence-revision-changed"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    INPUT,   INPUT,   INPUT,   INPUT,   Open,    INPUT]),
    ("blocked, outside the party", Setup::Refused("target-outside-party"), "awaiting-party",
        [STATE,   STATE,   PARTY,   Open,    Open,    PARTY,   PARTY,   PARTY,   PARTY,   Open,    PARTY]),
    ("blocked, transfer refused", Setup::Refused("transfer-refused"), "awaiting-party",
        [STATE,   STATE,   TRANSFER,Open,    Open,    TRANSFER,TRANSFER,TRANSFER,TRANSFER,Open,    TRANSFER]),
    ("automatic, target changed", Setup::AutomaticStopped("application-rebase", Some("application-rebase")), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    TARGET,  TARGET,  TARGET,  TARGET,  Open,    TARGET]),
    ("automatic, input refused", Setup::AutomaticStopped("application-refused", Some("application-refused")), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    INPUT,   INPUT,   INPUT,   INPUT,   Open,    INPUT]),
    ("automatic, stopped unblocked", Setup::AutomaticStopped("application-refused", None), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    Open,    NO_WORK, INPUT,   INPUT,   Open,    INPUT]),
    ("automatic, source down", Setup::AutomaticStopped("dependency-outage", None), "approved",
        [STATE,   STATE,   WAITS,   WAITS,   Open,    Open,    Open,    WAITS,   WAITS,   Open,    WAITS]),
    ("blocked, package changed", Setup::Activated("resubmit"), "awaiting-party",
        [STATE,   STATE,   PACKAGE, Open,    Open,    PACKAGE, PACKAGE, PACKAGE, PACKAGE, Open,    PACKAGE]),
    ("carried", Setup::Activated("continue"), "awaiting-party",
        [STATE,   STATE,   Open,    Open,    Open,    PENDING, Open,    Open,    Open,    Open,    Open]),
    ("applied", Setup::Applied, "applied",
        [APPLIED; 11]),
    ("rejected", Setup::Decided("rejected"), "rejected",
        [REJECTED; 11]),
    ("cancelled", Setup::Cancelled, "cancelled",
        [STATE; 11]),
];

/// The reviewed Action with a form, a file slot and a thread, and beside it
/// `change-automatically`, the same Action applied by the engine, and
/// `change-freely`, the same Action without a review, form or file slot.
fn source() -> Value {
    let mut source = proposal_additions::split_form_source();
    let reviewed = &mut source["actions"]["correct-name"];
    reviewed["execution"]["proposal"]["messages"] = json!({"maximumCount":4});
    let mut automatic = reviewed.clone();
    automatic["execution"]["proposal"]["application"] =
        json!({"mode":"automatic","maximumAttempts":3});
    let mut free = reviewed.clone();
    let proposal = free["execution"]["proposal"].as_object_mut().unwrap();
    proposal.insert("review".into(), json!({"type":"none"}));
    proposal.remove("additions");
    proposal.remove("additionalForms");
    source["actions"]["change-automatically"] = automatic;
    source["actions"]["change-freely"] = free;
    let permissions = &mut source["accessProfiles"]["clerk"]["permissions"];
    for action in ["change-automatically", "change-freely"] {
        let mut start = permissions["actions"][0].clone();
        start["action"] = json!(action);
        permissions["actions"].as_array_mut().unwrap().push(start);
    }
    permissions["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("message"));
    let mut grant = permissions["proposals"][0].clone();
    grant["action"] = json!("change-freely");
    grant["operations"]
        .as_array_mut()
        .unwrap()
        .retain(|operation| operation != "add");
    for slots in ["readableAttachments", "writableAttachments"] {
        grant[slots] = json!(["support"]);
    }
    for forms in ["readableForms", "writableForms"] {
        grant.as_object_mut().unwrap().remove(forms);
    }
    permissions["proposals"][0]["operations"]
        .as_array_mut()
        .unwrap()
        .push(json!("answer"));
    let mut automatic = permissions["proposals"][0].clone();
    automatic["action"] = json!("change-automatically");
    permissions["proposals"]
        .as_array_mut()
        .unwrap()
        .push(automatic);
    permissions["proposals"].as_array_mut().unwrap().push(grant);
    source
}

/// A review authority that answers what BReg recorded: approved for the
/// requests this walk approved, no approval for every other one. A result
/// carries its request's id, so the Proposals of one fixture hold distinct
/// results.
#[derive(Default)]
struct WalkReview {
    approved: std::sync::Mutex<BTreeSet<uuid::Uuid>>,
}
fn local_review(accepted: &registry_review_client::ReviewRequestAccepted) -> LocalReview {
    LocalReview {
        calls: 0.into(),
        mode: 0.into(),
        result_id: accepted.request_id,
    }
}
#[async_trait::async_trait]
impl registry_breg::review_store::ReviewResultSource for WalkReview {
    async fn approved_evidence(
        &self,
        authority: &str,
        accepted: &registry_review_client::ReviewRequestAccepted,
    ) -> Result<
        registry_breg::review_integration::AcceptedReviewEvidence,
        registry_breg::mutation::MutationError,
    > {
        let approved = self.approved.lock().unwrap().contains(&accepted.request_id);
        if !approved {
            return Err(registry_breg::mutation::MutationError::PreconditionFailed);
        }
        local_review(accepted)
            .approved_evidence(authority, accepted)
            .await
    }
}
fn reviewed(
    review: &std::sync::Arc<WalkReview>,
) -> impl FnOnce(
    registry_breg::postgres::PostgresRecordMutationService,
) -> registry_breg::postgres::PostgresRecordMutationService {
    let review = review.clone();
    move |mutations| {
        mutations.with_proposal_review_substitute_for_test(local_review_binding(), review)
    }
}

/// Run a command the walk needs to reach a state, through the public client.
async fn command(
    client: &registry_breg_client::BaseRegistryClient,
    proposal: &registry_breg_client::BRegProposal,
    operation: &str,
    body: Value,
    label: &str,
) -> registry_breg_client::BRegProposal {
    let prepared = client
        .prepare_proposal(
            proposal,
            operation,
            body,
            &key(&format!("{label}-{operation}")),
        )
        .unwrap();
    client.execute_proposal(&prepared).await.unwrap().value
}

async fn set(fixture: &client_http::ClientFixture, sql: &str, id: uuid::Uuid) {
    let changed = fixture.database.admin.execute(sql, &[&id]).await.unwrap();
    assert_eq!(changed, 1, "{sql}");
}

/// One Proposal in the state `setup` names. A reviewed submission also holds
/// one open question.
async fn reach(
    fixture: &client_http::ClientFixture,
    authority: &WalkReview,
    setup: Setup,
    label: &str,
) -> uuid::Uuid {
    let client = &fixture.http.client;
    let action = match setup {
        Setup::Unreviewed => "change-freely",
        Setup::AutomaticStopped(..) => "change-automatically",
        _ => "correct-name",
    };
    let draft = start_action(fixture, action, "After", &format!("{label}-start")).await;
    let id = uuid::Uuid::parse_str(draft.id()).unwrap();
    if setup == Setup::Draft {
        return id;
    }
    if setup == Setup::BlockedDraft {
        set(fixture, "UPDATE registry_internal.registry_proposal_state SET blocked_reason='package-changed',action_revision='sha256:'||repeat('c',64) WHERE proposal_id=$1", id).await;
        return id;
    }
    let submitted = command(client, &draft, "submit", json!({}), label).await;
    if setup == Setup::Unreviewed {
        return id;
    }
    let policy =
        source()["actions"]["correct-name"]["execution"]["proposal"]["review"]["policy"].clone();
    let accepted = accept_review(fixture, id, policy).await;
    let review = local_review(&accepted);
    if matches!(
        setup,
        Setup::Decided("approved")
            | Setup::Refused(_)
            | Setup::AutomaticStopped(..)
            | Setup::Applied
    ) {
        authority
            .approved
            .lock()
            .unwrap()
            .insert(accepted.request_id);
    }
    match setup {
        Setup::Draft | Setup::BlockedDraft | Setup::Unreviewed => unreachable!(),
        Setup::Pending | Setup::Activated(_) => {}
        Setup::Retrying => set(fixture, "UPDATE registry_internal.registry_proposal_review_submissions SET last_error_code='token-unavailable' WHERE proposal_id=$1", id).await,
        Setup::Failed => set(fixture, "UPDATE registry_internal.registry_proposal_review_submissions SET state='failed' WHERE proposal_id=$1", id).await,
        Setup::Decided(
            outcome @ ("approved" | "rejected" | "changes-requested" | "cancelled" | "superseded"),
        ) => {
            record_review_decision(fixture, &review, &accepted, outcome).await;
        }
        Setup::Decided(outcome) => {
            record_review_decision(fixture, &review, &accepted, "changes-requested").await;
            set(fixture, &format!("UPDATE registry_internal.registry_proposal_review_results SET status='{outcome}' WHERE proposal_id=$1"), id).await;
        }
        Setup::Expired => {
            record_review_decision(fixture, &review, &accepted, "approved").await;
            set(fixture, "UPDATE registry_internal.registry_proposal_review_results SET available_until=completed_at+interval '1 second' WHERE proposal_id=$1", id).await;
        }
        Setup::Refused(reason) => {
            record_review_decision(fixture, &review, &accepted, "approved").await;
            set(fixture, &format!("UPDATE registry_internal.registry_proposal_state SET blocked_reason='{reason}' WHERE proposal_id=$1"), id).await;
        }
        Setup::AutomaticStopped(error, stored) => {
            record_review_decision(fixture, &review, &accepted, "approved").await;
            set(fixture, &format!("UPDATE registry_internal.registry_proposal_application_jobs SET state='blocked',attempt_count=1,last_error_code='{error}' WHERE proposal_id=$1"), id).await;
            if let Some(reason) = stored {
                set(fixture, &format!("UPDATE registry_internal.registry_proposal_state SET blocked_reason='{reason}' WHERE proposal_id=$1"), id).await;
            }
        }
        Setup::Applied => {
            record_review_decision(fixture, &review, &accepted, "approved").await;
            let approved = client.read_proposal(&submitted).await.unwrap().value;
            let body = json!({"submissionVersion":approved.submission_version(),
                "effectDigest":approved.effect_digest().unwrap()});
            command(client, &approved, "apply", body, label).await;
        }
        Setup::Cancelled => {
            let current = client.read_proposal(&submitted).await.unwrap().value;
            command(client, &current, "cancel", json!({}), label).await;
        }
    }
    let asked = chrono::Utc::now();
    fixture
        .database
        .admin
        .execute(
            "INSERT INTO registry_internal.registry_proposal_review_asks
                (authority,review_request_id,ask_id,action_id,proposal_id,submission_version,
                 text,wants,asked_at,asked_at_wire,state)
             VALUES ('local-review',$1,$2,$6,$3,1,
                 'Synthetic question','[{\"kind\":\"answer\"}]',$4,$5,'open')",
            &[
                &accepted.request_id,
                &uuid::Uuid::new_v4(),
                &id,
                &asked,
                &asked.to_rfc3339(),
                &action,
            ],
        )
        .await
        .unwrap();
    id
}

async fn read(base_url: &str, id: uuid::Uuid) -> (String, Value) {
    let response = registry_platform_httputil::reqwest_client()
        .get(format!("{base_url}/v1/proposals/{id}?accessProfile=clerk"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let etag = response.headers()["etag"].to_str().unwrap().to_owned();
    (etag, response.json().await.unwrap())
}

fn link<'a>(document: &'a Value, command: &str) -> &'a Value {
    match command {
        "answer" => &document["asks"][0]["links"]["answer"],
        "form" => &document["additionalForms"]["household-details"]["links"]["add"],
        "message" => &document["messages"]["links"]["message"],
        "file" => &document["additions"]["other"]["links"]["add"],
        lifecycle => &document["links"][lifecycle],
    }
}

/// The exact request for a command, from its link when one is served.
fn request(
    base_url: &str,
    id: uuid::Uuid,
    etag: &str,
    document: &Value,
    command: &str,
) -> reqwest::RequestBuilder {
    let link = link(document, command);
    let path = link["path"].as_str().map_or_else(
        || match command {
            "answer" => format!("/v1/proposals/{id}/asks/{}/answer", uuid::Uuid::new_v4()),
            "form" => format!("/v1/proposals/{id}/additional-forms/household-details"),
            "file" => format!("/v1/proposals/{id}/additions/other"),
            other => panic!("every Proposal serves a {other} link: {document}"),
        },
        str::to_owned,
    );
    let request = registry_platform_httputil::reqwest_client()
        .post(format!("{base_url}{path}?accessProfile=clerk"))
        .header("if-match", link["ifMatch"].as_str().unwrap_or(etag))
        .header("idempotency-key", format!("walk-{id}-{command}"));
    let body = match command {
        "file" => {
            return request
                .header("content-type", "text/plain")
                .body("synthetic")
        }
        "edit" | "rebase" => json!({"input":document["input"]}),
        // A draft has no digest yet; any well-formed one reaches the gate.
        "apply" => json!({"submissionVersion":document["submissionVersion"],
            "effectDigest":document["effectDigest"].as_str().map_or_else(
                || format!("sha256:{}", "0".repeat(64)), str::to_owned)}),
        "answer" | "message" => json!({"text":"Synthetic answer"}),
        "form" => json!({"input":{"householdSize":2}}),
        _ => json!({}),
    };
    request.json(&body)
}

/// Compare one cell with the link the document serves and the answer the
/// command gives, and describe each difference.
async fn check_cell(
    base_url: &str,
    id: uuid::Uuid,
    (row, setup, status, cells): (&str, Setup, &str, &[Cell; 11]),
    column: usize,
    differences: &mut Vec<String>,
) {
    let command = COMMANDS[column];
    let expected = cells[column];
    let (etag, document) = read(base_url, id).await;
    let mut differ = |what: String| differences.push(format!("{row} x {command}: {what}"));
    if document["status"] != status {
        differ(format!("status {} instead of {status}", document["status"]));
    }
    if document["blockedReason"].as_str() != blocked_reason(setup) {
        differ(format!("blockedReason {}", document["blockedReason"]));
    }
    let availability = &link(&document, command)["availability"];
    let advertised = match availability["available"].as_bool() {
        None => "no link".to_owned(),
        Some(true) => "open".to_owned(),
        Some(false) => format!(
            "{}/{}",
            availability["reason"].as_str().unwrap(),
            availability["recovery"].as_str().unwrap()
        ),
    };
    let wanted = match expected {
        Open => "open".to_owned(),
        Shut(reason, recovery) => format!("{reason}/{recovery}"),
        Absent(..) => "no link".to_owned(),
    };
    if advertised != wanted {
        differ(format!("the link says {advertised} instead of {wanted}"));
    }
    // A refusal that names another command as the way on must find that
    // command open in the same document.
    if let Some(way @ ("revise" | "rebase" | "cancel" | "retry")) =
        availability["recovery"].as_str()
    {
        if link(&document, way)["availability"]["available"] != true {
            differ(format!("the link names {way}, which is refused too"));
        }
    }
    let response = request(base_url, id, &etag, &document, command)
        .send()
        .await
        .unwrap();
    let answer = response.status();
    let body: Value = response.json().await.unwrap();
    let wanted = match expected {
        Open if answer.is_success() => return,
        Open => (200, ""),
        Shut(..) if status == "rejected" => (409, "proposal.rejected"),
        Shut(..) => (412, "precondition.failed"),
        Absent(status, code) => (status, code),
    };
    if (answer.as_u16(), body["code"].as_str().unwrap_or_default()) != wanted {
        differ(format!("the command answers {answer} {body}"));
    }
    // The next refusal must come from the state, not from a stale ETag.
    if expected != Open && read(base_url, id).await.1["revision"] != document["revision"] {
        differ("the refused command changed the Proposal".to_owned());
    }
}

/// Reach a row's state once for every command that succeeds, which changes
/// the Proposal, and once for all the refusals.
async fn prepare(
    fixture: &client_http::ClientFixture,
    authority: &WalkReview,
    row: usize,
) -> Vec<uuid::Uuid> {
    let (_, setup, _, cells) = TABLE[row];
    let shared = reach(fixture, authority, setup, &format!("walk-{row}")).await;
    let mut proposals = Vec::new();
    for (column, cell) in cells.iter().enumerate() {
        proposals.push(if *cell == Open {
            reach(fixture, authority, setup, &format!("walk-{row}-{column}")).await
        } else {
            shared
        });
    }
    proposals
}

async fn walk(base_url: &str, row: usize, proposals: &[uuid::Uuid]) -> Vec<String> {
    let (name, setup, status, cells) = &TABLE[row];
    let mut differences = Vec::new();
    let base_url = base_url.trim_end_matches('/');
    for (column, id) in proposals.iter().enumerate() {
        check_cell(
            base_url,
            *id,
            (name, *setup, status, cells),
            column,
            &mut differences,
        )
        .await;
    }
    differences
}

fn assert_no_difference(differences: &[Vec<String>]) {
    let differences = differences.concat();
    assert!(
        differences.is_empty(),
        "{} differences from the table:\n{}",
        differences.len(),
        differences.join("\n")
    );
}

/// Every `LANES`th row one package reaches, from `lane` on.
async fn walk_lane(
    fixture: &client_http::ClientFixture,
    authority: &WalkReview,
    lane: usize,
) -> Vec<String> {
    let mut differences = Vec::new();
    for (row, (_, setup, ..)) in TABLE.iter().enumerate().skip(lane).step_by(LANES) {
        if !matches!(setup, Setup::Activated(_)) {
            let proposals = prepare(fixture, authority, row).await;
            differences.extend(walk(&fixture.http.base_url, row, &proposals).await);
        }
    }
    differences
}
const LANES: usize = 4;

/// Links and commands agree with the table in every state one package
/// reaches.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_command_answers_what_its_link_says_in_every_state() {
    let review = std::sync::Arc::new(WalkReview::default());
    let fixture = client_http::ClientFixture::start_with_mutations(
        compile(source()),
        claims("author", "zone-a"),
        reviewed(&review),
    )
    .await;
    let (a, b, c, d) = tokio::join!(
        walk_lane(&fixture, &review, 0),
        walk_lane(&fixture, &review, 1),
        walk_lane(&fixture, &review, 2),
        walk_lane(&fixture, &review, 3),
    );
    fixture.finish().await;
    assert_no_difference(&[a, b, c, d]);
}

/// The same for a submission an activation carries, and for one it blocks.
#[cfg(feature = "tooling")]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_command_answers_what_its_link_says_after_an_activation() {
    let (carried, blocked) = tokio::join!(walk_activation("continue"), walk_activation("resubmit"));
    assert_no_difference(&[carried, blocked]);
}

#[cfg(feature = "tooling")]
async fn walk_activation(mode: &'static str) -> Vec<String> {
    let row = TABLE
        .iter()
        .position(|(_, setup, ..)| *setup == Setup::Activated(mode))
        .unwrap();
    let review = std::sync::Arc::new(WalkReview::default());
    let source = source();
    let (fixture, published) = proposal_activation::start_over_published_package(
        &source,
        claims("author", "zone-a"),
        reviewed(&review),
        None,
    )
    .await;
    let proposals = prepare(&fixture, &review, row).await;
    let mut next = source;
    next["actions"]["correct-name"]["commitGuards"]["targets"]
        .as_array_mut()
        .unwrap()
        .push(json!({"input":"target","when":{"field":"jurisdiction","equals":"zone-a"}}));
    let next = proposal_activation::stating(&next, "correct-name", mode);
    let (package, identity) = proposal_activation::activate_successor_over_verified_predecessor(
        &fixture,
        &fixture.registry,
        &fixture.identity,
        &published.predecessor(),
        &next,
    )
    .await;
    let current = configured_client(
        &fixture,
        package.registry().clone(),
        identity,
        0x61,
        claims("author", "zone-a"),
        reviewed(&review),
    )
    .await;
    let differences = walk(&current.base_url, row, &proposals).await;
    drop(current);
    fixture.finish().await;
    differences
}
