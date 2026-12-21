// SPDX-License-Identifier: Apache-2.0
//! Review a facility and its initial assignment before issuing a facility code.

use super::*;
use registry_breg_client::{BRegProblemCode, BRegProposalStatus, BRegRecordOptions};

const ACTION: &str = "register-facility";
const APPLICANT: &str = "facility-applicant";
const REGISTRAR: &str = "facility-registrar";

fn registration_source() -> Value {
    let mut source = canonical_source();
    let code = &mut source["recordTypes"]["facility"]["fields"][0];
    assert_eq!(code["id"], "facility-code");
    code["generate"] =
        json!({"type":"sequence","prefix":"FAC-","minimumDigits":4,"scope":["jurisdiction"]});

    let action = &mut source["actions"][ACTION];
    let inputs = action["inputs"].as_array_mut().unwrap();
    assert_eq!(inputs.remove(0)["id"], "facility-code");
    action["plan"]["effects"][0]["set"]
        .as_object_mut()
        .unwrap()
        .remove("facility-code")
        .unwrap();
    let facility_fields = json!([
        "name",
        "address-line",
        "city",
        "postal-code",
        "jurisdiction",
        "status"
    ]);
    let assignment_fields = json!(["facility", "operator", "jurisdiction"]);
    action["execution"] = json!({"mode":"proposal","proposal":{
        "allocateIdentifiers":"apply",
        "application":{"mode":"manual"},
        "review":{"type":"required","authority":"casework","source":SOURCE,
            "policy":{"id":ApprovalPattern::SingleReviewer.id()}},
        "reviewContext":{"id":"registration-context","fields":{
            "facility":{"type":"changes","recordType":"facility","fields":facility_fields},
            "assignment":{"type":"changes","recordType":"facility-assignment","fields":assignment_fields}
        }},
        "retention":{"mode":"retain"}
    }});

    let profiles = &mut source["accessProfiles"];
    let targets = profiles[REGISTRAR]["permissions"]["actions"][0]["targets"].clone();
    profiles[APPLICANT] = json!({
        "principalClaim":"registry_principal","requiredScopes":["registry:facility:submit"],
        "requiredPurposes":["facility-administration"],
        "permissions":{
            "actions":[{"action":ACTION,"operations":["start"],"targets":targets}],
            "proposals":[{"action":ACTION,"operations":["get","submit","revise","get-review-status"],
                "party":"owner","targets":targets,
                "readableInputs":["name","address-line","city","postal-code","operator","jurisdiction"]}]
        }
    });
    let reviewer = &mut profiles["proposal-reviewer"]["permissions"];
    reviewer["records"] = json!([
        {"recordType":"facility","operations":["get"],"readableFields":facility_fields,
            "rowBoundaries":{"rowBoundarySet":"same-jurisdiction"}},
        {"recordType":"facility-assignment","operations":["get"],"readableFields":assignment_fields,
            "rowBoundaries":{"rowBoundarySet":"same-jurisdiction"}}
    ]);
    reviewer["proposals"].as_array_mut().unwrap().push(json!({
        "action":ACTION,"operations":["get-review-context"],"targets":targets,
        "readableContextFields":["facility","assignment"]
    }));
    let mut records = reviewer["records"].clone();
    records[0]["readableFields"]
        .as_array_mut()
        .unwrap()
        .push(json!("facility-code"));
    profiles[REGISTRAR]["permissions"] = json!({
        "proposals":[{"action":ACTION,"operations":["get","apply"],"targets":targets}],
        "records":records
    });
    profiles["casework-review-status"]["permissions"]["proposals"]
        .as_array_mut()
        .unwrap()
        .push(json!({
            "action":ACTION,"operations":["get-review-status"],"reviewAuthority":"casework"
        }));
    source
}

// Sequence increments survive rollback, so even a rolled-back reservation
// attempt is visible. The successful Apply also checks the probe itself.
async fn observe_reservations(journey: &CurrentSourceJourney) {
    journey
        .fixture
        .database
        .admin
        .batch_execute(
            "CREATE SEQUENCE registry_internal.registration_attempts;
             CREATE FUNCTION registry_internal.observe_registration()
             RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
             SET search_path=pg_catalog AS $body$
             BEGIN
               PERFORM nextval('registry_internal.registration_attempts');
               RETURN NEW;
             END $body$;
             REVOKE ALL ON FUNCTION registry_internal.observe_registration() FROM PUBLIC;
             CREATE TRIGGER observe_registration
             BEFORE INSERT ON registry_internal.registry_generated_identifier_reservations
             FOR EACH ROW EXECUTE FUNCTION registry_internal.observe_registration()",
        )
        .await
        .unwrap();
}

async fn assert_reservations(journey: &CurrentSourceJourney, expected: i64) {
    let row = journey
        .fixture
        .database
        .admin
        .query_one(
            "SELECT CASE WHEN is_called THEN last_value ELSE 0 END,
                    (SELECT count(*) FROM registry_internal.registry_generated_identifier_reservations)
             FROM registry_internal.registration_attempts",
            &[],
        )
        .await
        .unwrap();
    assert_eq!(row.get::<_, i64>(0), expected, "attempted reservations");
    assert_eq!(row.get::<_, i64>(1), expected, "committed reservations");
}

async fn review(
    journey: &CurrentSourceJourney,
    applicant: &BaseRegistryClient,
    submitted: &BRegProposal,
    expected_terms: &Value,
    decision: Value,
    expected_status: BRegProposalStatus,
) -> (BRegProposal, [String; 2]) {
    let pump = || {
        registry_breg::review_store::run_review_authority_once_for_test(
            &journey.fixture.pool,
            &journey.authorities,
            &journey.fixture.mutations,
        )
    };
    let reviewer = journey.human("reviewer-one", "casework:staff");
    let url = &journey.casework_url;
    let mut tasks = Vec::new();
    for _ in 0..8 {
        pump().await.unwrap();
        tasks = pattern_tasks(url, &reviewer, "staff", "reviews").await;
        if !tasks.is_empty() {
            break;
        }
    }
    assert_eq!(tasks.len(), 1);
    let task = &tasks[0];
    let id = task["taskId"].as_str().unwrap();
    let context: Value = registry_platform_httputil::reqwest_client()
        .get(url.join(&format!("v1/review-tasks/{id}/context")).unwrap())
        .bearer_auth(&reviewer.0)
        .query(&[("accessProfile", "staff")])
        .header(
            "registry-source-authorization",
            format!("Bearer {}", reviewer.1),
        )
        .header("registry-source-profile", "proposal-reviewer")
        .send()
        .await
        .unwrap()
        .error_for_status()
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(context["subject"]["id"], submitted.id());
    assert_eq!(
        context["subject"]["version"],
        submitted.submission_version().to_string()
    );
    assert_eq!(
        context["subject"]["digest"],
        submitted.effect_digest().unwrap()
    );
    let display = &context["context"]["projection"]["display"];
    let [facility, assignment] = ["facility", "assignment"].map(|field| {
        Uuid::parse_str(display[field][0]["recordId"].as_str().unwrap())
            .unwrap()
            .to_string()
    });
    assert_eq!(
        display,
        &json!({
            "facility":[{"recordId":facility,"operation":"create","before":null,"after":{
                "name":expected_terms["name"],"address-line":expected_terms["addressLine"],
                "city":expected_terms["city"],"postal-code":expected_terms["postalCode"],
                "jurisdiction":expected_terms["jurisdiction"],"status":"active"
            }}],
            "assignment":[{"recordId":assignment,"operation":"create","before":null,"after":{
                "facility":facility,"operator":expected_terms["operatorId"],
                "jurisdiction":expected_terms["jurisdiction"]
            }}]
        })
    );
    assert_reservations(journey, 0).await;
    pattern_decide(url, &reviewer, "staff", task, id, decision).await;
    for _ in 0..8 {
        pump().await.unwrap();
        let current = applicant.read_proposal(submitted).await.unwrap().value;
        if current.status() == Some(expected_status) {
            assert_eq!(current.effect_digest(), submitted.effect_digest());
            assert_reservations(journey, 0).await;
            return (current, [facility, assignment]);
        }
    }
    panic!("BReg did not record {expected_status:?} for the reviewed submission");
}

fn binding(submission: &BRegProposal) -> Value {
    json!({"submissionVersion":submission.submission_version(),
        "effectDigest":submission.effect_digest().unwrap()})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn native_proposal_allocates_identifiers_only_after_casework_approval() {
    let journey = start_current_source(
        registration_source(),
        ACTION,
        ApprovalPattern::SingleReviewer,
    )
    .await;
    let operator = seed_operator(&journey.fixture, 24).await;
    observe_reservations(&journey).await;
    let client = |subject: &str, application: &str, scope: &str| {
        let token = minted(
            &journey.idp,
            json!(BREG_AUDIENCE),
            subject,
            application,
            scope,
            "human",
            Some("facility-administration"),
        );
        let client = BaseRegistryClient::new(BaseRegistryClientConfig::new_without_peer_policy(
            journey.breg_url.clone(),
        ))
        .unwrap()
        .with_bearer_token(BearerToken::new(token.clone()).unwrap());
        (client, token)
    };
    let (applicant, applicant_token) =
        client("applicant-one", "author-client", "registry:facility:submit");
    let (registrar, registrar_token) = client(
        "registrar-one",
        "registrar-client",
        "registry:facility:register",
    );
    let action = applicant
        .registry_contract(Some(APPLICANT))
        .await
        .unwrap()
        .value
        .select_action(ACTION, APPLICANT)
        .unwrap();
    let mut terms = json!({"name":"Civic clinic","addressLine":"1 Main Road","city":"Bangkok",
        "postalCode":"10200","operatorId":operator,"jurisdiction":"zone-a"});
    let input = BRegActionInvocationRequest::new(&action, map(terms.clone()), None).unwrap();
    let submit = |draft: &BRegProposal, attempt: &str| {
        applicant
            .prepare_proposal(draft, "submit", json!({}), &key(attempt))
            .unwrap()
    };
    let draft = applicant
        .start_proposal(&action, &input, &key("refused-start"))
        .await
        .unwrap()
        .value;
    let refused = applicant
        .execute_proposal(&submit(&draft, "refused-submit"))
        .await
        .unwrap()
        .value;
    review(
        &journey,
        &applicant,
        &refused,
        &terms,
        json!({"type":"reject","outcome":"rejected","reason":"Registration refused"}),
        BRegProposalStatus::Rejected,
    )
    .await;

    let draft = applicant
        .start_proposal(&action, &input, &key("registration-start"))
        .await
        .unwrap()
        .value;
    let first = applicant
        .execute_proposal(&submit(&draft, "registration-submit"))
        .await
        .unwrap()
        .value;
    let (returned, _) = review(
        &journey,
        &applicant,
        &first,
        &terms,
        json!({"type":"changes-requested","outcome":"changes-requested",
            "reason":"Correct the street number"}),
        BRegProposalStatus::AwaitingParty,
    )
    .await;
    terms["addressLine"] = json!("3 Main Road");
    let revise = applicant
        .prepare_proposal(
            &returned,
            "revise",
            json!({"input":terms}),
            &key("correct-address"),
        )
        .unwrap();
    let revised = applicant.execute_proposal(&revise).await.unwrap().value;
    let corrected = applicant
        .execute_proposal(&submit(&revised, "registration-resubmit"))
        .await
        .unwrap()
        .value;
    assert_eq!(corrected.id(), first.id());
    assert_eq!(corrected.submission_version(), 2);
    assert_ne!(corrected.effect_digest(), first.effect_digest());
    let (_, [reviewed_facility, reviewed_assignment]) = review(
        &journey,
        &applicant,
        &corrected,
        &terms,
        json!({"type":"approve","outcome":"approved"}),
        BRegProposalStatus::Approved,
    )
    .await;

    let get = registrar
        .registry_contract(Some(REGISTRAR))
        .await
        .unwrap()
        .value
        .select_proposal_get(REGISTRAR)
        .unwrap();
    let approved = registrar
        .get_proposal(&get, corrected.id())
        .await
        .unwrap()
        .value;
    assert_eq!(approved.effect_digest(), corrected.effect_digest());
    let link = serde_json::to_value(approved.link("apply").unwrap()).unwrap();
    for (token, submission, attempt, status, code) in [
        (
            &applicant_token,
            &approved,
            "applicant-apply",
            StatusCode::FORBIDDEN,
            "profile.not-authorized",
        ),
        (
            &registrar_token,
            &first,
            "stale-apply",
            StatusCode::PRECONDITION_FAILED,
            "precondition.failed",
        ),
    ] {
        let response = registry_platform_httputil::reqwest_client()
            .post(
                journey
                    .breg_url
                    .join(link["path"].as_str().unwrap())
                    .unwrap(),
            )
            .query(&[("accessProfile", REGISTRAR)])
            .bearer_auth(token)
            .header("if-match", link["ifMatch"].as_str().unwrap())
            .header("idempotency-key", attempt)
            .json(&binding(submission))
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), status);
        assert_eq!(response.json::<Value>().await.unwrap()["code"], code);
        assert_reservations(&journey, 0).await;
    }
    let apply = |attempt: &str| {
        registrar
            .prepare_proposal(&approved, "apply", binding(&approved), &key(attempt))
            .unwrap()
    };
    let expire = &journey.live_approval.expire_next_approval;
    expire.store(true, Ordering::SeqCst);
    let expired = registrar
        .execute_proposal(&apply("expired-approval"))
        .await
        .unwrap_err();
    assert_eq!(
        expired.problem_code(),
        Some(BRegProblemCode::PreconditionFailed)
    );
    assert!(!expire.load(Ordering::SeqCst));
    assert_reservations(&journey, 0).await;

    let applied = registrar
        .execute_proposal(&apply("registrar-apply"))
        .await
        .unwrap()
        .value;
    assert_eq!(applied.state(), BRegProposalState::Applied);
    assert_reservations(&journey, 1).await;
    let receipt = applied.application().unwrap();
    assert_eq!(receipt.effect_digest, corrected.effect_digest().unwrap());
    assert_eq!(receipt.result_links.len(), 2);
    let record_id = |kind: &str| {
        receipt
            .result_links
            .iter()
            .find(|link| link.record_type == kind)
            .unwrap()
            .record_id
            .as_str()
    };
    assert_eq!(record_id("facility"), reviewed_facility);
    assert_eq!(record_id("facility-assignment"), reviewed_assignment);
    let options = BRegRecordOptions::default()
        .access_profile(REGISTRAR)
        .unwrap();
    let facility = registrar
        .get_record("facilities", record_id("facility"), &options)
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(facility.domain_data["facilityCode"], "FAC-0001");
    assert_eq!(facility.domain_data["addressLine"], terms["addressLine"]);
    let assignment = registrar
        .get_record(
            "facility-assignments",
            record_id("facility-assignment"),
            &options,
        )
        .await
        .unwrap()
        .value
        .data;
    assert_eq!(assignment.domain_data["facility"], facility.record_id);
    assert_eq!(assignment.domain_data["operator"], operator);
    journey.finish().await;
}
