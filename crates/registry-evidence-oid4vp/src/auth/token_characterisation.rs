//! The two relying-party bearer roles use the same corpus and their own issuer
//! configuration. The Evidence service role always requires a listed client.

#[path = "../../tests/common/mod.rs"]
mod common;

use std::{cell::RefCell, sync::Arc};

use crate::{
    auth::{AuthError, TokenAuthenticator},
    service::{build_app, VerifierService},
    session::Principal,
};
use axum_test::TestServer;
use registry_platform_config::Posture;
use registry_platform_oidc::ActorKind;
use registry_platform_testing::{
    assert_token_refusal_parts, Against, ClaimValue, Configuration, FixtureCase, Observation,
    Outcome, Stage, TokenCorpus, TokenSigner,
};
use serde_json::{json, Value};

const ISSUER: &str = "https://issuer.example.test";
const CLIENT: &str = "journey-app";

fn token_role(case: &FixtureCase, evidence: bool) -> Value {
    let client =
        ["azp", "client_id"]
            .into_iter()
            .find_map(|claim| match case.fixture.claims.get(claim) {
                Some(ClaimValue::Literal(Value::String(value))) => Some(value.as_str()),
                _ => None,
            });
    let recipe = case.configuration == Configuration::Recipe;
    let header = case.fixture.header.as_ref();
    let jwt_type = if case.configuration == Configuration::JwtAccepted
        || (recipe && header.and_then(|header| header.typ.as_deref()) == Some("JWT"))
    {
        "JWT"
    } else {
        "at+jwt"
    };
    let alg = match header.map(|header| header.alg.as_str()) {
        Some("RS256") => "RS256",
        _ => "ES256",
    };
    let scope_claim = if recipe && case.fixture.claims.contains_key("scp") {
        "scp"
    } else {
        "scope"
    };
    let mut issuer = json!({
        "issuer": case.issuer,
        "audience": case.audience,
        "jwksSource": {"type": "static", "documentRef": "secret:file/applicant-jwks.json"},
        "algorithms": [alg],
        "maximumTokenLifetimeSeconds": 3600,
        "accessTokenType": jwt_type,
        "scopeClaim": scope_claim,
        "allowedClients": if recipe && !evidence && client.is_none() {
            json!("unrestricted")
        } else {
            json!([client.unwrap_or(CLIENT)])
        },
    });
    if let Some(kind) = case.declared_kind {
        if let Some(client) = client {
            issuer["clientActorKinds"] = json!({ (client): kind });
        } else {
            issuer["actorKind"] = json!(kind);
        }
    }
    json!({
        "issuers": {"primary": issuer},
        "requiredScope": case.fixture.read_scope(scope_claim).unwrap_or_else(|| common::SESSION_SCOPE.to_owned()),
    })
}

fn stage(error: &AuthError) -> Stage {
    match error.failed_check().as_str() {
        "credential-malformed" | "credential-missing" => Stage::Header,
        "token-algorithm" => Stage::Algorithm,
        "token-type" => Stage::TokenType,
        "token-key" => Stage::Key,
        "token-signature" => Stage::Signature,
        "token-issuer" => Stage::Issuer,
        "token-audience" => Stage::Audience,
        "token-time" => Stage::Time,
        "token-client" | "token-assertion-issuer" => Stage::Client,
        "scope" => Stage::Scope,
        "actor-kind" => Stage::ActorKind,
        "key-source-unavailable" => Stage::Unavailable,
        "delegation" | "sender-constraint" | "task-grant-claims" | "token-claims" => Stage::Claims,
        check => panic!("no corpus stage for {check}"),
    }
}

#[derive(PartialEq)]
struct EvidenceRoleAdmission {
    fixture: String,
    configuration: Configuration,
    declared_kind: Option<ActorKind>,
    against: Against,
    principal: Principal,
    actor_kind: Option<ActorKind>,
}

#[derive(Default)]
struct EvidenceRoleReport {
    admitted: Vec<EvidenceRoleAdmission>,
    refused: usize,
}

async fn observe(
    harness: &common::Harness,
    runtime: &str,
    case: FixtureCase,
    posture: Posture,
    evidence_report: &RefCell<EvidenceRoleReport>,
) -> Observation {
    let (before, roles) = runtime
        .split_once("applicantTokens:\n")
        .expect("applicant role");
    let (_, after) = roles
        .split_once("clientIdentifiers:\n")
        .expect("client identifiers");
    let applicant = token_role(&case, false);
    let evidence = token_role(&case, true);
    std::fs::write(
        &harness.config_path,
        format!(
            "{before}applicantTokens: {applicant}\nevidenceCredentials: {evidence}\nclientIdentifiers:\n{after}"
        ),
    )
    .expect("write runtime file");
    let config = harness.config_with_posture(posture);
    let resolver = config
        .secret_providers
        .resolver(config.development_witness())
        .expect("secrets");
    let applicant_auth = TokenAuthenticator::build(
        &config.applicant_tokens,
        &resolver,
        config.posture.posture(),
    )
    .await
    .expect("applicant authenticator");
    let service = Arc::new(
        VerifierService::load_with_clock(config, harness.clock())
            .await
            .expect("verifier startup"),
    );
    let server = TestServer::new(build_app(Arc::clone(&service)));
    let bearer = common::bearer(case.token.expose());
    let admissions = [
        applicant_auth.authenticate(Some(&bearer)).await,
        service
            .evidence_credentials()
            .authenticate(Some(&bearer))
            .await,
    ];
    let answers = [
        server.post("/v1/sessions").add_header("authorization", bearer.clone())
            .json(&json!({"policy": "national-id"})).await,
        server.post("/v1/presentations/read").add_header("authorization", bearer)
            .json(&json!({"reference": "A".repeat(43), "principal": {"issuer": case.issuer, "subject": "synthetic-subject"}})).await,
    ];
    let golden: Value =
        serde_json::from_str(include_str!("../../tests/golden/refusals.json")).expect("golden");
    for (index, (admission, response)) in admissions.iter().zip(answers).enumerate() {
        match admission {
            Ok(_) => {
                // The reader is admitted and looks up a deliberately absent reference.
                assert_eq!(
                    response.status_code().as_u16(),
                    if index == 0 { 201 } else { 404 },
                    "{}",
                    case.fixture.id
                );
            }
            Err(error) => {
                use registry_platform_authcommon::{FailedCheck, RefusalClass};
                let check = error.failed_check();
                let key = match (index, error, check.class()) {
                    (0, AuthError::DevelopmentAssertion, _) => "create-development-assertion",
                    (0, _, RefusalClass::Credential) => "create-garbage-token",
                    (0, _, RefusalClass::Admission) => "create-actor-kind-refused",
                    (0, _, RefusalClass::Unavailable) => "create-key-source-unavailable",
                    (1, AuthError::DevelopmentAssertion, _) | (1, _, RefusalClass::Credential) => {
                        "read-garbage-token"
                    }
                    (1, _, _) if check == FailedCheck::TokenClient => "read-client-not-allowed",
                    (1, _, RefusalClass::Admission) => "read-wrong-scope",
                    _ => panic!("the static Evidence role key set is available"),
                };
                registry_platform_httpsec::response_trace_id(response.headers())
                    .expect("canonical OID4VP response traceparent");
                assert_token_refusal_parts(
                    response.status_code().as_u16(),
                    response.headers(),
                    response.json::<Value>(),
                    &golden[key],
                    posture,
                    check.as_str(),
                    &case.fixture.id,
                );
            }
        }
    }
    let outcome = |admission: &Result<_, _>| match admission {
        Ok(_) => Outcome::Admitted(None),
        Err(error) => Outcome::Refused(stage(error)),
    };
    let [applicant, evidence] = admissions.each_ref().map(outcome);
    // The Evidence service role cannot use the unrestricted applicant recipe.
    // Check the extra client gate when earlier verification checks have passed.
    if token_role(&case, false)["issuers"]["primary"]["allowedClients"] == "unrestricted"
        && matches!(
            applicant,
            Outcome::Admitted(_) | Outcome::Refused(Stage::Scope | Stage::ActorKind)
        )
    {
        assert_eq!(
            evidence,
            Outcome::Refused(Stage::Client),
            "{}",
            case.fixture.id
        );
    } else {
        assert_eq!(applicant, evidence, "{}", case.fixture.id);
    }
    match &admissions[1] {
        Ok(principal) => {
            let caller = service
                .evidence_credentials()
                .issuers
                .verify(case.token.expose())
                .await
                .expect("admitted Evidence service caller");
            evidence_report
                .borrow_mut()
                .admitted
                .push(EvidenceRoleAdmission {
                    fixture: case.fixture.id.clone(),
                    configuration: case.configuration,
                    declared_kind: case.declared_kind,
                    against: case.against,
                    principal: principal.clone(),
                    actor_kind: caller.kind.kind(),
                });
        }
        Err(_) => evidence_report.borrow_mut().refused += 1,
    }
    if matches!(applicant, Outcome::Admitted(_)) {
        let caller = applicant_auth
            .issuers
            .verify(case.token.expose())
            .await
            .expect("admitted applicant caller");
        return Observation::admitted(
            Some("applicantTokens"),
            caller.kind.kind().map(ActorKind::as_str),
            false,
        );
    }
    applicant.into()
}

#[tokio::test]
async fn both_bearer_roles_match_the_token_corpus() {
    let corpus = TokenCorpus::load().expect("token corpus");
    let signer = TokenSigner::new();
    let mut keys = signer.public_key_set();
    keys["keys"]
        .as_array_mut()
        .expect("key set")
        .retain(|key| key["kty"] != "OKP");
    let key_document = keys.to_string();
    let harness = common::Harness::new(&common::Options {
        inji: false,
        ..common::Options::default()
    })
    .await;
    common::write_secret(
        &harness
            .config_path
            .parent()
            .expect("runtime directory")
            .join("secrets"),
        "applicant-jwks.json",
        key_document.as_bytes(),
    );
    let runtime = std::fs::read_to_string(&harness.config_path).expect("runtime fixture");
    let mut reports = Vec::new();
    let mut evidence_admissions = Vec::new();
    for posture in [Posture::Production, Posture::Development] {
        let evidence_report = RefCell::new(EvidenceRoleReport::default());
        let report = corpus
            .run_product_in_posture(
                "evidence-oid4vp",
                &signer,
                ISSUER,
                common::AUDIENCE,
                posture,
                |case| observe(&harness, &runtime, case, posture, &evidence_report),
            )
            .await
            .expect("run OID4VP fixtures");
        report.print_counts(posture);
        let evidence_report = evidence_report.into_inner();
        let admitted = evidence_report.admitted.len();
        let refused = evidence_report.refused;
        let executed = admitted + refused;
        println!(
            "evidence-oid4vp evidenceCredentials {}: executed={executed} admitted={admitted} refused={refused} nonapplicable={} startup_refused=0",
            posture.as_str(),
            report.rows.len() - executed,
        );
        evidence_admissions.push(evidence_report.admitted);
        reports.push(report);
    }
    let [production, development] = reports.as_slice() else {
        unreachable!("both postures run");
    };
    production.assert_matches();
    development.assert_matches();
    production.assert_same_admissions(development);
    let [production, development] = evidence_admissions.as_slice() else {
        unreachable!("both postures run");
    };
    for admission in production {
        assert!(
            development.contains(admission),
            "{} / {:?} / {:?} / {:?} changed its Evidence role identity",
            admission.fixture,
            admission.configuration,
            admission.declared_kind,
            admission.against,
        );
    }
}
