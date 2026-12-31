// SPDX-License-Identifier: Apache-2.0
//! A portal starts a flow for a signed-in person. The context is signed here
//! with the claims that Session writes for a function that runs as a service.
//! Each test owns a disposable loopback ledger.
use super::*;
use crate::http::{Api, CallContext, Machine};
use axum::http::StatusCode;
use jsonwebtoken::Algorithm;
use registry_platform_crypto::PrivateJwk;
use registry_platform_oidc::{
    call_context::{access_token_hash, CallContextVerifier, TXN_TOKEN_HEADER},
    parse_static_jwks, JwksFetcher, JwksFetcherConfig, TokenVerifier, TokenVerifierConfig,
};
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
};
use std::collections::HashMap;
use uuid::Uuid;

const ISSUER: &str = "https://issuer.example/services";
pub(super) const PEOPLE: &str = "https://issuer.example/people";
pub(super) const SESSION: &str = "https://permits.example";
pub(super) const AUDIENCE: &str = "urn:example:flow";

/// The installed plan, with a step that needs the person who applied.
struct Needing(Arc<dyn Plan>);
impl Plan for Needing {
    fn package(&self) -> &Package {
        self.0.package()
    }
    fn interpreter_version(&self) -> &'static str {
        self.0.interpreter_version()
    }
    fn execution(&self) -> Option<&registry_flow_core::Plan> {
        self.0.execution()
    }
    fn needs_person(&self, _: &str) -> bool {
        true
    }
    fn uses_legacy_document_start(&self) -> bool {
        self.0.uses_legacy_document_start()
    }
    fn authorize(&self, t: &str, r: &str) -> Result<()> {
        self.0.authorize(t, r)
    }
    fn page(&self, t: &str) -> Option<&registry_flow_core::Page> {
        self.0.page(t)
    }
    fn validate_input(&self, t: &str, i: &Value) -> Result<()> {
        self.0.validate_input(t, i)
    }
    fn validate_admission(&self, t: &str, r: &str, i: &Value) -> Result<()> {
        self.0.validate_admission(t, r, i)
    }
    fn advance(&self, t: &str, i: &Value, replies: &BTreeMap<String, Value>) -> Result<Advance> {
        self.0.advance(t, i, replies)
    }
}

pub(super) struct Portal {
    pub(super) flow: Flow,
    pub(super) root: String,
    services: PrivateJwk,
    session: PrivateJwk,
    pub(super) http: reqwest::Client,
    server: tokio::task::JoinHandle<()>,
    _dir: tempfile::TempDir,
}

impl Portal {
    async fn open(needs_person: bool) -> Self {
        Self::with(needs_person, recovery::project(false)).await
    }

    /// The same flow, started by these callers.
    pub(super) async fn page(callers: &str) -> Self {
        Self::page_for(callers, false).await
    }

    pub(super) async fn page_for(callers: &str, needs_person: bool) -> Self {
        let mut files = recovery::project(false);
        let text = String::from_utf8(files.remove("flow.yaml").unwrap()).unwrap();
        let machine = "{machine: {roles: [intake]}}";
        assert!(text.contains(machine));
        files.insert(
            "flow.yaml".into(),
            text.replace(machine, callers).into_bytes(),
        );
        Self::with(needs_person, files).await
    }

    async fn with(needs_person: bool, files: registry_flow_core::Index<Vec<u8>>) -> Self {
        let (mut flow, _, dir) =
            customer_fixture(Arc::new(Controlled::default()), false, files).await;
        if needs_person {
            let plan: Arc<dyn Plan> = Arc::new(Needing(flow.plans[&flow.active].clone()));
            flow.plans = Arc::new(HashMap::from([(flow.active, plan)]));
        }
        let services = access_token_test_key(Algorithm::ES256);
        let session = access_token_test_key(Algorithm::ES256);
        let jwks = |key| serde_json::to_vec(&jwks_from_private_jwk(key)).unwrap();
        let machine = |may_name_person| Machine {
            role: "intake".into(),
            scopes: BTreeMap::from([
                ("start".into(), Permission::Start),
                ("own".into(), Permission::ReadOwn),
                ("all".into(), Permission::ReadAll),
            ]),
            may_name_person,
            page_calls: false,
        };
        let page = Machine {
            role: crate::http::PAGE_ROLE.into(),
            scopes: BTreeMap::from([
                ("start".into(), Permission::Start),
                ("own".into(), Permission::ReadOwn),
                ("result".into(), Permission::ReadResult),
            ]),
            may_name_person: false,
            page_calls: true,
        };
        let api = Arc::new(Api {
            flow: flow.clone(),
            verifier: TokenVerifier::new(
                TokenVerifierConfig::access_token_profile(
                    ISSUER,
                    vec![AUDIENCE.into()],
                    vec![Algorithm::ES256],
                    vec!["at+jwt".into()],
                )
                .with_allowed_clients(vec![
                    "portal".into(),
                    "office".into(),
                    "session".into(),
                ]),
                Arc::new(JwksFetcher::new_static(
                    parse_static_jwks(&jwks(&services)).unwrap(),
                    JwksFetcherConfig::defaults(),
                )),
            ),
            declared: registry_platform_oidc::DeclaredKinds::None,
            call_context: Some(CallContext {
                verifier: CallContextVerifier::from_jwks_bytes(SESSION, &jwks(&session))
                    .unwrap()
                    .accept_direct_page_with_roles(),
                audience: AUDIENCE.into(),
            }),
            machines: BTreeMap::from([
                ("portal".into(), machine(true)),
                ("office".into(), machine(false)),
                ("session".into(), page),
            ]),
            hooks: BTreeMap::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let server =
            tokio::spawn(async move { axum::serve(listener, api.router()).await.unwrap() });
        Self {
            flow,
            root,
            services,
            session,
            http: registry_platform_httputil::reqwest_client_builder()
                .no_proxy()
                .build()
                .unwrap(),
            server,
            _dir: dir,
        }
    }

    /// The service's own token, as Session obtains it for one call.
    pub(super) fn bearer(&self, client: &str) -> String {
        let now = Utc::now().timestamp();
        sign_compact_jwt_with_key(
            &self.services,
            "at+jwt",
            self.services.kid.as_deref().unwrap(),
            json!({"iss":ISSUER,"aud":AUDIENCE,"client_id":client,"sub":client,"scope":"start all own result",
                "iat":now,"exp":now+120,"registry_actor_kind":"service","jti":Uuid::new_v4()}),
        )
    }

    pub(super) fn sign(&self, claims: &Value) -> String {
        sign_compact_jwt_with_key(
            &self.session,
            "txntoken+jwt",
            self.session.kid.as_deref().unwrap(),
            claims.clone(),
        )
    }

    async fn start(&self, key: &str, bearer: &str, contexts: &[&str]) -> (StatusCode, Value) {
        let mut request = self
            .http
            .post(format!("{}/v1/flows/accept/runs", self.root))
            .bearer_auth(bearer)
            .header("Idempotency-Key", key)
            .json(&json!({"finding":"clear"}));
        for context in contexts {
            request = request.header(TXN_TOKEN_HEADER, *context);
        }
        let response = request.send().await.unwrap();
        let status = response.status();
        (status, response.json().await.unwrap())
    }

    async fn refused(&self, key: &str, bearer: &str, contexts: &[&str], code: &str) {
        let before = self.runs().await;
        let (status, mut problem) = self.start(key, bearer, contexts).await;
        assert!(status.is_client_error(), "{key} {status}");
        // The public code and its URI can contain "person-". Check both in full
        // before looking for a subject or issuer anywhere else in the answer.
        let problem_type = format!("https://id.registrystack.org/problems/flow/{code}");
        assert!(problem["code"] == code, "{key} wrong refusal code");
        assert!(problem["type"] == problem_type, "{key} wrong refusal type");
        let fields = problem.as_object_mut().unwrap();
        fields.remove("code");
        fields.remove("type");
        let rest = problem.to_string();
        assert!(
            !rest.contains("person-") && !rest.contains(PEOPLE),
            "{key} disclosed the person"
        );
        assert_eq!(self.runs().await, before, "{key} left a run");
    }

    pub(super) async fn runs(&self) -> i64 {
        let db = self.flow.db.protected_session().await.unwrap();
        db.query_one("SELECT count(*) FROM flow_runs", &[])
            .await
            .unwrap()
            .get(0)
    }

    pub(super) async fn admitted(&self, admission: &Value) -> Value {
        let run: Uuid = serde_json::from_value(admission["run"].clone()).unwrap();
        let db = self.flow.db.protected_session().await.unwrap();
        db.query_one(
            "SELECT detail FROM flow_audit_intents WHERE run_id=$1 AND action='admitted'",
            &[&run],
        )
        .await
        .unwrap()
        .get(0)
    }

    pub(super) async fn producer(&self, admission: &Value) -> Value {
        let run: Uuid = serde_json::from_value(admission["run"].clone()).unwrap();
        let db = self.flow.db.protected_session().await.unwrap();
        db.query_one("SELECT producer FROM flow_runs WHERE run_id=$1", &[&run])
            .await
            .unwrap()
            .get(0)
    }
}

impl Drop for Portal {
    fn drop(&mut self) {
        self.server.abort();
    }
}

/// What Session signs for a page function that runs as the service.
pub(super) fn claims(person: &str, bearer: &str) -> Value {
    let now = Utc::now().timestamp();
    json!({
        "txn":"call-1","jti":Uuid::new_v4(),"sub":person,"aud":SESSION,"iat":now,"exp":now+60,
        "ath":access_token_hash(bearer),"scope":"apply","req_wl":"permits",
        "tctx":{"audience":AUDIENCE,"serviceRole":"portal",
            "declarationDigest":format!("sha256:{}", "a".repeat(64))},
        "rctx":{"callerKind":"person","via":"page","signIn":"citizen","signInIssuer":PEOPLE,
            "signInExternal":false,"productIssuer":PEOPLE}
    })
}

#[tokio::test]
async fn a_start_keeps_the_person_of_its_own_call_until_the_data_is_erased() {
    let portal = Portal::open(true).await;
    let bearer = portal.bearer("portal");
    let first = portal.sign(&claims("person-1", &bearer));
    let (status, admission) = portal.start("filing-1", &bearer, &[&first]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{admission}");
    let producer = portal.producer(&admission).await;
    assert_eq!(
        producer["person"],
        json!({"issuer":PEOPLE,"signInIssuer":PEOPLE,"subject":"person-1"})
    );
    // The service stays the caller. The person adds no authority.
    assert_eq!(producer["caller"]["subject"], "portal");

    // A repeat after a lost answer brings a fresh token and a fresh context.
    let retry = portal.bearer("portal");
    let context = portal.sign(&claims("person-1", &retry));
    let (status, same) = portal.start("filing-1", &retry, &[&context]).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(same["run"], admission["run"]);
    let other = portal.sign(&claims("person-2", &retry));
    portal
        .refused("filing-1", &retry, &[&other], "flow.request.conflict")
        .await;
    portal
        .refused("filing-1", &retry, &[], "flow.request.conflict")
        .await;

    // Audit and status carry a keyed reference, never the person.
    let run: Uuid = serde_json::from_value(admission["run"].clone()).unwrap();
    let db = portal.flow.db.protected_session().await.unwrap();
    let detail = portal.admitted(&admission).await;
    assert!(detail["person"].is_string());
    assert!(detail.get("personNotKept").is_none());
    let status = portal
        .http
        .get(format!("{}/v1/runs/{run}", portal.root))
        .bearer_auth(&bearer)
        .send()
        .await
        .unwrap();
    assert!(status.status().is_success());
    for text in [detail.to_string(), status.text().await.unwrap()] {
        assert!(
            !text.contains("person-1") && !text.contains(PEOPLE),
            "{text}"
        );
    }

    // Erasure takes the person with the input. The key still belongs to them.
    db.execute(
        "UPDATE flow_runs SET admitted_at=clock_timestamp()-interval '3 hours',state='completed',
         terminal_receipt=gen_random_uuid(),ended_at=clock_timestamp()-interval '2 hours'",
        &[],
    )
    .await
    .unwrap();
    portal.flow.db.expire_payloads().await.unwrap();
    let left: String = db
        .query_one(
            "SELECT row_to_json(r)::text FROM flow_runs r WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap()
        .get(0);
    assert!(left.contains("\"producer\":null"), "{left}");
    // A digest over the person would let a reader of the ledger test a guess.
    assert!(left.contains("\"input_digest\":\"\""), "{left}");
    assert!(
        !left.contains("person-1") && !left.contains(PEOPLE),
        "{left}"
    );
    let late = portal.bearer("portal");
    let other = portal.sign(&claims("person-2", &late));
    portal
        .refused("filing-1", &late, &[&other], "flow.request.conflict")
        .await;
    let same = portal.sign(&claims("person-1", &late));
    let (status, again) = portal.start("filing-1", &late, &[&same]).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    assert_eq!(again["run"], admission["run"]);
}

#[tokio::test]
async fn a_context_of_another_call_refuses_every_start() {
    // Even this flow needs nobody. A wrong context is never passed over.
    let portal = Portal::open(false).await;
    for client in ["portal", "office"] {
        let bearer = portal.bearer(client);
        let good = claims("person-1", &bearer);
        let changed = |pointer: &str, value: Value| {
            let mut claims = good.clone();
            *claims.pointer_mut(pointer).unwrap() = value;
            portal.sign(&claims)
        };
        let now = Utc::now().timestamp();
        let mut expired = good.clone();
        expired["iat"] = json!(now - 200);
        expired["exp"] = json!(now - 140);
        let stranger = access_token_test_key(Algorithm::ES256);
        let forged = sign_compact_jwt_with_key(
            &stranger,
            "txntoken+jwt",
            stranger.kid.as_deref().unwrap(),
            good.clone(),
        );
        for (case, context) in [
            (
                "other-product",
                changed("/tctx/audience", json!("urn:example:documents")),
            ),
            (
                "other-portal",
                changed("/aud", json!("https://other.example")),
            ),
            ("expired", portal.sign(&expired)),
            (
                "other-bearer",
                changed("/ath", json!(access_token_hash(&portal.bearer(client)))),
            ),
            ("forged", forged),
            ("no-token", "person".to_owned()),
        ] {
            portal
                .refused(
                    &format!("{client}-{case}"),
                    &bearer,
                    &[&context],
                    "call-context.invalid",
                )
                .await;
        }
        let good = portal.sign(&good);
        portal
            .refused(
                &format!("{client}-twice"),
                &bearer,
                &[&good, &good],
                "call-context.invalid",
            )
            .await;
    }
}

/// The other signature that verifies over the same bytes: (r, n - s).
/// Anyone can compute it without the key.
fn twin(context: &str) -> String {
    use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
    const N: [u8; 32] = [
        0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63,
        0x25, 0x51,
    ];
    let (signed, signature) = context.rsplit_once('.').unwrap();
    let mut signature = URL_SAFE_NO_PAD.decode(signature).unwrap();
    assert_eq!(signature.len(), 64);
    let mut borrow = 0;
    for i in (0..32).rev() {
        let difference = i16::from(N[i]) - i16::from(signature[32 + i]) - borrow;
        borrow = i16::from(difference < 0);
        signature[32 + i] = u8::try_from(difference + 256 * borrow).unwrap();
    }
    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

#[tokio::test]
async fn a_context_starts_one_case() {
    let portal = Portal::open(true).await;
    let bearer = portal.bearer("portal");
    let context = portal.sign(&claims("person-1", &bearer));
    let (status, first) = portal.start("one", &bearer, &[&context]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");
    // An honest repeat finds its own case, also with the same context.
    let (status, again) = portal.start("one", &bearer, &[&context]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{again}");
    assert_eq!(again["run"], first["run"]);
    let other = twin(&context);
    assert_ne!(other, context);
    for (key, copy) in [("copied", &context), ("copied-twin", &other)] {
        portal
            .refused(key, &bearer, &[copy], "flow.start.context-used")
            .await;
    }

    // One function call may start two cases. Session signs a context for each.
    let mut second = claims("person-1", &bearer);
    assert_eq!(second["txn"], "call-1");
    let signed = portal.sign(&second);
    let (status, two) = portal.start("two", &bearer, &[&signed]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{two}");
    assert_ne!(two["run"], first["run"]);

    // A second start waits for the first use of its context. It is refused when
    // that use commits, and goes on when that use is undone.
    for (key, commits) in [("behind-a-use", true), ("behind-a-failure", false)] {
        let mine = claims("person-1", &bearer);
        let context = portal.sign(&mine);
        let before = portal.runs().await;
        let mut db = portal.flow.db.protected_session().await.unwrap();
        let first = db.transaction().await.unwrap();
        first
            .execute(
                "INSERT INTO flow_used_contexts(trust_domain,context_id,expires_at)
                 VALUES ($1,$2,clock_timestamp()+interval '1 minute')",
                &[&SESSION, &mine["jti"].as_str().unwrap()],
            )
            .await
            .unwrap();
        let settle = async {
            let waits = "SELECT EXISTS(SELECT 1 FROM pg_locks WHERE NOT granted
                AND pg_backend_pid()=ANY(pg_blocking_pids(pid)))";
            while !first.query_one(waits, &[]).await.unwrap().get::<_, bool>(0) {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
            if commits {
                first.commit().await.unwrap();
            } else {
                first.rollback().await.unwrap();
            }
        };
        let contexts = [context.as_str()];
        let ((status, answer), ()) =
            tokio::time::timeout(std::time::Duration::from_secs(30), async {
                tokio::join!(portal.start(key, &bearer, &contexts), settle)
            })
            .await
            .expect("the second start did not wait for the first");
        if commits {
            assert_eq!(status, StatusCode::CONFLICT, "{answer}");
            assert_eq!(answer["code"], "flow.start.context-used");
        } else {
            assert_eq!(status, StatusCode::ACCEPTED, "{answer}");
        }
        assert_eq!(portal.runs().await, before + i64::from(!commits));
    }

    // Session signs a context without an identifier for a person's own page
    // call. No start may take the person from it.
    second.as_object_mut().unwrap().remove("jti");
    let unnumbered = portal.sign(&second);
    portal
        .refused("no-jti", &bearer, &[&unnumbered], "call-context.invalid")
        .await;
}

#[tokio::test]
async fn a_failed_start_leaves_its_context_unused() {
    let portal = Portal::open(true).await;
    let bearer = portal.bearer("portal");
    let context = portal.sign(&claims("person-1", &bearer));
    let db = portal.flow.db.protected_session().await.unwrap();
    // The last write of the admission fails, after the context was recorded.
    db.batch_execute(
        "ALTER TABLE flow_audit_intents ADD CONSTRAINT dropped_audit CHECK (action<>'admitted')",
    )
    .await
    .unwrap();
    let (status, _) = portal.start("one", &bearer, &[&context]).await;
    assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
    assert_eq!(portal.runs().await, 0);
    db.batch_execute("ALTER TABLE flow_audit_intents DROP CONSTRAINT dropped_audit")
        .await
        .unwrap();
    let (status, first) = portal.start("one", &bearer, &[&context]).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{first}");

    // The clean-up keeps a context that could still verify.
    let used = "SELECT count(*) FROM flow_used_contexts";
    portal.flow.db.expire_contexts().await.unwrap();
    assert_eq!(db.query_one(used, &[]).await.unwrap().get::<_, i64>(0), 1);
    db.execute(
        "UPDATE flow_used_contexts SET expires_at=expires_at-interval '2 hours'",
        &[],
    )
    .await
    .unwrap();
    portal.flow.db.expire_contexts().await.unwrap();
    assert_eq!(db.query_one(used, &[]).await.unwrap().get::<_, i64>(0), 0);
}

#[tokio::test]
async fn a_flow_that_needs_the_person_says_at_once_why_it_cannot_start() {
    let portal = Portal::open(true).await;
    let bearer = portal.bearer("portal");
    for (case, code, context) in unproven(&portal, &bearer) {
        let contexts: Vec<&str> = context.iter().map(String::as_str).collect();
        portal.refused(case, &bearer, &contexts, code).await;
    }
    // The operator did not let this service name anybody, with or without proof.
    let bearer = portal.bearer("office");
    let context = portal.sign(&claims("person-1", &bearer));
    for contexts in [vec![], vec![context.as_str()]] {
        portal
            .refused(
                "office",
                &bearer,
                &contexts,
                "flow.start.person-not-allowed",
            )
            .await;
    }
}

#[tokio::test]
async fn a_flow_that_needs_nobody_starts_without_keeping_an_unproven_person() {
    let portal = Portal::open(false).await;
    let bearer = portal.bearer("portal");
    for (case, _, context) in unproven(&portal, &bearer) {
        let contexts: Vec<&str> = context.iter().map(String::as_str).collect();
        let (status, admission) = portal.start(case, &bearer, &contexts).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{case} {admission}");
        let producer = portal.producer(&admission).await;
        assert!(producer.get("person").is_none(), "{case} {producer}");
        let detail = portal.admitted(&admission).await;
        let expected = match case {
            "nobody" | "machine" => Value::Null,
            "acting" => json!("acting-for"),
            _ => json!("external-sign-in"),
        };
        assert_eq!(detail["personNotKept"], expected, "{case}");
        assert!(!detail.to_string().contains("person-1"));
    }
    let mut unnumbered = claims("person-1", &bearer);
    unnumbered.as_object_mut().unwrap().remove("jti");
    let unnumbered = portal.sign(&unnumbered);
    portal
        .refused("no-jti", &bearer, &[&unnumbered], "call-context.invalid")
        .await;
    // The operator learns that the portal named somebody it may not name.
    let bearer = portal.bearer("office");
    let context = portal.sign(&claims("person-1", &bearer));
    for (key, contexts, expected) in [
        (
            "office",
            vec![context.as_str()],
            json!("service-may-not-name"),
        ),
        ("office-alone", vec![], Value::Null),
    ] {
        let (status, admission) = portal.start(key, &bearer, &contexts).await;
        assert_eq!(status, StatusCode::ACCEPTED, "{admission}");
        assert!(portal.producer(&admission).await.get("person").is_none());
        let detail = portal.admitted(&admission).await;
        assert_eq!(detail["personNotKept"], expected);
        assert!(detail.get("person").is_none());
        assert!(!detail.to_string().contains("person-1"));
    }
}

/// Contexts that verify and still do not prove who may receive something.
fn unproven(portal: &Portal, bearer: &str) -> Vec<(&'static str, &'static str, Option<String>)> {
    let mut acting = claims("person-1", bearer);
    acting["tctx"]["actingFor"] = json!({"register":"urn:example:register",
        "party":"00000000-0000-4000-8000-000000000001"});
    let mut external = claims("person-1", bearer);
    external["rctx"]["signInExternal"] = json!(true);
    let mut missing = claims("person-1", bearer);
    missing["rctx"]
        .as_object_mut()
        .unwrap()
        .remove("productIssuer");
    let mut unsaid = claims("person-1", bearer);
    unsaid["rctx"]
        .as_object_mut()
        .unwrap()
        .remove("signInExternal");
    let mut machine = claims("client-1", bearer);
    machine["rctx"] = json!({"callerKind":"service","via":"machine"});
    vec![
        ("nobody", "flow.start.person-required", None),
        (
            "machine",
            "flow.start.person-required",
            Some(portal.sign(&machine)),
        ),
        (
            "acting",
            "flow.start.person-acting-for",
            Some(portal.sign(&acting)),
        ),
        (
            "external",
            "flow.start.person-external",
            Some(portal.sign(&external)),
        ),
        (
            "missing-product-issuer",
            "flow.start.person-external",
            Some(portal.sign(&missing)),
        ),
        (
            "unsaid",
            "flow.start.person-external",
            Some(portal.sign(&unsaid)),
        ),
    ]
}
