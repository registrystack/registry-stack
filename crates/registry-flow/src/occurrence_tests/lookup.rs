// SPDX-License-Identifier: Apache-2.0
//! Each test owns a disposable loopback ledger.
use super::*;
use jsonwebtoken::Algorithm;
use registry_platform_httputil::{client::BearerToken, PeerPolicy};
use registry_platform_oidc::{
    parse_static_jwks, JwksFetcher, JwksFetcherConfig, TokenVerifier, TokenVerifierConfig,
};
use registry_platform_testing::{
    access_token_test_key, jwks_from_private_jwk, sign_compact_jwt_with_key,
};
use uuid::Uuid;

fn reference() -> Reference {
    Reference {
        source: "desk".into(),
        object_type: "service".into(),
        reference: "request-7".into(),
    }
}

async fn fixture() -> (Flow, Principal, tempfile::TempDir) {
    customer_fixture(
        Arc::new(Controlled::default()),
        false,
        recovery::project(false),
    )
    .await
}

const ISSUER: &str = "https://issuer.example/flow";

/// The routes of this flow, served to one client with these scopes.
pub(super) struct Counter {
    pub(super) root: String,
    key: registry_platform_crypto::PrivateJwk,
    task: tokio::task::JoinHandle<()>,
}

impl Drop for Counter {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Counter {
    pub(super) async fn serve(flow: &Flow, scopes: &[(&str, Permission)]) -> Self {
        let key = access_token_test_key(Algorithm::ES256);
        let jwks =
            parse_static_jwks(&serde_json::to_vec(&jwks_from_private_jwk(&key)).unwrap()).unwrap();
        let verifier = TokenVerifier::new(
            TokenVerifierConfig::access_token_profile(
                ISSUER,
                vec!["registry-flow".into()],
                vec![Algorithm::ES256],
                vec!["at+jwt".into()],
            )
            .with_allowed_clients(vec!["counter".into()]),
            Arc::new(JwksFetcher::new_static(jwks, JwksFetcherConfig::defaults())),
        );
        let machine = Machine {
            role: "intake".into(),
            scopes: scopes
                .iter()
                .map(|(scope, permission)| ((*scope).into(), *permission))
                .collect(),
            may_name_person: false,
            page_calls: false,
        };
        let api = Arc::new(Api {
            flow: flow.clone(),
            verifier,
            call_context: None,
            declared: registry_platform_oidc::DeclaredKinds::None,
            machines: BTreeMap::from([("counter".into(), machine)]),
            hooks: BTreeMap::new(),
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let root = format!("http://{}", listener.local_addr().unwrap());
        let task = tokio::spawn(async move { axum::serve(listener, api.router()).await.unwrap() });
        Self { root, key, task }
    }

    pub(super) fn token(&self, scope: &str) -> String {
        let now = Utc::now().timestamp();
        sign_compact_jwt_with_key(
            &self.key,
            "at+jwt",
            self.key.kid.as_deref().unwrap(),
            json!({
                "iss":ISSUER, "aud":"registry-flow","client_id":"counter","sub":"counter",
                "scope":scope, "iat":now,"exp":now+120,"registry_actor_kind":"service","jti":Uuid::new_v4()
            }),
        )
    }
}

async fn admit(flow: &Flow, caller: &Principal, n: usize) -> Uuid {
    flow.admit(
        caller,
        "accept",
        &format!("filing-{n}"),
        json!({"finding":"clear"}),
        Some(&reference()),
    )
    .await
    .unwrap()
    .run
}

#[tokio::test]
async fn denied_lookup_never_waits_for_the_history_table() {
    let (flow, mut caller, dir) = fixture().await;
    // A read would wait for this transaction, even for an empty history.
    let mut db = flow.db.protected_session().await.unwrap();
    let tx = db.transaction().await.unwrap();
    tx.batch_execute("LOCK TABLE flow_runs IN ACCESS EXCLUSIVE MODE")
        .await
        .unwrap();
    for permission in [Permission::Start, Permission::ReadResult] {
        caller.permissions = vec![permission];
        let result = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            flow.lookup(&caller, &reference()),
        )
        .await
        .expect("denied reads must not touch history");
        assert!(matches!(result, Err(Error::Denied)));
        let page = tokio::time::timeout(
            std::time::Duration::from_secs(30),
            flow.lookup_page(&caller, &reference(), None),
        )
        .await
        .expect("denied pages must not touch history");
        assert!(matches!(page, Err(Error::Denied)));
    }
    tx.rollback().await.unwrap();
    let journal = std::fs::read_to_string(dir.path().join("journal")).unwrap();
    assert_eq!(journal.matches("\"lookup\"").count(), 4);
    assert!(!journal.contains("request-7"));
}

#[tokio::test]
async fn legacy_lookup_counts_only_visible_rows() {
    let (flow, caller, _dir) = fixture().await;
    let mut other = caller.clone();
    other.subject = "another-desk".into();
    let empty = flow.lookup(&caller, &reference()).await.unwrap();
    assert!(empty.is_empty());
    let empty = flow.lookup_page(&caller, &reference(), None).await.unwrap();
    assert!(empty.items.is_empty() && empty.next_cursor.is_none());
    let mut visible = Vec::new();
    for i in 0..64 {
        admit(&flow, &other, i).await;
        visible.push(admit(&flow, &caller, i).await);
    }
    let runs = flow.lookup(&caller, &reference()).await.unwrap();
    assert_eq!(runs.iter().map(|r| r.run).collect::<Vec<_>>(), visible);
    let exact = flow.lookup_page(&caller, &reference(), None).await.unwrap();
    assert_eq!(exact.items.len(), 64);
    assert!(exact.next_cursor.is_none());
    admit(&flow, &caller, 64).await;
    let err = flow
        .lookup(&caller, &reference())
        .await
        .expect_err("65 visible runs require a page");
    assert_eq!(err.to_string(), "flow.lookup.page-required");
    assert_eq!(flow.lookup(&other, &reference()).await.unwrap().len(), 64);
}

#[tokio::test]
async fn legacy_lookup_includes_metadata_in_the_byte_limit() {
    let (flow, mut caller, _dir) = fixture().await;
    let run = admit(&flow, &caller, 0).await;
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_runs SET state='completed',terminal_receipt=gen_random_uuid(),
        ended_at=clock_timestamp(),output=$2 WHERE run_id=$1",
        &[&run, &json!({"result":"é \"\n, : "})],
    )
    .await
    .unwrap();
    let without_result = flow.lookup(&caller, &reference()).await.unwrap();
    assert!(without_result[0].output.is_none());
    caller.permissions.push(Permission::ReadResult);
    let initial = flow.lookup(&caller, &reference()).await.unwrap();
    assert_eq!(initial[0].output, Some(json!({"result":"é \"\n, : "})));
    let fill = 1_048_576 - serde_json::to_vec(&initial).unwrap().len();
    for extra in [0, 1] {
        let output = json!({"result":format!("é \"\n, : {}", "x".repeat(fill + extra))});
        db.execute(
            "UPDATE flow_runs SET output=$2 WHERE run_id=$1",
            &[&run, &output],
        )
        .await
        .unwrap();
        let reply = flow.lookup(&caller, &reference()).await;
        if extra == 0 {
            let runs = reply.unwrap();
            assert_eq!(serde_json::to_vec(&runs).unwrap().len(), 1_048_576);
            assert_eq!(runs[0].output.as_ref(), Some(&output));
        } else {
            assert_eq!(
                reply.err().map(|e| e.to_string()).as_deref(),
                Some("flow.lookup.page-required")
            );
        }
    }
    // A very large result is immaterial to a summary or a reader without result access.
    db.execute("UPDATE flow_runs SET output=jsonb_build_object('result',repeat('x',3000000)) WHERE run_id=$1",&[&run]).await.unwrap();
    assert!(matches!(
        flow.lookup(&caller, &reference()).await,
        Err(Error::PageRequired)
    ));
    let summary = flow.lookup_page(&caller, &reference(), None).await.unwrap();
    assert_eq!(summary.items.len(), 1);
    assert!(summary.items[0].output.is_none());
    caller.permissions = vec![Permission::ReadOwn];
    assert!(flow.lookup(&caller, &reference()).await.unwrap()[0]
        .output
        .is_none());
}

#[tokio::test]
async fn lookup_pages_use_the_last_visible_pair() {
    let (flow, mut caller, _dir) = fixture().await;
    let scopes = [
        ("read", Permission::ReadOwn),
        ("all", Permission::ReadAll),
        ("result", Permission::ReadResult),
        ("start", Permission::Start),
    ];
    let desk = Counter::serve(&flow, &scopes).await;
    let (root, token) = (desk.root.clone(), |scope: &str| desk.token(scope));
    let http = registry_platform_httputil::reqwest_client_builder()
        .no_proxy()
        .build()
        .unwrap();
    let post = |scope: &str, body: &Value| {
        http.post(format!("{root}/v1/runs/lookup"))
            .bearer_auth(token(scope))
            .json(body)
            .send()
    };
    let client =
        client::FlowClient::new(root.parse().unwrap(), PeerPolicy::AcceptDevelopmentPeer).unwrap();
    let reader = BearerToken::new(token("read result")).unwrap();

    let other = caller.clone();
    let hidden = admit(&flow, &caller, 0).await;
    caller.subject = model::identity(b"flow-machine-v1", &[ISSUER, "counter"]);
    assert!(client
        .lookup(&reader, &reference())
        .await
        .unwrap()
        .is_empty());
    let mut visible = Vec::new();
    for i in 0..65 {
        visible.push(admit(&flow, &caller, i).await);
    }
    let db = flow.db.protected_session().await.unwrap();
    db.execute(
        "UPDATE flow_runs SET admitted_at=statement_timestamp()-interval '1 day',
        state='completed', terminal_receipt=gen_random_uuid(),ended_at=clock_timestamp(),output=$1",
        &[&json!({"result":"invoice"})],
    )
    .await
    .unwrap();
    visible.sort();
    let mut request = json!(reference());
    let complete = post("read", &request).await.unwrap();
    assert_eq!(complete.status(), 422);
    assert_eq!(complete.headers()["cache-control"], "no-store");
    let problem = complete.json::<Value>().await.unwrap();
    assert_eq!(problem["code"], "flow.lookup.page-required");
    assert!(problem["traceId"].is_string());
    assert_eq!(
        problem["detail"],
        r#"Add "page": {} to the request to list runs. Open a run for its result."#
    );
    assert_eq!(
        client
            .lookup(&reader, &reference())
            .await
            .unwrap_err()
            .to_string(),
        "flow.lookup.page-required"
    );
    // Exercise the runtime guide's stdin examples through the CLI decoder
    // and maintained client, substituting only the live continuation.
    let mut examples = include_str!("../../README.md")
        .split("lookup <<'JSON'\n")
        .skip(1)
        .map(|block| decode(block.split_once("\nJSON").unwrap().0.as_bytes()).unwrap());
    request = examples.next().unwrap();
    assert_eq!(request["page"], json!({}));
    let first = post("read result", &request).await.unwrap();
    assert_eq!(first.status(), 200);
    assert_eq!(first.headers()["cache-control"], "no-store");
    let page = first.json::<Value>().await.unwrap();
    assert_eq!(page.as_object().unwrap().len(), 2);
    assert_eq!(
        cli::lookup(&client, &reader, request.clone())
            .await
            .unwrap(),
        page
    );
    let items = page["items"].as_array().unwrap();
    assert_eq!(items.len(), 64);
    for (item, id) in items.iter().zip(&visible) {
        assert_eq!(item["run"], json!(id));
        assert_eq!(item["statusLink"], format!("/v1/runs/{id}"));
        assert!(item.get("output").is_none());
        assert!(item.get("occurrences").is_none());
    }
    let status = http
        .get(format!(
            "{root}{}",
            items[0]["statusLink"].as_str().unwrap()
        ))
        .bearer_auth(token("read"))
        .send()
        .await
        .unwrap();
    assert_eq!(status.headers()["cache-control"], "no-store");
    assert!(status
        .json::<Value>()
        .await
        .unwrap()
        .get("output")
        .is_none());
    assert_eq!(
        client.status(&reader, visible[0]).await.unwrap().output,
        Some(json!({"result":"invoice"}))
    );
    assert!(matches!(
        client.status(&reader, hidden).await,
        Err(Error::Missing)
    ));
    let next = page["nextCursor"].as_str().unwrap();
    assert!(matches!(
        flow.lookup_page(&other, &reference(), Some(next)).await,
        Err(Error::Invalid)
    ));
    for (scope, expected) in [
        ("read result", visible.clone()),
        ("all result", {
            let mut all = visible.clone();
            all.push(hidden);
            all.sort();
            all
        }),
    ] {
        let access = BearerToken::new(token(scope)).unwrap();
        let first = client
            .lookup_page(&access, &reference(), None)
            .await
            .unwrap();
        assert_eq!(first.items.len(), 64);
        let cursor = first.next_cursor.as_deref().unwrap();
        let second = client
            .lookup_page(&access, &reference(), Some(cursor))
            .await
            .unwrap();
        assert!(second.next_cursor.is_none());
        let seen = first
            .items
            .into_iter()
            .chain(second.items)
            .map(|s| {
                assert!(s.output.is_none() && s.occurrences.is_none());
                s.run
            })
            .collect::<Vec<_>>();
        assert_eq!(seen, expected);
    }
    request = examples.next().unwrap();
    assert!(request["page"]["cursor"].is_string());
    request["page"]["cursor"] = page["nextCursor"].clone();
    let last = post("read", &request)
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(last.as_object().unwrap().len(), 1);
    assert_eq!(last["items"].as_array().unwrap().len(), 1);
    assert_eq!(last["items"][0]["run"], json!(visible[64]));
    assert_eq!(
        cli::lookup(&client, &reader, request.clone())
            .await
            .unwrap(),
        last
    );
    for scope in ["start", "result"] {
        assert_eq!(post(scope, &request).await.unwrap().status(), 403);
    }
    assert_eq!(post("all", &request).await.unwrap().status(), 422);
    request["reference"] = json!("another");
    assert_eq!(post("read", &request).await.unwrap().status(), 422);
    request["reference"] = json!(reference().reference);
    let mut unknown = request.clone();
    unknown["count"] = json!(64);
    assert_eq!(post("read", &unknown).await.unwrap().status(), 422);
    for invalid in [
        Value::Null,
        json!([]),
        json!(["no-cursor"]),
        json!({"cursor":null}),
        json!({"cursor":""}),
        json!({"cursor":"no-cursor"}),
        json!({"cursor":"x".repeat(257)}),
        json!({"count":64}),
    ] {
        request["page"] = invalid;
        assert_eq!(post("read", &request).await.unwrap().status(), 422);
    }
    // A page is a new snapshot. Losing the cursor row cannot invalidate the
    // position. A later admission remains visible after retention runs.
    db.execute("UPDATE flow_runs SET reference_key=NULL,output=NULL,input='{}',payload_erased_at=clock_timestamp()
        WHERE run_id=ANY($1)", &[&&visible[63..]]).await.unwrap();
    let newer = admit(&flow, &caller, 65).await;
    let live = client
        .lookup_page(&reader, &reference(), Some(next))
        .await
        .unwrap();
    assert_eq!(live.items.len(), 1);
    assert_eq!(live.items[0].run, newer);
    assert!(live.next_cursor.is_none());
    let small = client.lookup(&reader, &reference()).await.unwrap();
    assert_eq!(small.len(), 64);
    assert_eq!(small[0].output, Some(json!({"result":"invoice"})));
    assert_eq!(
        cli::lookup(&client, &reader, json!(reference()))
            .await
            .unwrap(),
        json!(small)
    );
    // Include all 64 statuses in the response budget, with results on 63.
    let fill = 1_048_576 - serde_json::to_vec(&small).unwrap().len() + "invoice".len();
    for extra in [0, 1] {
        db.execute(
            "UPDATE flow_runs SET output=$2 WHERE run_id=$1",
            &[&visible[0], &json!({"result":"x".repeat(fill + extra)})],
        )
        .await
        .unwrap();
        let response = cli::lookup(&client, &reader, json!(reference())).await;
        if extra == 0 {
            assert_eq!(
                serde_json::to_vec(&response.unwrap()).unwrap().len(),
                1_048_576
            );
        } else {
            assert_eq!(response, Err(Error::PageRequired));
        }
    }
}

#[tokio::test]
async fn lookup_seeks_into_large_histories() {
    use tokio_postgres::types::ToSql;
    let (flow, caller, _dir) = fixture().await;
    let run = admit(&flow, &caller, 0).await;
    let db = flow.db.protected_session().await.unwrap();
    let row = db
        .query_one(
            "SELECT source_key,reference_key,admitted_at FROM flow_runs WHERE run_id=$1",
            &[&run],
        )
        .await
        .unwrap();
    let actor: String = row.get(0);
    let reference: String = row.get(1);
    let at: chrono::DateTime<Utc> = row.get(2);
    // Most matches belong to a different desk. Seek halfway through the
    // history so an OFFSET scan or a post-limit filter is detectable.
    db.execute("INSERT INTO flow_runs(run_id,admission_key,request_digest,input_digest,
          admission_receipt,activation_id,trigger_id,source_key,reference_key,input,engine_version,
          interpreter_version,admitted_at)
        SELECT gen_random_uuid(), n::text,request_digest,input_digest,gen_random_uuid(),
               activation_id,trigger_id,CASE WHEN n%50=0 THEN source_key ELSE 'other-desk' END,
               reference_key,input,engine_version,interpreter_version,admitted_at+n*interval '1 second'
          FROM flow_runs CROSS JOIN generate_series(1,50000) n WHERE run_id=$1",&[&run]).await.unwrap();
    db.batch_execute("ANALYZE flow_runs").await.unwrap();
    let after = at + Duration::seconds(25000);
    for (all, index) in [
        (true, "flow_runs_reference_order"),
        (false, "flow_runs_own_reference_order"),
    ] {
        let sql = format!(
            "EXPLAIN (ANALYZE, VERBOSE, BUFFERS, FORMAT JSON) {}",
            service::lookup::lookup_sql(all)
        );
        let mut params: Vec<&(dyn ToSql + Sync)> = vec![&reference, &after, &run];
        if !all {
            params.push(&actor);
        }
        let plan: Value = db.query_one(&sql, &params).await.unwrap().get(0);
        let mut nodes = vec![&plan[0]["Plan"]];
        let mut found = false;
        while let Some(node) = nodes.pop() {
            if let Some(children) = node["Plans"].as_array() {
                nodes.extend(children);
            }
            if node["Relation Name"] == "flow_runs" {
                assert_eq!(node["Index Name"], index);
                // EXPLAIN reports row counts as decimals on PostgreSQL 18.
                assert_eq!(node["Actual Rows"].as_f64(), Some(65.0));
                assert_eq!(node["Actual Loops"].as_f64(), Some(1.0));
                assert!(node["Index Cond"].as_str().unwrap().contains("admitted_at"));
                if let Some(removed) = node.get("Rows Removed by Filter") {
                    assert_eq!(removed.as_f64(), Some(0.0));
                }
                assert!(!node["Output"].to_string().contains(".output"));
                println!(
                    "{index} reads {} rows in {} buffer hits",
                    node["Actual Rows"], node["Shared Hit Blocks"]
                );
                found = true;
            }
            if node["Relation Name"] == "flow_effects" {
                assert!(node["Actual Loops"].as_f64().unwrap() <= 64.0);
            }
        }
        assert!(found);
    }
}
