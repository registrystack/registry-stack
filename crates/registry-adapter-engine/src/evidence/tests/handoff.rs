// SPDX-License-Identifier: Apache-2.0

//! Exercise the boundary through the real compiler, script engine,
//! authorization hooks, and intercepted wire requests.

use super::*;
use crate::replay::ReplayTranscript;

#[derive(Clone, Copy)]
enum FollowUp {
    Path,
    Query,
    Post,
    StalePost,
}

fn compile(
    follow_up: FollowUp,
    limits: EvidenceLimits,
) -> Result<EvidencePackProgram, EvidenceCompileError> {
    let empty = br#"{"type":"object","properties":{},"additionalProperties":false}"#.to_vec();
    let reply = br#"{"type":"object","properties":{"id":{"type":"string"},"pad":{"type":"string"}},"required":["id"],"additionalProperties":false}"#.to_vec();
    let code = r#"
        fn first(exchange) { #{lookup: "matched", facts: #{ref_id: exchange.body.id, extra: "discard"}} }
        fn follow(exchange) {
            if exchange.headers.len() != 0 || exchange.properties.len() != 1 || exchange.body.facts.len() != 1 { throw "retained"; }
            #{record: exchange.body.facts.ref_id}
        }
        fn prepare(exchange) {
            if exchange.headers.len() != 0 || exchange.properties.len() != 0 || exchange.body.len() != 1 { throw "inherited"; }
            #{query: [#{id: exchange.body.record}]}
        }
        fn finish(exchange) {
            if exchange.body.id != "00 +08" { throw "unexpected"; }
            if exchange.body.contains("pad") { return #{lookup: exchange.body.pad}; }
            #{lookup: "matched", facts: #{}}
        }
    "#;
    let code = if matches!(follow_up, FollowUp::StalePost) {
        code.replace("exchange.body.record", r#""0007""#)
    } else {
        code.to_owned()
    }
    .into_bytes();
    let lookup = |entry: &str| json!({"file":"read.rhai","entrypoint":entry});
    let (slot, parameters) = match follow_up {
        FollowUp::Path => (
            json!({"path":"id"}),
            json!({"httpMethod":"GET","operation":"fetch","path":"/fetch/{{id}}/members",
                "pathParameters":{"id":{"jsonpath":"$.record"}}}),
        ),
        FollowUp::Query => (
            json!({"query":"id"}),
            json!({"httpMethod":"GET","operation":"fetch","path":"/fetch",
                "query":{"fields":{"constant":"members"},"id":{"jsonpath":"$.record"}}}),
        ),
        FollowUp::Post | FollowUp::StalePost => (
            json!({"body":"/query/0/id"}),
            json!({"httpMethod":"POST","operation":"fetch","path":"/fetch","body":{"rhai":lookup("prepare")}}),
        ),
    };
    let schema = json!({"path":"reply.json","digest":sha256_uri(&reply)});
    let shape = json!({"path":"empty.json","digest":sha256_uri(&empty)});
    let pack: AdapterPack = serde_json::from_value(json!({
        "id":"handoff-pack","version":"1","testedVersions":[],
        "endpoints":[{"id":"register","component":"http","authentication":{"type":"oauth2-client-credentials"},
            "maximumResponseBytes":4096,"attemptTimeoutMilliseconds":1000,"testedVersions":[],
            "requestHeaders":["x-marker"],"responseHeaders":["x-marker"],
            "operations":[{"id":"resolve"},{"id":"fetch","safeUpstream":true}]}],
        "scripts":[{"path":"read.rhai","digest":sha256_uri(&code)}],
        "sourceRoutes":[{"id":"lookup","evidence":{"inputsSchema":shape,"factsSchema":shape},
        "steps":[
            {"setProperty":{"name":"unexpected","value":{"constant":"private"}}},
            {"to":{"uri":"http:register","parameters":{"httpMethod":"GET","operation":"resolve","path":"/resolve"}}},
            {"validateSchema":schema},{"setBody":{"rhai":lookup("first")}},
            {"handoff":{"from":"ref_id","to":"record","slot":slot,"helper":lookup("follow")}},
            {"to":{"uri":"http:register","parameters":parameters}},
            {"validateSchema":schema},{"setBody":{"rhai":lookup("finish")}}
        ]}]
    })).unwrap();
    let artifacts = PackArtifactBytes::new([
        ("reply.json".to_owned(), reply),
        ("empty.json".to_owned(), empty),
        ("read.rhai".to_owned(), code),
    ]);
    compile_evidence_pack(&pack, "lookup", &artifacts, limits)
}

fn token() -> Value {
    json!({"request":{"endpoint":"register","tokenRequest":true,"method":"POST","path":"/token"},
        "response":{"status":200,"body":{"access_token":"synthetic-replay-token","token_type":"Bearer","expires_in":300}}})
}

fn first_reply() -> Value {
    json!({"id":"00 +08","pad":"a".repeat(1024)})
}

fn post() -> Value {
    json!({"endpoint":"register","method":"POST","path":"/v1/fetch","body":{"query":[{"id":"00 +08"}]}})
}

fn after_refresh(request: Value) -> Vec<Value> {
    vec![
        json!({"request":request,"response":{"status":401,"body":{}}}),
        token(),
        json!({"request":request,"response":{"status":200,"body":{"id":"00 +08"}}}),
    ]
}

async fn run(
    follow_up: FollowUp,
    limits: EvidenceLimits,
    second: Vec<Value>,
    remaining_after_first: Option<usize>,
) -> (Result<EvidenceLookup, EvidenceExecutionError>, usize) {
    let mut exchanges = vec![
        token(),
        json!({
            "request":{"endpoint":"register","method":"GET","path":"/v1/resolve"},
            "response":{"status":200,"headers":{"x-marker":"private"},"body":first_reply()}
        }),
    ];
    exchanges.extend(second);
    let transcript = Arc::new(ReplayTranscript::from_exchanges(
        serde_json::from_value(json!([{"type":"endpoint","endpoint":"register"},{"type":"token-endpoint","endpoint":"register"}])).unwrap(),
        serde_json::from_value(Value::Array(exchanges)).unwrap()
    ));
    let program = compile(follow_up, limits)
        .unwrap()
        .bind_replay(transcript.clone())
        .unwrap();
    let hooks = Arc::new(RecordingHooks::default());
    let mut acquisition = program.begin_acquisition(hooks.clone()).await.unwrap();
    // Replay supplies a bare loopback origin. Give the renderer an endpoint
    // base path so only the relative request is compared with the template.
    Arc::make_mut(&mut acquisition.endpoints)
        .get_mut("register")
        .unwrap()
        .base
        .push_str("/v1");
    if let Some(remaining) = remaining_after_first {
        // Consume the rest of the acquisition on a prior lookup. The
        // exchange itself still has ample space for the large first reply.
        acquisition
            .record_response_bytes(
                limits.maximum_response_bytes()
                    - serde_json::to_vec(&first_reply()).unwrap().len()
                    - remaining,
            )
            .await
            .unwrap();
    }
    let result = program.execute(&acquisition, json!({})).await;
    assert_eq!(hooks.acquisitions.lock().unwrap().len(), 1);
    let sends = hooks.sends.lock().unwrap().len();
    transcript
        .finish()
        .expect("all and only authorized requests");
    (result, sends)
}

#[tokio::test]
async fn handoff_checks_encoded_get_path_and_query_under_the_endpoint_base_path() {
    let limits = EvidenceLimits::try_new(3, 30_000, 4096).unwrap();
    for (follow_up, request) in [
        (
            FollowUp::Path,
            json!({"endpoint":"register","method":"GET","path":"/v1/fetch/00%20%2B08/members"}),
        ),
        (
            FollowUp::Query,
            json!({"endpoint":"register","method":"GET","path":"/v1/fetch","query":"fields=members&id=00%20%2B08"}),
        ),
    ] {
        let (result, sends) = run(follow_up, limits, after_refresh(request), None).await;
        assert_eq!(
            result.unwrap(),
            EvidenceLookup::Matched { facts: json!({}) }
        );
        assert_eq!(sends, 3, "two reads and one credential refresh resend");
    }
}

#[tokio::test]
async fn handoff_rechecks_the_nested_post_and_preserves_acquisition_limits() {
    let limits = EvidenceLimits::try_new(3, 30_000, 4096).unwrap();
    assert!(matches!(
        compile(
            FollowUp::Post,
            EvidenceLimits::try_new(2, 30_000, 4096).unwrap()
        ),
        Err(EvidenceCompileError::StaticOperationBudgetExceeded { required: 3, .. })
    ));
    let (result, sends) = run(FollowUp::Post, limits, after_refresh(post()), None).await;
    assert_eq!(
        result.unwrap(),
        EvidenceLookup::Matched { facts: json!({}) }
    );
    assert_eq!(sends, 3, "two reads and one credential refresh resend");
    let (result, sends) = run(FollowUp::StalePost, limits, vec![], None).await;
    assert_eq!(sends, 1);
    let Err(EvidenceExecutionError::Route(failure)) = result else {
        panic!("stale POST must fail before a second intent")
    };
    assert_eq!(failure.code, Some("adapter.source.handoff"));
    assert!(!format!("{failure:?}").contains("0007"));
}

#[tokio::test]
async fn handoff_distinguishes_missing_dependencies_from_missing_subjects() {
    let limits = EvidenceLimits::try_new(3, 30_000, 4096).unwrap();
    for outcome in ["no-match", "ambiguous", "unresolved"] {
        let reply = json!({"request":post(),"response":{"status":200,"body":{"id":"00 +08","pad":outcome}}});
        let (result, sends) = run(FollowUp::Post, limits, vec![reply], None).await;
        assert_eq!(sends, 2);
        assert!(
            matches!(result, Err(EvidenceExecutionError::Route(error)) if error.code == Some("evidence.protocol-failed")),
            "{outcome}"
        );
    }
}

#[tokio::test]
async fn handoff_stops_before_an_exhausted_send_or_an_oversized_reply() {
    use registry_adapter_core::ErrorClass;
    let limits = EvidenceLimits::try_new(3, 30_000, 4096).unwrap();
    // Zero fails before a second intent. With a positive remainder the
    // transport enforces that smaller response limit while reading.
    for (remaining, attempts, expected) in [
        (0, 1, ErrorClass::BudgetExhausted),
        (1, 2, ErrorClass::UpstreamTooLarge),
    ] {
        let mut second = Vec::new();
        if remaining > 0 {
            second.push(json!({"request":post(),"response":{"status":200,"body":{"id":"00 +08"}}}));
        }
        let (result, sends) = run(FollowUp::Post, limits, second, Some(remaining)).await;
        assert_eq!(sends, attempts);
        assert!(
            matches!(&result, Err(EvidenceExecutionError::Route(error)) if error.class == expected),
            "remaining {remaining}: {result:?}"
        );
    }
}
