// SPDX-License-Identifier: Apache-2.0
//! Two independent disposable ledgers and one unchanged Flow binary.
//! The caller provides one fresh database for each service.
#![cfg(feature = "postgres-test")]
#[path = "support/machine.rs"]
mod machine;
use machine::{access, start};
use registry_flow::{Admission, Status};
use registry_flow_core::{load, load_sources, Project};
use registry_platform_config::sha256_uri;
use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    fs,
    path::Path,
    process::Command,
    time::{Duration, Instant},
};

const SUPPLIER: &str = "../../products/flow/examples/notice-period";
const RUNTIME: &str = env!("CARGO_BIN_EXE_flow-runtime");

fn customer(root: &Path, service: &str, alias: &str, supplier: &Path) -> Project {
    let mut files = std::collections::BTreeMap::new();
    let (steps, decision, contract, example) = if service == "assessment" {
        let quote = load("../../products/flow/examples/quote").unwrap();
        files.insert(
            "decisions/fee_band.dmn".to_owned(),
            quote.sources()["decisions/fee_band.dmn"].clone(),
        );
        (
            format!(
                r#"
            <businessRuleTask id="fee"><extensionElements><flow:decision ref="fee_band">
                <flow:input name="level" from="start.level"/></flow:decision></extensionElements></businessRuleTask>
            <callActivity id="notice" calledElement="{alias}"/>
            <sequenceFlow id="filed" sourceRef="start" targetRef="fee"/>
            <sequenceFlow id="priced" sourceRef="fee" targetRef="notice"/>
            <sequenceFlow id="notified" sourceRef="notice" targetRef="quoted"/>
            <endEvent id="quoted"><extensionElements><flow:output name="band" from="fee.band"/></extensionElements></endEvent>"#
            ),
            "decisions: [decisions/fee_band.dmn]",
            quote.sources()["contracts/requests/quote.schema.json"].clone(),
            json!({"process":service,"input":{"level":3},"events":[{"advanceSeconds":4}],
              "expect":{"calls":[],"end":"quoted","output":{"band":"higher"}}}),
        )
    } else {
        (format!(r#"
            <callActivity id="collect" calledElement="{alias}"/>
            <callActivity id="return_item" calledElement="{alias}"/>
            <endEvent id="shelved"/>
            <sequenceFlow id="checkout" sourceRef="start" targetRef="collect"/>
            <sequenceFlow id="loan" sourceRef="collect" targetRef="return_item"/>
            <sequenceFlow id="done" sourceRef="return_item" targetRef="shelved"/>"#),
            "",serde_json::to_vec(&json!({"$schema":"https://json-schema.org/draft/2020-12/schema","type":"object",
             "properties":{"shelf":{"type":"string","maxLength":16}},"required":["shelf"],"additionalProperties":false})).unwrap(),
            json!({"process":service,"input":{"shelf":"poetry"},"events":[{"advanceSeconds":8}],
                "expect":{"calls":[],"end":"shelved","output":{}}}))
    };
    let mut example = example;
    example["apiVersion"] = json!("id.registrystack.org/formats/flow/example/v1alpha2");
    example["kind"] = json!("FlowExample");
    files.insert(
        "examples/regular.json".into(),
        serde_json::to_vec(&example).unwrap(),
    );
    files.insert("contracts/requests/incoming.schema.json".into(), contract);
    files.insert(
        "flow.yaml".into(),
        format!(
            r#"apiVersion: id.registrystack.org/formats/flow/project/v1alpha2
kind: FlowProject
project: {{id: {service}, version: "1"}}
processes:
  {service}:
    file: processes/{service}.bpmn
    callers: {{machine: {{roles: [counter-intake]}}}}
{decision}
"#
        )
        .into_bytes(),
    );
    files.insert(format!("processes/{service}.bpmn"),format!(r#"<definitions xmlns="http://www.omg.org/spec/BPMN/20100524/MODEL"
      xmlns:flow="urn:registry:flow:1" targetNamespace="urn:example:{service}">
      <process id="{service}" isExecutable="true">
        <startEvent id="start"><extensionElements><flow:request ref="local.incoming"/></extensionElements></startEvent>
        {steps}
      </process></definitions>"#).into_bytes());
    for (name, data) in files {
        let path = root.join(name);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, data).unwrap();
    }
    let p = Project::import_callable(root, supplier, "pause", alias).unwrap();
    let check = load_sources(p.sources().clone()).unwrap().test();
    assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    p
}

async fn exercise(root: &Path, project: Project, db: &str, digest: &str, name: &str, alias: &str) {
    let pkg = root.join("package");
    let approved = project.build(&pkg).unwrap();
    let service = root.join("service.yaml");
    fs::write(&service, "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1\nkind: RStackService\nroles:\n  counter-intake:\n    actorKind: service\n    accessProfiles: {flow: [intake]}\n").unwrap();
    let key = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
    let address = std::net::TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap();
    let path = root.join("runtime.yaml");
    let cfg = json!({
        "apiVersion":"id.registrystack.org/formats/flow/runtime/v1alpha1","kind":"FlowRuntimeConfig",
        "secretProviders":{"environment":{}},
        "database":{"runtimeUrlRef":"secret:env/DATABASE","migrationUrlRef":"secret:env/DATABASE","transport":"loopback-plaintext"},
        "databaseId":name,"institution":"town","package":{"root":pkg,"expectedDigest":approved},
        "service":service,"listener":{"bind":address.to_string(),"tlsTermination":"development-loopback"},
        "authentication":{"issuer":"https://issuer.example/flow","audience":"registry-flow","jwksSource":{"type":"static","documentRef":"secret:env/JWKS"}},
        "clients":{"counter":{"role":"counter-intake","scopes":{"start":"start","read":"read-own","result":"read-result","operator":"read-all"}}},
        "audit":{"hashKeyRef":"secret:env/AUDIT_KEY"},"auditFile":root.join("audit.jsonl"),
        "sweepSeconds":1,"maximumDelaySeconds":30,
        "retention":{"payloadSeconds":3600,"historySeconds":3600,"auditSeconds":86400,"backupSeconds":86400}
    });
    fs::write(&path, cfg.to_string()).unwrap();
    let command = || {
        let mut c = Command::new(RUNTIME);
        c.args(["--posture", "development", "--runtime"])
            .arg(&path)
            .env("DATABASE", db)
            .env("JWKS", json!({"keys":[key.public()]}).to_string())
            .env("AUDIT_KEY", "synthetic-test-audit-key-for-procedures");
        c
    };
    let run = |args: &[&str]| {
        let out = command().args(args).output().unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
        serde_json::from_slice::<Value>(&out.stdout).unwrap()
    };
    let capabilities = run(&["capabilities"]);
    assert_eq!(capabilities["interpreterVersion"], "2.0.0");
    assert_eq!(
        capabilities["requirements"][name]["features"],
        json!(project.plan.composition.as_ref().unwrap().requirements[name].features)
    );
    assert_eq!(capabilities["definitions"][alias], digest);
    run(&["migrate"]);
    let plan = run(&["plan"]);
    assert_eq!(plan["inventory"]["open"], json!([]));
    run(&[
        "apply",
        "--approved-plan",
        plan["planDigest"].as_str().unwrap(),
        "--operator",
        "clerk",
    ]);
    let client = Client::builder()
        .no_proxy()
        .timeout(Duration::from_secs(8))
        .build()
        .unwrap();
    let base = format!("http://{address}");
    let capability = format!("{base}/v1/capabilities");
    let server = start(command(), &capability, &client).await;
    let input = &project.examples["examples/regular.json"].input;
    let request = |process: &str| {
        client
            .post(format!("{base}/v1/flows/{process}/runs"))
            .bearer_auth(access(&key, "start"))
            .header("Idempotency-Key", "example-request")
            .json(input)
            .send()
    };
    let refused = request(alias).await.unwrap();
    assert!(matches!(refused.status().as_u16(), 403 | 404));
    let admitted = request(name).await.unwrap();
    assert_eq!(admitted.status(), 202);
    let admitted = admitted.json::<Admission>().await.unwrap();
    let status = || {
        client
            .get(format!("{base}{}", admitted.status_link))
            .bearer_auth(access(&key, "read result"))
            .send()
    };
    let start_time = Instant::now();
    loop {
        let s = status().await.unwrap().json::<Status>().await.unwrap();
        if s.state == "waiting" {
            break;
        }
        assert!(start_time.elapsed() < Duration::from_secs(35), "{s:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    drop(server);
    let _resumed = start(command(), &capability, &client).await;
    assert_eq!(
        request(name)
            .await
            .unwrap()
            .json::<Admission>()
            .await
            .unwrap(),
        admitted
    );
    let expected = &project.examples["examples/regular.json"].expect;
    loop {
        let s = status().await.unwrap().json::<Status>().await.unwrap();
        if s.state == "completed" {
            assert_eq!(s.outcome.as_deref(), Some(expected.end.as_str()));
            assert_eq!(s.output.as_ref(), Some(&expected.output));
            break;
        }
        assert!(start_time.elapsed() < Duration::from_secs(50), "{s:?}");
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    let (client, conn) = tokio_postgres::connect(db, tokio_postgres::NoTls)
        .await
        .unwrap();
    tokio::spawn(conn);
    let artifacts=client.query_one("SELECT state,(SELECT count(*) FROM registry_flow.flow_effects),
        (SELECT count(*) FROM registry_flow.flow_runs) FROM registry_flow.flow_execution WHERE run_id=$1",
        &[&admitted.run]).await.unwrap();
    assert_eq!(artifacts.get::<_, i64>(1), 0);
    assert_eq!(artifacts.get::<_, i64>(2), 1);
    let state: registry_flow_core::Execution = serde_json::from_value(artifacts.get(0)).unwrap();
    let mut calls = Vec::new();
    for completion in state
        .completed
        .values()
        .filter(|c| c.occurrence.step == "notice" && !c.occurrence.scope.is_empty())
    {
        calls.push(completion.occurrence.example_path());
    }
    calls.sort();
    if name == "assessment" {
        assert_eq!(calls, ["notice/notice"])
    } else {
        assert_eq!(calls, ["collect/notice", "return_item/notice"])
    }
    println!(
        "{name}  {}  {digest}  {approved}  one admission, {} waits, zero sends, end {}",
        sha256_uri(&fs::read(RUNTIME).unwrap()),
        calls.len(),
        expected.end
    );
}

#[tokio::test]
async fn two_separate_ledgers_share_a_reviewed_wait() {
    registry_platform_crypto::tls::install_default_provider().unwrap();
    let first = std::env::var("FLOW_TEST_DATABASE_URL").unwrap();
    let second = std::env::var("FLOW_TEST_SECOND_DATABASE_URL").unwrap();
    assert_ne!(first, second);
    let root = tempfile::tempdir().unwrap();
    let supplier = root.path().join("wait.flowpkg");
    let digest = load(SUPPLIER).unwrap().export_callable(&supplier).unwrap();
    let binary = sha256_uri(&fs::read(RUNTIME).unwrap());
    for (name, alias, db) in [
        ("assessment", "publication", first),
        ("library", "circulation", second),
    ] {
        let base = root.path().join(name);
        let project = customer(&base.join("project"), name, alias, &supplier);
        exercise(&base, project, &db, &digest, name, alias).await;
        assert_eq!(sha256_uri(&fs::read(RUNTIME).unwrap()), binary);
    }
}

#[path = "hosted_procedures/handover.rs"]
mod handover;
