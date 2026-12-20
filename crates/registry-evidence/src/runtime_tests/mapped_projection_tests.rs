// SPDX-License-Identifier: Apache-2.0

//! One synthetic source response exercises a join, each and a mapped value
//! before the existing minimum-disclosure assertion can be signed.
use super::*;
use registry_platform_config::sha256_uri;

pub(super) const LOOKUP: &str = r#"fn adult_lookup(exchange) {
    if exchange.body.total != 1 { return #{lookup: "unresolved"}; }
    #{lookup: "matched", facts: exchange.body.snapshot}
}"#;

pub(super) fn native_schema() -> Vec<u8> {
    let rows = |key: &str| {
        json!({"type":"array","maxItems":4,"items":{
        "type":"object","additionalProperties":false,"required":["id",key],
        "properties":{"id":{"type":"string"},(key):{"type":"string"}}}})
    };
    serde_json::to_vec(&json!({"type":"object","additionalProperties":false,
        "required":["events","classes"],"properties":{"events":rows("classId"),"classes":rows("code")}})).unwrap()
}

#[derive(Clone, Copy)]
pub(super) enum Review {
    Original,
    Repinned,
    ChangedTable,
    Stale,
    ChangedScript,
}

impl Review {
    pub(super) fn tables(self) -> Value {
        let code = if matches!(self, Self::ChangedTable) {
            "other"
        } else {
            "eligible"
        };
        json!([{"id":"categories","entries":{"yes":code,"no":"ineligible"}}])
    }

    pub(super) fn install(self, root: &Path, source: &mut Value) {
        let model = json!({
            "apiVersion":registry_adapter_core::ADAPTER_MAPPING_API_VERSION,
            "kind":"AdapterMapping",
            "mapping":{"id":"events","target":"evidence","targetSchema":"facts.json",
                "script":"events.rhai","entrypoint":"project_facts"},
            "joins":[{"from":"events","with":"classes","as":"matched","type":"inner",
                "cardinality":"many-to-one","requireAll":"left","on":[{"left":"classId","right":"id"}]}],
            "assignments":[{"target":"events","each":{"from":"events","uniqueBy":"id",
                "assignments":[{"target":"category","from":"matched.code","codeMap":"categories"}]}}]
        });
        let schema = json!({"$id":"https://fixture.example/events/v1/schema.json",
            "type":"object","additionalProperties":false,"required":["events"],
            "properties":{"events":{"type":"array","minItems":1,"maxItems":4,
                "items":{"type":"object","additionalProperties":false,"required":["category"],
                    "properties":{"category":{"type":"string"}}}}}});
        let mut bytes = serde_json::to_vec(&model).unwrap();
        let parsed = serde_json::from_value(model).unwrap();
        let mut script = registry_adapter_core::generate(
            &parsed,
            &schema,
            "events.mapping.yaml",
            &sha256_uri(&serde_json::to_vec(&parsed).unwrap()),
        )
        .unwrap();
        if matches!(self, Self::ChangedScript) {
            script.push('\n');
        }
        if matches!(self, Self::Repinned) {
            bytes.push(b'\n');
        }
        let digest = sha256_uri(&bytes);
        if matches!(self, Self::Stale) {
            bytes.push(b'\n');
        }
        source["posture"] = json!("record-transformed");
        source["projection"] = json!({"script":"derivations/events.rhai",
            "digest":sha256_uri(script.as_bytes()),"entrypoint":"project_facts",
            "mapping":{"file":"derivations/events.mapping.yaml","digest":digest}});
        fs::rename(
            root.join(source["factSchema"].as_str().unwrap()),
            root.join("schemas/facts.json"),
        )
        .unwrap();
        source["factSchema"] = json!("schemas/facts.json");
        fs::write(
            root.join("schemas/facts.json"),
            serde_json::to_vec(&schema).unwrap(),
        )
        .unwrap();
        fs::write(root.join("derivations/events.rhai"), script).unwrap();
        fs::write(root.join("derivations/events.mapping.yaml"), bytes).unwrap();
        fs::write(root.join("derivations/adult-status.rhai"), r#"fn derive(facts, selectors, context) {
            [#{concept_id:"urn:example:fixture:concept:adult-status",
               value:facts.events.len == 2 && facts.events[0].category == "ineligible" && facts.events[1].category == "eligible"}]
        }"#).unwrap();
    }
}

fn fixture(server: &MockServer, review: Review) -> PreparedFixture {
    prepare_fixture_with_pack_variant(
        "subject-binding-secret-canary-32-bytes-minimum",
        &server.uri(),
        &FixtureCeilings::deployment_defaults(),
        AcceptancePackVariant::MappedProjection(review),
        |_| {},
    )
}

#[tokio::test]
async fn only_a_complete_mapped_snapshot_can_reach_the_signer() {
    let server = MockServer::start().await;
    let prepared = fixture(&server, Review::Original);
    let mut runtime =
        EvidenceRuntime::initialize_with_authenticator(&prepared.runtime_path, authenticator())
            .await
            .unwrap();
    let signer = Arc::new(FailOnNthSignatureSigner {
        delegate: LocalJwkSigner::new(PrivateJwk::parse(EVIDENCE_PRIVATE_JWK).unwrap()).unwrap(),
        calls: AtomicUsize::new(0),
        fail_at: usize::MAX,
    });
    runtime.replace_signer_for_test(
        EvidenceSigner::initialize(signer.clone(), EVIDENCE_KEY_ID)
            .await
            .unwrap(),
    );
    let startup_calls = signer.calls.load(Ordering::Acquire);
    let request = adult_request();
    for (last, success) in [("private-unknown", false), ("yes", true)] {
        mount_named_adult_source(
            &server,
            "Amina",
            json!({"total":1,"snapshot":{
                "events":[{"id":"first","classId":"a"},{"id":"last","classId":"b"}],
                "classes":[{"id":"b","code":last},{"id":"a","code":"no"}]
            }}),
        )
        .await;
        let answer = runtime
            .evaluate("operation-mapped-projection", &access_token(None), &request)
            .await;
        let audit = fs::read_to_string(&prepared.audit_path).unwrap();
        assert!(!audit.contains("private-unknown"));
        assert_eq!(server.received_requests().await.unwrap().len(), 1);
        assert_eq!(
            signer.calls.load(Ordering::Acquire),
            startup_calls + usize::from(success)
        );
        if success {
            let bytes = serde_json::to_vec(&answer.unwrap()).unwrap();
            let evidence = verify_flattened_jws(
                &bytes,
                runtime.jwks(),
                &verification_policy(&runtime, &request, &bytes),
            )
            .unwrap();
            assert_eq!(evidence.supported_values.len(), 1);
            assert_eq!(
                evidence.supported_values[0].value,
                PublicValue::Boolean(true)
            );
            assert_minimized_payload(&bytes);
            assert_eq!(audit.matches("\"phase\":\"disclosure-release\"").count(), 1);
        } else {
            assert_eq!(
                answer.unwrap_err().problem(),
                ProblemCode::DependencyUnavailable
            );
            assert!(!audit.contains("disclosure-release"));
            assert!(audit.contains("access-attempt"));
        }
        server.verify().await;
        server.reset().await;
    }
}

#[tokio::test]
async fn the_mapping_and_tables_are_governed_requirement_dependencies() {
    let server = MockServer::start().await;
    let load = |review| crate::bundle::Bundle::load(fixture(&server, review).bundle_root);
    let original = load(Review::Original).unwrap();
    for review in [Review::Repinned, Review::ChangedTable] {
        let changed = load(review).unwrap();
        assert_ne!(original.package_digest(), changed.package_digest());
        let id = adult_request().requirement;
        assert_ne!(
            original.configuration_revision(&id),
            changed.configuration_revision(&id)
        );
    }
    for review in [Review::Stale, Review::ChangedScript] {
        assert!(load(review).is_err());
    }
    assert!(server.received_requests().await.unwrap().is_empty());
}
