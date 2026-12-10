//! A holder-presented definition's comparison fields agree with the subject
//! link its wallet presentation config states, checked when the project
//! compiles against the pack closure that pins the config.

use registry_evidence_authoring::{compile, project};
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

const HOLDER_PRESENTED: &str = "/assertionDefinitions/name-match/acquisition/holderPresented";

fn project_value(comparison: Option<Value>) -> Value {
    let mut holder_presented = json!({"source": "presented", "lookups": ["wallet-session"]});
    if let Some(Value::Object(members)) = comparison {
        holder_presented
            .as_object_mut()
            .expect("the block is an object")
            .extend(members);
    }
    json!({
        "project": {"id": "holder-presented-link", "version": "1"},
        "lookups": {"wallet-session": {"maximumAggregateBytes": 512, "fields": {
            "session-reference": {"type": "string", "minimumBytes": 1, "maximumBytes": 128},
            "expected-name": {"type": "string", "minimumBytes": 1, "maximumBytes": 256}
        }}},
        "derivations": {"derive": {"interface": "assertion-derive/v1", "source": "functions/derive.rhai"}},
        "sources": {"presented": {
            "pack": {"id": "wallet-session", "version": "1"},
            "route": "identity",
            "connection": "wallet-verifier",
            "inputs": {"reference": {"selector": {"role": "subject", "profile": "wallet-session", "field": "session-reference"}}},
            "acquisitionPosture": "record-transformed"
        }},
        "assertionDefinitions": {"name-match": {
            "question": "Does the presented name match?",
            "semantics": {"requirement": "urn:example:requirement:name-match", "kind": "criterion", "evidenceType": "urn:example:evidence:name-match", "referenceFrameworks": ["urn:example:framework"]},
            "purpose": "identity-match",
            "grantCeiling": {"authorities": ["organizational"], "actorKinds": ["service"], "valueOrigins": ["request"], "audiences": ["urn:example:audience"]},
            "subjects": [{"role": "subject", "selectors": ["wallet-session"]}],
            "acquisition": {"holderPresented": holder_presented},
            "derive": {"derivation": "derive"},
            "outputs": {"matched": {"concept": "urn:example:concept:matched", "type": "boolean"}},
            "validitySeconds": 300,
            "subjectBinding": "audience-scoped",
            "representations": ["signed-jws"]
        }}
    })
}

fn attribute_match_comparison(claim: &str) -> Value {
    json!({
        "comparedClaim": claim,
        "comparedSelector": {"role": "subject", "profile": "wallet-session", "field": "expected-name"},
        "normalisationProfile": "name-match-v1"
    })
}

fn scripts() -> BTreeMap<String, String> {
    BTreeMap::from([(
        "functions/derive.rhai".to_owned(),
        "fn derive(facts, selectors, context) { [#{output: \"matched\", value: facts.matched}] }"
            .to_owned(),
    )])
}

fn wallet_config(subject_link: &str, disclosed_claims: &[&str]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "policyId": "identity-match",
        "disclosedClaims": disclosed_claims,
        "subjectLink": subject_link
    }))
    .expect("the config renders")
}

/// A pack whose `identity` source route reaches the wallet endpoint through a
/// `direct:` route and a `choice` branch, beside a wallet endpoint the route
/// never reaches. Only the reached endpoint's config is read.
fn checked_route(reached_config: Vec<u8>) -> compile::CheckedPackRoute {
    let inputs_schema = json!({
        "type": "object", "additionalProperties": false, "required": ["reference"],
        "properties": {"reference": {"type": "string", "minLength": 1, "maxLength": 128}}
    });
    let facts_schema = json!({
        "type": "object", "additionalProperties": false, "required": ["matched"],
        "properties": {"matched": {"type": "boolean"}}
    });
    let inputs_bytes = serde_json::to_vec(&inputs_schema).unwrap();
    let facts_bytes = serde_json::to_vec(&facts_schema).unwrap();
    let unreached_config = b"not json".to_vec();
    let pack_bytes = serde_json::to_vec(&json!({
        "apiVersion": "id.registrystack.org/formats/adapter/pack/v1alpha1",
        "kind": "AdapterPack",
        "id": "wallet-session",
        "version": "1",
        "testedVersions": [],
        "endpoints": [
            {"id": "identity-match", "component": "http", "hostProtocol": {
                "id": "wallet-presentation-v1",
                "config": {"path": "protocols/identity.json", "digest": sha256_uri(&reached_config)}
            }},
            {"id": "unreached", "component": "http", "hostProtocol": {
                "id": "wallet-presentation-v1",
                "config": {"path": "protocols/unreached.json", "digest": sha256_uri(&unreached_config)}
            }}
        ],
        "sourceRoutes": [{
            "id": "identity",
            "evidence": {
                "inputsSchema": {"path": "schemas/inputs.json", "digest": sha256_uri(&inputs_bytes)},
                "factsSchema": {"path": "schemas/facts.json", "digest": sha256_uri(&facts_bytes)}
            },
            "steps": [{"to": {"uri": "direct:read"}}]
        }],
        "routes": [{
            "id": "read",
            "from": {"uri": "direct:read"},
            "steps": [{"choice": {"when": [{"steps": [
                {"to": {"uri": "http:identity-match", "parameters": {"httpMethod": "POST"}}}
            ]}]}}]
        }]
    }))
    .unwrap();
    compile::CheckedPackRoute {
        pack: project::PackReference {
            id: LocalId::new("wallet-session").expect("pack id"),
            version: "1".to_owned(),
        },
        route: LocalId::new("identity").expect("route id"),
        digest: sha256_uri(&pack_bytes),
        inputs_schema,
        facts_schema,
        acquisition_posture: project::AcquisitionPosture::RecordTransformed,
        pack_bytes,
        artifacts: BTreeMap::from([
            ("schemas/inputs.json".to_owned(), inputs_bytes),
            ("schemas/facts.json".to_owned(), facts_bytes),
            ("protocols/identity.json".to_owned(), reached_config),
            ("protocols/unreached.json".to_owned(), unreached_config),
        ]),
    }
}

fn sha256_uri(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for byte in digest {
        use std::fmt::Write as _;
        write!(&mut hex, "{byte:02x}").unwrap();
    }
    format!("sha256:{hex}")
}

fn compile_with(comparison: Option<Value>, config: Vec<u8>) -> Result<(), Vec<(String, String)>> {
    let project: project::EvidenceProject =
        serde_json::from_value(project_value(comparison)).expect("the project parses");
    compile::compile_with_pack_routes(&project, &scripts(), &[checked_route(config)])
        .map(drop)
        .map_err(|findings| {
            findings
                .into_iter()
                .map(|finding| (finding.code.to_owned(), finding.field.to_json_pointer()))
                .collect()
        })
}

#[test]
fn an_attribute_match_config_with_a_comparison_on_a_disclosed_claim_compiles() {
    compile_with(
        Some(attribute_match_comparison("name")),
        wallet_config("attribute-match", &["name", "birthdate"]),
    )
    .unwrap_or_else(|findings| panic!("{findings:?}"));
}

#[test]
fn a_possession_config_without_a_comparison_compiles() {
    compile_with(None, wallet_config("possession", &[]))
        .unwrap_or_else(|findings| panic!("{findings:?}"));
}

#[test]
fn an_attribute_match_config_requires_the_comparison_fields() {
    let findings = compile_with(None, wallet_config("attribute-match", &["name"]))
        .expect_err("attribute-match without a comparison is refused");
    assert_eq!(
        findings,
        vec![(
            "comparison-attribute-match-fields".to_owned(),
            format!("{HOLDER_PRESENTED}/comparedClaim")
        )]
    );
}

#[test]
fn the_compared_claim_must_be_one_the_config_discloses() {
    let findings = compile_with(
        Some(attribute_match_comparison("family_name")),
        wallet_config("attribute-match", &["name"]),
    )
    .expect_err("an undisclosed compared claim is refused");
    assert_eq!(
        findings,
        vec![(
            "comparison-claim-undisclosed".to_owned(),
            format!("{HOLDER_PRESENTED}/comparedClaim")
        )]
    );
}

#[test]
fn a_possession_config_takes_no_comparison_fields() {
    let findings = compile_with(
        Some(attribute_match_comparison("name")),
        wallet_config("possession", &["name"]),
    )
    .expect_err("a comparison under possession is refused");
    assert_eq!(
        findings,
        vec![(
            "comparison-possession-fields".to_owned(),
            format!("{HOLDER_PRESENTED}/comparedClaim")
        )]
    );
}

#[test]
fn a_reached_config_without_a_readable_subject_link_is_refused() {
    for config in [
        b"not json".to_vec(),
        serde_json::to_vec(&json!({"disclosedClaims": ["name"]})).unwrap(),
        serde_json::to_vec(&json!({"subjectLink": "fuzzy", "disclosedClaims": []})).unwrap(),
        serde_json::to_vec(&json!({"subjectLink": "possession", "disclosedClaims": [1]})).unwrap(),
    ] {
        let findings =
            compile_with(None, config).expect_err("an unreadable subject link is refused");
        assert_eq!(
            findings,
            vec![(
                "comparison-protocol-config".to_owned(),
                format!("{HOLDER_PRESENTED}/source")
            )]
        );
    }
}
