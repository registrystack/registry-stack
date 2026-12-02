// SPDX-License-Identifier: Apache-2.0

use registry_platform_config::service_roles::{self, decode_role_document};

use super::*;

const ISSUER: &str = "https://issuer.example.test";
const PROFILE: &str = "fixture-reader";
const AUDIENCE: &str = "urn:fixture:owner";

fn parse(bytes: &[u8]) -> Value {
    serde_json::from_slice(bytes).expect("owner artifact is JSON")
}

fn casework_generator_envelope() -> Value {
    let contract = parse(include_bytes!(
        "../../../../products/casework/contracts/cli/report.schema.json"
    ));
    let properties = contract["oneOf"]
        .as_array()
        .unwrap()
        .iter()
        .find(|branch| branch["properties"]["command"]["const"] == "generate-identity-facts")
        .expect("Casework's maintained schema names the facts writer")
        .get("properties")
        .unwrap();
    json!({
        "kind": properties["kind"]["const"],
        "apiVersion": properties["apiVersion"]["const"],
        "command": properties["command"]["const"],
    })
}

#[test]
fn offline_role_checks_match_the_nine_owner_contracts() {
    // The envelopes are read from owner artifacts. The facts and the related
    // role assignment are synthetic so this matrix runs without owner tools.
    let owners = [
        (
            Product::Adapter,
            Some(parse(include_bytes!(
                "../../../../products/adapter/examples/formats/ctl-report.json"
            ))),
        ),
        (
            Product::Breg,
            Some(parse(include_bytes!(
                "../../../../products/breg/examples/formats/ctl-report.json"
            ))),
        ),
        (Product::Casework, Some(casework_generator_envelope())),
        (
            Product::Coordinator,
            Some(parse(include_bytes!(
                "../../../../products/coordinator/examples/formats/ctl-report.json"
            ))),
        ),
        (
            Product::Documents,
            Some(parse(include_bytes!(
                "../../../../products/documents/examples/formats/ctl-report.json"
            ))),
        ),
        (
            Product::Evidence,
            Some(parse(include_bytes!(
                "../../../../products/evidence/examples/formats/ctl-report.json"
            ))),
        ),
        (
            Product::Messaging,
            Some(parse(include_bytes!(
                "../../../../products/messaging/examples/formats/ctl-report.json"
            ))),
        ),
        (
            Product::Scheduling,
            Some(parse(include_bytes!(
                "../../../../products/scheduling/examples/formats/ctl-report.json"
            ))),
        ),
        (Product::Render, None),
    ];
    for (product, report) in owners {
        let facts =
            if product == Product::Breg {
                breg_explanation(&json!({
                "claimContract": {"principalClaims": ["sub"], "directClaims": {}},
                "recordTypes": [{"profiles": [{
                    "id": PROFILE, "requiredScopes": ["records:read"], "principalClaim": "sub"
                }]}],
                "statisticalDatasets": [], "actions": {"actions": []},
            }), ISSUER, AUDIENCE).unwrap().facts
            } else {
                let facts = json!({
                    "apiVersion": "id.registrystack.org/formats/platform/identity-facts/v1",
                    "kind": "PlatformIdentityFacts",
                    "product": product.name(),
                    "issuer": ISSUER,
                    "audience": AUDIENCE,
                    "allowedClients": ["fixture-client"],
                    "accessProfiles": [{"id": PROFILE, "scopes": ["records:read"]}]
                });
                identity_facts::read("facts.yaml", &serde_json::to_vec(&facts).unwrap())
                    .expect("the product facts decode on the native typed reader")
            };
        validate_facts_context(&facts, product, ISSUER, AUDIENCE).unwrap();
        assert!(
            validate_facts_context(&facts, product, "https://stale.example.test", AUDIENCE)
                .is_err(),
            "{} outdated issuer",
            product.name(),
        );
        assert!(
            validate_facts_context(&facts, product, ISSUER, "urn:stale").is_err(),
            "{} outdated audience",
            product.name(),
        );
        if let Some(report) = report {
            check_receipt_and_drift(report, product, &facts);
        } else {
            assert!(
                validate_offline_report(&Value::Null, product, "generate", true)
                    .unwrap_err()
                    .to_string()
                    .contains("has no JSON owner identity facts receipt")
            );
        }

        let service = |profile| {
            json!({
                "apiVersion": service_roles::API_VERSION,
                "kind": service_roles::KIND,
                "roles": {"fixture-role": {
                    "actorKind": "human",
                    "accessProfiles": {(product.name()): [profile]}
                }}
            })
        };
        let decode_service = |profile| {
            decode_role_document(
                "service.yaml",
                &serde_json::to_vec(&service(profile)).unwrap(),
            )
            .expect("the authored service roles decode")
        };
        let has_profile = |name: &str, profile: &str| {
            (name == facts.product).then(|| {
                facts
                    .access_profiles
                    .iter()
                    .any(|entry| entry.id == profile)
            })
        };
        let assigned = BTreeSet::from(["fixture-role"]);
        decode_service(PROFILE)
            .validate_references(&assigned, has_profile)
            .unwrap();
        let failure = decode_service("absent-profile")
            .validate_references(&assigned, has_profile)
            .unwrap_err();
        let [diagnostic] = failure.diagnostics() else {
            panic!("expected one assignment diagnostic for {}", product.name());
        };
        assert_eq!(diagnostic.code, "identity.deployment.unknown-profile");
        assert_eq!(
            diagnostic.path,
            format!("/roles/fixture-role/accessProfiles/{}", product.name())
        );
    }
}

fn check_receipt_and_drift(mut report: Value, product: Product, facts: &IdentityFacts) {
    // Casework derives its command from the exact selected schema branch.
    if product != Product::Casework {
        report["command"] = json!(if product == Product::Breg {
            "explain"
        } else {
            "generate identity-facts"
        });
    }
    report["ok"] = json!(true);
    report["status"] = json!(if product == Product::Coordinator {
        "generated"
    } else {
        "complete"
    });
    let command = if product == Product::Breg {
        "explain"
    } else {
        "generate"
    };
    validate_offline_report(&report, product, command, true).unwrap_or_else(|error| {
        panic!(
            "{} report differs from the owner artifact: {error}",
            product.name()
        )
    });

    let mut incomplete = report.clone();
    incomplete.as_object_mut().unwrap().remove("ok");
    assert!(validate_offline_report(&incomplete, product, command, true).is_err());
    let mut old = report.clone();
    old["apiVersion"] = json!("id.registrystack.org/formats/stale/report/v1");
    assert!(validate_offline_report(&old, product, command, true).is_err());

    if product != Product::Breg {
        let output = Path::new("/fixture/facts.yaml");
        report["output"] = json!(output);
        report["product"] = json!(product.name());
        report["accessProfiles"] = json!(facts.access_profiles.len());
        report["claims"] = json!(facts.claims.len());
        report["assertionIssuers"] = json!(facts.assertion_issuers.len());
        validate_written_facts(product, &report, output, facts).unwrap();
        report["output"] = json!("/stale/facts.yaml");
        assert!(validate_written_facts(product, &report, output, facts).is_err());
    }
}
