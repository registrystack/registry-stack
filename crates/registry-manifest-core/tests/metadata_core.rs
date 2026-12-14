// SPDX-License-Identifier: Apache-2.0

mod support;

use registry_manifest_core::{
    compile_manifest, compute_evidence_pack_policy_hash, compute_policy_hash, render_base_dcat,
    render_breg_dcat_ap, render_catalog, render_cpsv_ap, render_dataset_policy_document,
    render_dcat_profile, render_entity_schema_draft_2020_12, render_evidence_offering,
    render_form_schema_draft_2020_12, render_ogc_records_items, render_policy_collection,
    render_shacl, validate_manifest, verify_evidence_pack_policy_hash, CodelistConcept,
    CodelistManifest, CompiledMetadata, LocalizedText, MetadataError, MetadataManifest,
    ProfileClaim, ValidationCondition, ODRL_ENFORCEMENT_PROFILE, SUPPORTED_ODRL_ENFORCEMENT_TERMS,
};
use serde_json::{json, Value};

#[test]
fn as_needed_update_frequency_maps_to_eu_as_needed_iri() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: as-needed-freq
  baseUrl: https://data.example.test
  title: As Needed Frequency
  publisher:
    name: Publisher
  applicationProfiles:
    - id: bregdcat-ap
      version: "3.0.0"
datasets:
  - id: dataset
    title: Dataset
    updateFrequency: as-needed
    entities: []
codelists: []
"#,
    )
    .expect("manifest parses");

    let compiled = compile_manifest(&manifest).expect("compile");
    let breg = render_breg_dcat_ap(&compiled);
    assert_eq!(
        breg["dcat:dataset"][0]["dcterms:accrualPeriodicity"],
        json!("http://publications.europa.eu/resource/authority/frequency/AS_NEEDED"),
        "as-needed update frequency must map to EU frequency/AS_NEEDED, not UNKNOWN"
    );
}

fn dataset_manifest(dataset_members: &str) -> String {
    format!(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: protocol-words
  baseUrl: https://data.example.test
  title: Protocol Words
  publisher:
    name: Publisher
  applicationProfiles:
    - id: bregdcat-ap
      version: "3.0.0"
datasets:
  - id: dataset
    title: Dataset
{dataset_members}
    entities: []
codelists: []
"#
    )
}

#[test]
fn multi_word_dataset_values_are_kebab_case() {
    let manifest: MetadataManifest = support::from_yaml(&dataset_manifest(
        "    accessRights: non-public\n    updateFrequency: as-needed\n    status: under-development",
    ))
    .expect("kebab-case values parse");
    let compiled = compile_manifest(&manifest).expect("compile");
    let catalog = render_catalog(&compiled);
    assert_eq!(catalog["datasets"][0]["access_rights"], json!("non-public"));
    assert_eq!(
        catalog["datasets"][0]["update_frequency"],
        json!("as-needed")
    );
}

#[test]
fn snake_case_dataset_values_are_refused_naming_the_kebab_word() {
    for (member, old, new) in [
        ("accessRights", "non_public", "non-public"),
        ("updateFrequency", "as_needed", "as-needed"),
        ("status", "under_development", "under-development"),
    ] {
        let error = support::from_yaml(&dataset_manifest(&format!("    {member}: {old}")))
            .expect_err("the snake_case spelling is refused");
        assert!(
            error.to_string().contains(&format!("`{new}`")),
            "{member}: the refusal must name {new}; got {error}"
        );
    }
}

fn fixture(path: &str) -> MetadataManifest {
    let raw = match path {
        "example-civil-registration" => EXAMPLE_CIVIL_REGISTRATION_FIXTURE,
        "example-social-benefits" => EXAMPLE_SOCIAL_BENEFITS_FIXTURE,
        "example-person-schema" => EXAMPLE_PERSON_SCHEMA_FIXTURE,
        "example-benefits-sync" => EXAMPLE_BENEFITS_SYNC_FIXTURE,
        other => panic!("unknown fixture: {other}"),
    };
    support::from_yaml(raw).expect("fixture parses")
}

fn service_first_fixture() -> MetadataManifest {
    support::from_yaml(include_str!(
        "../../../products/manifest/fixtures/cpsv-ap/health-linked-child-support.metadata.yaml"
    ))
    .expect("service-first fixture parses")
}

fn assert_matches_golden(label: &str, actual: &Value, expected: &str) {
    let expected: Value = serde_json::from_str(expected).expect("golden fixture parses");
    assert_eq!(actual, &expected, "{label} golden fixture mismatch");
}

fn minimal_manifest() -> MetadataManifest {
    support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: validation-regression
  baseUrl: https://registry.example.test
  title: Validation Regression
  publisher:
    name: Publisher
datasets: []
codelists: []
"#,
    )
    .expect("minimal manifest parses")
}

#[test]
fn validate_manifest_rejects_unsupported_core_schema_version() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: validation-regression
  baseUrl: https://registry.example.test
  title: Validation Regression
  publisher:
    name: Publisher
datasets: []
codelists: []
"#;
    let mut manifest: MetadataManifest = support::from_yaml(raw).expect("manifest parses");

    manifest.api_version = "id.registrystack.org/formats/manifest/metadata/v0".to_owned();
    let error = validate_manifest(&manifest).expect_err("unsupported core schema_version rejected");

    assert!(
        matches!(error, MetadataError::VersionUnsupported),
        "expected VersionUnsupported, got {error:?}"
    );
    assert_eq!(
        error.to_string(),
        "metadata.manifest.version_unsupported",
        "unexpected rejection message: {error}"
    );
}

/// Unrecognized keys are rejected everywhere in a metadata manifest, not
/// silently ignored: see ticket #249. Each case below carries exactly one
/// unknown `x_post_beta_*` key at a different nesting depth, and each must
/// independently fail deserialization naming that key.
#[test]
fn post_beta_unknown_manifest_fields_are_rejected() {
    let cases = [
        (
            "manifest root",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
x_post_beta_manifest_note: ignored by beta readers
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
datasets: []
codelists: []
"#,
            "x_post_beta_manifest_note",
        ),
        (
            "catalog",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  x_post_beta_catalog_hint: optional future catalog metadata
  publisher:
    name: Publisher
datasets: []
codelists: []
"#,
            "x_post_beta_catalog_hint",
        ),
        (
            "catalog.publisher",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
    x_post_beta_publisher_hint: optional future publisher metadata
datasets: []
codelists: []
"#,
            "x_post_beta_publisher_hint",
        ),
        (
            "datasets[]",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    x_post_beta_dataset_hint: optional future dataset metadata
    entities: []
codelists: []
"#,
            "x_post_beta_dataset_hint",
        ),
        (
            "datasets[].entities[]",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
        x_post_beta_entity_hint: optional future entity metadata
codelists: []
"#,
            "x_post_beta_entity_hint",
        ),
        (
            "datasets[].entities[].fields[]",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
        fields:
          - name: id
            type: string
            x_post_beta_field_hint: optional future field metadata
codelists: []
"#,
            "x_post_beta_field_hint",
        ),
        (
            "datasets[].evidenceOfferings[].issuingAuthority",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
evidenceTypes:
  - id: eligibility-evidence
    title: Eligibility Evidence
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
    evidenceOfferings:
      - id: eligibility
        title: Eligibility
        evidenceType: eligibility-evidence
        issuingAuthority:
          id: authority
          name: Authority
          country: ZZ
          x_post_beta_authority_hint: optional future authority metadata
        entity: person
        lookupKeys: [id]
        access:
          kind: registry-evidence
          ruleset: exact
codelists: []
"#,
            "x_post_beta_authority_hint",
        ),
        (
            "datasets[].evidenceOfferings[].access",
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: extension-policy
  baseUrl: https://registry.example.test
  title: Extension Policy
  publisher:
    name: Publisher
evidenceTypes:
  - id: eligibility-evidence
    title: Eligibility Evidence
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
    evidenceOfferings:
      - id: eligibility
        title: Eligibility
        evidenceType: eligibility-evidence
        issuingAuthority:
          id: authority
          name: Authority
          country: ZZ
        entity: person
        lookupKeys: [id]
        access:
          kind: registry-evidence
          ruleset: exact
          x_post_beta_access_hint: optional future access metadata
codelists: []
"#,
            "x_post_beta_access_hint",
        ),
    ];

    for (site, raw, hint_key) in cases {
        let error = support::from_yaml(raw).expect_err(&format!(
            "{site} unknown key must be rejected, got: parsed ok"
        ));
        assert!(
            error.to_string().contains(hint_key),
            "{site} error should name `{hint_key}`, got: {error}"
        );
    }
}

#[test]
fn runtime_only_manifest_fields_are_rejected_before_unknown_fields_are_ignored() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: runtime-only-direct-parse
  baseUrl: https://registry.example.test
  title: Runtime-only Direct Parse
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
        source: people_table
codelists: []
"#;
    let error = support::from_yaml(raw)
        .expect_err("runtime-only keys are rejected during manifest parsing");

    assert!(
        error.to_string().contains("runtime-only keys"),
        "unexpected parse error: {error}"
    );
    assert!(
        error.to_string().contains("source"),
        "runtime key should be named in parse error: {error}"
    );
}

#[test]
fn secret_bearing_unknown_manifest_fields_are_rejected_before_unknown_fields_are_ignored() {
    for key in [
        "client_secret",
        "password",
        "credential",
        "credentials",
        "api_key",
        "private_key",
        "token",
        "secret",
        "secret_key",
        "credential_env",
        "password_env",
        "client_secret_env",
        "api_key_env",
        "private_key_env",
        "access_token_env",
        "secretKey",
        "clientCredential",
        "partnerCredential",
        "credential1",
        "credentials1",
        "clientCredential1",
        "partnerCredential1",
        "password1",
        "token1",
        "passwordEnv",
        "clientSecretEnv",
        "apiKeyEnv",
    ] {
        let raw = format!(
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
{key}: leaked
catalog:
  id: secret-bearing-direct-parse
  baseUrl: https://registry.example.test
  title: Secret-bearing Direct Parse
  publisher:
    name: Publisher
datasets: []
codelists: []
"#
        );
        let error = support::from_yaml(&raw)
            .expect_err("secret-bearing keys are rejected during manifest parsing");

        assert!(
            error.to_string().contains("secret-bearing keys"),
            "unexpected parse error for {key}: {error}"
        );
        assert!(
            error.to_string().contains(key),
            "secret-bearing key should be named in parse error for {key}: {error}"
        );
    }
}

#[test]
fn secret_bearing_extension_map_keys_are_rejected() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: secret-bearing-extension
  baseUrl: https://registry.example.test
  title: Secret-bearing Extension
  publisher:
    name: Publisher
evaluationProfiles:
  - id: eligibility_profile
    ruleset: eligibility-rules-v1
    claimId: eligibility
    subjectIdType: national_id
    evidencePack:
      sourceBasis:
        partnerCredentials:
          username: partner
          password: leaked
datasets: []
codelists: []
"#;
    let error = support::from_yaml(raw)
        .expect_err("secret-bearing extension keys are rejected during manifest parsing");

    assert!(
        error.to_string().contains("secret-bearing keys"),
        "unexpected parse error: {error}"
    );
    assert!(
        error.to_string().contains("partnerCredentials"),
        "extension key should be named in parse error: {error}"
    );
    assert!(
        error.to_string().contains("password"),
        "nested secret key should be named in parse error: {error}"
    );
}

#[test]
fn runtime_only_rejection_covers_representative_product_configs() {
    let cases = [
        (
            "relay",
            r#"
datasets:
  - id: civil
    title: Civil Registry
    entities:
      - name: person
        table: people
        fields: []
codelists: []
"#,
            "table",
        ),
        (
            "notary",
            r#"
datasets: []
evidenceTypes:
  - id: birth-record
    title: Birth Record
    source_connections:
      civil:
        baseUrl: http://registry-service:8080
codelists: []
"#,
            "source_connections",
        ),
        (
            "governed",
            r#"
config_trust:
  antirollback_state_path: state/config-antirollback.json
  local_approval_state_path: state/config-approvals.json
datasets: []
codelists: []
"#,
            "config_trust",
        ),
    ];

    for (label, body, expected_key) in cases {
        let raw = format!(
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: runtime-only-{label}
  baseUrl: https://registry.example.test
  title: Runtime-only {label}
  publisher:
    name: Publisher
{body}
"#
        );
        let error = match support::from_yaml(&raw) {
            Ok(_) => panic!("{label} runtime-only config parsed"),
            Err(error) => error,
        };

        assert!(
            error.to_string().contains("runtime-only keys"),
            "{label} should fail with runtime-only key error, got: {error}"
        );
        assert!(
            error.to_string().contains(expected_key),
            "{label} should name {expected_key}, got: {error}"
        );
    }
}

fn manifest_with_body(body: &str) -> MetadataManifest {
    support::from_yaml(&format!(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: validation-regression
  baseUrl: https://registry.example.test
  title: Validation Regression
  publisher:
    name: Publisher
{body}
"#
    ))
    .expect("manifest parses")
}

fn yaml_items(count: usize, mut item: impl FnMut(usize) -> String) -> String {
    (0..count).map(&mut item).collect::<Vec<_>>().join("")
}

fn yaml_uri_list(count: usize, indent: usize) -> String {
    let spaces = " ".repeat(indent);
    yaml_items(count, |index| {
        format!("{spaces}- https://example.test/terms/{index}\n")
    })
}

fn validation_errors(manifest: &MetadataManifest) -> Vec<registry_manifest_core::ValidationError> {
    let err = validate_manifest(manifest).expect_err("manifest should fail validation");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    errors
}

fn assert_has_limit_error(manifest: &MetadataManifest, path: &str, limit: usize) {
    let errors = validation_errors(manifest);
    assert!(
        errors.iter().any(|error| {
            error.path == path && error.message.contains(&format!("at most {limit} items"))
        }),
        "expected limit error at {path}; got {errors:?}"
    );
}

#[test]
fn validation_rejects_collection_counts_above_security_limits() {
    let mut manifest = fixture("example-civil-registration");
    let profile = ProfileClaim {
        id: "profile".to_string(),
        version: "1".to_string(),
    };
    manifest.profiles = (0..65)
        .map(|index| ProfileClaim {
            id: format!("profile-{index}"),
            ..profile.clone()
        })
        .collect();
    assert_has_limit_error(&manifest, "profiles", 64);

    let mut manifest = fixture("example-civil-registration");
    manifest.catalog.conforms_to = (0..65)
        .map(|index| format!("https://example.test/profile/{index}"))
        .collect();
    assert_has_limit_error(&manifest, "catalog.conformsTo", 64);

    let mut manifest = fixture("example-civil-registration");
    manifest.catalog.application_profiles = (0..33)
        .map(|index| registry_manifest_core::ApplicationProfile {
            id: format!("unsupported-{index}"),
            version: "1".to_string(),
        })
        .collect();
    assert_has_limit_error(&manifest, "catalog.applicationProfiles", 32);

    let mut manifest = service_first_fixture();
    let requirement = manifest.requirements[0].clone();
    manifest.requirements = (0..257)
        .map(|index| registry_manifest_core::RequirementManifest {
            id: format!("requirement-{index}"),
            ..requirement.clone()
        })
        .collect();
    assert_has_limit_error(&manifest, "requirements", 256);

    let mut manifest = fixture("example-civil-registration");
    let entity = manifest.datasets[0].entities[0].clone();
    manifest.datasets[0].entities = (0..257)
        .map(|index| registry_manifest_core::EntityManifest {
            name: format!("entity_{index}"),
            ..entity.clone()
        })
        .collect();
    assert_has_limit_error(&manifest, "datasets[0].entities", 256);

    let mut manifest = fixture("example-civil-registration");
    let field = manifest.datasets[0].entities[0].fields[0].clone();
    manifest.datasets[0].entities[0].fields = (0..513)
        .map(|index| registry_manifest_core::FieldManifest {
            name: format!("field_{index}"),
            ..field.clone()
        })
        .collect();
    assert_has_limit_error(&manifest, "datasets[0].entities[0].fields", 512);

    let mut manifest = fixture("example-civil-registration");
    let target_entity = manifest.datasets[0].entities[0].name.clone();
    manifest.datasets[0].entities[0].relationships = (0..513)
        .map(|index| registry_manifest_core::RelationshipManifest {
            name: format!("relationship_{index}"),
            target_entity: Some(target_entity.clone()),
            target: None,
            cardinality: Some("one".to_string()),
            role: None,
            concept_uri: None,
        })
        .collect();
    assert_has_limit_error(&manifest, "datasets[0].entities[0].relationships", 512);

    let mut manifest = fixture("example-civil-registration");
    let concept = manifest.codelists[0].concepts[0].clone();
    manifest.codelists[0].concepts = (0..1025)
        .map(|index| CodelistConcept {
            code: format!("CODE_{index}"),
            ..concept.clone()
        })
        .collect();
    assert_has_limit_error(&manifest, "codelists[0].concepts", 1024);

    let mut manifest = fixture("example-civil-registration");
    manifest.datasets[0].applicable_legislation = (0..129)
        .map(|index| format!("https://example.test/legislation/{index}"))
        .collect();
    assert_has_limit_error(&manifest, "datasets[0].applicableLegislation", 128);

    let mut manifest = fixture("example-civil-registration");
    manifest.datasets[0].entities[0].fields[0].concepts = (0..129)
        .map(|index| format!("https://example.test/concepts/{index}"))
        .collect();
    assert_has_limit_error(&manifest, "datasets[0].entities[0].fields[0].concepts", 128);
}

#[test]
fn validation_rejects_all_top_level_collection_counts_above_security_limits() {
    let mut manifest = manifest_with_body(&format!(
        "evaluationProfiles:\n{}",
        yaml_items(257, |index| {
            format!(
            "  - id: evaluation-{index}\n    ruleset: ruleset-{index}\n    claimId: claim\n    subjectIdType: subject\n"
        )
        })
    ));
    assert_has_limit_error(&manifest, "evaluationProfiles", 256);

    manifest = manifest_with_body(&format!(
        "evidenceTypes:\n{}",
        yaml_items(257, |index| {
            format!("  - id: evidence-{index}\n    title: Evidence {index}\n")
        })
    ));
    assert_has_limit_error(&manifest, "evidenceTypes", 256);

    manifest = manifest_with_body(&format!(
        "ecosystemBindings:\n{}",
        yaml_items(257, |index| {
            format!(
                "  - id: binding-{index}\n    version: v1\n    profile: baseline-dpi\n    type: governed-evidence\n"
            )
        })
    ));
    assert_has_limit_error(&manifest, "ecosystemBindings", 256);

    manifest = manifest_with_body(&format!(
        "authorities:\n{}",
        yaml_items(257, |index| {
            format!("  - id: authority-{index}\n    name: Authority {index}\n")
        })
    ));
    assert_has_limit_error(&manifest, "authorities", 256);

    manifest = manifest_with_body(&format!(
        "publicServices:\n{}",
        yaml_items(257, |index| {
            format!("  - id: service-{index}\n    title: Service {index}\n")
        })
    ));
    assert_has_limit_error(&manifest, "publicServices", 256);

    manifest = manifest_with_body(&format!(
        "dataServices:\n{}",
        yaml_items(257, |index| {
            format!("  - id: data-service-{index}\n    title: Data Service {index}\n")
        })
    ));
    assert_has_limit_error(&manifest, "dataServices", 256);

    manifest = manifest_with_body(&format!(
        "forms:\n{}",
        yaml_items(257, |index| {
            format!("  - id: form-{index}\n    title: Form {index}\n    service: service\n")
        })
    ));
    assert_has_limit_error(&manifest, "forms", 256);

    manifest = manifest_with_body(&format!(
        "datasets:\n{}",
        yaml_items(257, |index| {
            format!("  - id: dataset-{index}\n    title: Dataset {index}\n")
        })
    ));
    assert_has_limit_error(&manifest, "datasets", 256);

    manifest = manifest_with_body(&format!(
        "codelists:\n{}",
        yaml_items(257, |index| {
            format!(
                "  - id: codelist-{index}\n    schemeIri: https://example.test/codelists/{index}\n"
            )
        })
    ));
    assert_has_limit_error(&manifest, "codelists", 256);
}

#[test]
fn validation_rejects_all_uri_list_counts_above_security_limits() {
    let mut manifest = manifest_with_body(&format!(
        "requirements:\n  - id: requirement\n    title: Requirement\n    procedureContexts:\n{}",
        yaml_uri_list(129, 4)
    ));
    assert_has_limit_error(&manifest, "requirements[0].procedureContexts", 128);

    manifest = manifest_with_body(&format!(
        "evidenceTypes:\n  - id: evidence\n    title: Evidence\n    informationConcepts:\n{}",
        yaml_uri_list(129, 4)
    ));
    assert_has_limit_error(&manifest, "evidenceTypes[0].informationConcepts", 128);

    manifest = manifest_with_body(&format!(
        "datasets:\n  - id: dataset\n    title: Dataset\n    conformsTo:\n{}",
        yaml_uri_list(129, 4)
    ));
    assert_has_limit_error(&manifest, "datasets[0].conformsTo", 128);

    manifest = manifest_with_body(&format!(
        "datasets:\n  - id: dataset\n    title: Dataset\n    policy:\n      profile:\n{}",
        yaml_uri_list(129, 8)
    ));
    assert_has_limit_error(&manifest, "datasets[0].policy.profile", 128);

    manifest = manifest_with_body(&format!(
        "datasets:\n  - id: dataset\n    title: Dataset\n    evidenceOfferings:\n      - id: offering\n        title: Offering\n        evidenceType: evidence\n        issuingAuthority:\n          id: authority\n          name: Authority\n        entity: person\n        procedureContexts:\n{}        access:\n          kind: partner-api\n          ruleset: exact\n",
        yaml_uri_list(129, 10)
    ));
    assert_has_limit_error(
        &manifest,
        "datasets[0].evidenceOfferings[0].procedureContexts",
        128,
    );

    manifest = manifest_with_body(&format!(
        "datasets:\n  - id: dataset\n    title: Dataset\n    evidenceOfferings:\n      - id: offering\n        title: Offering\n        evidenceType: evidence\n        issuingAuthority:\n          id: authority\n          name: Authority\n        entity: person\n        access:\n          kind: partner-api\n          ruleset: exact\n        policy:\n          purpose:\n{}",
        yaml_uri_list(129, 12)
    ));
    assert_has_limit_error(
        &manifest,
        "datasets[0].evidenceOfferings[0].policy.purpose",
        128,
    );
}

#[test]
fn validation_rejects_malformed_http_https_iris_with_real_parser() {
    for namespace in [
        "https://[not-a-host/ns#",
        "https://example.org\\ns#",
        "https://example.org/%zz",
    ] {
        let mut manifest = minimal_manifest();
        manifest
            .vocabularies
            .insert("bad".to_string(), namespace.to_string());
        assert!(
            validation_errors(&manifest)
                .iter()
                .any(|error| error.path == "vocabularies.bad"),
            "{namespace:?} should fail"
        );
    }

    for service_id in [
        "https://[not-a-host/service",
        "https://example.org\\service",
        "https://example.org/%zz",
    ] {
        let raw = format!(
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: public-service-validation
  baseUrl: https://registry.example.test
  title: Public Service Validation
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    publicServices:
      - id: '{service_id}'
        title: Broken
codelists: []
"#
        );
        let manifest: MetadataManifest = support::from_yaml(&raw).expect("manifest parses");
        assert!(
            validation_errors(&manifest)
                .iter()
                .any(|error| error.path == "datasets[0].publicServices[0].id"),
            "{service_id:?} should fail"
        );
    }
}

#[test]
fn validation_rejects_malformed_curie_suffixes_after_expansion() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: malformed-curies
  baseUrl: https://registry.example.test
  title: Malformed CURIEs
  publisher:
    name: Publisher
vocabularies:
  example: https://example.test/ns/
requirements:
  - id: requirement
    title: Requirement
    rdfType: cccev:%zz
evidenceTypes:
  - id: evidence
    title: Evidence
    informationConcepts:
      - skos:%zz
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
        fields:
          - name: person_id
            type: string
            concepts:
              - example:%zz
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("manifest parses");
    let errors = validation_errors(&manifest);
    for path in [
        "requirements[0].rdfType",
        "evidenceTypes[0].informationConcepts[0]",
        "datasets[0].entities[0].fields[0].concepts[0]",
    ] {
        assert!(
            errors.iter().any(|error| error.path == path),
            "{path} should fail; got {errors:?}"
        );
    }
}

#[test]
fn manifest_profiles_are_validated_for_publish_safe_ids() {
    let mut manifest = minimal_manifest();
    manifest.profiles = vec![
        ProfileClaim {
            id: "../x".to_string(),
            version: "1".to_string(),
        },
        ProfileClaim {
            id: "/tmp/x".to_string(),
            version: "1".to_string(),
        },
        ProfileClaim {
            id: "blank-version".to_string(),
            version: " ".to_string(),
        },
        ProfileClaim {
            id: "duplicate".to_string(),
            version: "1".to_string(),
        },
        ProfileClaim {
            id: "duplicate".to_string(),
            version: "2".to_string(),
        },
    ];

    let errors = validation_errors(&manifest);
    assert!(errors.iter().any(|error| error.path == "profiles[0].id"));
    assert!(errors.iter().any(|error| error.path == "profiles[1].id"));
    assert!(errors
        .iter()
        .any(|error| error.path == "profiles[2].version"));
    assert!(errors.iter().any(|error| error.path == "profiles[4].id"));
}

#[test]
fn vocabularies_protect_builtins_and_validate_custom_namespaces() {
    for protected in ["cccev", "dcat", "odrl"] {
        let mut manifest = minimal_manifest();
        manifest.vocabularies.insert(
            protected.to_string(),
            "https://attacker.example/ns#".to_string(),
        );
        assert!(
            validation_errors(&manifest)
                .iter()
                .any(|error| error.path == format!("vocabularies.{protected}")),
            "{protected} override should fail"
        );
    }

    for prefix in [
        "example.vocab",
        "example/vocab",
        "Example",
        "example vocab",
        "éxample",
    ] {
        let mut manifest = minimal_manifest();
        manifest
            .vocabularies
            .insert(prefix.to_string(), "https://example.org/ns#".to_string());
        assert!(
            validation_errors(&manifest)
                .iter()
                .any(|error| error.path == format!("vocabularies.{prefix}")),
            "{prefix} prefix should fail"
        );
    }

    for value in [
        "relative/ns#",
        "urn:example:ns",
        "did:web:example",
        "",
        "https://",
    ] {
        let mut manifest = minimal_manifest();
        manifest
            .vocabularies
            .insert("example_vocab".to_string(), value.to_string());
        assert!(
            validation_errors(&manifest)
                .iter()
                .any(|error| error.path == "vocabularies.example_vocab"),
            "{value:?} vocabulary value should fail"
        );
    }

    let mut manifest = minimal_manifest();
    manifest.vocabularies.insert(
        "example_vocab".to_string(),
        "https://example.org/ns#".to_string(),
    );
    manifest.vocabularies.insert(
        "eli".to_string(),
        "http://data.europa.eu/eli/ontology#".to_string(),
    );
    manifest.vocabularies.insert(
        "registry_relay".to_string(),
        "https://example.org/relay/ns#".to_string(),
    );
    validate_manifest(&manifest)
        .expect("safe custom vocabularies and identical protected values pass");
}

#[test]
fn expanded_iris_are_sanity_checked_after_curie_expansion() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: iri-sanity
  baseUrl: https://registry.example.test
  title: IRI Sanity
  publisher:
    name: Publisher
vocabularies:
  example: https://example.org/ns#
requirements:
  - id: eligibility
    title: Eligibility
    rdfType: example:Placeholder
datasets: []
codelists: []
"#;
    let read: MetadataManifest = support::from_yaml(raw).expect("manifest parses");
    for suffix in [
        "Bad Suffix",
        "Bad<Suffix",
        "Bad>Suffix",
        "Bad\"Suffix",
        "Bad{Suffix",
        "Bad}Suffix",
        "Bad|Suffix",
        "Bad^Suffix",
        "Bad`Suffix",
        "Bad\u{1}Suffix",
    ] {
        // The member is set after reading: the shared reader refuses a
        // control character in YAML text before validation sees it.
        let mut manifest = read.clone();
        manifest.requirements[0].rdf_type = Some(format!("example:{suffix}"));
        assert!(
            validation_errors(&manifest)
                .iter()
                .any(|error| error.path == "requirements[0].rdfType"),
            "{suffix:?} suffix should fail"
        );
    }
}

#[test]
fn builtin_curie_rendering_uses_canonical_namespace() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: builtin-rendering
  baseUrl: https://registry.example.test
  title: Builtin Rendering
  publisher:
    name: Publisher
requirements:
  - id: eligibility
    title: Eligibility
    rdfType: cccev:Requirement
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("manifest parses");
    let compiled = compile_manifest(&manifest).expect("manifest compiles");

    assert_eq!(
        compiled.requirement("eligibility").unwrap().rdf_type,
        "http://data.europa.eu/m8g/Requirement"
    );
}

#[test]
fn dataset_public_service_ids_are_structural_identifiers() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: public-service-validation
  baseUrl: https://registry.example.test
  title: Public Service Validation
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    publicServices:
      - id: relative/path
        title: Relative
      - id: compact:Service
        title: Compact
      - id: urn:example:service
        title: Urn
      - id: did:web:example.gov
        title: Did
      - id: javascript:alert(1)
        title: Javascript
      - id: ../service
        title: Traversal
      - id: "https://example.org/service bad"
        title: Whitespace
      - id: "https://example.org/service<bad>"
        title: Delimiter
      - id: duplicate
        title: Duplicate One
      - id: duplicate
        title: Duplicate Two
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("manifest parses");
    let errors = validation_errors(&manifest);

    for index in 0..8 {
        assert!(
            errors
                .iter()
                .any(|error| error.path == format!("datasets[0].publicServices[{index}].id")),
            "public service id {index} should fail"
        );
    }
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[0].publicServices[9].id"));
}

#[test]
fn codelist_concepts_are_validated_and_fallback_ids_are_percent_encoded() {
    let mut manifest = minimal_manifest();
    manifest
        .vocabularies
        .insert("example".to_string(), "https://example.org/ns#".to_string());
    manifest.codelists.push(CodelistManifest {
        id: "status".to_string(),
        scheme_iri: "https://registry.example.test/codelists/status".to_string(),
        version: None,
        valid_from: None,
        valid_to: None,
        external_ref: None,
        concepts: vec![
            CodelistConcept {
                code: " ".to_string(),
                iri: None,
                label: None,
            },
            CodelistConcept {
                code: "bad\u{1}".to_string(),
                iri: None,
                label: None,
            },
            CodelistConcept {
                code: "DUPLICATE".to_string(),
                iri: None,
                label: None,
            },
            CodelistConcept {
                code: "DUPLICATE".to_string(),
                iri: None,
                label: None,
            },
            CodelistConcept {
                code: "BAD_IRI".to_string(),
                iri: Some("example:Bad<Suffix".to_string()),
                label: None,
            },
        ],
    });

    let errors = validation_errors(&manifest);
    for path in [
        "codelists[0].concepts[0].code",
        "codelists[0].concepts[1].code",
        "codelists[0].concepts[3].code",
        "codelists[0].concepts[4].iri",
    ] {
        assert!(errors.iter().any(|error| error.path == path), "{path}");
    }

    let mut manifest = minimal_manifest();
    manifest.codelists.push(CodelistManifest {
        id: "codes".to_string(),
        scheme_iri: "https://registry.example.test/codelists/codes".to_string(),
        version: None,
        valid_from: None,
        valid_to: None,
        external_ref: None,
        concepts: ["US", "USD", "ACTIVE", "01.02", "A/B C?x#y"]
            .into_iter()
            .map(|code| CodelistConcept {
                code: code.to_string(),
                iri: None,
                label: None,
            })
            .collect(),
    });
    validate_manifest(&manifest).expect("real-world concept codes validate");
    let compiled = compile_manifest(&manifest).expect("manifest compiles");
    let shacl = render_shacl(&compiled);
    let scheme = shacl["@graph"]
        .as_array()
        .expect("@graph")
        .iter()
        .find(|node| node["@id"] == "https://registry.example.test/codelists/codes")
        .expect("codelist scheme");
    let concept_ids = scheme["skos:hasTopConcept"]
        .as_array()
        .expect("concepts")
        .iter()
        .map(|concept| concept["@id"].as_str().expect("@id"))
        .collect::<Vec<_>>();
    assert!(concept_ids.contains(&"https://registry.example.test/codelists/codes/US"));
    assert!(concept_ids.contains(&"https://registry.example.test/codelists/codes/USD"));
    assert!(concept_ids.contains(&"https://registry.example.test/codelists/codes/ACTIVE"));
    assert!(concept_ids.contains(&"https://registry.example.test/codelists/codes/01.02"));
    assert!(
        concept_ids.contains(&"https://registry.example.test/codelists/codes/A%2FB%20C%3Fx%23y")
    );
}

#[test]
fn codelist_concept_iris_expand_configured_prefixes() {
    let mut manifest = minimal_manifest();
    manifest.vocabularies.insert(
        "status".to_string(),
        "https://registry.example.test/codelists/status/".to_string(),
    );
    manifest.codelists.push(CodelistManifest {
        id: "status".to_string(),
        scheme_iri: "https://registry.example.test/codelists/status".to_string(),
        version: None,
        valid_from: None,
        valid_to: None,
        external_ref: None,
        concepts: vec![CodelistConcept {
            code: "ACTIVE".to_string(),
            iri: Some("status:active".to_string()),
            label: None,
        }],
    });

    validate_manifest(&manifest).expect("prefixed concept IRI validates");
    let compiled = compile_manifest(&manifest).expect("manifest compiles");
    let shacl = render_shacl(&compiled);
    let scheme = shacl["@graph"]
        .as_array()
        .expect("@graph")
        .iter()
        .find(|node| node["@id"] == "https://registry.example.test/codelists/status")
        .expect("codelist scheme");
    assert_eq!(
        scheme["skos:hasTopConcept"][0]["@id"],
        json!("https://registry.example.test/codelists/status/active")
    );
}

#[test]
fn codelists_carry_version_and_validity_window() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: codelist-versioning
  baseUrl: https://registry.example.test
  title: Codelist Versioning
  publisher:
    name: Publisher
datasets:
  - id: people
    title: People
    entities:
      - name: person
        fields:
          - name: status
            type: code
            codelist: status
codelists:
  - id: status
    schemeIri: https://registry.example.test/codelists/status
    version: "2026-06-11"
    validFrom: "2026-06-11"
    validTo: "2027-06-11"
    concepts:
      - code: ACTIVE
"#,
    )
    .expect("manifest parses");

    let compiled = compile_manifest(&manifest).expect("manifest compiles");
    let shacl = render_shacl(&compiled);
    let codelist = shacl["@graph"]
        .as_array()
        .expect("@graph")
        .iter()
        .find(|node| node["@id"] == "https://registry.example.test/codelists/status")
        .expect("codelist node");

    assert_eq!(
        codelist["schema_version"],
        json!("registry-manifest-codelist/v1")
    );
    assert_eq!(codelist["version"], json!("2026-06-11"));
    assert_eq!(codelist["valid_from"], json!("2026-06-11"));
    assert_eq!(codelist["valid_to"], json!("2027-06-11"));
}

#[test]
fn cpsv_ap_service_first_fixture_matches_contract_golden() {
    let compiled = compile_manifest(&service_first_fixture()).expect("compile");
    let cpsv = render_cpsv_ap(&compiled);

    assert_matches_golden(
        "CPSV-AP service-first fixture",
        &cpsv,
        include_str!("../../../products/manifest/fixtures/cpsv-ap/health-linked-child-support.cpsv-ap.jsonld"),
    );
    assert!(serde_json::to_string(&cpsv)
        .expect("json serializes")
        .find("cv:hasInputType")
        .is_none());
    assert_eq!(
        cpsv["@context"]["registry_manifest"],
        json!("https://id.registrystack.org/ns/registry-manifest/v1#")
    );

    let graph = cpsv["@graph"].as_array().expect("@graph");
    assert_eq!(
        cpsv["dcterms:hasPart"][0]["@id"],
        "https://child-support.example.gov/services/health-linked-child-support"
    );
    assert!(
        cpsv["dcat:service"]
            .as_array()
            .expect("catalog data services")
            .iter()
            .all(|service| service["@id"]
                != "https://child-support.example.gov/services/health-linked-child-support"),
        "dcat:service must point to dcat:DataService resources, not CPSV public services"
    );
    let service = graph
        .iter()
        .find(|node| {
            node["@id"] == "https://child-support.example.gov/services/health-linked-child-support"
        })
        .expect("service node");
    assert_eq!(service["@type"], "cpsv:PublicService");
    assert_eq!(
        service["cv:hasChannel"][0]["@id"],
        "https://child-support.example.gov/services/health-linked-child-support/channels/online-application"
    );
    assert_eq!(
        service["cv:holdsRequirement"][0]["@id"],
        "https://child-support.example.gov/requirements/child-health-coverage"
    );
    let grouped_list = graph
        .iter()
        .find(|node| {
            node["@id"]
                == "https://child-support.example.gov/requirements/child-health-coverage#coverage-and-residence"
        })
        .expect("grouped evidence type list");
    assert_eq!(grouped_list["@type"], "cccev:EvidenceTypeList");
    assert_eq!(
        grouped_list["cccev:specifiesEvidenceType"]
            .as_array()
            .expect("specified evidence types")
            .len(),
        2,
        "one CCCEV evidence type list must preserve the grouped AND bundle"
    );
    let alternative_list = graph
        .iter()
        .find(|node| {
            node["@id"]
                == "https://child-support.example.gov/requirements/child-health-coverage#combined-support-record"
        })
        .expect("alternative evidence type list");
    assert_eq!(
        alternative_list["cccev:specifiesEvidenceType"][0]["@id"],
        "https://child-support.example.gov/evidence-types/combined-support-record"
    );

    assert!(graph.iter().any(|node| {
        node["@id"] == "https://child-support.example.gov/authorities/child-support-authority"
            && node["@type"] == "cv:PublicOrganisation"
    }));
    assert!(graph.iter().any(|node| {
        node["@id"] == "https://child-support.example.gov/evidence-types/child-health-coverage"
            && node["@type"] == "cccev:EvidenceType"
    }));
    assert!(graph.iter().any(|node| {
        node["@id"] == "https://health.example.gov/data-services/coverage-verification"
            && node["@type"] == "dcat:DataService"
    }));
    assert!(
        graph.iter().any(|node| {
            node["@id"] == "#dataset-health-coverage" && has_json_type(node, "dcat:Dataset")
        }),
        "datasets served by rendered data services must be present in the CPSV graph"
    );
    assert!(graph.iter().any(|node| {
        node["@id"] == "https://child-support.example.gov/forms/child-support-review"
            && node["@type"]
                .as_array()
                .expect("form has type array")
                .iter()
                .any(|kind| kind == "registry_manifest:FormDefinition")
            && node["registry_manifest:validatesWithJsonSchema"]["@id"]
                == "https://child-support.example.gov/metadata/forms/child-support-review-form/schema.json"
            && node["registry_manifest:hasSection"]
                .as_array()
                .expect("form sections")
                .iter()
                .any(|section| section["registry_manifest:repeatable"] == json!(true))
    }));
    let output = graph
        .iter()
        .find(|node| node["@id"] == "#dataset-child-support-cases")
        .expect("produced output dataset");
    assert!(
        output["@type"]
            .as_array()
            .expect("output has type array")
            .iter()
            .any(|kind| kind == "cv:Output"),
        "CPSV-AP output class is in the Core Vocabularies namespace"
    );
    assert!(graph.iter().any(|node| {
        node["@id"] == "https://health.example.gov/services/health-coverage-registry"
            && node["@type"] == "cpsv:PublicService"
            && node["cpsv:produces"] == "#dataset-health-coverage"
    }));
}

#[test]
fn base_dcat_includes_declared_data_services() {
    let compiled = compile_manifest(&service_first_fixture()).expect("compile");
    let dcat = render_base_dcat(&compiled);
    let services = dcat["dcat:service"]
        .as_array()
        .expect("base DCAT catalog data services");

    assert!(!services.is_empty());
    assert!(services
        .iter()
        .all(|service| service["@type"] == "dcat:DataService"));
    assert!(services.iter().any(|service| {
        service["dcat:endpointURL"] == "https://health.example.gov/api/coverage/verify"
    }));
}

fn has_json_type(node: &Value, expected: &str) -> bool {
    match node.get("@type") {
        Some(Value::String(kind)) => kind == expected,
        Some(Value::Array(kinds)) => kinds.iter().any(|kind| kind.as_str() == Some(expected)),
        _ => false,
    }
}

#[test]
fn form_profile_renders_validation_sections_and_schema() {
    let compiled = compile_manifest(&service_first_fixture()).expect("compile");
    let schema = render_form_schema_draft_2020_12(&compiled, "child-support-review-form")
        .expect("form schema renders");

    assert_eq!(
        schema["schema_version"],
        json!("registry-manifest-form-json-schema/v1")
    );
    assert_eq!(
        schema["$id"],
        "https://child-support.example.gov/metadata/forms/child-support-review-form/schema.json"
    );
    assert!(schema["required"]
        .as_array()
        .expect("required")
        .iter()
        .any(|field| field == "supportType"));
    assert_eq!(schema["properties"]["children"]["type"], "array");
    assert_eq!(schema["properties"]["children"]["minItems"], 1);
    assert_eq!(
        schema["properties"]["children"]["items"]["properties"]["childBirthDate"]["format"],
        "date"
    );
}

#[test]
fn validation_rejects_invalid_form_profile_references() {
    let mut manifest = service_first_fixture();
    let form = &mut manifest.forms[0];
    form.validates_with
        .as_mut()
        .expect("fixture validation refs")
        .json_schema = Some("missing-prefix:schema".to_string());
    form.sections[0].fields[0].supports_requirement = Some("missing-requirement".to_string());

    let error = validate_manifest(&manifest).expect_err("invalid form profile rejected");
    match error {
        MetadataError::Validation { errors } => {
            assert!(errors
                .iter()
                .any(|error| error.path == "forms[0].validatesWith.jsonSchema"));
            assert!(errors.iter().any(|error| error
                .path
                .ends_with("sections[0].fields[0].supportsRequirement")));
        }
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn validation_rejects_service_forms_owned_by_another_service() {
    let mut manifest = service_first_fixture();
    let first = manifest.public_services[0].clone();
    let mut second = first.clone();
    second.id = "other-service".to_string();
    second.iri = Some("https://child-support.example.gov/services/other".to_string());
    second.forms = first.forms.clone();
    manifest.public_services.push(second);

    let error = validate_manifest(&manifest).expect_err("mismatched form owner rejected");
    match error {
        MetadataError::Validation { errors } => assert!(errors.iter().any(|error| {
            error.path == "publicServices[1].forms[0]"
                && error
                    .message
                    .contains("forms owned by the same public service")
        })),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn validation_requires_public_service_description() {
    let mut manifest = service_first_fixture();
    manifest.public_services[0].description = None;

    let error = validate_manifest(&manifest).expect_err("missing service description rejected");
    match error {
        MetadataError::Validation { errors } => assert!(errors.iter().any(|error| {
            error.path == "publicServices[0].description"
                && error.message.contains("description is required")
        })),
        other => panic!("unexpected error: {other:?}"),
    }
}

#[test]
fn validates_profile_fixtures() {
    for path in [
        "example-civil-registration",
        "example-social-benefits",
        "example-person-schema",
        "example-benefits-sync",
    ] {
        validate_manifest(&fixture(path)).unwrap_or_else(|error| panic!("{path}: {error:?}"));
    }
}

#[test]
fn validation_reports_manifest_errors() {
    let mut manifest = fixture("example-civil-registration");
    manifest.catalog.base_url = "civil-registration.example.gov".to_string();
    manifest.datasets[0].entities[0].fields[0].name = "PersonId".to_string();
    manifest.datasets[0].entities[0].fields[2].codelist = Some("missing".to_string());
    manifest
        .catalog
        .application_profiles
        .push(registry_manifest_core::ApplicationProfile {
            id: "not-supported".to_string(),
            version: "1".to_string(),
        });
    manifest.datasets[0].entities[0].relationships.push(
        registry_manifest_core::RelationshipManifest {
            name: "bad_relationship".to_string(),
            target_entity: Some("vital_event".to_string()),
            target: None,
            cardinality: Some("sometimes".to_string()),
            role: None,
            concept_uri: None,
        },
    );

    let err = validate_manifest(&manifest).expect_err("manifest should fail validation");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors.iter().any(|error| error.path == "catalog.baseUrl"));
    assert!(errors
        .iter()
        .any(|error| error.path.ends_with("entities[0].fields[0].name")));
    assert!(errors
        .iter()
        .any(|error| error.path.ends_with("entities[0].fields[2].codelist")));
    assert!(errors
        .iter()
        .any(|error| error.path == "catalog.applicationProfiles[1].id"));
    assert!(errors
        .iter()
        .any(|error| error.path.ends_with("relationships[0].cardinality")));
}

#[test]
fn validation_rejects_malicious_profile_claim_ids() {
    let mut manifest = fixture("example-civil-registration");
    manifest
        .profiles
        .push(registry_manifest_core::ProfileClaim {
            id: "../escape".to_string(),
            version: "1".to_string(),
        });
    manifest
        .profiles
        .push(registry_manifest_core::ProfileClaim {
            id: "/tmp/escape".to_string(),
            version: "".to_string(),
        });

    let err = validate_manifest(&manifest).expect_err("bad profile claims rejected");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors.iter().any(|error| error.path == "profiles[1].id"));
    assert!(errors.iter().any(|error| error.path == "profiles[2].id"));
    assert!(errors
        .iter()
        .any(|error| error.path == "profiles[2].version"));
}

#[test]
fn validation_rejects_duplicate_profile_claim_ids() {
    let mut manifest = fixture("example-civil-registration");
    manifest.profiles.push(manifest.profiles[0].clone());

    let err = validate_manifest(&manifest).expect_err("duplicate profile claim rejected");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path == "profiles[1].id" && error.message.contains("unique")));
}

#[test]
fn validation_protects_builtin_vocabularies_and_expanded_iris() {
    let mut manifest = fixture("example-civil-registration");
    manifest.vocabularies.insert(
        "cccev".to_string(),
        "https://attacker.example/ns#".to_string(),
    );
    manifest.datasets[0].entities[0].fields[0]
        .concepts
        .push("person:Identifier> <https://attacker.example/evil".to_string());

    let err = validate_manifest(&manifest).expect_err("vocabulary poisoning rejected");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path == "vocabularies.cccev"));
    assert!(errors
        .iter()
        .any(|error| error.path.ends_with("entities[0].fields[0].concepts[1]")));
}

#[test]
fn validation_allows_byte_identical_builtin_vocabulary_redeclaration() {
    let mut manifest = fixture("example-civil-registration");
    manifest.vocabularies.insert(
        "eli".to_string(),
        "http://data.europa.eu/eli/ontology#".to_string(),
    );

    validate_manifest(&manifest).expect("byte-identical built-in redeclaration is accepted");
}

#[test]
fn validation_rejects_unsafe_custom_vocabularies() {
    let mut manifest = fixture("example-civil-registration");
    manifest.vocabularies.insert(
        "Bad.Prefix".to_string(),
        "https://example.test/ns#".to_string(),
    );
    manifest
        .vocabularies
        .insert("ok_prefix".to_string(), "urn:example".to_string());

    let err = validate_manifest(&manifest).expect_err("bad custom vocabularies rejected");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path == "vocabularies.Bad.Prefix"));
    assert!(errors
        .iter()
        .any(|error| error.path == "vocabularies.ok_prefix"));
}

#[test]
fn validation_allows_safe_custom_vocabulary_expansion() {
    let mut manifest = fixture("example-civil-registration");
    manifest.vocabularies.insert(
        "person".to_string(),
        "https://attacker.example/person#".to_string(),
    );

    let compiled = compile_manifest(&manifest).expect("custom person prefix is accepted");
    let entity = compiled
        .dataset(&manifest.datasets[0].id)
        .expect("dataset")
        .entities
        .get("person")
        .expect("entity");
    assert!(entity.fields["person_id"]
        .concepts
        .iter()
        .any(|iri| iri == "https://attacker.example/person#Person.identifier"));
}

#[test]
fn validation_accepts_cross_origin_dataset_public_service_iris() {
    let manifest = service_first_fixture();
    validate_manifest(&manifest).expect("service-first fixture stays valid");
}

#[test]
fn validation_rejects_bad_dataset_public_service_ids() {
    let mut manifest = service_first_fixture();
    manifest.datasets[1].public_services[0].id = Some("javascript:alert(1)".to_string());
    let duplicate = manifest.datasets[1].public_services[0].clone();
    manifest.datasets[1].public_services.push(duplicate);

    let err = validate_manifest(&manifest).expect_err("bad public service ids rejected");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[1].publicServices[0].id"));
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[1].publicServices[1].id"));
}

#[test]
fn validation_checks_codelist_concepts_and_preserves_real_world_codes() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: codelist-codes
  baseUrl: https://data.example.test
  title: Codelist Codes
  publisher:
    name: Publisher
datasets: []
codelists:
  - id: statuses
    schemeIri: https://data.example.test/codelists/statuses
    concepts:
      - code: US
      - code: USD
      - code: ACTIVE
      - code: "01.02"
"#,
    )
    .expect("manifest parses");
    validate_manifest(&manifest).expect("real-world concept codes are accepted");
    let compiled = compile_manifest(&manifest).expect("compile");
    let shacl = render_shacl(&compiled);
    let raw = serde_json::to_string(&shacl).expect("json");
    assert!(raw.contains("https://data.example.test/codelists/statuses/01.02"));
}

#[test]
fn validation_rejects_invalid_codelist_concepts() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: bad-codelist
  baseUrl: https://data.example.test
  title: Bad Codelist
  publisher:
    name: Publisher
datasets: []
codelists:
  - id: statuses
    schemeIri: https://data.example.test/codelists/statuses
    concepts:
      - code: ""
      - code: duplicate
      - code: duplicate
      - code: bad-iri
        iri: "skos:Concept> <https://attacker.example/evil"
"#,
    )
    .expect("manifest parses");

    let err = validate_manifest(&manifest).expect_err("bad codelist concepts rejected");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path == "codelists[0].concepts[0].code"));
    assert!(errors
        .iter()
        .any(|error| error.path == "codelists[0].concepts[2].code"));
    assert!(errors
        .iter()
        .any(|error| error.path == "codelists[0].concepts[3].iri"));
}

#[test]
fn codelist_fallback_ids_percent_encode_unsafe_code_bytes() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: encoded-codes
  baseUrl: https://data.example.test
  title: Encoded Codes
  publisher:
    name: Publisher
datasets: []
codelists:
  - id: statuses
    schemeIri: https://data.example.test/codelists/statuses
    concepts:
      - code: "A/B value"
"#,
    )
    .expect("manifest parses");
    let compiled = compile_manifest(&manifest).expect("compile");
    let shacl = render_shacl(&compiled);
    let raw = serde_json::to_string(&shacl).expect("json");
    assert!(raw.contains("https://data.example.test/codelists/statuses/A%2FB%20value"));
}

#[test]
fn validation_rejects_duplicate_entities() {
    let mut manifest = fixture("example-civil-registration");
    let duplicate = manifest.datasets[0].entities[0].clone();
    manifest.datasets[0].entities.push(duplicate);

    let err = validate_manifest(&manifest).expect_err("duplicate entity should fail validation");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path.ends_with("entities[2].name")));
}

#[test]
fn validation_rejects_a_repeated_relationship_name_in_one_entity() {
    let mut manifest = fixture("example-civil-registration");
    let entity = &mut manifest.datasets[0].entities[0];
    entity
        .relationships
        .push(registry_manifest_core::RelationshipManifest {
            name: "same_name".to_string(),
            target_entity: Some("vital_event".to_string()),
            target: None,
            cardinality: None,
            role: None,
            concept_uri: None,
        });
    let repeated = entity.relationships[entity.relationships.len() - 1].clone();
    entity.relationships.push(repeated);
    let index = entity.relationships.len() - 1;

    let err = validate_manifest(&manifest).expect_err("a repeated relationship should fail");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors.iter().any(|error| {
        error.condition == ValidationCondition::DuplicateId
            && error
                .path
                .ends_with(&format!("entities[0].relationships[{index}].name"))
    }));
}

#[test]
fn validation_rejects_a_repeated_identifiers_item_in_one_entity() {
    let mut manifest = fixture("example-civil-registration");
    let entity = &mut manifest.datasets[0].entities[0];
    let repeated = entity
        .identifiers
        .first()
        .expect("the fixture entity declares an identifier")
        .clone();
    entity.identifiers.push(repeated);
    let index = entity.identifiers.len() - 1;

    let err = validate_manifest(&manifest).expect_err("a repeated identifier should fail");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors.iter().any(|error| {
        error.condition == ValidationCondition::DuplicateId
            && error
                .path
                .ends_with(&format!("entities[0].identifiers[{index}].name"))
    }));
}

#[test]
fn validation_rejects_duplicate_evidence_offering_ids_globally() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: duplicate-offerings
  baseUrl: https://data.example.test
  title: Duplicate Offerings
  publisher:
    name: Example Authority
requirements:
  - id: requirement
    iri: https://data.example.test/requirements/example
    title: Example requirement
evidenceTypes:
  - id: evidence
    iri: https://data.example.test/evidence-types/example
    title: Example evidence
    proves: [requirement]
datasets:
  - id: first
    title: First
    entities:
      - name: person
        fields:
          - name: id
            type: string
    evidenceOfferings:
      - id: duplicate_evidence
        title: First evidence
        evidenceType: evidence
        issuingAuthority:
          id: authority
          name: Authority
          country: ZZ
        entity: person
        lookupKeys: [id]
        access:
          kind: registry-evidence
          ruleset: exact
  - id: second
    title: Second
    entities:
      - name: person
        fields:
          - name: id
            type: string
    evidenceOfferings:
      - id: duplicate_evidence
        title: Second evidence
        evidenceType: evidence
        issuingAuthority:
          id: authority
          name: Authority
          country: ZZ
        entity: person
        lookupKeys: [id]
        access:
          kind: registry-evidence
          ruleset: exact
"#,
    )
    .expect("manifest parses");

    let err = validate_manifest(&manifest).expect_err("duplicate offering should fail validation");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors.iter().any(|error| {
        error.path.ends_with("datasets[1].evidenceOfferings[0].id")
            && error.message.contains("unique globally")
    }));
}

#[test]
fn validation_rejects_blank_issuing_authority_country() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: blank-country
  baseUrl: https://data.example.test
  title: Blank Country
  publisher:
    name: Example Authority
requirements:
  - id: requirement
    iri: https://data.example.test/requirements/example
    title: Example requirement
evidenceTypes:
  - id: evidence
    iri: https://data.example.test/evidence-types/example
    title: Example evidence
    proves: [requirement]
datasets:
  - id: first
    title: First
    entities:
      - name: person
        fields:
          - name: id
            type: string
    evidenceOfferings:
      - id: person_evidence
        title: Person evidence
        evidenceType: evidence
        issuingAuthority:
          id: authority
          name: Authority
          country: ""
        entity: person
        lookupKeys: [id]
        access:
          kind: registry-evidence
          ruleset: exact
"#,
    )
    .expect("manifest parses");

    let err = validate_manifest(&manifest).expect_err("blank country should fail validation");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors.iter().any(|error| {
        error
            .path
            .ends_with("evidenceOfferings[0].issuingAuthority.country")
    }));
}

#[test]
fn validation_allows_portable_evidence_access_kinds() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: portable-access-kind
  baseUrl: https://data.example.test
  title: Portable Access Kind
  publisher:
    name: Example Authority
requirements:
  - id: requirement
    iri: https://data.example.test/requirements/example
    title: Example requirement
evidenceTypes:
  - id: evidence
    iri: https://data.example.test/evidence-types/example
    title: Example evidence
    proves: [requirement]
datasets:
  - id: first
    title: First
    entities:
      - name: person
        fields:
          - name: id
            type: string
    evidenceOfferings:
      - id: person_evidence
        title: Person evidence
        evidenceType: evidence
        issuingAuthority:
          id: authority
          name: Authority
        entity: person
        lookupKeys: [id]
        access:
          kind: partner-api
          ruleset: exact
"#,
    )
    .expect("manifest parses");

    validate_manifest(&manifest).expect("portable access kind validates");
}

#[test]
fn evidence_server_offerings_publish_endpoint_metadata() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: evidence-discovery
  baseUrl: https://registry.example.test
  title: Evidence Discovery
  publisher:
    name: Example Authority
requirements:
  - id: smallholder_requirement
    iri: https://registry.example.test/requirements/smallholder
    title: Smallholder requirement
evidenceTypes:
  - id: smallholder_evidence
    iri: https://registry.example.test/evidence-types/smallholder
    title: Smallholder evidence
    proves: [smallholder_requirement]
datasets:
  - id: farmers
    title: Farmers
    evidenceOfferings:
      - id: smallholder_evidence_service
        title: Smallholder evidence service
        evidenceType: smallholder_evidence
        issuingAuthority:
          id: agriculture
          name: Ministry of Agriculture
        entity: farmer
        lookupKeys: [national_id]
        access:
          kind: evidence-server
          conformsTo: https://example.test/evidence-server/v1
          endpointUrl: https://evidence.example.test
          discoveryUrl: https://evidence.example.test/.well-known/evidence-service
          ruleset: smallholder-v1
    entities:
      - name: farmer
        fields:
          - name: national_id
            type: string
"#,
    )
    .expect("manifest parses");

    validate_manifest(&manifest).expect("manifest validates");
    let compiled = compile_manifest(&manifest).expect("manifest compiles");
    let catalog = render_catalog(&compiled);
    assert_eq!(
        catalog["evidence_offerings"][0]["access"]["endpoint_url"],
        json!("https://evidence.example.test")
    );

    let dcat = render_breg_dcat_ap(&compiled);
    let offering = dcat["@graph"]
        .as_array()
        .expect("graph is an array")
        .iter()
        .find(|node| node["dcterms:identifier"] == "smallholder_evidence_service")
        .expect("offering node exists");
    assert_eq!(
        offering["registry_manifest:evidenceService"]["dcat:endpointURL"],
        json!("https://evidence.example.test")
    );

    // Blocker 3: servesEntity IRI must not contain more than one '#' (RFC 3986 §3.5).
    // The base IRI is "#dataset-farmers" which already has '#'; appending "#entity-farmer"
    // creates an invalid double-fragment IRI. The separator must switch to '-' instead.
    let serves_entity = offering["registry_manifest:servesEntity"]
        .as_str()
        .expect("registry_manifest:servesEntity is a string");
    let fragment_count = serves_entity.chars().filter(|&c| c == '#').count();
    assert_eq!(
        fragment_count,
        1,
        "registry_manifest:servesEntity must contain exactly one '#' per RFC 3986 §3.5; got: {serves_entity}"
    );
    assert!(
        serves_entity.contains("entity-farmer"),
        "registry_manifest:servesEntity must still reference the entity name; got: {serves_entity}"
    );
}

fn evidence_offering_manifest() -> MetadataManifest {
    support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: federated-evaluation
  baseUrl: https://registry.example.test
  title: Federated Evaluation
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: age_eligibility_profile
    ruleset: age-eligibility-v1
    claimId: age_eligibility
    subjectIdType: national_id
    maxSourceObservedAgeSeconds: 86400
requirements:
  - id: age_requirement
    title: Age requirement
evidenceTypes:
  - id: age_evidence
    title: Age evidence
    proves: [age_requirement]
datasets:
  - id: residents
    title: Residents
    evidenceOfferings:
      - id: age_evidence_offering
        title: Age evidence service
        evidenceType: age_evidence
        issuingAuthority:
          id: civil_registry
          name: Civil Registry
        entity: resident
        lookupKeys: [national_id]
        access:
          kind: registry-evidence
          conformsTo: registry.assertion-evidence/v1
          endpointUrl: https://evidence.example.test/v1/assertions
          discoveryUrl: https://evidence.example.test/.well-known/evidence/jwks.json
          ruleset: age-eligibility-v1
    entities:
      - name: resident
        fields:
          - name: national_id
            type: string
"#,
    )
    .expect("evidence offering manifest parses")
}

#[test]
fn evidence_offering_manifest_validates_and_renders_catalog_fields() {
    let manifest = evidence_offering_manifest();

    validate_manifest(&manifest).expect("evidence offering manifest validates");
    let compiled = compile_manifest(&manifest).expect("evidence offering manifest compiles");
    let catalog = render_catalog(&compiled);

    assert!(
        catalog.get("federation").is_none(),
        "catalog must not republish a federation block: {catalog}"
    );
    assert_eq!(
        catalog["evaluation_profiles"][0]["id"],
        json!("age_eligibility_profile")
    );
    assert_eq!(
        catalog["evidence_offerings"][0]["access"]["ruleset"],
        json!("age-eligibility-v1")
    );
}

#[test]
fn evaluation_profile_evidence_pack_parses_compiles_and_renders_catalog() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: evidence-pack-profile
  baseUrl: https://registry.example.test
  title: Evidence Pack Profile
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: income_eligibility_profile
    ruleset: income-eligibility-v1
    claimId: income_eligibility
    subjectIdType: national_id
    evidencePack:
      policyId: income-policy
      policyVersion: "2026.06"
      policyHash: sha256:1111111111111111111111111111111111111111111111111111111111111111
      odrlPolicyUrl: https://policies.example.test/odrl/income-policy.json
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("evidencePack manifest parses");

    validate_manifest(&manifest).expect("evidencePack manifest validates");
    let profile = &manifest.evaluation_profiles[0];
    let evidence_pack = profile.evidence_pack.as_ref().expect("evidencePack");
    assert_eq!(evidence_pack.policy_id.as_deref(), Some("income-policy"));
    assert_eq!(evidence_pack.policy_version.as_deref(), Some("2026.06"));
    assert_eq!(
        evidence_pack.policy_hash.as_deref(),
        Some("sha256:1111111111111111111111111111111111111111111111111111111111111111")
    );

    let compiled = compile_manifest(&manifest).expect("evidencePack manifest compiles");
    let catalog = render_catalog(&compiled);
    assert_eq!(
        catalog["evaluation_profiles"][0]["evidence_pack"]["policy_id"],
        json!("income-policy")
    );
    assert_eq!(
        catalog["evaluation_profiles"][0]["evidence_pack"]["policy_version"],
        json!("2026.06")
    );
    assert_eq!(
        catalog["evaluation_profiles"][0]["evidence_pack"]["policy_hash"],
        json!("sha256:1111111111111111111111111111111111111111111111111111111111111111")
    );
}

#[test]
fn validation_rejects_blank_evidence_pack_policy_fields() {
    for field in ["policyId", "policyHash", "policyVersion"] {
        let raw = format!(
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: blank-evidence-pack
  baseUrl: https://registry.example.test
  title: Blank Evidence Pack
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: blank_evidence_pack_profile
    ruleset: blank-evidence-pack-v1
    claimId: blank_evidence_pack
    subjectIdType: national_id
    evidencePack:
      {field}: "   "
datasets: []
codelists: []
"#
        );
        let manifest: MetadataManifest =
            support::from_yaml(&raw).expect("blank evidencePack manifest parses");

        let error = validate_manifest(&manifest).expect_err("blank evidencePack field rejected");
        let MetadataError::Validation { errors } = error else {
            panic!("unexpected error: {error:?}");
        };
        let expected_path = format!("evaluationProfiles[0].evidencePack.{field}");
        assert!(
            errors.iter().any(|error| {
                error.path == expected_path && error.message.contains("must not be empty")
            }),
            "expected blank field error at {expected_path}; got {errors:?}"
        );
    }
}

#[test]
fn validation_rejects_malformed_evidence_pack_policy_metadata() {
    let cases = [
        (
            "policyHash",
            "sha256:not-a-digest",
            "evaluationProfiles[0].evidencePack.policyHash",
            "sha256:<64 lowercase hex>",
        ),
        (
            "policyHash",
            "sha256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "evaluationProfiles[0].evidencePack.policyHash",
            "sha256:<64 lowercase hex>",
        ),
        (
            "odrlPolicyUrl",
            "not-a-url",
            "evaluationProfiles[0].evidencePack.odrlPolicyUrl",
            "URL must start",
        ),
        (
            "odrlPolicyUrl",
            "http://policies.example.test/odrl/policy.json",
            "evaluationProfiles[0].evidencePack.odrlPolicyUrl",
            "https://",
        ),
    ];

    for (field, value, expected_path, expected_message) in cases {
        let raw = format!(
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: malformed-evidence-pack
  baseUrl: https://registry.example.test
  title: Malformed Evidence Pack
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: malformed_evidence_pack_profile
    ruleset: malformed-evidence-pack-v1
    claimId: malformed_evidence_pack
    subjectIdType: national_id
    evidencePack:
      {field}: "{value}"
datasets: []
codelists: []
"#
        );
        let manifest: MetadataManifest =
            support::from_yaml(&raw).expect("malformed evidencePack manifest parses");

        let error = validate_manifest(&manifest).expect_err("malformed evidencePack rejected");
        let MetadataError::Validation { errors } = error else {
            panic!("unexpected error: {error:?}");
        };
        assert!(
            errors.iter().any(|error| {
                error.path == expected_path && error.message.contains(expected_message)
            }),
            "expected malformed field error at {expected_path}; got {errors:?}"
        );
    }
}

#[test]
fn evidence_pack_odrl_policy_url_serializes_when_present() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: odrl-policy-url
  baseUrl: https://registry.example.test
  title: ODRL Policy URL
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: odrl_policy_profile
    ruleset: odrl-policy-v1
    claimId: odrl_policy
    subjectIdType: national_id
    evidencePack:
      odrlPolicyUrl: https://policies.example.test/odrl/policy.json
datasets: []
codelists: []
"#,
    )
    .expect("odrl policy url manifest parses");

    validate_manifest(&manifest).expect("odrl policy url manifest validates");
    let value = serde_json::to_value(&manifest).expect("manifest serializes");
    assert_eq!(
        value["evaluationProfiles"][0]["evidencePack"]["odrlPolicyUrl"],
        json!("https://policies.example.test/odrl/policy.json")
    );
}

#[test]
fn evidence_pack_policy_hash_helpers_use_canonical_policy_json() {
    let first = json!({
        "purpose_allowlist": ["benefit_eligibility", "case_review"],
        "freshness": {
            "maxSourceObservedAgeSeconds": 86_400
        },
        "legal_basis": {
            "required": true,
            "allowed": ["public_task"]
        }
    });
    let second = json!({
        "legal_basis": {
            "allowed": ["public_task"],
            "required": true
        },
        "freshness": {
            "maxSourceObservedAgeSeconds": 86_400
        },
        "purpose_allowlist": ["benefit_eligibility", "case_review"]
    });

    let hash = compute_policy_hash(&first).expect("policy hash computes");
    assert_eq!(
        hash,
        compute_policy_hash(&second).expect("policy hash computes after key reorder")
    );
    assert_ne!(
        hash,
        compute_policy_hash(&json!({
            "purpose_allowlist": ["case_review", "benefit_eligibility"],
            "freshness": {
                "maxSourceObservedAgeSeconds": 86_400
            },
            "legal_basis": {
                "required": true,
                "allowed": ["public_task"]
            }
        }))
        .expect("changed policy hash computes")
    );
}

#[test]
fn evidence_pack_policy_hash_helpers_verify_inline_pack_policy() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: inline-policy-pack
  baseUrl: https://registry.example.test
  title: Inline Policy Pack
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: inline_policy_profile
    ruleset: inline-policy-v1
    claimId: inline_policy
    subjectIdType: national_id
    evidencePack:
      policyId: inline-policy
      policy:
        purpose_allowlist:
          - benefit_eligibility
        freshness:
          maxSourceObservedAgeSeconds: 86400
datasets: []
codelists: []
"#,
    )
    .expect("inline policy manifest parses");
    let mut evidence_pack = manifest.evaluation_profiles[0]
        .evidence_pack
        .clone()
        .expect("evidencePack");

    let computed = compute_evidence_pack_policy_hash(&evidence_pack)
        .expect("pack policy hash computes")
        .expect("inline policy hash");
    assert_eq!(
        verify_evidence_pack_policy_hash(&evidence_pack).expect("hash verify handles missing hash"),
        None
    );

    evidence_pack.policy_hash = Some(computed);
    assert_eq!(
        verify_evidence_pack_policy_hash(&evidence_pack).expect("hash verifies"),
        Some(true)
    );

    evidence_pack.policy_hash =
        Some("sha256:0000000000000000000000000000000000000000000000000000000000000000".into());
    assert_eq!(
        verify_evidence_pack_policy_hash(&evidence_pack).expect("hash mismatch verifies"),
        Some(false)
    );
}

#[test]
fn validation_rejects_inline_evidence_pack_policy_hash_mismatch() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: inline-policy-hash-mismatch
  baseUrl: https://registry.example.test
  title: Inline Policy Hash Mismatch
  publisher:
    name: Example Registry
evaluationProfiles:
  - id: inline_policy_profile
    ruleset: inline-policy-v1
    claimId: inline_policy
    subjectIdType: national_id
    evidencePack:
      policyId: inline-policy
      policyHash: sha256:0000000000000000000000000000000000000000000000000000000000000000
      policy:
        purpose_allowlist:
          - benefit_eligibility
        freshness:
          maxSourceObservedAgeSeconds: 86400
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest =
        support::from_yaml(raw).expect("inline policy manifest parses");

    let error = validate_manifest(&manifest).expect_err("policy hash mismatch rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "evaluationProfiles[0].evidencePack.policyHash"
                && error.message.contains("does not match")
        }),
        "expected policyHash mismatch error; got {errors:?}"
    );
}

#[test]
fn ecosystem_bindings_default_empty_for_backwards_compatible_manifests() {
    let manifest = minimal_manifest();

    validate_manifest(&manifest).expect("minimal manifest validates");
    assert!(manifest.ecosystem_bindings.is_empty());

    let compiled = compile_manifest(&manifest).expect("minimal manifest compiles");
    let catalog = render_catalog(&compiled);
    assert!(catalog.get("ecosystemBindings").is_none());
}

#[test]
fn ecosystem_binding_parses_validates_compiles_and_renders_catalog() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: ecosystem-binding
  baseUrl: https://registry.example.test
  title: Ecosystem Binding
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    title: Baseline DPI
    description: Baseline data proofing interface binding
    vocabulary:
      kind: PublicSchema
      concept_maps:
        person_is_alive: publicschema:Person.isAlive
    requestEnvelope:
      kind: REST
      mediaType: application/json
    responseEnvelope:
      kind: minimized-json
      mediaType: application/json
    transport:
      kind: HTTPS
      trust_connector_required: true
    trustFramework:
      kind: national-pki
      trust_list_url: https://trust.example.test/list.json
    credentialFormat:
      kind: SD-JWT VC
      profile: registry-evidence/v1
    assuranceModel:
      scheme: registry-assurance
      minimum_assurance: substantial
    conformance:
      fixtures:
        - id: success-person-is-alive
          path: fixtures/success/person-is-alive.json
    evidencePack:
      packId: oots-birth-evidence/v1
      packVersion: v1
      sourceBasis:
        family: oots-common-data-model
        evidenceType: Birth Evidence
      semanticProfile:
        vocabulary: publicschema
        fit: strong
      evidenceEnvelope:
        identifier: required
        issuing_date: required
        issuingAuthority: required
        is_about: required
        is_conformant_to: required
        distribution: one_or_more
      requiredGates:
        - purpose
        - jurisdiction
        - legal-basis
        - consent
        - authority-basis
        - requester-identity
        - subject-identity
        - subject-relationship
        - assurance
        - source-binding
        - source-freshness
        - requested-disclosure
        - credential-format
        - route-scope
      allowedOutputs:
        - minimized-json
      policyId: baseline-policy
      policyVersion: "2026.06"
      policyHash: sha256:54fcbb33655ddd98d628a0342af2ecd891e89067a167092d86e8a38d94552a3f
      sourceMapping:
        relay_config_ref: relay/source-bindings/person.yaml
        crosswalk_ref: crosswalk/person-public.yaml
      policy:
        purpose_allowlist:
          - benefit_eligibility
        legal_basis:
          required: true
      fixtures:
        - id: success-person-is-alive
          kind: success
          path: fixtures/success/person-is-alive.json
        - id: denied-purpose
          kind: denial
          path: fixtures/denial/purpose.json
      syntheticData:
        - id: person-seed
          path: synthetic/person.csv
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
          - odrl:spatial
    profiles:
      - id: dcat-ap
        version: "3.0.0"
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest =
        support::from_yaml(raw).expect("ecosystem binding manifest parses");

    validate_manifest(&manifest).expect("ecosystem binding manifest validates");
    let binding = &manifest.ecosystem_bindings[0];
    assert_eq!(binding.id, "baseline-dpi/v1");
    assert_eq!(binding.binding_type, "governed-evidence");
    assert_eq!(binding.profiles[0].id, "dcat-ap");
    assert_eq!(
        binding.vocabulary.as_ref().expect("vocabulary")["kind"],
        json!("PublicSchema")
    );

    let compiled = compile_manifest(&manifest).expect("ecosystem binding manifest compiles");
    let catalog = render_catalog(&compiled);
    assert_eq!(
        catalog["ecosystem_bindings"][0]["id"],
        json!("baseline-dpi/v1")
    );
    assert_eq!(catalog["ecosystem_bindings"][0]["version"], json!("v1"));
    assert_eq!(
        catalog["ecosystem_bindings"][0]["type"],
        json!("governed-evidence")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["vocabulary"]["concept_maps"]["person_is_alive"],
        json!("publicschema:Person.isAlive")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["request_envelope"]["kind"],
        json!("REST")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["response_envelope"]["kind"],
        json!("minimized-json")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["transport"]["trust_connector_required"],
        json!(true)
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["trust_framework"]["trust_list_url"],
        json!("https://trust.example.test/list.json")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["credential_format"]["kind"],
        json!("SD-JWT VC")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["assurance_model"]["minimum_assurance"],
        json!("substantial")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["conformance"]["fixtures"][0]["id"],
        json!("success-person-is-alive")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["pack_id"],
        json!("oots-birth-evidence/v1")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["required_gates"][0],
        json!("purpose")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["allowed_outputs"],
        json!(["minimized-json"])
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["policy_id"],
        json!("baseline-policy")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["source_mapping"]["crosswalk_ref"],
        json!("crosswalk/person-public.yaml")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["policy"]["legal_basis"]["required"],
        json!(true)
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["fixtures"][1]["kind"],
        json!("denial")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["synthetic_data"][0]["path"],
        json!("synthetic/person.csv")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["odrl_enforcement"]["profile"],
        json!("registry-evidence-gateway-pdp/v1")
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["odrl_enforcement"]["constraint_terms"],
        json!(["odrl:purpose", "odrl:spatial"])
    );
    assert_eq!(
        catalog["ecosystem_bindings"][0]["profiles"][0]["version"],
        json!("3.0.0")
    );
}

#[test]
fn ecosystem_binding_accepts_every_supported_odrl_enforcement_term() {
    let term_list = SUPPORTED_ODRL_ENFORCEMENT_TERMS
        .iter()
        .map(|term| format!("          - {term}\n"))
        .collect::<String>();
    let raw = format!(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: all-supported-odrl-enforcement
  baseUrl: https://registry.example.test
  title: All Supported ODRL Enforcement
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      packId: oots-birth-evidence/v1
      packVersion: v1
      sourceBasis:
        family: oots-common-data-model
        evidenceType: Birth Evidence
      semanticProfile:
        vocabulary: publicschema
        fit: strong
      evidenceEnvelope:
        identifier: required
        issuing_date: required
        issuingAuthority: required
        is_about: required
        is_conformant_to: required
        distribution: one_or_more
      requiredGates:
        - purpose
        - jurisdiction
        - legal-basis
        - consent
        - authority-basis
        - requester-identity
        - subject-identity
        - subject-relationship
        - assurance
        - source-binding
        - source-freshness
        - requested-disclosure
        - credential-format
        - route-scope
      allowedOutputs:
        - minimized-json
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: {ODRL_ENFORCEMENT_PROFILE}
        constraintTerms:
{term_list}datasets: []
codelists: []
"#
    );
    let manifest: MetadataManifest =
        support::from_yaml(&raw).expect("supported ODRL manifest parses");

    validate_manifest(&manifest).expect("all supported ODRL terms validate");
    let compiled = compile_manifest(&manifest).expect("all supported ODRL terms compile");
    let catalog = render_catalog(&compiled);
    assert_eq!(
        catalog["ecosystem_bindings"][0]["evidence_pack"]["odrl_enforcement"]["constraint_terms"],
        json!(SUPPORTED_ODRL_ENFORCEMENT_TERMS)
    );
}

#[test]
fn validation_rejects_unsupported_odrl_enforcement_terms() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: unsupported-odrl-enforcement
  baseUrl: https://registry.example.test
  title: Unsupported ODRL Enforcement
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
          - odrl:count
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest =
        support::from_yaml(raw).expect("unsupported ODRL manifest parses");

    let error = validate_manifest(&manifest).expect_err("unsupported ODRL term rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.odrlEnforcement.constraintTerms[1]"
                && error.message.contains("unsupported ODRL enforcement term")
        }),
        "expected unsupported ODRL enforcement term error; got {errors:?}"
    );
}

#[test]
fn validation_rejects_wrong_governed_evidence_odrl_enforcement_profile() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: wrong-odrl-enforcement-profile
  baseUrl: https://registry.example.test
  title: Wrong ODRL Enforcement Profile
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v2
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest =
        support::from_yaml(raw).expect("wrong ODRL profile manifest parses");

    let error = validate_manifest(&manifest).expect_err("wrong ODRL profile rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.odrlEnforcement.profile"
                && error
                    .message
                    .contains("ODRL enforcement profile must be registry-evidence-gateway-pdp/v1")
        }),
        "expected wrong ODRL enforcement profile error; got {errors:?}"
    );
}

#[test]
fn validation_rejects_governed_evidence_empty_odrl_enforcement_terms() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: empty-odrl-enforcement-terms
  baseUrl: https://registry.example.test
  title: Empty ODRL Enforcement Terms
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms: []
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest =
        support::from_yaml(raw).expect("empty ODRL terms manifest parses");

    let error = validate_manifest(&manifest).expect_err("empty ODRL terms rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.odrlEnforcement.constraintTerms"
                && error
                    .message
                    .contains("must list at least one constraint term")
        }),
        "expected empty ODRL enforcement terms error; got {errors:?}"
    );
}

#[test]
fn validation_rejects_governed_evidence_binding_without_odrl_enforcement() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: governed-without-enforcement
  baseUrl: https://registry.example.test
  title: Governed Without Enforcement
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      policyId: baseline-policy
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("governed manifest parses");

    let error = validate_manifest(&manifest).expect_err("missing enforcement profile rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.odrlEnforcement"
                && error
                    .message
                    .contains("must declare an ODRL enforcement profile")
        }),
        "expected missing ODRL enforcement error; got {errors:?}"
    );
}

#[test]
fn validation_rejects_governed_evidence_binding_without_policy_identity() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: governed-without-policy-identity
  baseUrl: https://registry.example.test
  title: Governed Without Policy Identity
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("governed manifest parses");

    let error = validate_manifest(&manifest).expect_err("missing policy identity rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.policyId"
                && error.message.contains("must declare evidencePack policyId")
        }),
        "expected missing policyId error; got {errors:?}"
    );
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.policyHash"
                && error
                    .message
                    .contains("must declare evidencePack policyHash")
        }),
        "expected missing policyHash error; got {errors:?}"
    );
}

#[test]
fn validation_rejects_governed_evidence_binding_without_pack_metadata() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: governed-without-pack-metadata
  baseUrl: https://registry.example.test
  title: Governed Without Pack Metadata
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("governed manifest parses");

    let error = validate_manifest(&manifest).expect_err("missing pack metadata rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    for expected_path in [
        "ecosystemBindings[0].evidencePack.packId",
        "ecosystemBindings[0].evidencePack.packVersion",
        "ecosystemBindings[0].evidencePack.sourceBasis",
        "ecosystemBindings[0].evidencePack.semanticProfile",
        "ecosystemBindings[0].evidencePack.evidenceEnvelope",
        "ecosystemBindings[0].evidencePack.requiredGates",
        "ecosystemBindings[0].evidencePack.allowedOutputs",
    ] {
        assert!(
            errors.iter().any(|error| error.path == expected_path),
            "expected missing pack metadata error at {expected_path}; got {errors:?}"
        );
    }
}

#[test]
fn validation_rejects_governed_evidence_binding_missing_required_gate() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: governed-missing-required-gate
  baseUrl: https://registry.example.test
  title: Governed Missing Required Gate
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      packId: oots-birth-evidence/v1
      packVersion: v1
      sourceBasis: { family: oots-common-data-model, evidenceType: Birth Evidence }
      semanticProfile: { vocabulary: publicschema, fit: strong }
      evidenceEnvelope: { identifier: required, distribution: one_or_more }
      requiredGates:
        - purpose
      allowedOutputs:
        - minimized-json
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("governed manifest parses");

    let error = validate_manifest(&manifest).expect_err("missing required gate rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.requiredGates"
                && error.message.contains("jurisdiction")
        }),
        "expected missing jurisdiction gate error; got {errors:?}"
    );
}

#[test]
fn validation_refuses_snake_case_gate_and_output_words_naming_the_kebab_word() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: governed-snake-case-words
  baseUrl: https://registry.example.test
  title: Governed Snake Case Words
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      packId: oots-birth-evidence/v1
      packVersion: v1
      sourceBasis: { family: oots-common-data-model, evidenceType: Birth Evidence }
      semanticProfile: { vocabulary: publicschema, fit: strong }
      evidenceEnvelope: { identifier: required, distribution: one_or_more }
      requiredGates:
        - purpose
        - jurisdiction
        - legal_basis
        - consent
        - authority-basis
        - requester-identity
        - subject-identity
        - subject-relationship
        - assurance
        - source-binding
        - source-freshness
        - requested-disclosure
        - credential-format
        - route-scope
      allowedOutputs:
        - minimized_json
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("governed manifest parses");

    let error = validate_manifest(&manifest).expect_err("snake_case words rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    for expected in [
        "requiredGates must include legal-basis",
        "allowedOutputs must include minimized-json",
    ] {
        assert!(
            errors.iter().any(|error| error.message.contains(expected)),
            "expected `{expected}`; got {errors:?}"
        );
    }
}

#[test]
fn validation_rejects_unsupported_evidence_pack_allowed_output() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: governed-unsupported-output
  baseUrl: https://registry.example.test
  title: Governed Unsupported Output
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      packId: oots-birth-evidence/v1
      packVersion: v1
      sourceBasis: { family: oots-common-data-model, evidenceType: Birth Evidence }
      semanticProfile: { vocabulary: publicschema, fit: strong }
      evidenceEnvelope: { identifier: required, distribution: one_or_more }
      requiredGates:
        - purpose
        - jurisdiction
        - legal-basis
        - consent
        - authority-basis
        - requester-identity
        - subject-identity
        - subject-relationship
        - assurance
        - source-binding
        - source-freshness
        - requested-disclosure
        - credential-format
        - route-scope
      allowedOutputs:
        - sd_jwt_vc
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest = support::from_yaml(raw).expect("governed manifest parses");

    let error = validate_manifest(&manifest).expect_err("unsupported output rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].evidencePack.allowedOutputs[0]"
                && error
                    .message
                    .contains("unsupported evidencePack allowed output")
        }),
        "expected unsupported output error; got {errors:?}"
    );
}

#[test]
fn validation_rejects_unknown_ecosystem_binding_type() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: unknown-ecosystem-binding-type
  baseUrl: https://registry.example.test
  title: Unknown Ecosystem Binding Type
  publisher:
    name: Example Registry
ecosystemBindings:
  - id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: "governed-evidence "
    evidencePack:
      policyId: baseline-policy
      policyHash: sha256:2222222222222222222222222222222222222222222222222222222222222222
      odrlEnforcement:
        profile: registry-evidence-gateway-pdp/v1
        constraintTerms:
          - odrl:purpose
datasets: []
codelists: []
"#;
    let manifest: MetadataManifest =
        support::from_yaml(raw).expect("ecosystem binding manifest parses");

    let error = validate_manifest(&manifest).expect_err("unknown binding type rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "ecosystemBindings[0].type"
                && error
                    .message
                    .contains("ecosystem binding type must be governed-evidence")
        }),
        "expected binding type error; got {errors:?}"
    );
}

#[test]
fn ecosystem_binding_blank_fields_are_rejected() {
    for (binding_body, expected_path) in [
        (
            r#"id: "   "
    version: v1
    profile: baseline-dpi
    type: governed-evidence"#,
            "ecosystemBindings[0].id",
        ),
        (
            r#"id: baseline-dpi/v1
    version: "   "
    profile: baseline-dpi
    type: governed-evidence"#,
            "ecosystemBindings[0].version",
        ),
        (
            r#"id: baseline-dpi/v1
    version: v1
    profile: "   "
    type: governed-evidence"#,
            "ecosystemBindings[0].profile",
        ),
        (
            r#"id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: "   ""#,
            "ecosystemBindings[0].type",
        ),
        (
            r#"id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    title: "   ""#,
            "ecosystemBindings[0].title",
        ),
        (
            r#"id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    description: "   ""#,
            "ecosystemBindings[0].description",
        ),
        (
            r#"id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    evidencePack:
      policyId: "   ""#,
            "ecosystemBindings[0].evidencePack.policyId",
        ),
        (
            r#"id: baseline-dpi/v1
    version: v1
    profile: baseline-dpi
    type: governed-evidence
    profiles:
      - id: profile
        version: "   ""#,
            "ecosystemBindings[0].profiles[0].version",
        ),
    ] {
        let raw = format!(
            r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: blank-ecosystem-binding
  baseUrl: https://registry.example.test
  title: Blank Ecosystem Binding
  publisher:
    name: Example Registry
ecosystemBindings:
  - {binding_body}
datasets: []
codelists: []
"#
        );
        let manifest: MetadataManifest =
            support::from_yaml(&raw).expect("blank ecosystem binding manifest parses");

        let error =
            validate_manifest(&manifest).expect_err("blank ecosystem binding field rejected");
        let MetadataError::Validation { errors } = error else {
            panic!("unexpected error: {error:?}");
        };
        assert!(
            errors.iter().any(|error| {
                error.path == expected_path && error.message.contains("must not be empty")
            }),
            "expected blank field error at {expected_path}; got {errors:?}"
        );
    }
}

#[test]
fn validation_rejects_registry_evidence_unresolved_ruleset() {
    let mut manifest = evidence_offering_manifest();
    manifest.datasets[0].evidence_offerings[0].access.ruleset = "missing_profile".to_string();

    let error = validate_manifest(&manifest).expect_err("unresolved ruleset rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(errors.iter().any(|error| {
        error.path == "datasets[0].evidenceOfferings[0].access.ruleset"
            && error
                .message
                .contains("must reference a known evaluation profile")
    }));
}

#[test]
fn validation_rejects_blank_registry_evidence_conforms_to() {
    let mut manifest = evidence_offering_manifest();
    manifest.datasets[0].evidence_offerings[0]
        .access
        .conforms_to = Some("   ".to_string());

    let error = validate_manifest(&manifest).expect_err("blank conformance target rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(errors.iter().any(|error| {
        error.path == "datasets[0].evidenceOfferings[0].access.conformsTo"
            && error.message.contains("registry-evidence access")
    }));
}

#[test]
fn validation_accepts_a_registry_evidence_conforms_to_that_is_not_a_uri() {
    // conforms_to names the response profile the endpoint returns, and the
    // portable manifest layer deliberately does not pin it to a product's
    // contract version, so a bare profile identifier is a legitimate value.
    // Requiring a URI here would reject what the Evidence runtime returns.
    let mut manifest = evidence_offering_manifest();
    manifest.datasets[0].evidence_offerings[0]
        .access
        .conforms_to = Some("registry.assertion-evidence/v1".to_string());

    validate_manifest(&manifest).expect("a profile identifier is a valid conformance target");
}

#[test]
fn validation_rejects_duplicate_evaluation_profile_ids() {
    let mut manifest = evidence_offering_manifest();
    manifest
        .evaluation_profiles
        .push(manifest.evaluation_profiles[0].clone());

    let error = validate_manifest(&manifest).expect_err("duplicate profile rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(errors.iter().any(|error| {
        error.path == "evaluationProfiles[1].id"
            && error
                .message
                .contains("evaluation profile id must be unique")
    }));
}

#[test]
fn manifest_rejects_a_retired_federation_block() {
    let raw = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: retired-federation
  baseUrl: https://registry.example.test
  title: Retired Federation
  publisher:
    name: Example Registry
federation:
  node_id: did:web:registry.example.test
  issuer: https://registry.example.test
  jwks_uri: https://registry.example.test/.well-known/jwks.json
  federation_api: https://registry.example.test/federation
  supported_protocol_versions:
    - registry-notary-federation/v0.1
"#;

    let error = support::from_yaml(raw).expect_err("retired federation block rejected");

    assert!(
        error.to_string().contains("federation"),
        "expected the unknown-field error to name federation, got: {error}"
    );
}

#[test]
fn validation_requires_https_endpoints_for_registry_evidence_access() {
    let mut manifest = evidence_offering_manifest();
    let access = &mut manifest.datasets[0].evidence_offerings[0].access;
    access.endpoint_url = Some("http://evidence.example.test/v1/assertions".to_string());
    access.discovery_url = Some("http://evidence.example.test/.well-known/jwks.json".to_string());

    let error = validate_manifest(&manifest).expect_err("insecure evidence endpoints rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors
            .iter()
            .any(|error| error.path == "datasets[0].evidenceOfferings[0].access.endpointUrl"),
        "expected an endpointUrl error, got: {errors:?}"
    );
    assert!(
        errors
            .iter()
            .any(|error| error.path == "datasets[0].evidenceOfferings[0].access.discoveryUrl"),
        "expected a discoveryUrl error, got: {errors:?}"
    );
}

#[test]
fn validation_requires_declared_endpoints_for_registry_evidence_access() {
    let mut manifest = evidence_offering_manifest();
    let access = &mut manifest.datasets[0].evidence_offerings[0].access;
    access.endpoint_url = None;
    access.discovery_url = None;
    access.conforms_to = None;

    let error = validate_manifest(&manifest).expect_err("undeclared evidence access rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    for field in ["endpointUrl", "discoveryUrl", "conformsTo"] {
        let path = format!("datasets[0].evidenceOfferings[0].access.{field}");
        assert!(
            errors
                .iter()
                .any(|error| error.path == path
                    && error.message.contains("registry-evidence access")),
            "expected a registry-evidence error for {field}, got: {errors:?}"
        );
    }
}

#[test]
fn validation_leaves_an_unrecognized_access_kind_to_the_consuming_runtime() {
    let mut manifest = evidence_offering_manifest();
    let access = &mut manifest.datasets[0].evidence_offerings[0].access;
    access.kind = "registry-notary".to_string();
    access.conforms_to = Some("https://example.test/protocols/some-other-service".to_string());

    validate_manifest(&manifest)
        .expect("the portable layer does not enumerate product access kinds");
}

#[test]
fn policy_manifest_validates_and_renders_odrl_offer() {
    let mut manifest = fixture("example-civil-registration");
    manifest.catalog.participant_id = Some("did:web:civil-registration.example.gov".to_string());
    manifest.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: Some("https://civil-registration.example.gov/datasets/vital-events#offer".to_string()),
        assigner: Some("did:web:civil-registration.example.gov".to_string()),
        profile: vec![
            "https://civil-registration.example.gov/odrl/profile/data-sharing".to_string(),
        ],
        permissions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:use".to_string(),
            target: None,
            assignee: None,
            constraints: vec![
                registry_manifest_core::PolicyConstraintManifest {
                    left_operand: "odrl:purpose".to_string(),
                    operator: "odrl:isA".to_string(),
                    right_operand: registry_manifest_core::PolicyOperandValue {
                        iri: Some(
                            "https://civil-registration.example.gov/purpose/service-delivery"
                                .to_string(),
                        ),
                        value: None,
                    },
                    unit: None,
                    datatype: None,
                },
                registry_manifest_core::PolicyConstraintManifest {
                    left_operand: "odrl:count".to_string(),
                    operator: "odrl:lteq".to_string(),
                    right_operand: registry_manifest_core::PolicyOperandValue {
                        iri: None,
                        value: Some("10".to_string()),
                    },
                    unit: None,
                    datatype: None,
                },
            ],
            duties: vec![registry_manifest_core::PolicyDutyManifest {
                action: "odrl:attribute".to_string(),
                target: None,
                assignee: None,
                constraints: Vec::new(),
            }],
        }],
        prohibitions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:sell".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
            duties: Vec::new(),
        }],
        obligations: Vec::new(),
    });

    validate_manifest(&manifest).expect("policy validates");
    let compiled = compile_manifest(&manifest).expect("compile");
    let dcat = render_base_dcat(&compiled);
    let policy = &dcat["dcat:dataset"][0]["odrl:hasPolicy"];

    assert_eq!(policy["@type"], json!("odrl:Offer"));
    assert_eq!(
        policy["odrl:uid"],
        json!("https://civil-registration.example.gov/datasets/vital-events#offer")
    );
    assert_eq!(
        policy["odrl:assigner"]["@id"],
        json!("did:web:civil-registration.example.gov")
    );
    assert!(policy["odrl:profile"].is_array());
    assert_eq!(
        policy["odrl:permission"][0]["odrl:target"]["@id"],
        json!("#dataset-vital-events")
    );
    assert_eq!(
        policy["odrl:permission"][0]["odrl:action"]["@id"],
        json!("odrl:use")
    );
    assert_eq!(
        policy["odrl:permission"][0]["odrl:constraint"][0]["odrl:leftOperand"]["@id"],
        json!("odrl:purpose")
    );
    assert!(
        dcat["@context"].get("odrl:rightOperand").is_none(),
        "rightOperand must not be globally coerced to @id because literal operands are valid"
    );
    assert_eq!(
        policy["odrl:permission"][0]["odrl:constraint"][1]["odrl:rightOperand"],
        json!("10")
    );
    assert_eq!(
        policy["odrl:permission"][0]["odrl:duty"][0]["odrl:action"]["@id"],
        json!("odrl:attribute")
    );
    assert_eq!(
        policy["odrl:prohibition"][0]["odrl:action"]["@id"],
        json!("odrl:sell")
    );
    assert!(policy.get("odrl:obligation").is_none());
}

#[test]
fn absent_policy_never_fabricates_odrl_terms_across_renderers() {
    let compiled = compile_manifest(&fixture("example-civil-registration")).expect("compile");
    assert!(compiled.dataset("vital-events").unwrap().policy.is_none());

    for (label, document) in [
        ("base DCAT", render_base_dcat(&compiled)),
        ("BRegDCAT-AP", render_breg_dcat_ap(&compiled)),
    ] {
        let dataset = &document["dcat:dataset"][0];
        assert!(
            dataset.get("odrl:hasPolicy").is_none(),
            "{label} must omit odrl:hasPolicy when no policy is authored"
        );
        let serialized = serde_json::to_string(&document).expect("serialize");
        for forbidden in ["odrl:Offer", "odrl:use", "#policy-vital-events-offer"] {
            assert!(
                !serialized.contains(forbidden),
                "{label} must not fabricate {forbidden}"
            );
        }
    }

    let cpsv_compiled = compile_manifest(&service_first_fixture()).expect("compile service-first");
    let cpsv = render_cpsv_ap(&cpsv_compiled);
    let cpsv_serialized = serde_json::to_string(&cpsv).expect("serialize cpsv");
    for forbidden in ["odrl:Offer", "odrl:use", "#policy-"] {
        assert!(
            !cpsv_serialized.contains(forbidden),
            "CPSV-AP must not fabricate {forbidden}"
        );
    }
    for node in cpsv["@graph"].as_array().expect("@graph") {
        assert!(
            node.get("odrl:hasPolicy").is_none(),
            "CPSV-AP dataset nodes must omit odrl:hasPolicy when no policy is authored"
        );
    }

    let collection = render_policy_collection(&compiled);
    assert_eq!(collection["@graph"], json!([]));
    assert!(render_dataset_policy_document(&compiled, "vital-events").is_none());
    assert!(render_dataset_policy_document(&compiled, "missing").is_none());
}

#[test]
fn restricted_authored_policy_survives_across_all_renderers() {
    let mut manifest = service_first_fixture();
    manifest.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: Some("https://child-support.example.gov/policies/cases#offer".to_string()),
        assigner: Some(
            "https://child-support.example.gov/authorities/child-support-authority".to_string(),
        ),
        profile: vec!["https://child-support.example.gov/profiles/access/v1".to_string()],
        permissions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:read".to_string(),
            target: None,
            assignee: None,
            constraints: vec![registry_manifest_core::PolicyConstraintManifest {
                left_operand: "odrl:purpose".to_string(),
                operator: "odrl:eq".to_string(),
                right_operand: registry_manifest_core::PolicyOperandValue {
                    iri: Some("https://child-support.example.gov/purposes/eligibility".to_string()),
                    value: None,
                },
                unit: None,
                datatype: None,
            }],
            duties: Vec::new(),
        }],
        prohibitions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:distribute".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
            duties: Vec::new(),
        }],
        obligations: Vec::new(),
    });
    validate_manifest(&manifest).expect("restricted policy validates");
    let compiled = compile_manifest(&manifest).expect("compile");

    let base_dcat = render_base_dcat(&compiled);
    let breg_dcat = render_breg_dcat_ap(&compiled);
    let cpsv = render_cpsv_ap(&compiled);
    let collection = render_policy_collection(&compiled);
    let policy_doc = render_dataset_policy_document(&compiled, "child-support-cases")
        .expect("authored dataset policy renders");
    assert!(render_dataset_policy_document(&compiled, "health-coverage").is_none());

    let cpsv_cases = cpsv["@graph"]
        .as_array()
        .expect("@graph")
        .iter()
        .find(|node| node["dcterms:identifier"] == "child-support-cases")
        .expect("child-support-cases node");
    let cpsv_health = cpsv["@graph"]
        .as_array()
        .expect("@graph")
        .iter()
        .find(|node| node["dcterms:identifier"] == "health-coverage")
        .expect("health-coverage node");
    assert!(cpsv_health.get("odrl:hasPolicy").is_none());

    assert_eq!(collection["@graph"].as_array().expect("graph").len(), 1);
    for (label, policy) in [
        ("base DCAT", &base_dcat["dcat:dataset"][0]["odrl:hasPolicy"]),
        (
            "BRegDCAT-AP",
            &breg_dcat["dcat:dataset"][0]["odrl:hasPolicy"],
        ),
        ("CPSV-AP", &cpsv_cases["odrl:hasPolicy"]),
        ("policy collection", &collection["@graph"][0]),
        ("policy document", &policy_doc),
    ] {
        assert_eq!(
            policy["@id"],
            json!("https://child-support.example.gov/policies/cases#offer"),
            "{label}"
        );
        assert_eq!(policy["@type"], json!("odrl:Offer"), "{label}");
        assert_eq!(
            policy["odrl:permission"][0]["odrl:action"]["@id"],
            json!("odrl:read"),
            "{label}"
        );
        assert_eq!(
            policy["odrl:permission"][0]["odrl:constraint"][0]["odrl:rightOperand"]["@id"],
            json!("https://child-support.example.gov/purposes/eligibility"),
            "{label}"
        );
        assert_eq!(
            policy["odrl:prohibition"][0]["odrl:action"]["@id"],
            json!("odrl:distribute"),
            "{label}"
        );
    }

    // A prohibition-only authored policy must not emit an empty odrl:permission array.
    let mut prohibition_only = fixture("example-civil-registration");
    prohibition_only.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: Some("https://civil-registration.example.gov/policies/no-resale".to_string()),
        assigner: None,
        profile: Vec::new(),
        permissions: Vec::new(),
        prohibitions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:sell".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
            duties: Vec::new(),
        }],
        obligations: Vec::new(),
    });
    validate_manifest(&prohibition_only).expect("prohibition-only policy validates");
    let compiled_prohibition = compile_manifest(&prohibition_only).expect("compile");
    let rendered = render_dataset_policy_document(&compiled_prohibition, "vital-events")
        .expect("prohibition-only policy renders");
    assert!(rendered.get("odrl:permission").is_none());
    assert_eq!(
        rendered["odrl:prohibition"][0]["odrl:action"]["@id"],
        json!("odrl:sell")
    );
}

#[test]
fn policy_documents_are_dataset_scoped_json_ld() {
    let mut manifest = fixture("example-civil-registration");
    manifest.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: None,
        assigner: None,
        profile: Vec::new(),
        permissions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:read".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
            duties: Vec::new(),
        }],
        prohibitions: Vec::new(),
        obligations: Vec::new(),
    });
    let compiled = compile_manifest(&manifest).expect("compile");

    let collection = render_policy_collection(&compiled);
    assert_eq!(
        collection["@id"],
        json!("https://civil-registration.example.gov/metadata/policies")
    );
    assert_eq!(
        collection["@context"]["odrl"],
        json!("http://www.w3.org/ns/odrl/2/")
    );
    assert_eq!(collection["@graph"].as_array().expect("graph").len(), 1);
    assert_eq!(
        collection["@graph"][0]["odrl:permission"][0]["odrl:target"]["@id"],
        json!("#dataset-vital-events")
    );

    let policy =
        render_dataset_policy_document(&compiled, "vital-events").expect("dataset policy renders");
    assert_eq!(policy["@id"], json!("#policy-vital-events-offer"));
    assert_eq!(policy["@type"], json!("odrl:Offer"));
    assert!(render_dataset_policy_document(&compiled, "missing").is_none());
}

#[test]
fn generated_manifest_owned_formats_carry_schema_versions() {
    let mut manifest = service_first_fixture();
    manifest.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: None,
        assigner: None,
        profile: Vec::new(),
        permissions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:read".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
            duties: Vec::new(),
        }],
        prohibitions: Vec::new(),
        obligations: Vec::new(),
    });
    let compiled = compile_manifest(&manifest).expect("compile");

    assert_eq!(
        render_catalog(&compiled)["schema_version"],
        json!("registry-manifest-catalog/v1")
    );

    let evidence_offerings = registry_manifest_core::render_evidence_offerings(&compiled);
    assert_eq!(
        evidence_offerings["schema_version"],
        json!("registry-manifest-evidence-offerings/v1")
    );
    assert_eq!(
        render_evidence_offering(&compiled, "health-coverage-evidence-offering")
            .expect("offering renders")["schema_version"],
        json!("registry-manifest-evidence-offering/v1")
    );

    let policy_collection = render_policy_collection(&compiled);
    assert_eq!(
        policy_collection["schema_version"],
        json!("registry-manifest-policy-collection/v1")
    );
    assert_eq!(
        render_dataset_policy_document(&compiled, "child-support-cases").expect("policy renders")
            ["schema_version"],
        json!("registry-manifest-policy/v1")
    );

    assert_eq!(
        render_shacl(&compiled)["schema_version"],
        json!("registry-manifest-shacl/v1")
    );
    assert_eq!(
        render_ogc_records_items(&compiled)["schema_version"],
        json!("registry-manifest-ogc-records/v1")
    );
    assert_eq!(
        render_entity_schema_draft_2020_12(&compiled, "child-support-cases", "case")
            .expect("entity schema renders")["schema_version"],
        json!("registry-manifest-entity-json-schema/v1")
    );
    assert_eq!(
        render_form_schema_draft_2020_12(&compiled, "child-support-review-form")
            .expect("form schema renders")["schema_version"],
        json!("registry-manifest-form-json-schema/v1")
    );
}

fn contains_key(value: &Value, key: &str) -> bool {
    match value {
        Value::Object(object) => object
            .iter()
            .any(|(candidate, value)| candidate == key || contains_key(value, key)),
        Value::Array(values) => values.iter().any(|value| contains_key(value, key)),
        _ => false,
    }
}

#[test]
fn standards_profile_outputs_do_not_carry_manifest_schema_versions() {
    let mut manifest = fixture("example-civil-registration");
    manifest.codelists[0].version = Some("2026.1".to_string());
    manifest.codelists[0].valid_from = Some("2026-06-11".to_string());
    manifest.codelists[0].valid_to = Some("2027-06-11".to_string());
    let compiled = compile_manifest(&manifest).expect("compile");

    for (label, document) in [
        ("BRegDCAT-AP", render_breg_dcat_ap(&compiled)),
        ("base DCAT", render_base_dcat(&compiled)),
        ("CPSV-AP", render_cpsv_ap(&compiled)),
        (
            "profile DCAT",
            render_dcat_profile(&compiled, "bregdcat-ap").expect("profile renders"),
        ),
    ] {
        for key in ["schema_version", "version", "validFrom", "validTo"] {
            assert!(
                !contains_key(&document, key),
                "{label} is standards-owned and must not carry manifest-owned `{key}` markers"
            );
        }
    }
}

#[test]
fn jsonld_context_maps_manifest_version_terms() {
    let mut manifest = fixture("example-civil-registration");
    manifest.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: None,
        assigner: None,
        profile: Vec::new(),
        permissions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "odrl:read".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
            duties: Vec::new(),
        }],
        prohibitions: Vec::new(),
        obligations: Vec::new(),
    });
    let compiled = compile_manifest(&manifest).expect("compile");

    for context in [
        render_shacl(&compiled)["@context"].clone(),
        render_policy_collection(&compiled)["@context"].clone(),
        render_dataset_policy_document(&compiled, "vital-events").expect("policy renders")
            ["@context"]
            .clone(),
    ] {
        assert_eq!(
            context["schema_version"],
            json!("registry_manifest:schemaVersion")
        );
        assert_eq!(context["version"], json!("registry_manifest:version"));
        assert_eq!(context["valid_from"], json!("registry_manifest:validFrom"));
        assert_eq!(context["valid_to"], json!("registry_manifest:validTo"));
    }
}

#[test]
fn policy_validation_rejects_ambiguous_or_textual_terms() {
    let mut manifest = fixture("example-civil-registration");
    manifest.datasets[0].policy = Some(registry_manifest_core::DatasetPolicyManifest {
        uid: Some("ftp://example.gov/policy".to_string()),
        assigner: Some("did:web:civil-registration.example.gov".to_string()),
        profile: Vec::new(),
        permissions: vec![registry_manifest_core::PolicyRuleManifest {
            action: "use".to_string(),
            target: None,
            assignee: None,
            constraints: vec![registry_manifest_core::PolicyConstraintManifest {
                left_operand: "odrl:purpose".to_string(),
                operator: "odrl:isA".to_string(),
                right_operand: registry_manifest_core::PolicyOperandValue {
                    iri: None,
                    value: Some("service delivery".to_string()),
                },
                unit: None,
                datatype: None,
            }],
            duties: vec![registry_manifest_core::PolicyDutyManifest {
                action: "attribute".to_string(),
                target: None,
                assignee: None,
                constraints: Vec::new(),
            }],
        }],
        prohibitions: Vec::new(),
        obligations: vec![registry_manifest_core::PolicyDutyManifest {
            action: "odrl:reviewPolicy".to_string(),
            target: None,
            assignee: None,
            constraints: Vec::new(),
        }],
    });

    let err = validate_manifest(&manifest).expect_err("policy should fail validation");
    let MetadataError::Validation { errors } = err else {
        panic!("expected validation errors");
    };
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[0].policy.uid"));
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[0].policy.permissions[0].action"));
    assert!(errors.iter().any(|error| {
        error.path == "datasets[0].policy.permissions[0].constraints[0].rightOperand"
    }));
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[0].policy.permissions[0].duties[0].action"));
    assert!(errors
        .iter()
        .any(|error| error.path == "datasets[0].policy.obligations"));
}

#[test]
fn compile_expands_vocabularies_and_codelist_schemes() {
    let compiled = compile_manifest(&fixture("example-civil-registration")).expect("compile");
    let catalog = render_catalog(&compiled);

    assert_matches_golden(
        "catalog",
        &catalog,
        include_str!("fixtures/golden/example-civil-registration.catalog.json"),
    );
    assert_eq!(catalog["id"], json!("example-civil-registration"));
    assert_eq!(
        catalog["profiles"],
        json!([{ "id": "example-civil-registration", "version": "1" }])
    );
    let fields = catalog["datasets"][0]["entities"][0]["fields"]
        .as_array()
        .expect("fields");
    let person_id = fields
        .iter()
        .find(|field| field["name"] == "person_id")
        .expect("person_id field");
    let sex = fields
        .iter()
        .find(|field| field["name"] == "sex")
        .expect("sex field");
    assert_eq!(
        person_id["concepts"][0],
        json!("https://person-schema.example.gov/vocab/Person.identifier")
    );
    assert_eq!(
        sex["codelist_scheme_iri"],
        json!("https://civil-registration.example.gov/codelists/sex")
    );
}

#[test]
fn dcat_profiles_render_separate_artifacts() {
    let compiled = compile_manifest(&fixture("example-civil-registration")).expect("compile");
    let base = render_base_dcat(&compiled);
    let breg = render_breg_dcat_ap(&compiled);

    assert_matches_golden(
        "base DCAT",
        &base,
        include_str!("fixtures/golden/example-civil-registration.base-dcat.json"),
    );
    assert_matches_golden(
        "BRegDCAT-AP",
        &breg,
        include_str!("fixtures/golden/example-civil-registration.breg-dcat-ap.json"),
    );
    assert_eq!(base["@type"], json!("dcat:Catalog"));
    assert!(base.get("sh:shapesGraph").is_none());
    assert_eq!(
        breg["@id"],
        json!("https://civil-registration.example.gov/metadata/dcat.bregdcat-ap.jsonld")
    );
    assert_eq!(
        base["dcterms:identifier"],
        json!("example-civil-registration")
    );
    assert_eq!(
        breg["dcterms:identifier"],
        json!("example-civil-registration")
    );
    let included = breg["@included"].as_array().expect("@included");
    let standard_ids = included
        .iter()
        .filter(|node| node["@type"] == "dcterms:Standard")
        .map(|node| node["@id"].as_str().expect("standard id"))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        included
            .iter()
            .filter(|node| node["@type"] == "dcterms:Standard")
            .count(),
        standard_ids.len(),
        "conformsTo standard nodes must not be duplicated when BReg builds on base DCAT"
    );
    assert!(included.iter().any(|node| {
        node["@id"] == "https://semiceu.github.io/BRegDCAT-AP/releases/3.0.0/"
            && node["@type"] == "dcterms:Standard"
    }));
    assert!(
        !standard_ids.contains("https://spec.openapis.org/oas/v3.1.0"),
        "OpenAPI conformance must only appear when an API artifact is explicitly modeled"
    );
    assert!(
        base["dcat:dataset"][0].get("dcat:distribution").is_none(),
        "base DCAT must not synthesize entity REST distributions"
    );
    assert_eq!(
        render_dcat_profile(&compiled, "bregdcat-ap").unwrap()["@id"],
        breg["@id"]
    );
}

#[test]
fn breg_dcat_corporate_body_publisher_renders_controlled_scheme_reference() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: corporate-body-publisher
  baseUrl: https://data.example.test
  title: Corporate Body Publisher
  publisher:
    name: Directorate-General for Digital Services
    iri: http://publications.europa.eu/resource/authority/corporate-body/DIGIT
    authorityType: http://purl.org/adms/publishertype/NonProfitOrganisation
datasets:
  - id: dataset
    title: Dataset
    entities: []
"#,
    )
    .expect("manifest parses");
    let compiled = compile_manifest(&manifest).expect("compile");
    let breg = render_breg_dcat_ap(&compiled);

    assert_eq!(
        breg["dcterms:publisher"]["@id"],
        json!("http://publications.europa.eu/resource/authority/corporate-body/DIGIT")
    );
    assert_eq!(
        breg["dcterms:publisher"]["skos:inScheme"],
        json!("http://publications.europa.eu/resource/authority/corporate-body"),
        "BRegDCAT-AP validator profiles expect MDR corporate-body publishers to carry their controlled scheme"
    );
}

#[test]
fn breg_dcat_declares_both_catalog_theme_taxonomies_for_semic_smoke_checks() {
    let compiled = compile_manifest(&fixture("example-civil-registration")).expect("compile");
    let breg = render_breg_dcat_ap(&compiled);

    assert_eq!(
        breg["dcat:themeTaxonomy"],
        json!([
            "http://publications.europa.eu/resource/authority/data-theme",
            "http://eurovoc.europa.eu/100141"
        ]),
        "The BRegDCAT-AP smoke artifact intentionally exposes both EU data-theme and EuroVoc concept schemes"
    );
}

#[test]
fn compiled_metadata_filter_prunes_hidden_codelists() {
    let manifest = manifest_with_body(
        r#"
datasets:
  - id: people
    title: People
    entities:
      - name: public
        title: Public Person
        identifiers:
          - name: id
            kind: local
        fields:
          - name: id
            type: string
            required: true
          - name: public_status
            type: code
            codelist: public_status
      - name: hidden
        title: Hidden Person
        identifiers:
          - name: id
            kind: local
        fields:
          - name: id
            type: string
            required: true
          - name: hidden_status
            type: code
            codelist: hidden_status
codelists:
  - id: public_status
    schemeIri: https://registry.example.test/codelists/public-status
    concepts:
      - code: active
  - id: hidden_status
    schemeIri: https://registry.example.test/codelists/hidden-status
    concepts:
      - code: secret
"#,
    );
    let compiled = compile_manifest(&manifest).expect("compile");
    let scoped = compiled.filter(|_dataset, entity| entity.name == "public");
    let shacl = render_shacl(&scoped);
    let raw = serde_json::to_string(&shacl).expect("SHACL serializes");

    assert!(raw.contains("https://registry.example.test/codelists/public-status"));
    assert!(
        !raw.contains("https://registry.example.test/codelists/hidden-status"),
        "filtered metadata must not retain codelists referenced only by hidden entities"
    );
}

#[test]
fn breg_dcat_emits_standard_public_service_evidence_without_source_truth_claims() {
    let mut manifest = fixture("example-civil-registration");
    manifest.datasets[0].applicable_legislation =
        vec!["http://data.europa.eu/eli/reg/2024/1/oj".to_string()];
    manifest.datasets[0].public_services = vec![registry_manifest_core::PublicServiceManifest {
        id: Some("civil-registration-service".to_string()),
        title: registry_manifest_core::LocalizedText::Plain("Civil registration".to_string()),
        description: Some(registry_manifest_core::LocalizedText::Plain(
            "Public service producing civil registration data".to_string(),
        )),
    }];
    let compiled = compile_manifest(&manifest).expect("compile");
    let breg = render_breg_dcat_ap(&compiled);
    let dataset = &breg["dcat:dataset"][0];

    assert_eq!(
        dataset["dcatap:applicableLegislation"],
        json!(["http://data.europa.eu/eli/reg/2024/1/oj"])
    );
    assert_eq!(
        breg["@context"]["cpsv"],
        json!("http://purl.org/vocab/cpsv#")
    );
    let included = breg["@included"].as_array().expect("@included");
    let service = included
        .iter()
        .find(|node| node["@type"] == "cpsv:PublicService")
        .expect("public service node");
    assert_eq!(service["@id"], json!("civil-registration-service"));
    assert_eq!(service["dcterms:title"], json!("Civil registration"));
    assert_eq!(service["cpsv:produces"], json!("#dataset-vital-events"));
    assert!(
        service["registry_manifest:sourceOfTruth"].is_null(),
        "the catalog publishes standard CPSV evidence, not an authority verdict"
    );
}

#[test]
fn shacl_uses_standard_constraint_slots() {
    let compiled = compile_manifest(&fixture("example-civil-registration")).expect("compile");
    let shape = entity_shacl_shape(&compiled, "vital-events", "person");
    let properties = shape["sh:property"].as_array().expect("properties");
    let person_id = properties
        .iter()
        .find(|property| property["sh:name"] == "person_id")
        .expect("person_id property");
    let sex = properties
        .iter()
        .find(|property| property["sh:name"] == "sex")
        .expect("sex property");

    assert_eq!(person_id["sh:minLength"], json!(1));
    assert_eq!(person_id["sh:maxLength"], json!(64));
    assert_eq!(person_id["sh:pattern"], json!("^[A-Za-z0-9-]+$"));
    assert_eq!(
        sex["skos:inScheme"],
        json!("https://civil-registration.example.gov/codelists/sex")
    );
    let shacl = render_shacl(&compiled);
    assert_matches_golden(
        "SHACL",
        &shacl,
        include_str!("fixtures/golden/example-civil-registration.shacl.json"),
    );
    let graph = shacl["@graph"].as_array().unwrap().clone();
    assert!(graph.iter().any(|node| {
        node["@type"] == "skos:ConceptScheme"
            && node["@id"] == "https://civil-registration.example.gov/codelists/sex"
            && node["rdfs:seeAlso"] == "https://civil-registration.example.gov/codelists/sex.ttl"
    }));
}

#[test]
fn json_schema_renderer_uses_draft_2020_12_and_required_fields() {
    let compiled = compile_manifest(&fixture("example-social-benefits")).expect("compile");
    let schema =
        render_entity_schema_draft_2020_12(&compiled, "social-registry", "enrollment").unwrap();

    assert_matches_golden(
        "entity JSON Schema",
        &schema,
        include_str!("fixtures/golden/example-social-benefits.enrollment.schema.json"),
    );
    assert_eq!(
        schema["$schema"],
        json!("https://json-schema.org/draft/2020-12/schema")
    );
    assert_eq!(
        schema["$id"],
        json!("https://social-protection.example.gov/metadata/schema/social-registry/enrollment/schema.json")
    );
    assert_eq!(
        schema["required"],
        json!(["enrollment_id", "enrollment_status"])
    );
    assert_eq!(
        schema["properties"]["enrollment_status"]["enum"],
        json!(["active", "suspended", "closed"])
    );
}

#[test]
fn breg_dcat_preserves_active_adms_status() {
    let compiled = compile_manifest(&fixture("example-social-benefits")).expect("compile");
    let dcat = render_breg_dcat_ap(&compiled);
    assert_eq!(
        dcat["dcat:dataset"][0]["adms:status"],
        "http://purl.org/adms/status/Active"
    );
}

#[test]
fn breg_dcat_omits_empty_cccev_predicates_on_requirements() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: minimal-requirement
  baseUrl: https://data.example.test
  title: Minimal Requirement
  publisher:
    name: Example Authority
  applicationProfiles:
    - id: bregdcat-ap
      version: "3.0.0"
requirements:
  - id: bare_requirement
    iri: https://data.example.test/requirements/bare
    title: Bare requirement
    description: Requirement without information concepts or reference frameworks.
evidenceTypes:
  - id: bare_evidence
    iri: https://data.example.test/evidence-types/bare
    title: Bare evidence
    proves:
      - bare_requirement
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
        fields:
          - name: id
            type: string
"#,
    )
    .expect("manifest parses");
    let compiled = compile_manifest(&manifest).expect("compile");
    let dcat = render_breg_dcat_ap(&compiled);
    let graph = dcat["@graph"].as_array().expect("@graph");
    let requirement = graph
        .iter()
        .find(|node| node["@id"] == "https://data.example.test/requirements/bare")
        .expect("requirement node present");
    assert!(
        requirement.get("cccev:hasConcept").is_none(),
        "cccev:hasConcept must be omitted when there are no information concepts, got {requirement}"
    );
    assert!(
        requirement.get("cccev:isDerivedFrom").is_none(),
        "cccev:isDerivedFrom must be omitted when there are no reference frameworks, got {requirement}"
    );
}

#[test]
fn validation_rejects_grouped_evidence_list_that_does_not_prove_requirement() {
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: grouped-evidence-validation
  baseUrl: https://data.example.test
  title: Grouped Evidence Validation
  publisher:
    name: Example Authority
requirements:
  - id: target_requirement
    title: Target requirement
    evidenceTypeLists:
      - id: grouped-option
        evidenceTypes:
          - unrelated_evidence
  - id: unrelated_requirement
    title: Unrelated requirement
evidenceTypes:
  - id: unrelated_evidence
    title: Unrelated evidence
    proves:
      - unrelated_requirement
"#,
    )
    .expect("manifest parses");

    let error = validate_manifest(&manifest).expect_err("invalid evidence group rejected");
    let MetadataError::Validation { errors } = error else {
        panic!("unexpected error: {error:?}");
    };
    assert!(
        errors.iter().any(|error| {
            error.path == "requirements[0].evidenceTypeLists[0].evidenceTypes[0]"
                && error
                    .message
                    .contains("listed evidence type must prove the owning requirement")
        }),
        "expected grouped evidence validation error, got {errors:#?}"
    );
}

#[test]
fn ogc_records_items_are_link_free() {
    let compiled = compile_manifest(&fixture("example-benefits-sync")).expect("compile");
    let items = render_ogc_records_items(&compiled);

    assert_matches_golden(
        "OGC record body",
        &items,
        include_str!("fixtures/golden/example-benefits-sync.ogc-records-items.json"),
    );
    assert_eq!(items["type"], json!("FeatureCollection"));
    assert_eq!(items["features"][0]["properties"]["type"], json!("Record"));
    assert!(items.get("links").is_none());
    assert!(items["features"][0].get("links").is_none());
}

// The generated property identity of a field is `fields[].concepts[0]`, and the
// deterministic manifest URI when the list is empty. These tests pin that rule
// for zero, one, and many concepts so a renderer change cannot move it quietly.
#[test]
fn field_concept_count_selects_the_generated_property_identity() {
    let compiled = compile_manifest(&aligned_person_concepts_fixture()).expect("compile");
    let shape = entity_shacl_shape(&compiled, "person-register", "person");

    assert_eq!(
        field_shape_path(&shape, "person_id"),
        json!(
            "https://person-register.example.gov/metadata/datasets/person-register/entities/person/fields/person_id"
        ),
        "a field with no concept must fall back to its deterministic manifest URI"
    );
    assert_eq!(
        field_shape_path(&shape, "given_name"),
        json!("https://publicschema.org/given_name"),
        "a field with one concept must use that concept as sh:path"
    );
    assert_eq!(
        field_shape_path(&shape, "birth_date"),
        json!("https://publicschema.org/date_of_birth"),
        "a field with several concepts must use the first entry as sh:path"
    );

    let schema =
        render_entity_schema_draft_2020_12(&compiled, "person-register", "person").expect("schema");
    assert!(
        schema["properties"]["person_id"]
            .get("x-concept-uri")
            .is_none(),
        "a field with no concept must not carry x-concept-uri"
    );
    assert_eq!(
        schema["properties"]["given_name"]["x-concept-uri"],
        json!("https://publicschema.org/given_name")
    );
    assert_eq!(
        schema["properties"]["birth_date"]["x-concept-uri"],
        json!("https://publicschema.org/date_of_birth"),
        "the entity JSON Schema must expose the first concept, not the whole list"
    );

    let catalog = render_catalog(&compiled);
    assert_eq!(
        catalog_field_concepts(&catalog, "person_id"),
        json!([]),
        "catalog JSON must report an empty concept list, not a generated fallback"
    );
    assert_eq!(
        catalog_field_concepts(&catalog, "given_name"),
        json!(["https://publicschema.org/given_name"])
    );
    assert_eq!(
        catalog_field_concepts(&catalog, "birth_date"),
        json!([
            "https://publicschema.org/date_of_birth",
            "http://data.europa.eu/m8g/birthDate"
        ]),
        "catalog JSON must preserve every concept in author order"
    );
}

#[test]
fn concept_order_is_significant_and_carries_no_mapping_claim() {
    let publicschema_first = compile_manifest(&aligned_person_concepts_fixture()).expect("compile");
    let semic_first_source = include_str!(
        "../../../products/manifest/fixtures/semantic-concepts/aligned-person-concepts.metadata.yaml"
    )
    .replace(
        "              - https://publicschema.org/date_of_birth\n              - http://data.europa.eu/m8g/birthDate\n",
        "              - http://data.europa.eu/m8g/birthDate\n              - https://publicschema.org/date_of_birth\n",
    );
    let semic_first: MetadataManifest =
        support::from_yaml(&semic_first_source).expect("reordered fixture parses");
    let semic_first = compile_manifest(&semic_first).expect("compile");

    assert_eq!(
        field_shape_path(
            &entity_shacl_shape(&semic_first, "person-register", "person"),
            "birth_date"
        ),
        json!("http://data.europa.eu/m8g/birthDate"),
        "reordering fields[].concepts must move the generated property identity"
    );
    assert_ne!(
        field_shape_path(
            &entity_shacl_shape(&publicschema_first, "person-register", "person"),
            "birth_date"
        ),
        field_shape_path(
            &entity_shacl_shape(&semic_first, "person-register", "person"),
            "birth_date"
        ),
        "concept order must be observable in generated output"
    );
    assert_eq!(
        catalog_field_concepts(&render_catalog(&semic_first), "birth_date"),
        json!([
            "http://data.europa.eu/m8g/birthDate",
            "https://publicschema.org/date_of_birth"
        ]),
        "catalog JSON must publish the author order it was given"
    );

    // Listing two vocabulary terms on one field records two references. It is
    // not a mapping assertion, so no renderer may emit an equivalence predicate.
    for (label, document) in [
        ("SHACL", render_shacl(&publicschema_first)),
        ("catalog", render_catalog(&publicschema_first)),
        ("DCAT", render_base_dcat(&publicschema_first)),
        ("BRegDCAT-AP", render_breg_dcat_ap(&publicschema_first)),
        (
            "entity JSON Schema",
            render_entity_schema_draft_2020_12(&publicschema_first, "person-register", "person")
                .expect("schema"),
        ),
    ] {
        let rendered = serde_json::to_string(&document).expect("render serializes");
        for predicate in [
            "skos:exactMatch",
            "skos:closeMatch",
            "skos:relatedMatch",
            "skos:broadMatch",
            "skos:narrowMatch",
            "owl:sameAs",
            "owl:equivalentProperty",
        ] {
            assert!(
                !rendered.contains(predicate),
                "{label} must not assert {predicate} between field concepts"
            );
        }
    }
}

// `fields[].concepts[0]` supplies the generated property identifier, so the list
// is a set of terms rather than free text. These tests pin that one term cannot
// be listed twice, in any spelling that names it, and that the case-sensitive
// part of an IRI still separates two terms.
#[test]
fn validation_rejects_a_field_concept_listed_twice() {
    let manifest = manifest_with_field_concepts(&[
        "https://vocab.example.test/person#identifier",
        "https://vocab.example.test/person#identifier",
    ]);

    let errors = validation_errors(&manifest);
    assert!(
        errors.iter().any(|error| {
            error.path == "datasets[0].entities[0].fields[0].concepts[1]"
                && error.condition == ValidationCondition::DuplicateValue
                && !error.message.contains("vocab.example.test")
                && error
                    .message
                    .contains("datasets[0].entities[0].fields[0].concepts[0]")
        }),
        "expected a duplicate concept error naming both positions and not the IRI; got {errors:?}"
    );
}

#[test]
fn validation_rejects_field_concepts_differing_only_in_scheme_or_host_case() {
    for spelling in [
        "HTTPS://vocab.example.test/person#identifier",
        "https://Vocab.Example.TEST/person#identifier",
    ] {
        let manifest = manifest_with_field_concepts(&[
            "https://vocab.example.test/person#identifier",
            spelling,
        ]);

        let errors = validation_errors(&manifest);
        assert!(
            errors
                .iter()
                .any(|error| error.path == "datasets[0].entities[0].fields[0].concepts[1]"
                    && error
                        .message
                        .contains("datasets[0].entities[0].fields[0].concepts[0]")),
            "an IRI scheme and host are case-insensitive, so {spelling} must not pass as a second term; got {errors:?}"
        );
    }
}

#[test]
fn validation_rejects_field_concepts_that_expand_to_one_term() {
    // `cccev` and `cv` are built-in prefixes for the same namespace, so these
    // two spellings name one term once expanded.
    let manifest = manifest_with_field_concepts(&["cccev:birthDate", "cv:birthDate"]);

    let errors = validation_errors(&manifest);
    assert!(
        errors.iter().any(|error| {
            error.path == "datasets[0].entities[0].fields[0].concepts[1]"
                && error.condition == ValidationCondition::DuplicateValue
                && !error.message.contains("birthDate")
        }),
        "two prefixes for one namespace must not pass as two terms; got {errors:?}"
    );
}

#[test]
fn validation_keeps_field_concepts_that_differ_after_the_host() {
    // RFC 3987 leaves everything after the scheme and host case-sensitive, so
    // path and fragment case must separate two terms rather than collapse them.
    let manifest = manifest_with_field_concepts(&[
        "https://vocab.example.test/person#identifier",
        "https://vocab.example.test/person#Identifier",
        "https://vocab.example.test/Person#identifier",
    ]);

    validate_manifest(&manifest).expect("path and fragment case must distinguish two concepts");
}

fn manifest_with_field_concepts(concepts: &[&str]) -> MetadataManifest {
    let concept_entries = concepts
        .iter()
        .map(|concept| format!("              - {concept}\n"))
        .collect::<String>();
    support::from_yaml(&format!(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: concept-terms
  baseUrl: https://registry.example.test
  title: Concept Terms
  publisher:
    name: Publisher
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: person
        identifiers:
          - name: person_id
            kind: local
        fields:
          - name: person_id
            type: string
            required: true
            concepts:
{concept_entries}codelists: []
"#
    ))
    .expect("concept term manifest parses")
}

#[test]
fn semic_and_publicschema_concepts_render_deterministically() {
    let first = compile_manifest(&aligned_person_concepts_fixture()).expect("compile");
    let second = compile_manifest(&aligned_person_concepts_fixture()).expect("recompile");

    for (label, left, right) in [
        ("SHACL", render_shacl(&first), render_shacl(&second)),
        ("catalog", render_catalog(&first), render_catalog(&second)),
        (
            "entity JSON Schema",
            render_entity_schema_draft_2020_12(&first, "person-register", "person")
                .expect("schema"),
            render_entity_schema_draft_2020_12(&second, "person-register", "person")
                .expect("schema"),
        ),
    ] {
        assert_eq!(
            serde_json::to_string(&left).expect("serializes"),
            serde_json::to_string(&right).expect("serializes"),
            "{label} must render byte-identically for the same manifest"
        );
    }

    let shape = entity_shacl_shape(&first, "person-register", "person");
    assert_eq!(
        shape["sh:targetClass"],
        json!("https://publicschema.org/Person")
    );
    assert_eq!(
        field_shape(&shape, "birth_date"),
        json!({
            "@type": "sh:PropertyShape",
            "sh:datatype": "xsd:date",
            "sh:maxCount": 1,
            "sh:minCount": 0,
            "sh:name": "birth_date",
            "sh:nodeKind": "sh:Literal",
            "sh:path": "https://publicschema.org/date_of_birth",
        }),
        "the SEMIC and PublicSchema field must render one property shape with one sh:path"
    );
}

#[test]
fn vocabulary_prefix_expansion_is_string_concatenation_only() {
    // The prefix names a namespace that does not resolve. Expansion must still
    // succeed, which proves nothing is fetched or reasoned over at compile time.
    let manifest: MetadataManifest = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: prefix-expansion
  baseUrl: https://registry.example.test
  title: Prefix Expansion
  publisher:
    name: Publisher
vocabularies:
  unresolvable: https://vocabulary.invalid/terms/
datasets:
  - id: dataset
    title: Dataset
    entities:
      - name: entity
        identifiers:
          - name: entity_id
            kind: local
        fields:
          - name: entity_id
            type: string
            required: true
            concepts:
              - unresolvable:Entity.identifier
codelists: []
"#,
    )
    .expect("manifest parses");

    let compiled = compile_manifest(&manifest).expect("compile");
    let shape = entity_shacl_shape(&compiled, "dataset", "entity");
    assert_eq!(
        field_shape_path(&shape, "entity_id"),
        json!("https://vocabulary.invalid/terms/Entity.identifier"),
        "prefix expansion must concatenate the declared namespace with the suffix"
    );
}

fn aligned_person_concepts_fixture() -> MetadataManifest {
    support::from_yaml(include_str!(
        "../../../products/manifest/fixtures/semantic-concepts/aligned-person-concepts.metadata.yaml"
    ))
    .expect("aligned person concepts fixture parses")
}

fn entity_shacl_shape(compiled: &CompiledMetadata, dataset_id: &str, entity_name: &str) -> Value {
    render_shacl(compiled)["@graph"]
        .as_array()
        .expect("SHACL graph")
        .iter()
        .find(|node| node["dcterms:identifier"] == format!("{dataset_id}:{entity_name}"))
        .unwrap_or_else(|| panic!("node shape for {dataset_id}:{entity_name}"))
        .clone()
}

fn field_shape(entity_shape: &Value, field_name: &str) -> Value {
    entity_shape["sh:property"]
        .as_array()
        .expect("property shapes")
        .iter()
        .find(|property| property["sh:name"] == field_name)
        .unwrap_or_else(|| panic!("property shape for {field_name}"))
        .clone()
}

fn field_shape_path(entity_shape: &Value, field_name: &str) -> Value {
    field_shape(entity_shape, field_name)["sh:path"].clone()
}

fn catalog_field_concepts(catalog: &Value, field_name: &str) -> Value {
    catalog["datasets"][0]["entities"][0]["fields"]
        .as_array()
        .expect("catalog fields")
        .iter()
        .find(|field| field["name"] == field_name)
        .unwrap_or_else(|| panic!("catalog field {field_name}"))["concepts"]
        .clone()
}

const EXAMPLE_CIVIL_REGISTRATION_FIXTURE: &str = include_str!(
    "../../../products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml"
);

const EXAMPLE_SOCIAL_BENEFITS_FIXTURE: &str = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: example-social-benefits
  baseUrl: https://social-protection.example.gov
  title:
    en: Social Protection Metadata
  publisher:
    name: Social Protection Agency
  applicationProfiles:
    - id: bregdcat-ap
      version: "3.0.0"
vocabularies:
  benefits: https://social-protection.example.gov/vocab/benefits/
profiles:
  - id: example-social-benefits
    version: "1"
datasets:
  - id: social-registry
    title:
      en: Social Registry
    status: active
    accessRights: restricted
    entities:
      - name: enrollment
        title:
          en: Program Enrollment
        identifiers:
          - name: enrollment_id
            kind: local
        fields:
          - name: enrollment_id
            type: string
            required: true
          - name: enrollment_status
            type: code
            required: true
            codelist: enrollment_status
            constraints:
              in: [active, suspended, closed]
            concepts:
              - benefits:ProgramEnrollment.status
codelists:
  - id: enrollment_status
    schemeIri: https://social-protection.example.gov/codelists/enrollment-status
    concepts:
      - code: active
      - code: suspended
      - code: closed
"#;

const EXAMPLE_PERSON_SCHEMA_FIXTURE: &str = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: example-person-schema
  baseUrl: https://person-schema.example.gov
  title:
    en: Example Person Schema Metadata
  publisher:
    name: Example Person Schema Publisher
vocabularies:
  person: https://person-schema.example.gov/vocab/
profiles:
  - id: example-person-schema
    version: "1"
datasets:
  - id: person-index
    title:
      en: Person Index
    entities:
      - name: person
        identifiers:
          - name: person_id
            kind: local
        fields:
          - name: person_id
            type: string
            required: true
            concepts:
              - person:Person.identifier
codelists: []
"#;

const EXAMPLE_BENEFITS_SYNC_FIXTURE: &str = r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: example-benefits-sync
  baseUrl: https://dci.example.gov
  title:
    en: Example Benefits Sync Metadata
  publisher:
    name: Disability Registry Authority
  applicationProfiles:
    - id: bregdcat-ap
      version: "3.0.0"
vocabularies:
  sync: https://benefits-sync.example.gov/vocab/
profiles:
  - id: example-benefits-sync
    version: "1"
datasets:
  - id: disability-registry
    title:
      en: Disability Registry
    entities:
      - name: disabled_person
        identifiers:
          - name: subject_id
            kind: local
        fields:
          - name: subject_id
            type: string
            required: true
          - name: disability_status
            type: code
            required: true
            codelist: disability_status
            concepts:
              - sync:DisabilityRegistry.disabilityStatus
codelists:
  - id: disability_status
    schemeIri: https://dci.example.gov/codelists/disability-status
    concepts:
      - code: certified
      - code: not_certified
"#;

#[test]
fn validation_errors_carry_a_condition_with_a_stable_code_and_action() {
    let mut manifest = manifest_with_body(
        r#"datasets:
  - id: register
    title: Register
    entities: []
codelists: []"#,
    );
    // Reading refuses a repeated id itself, so the copy is added after.
    manifest.datasets.push(manifest.datasets[0].clone());

    let errors = validation_errors(&manifest);
    let duplicate = errors
        .iter()
        .find(|error| error.path == "datasets[1].id")
        .unwrap_or_else(|| panic!("expected a duplicate dataset id error; got {errors:?}"));
    assert_eq!(duplicate.condition, ValidationCondition::DuplicateId);
    assert_eq!(duplicate.condition.code(), "duplicate-id");
    assert!(
        !duplicate.condition.suggested_action().is_empty(),
        "every condition names its fix"
    );
}

#[test]
fn reading_a_manifest_refuses_a_repeated_top_level_id() {
    let error = support::from_yaml(
        r#"
apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog:
  id: validation-regression
  baseUrl: https://registry.example.test
  title: Validation Regression
  publisher:
    name: Publisher
datasets:
  - id: register
    title: Register
  - id: register
    title: Register again
"#,
    )
    .expect_err("a repeated dataset id is refused while reading");
    assert_eq!(
        error.to_string(),
        "datasets: item 1 repeats the id of item 0"
    );
}

#[test]
fn validation_condition_codes_are_distinct_kebab_case() {
    let conditions = [
        ValidationCondition::DuplicateValue,
        ValidationCondition::DuplicateId,
        ValidationCondition::UnknownReference,
        ValidationCondition::MissingMember,
        ValidationCondition::EmptyValue,
        ValidationCondition::InvalidId,
        ValidationCondition::InvalidUrl,
        ValidationCondition::InvalidIri,
        ValidationCondition::InvalidVocabularyPrefix,
        ValidationCondition::InvalidDigest,
        ValidationCondition::PolicyHashMismatch,
        ValidationCondition::PolicyNotCanonicalizable,
        ValidationCondition::TooManyItems,
        ValidationCondition::Unsupported,
        ValidationCondition::InvalidValue,
    ];
    let mut codes = std::collections::BTreeSet::new();
    for condition in conditions {
        let code = condition.code();
        assert!(
            code.chars().all(|c| c.is_ascii_lowercase() || c == '-')
                && !code.starts_with('-')
                && !code.ends_with('-'),
            "{code} is not kebab-case"
        );
        assert!(codes.insert(code), "{code} is used twice");
        assert!(condition.suggested_action().ends_with('.'));
    }
}

#[test]
fn localized_text_is_chosen_by_node_kind() {
    let plain: LocalizedText = serde_json::from_value(json!("Register")).expect("plain text");
    assert_eq!(plain, LocalizedText::Plain("Register".to_string()));

    let localized: LocalizedText =
        serde_json::from_value(json!({"en": "Register", "fr": "Registre"})).expect("localized");
    let LocalizedText::Localized(map) = localized else {
        panic!("a mapping decodes as localized text");
    };
    assert_eq!(map.get("fr").map(String::as_str), Some("Registre"));

    let refused = serde_json::from_value::<LocalizedText>(json!(["Register"]));
    assert!(refused.is_err(), "a list is neither form");
}

#[test]
fn localized_text_serializes_in_the_form_it_was_written() {
    let plain = LocalizedText::Plain("Register".to_string());
    assert_eq!(serde_json::to_value(&plain).unwrap(), json!("Register"));

    let localized: LocalizedText =
        serde_json::from_value(json!({"en": "Register", "fr": "Registre"})).expect("localized");
    assert_eq!(
        serde_json::to_value(&localized).unwrap(),
        json!({"en": "Register", "fr": "Registre"})
    );
}
