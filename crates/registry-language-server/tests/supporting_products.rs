// SPDX-License-Identifier: Apache-2.0
//! Real-file and protocol coverage for product navigation without runtime dependencies.

mod support;

use registry_language_server::{ProductKind, ProjectIndex};
use serde_json::json;
use std::{fs, path::PathBuf};
use support::{
    file,
    lsp::{uri, LspSession},
    EvidenceProject as Project,
};

fn load(project: &Project, kind: ProductKind) -> ProjectIndex {
    ProjectIndex::load_product(project.root(), kind).expect("product project indexes")
}
fn fixture(relative: &str) -> String {
    fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .join(relative),
    )
    .expect("maintained product fixture reads")
}

#[test]
fn maintained_manifest_examples_resolve_their_local_references() {
    for relative in [
        "products/manifest/profiles/example-multi-dataset/fixtures/metadata.yaml",
        "products/manifest/profiles/example-social-benefits/fixtures/metadata.yaml",
        "products/manifest/profiles/example-civil-registration/fixtures/metadata.yaml",
    ] {
        let project = Project::new(&[file("metadata.yaml", &fixture(relative))]);
        let index = load(&project, ProductKind::Manifest);
        assert!(
            index.diagnostics().is_empty(),
            "{relative}: {:?}",
            index.diagnostics()
        );
        assert!(!index
            .document_symbols(&project.path("metadata.yaml"))
            .is_empty());
    }
}

const MANIFEST: &str = r#"apiVersion: id.registrystack.org/formats/manifest/metadata/v1
kind: ManifestMetadata
catalog: {id: example, title: Example, baseUrl: 'https://example.test'}
requirements:
  - id: <|requirement|>identity
    evidenceTypeLists:
      - id: identity-proof
        evidenceTypes: [<|evidence-type-use|>identity-certificate]
evidenceTypes:
  - id: <|evidence-type|>identity-certificate
    proves: [<|requirement-use|>identity]
evaluationProfiles:
  - id: identity-evaluation
    ruleset: <|ruleset|>identity-rules
dataServices:
  - id: <|service|>api
    servesDatasets: [<|dataset-use|>first]
distributions:
  - id: snapshot
    dataset: first
    accessService: <|service-use|>api
datasets:
  - id: <|dataset|>first
    title: First
    entities:
      - name: record
        fields:
          - name: <|first-field|>id
            type: string
          - name: status
            type: code
            codelist: <|codelist-use|>statuses
        identifiers:
          - name: <|first-field-use|>id
            kind: local
        relationships:
          - name: link
            targetEntity: <|entity-use|>other
            target: ignored-legacy-alias
      - name: <|entity|>other
        fields: []
    evidenceOfferings:
      - id: identity-evidence
        evidenceType: identity-certificate
        entity: record
        lookupKeys: [id]
        access:
          kind: registry-evidence
          ruleset: <|ruleset-use|>identity-rules
      - id: external-evidence
        evidenceType: identity-certificate
        entity: record
        lookupKeys: [id]
        access:
          kind: external-provider
          ruleset: <|external-ruleset|>remote-rules
  - id: second
    title: Second
    entities:
      - name: record
        fields:
          - name: <|second-field|>id
            type: string
        identifiers:
          - name: <|second-field-use|>id
            kind: local
codelists:
  - id: <|codelist|>statuses
    schemeIri: https://example.test/status
    concepts: [{code: active}]
"#;

#[test]
fn manifest_navigation_and_completion_respect_dataset_and_entity_scope() {
    let project = Project::new(&[file("metadata.yaml", MANIFEST)]);
    let index = load(&project, ProductKind::Manifest);
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let path = project.path("metadata.yaml");
    for (reference, definition) in [
        ("service-use", "service"),
        ("dataset-use", "dataset"),
        ("first-field-use", "first-field"),
        ("second-field-use", "second-field"),
        ("entity-use", "entity"),
        ("codelist-use", "codelist"),
        ("evidence-type-use", "evidence-type"),
        ("requirement-use", "requirement"),
        ("ruleset-use", "ruleset"),
    ] {
        let targets = index.definitions_at(&path, project.cursor("metadata.yaml", reference));
        assert_eq!(targets.len(), 1, "{reference}: {targets:?}");
        assert_eq!(
            targets[0].range.start,
            project.cursor("metadata.yaml", definition)
        );
        assert!(index
            .hover_at(&path, project.cursor("metadata.yaml", reference))
            .is_some());
        assert!(index
            .references_at(&path, project.cursor("metadata.yaml", definition), false)
            .iter()
            .any(|location| location.range.start == project.cursor("metadata.yaml", reference)));
    }
    let candidates =
        index.completions_at(&path, project.cursor("metadata.yaml", "second-field-use"));
    assert_eq!(
        candidates
            .iter()
            .map(|value| value.label.as_str())
            .collect::<Vec<_>>(),
        ["id"]
    );
    assert!(index
        .definitions_at(&path, project.cursor("metadata.yaml", "external-ruleset"))
        .is_empty());
    assert!(index
        .completions_at(&path, project.cursor("metadata.yaml", "external-ruleset"))
        .is_empty());
}

const DOCUMENT_GENERATION: &str = r#"apiVersion: id.registrystack.org/formats/document-generation/project/v1alpha1
kind: DocumentGenerationProject
project:
  id: document-generation
  version: '1'
documentTypes:
  - id: <|document|>receipt
    version: 1
    entryFile: <|entry|>templates/receipt.typ
    schemaFile: <|schema|>schemas/receipt.json
    labels: [<|label|>en]
"#;
fn document_generation_project() -> Project {
    Project::new(&[
        file("document-generation.yaml", DOCUMENT_GENERATION),
        file("templates/receipt.typ", "#text(\"Receipt\")"),
        file("schemas/receipt.json", "{\"type\":\"object\"}"),
        file("labels/en.yaml", "title: Receipt\n"),
    ])
}

#[test]
fn document_generation_navigates_templates_schemas_and_transformed_locale_paths() {
    let project = document_generation_project();
    let index = load(&project, ProductKind::DocumentGeneration);
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    for (cursor, target) in [
        ("entry", "templates/receipt.typ"),
        ("schema", "schemas/receipt.json"),
        ("label", "labels/en.yaml"),
    ] {
        let definitions = index.definitions_at(
            &project.path("document-generation.yaml"),
            project.cursor("document-generation.yaml", cursor),
        );
        assert_eq!(definitions.len(), 1, "{cursor}");
        assert_eq!(definitions[0].path, project.path(target));
        let completions = index.completions_at(
            &project.path("document-generation.yaml"),
            project.cursor("document-generation.yaml", cursor),
        );
        assert!(completions
            .iter()
            .any(|candidate| candidate.label == if cursor == "label" { "en" } else { target }));
    }
}

#[test]
fn discovery_indexes_mapping_symbols_without_claiming_remote_evidence_types() {
    let first = fixture("products/discovery/fixtures/project/mappings/adult-status.yaml");
    let second = first
        .replace(
            "urn:example:mapping:adult-status",
            "urn:example:mapping:other-region",
        )
        .replace(
            "jurisdiction: urn:example:jurisdiction",
            "jurisdiction: urn:example:other-region",
        );
    let project = Project::new(&[
        file(
            "origins.yaml",
            &fixture("products/discovery/fixtures/project/origins.yaml"),
        ),
        file("mappings/adult.yaml", &first),
        file("mappings/other.yml", &second),
    ]);
    let index = load(&project, ProductKind::Discovery);
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert_eq!(
        index.document_symbols(&project.path("origins.yaml")).len(),
        1
    );
    assert!(index
        .document_symbols(&project.path("mappings/adult.yaml"))
        .iter()
        .any(|symbol| symbol.name == "urn:example:mapping:adult-status"));
    assert!(index
        .document_symbols(&project.path("mappings/other.yml"))
        .iter()
        .any(|symbol| symbol.name == "urn:example:mapping:other-region"));
}

const DELIVERY: &str = r#"apiVersion: id.registrystack.org/formats/evidence/oid4vci-runtime/v1alpha1
kind: EvidenceOid4vciRuntimeConfig
credentialIssuer: https://issuer.example.test
listener: {bind: 127.0.0.1:8081, tlsTermination: loopback-plaintext}
secretProviders: {file: {root: /run/secrets/delivery}}
audit: {destination: stdout, hashKeyRef: secret:file/audit-hash-key}
evidence: {baseUrl: 'https://evidence.example.test'}
tokenClient:
  tokenEndpoint: https://identity.example.test/token
  clientId: delivery
  privateKeyRef: secret:file/<|key|>private-key.yaml
  clientAssertionAudience: https://identity.example.test
offers:
  issuer: https://identity.example.test
  jwksUri: https://identity.example.test/jwks
  audiences: [delivery]
  allowedClients: [front-end]
  requiredScopes: [oid4vci:offer]
"#;
fn delivery_project() -> Project {
    Project::new(&[
        file(
            ".registry-stack-editor/project.json",
            r#"{"product":"evidence-oid4vci","document":"config/wallet.yaml"}"#,
        ),
        file("config/wallet.yaml", DELIVERY),
        // Invalid YAML exposes accidental parsing. Key bytes must never enter the index,
        // even when the key filename ends with a supported YAML extension.
        file("config/private-key.yaml", "[not: {valid: yaml"),
    ])
}

#[test]
fn wallet_delivery_key_reference_is_not_navigable_and_key_bytes_are_not_indexed() {
    let project = delivery_project();
    let index = load(&project, ProductKind::EvidenceOid4vci);
    assert!(index
        .definitions_at(
            &project.path("config/wallet.yaml"),
            project.cursor("config/wallet.yaml", "key"),
        )
        .is_empty());
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert!(index
        .document_symbols(&project.path("config/private-key.yaml"))
        .is_empty());
}

const VERIFIER: &str = r#"apiVersion: id.registrystack.org/formats/evidence/oid4vp-runtime/v1alpha1
kind: EvidenceOid4vpRuntimeConfig
publicBaseUrl: https://verifier.example.test
listener: {bind: 127.0.0.1:8095, tlsTermination: loopback-plaintext}
secretProviders: {file: {root: /run/secrets/verifier}}
audit: {destination: stdout, hashKeyRef: secret:file/audit-hash-key}
clientIdentifiers:
  - id: <|identifier|>haip
    type: x509-san-dns
    certificateChainRef: secret:file/<|chain|>verifier-chain.pem
    signingKeyRef: secret:file/<|key|>verifier-signing.jwk.json
policies:
  - id: national-id
    clientIdentifier: <|identifier-use|>haip
"#;
fn verifier_project() -> Project {
    Project::new(&[
        file(
            ".registry-stack-editor/project.json",
            r#"{"product":"evidence-oid4vp","document":"config/verifier.yaml"}"#,
        ),
        file("config/verifier.yaml", VERIFIER),
        // Invalid contents expose accidental parsing. Key and certificate bytes must never enter
        // the index, even when the filename ends with a supported YAML or JSON extension.
        file("config/verifier-signing.jwk.json", "{not json"),
        file("config/verifier-chain.pem", "SYNTHETIC_CHAIN_CANARY"),
    ])
}

#[test]
fn verifier_secret_references_are_not_navigable_and_secret_bytes_are_not_indexed() {
    let project = verifier_project();
    let index = load(&project, ProductKind::EvidenceOid4vp);
    for cursor in ["key", "chain"] {
        assert!(index
            .definitions_at(
                &project.path("config/verifier.yaml"),
                project.cursor("config/verifier.yaml", cursor),
            )
            .is_empty());
    }
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert!(index
        .document_symbols(&project.path("config/verifier-signing.jwk.json"))
        .is_empty());
}

#[test]
fn verifier_policy_resolves_its_client_identifier_and_reports_an_unknown_one() {
    let project = verifier_project();
    let index = load(&project, ProductKind::EvidenceOid4vp);
    let path = project.path("config/verifier.yaml");
    let definitions = index.definitions_at(
        &path,
        project.cursor("config/verifier.yaml", "identifier-use"),
    );
    assert_eq!(definitions.len(), 1);
    assert_eq!(definitions[0].path, path);

    let broken = Project::new(&[
        file(
            ".registry-stack-editor/project.json",
            r#"{"product":"evidence-oid4vp","document":"config/verifier.yaml"}"#,
        ),
        file(
            "config/verifier.yaml",
            &VERIFIER.replace(
                "clientIdentifier: <|identifier-use|>haip",
                "clientIdentifier: missing",
            ),
        ),
    ]);
    let index = load(&broken, ProductKind::EvidenceOid4vp);
    assert_eq!(index.diagnostics().len(), 1, "{:?}", index.diagnostics());
}

#[test]
fn maintained_verifier_example_indexes_without_diagnostics() {
    let project = Project::new(&[
        file(
            ".registry-stack-editor/project.json",
            r#"{"product":"evidence-oid4vp","document":"runtime.yaml"}"#,
        ),
        file(
            "runtime.yaml",
            &fixture("products/evidence/examples/oid4vp-runtime/runtime.yaml"),
        ),
    ]);
    let index = load(&project, ProductKind::EvidenceOid4vp);
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert!(index
        .document_symbols(&project.path("runtime.yaml"))
        .iter()
        .any(|symbol| symbol.name == "clientIdentifiers"));
}

#[tokio::test]
async fn every_supporting_product_is_discovered_and_exposes_symbols_over_the_protocol() {
    let manifest = Project::new(&[file("metadata.yaml", MANIFEST)]);
    let document_generation = document_generation_project();
    let delivery = delivery_project();
    let verifier = verifier_project();
    let discovery = Project::new(&[file(
        "origins.yaml",
        &fixture("products/discovery/fixtures/project/origins.yaml"),
    )]);
    for (project, document, expected) in [
        (&manifest, "metadata.yaml", "snapshot"),
        (&document_generation, "document-generation.yaml", "receipt"),
        (&delivery, "config/wallet.yaml", "tokenClient"),
        (&verifier, "config/verifier.yaml", "clientIdentifiers"),
        (&discovery, "origins.yaml", "example-evidence"),
    ] {
        let path = project.path(document);
        let mut session = LspSession::start();
        session.initialize(project.root()).await;
        session
            .open(&path, &fs::read_to_string(&path).unwrap(), 1)
            .await;
        let symbols = session
            .request(
                "textDocument/documentSymbol",
                json!({"textDocument":{"uri":uri(&path)}}),
            )
            .await;
        assert!(
            symbols
                .as_array()
                .unwrap()
                .iter()
                .any(|symbol| symbol["name"] == expected),
            "{document}: {symbols}"
        );
    }
}

#[tokio::test]
async fn document_generation_unsaved_reference_and_external_file_changes_refresh_navigation() {
    let project = document_generation_project();
    let path = project.path("document-generation.yaml");
    let mut session = LspSession::start();
    session.initialize(project.root()).await;
    let original = fs::read_to_string(&path).unwrap();
    session.open(&path, &original, 1).await;
    let request = json!({"textDocument":{"uri":uri(&path)},"position":project.cursor("document-generation.yaml", "entry")});
    let initial = session
        .request("textDocument/definition", request.clone())
        .await;
    assert_eq!(
        initial[0]["uri"],
        uri(&project.path("templates/receipt.typ"))
    );
    session.notify("textDocument/didChange", json!({"textDocument":{"uri":uri(&path),"version":2},"contentChanges":[{"text":original.replace("templates/receipt.typ", "templates/corrected.typ")}]})).await;
    let missing = session
        .request("textDocument/definition", request.clone())
        .await;
    assert!(missing.is_null() || missing.as_array().is_some_and(Vec::is_empty));
    fs::write(
        project.path("templates/corrected.typ"),
        "#text(\"Corrected\")",
    )
    .unwrap();
    session
        .notify(
            "workspace/didChangeWatchedFiles",
            json!({"changes":[{"uri":uri(&project.path("templates/corrected.typ")),"type":1}]}),
        )
        .await;
    let updated = session.request("textDocument/definition", request).await;
    assert_eq!(
        updated[0]["uri"],
        uri(&project.path("templates/corrected.typ"))
    );
}

#[cfg(unix)]
#[test]
fn verifier_navigation_never_follows_a_secret_symlink_outside_the_product_root() {
    let project = verifier_project();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("key"), "not editor content").unwrap();
    fs::remove_file(project.path("config/verifier-signing.jwk.json")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("key"),
        project.path("config/verifier-signing.jwk.json"),
    )
    .unwrap();
    let index = load(&project, ProductKind::EvidenceOid4vp);
    assert!(index
        .definitions_at(
            &project.path("config/verifier.yaml"),
            project.cursor("config/verifier.yaml", "key")
        )
        .is_empty());
}

#[cfg(unix)]
#[test]
fn navigation_never_follows_a_secret_symlink_outside_the_product_root() {
    let project = delivery_project();
    let outside = tempfile::tempdir().unwrap();
    fs::write(outside.path().join("key"), "not editor content").unwrap();
    fs::remove_file(project.path("config/private-key.yaml")).unwrap();
    std::os::unix::fs::symlink(
        outside.path().join("key"),
        project.path("config/private-key.yaml"),
    )
    .unwrap();
    let index = load(&project, ProductKind::EvidenceOid4vci);
    assert!(index
        .definitions_at(
            &project.path("config/wallet.yaml"),
            project.cursor("config/wallet.yaml", "key")
        )
        .is_empty());
}
