//! Authored metadata and published artifacts have explicit wire projections.

use registry_manifest_core::{compile_manifest, render_catalog, MetadataManifest};
use serde_json::json;

#[test]
fn source_members_use_camel_case_while_catalog_members_keep_their_contract() {
    let manifest: MetadataManifest = serde_json::from_value(json!({
        "apiVersion": "id.registrystack.org/formats/manifest/metadata/v1",
        "kind": "ManifestMetadata",
        "catalog": {"id": "demo", "baseUrl": "https://metadata.example.test", "title": "Demo",
            "publisher": {"name": "Publisher"}},
        "modules": [{"id": "worker", "title": "Worker", "documentationUrl": "https://example.test/worker"}],
        "evaluationProfiles": [{"id": "review", "ruleset": "review-v1", "claimId": "review-claim",
            "subjectIdType": "person-id", "evidencePack": {"sourceBasis": {"baseUrl": "https://external.example.test"}}}]
    })).unwrap();
    let source = serde_json::to_value(&manifest).unwrap();
    assert_eq!(
        source["modules"][0]["documentationUrl"],
        "https://example.test/worker"
    );
    let catalog = render_catalog(&compile_manifest(&manifest).unwrap());
    assert_eq!(
        catalog["modules"][0]["documentation_url"],
        "https://example.test/worker"
    );
    assert!(catalog["modules"][0].get("documentationUrl").is_none());
    assert_eq!(catalog["base_url"], "https://metadata.example.test");
    assert_eq!(
        catalog["evaluation_profiles"][0]["evidence_pack"]["source_basis"]["baseUrl"],
        "https://external.example.test"
    );
}
