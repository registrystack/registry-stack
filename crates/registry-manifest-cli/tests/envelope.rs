//! Metadata uses the shared envelope and one authored member vocabulary.

use registry_manifest_cli::{read_metadata, ProfileDescriptor, PROFILE_FORMAT};
use registry_platform_yaml::{Expect, Reader};

const METADATA: &str = "apiVersion: id.registrystack.org/formats/manifest/metadata/v1\nkind: ManifestMetadata\ncatalog:\n  id: demo\n  baseUrl: https://metadata.example.test\n  title: Demo\n  publisher:\n    name: Publisher\ndatasets: []\n";

#[test]
fn reads_metadata_envelope_and_camel_case() {
    let read = read_metadata("metadata.yaml", METADATA.as_bytes())
        .unwrap_or_else(|diagnostics| panic!("{diagnostics:?}"));
    assert_eq!(
        read.manifest.catalog.base_url,
        "https://metadata.example.test"
    );
}

#[test]
fn refuses_schema_version_as_an_unknown_key() {
    let input = format!("{METADATA}schema_version: registry-manifest/v1\n");
    let diagnostics = match read_metadata("metadata.yaml", input.as_bytes()) {
        Ok(_) => panic!("old key was accepted"),
        Err(diagnostics) => diagnostics,
    };
    assert!(
        diagnostics.iter().any(|diagnostic| {
            diagnostic.code == "config.unknown-key" && diagnostic.path == "/schema_version"
        }),
        "{diagnostics:?}"
    );
}

const PROFILE: &str = "apiVersion: id.registrystack.org/formats/manifest/profile/v1\nkind: ManifestProfile\nprofile:\n  id: demo\n  version: '1'\nsupportedInputArtifacts:\n  - kind: metadata_manifest\nconformanceChecks:\n  - id: demo.check\nfixtures:\n  - path: fixtures/metadata.yaml\n";

#[test]
fn reads_profile_envelope_and_camel_case() {
    assert!(Reader::new("profile.yaml")
        .decode::<ProfileDescriptor>(PROFILE.as_bytes(), &Expect::one(&PROFILE_FORMAT))
        .is_ok());
}

#[test]
fn refuses_profile_schema_version_as_an_unknown_key() {
    let input = format!("{PROFILE}schema_version: registry-manifest-profile/v1\n");
    let report = match Reader::new("profile.yaml")
        .decode::<ProfileDescriptor>(input.as_bytes(), &Expect::one(&PROFILE_FORMAT))
    {
        Ok(_) => panic!("old key was accepted"),
        Err(report) => report,
    };
    assert!(report.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "config.unknown-key" && diagnostic.path == "/schema_version"
    }));
}

fn codelist(member: &str) -> String {
    format!("{METADATA}codelists:\n  - id: status\n    schemeIri: https://metadata.example.test/status\n    {member}: https://metadata.example.test/status.ttl\n")
}

#[test]
fn external_codelist_reference_uses_its_non_secret_name() {
    let input = codelist("externalReference");
    let read = read_metadata("metadata.yaml", input.as_bytes())
        .unwrap_or_else(|diagnostics| panic!("{diagnostics:?}"));
    assert_eq!(
        read.manifest.codelists[0].external_ref.as_deref(),
        Some("https://metadata.example.test/status.ttl")
    );
}

#[test]
fn external_codelist_reference_has_one_spelling() {
    for key in ["external_ref", "externalRef"] {
        let input = codelist(key);
        let diagnostics = match read_metadata("metadata.yaml", input.as_bytes()) {
            Ok(_) => panic!("old key was accepted"),
            Err(diagnostics) => diagnostics,
        };
        assert!(
            diagnostics
                .iter()
                .any(|diagnostic| diagnostic.code == "config.unknown-key"
                    && diagnostic.path == format!("/codelists/0/{key}")),
            "{diagnostics:?}"
        );
    }
}
