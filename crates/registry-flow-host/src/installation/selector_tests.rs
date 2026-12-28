// SPDX-License-Identifier: Apache-2.0
use super::{selectors::decode, ENVELOPE, ENVELOPE_V2};
use registry_platform_config as cfg;
use serde_json::{json, Value};

fn fixture(envelope: cfg::RuntimeEnvelope, tag: &str) -> String {
    let digest = format!("sha256:{}", "a".repeat(64));
    let mut doc = json!({
        "apiVersion":envelope.api_version,"kind":envelope.kind,"capabilityVersion":2,
        "secretProviders":{"environment":{}}, "hooks":{},
        "providers":{"test":{"provider":"service.test","contractRef":"secret:env/EXPORT",
            "expectedDigest":digest,"operations":{"work":{"role":"reader","profile":"office",
                "attemptTimeoutMilliseconds":1000,"tokenRef":"secret:env/ACCESS",
                "variants":[]}}}}
    });
    doc["providers"]["test"]["operations"]["work"]["variants"] = json!([
        {"settings":{"template":"notice"},"delivery":{
            (tag):"render","packageDigest":digest,"data":{"givenName":"name"}}},
        {"settings":{"projection":"sites"},"register":{"source":"sites","registryRevision":digest,
            "collection":{"status":"current","recordType":"site","route":"sites","dataset":"sites",
                "output":"sites","identity":"id","version":"revision","fields":{},
                "pageSize":1,"maximumPages":2,"maximumItems":2,"maximumBytes":4096,
                "request":{(tag):"query","snapshot":true,"equals":{"ownerId":"owner"}}}}},
        {"settings":{"projection":"filing"},"register":{"source":"filings","registryRevision":digest,
            "proposal":{"status":"current","action":"apply","definitionRevision":digest,
                "maximumBytes":4096,"identity":"id","submission":"submission",
                "request":{(tag):"current","proposalId":"id","version":"revision",
                    "state":"state","fields":{}}}}}
    ]);
    serde_json::to_string_pretty(&doc).unwrap()
}

fn read(envelope: cfg::RuntimeEnvelope, text: &str) -> Result<(), cfg::RuntimeConfigError> {
    let posture = registry_platform_posture::declared_from(Some("development"), None).unwrap();
    let loader = cfg::RuntimeConfigLoader::new(envelope, posture);
    decode(&loader, |reader| reader.parse_str(text, |_| None)).map(|_| ())
}

#[test]
fn selectors_follow_the_checked_installation_version_even_after_a_failure() {
    let prior = fixture(ENVELOPE, "type");
    let current = fixture(ENVELOPE_V2, "type");
    read(ENVELOPE, &prior).unwrap();
    assert!(read(ENVELOPE, &fixture(ENVELOPE, "kind")).is_err());
    assert!(read(ENVELOPE_V2, &fixture(ENVELOPE_V2, "kind")).is_err());
    read(ENVELOPE, &prior).unwrap();
    read(ENVELOPE_V2, &current).unwrap();
    for (kind, misplaced) in [
        ("render", "custodian"),
        ("query", "path"),
        ("current", "submissionVersion"),
    ] {
        let tag = format!(r#""type": "{kind}""#);
        assert!(current.contains(&tag));
        for replacement in [
            format!(r#""kind": "{kind}""#),
            format!(r#"{tag}, "kind": "{kind}""#),
            format!("{tag}, {tag}"),
            format!(r#"{tag}, "{misplaced}": "private-value""#),
        ] {
            let invalid = current.replacen(&tag, &replacement, 1);
            let error = read(ENVELOPE_V2, &invalid).unwrap_err();
            assert!(!format!("{error:?}").contains("private-value"));
            if replacement.contains(misplaced) {
                assert!(error
                    .diagnostics()
                    .iter()
                    .any(|d| d.path.ends_with(&format!("/{misplaced}"))
                        && d.source.as_ref().and_then(|s| s.line).is_some()));
            }
        }
    }
    read(ENVELOPE, &prior).unwrap();
    read(ENVELOPE_V2, &current).unwrap();
}

#[test]
fn nested_or_interrupted_reads_restore_the_outer_version() {
    let current = cfg::RuntimeConfigLoader::new_without_posture(ENVELOPE_V2);
    let prior = cfg::RuntimeConfigLoader::new_without_posture(ENVELOPE);
    decode(&current, |reader| {
        read(ENVELOPE, &fixture(ENVELOPE, "type"))?;
        assert!(std::panic::catch_unwind(|| {
            let _ = decode(&prior, |_| panic!("interrupted read"));
        })
        .is_err());
        reader.parse_str(&fixture(ENVELOPE_V2, "type"), |_| None)
    })
    .unwrap();
    let unknown = cfg::RuntimeConfigLoader::new_without_posture(cfg::RuntimeEnvelope {
        api_version: "id.registrystack.org/formats/flow/installation/unknown",
        ..ENVELOPE
    });
    assert!(decode(&unknown, |_| panic!("unsupported envelope reached reader")).is_err());
}

#[test]
fn published_installations_still_decode_as_typed_documents() {
    read(
        ENVELOPE,
        include_str!("../../../../products/flow/examples/installation/installation.yaml"),
    )
    .unwrap();
    read(
        ENVELOPE_V2,
        include_str!("../../../../products/flow/examples/installation-v2/installation.yaml"),
    )
    .unwrap();
}

#[test]
fn legacy_delivery_pins_keep_their_serialized_form() {
    let doc: Value = serde_json::from_str(&fixture(ENVELOPE, "type")).unwrap();
    let raw = &doc["providers"]["test"]["operations"]["work"]["variants"][0]["delivery"];
    let pin: crate::delivery::Config = serde_json::from_value(raw.clone()).unwrap();
    let mut expected = raw.clone();
    expected["kind"] = expected.as_object_mut().unwrap().remove("type").unwrap();
    assert_eq!(pin.pin_value().unwrap(), expected);
}

#[test]
fn predecessor_field_matches_each_installation_schema() {
    let check = |envelope, field: Value| {
        let mut doc: Value = serde_json::from_str(&fixture(envelope, "type")).unwrap();
        doc["hooks"]["renewal"] = json!({
            "provider":"test", "source":"registry", "eventType":"renewed",
            "schema":"urn:example:renewal", "replaySeconds":60, "objectType":"licence",
            "hmacSha256KeyRef":"secret:env/EVENT_KEY", "projection":{}, "predecessorField":field
        });
        read(envelope, &doc.to_string())
    };
    check(ENVELOPE, json!("prior")).unwrap();
    assert!(check(ENVELOPE, Value::Null).is_err());
    assert!(check(ENVELOPE, json!("registry.prior")).is_err());
    check(ENVELOPE_V2, json!("registry.prior")).unwrap();
    assert!(check(ENVELOPE_V2, Value::Null).is_err());
}
