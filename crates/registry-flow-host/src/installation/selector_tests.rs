// SPDX-License-Identifier: Apache-2.0
use super::{selectors::decode, Installation, ENVELOPE, ENVELOPE_V2};
use registry_platform_config as cfg;
use serde_json::{json, Value};
use std::path::Path;

const LEGACY: &str =
    include_str!("../../../../products/flow/examples/installation/installation.yaml");
const CURRENT: &str =
    include_str!("../../../../products/flow/examples/installation-v2/installation.yaml");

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

fn check(
    text: &str,
    environment: bool,
) -> Result<cfg::LoadedRuntimeConfig<Installation>, registry_platform_yaml::Report> {
    let posture = registry_platform_posture::declared_from(Some("development"), None).unwrap();
    super::check::read_bytes(
        Path::new("installation.yaml"),
        text.as_bytes(),
        posture,
        environment,
    )
    .map(|(_, loaded, _)| loaded)
    .map_err(|(_, report)| report)
}

fn with_return(envelope: cfg::RuntimeEnvelope) -> String {
    let mut doc: Value = serde_json::from_str(&fixture(envelope, "type")).unwrap();
    let variants = &mut doc["providers"]["test"]["operations"]["work"]["variants"];
    variants.as_array_mut().unwrap().push(json!({
        "settings": {"policy":"review"},
        "human":{"producerId":"desk","source":"records","subjectType":"filing",
            "policy":{"id":"review","version":"1","digest":cfg::sha256_uri(b"review")},
            "initiatorIssuer":"https://issuer.example","initiatorClaim":"sub",
            "subject":"submission","display":{},
            "outcomes":{"correct":{"code":"changes-requested","settlement":"changes-requested"}}}
    }));
    serde_json::to_string_pretty(&doc).unwrap()
}

#[test]
fn offline_and_startup_agree_on_the_selected_installation() {
    let posture = registry_platform_posture::declared_from(Some("development"), None).unwrap();
    for (envelope, text) in [
        (ENVELOPE, LEGACY),
        (ENVELOPE_V2, CURRENT),
        (ENVELOPE, &fixture(ENVELOPE, "type")),
        (ENVELOPE_V2, &with_return(ENVELOPE_V2)),
    ] {
        let loader = cfg::RuntimeConfigLoader::new(envelope, posture);
        let expected = decode(&loader, |reader| reader.parse_str(text, |_| None)).unwrap();
        let checked = check(text, false).unwrap();
        let startup = check(text, true).unwrap();
        assert_eq!(checked.effective_digest, expected.effective_digest);
        assert_eq!(checked.effective_digest, startup.effective_digest);
        assert_eq!(
            checked.config.capability_version,
            startup.config.capability_version
        );
        assert_eq!(
            checked.config.providers.len(),
            startup.config.providers.len()
        );
        assert_eq!(checked.config.hooks.len(), startup.config.hooks.len());
    }
}

#[test]
fn installation_errors_keep_the_declared_version_and_the_source() {
    let nested = fixture(ENVELOPE_V2, "type");
    let tag = r#""type": "render""#;
    let mut missing: Value = serde_json::from_str(&nested).unwrap();
    missing["providers"]["test"]["operations"]["work"]
        .as_object_mut()
        .unwrap()
        .remove("variants");
    for (text, code, field, line) in [
        (
            CURRENT.replace("/v1alpha2", "/private-value"),
            "config.unsupported-api-version",
            "/apiVersion",
            "apiVersion:",
        ),
        (
            CURRENT.replace("capabilityVersion: 2\n", ""),
            "config.missing-key",
            "",
            "apiVersion:",
        ),
        (
            CURRENT.replace("capabilityVersion: 2", "capabilityVersion: 1"),
            "config.out-of-range",
            "/capabilityVersion",
            "capabilityVersion:",
        ),
        (
            format!("{LEGACY}allowLocalScripts: false\n"),
            "config.unknown-key",
            "/allowLocalScripts",
            "allowLocalScripts:",
        ),
        (
            LEGACY.replace("secret:env/NOTIFY_TOKEN", "secret:file/private-value"),
            "config.invalid-value",
            "/operations/notify/tokenRef",
            "tokenRef:",
        ),
        (
            CURRENT.replace("secretProviders:\n  environment: {}", "secretProviders: {}"),
            "config.invalid-value",
            "/secretProviders",
            "secretProviders:",
        ),
        (
            CURRENT.replace("    endpoint: http://172.29.183.3:18451\n", ""),
            "config.missing-key",
            "/providers/directory",
            "provider:",
        ),
        (
            CURRENT.replace("172.29.183.3/32", "private-value"),
            "platform.destination.range-malformed",
            "/external/allowedPrivateCidrs/0",
            "allowedPrivateCidrs:",
        ),
        (
            nested.replace(tag, &format!(r#"{tag}, "custodian":"private-value""#)),
            "config.unknown-key",
            "/delivery/custodian",
            "custodian",
        ),
        (
            nested.replace(tag, &format!("{tag}, {tag}")),
            "yaml.duplicate-key",
            "/delivery/type",
            "render",
        ),
        (
            with_return(ENVELOPE),
            "config.unknown-variant",
            "/correct/settlement",
            "settlement",
        ),
        (
            with_return(ENVELOPE_V2).replace(
                r#""code": "changes-requested""#,
                r#""code": "private-value""#,
            ),
            "config.invalid-value",
            "/correct/code",
            "code",
        ),
        (
            serde_json::to_string_pretty(&missing).unwrap(),
            "config.missing-key",
            "/operations/work",
            "work",
        ),
        (
            CURRENT.replace(
                "        profile: hours",
                "        profile: hours\n        tokenRef: secret:env/PRIVATE_VALUE",
            ),
            "config.invalid-value",
            "/operations/hours/tokenRef",
            "tokenRef",
        ),
    ] {
        for environment in [false, true] {
            let result = check(&text, environment).unwrap_err();
            assert!(!format!("{:?}", result.diagnostics()).contains("private-value"));
            assert!(!result.render_human().contains("PRIVATE_VALUE"));
            let problem = result
                .diagnostics()
                .iter()
                .find(|d| d.code == code && d.path.ends_with(field))
                .unwrap_or_else(|| {
                    panic!("expected {code} at {field}, got {:?}", result.diagnostics())
                });
            let source = problem.source.as_ref().unwrap();
            assert_eq!(source.file, "installation.yaml");
            assert!(text
                .lines()
                .nth(source.line.unwrap() - 1)
                .unwrap()
                .contains(line));
            assert!(source.column.is_some());
            assert!(!problem.message.is_empty() && !problem.suggested_action.is_empty());
        }
    }
}

#[test]
fn envelope_is_literal_but_environment_substitution_remains_opt_in() {
    let variable = "${FLOW_FIXTURE_REGION:?private-value}";
    for (value, pointer) in [
        (ENVELOPE_V2.api_version, "/apiVersion"),
        (ENVELOPE_V2.kind, "/kind"),
        (
            "secret:env/HOURS_EXPORT",
            "/providers/directory/contractRef",
        ),
    ] {
        let text = CURRENT.replace(value, variable);
        for environment in [false, true] {
            let report = check(&text, environment).unwrap_err();
            let problems = report.diagnostics();
            assert_eq!(problems.len(), 1);
            assert_eq!(problems[0].code, "config.substitution-not-allowed");
            assert_eq!(problems[0].path, pointer);
            assert!(!report.render_human().contains("private-value"));
        }
    }
    let text = CURRENT.replace("audience: partner", &format!("audience: {variable}"));
    check(&text, false).unwrap();
    let text_with_range = CURRENT.replace("[172.29.183.3/32]", &format!("[\"{variable}\"]"));
    check(&text_with_range, false).unwrap();
    let report = check(&text, true).unwrap_err();
    assert_eq!(report.diagnostics()[0].code, "config.substitution");
    assert_eq!(
        report.diagnostics()[0].path,
        "/providers/directory/audience"
    );
    assert!(!report.render_human().contains("private-value"));
}

#[test]
fn both_readers_enforce_the_declared_posture_for_an_external_origin() {
    let production = registry_platform_posture::declared_from(Some("production"), None).unwrap();
    for environment in [false, true] {
        let (error, report) = super::check::read_bytes(
            Path::new("installation.yaml"),
            CURRENT.as_bytes(),
            production,
            environment,
        )
        .unwrap_err();
        assert_eq!(error, registry_flow::Error::Denied);
        assert_eq!(
            report.diagnostics()[0].path,
            "/providers/directory/endpoint"
        );
        assert!(!report.render_human().contains("172.29.183.3"));
    }
}

#[test]
fn missing_component_suggests_an_installed_selector() {
    let text = LEGACY.replace(
        "        profile: notify",
        "        profile: notify\n        variants: [{settings: {}}]",
    );
    for environment in [false, true] {
        let report = check(&text, environment).unwrap_err();
        let problem = cfg::deciding_diagnostic(report.diagnostics()).unwrap();
        assert_eq!(problem.code, "config.invalid-value");
        assert!(problem.path.ends_with("/variants/0"));
        assert!(
            problem.suggested_action.contains("notification"),
            "{problem:?}"
        );
    }
}

#[test]
fn failed_read_cannot_select_the_next_settlement_rules() {
    let extended = with_return(ENVELOPE_V2);
    let legacy = with_return(ENVELOPE);
    for environment in [false, true] {
        for text in [&extended, &legacy, &extended] {
            assert_eq!(check(text, environment).is_ok(), text == &extended);
        }
    }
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
    read(ENVELOPE, LEGACY).unwrap();
    read(ENVELOPE_V2, CURRENT).unwrap();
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
