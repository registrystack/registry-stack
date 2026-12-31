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

fn declarations(site: &Installation) -> Value {
    let providers = site
        .providers
        .iter()
        .map(|(id, provider)| {
            let grants = provider
                .operations
                .iter()
                .map(|(name, grant)| {
                    let choices = grant
                        .variants
                        .iter()
                        .flatten()
                        .map(|v| (&v.settings, v.kind()))
                        .collect::<Vec<_>>();
                    json!([
                        name,
                        grant.role,
                        grant.profile,
                        grant.attempt_timeout_milliseconds,
                        choices
                    ])
                })
                .collect::<Vec<_>>();
            json!([id, provider.provider, provider.expected_digest, grants])
        })
        .collect::<Vec<_>>();
    let hooks = site
        .hooks
        .iter()
        .map(|(id, hook)| {
            json!([
                id,
                hook.provider,
                hook.event_type,
                hook.predecessor_field,
                hook.projection
            ])
        })
        .collect::<Vec<_>>();
    json!([site.capability_version, providers, hooks])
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
        assert_eq!(
            declarations(&checked.config),
            declarations(&expected.config)
        );
        assert_eq!(declarations(&checked.config), declarations(&startup.config));
    }
}

fn refused(text: &str, path: &str, code: &str) {
    for environment in [false, true] {
        let report = check(text, environment).unwrap_err();
        let problem = report
            .diagnostics()
            .iter()
            .find(|d| d.path == path && d.code == code)
            .unwrap_or_else(|| panic!("expected {code} at {path}, got {:?}", report.diagnostics()));
        let source = problem.source.as_ref().unwrap();
        assert_eq!(source.file, "installation.yaml");
        let line = text.lines().nth(source.line.unwrap() - 1).unwrap();
        assert!(line.contains(path.rsplit('/').next().unwrap()));
        assert!(source.column.is_some());
        assert!(!problem.message.is_empty() && !problem.suggested_action.is_empty());
        assert!(!format!("{:?}", report.diagnostics()).contains("private-value"));
        assert!(!report.render_human().contains("private-value"));
        assert!(!report.render_human().contains("CANARY.invalid"));
    }
}

#[test]
fn only_external_reads_have_the_short_attempt_ceiling() {
    for environment in [false, true] {
        check(&CURRENT.replace("3000", "10000"), environment).unwrap();
        check(&LEGACY.replace("4000", "60000"), environment).unwrap();
    }
    refused(
        &CURRENT.replace("3000", "10001"),
        "/providers/directory/operations/hours/attemptTimeoutMilliseconds",
        "config.out-of-range",
    );
}

#[test]
fn installed_schedules_stop_at_the_published_limit() {
    let maximum = registry_flow_core::target::MAXIMUM_HOOKS;
    let mut text = format!("{CURRENT}schedules:\n");
    for index in 0..maximum {
        text.push_str(&format!("  slot_{index}: {{state: enabled}}\n"));
    }
    for environment in [false, true] {
        assert_eq!(
            check(&text, environment).unwrap().config.schedules.len(),
            maximum
        );
    }
    text.push_str("  extra: {state: paused}\n");
    refused(&text, "/schedules", "config.out-of-range");
}

#[test]
fn duplicate_settings_name_the_first_and_repeated_variants() {
    for envelope in [ENVELOPE, ENVELOPE_V2] {
        let mut doc: Value = serde_json::from_str(&fixture(envelope, "type")).unwrap();
        let variants = "/providers/test/operations/work/variants";
        for index in [0, 1] {
            doc.pointer_mut(variants).unwrap()[index]["settings"] = json!({"name":"private-value"});
        }
        let text = serde_json::to_string_pretty(&doc).unwrap();
        for environment in [false, true] {
            let report = check(&text, environment).unwrap_err();
            let problem = cfg::deciding_diagnostic(report.diagnostics()).unwrap();
            assert_eq!(problem.code, "config.duplicate-item");
            assert_eq!(problem.path, format!("{variants}/1/settings"));
            assert_eq!(problem.related[0].path, format!("{variants}/0/settings"));
            assert!(
                problem.related[0].line.unwrap() < problem.source.as_ref().unwrap().line.unwrap()
            );
            assert!(!report.render_human().contains("private-value"));
        }
        let deferred = text.replace("private-value", "${FLOW_FIXTURE_REGION}");
        check(&deferred, false).unwrap();
    }
}

#[test]
fn references_require_a_declared_provider_without_opening_it() {
    let rotated = LEGACY.replace(
        "    projection:",
        "    previousHmacSha256KeyRef: secret:env/PRIOR_KEY\n    projection:",
    );
    for environment in [false, true] {
        check(&rotated, environment).unwrap();
    }
    for (field, path) in [
        ("RESIDENTS_EXPORT", "/providers/source/contractRef"),
        ("EVENT_KEY", "/hooks/notify/hmacSha256KeyRef"),
        ("PRIOR_KEY", "/hooks/notify/previousHmacSha256KeyRef"),
    ] {
        refused(
            &rotated.replace(&format!("secret:env/{field}"), "secret:file/private-value"),
            path,
            "config.invalid-value",
        );
    }
    let digest = cfg::sha256_uri(b"contacts");
    let policy = json!({"id":"delivery","version":"1","digest":digest});
    for section in ["documents", "publication"] {
        let mut block = json!({"renderPackageDigest":digest,"documentPolicy":policy,
            "custodian":"counter","contactsRef":"secret:file/private-value",
            "contactsDigest":digest,"budgetSeconds":60});
        if section == "documents" {
            block["producerId"] = json!("office");
            block["source"] = json!("source");
            block["officePolicy"] = policy.clone();
        } else {
            block["readers"] = json!({"office":{"recipient":"office","contact":"mail"}});
        }
        refused(
            &format!("{LEGACY}{section}: {block}\n"),
            &format!("/{section}/contactsRef"),
            "config.invalid-value",
        );
    }
}

fn single_variant(envelope: cfg::RuntimeEnvelope, mut variant: Value) -> String {
    let mut doc: Value = serde_json::from_str(&fixture(envelope, "type")).unwrap();
    variant["settings"] = json!({});
    doc["providers"]["test"]["operations"]["work"]["variants"] = json!([variant]);
    serde_json::to_string_pretty(&doc).unwrap()
}

fn nested_reference(envelope: cfg::RuntimeEnvelope, mut variant: Value, pointer: &str) {
    *variant.pointer_mut(pointer).unwrap() = json!("secret:env/DECLARED");
    let text = single_variant(envelope, variant);
    for environment in [false, true] {
        check(&text, environment).unwrap();
    }
    refused(
        &text.replace("secret:env/DECLARED", "secret:file/private-value"),
        &format!("/providers/test/operations/work/variants/0{pointer}"),
        "config.invalid-value",
    );
}

#[test]
fn delivery_directories_require_a_declared_provider() {
    let digest = cfg::sha256_uri(b"directory");
    let directory = json!({"entriesRef":"", "entriesDigest":digest});
    for delivery in [
        json!({"type":"message","transport":"smtp","directory":directory,"data":{}}),
        json!({"type":"grant","custodian":"office","directory":directory,
            "policy":{"id":"report","version":"1","digest":digest}}),
    ] {
        for envelope in [ENVELOPE, ENVELOPE_V2] {
            nested_reference(
                envelope,
                json!({"delivery":delivery}),
                "/delivery/directory/entriesRef",
            );
        }
    }
}

#[test]
fn evidence_key_sets_require_a_declared_provider() {
    nested_reference(
        ENVELOPE_V2,
        json!({"evidence":crate::evidence::installation_fixture()}),
        "/evidence/jwksRef",
    );
}

fn direct_http(ranges: Value) -> Value {
    json!({"directHttp":{"enabled":true,"purpose":"verify","recipient":"office","effect":"read",
        "methods":["GET"],"destination":"fixed","path":"/status","authentication":"bearer",
        "transport":"verified-tls","network":"private","allowedPrivateCidrs":ranges,
        "caBundleRef":"secret:env/DECLARED","connectTimeoutMilliseconds":500,
        "attemptTimeoutMilliseconds":1000,"maximumRequestBytes":1024,
        "maximumResponseBytes":1024,"maximumRequestsPerMinute":60}})
}

#[test]
fn installed_posture_requires_nonlocal_evidence_in_production() {
    let mut evidence = crate::evidence::installation_fixture();
    evidence["jwksRef"] = json!("secret:env/DECLARED");
    let text = single_variant(ENVELOPE_V2, json!({"evidence":evidence}));
    let mut doc: Value = serde_json::from_str(&text).unwrap();
    doc["providers"]["test"]["endpoint"] = json!("https://evidence.example.org");
    let production = registry_platform_posture::declared_from(None, None).unwrap();
    let read = |doc: &Value| {
        super::check::read_bytes(
            Path::new("installation.yaml"),
            &serde_json::to_vec(doc).unwrap(),
            production,
            false,
        )
    };
    check(&doc.to_string(), false).unwrap();
    let (_, report) = read(&doc).unwrap_err();
    let path = "/providers/test/operations/work/variants/0/evidence/assuranceProfile";
    assert_eq!(report.diagnostics()[0].path, path);
    *doc.pointer_mut(path).unwrap() = json!("production");
    read(&doc).unwrap();
}

#[test]
fn installed_posture_keeps_each_handlers_stricter_transport() {
    let digest = cfg::sha256_uri(b"adapter");
    let adapter = json!({"adapter":{"contractDigest":digest,"nativeBindingDigest":digest,
        "guaranteeSeconds":600}});
    let function =
        json!({"function":{"service":"fees","handler":"estimate","bundleDigest":digest}});
    let direct = direct_http(json!(["10.20.30.0/24"]));
    for (variant, endpoint, development_only) in [
        (adapter, "http://127.0.0.1:8809", true),
        (function, "https://gateway.example.org", false),
        (direct, "http://10.20.30.1", false),
    ] {
        let mut doc: Value = serde_json::from_str(&single_variant(ENVELOPE_V2, variant)).unwrap();
        doc["providers"]["test"]["endpoint"] = json!(endpoint);
        let text = serde_json::to_string_pretty(&doc).unwrap();
        for flag in [None, Some("development")] {
            let posture = registry_platform_posture::declared_from(flag, None).unwrap();
            for environment in [false, true] {
                let result = super::check::read_bytes(
                    Path::new("installation.yaml"),
                    text.as_bytes(),
                    posture,
                    environment,
                );
                if flag.is_some() && development_only {
                    result.unwrap();
                    continue;
                }
                let (_, report) = result.unwrap_err();
                let problem = cfg::deciding_diagnostic(report.diagnostics()).unwrap();
                assert_eq!(problem.code, "flow.runtime.insecure-url");
                assert_eq!(problem.path, "/providers/test/endpoint");
                assert!(!report.render_human().contains(endpoint));
            }
        }
    }
}

#[test]
fn installed_posture_checks_literal_http_even_with_a_deferred_network() {
    let direct = direct_http(json!(["${FLOW_FIXTURE_RANGE}"]));
    let mut doc: Value = serde_json::from_str(&single_variant(ENVELOPE_V2, direct)).unwrap();
    doc["providers"]["test"]["endpoint"] = json!("http://10.20.30.1");
    let report = check(&doc.to_string(), false).unwrap_err();
    let problem = cfg::deciding_diagnostic(report.diagnostics()).unwrap();
    assert_eq!(problem.code, "flow.runtime.insecure-url");
    assert_eq!(problem.path, "/providers/test/endpoint");
}

#[test]
fn direct_http_trust_bundles_require_a_declared_provider() {
    nested_reference(
        ENVELOPE_V2,
        direct_http(json!(["10.20.30.0/24"])),
        "/directHttp/caBundleRef",
    );
}

#[test]
fn direct_http_checks_each_literal_range_and_defers_only_substitutions() {
    let deferred = "${FLOW_FIXTURE_RANGE}";
    let text = |ranges| single_variant(ENVELOPE_V2, direct_http(ranges));
    check(&text(json!([deferred])), false).unwrap();
    for (first, environment) in [(deferred, false), ("10.20.30.0/24", true)] {
        let input = text(json!([first, "private-value"]));
        let report = check(&input, environment).unwrap_err();
        assert_eq!(report.diagnostics().len(), 1);
        let problem = &report.diagnostics()[0];
        assert_eq!(problem.code, "platform.destination.range-malformed");
        assert_eq!(
            problem.path,
            "/providers/test/operations/work/variants/0/directHttp/allowedPrivateCidrs/1"
        );
        let source = problem.source.as_ref().unwrap();
        assert_eq!(source.file, "installation.yaml");
        assert!(input
            .lines()
            .nth(source.line.unwrap() - 1)
            .unwrap()
            .contains("private-value"));
        assert!(source.column.is_some() && !problem.suggested_action.is_empty());
        assert!(!format!("{:?}", report.diagnostics()).contains("private-value"));
        assert!(!report.render_human().contains("private-value"));
    }
}

#[test]
fn legacy_work_limits_and_hook_modes_require_the_matching_capability() {
    let limits =
        format!("{LEGACY}workLimits: {{rows: 1, predicates: 2, tables: 3, bytes: 1024}}\n");
    let record = limits.replace(
        "    projection:",
        "    predecessorField: prior\n    projection:",
    );
    let versioned = format!("{record}capabilityVersion: 2\n").replace(
        "        profile: notify",
        "        profile: notify\n        variants: [{settings: {}, notification: {}}]",
    );
    for environment in [false, true] {
        check(&versioned, environment).unwrap();
    }
    refused(&limits, "/workLimits", "config.invalid-value");
    refused(
        &record,
        "/hooks/notify/predecessorField",
        "config.invalid-value",
    );
    let proposal = versioned
        .replace(
            "objectType: resident",
            "objectType: proposal\n    actionId: issue",
        )
        .replace(
            "eventType: address_changed",
            "eventType: proposal.address_changed",
        );
    refused(
        &proposal,
        "/hooks/notify/predecessorField",
        "config.invalid-value",
    );
}

#[test]
fn legacy_grants_and_handlers_match_the_installed_capability() {
    let grant = "/providers/receiver/operations/notify";
    refused(
        &format!("{LEGACY}capabilityVersion: 2\n"),
        grant,
        "config.missing-key",
    );
    let selected = LEGACY.replace(
        "        profile: notify",
        "        profile: notify\n        variants: [{settings: {}, notification: {}}]",
    );
    refused(
        &selected,
        &format!("{grant}/variants"),
        "config.invalid-value",
    );
    let versioned = format!("{selected}capabilityVersion: 2\n");
    let digest = cfg::sha256_uri(b"fixture");
    let policy = json!({"id":"review", "version":"1", "digest":digest});
    let permit = json!({"producerId":"office","source":"source","recordType":"resident",
        "recordRoute":"residents","policy":policy,"initiatorIssuer":"https://issuer.example",
        "initiatorClaim":"sub"});
    let publication = json!({"renderPackageDigest":digest,"documentPolicy":policy,"custodian":"desk",
        "contactsRef":"secret:env/CONTACTS","contactsDigest":digest,"budgetSeconds":60,
        "readers":{"office":{"recipient":"office","contact":"mail"}}});
    let documents = json!({"renderPackageDigest":digest,"documentPolicy":policy,"custodian":"desk",
        "contactsRef":"secret:env/CONTACTS","contactsDigest":digest,"budgetSeconds":60,
        "producerId":"office","source":"source","officePolicy":policy});
    for (name, block) in [
        ("permit", permit),
        ("documents", documents),
        ("publication", publication),
    ] {
        for environment in [false, true] {
            check(&format!("{LEGACY}{name}: {block}\n"), environment).unwrap();
            check(&versioned, environment).unwrap();
        }
        for config in [&versioned, CURRENT] {
            refused(
                &format!("{config}{name}: {block}\n"),
                &format!("/{name}"),
                "config.invalid-value",
            );
        }
    }
}

#[test]
fn predecessor_identifiers_follow_the_envelope_even_with_capability_two() {
    let mut doc: Value = serde_json::from_str(&fixture(ENVELOPE_V2, "type")).unwrap();
    doc["hooks"]["renewal"] = json!({"provider":"test","source":"registry","eventType":"renewal_filed",
        "objectType":"licence","schema":"urn:example:renewal","replaySeconds":60,
        "hmacSha256KeyRef":"secret:env/EVENT_KEY","predecessorField":"CANARY.invalid",
        "projection":{"recordId":"data.recordId"}});
    let current = serde_json::to_string_pretty(&doc).unwrap();
    let legacy = current.replace(ENVELOPE_V2.api_version, ENVELOPE.api_version);
    for environment in [false, true] {
        let site = check(&current, environment).unwrap();
        let prior = site
            .config
            .hooks
            .values()
            .next()
            .unwrap()
            .predecessor_field
            .as_ref()
            .unwrap();
        assert_eq!(prior.as_str(), "CANARY.invalid");
        check(&legacy.replace("CANARY.invalid", "prior"), environment).unwrap();
    }
    refused(
        &legacy,
        "/hooks/renewal/predecessorField",
        "config.invalid-value",
    );
    read(ENVELOPE_V2, &current).unwrap();
    assert!(read(ENVELOPE, &legacy).is_err());
}

#[test]
fn malformed_members_do_not_change_the_declared_version() {
    let duplicate = format!("{CURRENT}hooks: {{}}\n");
    let oversized = CURRENT.replace("3000", "99999999999999999999999999999");
    let fragment = CURRENT.replace(":18451", ":18451#");
    for (text, code, path) in [
        (duplicate, "yaml.duplicate-key", "/hooks"),
        (
            oversized,
            "config.out-of-range",
            "/attemptTimeoutMilliseconds",
        ),
        (fragment, "flow.installation.external-endpoint", "/endpoint"),
    ] {
        for environment in [false, true] {
            let report = check(&text, environment).unwrap_err();
            let errors = report.diagnostics();
            assert_eq!(errors.len(), 1, "{errors:?}");
            assert_eq!(errors[0].code, code);
            assert!(errors[0].path.ends_with(path));
        }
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
            "directory:",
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

#[test]
fn an_operation_signs_in_with_a_token_or_with_a_client() {
    const TOKEN: &str = "        tokenRef: secret:env/NOTIFY_TOKEN\n";
    let client = |endpoint: &str, rest: &str| {
        format!(
            "        privateKeyJwt:
          tokenEndpoint: {endpoint}
          clientIdRef: secret:env/CLIENT
          clientAssertionKeyRef: secret:env/KEY
          clientAssertionAudience: https://issuer.example.org
{rest}"
        )
    };
    let inspect = |posture: &str, credential: &str| {
        assert!(LEGACY.contains(TOKEN));
        // The example uses HTTP on loopback, which both postures admit.
        let text = LEGACY.replace(TOKEN, credential);
        let posture = registry_platform_posture::declared_from(Some(posture), None).unwrap();
        let path = Path::new("installation.yaml");
        match super::check::read_bytes(path, text.as_bytes(), posture, false) {
            Ok(_) => Vec::new(),
            Err((_, report)) => report
                .diagnostics()
                .iter()
                .map(|d| {
                    let path = "/providers/receiver/operations/notify";
                    let place = d.path.strip_prefix(path).unwrap();
                    (d.code.clone(), place.to_owned())
                })
                .collect(),
        }
    };
    let problem = |code: &str, place: &str| vec![(code.to_owned(), place.to_owned())];
    let safe = "https://issuer.example.org/token";
    let local = "http://127.0.0.1:8080/token";
    let full = "          resource: urn:example:office\n          scopes: [notify]\n";
    for posture in ["development", "production"] {
        assert_eq!(inspect(posture, TOKEN), []);
        assert_eq!(inspect(posture, &client(safe, full)), []);
        assert_eq!(
            inspect(posture, &(client(safe, "") + TOKEN)),
            problem("config.invalid-value", "/privateKeyJwt")
        );
        assert_eq!(inspect(posture, ""), problem("config.invalid-value", ""));
        for endpoint in [
            "http://issuer.example.org/token",
            "https://issuer.example.org/#x",
        ] {
            assert_eq!(
                inspect(posture, &client(endpoint, "")),
                problem("flow.runtime.insecure-url", "/privateKeyJwt/tokenEndpoint")
            );
        }
        for (rest, field) in [
            ("          resource: not a uri\n", "resource"),
            ("          scopes: []\n", "scopes"),
            ("          scopes: [notify, notify]\n", "scopes"),
        ] {
            assert_eq!(
                inspect(posture, &client(safe, rest)),
                problem("config.invalid-value", &format!("/privateKeyJwt/{field}"))
            );
        }
        let inline = client(safe, "").replace("secret:env/KEY", "private-value");
        assert_eq!(
            inspect(posture, &inline)[0].1,
            "/privateKeyJwt/clientAssertionKeyRef"
        );
    }
    assert_eq!(inspect("development", &client(local, "")), []);
    assert_eq!(
        inspect("production", &client(local, "")),
        problem("flow.runtime.insecure-url", "/privateKeyJwt/tokenEndpoint")
    );
}
