use super::*;
use serde::Deserialize;
use std::collections::BTreeMap;

const ENVELOPE: RuntimeEnvelope = RuntimeEnvelope {
    api_version: "registry.registrystack.org/example-runtime/v1alpha1",
    kind: "ExampleRuntimeConfig",
};

const REMOVED: &[RemovedKey] = &[
    RemovedKey {
        path: "server.bind",
        replacement: "use listener.bind",
    },
    RemovedKey {
        path: "sources.*.file",
        replacement: "use sources.<id>.path",
    },
];

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Example {
    api_version: String,
    kind: String,
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    port: Option<String>,
    #[serde(default)]
    count: Option<u16>,
    #[serde(default)]
    flag: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    list: Vec<String>,
    #[serde(default)]
    audit: Option<Audit>,
    #[serde(default)]
    sources: BTreeMap<String, BTreeMap<String, String>>,
    #[serde(default)]
    mode: Option<Mode>,
    #[serde(default)]
    secret_providers: Option<BTreeMap<String, BTreeMap<String, String>>>,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase")]
enum Mode {
    Strict,
    Relaxed,
}

#[derive(Debug, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Audit {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    hash_key_ref: Option<String>,
    #[serde(default)]
    allowed_key_refs: Vec<String>,
}

fn loader() -> RuntimeConfigLoader {
    RuntimeConfigLoader::new_without_posture(ENVELOPE).removed_keys(REMOVED)
}

fn header() -> String {
    format!(
        "apiVersion: {}\nkind: {}\n",
        ENVELOPE.api_version, ENVELOPE.kind
    )
}

fn env(pairs: &'static [(&'static str, &'static str)]) -> impl Fn(&str) -> Option<String> {
    move |name| {
        pairs
            .iter()
            .find(|(key, _)| *key == name)
            .map(|(_, value)| (*value).to_owned())
    }
}

fn parse(text: &str) -> Result<LoadedRuntimeConfig<Example>, RuntimeConfigError> {
    loader().parse_str(text, env(&[("NAME", "north"), ("EMPTY", "")]))
}

#[test]
fn substitution_applies_to_string_values_after_parsing() {
    let loaded = parse(&format!(
        "{}name: \"${{NAME}}-counter\"\nlist: [\"${{NAME}}\", plain]\n",
        header()
    ))
    .expect("substitutes");
    assert_eq!(loaded.config.name.as_deref(), Some("north-counter"));
    assert_eq!(loaded.config.list, ["north", "plain"]);
}

#[test]
fn substitution_leaves_comments_and_keys_untouched() {
    // A comment naming an unset variable is not substituted, so it cannot
    // refuse the document; a key is never substituted either, and one that
    // holds an expression is refused rather than resolved (CFG-SEC-2).
    let loaded = parse(&format!("{}# ${{UNSET_IN_COMMENT}}\nname: x\n", header()))
        .expect("comment is not substituted");
    assert_eq!(loaded.config.name.as_deref(), Some("x"));

    let error = parse(&format!("{}\"${{NAME}}\": x\n", header())).expect_err("key stays literal");
    assert_eq!(
        error.deciding_diagnostic().code,
        "config.substitution-not-allowed"
    );
    assert_eq!(error.deciding_diagnostic().path, "/${NAME}");
}

#[test]
fn substituted_values_stay_strings_even_when_they_look_like_yaml() {
    let loaded = loader()
        .parse_str::<Example>(
            &format!(
                "{}port: ${{PORT}}\nflag: ${{FLAG}}\nname: ${{DOC}}\n",
                header()
            ),
            env(&[
                ("PORT", "8080"),
                ("FLAG", "true"),
                ("DOC", "{a: [1, 2]}\n- x"),
            ]),
        )
        .expect("values stay strings");
    assert_eq!(loaded.config.port.as_deref(), Some("8080"));
    assert_eq!(loaded.config.flag.as_deref(), Some("true"));
    assert_eq!(loaded.config.name.as_deref(), Some("{a: [1, 2]}\n- x"));

    let error = loader()
        .parse_str::<Example>(
            &format!("{}count: ${{COUNT}}\n", header()),
            env(&[("COUNT", "3")]),
        )
        .expect_err("a substituted number is still a string");
    assert_eq!(error.deciding_diagnostic().code, "config.expected-integer");
    assert_eq!(error.deciding_diagnostic().path, "/count");
}

#[test]
fn substitution_supports_default_and_required_message_forms() {
    let loaded = parse(&format!(
        "{}name: \"${{MISSING:-fallback}}\"\nflag: \"${{EMPTY:-}}\"\n",
        header()
    ))
    .expect("defaults apply");
    assert_eq!(loaded.config.name.as_deref(), Some("fallback"));
    assert_eq!(loaded.config.flag.as_deref(), Some(""));

    let error = parse(&format!(
        "{}name: \"${{MISSING:?set MISSING to the counter name}}\"\n",
        header()
    ))
    .expect_err("required message form refuses");
    assert_eq!(error.deciding_diagnostic().code, "config.substitution");
    assert_eq!(error.deciding_diagnostic().path, "/name");
    // The operator-authored message is configuration too, so the refusal
    // names the variable and withholds the message.
    assert!(error.to_string().contains("MISSING"), "{error}");
    assert!(error.to_string().contains("withheld"), "{error}");
    assert!(!error.to_string().contains("counter name"), "{error}");
}

#[test]
fn substitution_refuses_an_unset_or_empty_variable_without_default() {
    for text in ["name: ${MISSING}\n", "name: ${EMPTY}\n"] {
        let error = parse(&format!("{}{text}", header())).expect_err("unset refuses");
        assert_eq!(error.deciding_diagnostic().code, "config.substitution");
        assert_eq!(error.deciding_diagnostic().path, "/name");
    }
}

#[test]
fn substitution_refuses_malformed_expressions() {
    for text in [
        "name: \"${NAME\"\n",
        "name: \"${1BAD}\"\n",
        "name: \"${}\"\n",
    ] {
        let error = parse(&format!("{}{text}", header())).expect_err("malformed refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "config.substitution",
            "{text}"
        );
    }
}

#[test]
fn substitution_is_single_pass() {
    let loaded = loader()
        .parse_str::<Example>(
            &format!("{}name: ${{OUTER}}\n", header()),
            env(&[("OUTER", "${INNER}"), ("INNER", "leak")]),
        )
        .expect("substitutes once");
    assert_eq!(loaded.config.name.as_deref(), Some("${INNER}"));
}

#[test]
fn substitution_refuses_a_nul_byte() {
    let error = loader()
        .parse_str::<Example>(
            &format!("{}name: ${{NUL}}\n", header()),
            env(&[("NUL", "a\0b")]),
        )
        .expect_err("NUL refuses");
    assert_eq!(error.deciding_diagnostic().code, "config.substitution");
}

#[test]
fn substitution_refuses_a_control_character_the_reader_refuses_as_written() {
    static CASES: [[(&str, &str); 1]; 3] = [
        [("ESC", "a\u{1b}b")],
        [("DEL", "a\u{7f}b")],
        [("NEL", "a\u{85}b")],
    ];
    for pairs in &CASES {
        let variable = pairs[0].0;
        let error = loader()
            .parse_str::<Example>(&format!("{}name: ${{{variable}}}\n", header()), env(pairs))
            .expect_err("control character refuses");
        assert_eq!(error.deciding_diagnostic().code, "config.substitution");
        assert_eq!(
            error.diagnostics()[0].message,
            format!("the environment variable {variable} holds a control character"),
        );
    }
}

#[test]
fn substitution_accepts_tab_line_feed_and_carriage_return() {
    let loaded = loader()
        .parse_str::<Example>(
            &format!("{}name: ${{WHITE}}\n", header()),
            env(&[("WHITE", "a\tb\nc\rd")]),
        )
        .expect("tab, LF, and CR stay accepted");
    assert_eq!(loaded.config.name.as_deref(), Some("a\tb\nc\rd"));
}

#[test]
fn substitution_is_refused_in_every_reference_field() {
    for (text, field) in [
        ("audit:\n  hashKeyRef: ${NAME}\n", "audit.hashKeyRef"),
        (
            "audit:\n  hashKeyRef: \"secret:env/${NAME}\"\n",
            "audit.hashKeyRef",
        ),
        (
            "audit:\n  allowedKeyRefs: [\"secret:file/a\", \"${NAME}\"]\n",
            "audit.allowedKeyRefs.1",
        ),
        // A reference field that the variable would resolve fine for is still
        // refused: the rule is about the field, not the value.
        (
            "audit:\n  hashKeyRef: \"${MISSING:-secret:env/X}\"\n",
            "audit.hashKeyRef",
        ),
    ] {
        let error = parse(&format!("{}{text}", header())).expect_err("reference refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "config.substitution-not-allowed",
            "{text}"
        );
        assert_eq!(error.deciding_diagnostic().path, pointer(field));
        assert!(error.to_string().contains("secret:env/NAME"), "{error}");
    }

    let loaded = parse(&format!(
        "{}audit:\n  path: \"/var/${{NAME}}/audit\"\n  hashKeyRef: secret:file/audit-key\n",
        header()
    ))
    .expect("a sibling that is not a reference substitutes");
    assert_eq!(
        loaded.config.audit.and_then(|audit| audit.path).as_deref(),
        Some("/var/north/audit")
    );
}

#[test]
fn removed_keys_are_refused_with_their_replacement_named() {
    let error = parse(&format!("{}server:\n  bind: 127.0.0.1:1\n", header()))
        .expect_err("removed key refuses");
    assert_eq!(error.deciding_diagnostic().code, "config.removed-key");
    assert_eq!(error.deciding_diagnostic().path, "/server/bind");
    assert_eq!(
        error.deciding_diagnostic().message,
        "`bind` is no longer accepted"
    );
    assert_eq!(
        error.deciding_diagnostic().suggested_action,
        "Use listener.bind."
    );
    // `server` is not a member either, so it is reported beside the removed
    // key below it; the removed key decides.
    let reported: Vec<(&str, &str)> = error
        .diagnostics()
        .iter()
        .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
        .collect();
    assert_eq!(
        reported,
        [
            ("config.unknown-key", "/server"),
            ("config.removed-key", "/server/bind"),
        ]
    );

    let error = parse(&format!(
        "{}sources:\n  people:\n    file: /data/people.sqlite\n",
        header()
    ))
    .expect_err("wildcard removed key refuses");
    assert_eq!(error.deciding_diagnostic().path, "/sources/people/file");
    assert!(error.to_string().contains("sources.<id>.path"));
}

#[test]
fn a_typo_of_a_required_key_is_decided_by_the_unknown_key() {
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Needs {
        #[allow(dead_code)]
        api_version: String,
        #[allow(dead_code)]
        kind: String,
        #[allow(dead_code)]
        port: u16,
    }
    let error = loader()
        .parse_str::<Needs>(&format!("{}poort: 80\n", header()), env(&[]))
        .expect_err("typo refuses");
    assert_deciding(
        &error,
        "config.unknown-key",
        "/poort",
        "typo of a required key",
    );
}

#[test]
fn cfg_diag_5_the_envelope_is_checked_before_removed_keys() {
    // Removed keys belong to a format, so they are looked for only once the
    // envelope names the format; a document with an envelope refusal is not
    // decoded.
    let error = loader()
        .parse_str::<Example>(
            "apiVersion: old/v1\nkind: Old\nserver:\n  bind: x\n",
            env(&[]),
        )
        .expect_err("envelope first");
    assert_deciding(&error, "config.wrong-kind", "/kind", "envelope first");
    assert!(error
        .diagnostics()
        .iter()
        .all(|diagnostic| diagnostic.code != "config.removed-key"));
}

#[test]
fn a_listener_address_or_secret_reference_refusal_keeps_its_own_wording() {
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    #[allow(dead_code)]
    struct Shared {
        api_version: String,
        kind: String,
        listener: crate::ListenerConfig,
        key_ref: crate::SecretReference,
    }
    let document = |bind: &str, reference: &str| {
        format!(
            "{}listener:\n  bind: {bind}\nkeyRef: {reference}\n",
            header()
        )
    };
    loader()
        .parse_str::<Shared>(&document("127.0.0.1:8080", "secret:file/key"), env(&[]))
        .expect("a valid address and reference load");

    let error = loader()
        .parse_str::<Shared>(
            &document("canary-host.internal:8080", "secret:file/key"),
            env(&[]),
        )
        .expect_err("a host name is not an IP address");
    let deciding = error.deciding_diagnostic();
    assert_eq!(deciding.code, "config.invalid-value");
    assert_eq!(deciding.path, "/listener/bind");
    assert!(
        deciding
            .message
            .contains("host:port with an IP address host"),
        "{deciding:?}"
    );
    assert!(!error.to_string().contains("canary-host"), "{error}");

    let error = loader()
        .parse_str::<Shared>(&document("127.0.0.1:8080", "canary-literal"), env(&[]))
        .expect_err("a literal is not a reference");
    let deciding = error.deciding_diagnostic();
    assert_eq!(deciding.code, "config.invalid-value");
    assert_eq!(deciding.path, "/keyRef");
    assert!(
        deciding
            .message
            .contains("secret:env/NAME or secret:file/name"),
        "{deciding:?}"
    );
    assert!(!error.to_string().contains("canary-literal"), "{error}");
}

#[test]
fn the_deciding_diagnostic_is_the_one_the_kind_and_field_come_from() {
    // An unknown key and a removed key: the removed key decides, so a
    // consumer can classify the refusal by the code of that one diagnostic.
    let error = loader()
        .parse_str::<Example>(
            &format!("{}bogus: x\nserver:\n  bind: x\n", header()),
            env(&[]),
        )
        .expect_err("removed key");
    assert_eq!(error.deciding_diagnostic().code, "config.removed-key");
    assert!(error
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == "config.unknown-key"));
    let deciding = error.deciding_diagnostic();
    assert_eq!(deciding.code, "config.removed-key");
    assert_eq!(deciding.path, "/server/bind");
    assert_eq!(error.deciding_diagnostic().path, "/server/bind");

    let error = loader()
        .parse_str::<Example>(&format!("{}count: many\n", header()), env(&[]))
        .expect_err("wrong type");
    assert_eq!(error.deciding_diagnostic().code, "config.expected-integer");
    assert_eq!(error.deciding_diagnostic().path, "/count");
}

#[test]
fn a_retired_api_version_is_refused_with_its_replacement() {
    const RETIRED: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
        api_version: "registry.registrystack.org/example-runtime/v0",
        replacement: "Write the current apiVersion.",
    }];
    let error = loader()
        .retired_api_versions(RETIRED)
        .parse_str::<Example>(
            "apiVersion: registry.registrystack.org/example-runtime/v0\nkind: ExampleRuntimeConfig\n",
            env(&[]),
        )
        .expect_err("retired apiVersion refuses");
    assert_deciding(
        &error,
        "config.retired-api-version",
        "/apiVersion",
        "retired apiVersion",
    );
    let diagnostic = &error.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.retired-api-version");
    assert_eq!(diagnostic.path, "/apiVersion");
    assert!(diagnostic.message.contains(ENVELOPE.api_version));

    let error = loader()
        .parse_str::<Example>(
            "apiVersion: registry.registrystack.org/example-runtime/v0\nkind: ExampleRuntimeConfig\n",
            env(&[]),
        )
        .expect_err("an undeclared apiVersion refuses");
    assert_eq!(
        error.diagnostics()[0].code,
        "config.unsupported-api-version"
    );
}

#[test]
fn an_old_kind_with_a_retired_api_version_is_still_decided_by_the_kind() {
    const RETIRED: &[RetiredApiVersion<'static>] = &[RetiredApiVersion {
        api_version: "registry.registrystack.org/example-runtime/v0",
        replacement: "Write the current apiVersion.",
    }];
    let error = loader()
        .retired_api_versions(RETIRED)
        .parse_str::<Example>(
            "apiVersion: registry.registrystack.org/example-runtime/v0\nkind: OldKind\n",
            env(&[]),
        )
        .expect_err("a wrong kind refuses");
    let codes: Vec<&str> = error
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    assert_eq!(
        codes,
        ["config.retired-api-version", "config.wrong-kind"],
        "both findings are reported, in file order"
    );
    assert_eq!(error.deciding_diagnostic().code, "config.wrong-kind");
}

#[test]
fn the_envelope_must_be_literal() {
    for (text, code, path) in [
        (
            "kind: ExampleRuntimeConfig\n".to_owned(),
            "config.missing-envelope",
            "",
        ),
        (
            format!("apiVersion: {}\nkind: Other\n", ENVELOPE.api_version),
            "config.wrong-kind",
            "/kind",
        ),
        (
            format!("apiVersion: ${{API}}\nkind: {}\n", ENVELOPE.kind),
            "config.substitution-not-allowed",
            "/apiVersion",
        ),
    ] {
        let error = loader()
            .parse_str::<Example>(&text, env(&[("API", ENVELOPE.api_version)]))
            .expect_err("envelope refuses");
        assert_deciding(&error, code, path, &text);
    }
}

#[test]
fn an_envelope_refusal_points_at_the_member_at_fault() {
    // The reader reports a missing member at the mapping that lacks it, so
    // that diagnostic points at the root.
    for (text, code, path) in [
        (
            format!("apiVersion: other/v1\nkind: {}\n", ENVELOPE.kind),
            "config.unsupported-api-version",
            "/apiVersion",
        ),
        (
            format!("apiVersion: {}\nkind: Other\n", ENVELOPE.api_version),
            "config.wrong-kind",
            "/kind",
        ),
        (
            format!("kind: {}\n", ENVELOPE.kind),
            "config.missing-envelope",
            "",
        ),
        (
            format!("apiVersion: {}\n", ENVELOPE.api_version),
            "config.missing-envelope",
            "",
        ),
        ("name: x\n".to_owned(), "config.missing-envelope", ""),
    ] {
        let error = parse(&text).expect_err("envelope refuses");
        assert_deciding(&error, code, path, &text);
    }
}

#[test]
fn a_refusal_is_small_enough_for_the_products_to_carry_in_their_errors() {
    // Products wrap the refusal in their own error enums, which clippy's
    // result_large_err holds under 128 bytes.
    assert!(std::mem::size_of::<RuntimeConfigError>() <= 16);
}

#[test]
fn the_document_must_be_one_mapping_with_string_keys_and_no_tags() {
    for (text, code, path) in [
        (
            format!("{}name: [unterminated\n", header()),
            "yaml.unexpected-end",
            "/name/1",
        ),
        (
            format!("{}---\n{}", header(), header()),
            "yaml.multiple-documents",
            "",
        ),
        ("- a\n- b\n".to_owned(), "config.invalid-type", ""),
        (format!("{}1: x\n", header()), "yaml.non-string-key", "/1"),
        (
            format!("{}name: !custom x\n", header()),
            "yaml.tag",
            "/name",
        ),
        (
            format!("{}name: a\nname: b\n", header()),
            "yaml.duplicate-key",
            "/name",
        ),
    ] {
        let error = parse(&text).expect_err("syntax refuses");
        assert_deciding(&error, code, path, &text);
    }
}

#[test]
fn a_typed_refusal_names_the_field_without_the_value() {
    let error = parse(&format!(
        "{}count: DO_NOT_DISCLOSE_RUNTIME_VALUE\n",
        header()
    ))
    .expect_err("type refuses");
    assert_eq!(error.deciding_diagnostic().path, "/count");
    assert!(!error.to_string().contains("DO_NOT_DISCLOSE"), "{error}");
}

#[test]
fn a_substitution_refusal_never_echoes_a_value() {
    let error = loader()
        .parse_str::<Example>(
            &format!("{}count: ${{SECRETISH}}\n", header()),
            env(&[("SECRETISH", "DO_NOT_DISCLOSE_RUNTIME_VALUE")]),
        )
        .expect_err("typed refusal after substitution");
    assert!(!error.to_string().contains("DO_NOT_DISCLOSE"), "{error}");
}

#[test]
fn no_refusal_echoes_an_invalid_name_or_an_unknown_variant() {
    let error = parse(&format!("{}name: \"${{DO_NOT DISCLOSE}}\"\n", header()))
        .expect_err("invalid name refuses");
    assert_eq!(error.deciding_diagnostic().code, "config.substitution");
    assert!(!error.to_string().contains("DISCLOSE"), "{error}");

    let error = parse(&format!("{}mode: DO_NOT_DISCLOSE\n", header()))
        .expect_err("unknown variant refuses");
    assert_eq!(error.deciding_diagnostic().path, "/mode");
    assert_eq!(error.diagnostics()[0].code, "config.unknown-variant");
    assert!(error.to_string().contains("strict"), "{error}");
    assert!(!error.to_string().contains("DISCLOSE"), "{error}");

    let error = loader()
        .parse_str::<Example>(
            &format!("{}mode: ${{MODE}}\n", header()),
            env(&[("MODE", "DO_NOT_DISCLOSE")]),
        )
        .expect_err("a substituted unknown variant refuses");
    assert!(!error.to_string().contains("DISCLOSE"), "{error}");
}

#[test]
fn substitution_is_refused_under_secret_providers() {
    // A provider setting chooses which secret a reference resolves to, so the
    // environment may not redirect it any more than it may rewrite a reference.
    for (text, field) in [
        (
            "secretProviders:\n  file:\n    root: \"${NAME}\"\n",
            "secretProviders.file.root",
        ),
        (
            "secretProviders:\n  file:\n    root: \"/run/${NAME}/secrets\"\n",
            "secretProviders.file.root",
        ),
        (
            "secretProviders:\n  env:\n    prefix: \"${MISSING:-X}\"\n",
            "secretProviders.env.prefix",
        ),
    ] {
        let error = parse(&format!("{}{text}", header())).expect_err("provider refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "config.substitution-not-allowed",
            "{text}"
        );
        assert_eq!(error.deciding_diagnostic().path, pointer(field));
        assert!(error.to_string().contains("secret provider"), "{error}");
    }
    let loaded = parse(&format!(
        "{}secretProviders:\n  file:\n    root: /run/secrets\n",
        header()
    ))
    .expect("a literal provider setting loads");
    assert!(loaded.config.secret_providers.is_some());
}

#[test]
fn the_effective_digest_ignores_layout_and_comments() {
    let compact = parse(&format!("{}name: north\n", header())).expect("loads");
    let spaced = parse(&format!(
        "# operator note\n{}\nname:   \"${{NAME}}\"\n",
        header()
    ))
    .expect("loads");
    assert_eq!(compact.effective_digest, spaced.effective_digest);
    assert!(compact.effective_digest.starts_with("sha256:"));
    let other = parse(&format!("{}name: south\n", header())).expect("loads");
    assert_ne!(compact.effective_digest, other.effective_digest);
}

#[test]
fn a_named_place_leaves_only_the_digest_without_places() {
    let read = |name: &str, path: &str| {
        loader()
            .places(&["/audit/path", "/port"])
            .parse_str::<Example>(
                &format!("{}name: {name}\naudit:\n  path: {path}\n", header()),
                env(&[]),
            )
            .expect("loads")
    };
    let (first, moved, renamed) = (
        read("north", "/one"),
        read("north", "/two"),
        read("south", "/one"),
    );
    assert_ne!(first.effective_digest, moved.effective_digest);
    assert_eq!(first.digest_without_places, moved.digest_without_places);
    assert_ne!(first.digest_without_places, renamed.digest_without_places);
    // The configuration itself keeps the member.
    assert_eq!(moved.config.audit.unwrap().path.as_deref(), Some("/two"));

    let unnamed = parse(&format!("{}audit:\n  path: /one\n", header())).expect("loads");
    assert_eq!(unnamed.effective_digest, unnamed.digest_without_places);
}

#[test]
fn substituted_variable_names_are_the_variables_the_loader_would_read() {
    let names = substituted_variable_names(
        "issuer: ${OIDC_ISSUER}\nport: ${PORT:-8080}\nname: ${NAME:?set it}\n\
         again: ${OIDC_ISSUER}\ncost: $5 {x} ${1A} ${a b} $PLAIN\n\
         secret: secret:env/SIGNING_KEY\n",
    );
    assert_eq!(
        names.iter().map(String::as_str).collect::<Vec<_>>(),
        ["NAME", "OIDC_ISSUER", "PORT"]
    );
    assert!(substituted_variable_names("no: expression\n").is_empty());
}

#[test]
fn substituted_variable_names_read_decoded_values_not_text() {
    // An escaped or quoted spelling is the same value to the loader.
    let names = substituted_variable_names(
        "a: \"\\u0024{ESCAPED}\"\nb: '${SINGLE}'\nc: \"${DOUBLE}\"\nd: >-\n  ${FOLDED}\n",
    );
    assert_eq!(
        names.iter().map(String::as_str).collect::<Vec<_>>(),
        ["DOUBLE", "ESCAPED", "FOLDED", "SINGLE"]
    );
    // A comment is not a value.
    assert!(substituted_variable_names("# a: ${COMMENTED}\nb: x # ${TRAILING}\n").is_empty());
}

#[test]
fn substituted_variable_names_skip_what_the_loader_refuses_to_fill() {
    let names = substituted_variable_names(
        "keyRef: ${REFERENCE}\nlist:\n  - itemRefs: ${NESTED}\n\
         secretProviders:\n  env:\n    prefix: ${PROVIDER}\n\
         kind: ${KIND}\nplain: ${KEPT}\n",
    );
    assert_eq!(
        names.iter().map(String::as_str).collect::<Vec<_>>(),
        ["KEPT"]
    );
}

#[test]
fn substituted_variable_names_are_empty_for_text_the_reader_refuses() {
    assert!(substituted_variable_names("a: [unclosed ${A}\n").is_empty());
}

#[test]
fn environment_expressions_are_detected_in_authored_yaml() {
    assert!(contains_environment_expression("${A}"));
    assert!(contains_environment_expression("x ${A_1:-y} z"));
    assert!(contains_environment_expression("${A:?m}"));
    assert!(!contains_environment_expression("$A"));
    assert!(!contains_environment_expression("${1A}"));
    assert!(!contains_environment_expression("${a b}"));
    assert!(!contains_environment_expression("cost: $5 {x}"));

    reject_environment_expressions_in_authored_yaml("a: plain\n# ${A}\n").expect("comment ok");
    let error = reject_environment_expressions_in_authored_yaml("a:\n  b: [x, \"${HOST}\"]\n")
        .expect_err("value refuses");
    assert_eq!(error.deciding_diagnostic().path, "/a/b/1");
    assert!(error.to_string().contains("runtime.yaml only"));
    let error = reject_environment_expressions_in_authored_yaml("\"${HOST}\": x\n")
        .expect_err("key refuses");
    assert_eq!(error.deciding_diagnostic().path, "/${HOST}");
    assert_eq!(
        error.deciding_diagnostic().code,
        "config.substitution-not-allowed"
    );
}

#[test]
fn the_authored_check_fails_closed_on_text_that_does_not_parse() {
    // An authored file the check cannot read is refused, never waved through
    // to a parser that might accept what this reader could not.
    for (text, code, path) in [
        ("a: [unterminated ${HOST}\n", "yaml.syntax", "/a/1"),
        ("a: b\n  c: d\n", "yaml.syntax", ""),
        ("a: 1\na: 2\n", "yaml.duplicate-key", "/a"),
    ] {
        let error =
            reject_environment_expressions_in_authored_yaml(text).expect_err("unparsed refuses");
        assert_deciding(&error, code, path, text);
        assert!(!error.to_string().contains("HOST"), "{error}");
    }
}

mod files {
    use super::*;

    fn directory() -> (tempfile::TempDir, PathBuf) {
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().canonicalize().expect("canonical tempdir");
        (directory, root)
    }

    #[test]
    fn a_file_loads_and_errors_name_the_file() {
        let (_guard, root) = directory();
        let path = root.join("runtime.yaml");
        std::fs::write(&path, format!("{}name: ${{MISSING}}\n", header())).unwrap();
        let error = loader()
            .load_with::<Example>(&path, env(&[]))
            .expect_err("unset refuses");
        assert_eq!(error.file(), Some(path.as_path()));
        let source = error.diagnostics()[0].source.as_ref().expect("source");
        assert_eq!(source.file, path.display().to_string());
        assert_eq!((source.line, source.column), (Some(3), Some(7)));
        assert!(error.to_string().starts_with(&format!(
            "error[config.substitution] {}:3:7 /name\n",
            path.display()
        )));

        std::fs::write(&path, format!("{}name: x\n", header())).unwrap();
        let loaded = loader()
            .load_with::<Example>(&path, env(&[]))
            .expect("loads");
        assert_eq!(loaded.config.name.as_deref(), Some("x"));
    }

    #[test]
    fn cfg_diag_3_a_file_refusal_carries_a_platform_code_and_a_fix() {
        let (_guard, root) = directory();
        for (path, code) in [
            (
                PathBuf::from("runtime.yaml"),
                "platform.runtime-config.path",
            ),
            (root.clone(), "platform.runtime-config.unsafe-file"),
            (
                root.join("absent.yaml"),
                "platform.runtime-config.unavailable",
            ),
        ] {
            let error = loader()
                .load_with::<Example>(&path, env(&[]))
                .expect_err("file refuses");
            assert_eq!(error.deciding_diagnostic().path, "");
            let [diagnostic] = error.diagnostics() else {
                panic!("one diagnostic: {error}");
            };
            assert_eq!(diagnostic.code, code);
            assert!(!diagnostic.suggested_action.is_empty());
            let source = diagnostic.source.as_ref().expect("source");
            assert_eq!(source.file, path.display().to_string());
            assert_eq!((source.line, source.column), (None, None));
            assert!(error
                .to_string()
                .starts_with(&format!("error[{code}] {}\n", path.display())));
            assert!(error.to_string().contains("next: "), "{error}");
        }
    }

    #[test]
    fn a_relative_or_unnormal_path_is_refused() {
        let (_guard, root) = directory();
        for path in [
            PathBuf::from("runtime.yaml"),
            root.join(".").join("runtime.yaml"),
            root.join("..").join("runtime.yaml"),
        ] {
            let error = loader()
                .load_with::<Example>(&path, env(&[]))
                .expect_err("path refuses");
            assert_eq!(
                error.deciding_diagnostic().code,
                "platform.runtime-config.path",
                "{path:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_anywhere_in_the_path_is_refused() {
        let (_guard, root) = directory();
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("runtime.yaml"), header()).unwrap();
        std::os::unix::fs::symlink(&real, root.join("linked-dir")).unwrap();
        std::os::unix::fs::symlink(real.join("runtime.yaml"), root.join("linked.yaml")).unwrap();
        for path in [
            root.join("linked-dir").join("runtime.yaml"),
            root.join("linked.yaml"),
        ] {
            let error = loader()
                .load_with::<Example>(&path, env(&[]))
                .expect_err("symlink refuses");
            assert_eq!(
                error.deciding_diagnostic().code,
                "platform.runtime-config.unsafe-file",
                "{path:?}"
            );
        }
    }

    #[test]
    fn a_directory_missing_file_empty_file_or_oversized_file_is_refused() {
        let (_guard, root) = directory();
        let error = loader()
            .load_with::<Example>(&root, env(&[]))
            .expect_err("directory refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "platform.runtime-config.unsafe-file"
        );

        let error = loader()
            .load_with::<Example>(&root.join("absent.yaml"), env(&[]))
            .expect_err("absent refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "platform.runtime-config.unavailable"
        );

        let empty = root.join("empty.yaml");
        std::fs::write(&empty, "").unwrap();
        let error = loader()
            .load_with::<Example>(&empty, env(&[]))
            .expect_err("empty refuses");
        assert_deciding(&error, "config.missing-envelope", "", "empty file");

        let large = root.join("large.yaml");
        let padding = "x".repeat(usize::try_from(DEFAULT_MAX_RUNTIME_CONFIG_BYTES).unwrap());
        std::fs::write(&large, format!("{}name: {padding}\n", header())).unwrap();
        let error = loader()
            .load_with::<Example>(&large, env(&[]))
            .expect_err("oversized refuses");
        assert_eq!(error.deciding_diagnostic().code, "yaml.too-large");
    }

    #[test]
    fn cfg_env_4_an_empty_runtime_file_is_a_missing_envelope_at_its_start() {
        let (_guard, root) = directory();
        let empty = root.join("empty.yaml");
        std::fs::write(&empty, "").unwrap();
        let error = loader()
            .load_with::<Example>(&empty, env(&[]))
            .expect_err("empty refuses");
        let [diagnostic] = error.diagnostics() else {
            panic!("one diagnostic: {error}");
        };
        assert_eq!(diagnostic.code, "config.missing-envelope");
        assert_eq!(diagnostic.path, "");
        let source = diagnostic.source.as_ref().expect("source");
        assert_eq!((source.line, source.column), (Some(1), Some(1)));
    }

    #[test]
    fn cfg_yaml_6_an_oversized_runtime_file_is_too_large_and_names_the_bound() {
        let (_guard, root) = directory();
        let large = root.join("large.yaml");
        let maximum = usize::try_from(DEFAULT_MAX_RUNTIME_CONFIG_BYTES).unwrap();
        let padding = "#".repeat(maximum + 1 - header().len() - 1);
        std::fs::write(&large, format!("{}{padding}\n", header())).unwrap();
        assert_eq!(
            std::fs::metadata(&large).unwrap().len(),
            DEFAULT_MAX_RUNTIME_CONFIG_BYTES + 1
        );
        let error = loader()
            .load_with::<Example>(&large, env(&[]))
            .expect_err("oversized refuses");
        assert_eq!(error.deciding_diagnostic().code, "yaml.too-large");
        let [diagnostic] = error.diagnostics() else {
            panic!("one diagnostic: {error}");
        };
        assert_eq!(diagnostic.code, "yaml.too-large");
        assert_eq!(diagnostic.path, "");
        assert!(diagnostic.message.contains("1048576 bytes"), "{error}");
        let source = diagnostic.source.as_ref().expect("source");
        assert_eq!((source.line, source.column), (None, None));
    }

    #[test]
    fn a_file_that_is_not_utf8_is_refused() {
        let (_guard, root) = directory();
        let path = root.join("runtime.yaml");
        std::fs::write(&path, b"apiVersion: \xff\n").unwrap();
        let error = loader()
            .load_with::<Example>(&path, env(&[]))
            .expect_err("encoding refuses");
        assert_eq!(error.deciding_diagnostic().code, "yaml.not-utf8");
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ownership_refuses_a_file_writable_by_others() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_guard, root) = directory();
        let path = root.join("runtime.yaml");
        std::fs::write(&path, header()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        loader()
            .require_trusted_ownership()
            .load_with::<Example>(&path, env(&[]))
            .expect("owner-only file loads");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o666)).unwrap();
        let error = loader()
            .require_trusted_ownership()
            .load_with::<Example>(&path, env(&[]))
            .expect_err("world-writable refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "platform.runtime-config.unsafe-file"
        );
        loader()
            .load_with::<Example>(&path, env(&[]))
            .expect("the ownership rule is opt-in");
    }

    #[cfg(unix)]
    #[test]
    fn trusted_runtime_path_accepts_the_runtime_user_and_refuses_a_writable_file() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_guard, root) = directory();
        let path = root.join("runtime.yaml");
        std::fs::write(&path, header()).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        crate::require_trusted_runtime_path(&path, Posture::Production)
            .expect("the runtime user owns the file");

        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660)).unwrap();
        let result = crate::require_trusted_runtime_path(&path, Posture::Production);
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
        let error = result.expect_err("a group-writable runtime is refused");
        assert_eq!(error.file(), Some(path.as_path()));
        assert_eq!(
            error.deciding_diagnostic().code,
            "platform.runtime-config.unsafe-file"
        );
        assert!(error
            .deciding_diagnostic()
            .suggested_action
            .contains(&format!("chmod g-w -- '{}'", path.display())));
    }

    #[cfg(unix)]
    #[test]
    fn trusted_runtime_path_refuses_a_writable_ancestor() {
        use std::os::unix::fs::PermissionsExt as _;

        let (_guard, root) = directory();
        let writable = root.join("writable dir's");
        std::fs::create_dir(&writable).unwrap();
        let path = writable.join("runtime.yaml");
        std::fs::write(&path, header()).unwrap();
        for (mode, who, permission) in [(0o770, "its group", "g-w"), (0o707, "others", "o-w")] {
            std::fs::set_permissions(&writable, std::fs::Permissions::from_mode(mode)).unwrap();
            for posture in [Posture::Production, Posture::Development] {
                let result = RuntimeConfigLoader::new(
                    ENVELOPE,
                    DeclaredPosture {
                        posture,
                        source: PostureSource::Default,
                    },
                )
                .require_trusted_ownership()
                .load_with::<Example>(&path, env(&[]));
                if posture == Posture::Development && mode == 0o770 {
                    result.expect("development allows a group-writable ancestor");
                    continue;
                }
                let error = result.expect_err("the writable ancestor is refused");
                assert_eq!(error.file(), Some(path.as_path()));
                let diagnostic = error.deciding_diagnostic();
                assert_eq!(diagnostic.code, "platform.runtime-config.unsafe-file");
                assert!(diagnostic
                    .message
                    .contains(&format!("`{}` is writable by {who}", writable.display())));
                assert!(diagnostic.suggested_action.contains(&format!(
                    "chmod {permission} -- '{}/writable dir'\\''s'",
                    root.display()
                )));
                assert_eq!(
                    diagnostic
                        .suggested_action
                        .contains("--posture development"),
                    mode == 0o770
                );
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ownership_remedy_clears_both_write_bits_only_in_production() {
        let path = Path::new("/operator's config");
        for (mode, last) in [(0o666, true), (0o777, false)] {
            for (posture, permission, remove) in [
                (Posture::Production, "go-w", 0o022_u32),
                (Posture::Development, "o-w", 0o002_u32),
            ] {
                let check =
                    |mode| require_trusted_entry(path, posture, 1000, 1000, mode, false, last);
                let error = check(mode).expect_err("others can write the entry");
                let diagnostic = error.deciding_diagnostic();
                assert_eq!(diagnostic.code, "platform.runtime-config.unsafe-file");
                let action = &diagnostic.suggested_action;
                let command = format!("chmod {permission} -- '/operator'\\''s config'");
                assert!(action.contains(&command), "{mode:o}: {action}");
                assert!(!action.contains("--posture development"), "{action}");
                check(mode & !remove).expect("one chmod fixes the entry");
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ownership_allows_a_root_owned_sticky_ancestor() {
        for posture in [Posture::Production, Posture::Development] {
            require_trusted_entry(Path::new("/shared"), posture, 1000, 0, 0o1777, true, false)
                .expect("a root-owned sticky ancestor is allowed");
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ownership_refuses_a_foreign_owner_in_both_postures() {
        let (_guard, root) = directory();
        let path = root.join("foreign owner's");
        std::fs::create_dir(&path).unwrap();
        for posture in [Posture::Production, Posture::Development] {
            for uid in [0, u32::MAX] {
                let error = require_trusted_entry(&path, posture, uid, 1001, 0o755, false, false)
                    .expect_err("a foreign owner is refused");
                let diagnostic = error.deciding_diagnostic();
                assert_eq!(diagnostic.code, "platform.runtime-config.unsafe-file");
                assert_eq!(
                    diagnostic.message,
                    format!("`{}` is owned by another user", path.display())
                );
                assert!(diagnostic.suggested_action.contains(&format!(
                    "chown {uid} -- '{}/foreign owner'\\''s'",
                    root.display()
                )));
                assert!(diagnostic.suggested_action.contains("sudo"));
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ownership_remedy_for_a_foreign_owned_file_requires_chown() {
        let path = Path::new("/operator's runtime.yaml");
        for posture in [Posture::Production, Posture::Development] {
            let check =
                |owner| require_trusted_entry(path, posture, 1000, owner, 0o644, false, true);
            let error = check(1001).expect_err("a foreign-owned file is refused");
            let diagnostic = error.deciding_diagnostic();
            assert_eq!(diagnostic.code, "platform.runtime-config.unsafe-file");
            let action = &diagnostic.suggested_action;
            assert!(
                action.contains("chown 1000 -- '/operator'\\''s runtime.yaml'"),
                "{action}"
            );
            assert!(action.contains("sudo"), "{action}");
            assert!(!action.contains("move the file"), "{action}");
            check(1000).expect("changing the owner to the runtime user fixes the file");
        }
    }

    #[cfg(unix)]
    #[test]
    fn trusted_ownership_reports_both_fixes_for_a_foreign_writable_production_file() {
        let path = Path::new("/operator's runtime.yaml");
        let error =
            require_trusted_entry(path, Posture::Production, 1000, 1001, 0o666, false, true)
                .expect_err("a foreign-owned writable file is refused");
        let diagnostic = error.deciding_diagnostic();
        assert_eq!(diagnostic.code, "platform.runtime-config.unsafe-file");
        let action = &diagnostic.suggested_action;
        assert!(
            action.contains("chown 1000 -- '/operator'\\''s runtime.yaml'"),
            "{action}"
        );
        assert!(
            action.contains("chmod go-w -- '/operator'\\''s runtime.yaml'"),
            "{action}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn trusted_runtime_path_refuses_non_lexical_and_symbolic_paths() {
        let (_guard, root) = directory();
        let real = root.join("real");
        std::fs::create_dir(&real).unwrap();
        std::fs::write(real.join("runtime.yaml"), header()).unwrap();
        std::os::unix::fs::symlink(&real, root.join("linked-dir")).unwrap();
        std::os::unix::fs::symlink(real.join("runtime.yaml"), root.join("linked.yaml")).unwrap();

        for (path, code) in [
            (
                PathBuf::from("runtime.yaml"),
                "platform.runtime-config.path",
            ),
            (
                root.join(".").join("runtime.yaml"),
                "platform.runtime-config.path",
            ),
            (
                root.join("linked-dir").join("runtime.yaml"),
                "platform.runtime-config.unsafe-file",
            ),
            (
                root.join("linked.yaml"),
                "platform.runtime-config.unsafe-file",
            ),
        ] {
            let error = crate::require_trusted_runtime_path(&path, Posture::Production)
                .expect_err("an untrusted path is refused");
            assert_eq!(error.file(), Some(path.as_path()));
            assert_eq!(error.deciding_diagnostic().code, code, "{path:?}");
        }
    }
}

#[test]
fn the_shared_removed_jwks_uri_key_names_jwks_source() {
    let loader = RuntimeConfigLoader::new_without_posture(ENVELOPE)
        .removed_keys(std::slice::from_ref(&REMOVED_OIDC_JWKS_URI));
    let error = loader
        .parse_str::<serde_json::Value>(
            &format!(
                "{}authentication:\n  oidc:\n    jwksUri: https://issuer.example.test/jwks\n",
                header()
            ),
            env(&[]),
        )
        .unwrap_err();
    assert_eq!(error.deciding_diagnostic().code, "config.removed-key");
    assert_eq!(
        error.deciding_diagnostic().path,
        "/authentication/oidc/jwksUri"
    );
    assert_eq!(
        error.deciding_diagnostic().suggested_action,
        "Declare `authentication.oidc.jwksSource` with `type: uri` and `uri` set to the https URL."
    );
    assert!(!error.to_string().contains("issuer.example.test"));
}

#[test]
fn the_shared_removed_jwks_source_kind_key_names_type() {
    let loader = RuntimeConfigLoader::new_without_posture(ENVELOPE)
        .removed_keys(std::slice::from_ref(&REMOVED_OIDC_JWKS_SOURCE_KIND));
    let error = loader
        .parse_str::<serde_json::Value>(
            &format!(
                "{}authentication:\n  oidc:\n    jwksSource:\n      kind: uri\n      uri: https://issuer.example.test/jwks\n",
                header()
            ),
            env(&[]),
        )
        .unwrap_err();
    assert_eq!(error.deciding_diagnostic().code, "config.removed-key");
    assert_eq!(
        error.deciding_diagnostic().path,
        "/authentication/oidc/jwksSource/kind"
    );
    assert!(error
        .to_string()
        .contains("authentication.oidc.jwksSource.type"));
    assert!(!error.to_string().contains("issuer.example.test"));
}

#[test]
fn the_shared_removed_jwks_uri_key_names_the_type_tag() {
    assert!(REMOVED_OIDC_JWKS_URI.replacement.contains("type: uri"));
    assert!(!REMOVED_OIDC_JWKS_URI.replacement.contains("kind"));
}

/// The code, line and column of the first diagnostic.
fn located(error: &RuntimeConfigError) -> (&str, Option<usize>, Option<usize>) {
    let diagnostic = &error.diagnostics()[0];
    let source = diagnostic
        .source
        .as_ref()
        .expect("a reader diagnostic has a source");
    (diagnostic.code.as_str(), source.line, source.column)
}

/// An RFC 6901 pointer for a dotted field name.
fn pointer(field: &str) -> String {
    format!("/{}", field.replace('.', "/"))
}

/// The deciding diagnostic carries exactly this code at exactly this path.
fn assert_deciding(error: &RuntimeConfigError, code: &str, path: &str, context: &str) {
    let deciding = error.deciding_diagnostic();
    assert_eq!(
        (deciding.code.as_str(), deciding.path.as_str()),
        (code, path),
        "{context}: {error}"
    );
}

fn has_code(error: &RuntimeConfigError, code: &str) -> bool {
    error
        .diagnostics()
        .iter()
        .any(|diagnostic| diagnostic.code == code)
}

#[test]
fn cfg_sec_2_a_key_is_never_substituted() {
    for (text, field) in [
        ("\"${NAME}\": x\n", "${NAME}"),
        ("audit:\n  \"x${NAME:-y}\": a\n", "audit.x${NAME:-y}"),
    ] {
        let error = parse(&format!("{}{text}", header())).expect_err("key refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "config.substitution-not-allowed",
            "{text}"
        );
        assert_eq!(error.deciding_diagnostic().path, pointer(field));
        assert_eq!(
            error.diagnostics()[0].code,
            "config.substitution-not-allowed"
        );
        assert!(
            error
                .to_string()
                .contains("a key is never filled by substitution"),
            "{error}"
        );
    }
}

#[test]
fn cfg_sec_2_api_version_and_kind_are_never_substituted() {
    let lookup = || env(&[("API", ENVELOPE.api_version), ("KIND", ENVELOPE.kind)]);
    for (text, member) in [
        (
            format!("apiVersion: ${{API}}\nkind: {}\n", ENVELOPE.kind),
            "apiVersion",
        ),
        (
            format!(
                "apiVersion: {}\nkind: \"${{KIND}}\"\n",
                ENVELOPE.api_version
            ),
            "kind",
        ),
    ] {
        let error = loader()
            .parse_str::<Example>(&text, lookup())
            .expect_err("envelope refuses");
        assert_deciding(
            &error,
            "config.substitution-not-allowed",
            &pointer(member),
            &text,
        );
        assert!(
            has_code(&error, "config.substitution-not-allowed"),
            "{error}"
        );
        assert!(
            error
                .to_string()
                .contains("is never filled by substitution"),
            "{error}"
        );
    }

    // A member named `kind` below the root is an ordinary string value.
    let loaded = parse(&format!(
        "{}sources:\n  people:\n    kind: \"${{NAME}}\"\n",
        header()
    ))
    .expect("a nested kind substitutes");
    assert_eq!(loaded.config.sources["people"]["kind"], "north");
}

#[test]
fn cfg_sec_2_a_ref_member_is_never_substituted() {
    let error = parse(&format!(
        "{}audit:\n  hashKeyRef: \"${{NAME}}\"\n",
        header()
    ))
    .expect_err("reference refuses");
    assert_eq!(
        error.deciding_diagnostic().code,
        "config.substitution-not-allowed"
    );
    assert_eq!(error.deciding_diagnostic().path, "/audit/hashKeyRef");
    assert_eq!(
        located(&error),
        ("config.substitution-not-allowed", Some(4), Some(15))
    );
    assert!(error.to_string().contains("`hashKeyRef`"), "{error}");
    assert!(error.to_string().contains("secret:env/NAME"), "{error}");
    assert!(!error.to_string().contains("north"), "{error}");
}

#[test]
fn cfg_sec_2_a_refs_member_and_everything_below_it_is_never_substituted() {
    for (text, field, key) in [
        (
            "audit:\n  allowedKeyRefs: [\"secret:file/a\", \"${NAME}\"]\n",
            "audit.allowedKeyRefs.1",
            "`allowedKeyRefs`",
        ),
        (
            "sources:\n  credentialRefs:\n    primary: \"${NAME}\"\n",
            "sources.credentialRefs.primary",
            "`credentialRefs`",
        ),
    ] {
        let error = parse(&format!("{}{text}", header())).expect_err("references refuse");
        assert_eq!(
            error.deciding_diagnostic().code,
            "config.substitution-not-allowed",
            "{text}"
        );
        assert_eq!(error.deciding_diagnostic().path, pointer(field));
        assert_eq!(
            error.diagnostics()[0].code,
            "config.substitution-not-allowed"
        );
        assert!(error.to_string().contains(key), "{error}");
    }
}

#[test]
fn cfg_sec_2_nothing_under_secret_providers_is_substituted() {
    let error = parse(&format!(
        "{}secretProviders:\n  file:\n    root: \"${{NAME}}\"\n",
        header()
    ))
    .expect_err("provider setting refuses");
    assert_eq!(
        error.deciding_diagnostic().code,
        "config.substitution-not-allowed"
    );
    assert_eq!(
        error.deciding_diagnostic().path,
        "/secretProviders/file/root"
    );
    let diagnostic = &error.diagnostics()[0];
    assert_eq!(diagnostic.code, "config.substitution-not-allowed");
    assert_eq!(
        diagnostic.message,
        "a secret provider setting is never filled by substitution"
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Write the setting in runtime.yaml as plain text."
    );
}

#[test]
fn cfg_sec_2_an_unset_or_empty_variable_is_refused_naming_only_the_variable() {
    for text in ["name: ${MISSING}\n", "name: \"${EMPTY}\"\n"] {
        let error = parse(&format!("{}{text}", header())).expect_err("unset refuses");
        let diagnostic = &error.diagnostics()[0];
        assert_eq!(diagnostic.code, "config.substitution");
        assert!(diagnostic.message.ends_with("is unset or empty"), "{error}");
        assert!(
            diagnostic.suggested_action.contains(":-fallback"),
            "{error}"
        );
    }

    // `${NAME:?}` with no message has nothing to withhold.
    let error =
        parse(&format!("{}name: \"${{MISSING:?}}\"\n", header())).expect_err("required refuses");
    assert_eq!(
        error.diagnostics()[0].message,
        "the environment variable MISSING is unset or empty"
    );
}

#[test]
fn cfg_sec_2_a_required_message_is_withheld() {
    let error = parse(&format!(
        "{}name: \"${{MISSING:?DO_NOT_DISCLOSE the counter}}\"\n",
        header()
    ))
    .expect_err("required refuses");
    assert_eq!(error.deciding_diagnostic().code, "config.substitution");
    assert_eq!(
        error.diagnostics()[0].message,
        "the environment variable MISSING is unset or empty; the message written for it is \
         withheld"
    );
    assert!(!error.to_string().contains("DO_NOT_DISCLOSE"), "{error}");
}

#[test]
fn cfg_sec_2_a_nul_byte_is_refused_by_the_variable_name() {
    let error = loader()
        .parse_str::<Example>(
            &format!("{}name: ${{NULLED}}\n", header()),
            env(&[("NULLED", "DO_NOT_DISCLOSE\0b")]),
        )
        .expect_err("NUL refuses");
    assert_eq!(error.deciding_diagnostic().code, "config.substitution");
    assert_eq!(
        error.diagnostics()[0].message,
        "the environment variable NULLED holds a NUL byte"
    );
    assert!(!error.to_string().contains("DO_NOT_DISCLOSE"), "{error}");
}

#[test]
fn cfg_sec_2_a_malformed_expression_is_refused_without_repeating_it() {
    for text in [
        "name: \"${NAME\"\n",
        "name: \"${NAME:-unterminated\"\n",
        "name: \"${1DO_NOT_DISCLOSE}\"\n",
        "name: \"${}\"\n",
        "name: \"${DO_NOT DISCLOSE}\"\n",
    ] {
        let error = parse(&format!("{}{text}", header())).expect_err("malformed refuses");
        assert_eq!(
            error.deciding_diagnostic().code,
            "config.substitution",
            "{text}"
        );
        let diagnostic = &error.diagnostics()[0];
        assert_eq!(diagnostic.code, "config.substitution", "{text}");
        assert_eq!(
            diagnostic.message, "the `${...}` expression is not well formed",
            "{text}"
        );
        assert!(!error.to_string().contains("DISCLOSE"), "{error}");
    }
}

#[test]
fn cfg_sec_2_text_that_is_not_an_expression_is_accepted() {
    for value in [
        "cost ${ x",
        "a${-b}",
        "trailing ${",
        "${{x}}",
        "$NAME",
        "${",
    ] {
        let loaded = parse(&format!("{}name: \"{value}\"\n", header()))
            .unwrap_or_else(|error| panic!("{value}: {error}"));
        assert_eq!(loaded.config.name.as_deref(), Some(value));
        reject_environment_expressions_in_authored_yaml(&format!(
            "title: \"{value}\"\n\"{value}\": x\n"
        ))
        .unwrap_or_else(|error| panic!("{value}: {error}"));
    }
}

#[test]
fn cfg_sec_2_an_authored_expression_is_refused_with_the_remedy() {
    let error = reject_environment_expressions_in_authored_yaml("title: x\nhost: \"${HOST:-a}\"\n")
        .expect_err("authored expression refuses");
    assert_eq!(
        error.deciding_diagnostic().code,
        "config.substitution-not-allowed"
    );
    assert_eq!(error.deciding_diagnostic().path, "/host");
    assert_eq!(
        located(&error),
        ("config.substitution-not-allowed", Some(2), Some(7))
    );
    let diagnostic = &error.diagnostics()[0];
    assert!(diagnostic.message.contains("runtime.yaml only"), "{error}");
    assert_eq!(
        diagnostic.suggested_action,
        "Write the value in the authored file directly."
    );
    assert!(!error.to_string().contains("HOST"), "{error}");
}

#[test]
fn cfg_sec_2_a_diagnostic_on_a_substituted_value_points_at_the_expression() {
    // The value is filled in place in the node the reader built, so a
    // refusal of what it was filled with points at the expression as written.
    let error = loader()
        .parse_str::<Example>(
            &format!("{}name: x\nmode: \"${{MODE}}\"\n", header()),
            env(&[("MODE", "DO_NOT_DISCLOSE")]),
        )
        .expect_err("unknown variant refuses");
    assert_eq!(
        located(&error),
        ("config.unknown-variant", Some(4), Some(7))
    );
    assert_eq!(
        error.diagnostics()[0]
            .source
            .as_ref()
            .map(|source| source.file.as_str()),
        Some("runtime.yaml")
    );

    // A value much longer than its expression moves nothing after it.
    let error = loader()
        .parse_str::<Example>(
            &format!(
                "{}list:\n  - \"${{LONG}}${{LONG}}\"\n  - plain\ncount: \"${{LONG}}\"\n",
                header()
            ),
            env(&[("LONG", "a much longer value\nwith a line break")]),
        )
        .expect_err("text is not a count");
    assert_eq!(
        located(&error),
        ("config.expected-integer", Some(6), Some(8))
    );

    // A refusal by the substitution itself points at the expression too.
    let error =
        parse(&format!("{}name: x\nflag:   ${{MISSING}}\n", header())).expect_err("unset refuses");
    assert_eq!(located(&error), ("config.substitution", Some(4), Some(9)));
}

#[test]
fn cfg_val_3_a_substituted_value_never_fills_an_integer_or_boolean() {
    for (text, field, code, column) in [
        ("count: ${COUNT}\n", "count", "config.expected-integer", 8),
        (
            "enabled: ${ENABLED}\n",
            "enabled",
            "config.expected-boolean",
            10,
        ),
    ] {
        let error = loader()
            .parse_str::<Example>(
                &format!("{}{text}", header()),
                env(&[("COUNT", "3"), ("ENABLED", "true")]),
            )
            .expect_err("a substituted value is text");
        assert_eq!(error.deciding_diagnostic().path, pointer(field));
        assert_eq!(located(&error), (code, Some(3), Some(column)));
    }

    let loaded =
        parse(&format!("{}count: 3\nenabled: true\n", header())).expect("written values fill them");
    assert_eq!(loaded.config.count, Some(3));
    assert_eq!(loaded.config.enabled, Some(true));
}

#[test]
fn cfg_diag_2_display_renders_every_diagnostic_in_the_human_form() {
    let error = parse(&format!(
        "{}nmae: x\ncolour: y\nsources:\n  people:\n    file: /data/people.sqlite\n",
        header()
    ))
    .expect_err("unknown and removed keys refuse");
    assert_eq!(error.deciding_diagnostic().code, "config.removed-key");
    assert_eq!(error.deciding_diagnostic().path, "/sources/people/file");
    let mut codes: Vec<&str> = error
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect();
    codes.sort_unstable();
    assert_eq!(
        codes,
        [
            "config.removed-key",
            "config.unknown-key",
            "config.unknown-key"
        ]
    );
    let rendered = error.to_string();
    assert_eq!(rendered.matches("error[").count(), 3, "{rendered}");
    for diagnostic in error.diagnostics() {
        assert!(
            rendered.contains(diagnostic.render_human().trim_end()),
            "{rendered}"
        );
    }
    assert!(!rendered.ends_with('\n'));
}

#[test]
fn debug_of_a_loaded_configuration_prints_no_configuration_value() {
    let loaded = parse(&format!("{}name: \"${{NAME}}-canary-value\"\n", header())).expect("loads");
    assert_eq!(loaded.config.name.as_deref(), Some("north-canary-value"));
    assert_eq!(format!("{loaded:?}"), "LoadedRuntimeConfig { .. }");
    assert_eq!(format!("{loaded:#?}"), "LoadedRuntimeConfig { .. }");
}
