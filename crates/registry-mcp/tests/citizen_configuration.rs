// SPDX-License-Identifier: Apache-2.0

//! The settings of a citizen gateway, a file with one Base Registry Engine
//! binding, as `check` and `serve` read them: which value each member takes,
//! and which code and path every refusal carries.

use std::{fs, os::unix::fs::PermissionsExt as _, path::PathBuf};

use registry_mcp::config::{ProviderConfig, RuntimeConfig};
use registry_platform_config::{DeclaredPosture, JwksSource, Posture, PostureSource};
use registry_platform_yaml::Diagnostic;

fn document() -> String {
    r#"apiVersion: id.registrystack.org/formats/platform/mcp-runtime/v1alpha1
kind: PlatformMcpRuntimeConfig
name: Citizen assistant
listener:
  bind: 127.0.0.1:8110
  tlsTermination: operator-controlled-upstream
secretProviders:
  file:
    root: /run/secrets/registry-mcp
resourceServer:
  resource: https://gateway.example.test/mcp
  requiredScopes: [address-correction:self]
  issuers:
    main:
      issuer: https://login.example.test
      audience: https://gateway.example.test/mcp
      jwksSource:
        type: uri
        uri: https://login.example.test/jwks.json
      algorithms: [EdDSA, ES256]
      allowedClients: [chat-host]
audit:
  hashKeyRef: secret:file/audit-key
  destination: file
  path: /var/lib/registry-mcp/audit/audit.jsonl
  retentionDays: 90
rateLimits:
  perPrincipal:
    requestsPerMinute: 30
    burst: 10
  perClient:
    requestsPerMinute: 600
    burst: 100
bindings:
  - name: citizen-registry
    tools: [describe_service, get_my_details, start_application, update_application, prepare_review, get_application_status, list_applications]
    provider:
      type: breg
      registry:
        baseUrl: https://registry.example.test/
        accessProfile: citizen-agent
        audience: urn:breg:citizen-address-correction
        scopes: [address-correction:self]
      exchange:
        tokenEndpoint: https://login.example.test/token
        clientId: citizen-gateway
        privateKeyRef: secret:file/gateway-key
        assertionAudience: https://login.example.test
      service:
        name: Address correction
        description: Correct the postal address the registry holds for you.
        disclosure: The assistant you use will see your current address and the correction you request.
        details:
          recordType: person-address
        application:
          action: correct-address
          targetInput: address
        reviewBaseUrl: https://review.example.test
"#
    .to_owned()
}

fn declared(posture: Posture) -> DeclaredPosture {
    DeclaredPosture {
        posture,
        source: PostureSource::Flag,
    }
}

/// Write `text` as a runtime file in a fresh directory the loader accepts:
/// absolute, and with no symbolic link on its path.
fn written(text: &str) -> (tempfile::TempDir, PathBuf) {
    let directory = tempfile::Builder::new()
        .permissions(fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .expect("temporary directory");
    let path = directory
        .path()
        .canonicalize()
        .expect("canonical directory")
        .join("runtime.yaml");
    fs::write(&path, text).expect("runtime file is written");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    (directory, path)
}

fn load(text: &str) -> Result<RuntimeConfig, String> {
    let (_directory, path) = written(text);
    RuntimeConfig::load(&path)
}

/// Every finding of an offline check, in report order.
fn diagnostics(text: &str, environment: bool, posture: Posture) -> Vec<Diagnostic> {
    let (_directory, path) = written(text);
    RuntimeConfig::check_status_with_posture(&path, environment, declared(posture))
        .0
        .diagnostics()
        .to_vec()
}

/// The codes and paths of every finding, in report order.
fn findings_of(text: &str) -> Vec<(String, String)> {
    diagnostics(text, true, Posture::Production)
        .into_iter()
        .map(|diagnostic| (diagnostic.code, diagnostic.path))
        .collect()
}

fn refused(text: &str, code: &str, path: &str) {
    let found = findings_of(text);
    assert_eq!(
        found,
        [(code.to_owned(), path.to_owned())],
        "expected exactly {code} at {path}"
    );
}

#[test]
fn a_complete_document_loads() {
    let config = load(&document()).expect("document loads");
    assert_eq!(config.log_level.as_str(), "info");
    let ProviderConfig::Breg { registry, .. } = &config.bindings[0].provider else {
        panic!("the binding is a Base Registry Engine binding");
    };
    assert_eq!(registry.access_profile.as_str(), "citizen-agent");
    assert_eq!(config.limits.request_bytes(), 64 * 1024);
    assert_eq!(registry.attempt_timeout_milliseconds.get(), 10_000);
    let main = config
        .resource_server
        .issuers
        .iter()
        .find(|(id, _)| id.as_str() == "main")
        .map(|(_, entry)| entry)
        .expect("main issuer");
    assert_eq!(main.maximum_token_lifetime_seconds.get(), 3600);
    assert_eq!(main.core.scope_claim.get().as_str(), "scope");
    assert!(matches!(
        main.core.provider.jwks_source,
        JwksSource::Uri { .. }
    ));
}

#[test]
fn log_level_accepts_only_the_closed_vocabulary() {
    for accepted in ["error", "warn", "info"] {
        let text = document().replacen(
            "kind: PlatformMcpRuntimeConfig\n",
            &format!("kind: PlatformMcpRuntimeConfig\nlogLevel: {accepted}\n"),
            1,
        );
        assert_eq!(
            load(&text).expect("level loads").log_level.as_str(),
            accepted
        );
    }
    for refused_value in ["debug", "trace", "off", "Info", ""] {
        let yaml_value = if refused_value.is_empty() {
            "''"
        } else {
            refused_value
        };
        let text = document().replacen(
            "kind: PlatformMcpRuntimeConfig\n",
            &format!("kind: PlatformMcpRuntimeConfig\nlogLevel: {yaml_value}\n"),
            1,
        );
        refused(&text, "config.unknown-variant", "/logLevel");
    }
}

#[test]
fn a_relative_configuration_path_is_refused() {
    let error = RuntimeConfig::load(std::path::Path::new("runtime.yaml"))
        .expect_err("a relative path is refused");
    assert!(error.contains("platform.runtime-config.path"), "{error}");
}

/// A runtime file written for `breg-mcp` is refused with the members it has to
/// change, not with one unknown key after another.
#[test]
fn a_breg_mcp_runtime_file_names_its_replacement() {
    let text = document().replace(
        "id.registrystack.org/formats/platform/mcp-runtime/v1alpha1",
        "id.registrystack.org/formats/breg/mcp-runtime/v1alpha1",
    );
    let diagnostics = diagnostics(&text, true, Posture::Production);
    assert_eq!(diagnostics[0].code, "config.retired-api-version");
    let action = &diagnostics[0].suggested_action;
    for named in [
        "apiVersion id.registrystack.org/formats/platform/mcp-runtime/v1alpha1",
        "kind PlatformMcpRuntimeConfig",
        "registry, exchange and service under provider",
        "bindings",
        "provider.type breg",
        "rateLimits.perPrincipal",
    ] {
        assert!(action.contains(named), "{named}: {action}");
    }
}

#[test]
fn each_removed_key_is_refused_with_its_replacement() {
    for (from, to, path) in [
        (
            "      allowedClients: [chat-host]\n",
            "      allowedClients: [chat-host]\n      maxTokenLifetimeSeconds: 60\n",
            "/resourceServer/issuers/main/maxTokenLifetimeSeconds",
        ),
        (
            "        type: uri\n",
            "        kind: uri\n",
            "/resourceServer/issuers/main/jwksSource/kind",
        ),
    ] {
        let text = document().replacen(from, to, 1);
        assert_ne!(text, document(), "{to}");
        let found = findings_of(&text);
        assert!(
            found.contains(&("config.removed-key".to_owned(), path.to_owned())),
            "{path}: {found:?}"
        );
    }
}

/// Keys that predate the predecessor release carry no named guidance:
/// the closed document shape refuses them as unknown keys.
#[test]
fn keys_older_than_the_predecessor_release_are_unknown() {
    for (from, to, path) in [
        (
            "      jwksSource:",
            "      jwks:",
            "/resourceServer/issuers/main/jwks",
        ),
        (
            "  path: /var/lib/registry-mcp/audit/audit.jsonl\n",
            "  path: /var/lib/registry-mcp/audit/audit.jsonl\n  maximumFileBytes: 1048576\n",
            "/audit/maximumFileBytes",
        ),
    ] {
        let text = document().replacen(from, to, 1);
        assert_ne!(text, document(), "{to}");
        let found = findings_of(&text);
        assert!(
            found.contains(&("config.unknown-key".to_owned(), path.to_owned())),
            "{path}: {found:?}"
        );
    }
}

/// The shared blocks keep their members' positions: an unknown key
/// inside each is reported where it is written, all of them at once.
#[test]
fn unknown_keys_inside_each_block_are_all_reported() {
    let text = document()
        .replace(
            "  tlsTermination: operator-controlled-upstream\n",
            "  tlsTermination: operator-controlled-upstream\n  listenerTypo: x\n",
        )
        .replace(
            "  hashKeyRef: secret:file/audit-key\n",
            "  hashKeyRef: secret:file/audit-key\n  auditTypo: x\n",
        )
        .replace(
            "        accessProfile:",
            "        bearerToken: x\n        accessProfile:",
        );
    let found = findings_of(&text);
    for path in [
        "/listener/listenerTypo",
        "/audit/auditTypo",
        "/bindings/0/provider/registry/bearerToken",
    ] {
        assert!(
            found.contains(&("config.unknown-key".to_owned(), path.to_owned())),
            "{path}: {found:?}"
        );
    }
}

#[test]
fn an_inline_credential_is_refused_without_echoing_it() {
    const CANARY: &str = "canary-inline-private-key-material";
    for (authored, inline, code, path) in [
        (
            "privateKeyRef: secret:file/gateway-key",
            format!("privateKeyRef: {CANARY}"),
            "config.invalid-value",
            "/bindings/0/provider/exchange/privateKeyRef",
        ),
        (
            "hashKeyRef: secret:file/audit-key",
            format!("hashKeyRef: {CANARY}"),
            "config.invalid-value",
            "/audit/hashKeyRef",
        ),
        (
            "        type: uri\n        uri: https://login.example.test/jwks.json",
            format!("        type: static\n        documentRef: '{{\"keys\":[\"{CANARY}\"]}}'"),
            "platform.mcp-runtime.jwks-source-invalid",
            "/resourceServer/issuers/main/jwksSource/documentRef",
        ),
    ] {
        let text = document().replace(authored, &inline);
        refused(&text, code, path);
        let error = load(&text).expect_err("an inline credential is refused");
        assert!(error.contains(code) && error.contains(path), "{error}");
        assert!(!error.contains(CANARY), "{error}");
    }
}

#[test]
fn runtime_loader_refuses_environment_expressions_in_secret_references() {
    for (authored, expression, path) in [
        (
            "privateKeyRef: secret:file/gateway-key",
            "privateKeyRef: ${MCP_TEST_KEY:-secret:file/gateway-key}",
            "/bindings/0/provider/exchange/privateKeyRef",
        ),
        (
            "hashKeyRef: secret:file/audit-key",
            "hashKeyRef: ${MCP_TEST_AUDIT:-secret:file/audit-key}",
            "/audit/hashKeyRef",
        ),
    ] {
        refused(
            &document().replace(authored, expression),
            "config.substitution-not-allowed",
            path,
        );
    }
}

#[test]
fn an_undeclared_secret_provider_is_refused() {
    refused(
        &document().replace("secret:file/gateway-key", "secret:env/GATEWAY_KEY"),
        "platform.mcp-runtime.exchange-secret-provider-undeclared",
        "/bindings/0/provider/exchange/privateKeyRef",
    );
}

#[test]
fn an_omitted_jwks_source_uses_discovery() {
    let text = document().replace(
        "      jwksSource:\n        type: uri\n        uri: https://login.example.test/jwks.json\n",
        "",
    );
    let config = load(&text).expect("discovery is the shared default");
    let main = config
        .resource_server
        .issuers
        .iter()
        .find(|(id, _)| id.as_str() == "main")
        .map(|(_, entry)| entry)
        .expect("main issuer");
    assert!(matches!(
        main.core.provider.jwks_source,
        JwksSource::Discovery {}
    ));
}

#[test]
fn stdout_refuses_file_only_audit_settings() {
    refused(
        &document().replace("destination: file", "destination: stdout"),
        "platform.mcp-runtime.audit-invalid",
        "/audit/path",
    );
}

#[test]
fn a_refused_value_is_not_echoed() {
    const CANARY: &str = "canary-refused-value";
    let text = document().replace("burst: 10\n", &format!("burst: {CANARY}\n"));
    refused(
        &text,
        "config.expected-integer",
        "/rateLimits/perPrincipal/burst",
    );
    let error = load(&text).expect_err("a string burst is refused");
    assert!(!error.contains(CANARY), "{error}");
}

#[test]
fn every_integer_is_bounded() {
    for (from, to, path) in [
        ("burst: 10", "burst: 0", "/rateLimits/perPrincipal/burst"),
        (
            "requestsPerMinute: 600",
            "requestsPerMinute: 1000001",
            "/rateLimits/perClient/requestsPerMinute",
        ),
        (
            "      allowedClients: [chat-host]\n",
            "      allowedClients: [chat-host]\n      maximumTokenLifetimeSeconds: 0\n",
            "/resourceServer/issuers/main/maximumTokenLifetimeSeconds",
        ),
        (
            "        scopes: [address-correction:self]\n",
            "        scopes: [address-correction:self]\n        attemptTimeoutMilliseconds: 99\n",
            "/bindings/0/provider/registry/attemptTimeoutMilliseconds",
        ),
        (
            "rateLimits:",
            "limits:\n  maximumRequestBytes: 1048577\nrateLimits:",
            "/limits/maximumRequestBytes",
        ),
    ] {
        let text = document().replacen(from, to, 1);
        assert_ne!(text, document(), "{to}");
        refused(&text, "config.out-of-range", path);
    }
}

#[test]
fn a_restricting_list_is_never_empty() {
    for (from, to, code, path) in [
        (
            "algorithms: [EdDSA, ES256]",
            "algorithms: []",
            "config.invalid-length",
            "/resourceServer/issuers/main/algorithms",
        ),
        (
            "allowedClients: [chat-host]",
            "allowedClients: []",
            "config.invalid-length",
            "/resourceServer/issuers/main/allowedClients",
        ),
        (
            "requiredScopes: [address-correction:self]",
            "requiredScopes: []",
            "config.invalid-length",
            "/resourceServer/requiredScopes",
        ),
        (
            "  scopes: [address-correction:self]",
            "  scopes: []",
            "config.invalid-length",
            "/bindings/0/provider/registry/scopes",
        ),
    ] {
        let text = document().replacen(from, to, 1);
        assert_ne!(text, document(), "{to}");
        refused(&text, code, path);
    }
}

#[test]
fn a_repeated_list_item_is_refused() {
    refused(
        &document().replace("[chat-host]", "[chat-host, chat-host]"),
        "config.duplicate-item",
        "/resourceServer/issuers/main/allowedClients/1",
    );
}

#[test]
fn a_public_listener_is_refused() {
    refused(
        &document().replace("bind: 127.0.0.1:8110", "bind: 203.0.113.9:8110"),
        "platform.mcp-runtime.listener-invalid",
        "/listener",
    );
    refused(
        &document()
            .replace("bind: 127.0.0.1:8110", "bind: 10.0.0.4:8110")
            .replace("operator-controlled-upstream", "loopback-plaintext"),
        "platform.mcp-runtime.listener-invalid",
        "/listener",
    );
}

#[test]
fn jwks_uri_refusal_names_both_migrations() {
    let source = document().replace(
        "uri: https://login.example.test/jwks.json",
        "uri: http://login.example.test/jwks.json",
    );
    let found = diagnostics(&source, true, Posture::Production);
    let diagnostic = found
        .iter()
        .find(|diagnostic| diagnostic.code == "platform.mcp-runtime.jwks-source-invalid")
        .unwrap();
    assert_eq!(diagnostic.message, "resourceServer.issuers.main.jwksSource.uri must be an absolute https URL without credentials; plain http beyond loopback needs allowInsecureHttp: true");
    assert_eq!(diagnostic.suggested_action, "Write an https URL without credentials or a plain http loopback URL. For plain http beyond loopback, set resourceServer.issuers.ISSUER_ID.allowInsecureHttp: true and start with rstack dev, or declare development with REGISTRY_STACK_POSTURE=development or --posture development.");
}

/// Every gated member is recorded when the file loads, at the pointer
/// `development_settings` names, so the runtime's own list and the
/// loader's report cannot drift apart.
#[test]
fn published_review_origin_requires_development_for_any_http_host() {
    for host in ["127.0.0.1", "review.example.test"] {
        let source = document().replace("https://review.example.test", &format!("http://{host}"));
        refused(
            &source,
            "breg.posture.review-http-public-origin",
            "/bindings/0/provider/service/reviewBaseUrl",
        );
        let (_directory, path) = written(&source);
        let loaded = RuntimeConfig::load_with_posture(&path, declared(Posture::Development))
            .expect("development accepts the HTTP review URL");
        assert_eq!(
            loaded.posture.ready_member()["developmentSettings"][0]["pointer"],
            "/bindings/0/provider/service/reviewBaseUrl"
        );
    }
}

#[test]
fn default_posture_refuses_insecure_resource_server_issuer() {
    let insecure = document().replace(
        "      issuer: https://login.example.test",
        "      issuer: http://login.example.test\n      allowInsecureHttp: true",
    );
    let actual = findings_of(&insecure);
    assert!(actual.contains(&(
        "platform.posture.insecure-issuer-http".to_owned(),
        "/resourceServer/issuers/main/allowInsecureHttp".to_owned()
    )));
    assert!(actual.contains(&(
        "platform.posture.mcp-http-published-issuer".to_owned(),
        "/resourceServer/issuers/main/issuer".to_owned()
    )));
}

#[test]
fn posture_reports_all_development_members() {
    let yaml = document()
        .replace("https://gateway.example.test/mcp", "http://10.0.0.4/mcp")
        .replace(
            "      issuer: https://login.example.test",
            "      issuer: http://login.example.test\n      allowInsecureHttp: true",
        )
        .replace(
            "        type: uri\n        uri: https://login.example.test/jwks.json",
            "        type: test-issuer\n        documentRef: secret:file/test-issuer-jwks",
        )
        .replace(
            "reviewBaseUrl: https://review.example.test",
            "reviewBaseUrl: http://review.example.test",
        )
        .replace(
            "audit:\n",
            "audit:\n  hashKeyCustody: development-generated\n",
        );
    let expected = [
        (
            "breg.posture.review-http-public-origin",
            "/bindings/0/provider/service/reviewBaseUrl",
        ),
        (
            "platform.posture.mcp-http-published-issuer",
            "/resourceServer/issuers/main/issuer",
        ),
        (
            "platform.posture.insecure-issuer-http",
            "/resourceServer/issuers/main/allowInsecureHttp",
        ),
        (
            "platform.posture.mcp-http-resource",
            "/resourceServer/resource",
        ),
        (
            "platform.posture.test-issuer",
            "/resourceServer/issuers/main/jwksSource",
        ),
        (
            "platform.posture.generated-audit-key",
            "/audit/hashKeyCustody",
        ),
    ];
    for (posture, severity) in [
        (Posture::Production, registry_platform_yaml::Severity::Error),
        (
            Posture::Development,
            registry_platform_yaml::Severity::Warning,
        ),
    ] {
        let found = diagnostics(&yaml, true, posture);
        assert_eq!(found.len(), expected.len(), "{:?}", found);
        for (code, pointer) in expected {
            assert!(
                found.iter().any(|finding| finding.code == code
                    && finding.path == pointer
                    && finding.severity == severity),
                "{:?}",
                found
            );
        }
    }
}

/// The two endpoints the gateway sends its own credential to, each with the
/// code of its refusal.
const CREDENTIAL_ENDPOINTS: [(&str, &str, &str); 2] = [
    (
        "https://registry.example.test/",
        "platform.mcp-runtime.provider-url-invalid",
        "/bindings/0/provider/registry/baseUrl",
    ),
    (
        "https://login.example.test/token",
        "platform.mcp-runtime.exchange-url-invalid",
        "/bindings/0/provider/exchange/tokenEndpoint",
    ),
];

#[test]
fn default_posture_accepts_loopback_http_and_private_https_credential_endpoints() {
    let source = document();
    for (original, _, pointer) in CREDENTIAL_ENDPOINTS {
        for url in [
            "http://127.0.0.1:8080/",
            "https://10.0.0.4:8443/nested/endpoint",
        ] {
            let config = source.replacen(original, url, 1);
            assert_ne!(config, source, "{pointer} fixture must be replaced");
            load(&config).unwrap_or_else(|_| panic!("{pointer} should accept {url}"));
        }
    }
}

#[test]
fn transport_and_published_urls_follow_their_own_policies() {
    let remote = document().replace("https://registry.example.test/", "http://10.0.0.4/");
    for listener in ["loopback-plaintext", "development-loopback"] {
        refused(
            &remote.replace("operator-controlled-upstream", listener),
            "platform.mcp-runtime.provider-url-invalid",
            "/bindings/0/provider/registry/baseUrl",
        );
    }
    let insecure = document()
        .replace(
            "https://gateway.example.test/mcp",
            "http://gateway.example.test/mcp",
        )
        .replace(
            "      issuer: https://login.example.test",
            "      issuer: http://login.example.test\n      allowInsecureHttp: true",
        );
    let (_directory, path) = written(&insecure);
    let loaded = RuntimeConfig::load_with_posture(&path, declared(Posture::Development))
        .expect("development configuration");
    let main = loaded
        .config
        .resource_server
        .issuers
        .iter()
        .find(|(id, _)| id.as_str() == "main")
        .map(|(_, entry)| entry)
        .expect("main issuer");
    assert!(main.core.provider.allow_insecure_http);
    let ready = loaded.posture.ready_member();
    assert_eq!(ready["posture"], "development");
    for code in [
        "platform.posture.insecure-issuer-http",
        "platform.posture.mcp-http-resource",
    ] {
        assert!(ready["developmentSettings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|setting| setting["code"] == code));
    }
}

#[test]
fn plain_http_follows_the_shared_loopback_definition() {
    let development = document().replace("operator-controlled-upstream", "loopback-plaintext");
    for (original, code, pointer) in CREDENTIAL_ENDPOINTS {
        for host in ["LOCALHOST", "127.0.0.2", "[::1]", "[::ffff:127.0.0.1]"] {
            let config = development.replacen(original, &format!("http://{host}:8080/"), 1);
            load(&config).unwrap_or_else(|_| panic!("{pointer} should accept {host}"));
        }
        for host in [
            "localhost.",
            "app.localhost",
            "10.0.0.4",
            "[::ffff:10.0.0.1]",
            "remote.example.test",
        ] {
            refused(
                &development.replacen(original, &format!("http://{host}:8080/"), 1),
                code,
                pointer,
            );
        }
    }
}

#[test]
fn a_credential_endpoint_carries_no_query_or_fragment() {
    let source = document();
    for (original, code, pointer) in CREDENTIAL_ENDPOINTS {
        for endpoint in [
            original,
            "http://127.0.0.1:8080/nested/endpoint",
            "http://10.0.0.4:8080/nested/endpoint",
        ] {
            for suffix in ["?", "#", "?tenant=a", "#anchor", "?tenant=a#anchor"] {
                let config = source.replacen(original, &format!("{endpoint}{suffix}"), 1);
                refused(&config, code, pointer);
            }
        }
    }
}

#[test]
fn an_issuer_carries_no_query_or_fragment() {
    let text = document().replacen(
        "issuer: https://login.example.test",
        "issuer: https://login.example.test/#a",
        1,
    );
    assert_eq!(
        findings_of(&text),
        ["/resourceServer", "/resourceServer/issuers/main/issuer"].map(|path| (
            "platform.mcp-runtime.resource-server-invalid".to_owned(),
            path.to_owned()
        ))
    );
}

#[test]
fn the_resource_must_name_the_mcp_endpoint() {
    refused(
        &document().replace(
            "https://gateway.example.test/mcp",
            "https://gateway.example.test/other",
        ),
        "platform.mcp-runtime.resource-server-invalid",
        "/resourceServer",
    );
}

#[test]
fn the_gateway_client_is_never_an_inbound_client() {
    refused(
        &document().replace("[chat-host]", "[chat-host, citizen-gateway]"),
        "platform.mcp-runtime.exchange-client-reused",
        "/bindings/0/provider/exchange/clientId",
    );
}

/// Scopes are RFC 6749 scope tokens, checked as every platform client
/// checks them: a byte outside the grammar is refused at load, not at
/// the first exchange.
#[test]
fn a_scope_outside_the_rfc_6749_grammar_is_refused() {
    for (from, to, path) in [
        (
            "requiredScopes: [address-correction:self]",
            "requiredScopes: [address-correction:selfé]",
            "/resourceServer/requiredScopes/0",
        ),
        (
            "requiredScopes: [address-correction:self]",
            r#"requiredScopes: ['address-correction:"self"']"#,
            "/resourceServer/requiredScopes/0",
        ),
        (
            "scopes: [address-correction:self]",
            r"scopes: ['address-correction\self']",
            "/bindings/0/provider/registry/scopes/0",
        ),
    ] {
        let text = document().replacen(from, to, 1);
        assert_ne!(text, document(), "{to}");
        refused(&text, "config.invalid-value", path);
    }
}

/// The registry audience is the RFC 8707 resource of every exchange, so
/// it must be an absolute URI without a fragment or credentials.
#[test]
fn the_registry_audience_is_an_absolute_resource_uri() {
    for audience in [
        "citizen-address-correction",
        "https://registry.example.test/#fragment",
        "https://user@registry.example.test/",
    ] {
        let text = document().replace(
            "audience: urn:breg:citizen-address-correction",
            &format!("audience: '{audience}'"),
        );
        refused(
            &text,
            "config.invalid-value",
            "/bindings/0/provider/registry/audience",
        );
    }
}

/// The review page serves `/proposals/<id>` at the root of its
/// `publicOrigin` and signs in with root-relative return paths, so a
/// base URL with a path would hand the citizen a link the page does not
/// serve.
#[test]
fn the_review_base_url_is_an_origin_without_a_path() {
    let root = document().replace(
        "reviewBaseUrl: https://review.example.test",
        "reviewBaseUrl: https://review.example.test/",
    );
    load(&root).expect("a trailing slash is the root path");
    for base in [
        "https://review.example.test/citizen",
        "https://review.example.test/citizen/",
        "https://review.example.test//",
    ] {
        let text = document().replace(
            "reviewBaseUrl: https://review.example.test",
            &format!("reviewBaseUrl: {base}"),
        );
        refused(
            &text,
            "platform.mcp-runtime.breg-review-origin-invalid",
            "/bindings/0/provider/service/reviewBaseUrl",
        );
    }
}

#[test]
fn the_retired_owner_input_is_unknown() {
    refused(
        &document().replace(
            "          targetInput: address",
            "          targetInput: address\n          ownerInput: owner",
        ),
        "config.unknown-key",
        "/bindings/0/provider/service/application/ownerInput",
    );
}

#[test]
fn the_registry_audience_is_not_the_gateway_resource() {
    refused(
        &document().replace(
            "audience: urn:breg:citizen-address-correction",
            "audience: https://gateway.example.test/mcp",
        ),
        "platform.mcp-runtime.downstream-audience-reused",
        "/bindings/0/provider/registry/audience",
    );
}

#[test]
fn service_text_is_never_blank() {
    refused(
        &document().replace("name: Address correction", "name: '   '"),
        "config.invalid-value",
        "/bindings/0/provider/service/name",
    );
}

/// Without the environment, an expression is checked by position only:
/// its value checks, and the rules that compare it, wait for `serve`.
#[test]
fn a_deferred_expression_skips_its_value_checks() {
    let text = document()
        .replace("bind: 127.0.0.1:8110", "bind: ${MCP_TEST_UNSET_BIND}")
        .replace(
            "clientId: citizen-gateway",
            "clientId: ${MCP_TEST_UNSET_CLIENT}",
        )
        .replace("[chat-host]", "[chat-host, '${MCP_TEST_UNSET_CLIENT}']");
    let found = diagnostics(&text, false, Posture::Production);
    assert!(found.is_empty(), "{:?}", found);
}

/// Two items of a list that must not repeat an item, each written as its
/// own expression, are two items: the check does not read one placeholder
/// into both and then refuse the list as a repeat.
#[test]
fn distinct_deferred_items_of_one_list_are_not_a_repeat() {
    for (from, to) in [
        (
            "algorithms: [EdDSA, ES256]",
            "algorithms: ['${MCP_TEST_UNSET_FIRST}', '${MCP_TEST_UNSET_SECOND}']",
        ),
        (
            "allowedClients: [chat-host]",
            "allowedClients: ['${MCP_TEST_UNSET_FIRST}', '${MCP_TEST_UNSET_SECOND}']",
        ),
        (
            "requiredScopes: [address-correction:self]",
            "requiredScopes: ['${MCP_TEST_UNSET_FIRST}', '${MCP_TEST_UNSET_SECOND}']",
        ),
        (
            "  scopes: [address-correction:self]",
            "  scopes: ['${MCP_TEST_UNSET_FIRST}', '${MCP_TEST_UNSET_SECOND}']",
        ),
    ] {
        let text = document().replacen(from, to, 1);
        assert_ne!(text, document(), "{to}");
        let found = diagnostics(&text, false, Posture::Production);
        assert!(found.is_empty(), "{to}: {:?}", found);
    }
}

/// A member the check cannot fill stops the read, and the check says so:
/// it never answers with nothing about a document it did not decode.
#[test]
fn a_deferred_expression_that_stops_the_read_is_reported() {
    let text = document().replace("type: uri", "type: ${MCP_TEST_UNSET_KIND}");
    assert_ne!(text, document());
    let found = diagnostics(&text, false, Posture::Production);
    let found: Vec<_> = found
        .iter()
        .map(|diagnostic| {
            (
                diagnostic.code.as_str(),
                diagnostic.path.as_str(),
                diagnostic.severity,
            )
        })
        .collect();
    assert_eq!(
        found,
        [(
            registry_platform_config::INCOMPLETE_CODE,
            "/resourceServer/issuers/main/jwksSource/type",
            registry_platform_yaml::Severity::Warning
        )]
    );
}
