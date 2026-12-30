// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "runtime")]

use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicUsize, Ordering},
    sync::{Mutex, OnceLock},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

const PRODUCTION_POSTURE: registry_platform_config::DeclaredPosture =
    registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Production,
        source: registry_platform_config::PostureSource::Default,
    };

const DEVELOPMENT_POSTURE: registry_platform_config::DeclaredPosture =
    registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Development,
        source: registry_platform_config::PostureSource::Flag,
    };

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine as _;
use registry_breg::compiler::{compile_project, CompileProfile};
use registry_breg::contract::parse_project_json;
use registry_breg::event_destination::EventDestinationActivationError;
use registry_breg::runtime_config::{
    check_runtime_config, load_runtime_config, load_runtime_config_with_env,
    load_runtime_config_without_package_root, parse_runtime_config, parse_runtime_config_with_env,
    RuntimeConfigError, RUNTIME_CONFIG_API_VERSION, RUNTIME_CONFIG_KIND,
};
use registry_platform_config::package::{write_sum_file, PackageLimits};
use registry_platform_config::MetricsBindError;
use registry_platform_crypto::PrivateJwk;
use registry_platform_httputil::destination::{
    DestinationDnsFamily, DestinationSendError, SignedEventHeaders,
};
use registry_platform_oidc::StaticJwksError;
use serde_json::{json, Value};

const DATABASE_URL_CANARY: &str =
    "postgresql://registry_runtime:database-url-canary@db.example/registry";
const MIGRATION_DATABASE_URL_CANARY: &str =
    "postgresql://registry_migration:migration-database-url-canary@db.example/registry";
const AUDIT_KEY_CANARY: &str = "audit-key-canary-012345678901234567890123456789";
const EXPANDED_CANARY: &str = "runtime-expanded-canary";
const STATIC_JWKS_ENV: &str = "BREG_RUNTIME_CONFIG_STATIC_JWKS";

/// A refusal with the shared reader's diagnostics set aside, so a table can
/// name a reader refusal beside the refusals this runtime decides itself.
/// The diagnostics are pinned by the tests that read them.
#[derive(Debug, PartialEq, Eq)]
enum Refusal {
    Reader,
    Runtime(RuntimeConfigError),
}

/// Any refusal the shared reader decided.
const READER: Refusal = Refusal::Reader;

impl PartialEq<RuntimeConfigError> for Refusal {
    fn eq(&self, other: &RuntimeConfigError) -> bool {
        matches!(self, Self::Runtime(error) if error == other)
    }
}

/// `error` with a reader refusal's diagnostics set aside, for comparison
/// with [`READER`].
fn refusal(error: RuntimeConfigError) -> Refusal {
    match error {
        RuntimeConfigError::Reader(_) => Refusal::Reader,
        other => Refusal::Runtime(other),
    }
}

/// The deciding diagnostic's code: the reader's, or the one rule the runtime
/// decides itself.
fn code_of(error: &RuntimeConfigError) -> String {
    deciding(error).0
}

/// The deciding diagnostic's pointer.
fn path_of(error: &RuntimeConfigError) -> String {
    deciding(error).1
}

fn deciding(error: &RuntimeConfigError) -> (String, String) {
    if let RuntimeConfigError::Reader(refusal) = error {
        let deciding = refusal.deciding_diagnostic();
        return (deciding.code.clone(), deciding.path.clone());
    }
    let [diagnostic] = <[_; 1]>::try_from(error.diagnostics(None))
        .expect("a rule the runtime decides reports one diagnostic");
    (diagnostic.code, diagnostic.path)
}

/// The deciding diagnostic's code and pointer of a refusal the shared reader
/// decided.
fn reader_refusal(error: &RuntimeConfigError) -> (&str, &str) {
    let RuntimeConfigError::Reader(refusal) = error else {
        panic!("the shared reader decides this refusal: {error:?}");
    };
    let deciding = refusal.deciding_diagnostic();
    (&deciding.code, &deciding.path)
}

#[test]
fn public_origin_accepts_only_explicit_web_origins_and_redacts_debug() {
    use registry_breg::runtime_config::PublicOrigin;
    for (input, expected) in [
        ("https://registry.example/", "https://registry.example"),
        (
            "https://registry.example:8443",
            "https://registry.example:8443",
        ),
        (
            "https://registry.example/registry-a/",
            "https://registry.example/registry-a",
        ),
        ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
        ("http://[::1]:8080/", "http://[::1]:8080"),
        ("http://localhost:8080", "http://localhost:8080"),
        ("http://LOCALHOST:8080", "http://LOCALHOST:8080"),
        ("http://127.0.0.2:8080", "http://127.0.0.2:8080"),
        (
            "http://[::ffff:127.0.0.1]:8080",
            "http://[::ffff:127.0.0.1]:8080",
        ),
    ] {
        let origin = PublicOrigin::parse(input).expect("explicit HTTPS or loopback origin");
        assert_eq!(origin.as_str(), expected);
        assert!(!format!("{origin:?}").contains(input));
    }
    for input in [
        "",
        "/relative",
        "//registry.example",
        "ftp://registry.example",
        "http://registry.example",
        "http://127.0.0.1.attacker.example",
        "http://localhost.:8080",
        "http://app.localhost:8080",
        "http://[::ffff:10.0.0.1]:8080",
        "https://user:secret@registry.example",
        "https://registry.example/a//b",
        "https://registry.example/a/../b",
        "https://registry.example/a%2fb",
        "https://registry.example?token=secret",
        "https://registry.example#fragment",
        "https://registry.example:0",
        "https://registry.example:invalid",
        "https://registry.example:",
        "https://registry.example:65536",
        " https://registry.example",
        "https://registry.example\n",
    ] {
        assert!(
            PublicOrigin::parse(input).is_err(),
            "origin accepted {input:?}"
        );
    }
}

fn valid_runtime(secret_root: &Path, package_root: &Path) -> String {
    let audit_path = secret_root
        .with_file_name("audit")
        .join("audit.jsonl")
        .display()
        .to_string();
    format!(
        r#"
apiVersion: {api_version}
kind: {kind}
listener:
  bind: 127.0.0.1:8080
  tlsTermination: loopback-plaintext
identity:
  environment: production
  instanceId: registry-primary
  databaseId: registry-db
secretProviders:
  environment: {{}}
  file:
    root: {secret_root}
database:
  runtimeUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL
  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL
  pool:
    maximumConnections: 4
    waitTimeoutMilliseconds: 1000
    createTimeoutMilliseconds: 1000
    recycleTimeoutMilliseconds: 1000
  roles:
    migration: registry_migration
    runtime: registry_runtime
package:
  root: {package_root}
authentication:
  oidc:
    issuers:
      primary:
        issuer: https://issuer.example
        audience: urn:breg:test
        allowedAlgorithm: EdDSA
        accessTokenType: JWT
        scopeClaim: scope
        scopeSeparator: " "
        allowedClients: [registry-client]
        revokedKeyIds: [denied-kid]
        maximumTokenLifetimeSeconds: 300
        leewayMilliseconds: 60000
        jwksCache:
          cacheTtlSeconds: 600
          negativeCacheTtlSeconds: 60
          refreshCooldownSeconds: 30
          maximumDocumentBytes: 65536
          attemptTimeoutMilliseconds: 5000
          outageToleranceSeconds: 900
  authorityClaims:
    principal: registry_principal
    purpose: registry_purpose
audit:
  hashKeyRef: secret:file/audit-key
  path: {audit_path}
  retentionDays: 90
cursor:
  secretRef: secret:file/cursor-key
  maximumAgeSeconds: 300
destinations:
  hooks: {{}}
operationalTimeouts:
  httpRequestMilliseconds: 10000
  shutdownGraceMilliseconds: 30000
  recordLockMilliseconds: 5000
  migrationLockMilliseconds: 30000
  migrationStatementMilliseconds: 60000
"#,
        api_version = RUNTIME_CONFIG_API_VERSION,
        kind = RUNTIME_CONFIG_KIND,
        secret_root = secret_root.display(),
        package_root = package_root.display(),
    )
}

#[test]
fn runtime_log_level_defaults_to_info_and_accepts_the_closed_vocabulary() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);

    let defaulted = parse_runtime_config_with_env(&base, env_lookup, PRODUCTION_POSTURE)
        .expect("the default log level loads");
    assert_eq!(defaulted.log_level().as_str(), "info");

    for accepted in ["error", "warn", "info"] {
        let configured = base.replacen(
            &format!("kind: {RUNTIME_CONFIG_KIND}\n"),
            &format!("kind: {RUNTIME_CONFIG_KIND}\nlogLevel: {accepted}\n"),
            1,
        );
        let loaded = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .unwrap_or_else(|error| panic!("{accepted:?} loads: {error}"));
        assert_eq!(loaded.log_level().as_str(), accepted);
    }
}

#[test]
fn access_token_algorithm_accepts_exactly_the_asymmetric_roster() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let expected = [
        ("EdDSA", jsonwebtoken::Algorithm::EdDSA),
        ("ES256", jsonwebtoken::Algorithm::ES256),
        ("ES384", jsonwebtoken::Algorithm::ES384),
        ("RS256", jsonwebtoken::Algorithm::RS256),
        ("RS384", jsonwebtoken::Algorithm::RS384),
    ];

    for (spelling, algorithm) in expected {
        let configured = base.replacen(
            "allowedAlgorithm: EdDSA",
            &format!("allowedAlgorithm: {spelling}"),
            1,
        );
        let loaded = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .unwrap_or_else(|error| panic!("{spelling} loads: {error}"));
        assert_eq!(
            primary(&loaded).token_verifier_config().allowed_algorithms,
            vec![algorithm],
            "{spelling}"
        );
    }

    for refused in [
        "HS256", "HS384", "HS512", "PS256", "PS384", "PS512", "RS512", "ES512", "es256", "eddsa",
        "none",
    ] {
        let configured = base.replacen(
            "allowedAlgorithm: EdDSA",
            &format!("allowedAlgorithm: {refused}"),
            1,
        );
        let error = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .expect_err("an algorithm outside the roster is refused");
        assert_eq!(
            reader_refusal(&error),
            (
                "config.unknown-variant",
                "/authentication/oidc/issuers/primary/allowedAlgorithm"
            ),
            "{refused}"
        );
    }
}

/// The one issuer entry `valid_runtime` declares.
fn primary(
    config: &registry_breg::runtime_config::RuntimeConfig,
) -> &registry_breg::runtime_config::OidcVerifierConfig {
    config
        .authentication()
        .oidc()
        .issuer("primary")
        .expect("the primary issuer entry loads")
}

/// The key source of the one issuer entry `valid_runtime` declares.
async fn primary_key_source(
    config: &registry_breg::runtime_config::RuntimeConfig,
) -> Result<std::sync::Arc<registry_platform_oidc::JwksFetcher>, RuntimeConfigError> {
    let issuers = config.authenticator_issuers().await?;
    let [issuer] = issuers.as_slice() else {
        panic!("valid_runtime declares one issuer entry");
    };
    Ok(std::sync::Arc::clone(issuer.key_source()))
}

/// A second issuer entry with rules of its own, written before
/// `authorityClaims`.
const PARTNER_ENTRY: &str = "      partners:
        issuer: https://login.partner.example/v2.0
        audience: api://registry
        allowedAlgorithm: ES256
        scopeClaim: scp
        scopeSeparator: \",\"
        allowedClients: [partner-batch]
        maximumTokenLifetimeSeconds: 600
        leewayMilliseconds: 0
";

/// The refusal of a member of `primary`, the issuer entry of `valid_runtime`,
/// that holds an invalid OIDC binding: located at the entry.
fn invalid_oidc_in_primary() -> RuntimeConfigError {
    RuntimeConfigError::IssuerEntry {
        pointer: "/authentication/oidc/issuers/primary".to_owned(),
        refusal: Box::new(RuntimeConfigError::InvalidOidc),
    }
}

fn with_partner_entry(base: &str, entry: &str) -> String {
    let runtime = base.replacen(
        "  authorityClaims:\n",
        &format!("{entry}  authorityClaims:\n"),
        1,
    );
    assert_ne!(runtime, base, "the partner entry is written");
    runtime
}

#[test]
fn an_issuer_entry_without_access_token_type_or_scope_claim_loads_as_at_jwt_and_scope() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("        accessTokenType: JWT\n", "")
        .replace("        scopeClaim: scope\n", "");
    assert!(!raw.contains("accessTokenType") && !raw.contains("scopeClaim"));
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("an entry without accessTokenType or scopeClaim loads");
    let verifier = primary(&config).token_verifier_config();
    assert_eq!(
        verifier.allowed_typ,
        registry_platform_oidc::access_token_typ_set("at+jwt")
    );
    assert_eq!(verifier.scope_claim, "scope");
    // The defaults are not explicit production settings.
    assert!(
        config.posture_report().explicit_settings().is_empty(),
        "{:?}",
        config.posture_report().explicit_settings()
    );
}

fn mandate_project() -> String {
    include_str!("../../../products/breg/examples/guardian-for-child/registry.yaml").replace(
        "accessProfiles:",
        r#"accessProfiles:
  document-store-mandates:
    actorKind: service
    principalClaim: sub
    requesterClients: [documents-mandate-check]
    requiredScopes: [registry:mandates:check]
    permissions:
      mandateChecks: [guardianship]"#,
    )
}

fn mandate_runtime(fixture: &RuntimeFixture) -> String {
    valid_runtime(&fixture.secret_root, &fixture.path("mandate-package"))
        .replace("principal: registry_principal", "principal: sub")
        .replace("    purpose: registry_purpose\n", "")
        .replace(
            "allowedClients: [registry-client]",
            "allowedClients: [documents-mandate-check]\n        accessProfiles: [document-store-mandates]",
        )
}

fn with_call_context(runtime: &str) -> String {
    runtime.replace(
        "authentication:",
        r#"authentication:
  callContext:
    trustDomain: https://session.example.test
    jwksSource:
      type: static
      documentRef: secret:file/session-context-jwks"#,
    )
}

#[test]
fn check_refuses_mandate_checks_without_a_call_context_key() {
    use registry_breg::package::{
        prepare_package, PackageBuildRequest, PackageMigrationPlanInput, PackageSourceFile,
    };
    use registry_breg::startup::{StartupError, StartupInputs};

    let fixture = RuntimeFixture::new();
    let path = fixture.path("runtime.yaml");
    let package = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "guardian-for-child-0.1.0".to_owned(),
        schema_fingerprint: format!("sha256:{}", "01".repeat(32)),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: mandate_project().into_bytes(),
        },
        modules: vec![],
        fixture_journeys: PackageSourceFile {
            path: "tests/journeys.yaml".to_owned(),
            bytes: include_bytes!(
                "../../../products/breg/examples/guardian-for-child/tests/journeys.yaml"
            )
            .to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap();
    package
        .publish_to_directory(&fixture.path("mandate-package"))
        .unwrap();
    let runtime = mandate_runtime(&fixture);
    let configured = with_call_context(&runtime);
    let two = with_partner_entry(
        &configured,
        &format!("{PARTNER_ENTRY}        accessProfiles: [registrar]\n"),
    );
    for (text, code, pointer, message) in [
        (
            &runtime,
            "breg.runtime.mandate-checks-without-call-context",
            "/authentication/callContext",
            "authentication.callContext is required when an access profile grants mandateChecks",
        ),
        (
            &two,
            "platform.oidc.audiences-differ",
            "/authentication/oidc/issuers/primary/audience",
            "mandateChecks",
        ),
    ] {
        fs::write(&path, text).unwrap();
        let check =
            check_runtime_config(&path, false, Some(package.registry()), PRODUCTION_POSTURE);
        let error = match StartupInputs::load(&path, PRODUCTION_POSTURE) {
            Err(StartupError::RuntimeConfig(error)) => error,
            Err(error) => panic!("unexpected startup refusal: {error}"),
            Ok(_) => panic!("startup must refuse {code}"),
        };
        for diagnostics in [error.diagnostics(Some(&path)), check.diagnostics] {
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("expected only {code}: {diagnostics:?}");
            };
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, pointer);
            assert_eq!(diagnostic.severity, registry_platform_yaml::Severity::Error);
            assert!(diagnostic.message.contains(message));
        }
    }
    for accepted in [configured, two.replace("api://registry", "urn:breg:test")] {
        fs::write(&path, accepted).unwrap();
        let check =
            check_runtime_config(&path, false, Some(package.registry()), PRODUCTION_POSTURE);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
        StartupInputs::load(&path, PRODUCTION_POSTURE)
            .expect("a single audience and a context binding");
    }
}

#[test]
fn call_context_loads_the_mounted_session_key_set_only_at_startup() {
    use registry_platform_oidc::call_context::CallContextSigner;
    use registry_platform_testing::access_token_test_key;

    let fixture = RuntimeFixture::new();
    let runtime = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let config = parse_runtime_config(&runtime, PRODUCTION_POSTURE).unwrap();
    assert!(config.call_context_verifier().unwrap().is_none());
    let runtime = with_call_context(&runtime);
    let config = parse_runtime_config(&runtime, PRODUCTION_POSTURE).unwrap();
    for invalid in [None, Some(b"invalid-key-set".as_slice())] {
        if let Some(bytes) = invalid {
            fixture.write_secret("session-context-jwks", bytes);
        }
        let error = config.call_context_verifier().unwrap_err();
        assert_eq!(
            path_of(&error),
            "/authentication/callContext/jwksSource/documentRef"
        );
        assert!(!error.render_human(None).contains("invalid-key-set"));
    }

    let signer = CallContextSigner::from_private_jwk(
        "https://session.example.test",
        access_token_test_key(jsonwebtoken::Algorithm::ES256),
    )
    .unwrap();
    fixture.write_secret(
        "session-context-jwks",
        static_jwks_document(&[json!(signer.public_jwk())]).as_bytes(),
    );
    let verifier = config.call_context_verifier().unwrap().unwrap();
    assert_eq!(verifier.trust_domain(), signer.trust_domain());
    assert_eq!(verifier.key_set().len(), 1);
}

#[test]
fn call_context_without_mandate_grants_allows_distinct_audiences_and_a_deferred_origin() {
    let fixture = RuntimeFixture::new();
    let path = fixture.path("runtime.yaml");
    let runtime = with_call_context(&with_partner_entry(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        PARTNER_ENTRY,
    ));
    parse_runtime_config(&runtime, PRODUCTION_POSTURE).unwrap();
    fs::write(
        &path,
        runtime.replace("https://session.example.test", "${SESSION_ORIGIN}"),
    )
    .unwrap();
    let check = check_runtime_config(&path, false, None, PRODUCTION_POSTURE);
    assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
}

#[test]
fn an_issuer_can_list_a_mandate_checks_profile_without_record_access() {
    let project =
        registry_breg::contract::parse_project_yaml(mandate_project().as_bytes()).unwrap();
    let registry = compile_project(&project, &[], CompileProfile::Authoring).unwrap();
    let fixture = RuntimeFixture::new();
    let path = fixture.path("runtime.yaml");
    let runtime = with_call_context(&mandate_runtime(&fixture));
    let check = |text: &str| {
        fs::write(&path, text).unwrap();
        check_runtime_config(&path, true, Some(&registry), PRODUCTION_POSTURE).diagnostics
    };
    let accepted = check(&runtime);
    assert!(accepted.is_empty(), "{accepted:?}");

    let unknown = check(&runtime.replace("document-store-mandates", "unknown"));
    assert_eq!(unknown.len(), 1, "{unknown:?}");
    assert_eq!(unknown[0].code, "breg.runtime.unknown-access-profile");
    assert_eq!(
        unknown[0].path,
        "/authentication/oidc/issuers/primary/accessProfiles/0"
    );
    let unlisted = check(&runtime.replace("documents-mandate-check", "other-client"));
    assert_eq!(unlisted.len(), 1, "{unlisted:?}");
    assert_eq!(unlisted[0].code, "breg.runtime.clients-unlisted");
}

#[test]
fn each_issuer_entry_keeps_its_own_verification_rules() {
    let fixture = RuntimeFixture::new();
    let raw = with_partner_entry(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        PARTNER_ENTRY,
    );
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("two issuer entries load");
    let oidc = config.authentication().oidc();
    assert_eq!(
        oidc.issuers().map(|entry| entry.id()).collect::<Vec<_>>(),
        ["partners", "primary"],
        "entries are read in issuer id order"
    );

    let partners = oidc.issuer("partners").expect("the partner entry loads");
    assert_eq!(partners.issuer(), "https://login.partner.example/v2.0");
    let verifier = partners.token_verifier_config();
    assert_eq!(verifier.issuer, "https://login.partner.example/v2.0");
    assert_eq!(verifier.audiences, vec!["api://registry"]);
    assert_eq!(
        verifier.allowed_algorithms,
        vec![jsonwebtoken::Algorithm::ES256]
    );
    assert_eq!(
        verifier.allowed_typ,
        registry_platform_oidc::access_token_typ_set("at+jwt")
    );
    assert_eq!(verifier.scope_claim, "scp");
    assert_eq!(verifier.scope_separator, ',');
    assert_eq!(verifier.allowed_clients, vec!["partner-batch"]);
    assert!(verifier.denied_kids.is_empty());
    assert_eq!(verifier.max_token_lifetime, Some(Duration::from_secs(600)));
    assert_eq!(verifier.leeway, Duration::ZERO);

    let verifier = primary(&config).token_verifier_config();
    assert_eq!(verifier.issuer, "https://issuer.example");
    assert_eq!(verifier.audiences, vec!["urn:breg:test"]);
    assert_eq!(
        verifier.allowed_algorithms,
        vec![jsonwebtoken::Algorithm::EdDSA]
    );
    assert_eq!(verifier.allowed_typ, vec!["JWT"]);
    assert_eq!(verifier.scope_claim, "scope");
    assert_eq!(verifier.scope_separator, ' ');
    assert_eq!(verifier.allowed_clients, vec!["registry-client"]);
    assert!(verifier.denied_kids.contains("denied-kid"));
    assert_eq!(verifier.max_token_lifetime, Some(Duration::from_secs(300)));
    assert_eq!(verifier.leeway, Duration::from_secs(60));
}

#[test]
fn two_issuers_with_the_same_iss_refuse_at_startup() {
    let fixture = RuntimeFixture::new();
    let raw = with_partner_entry(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        &PARTNER_ENTRY.replace(
            "https://login.partner.example/v2.0",
            "https://issuer.example",
        ),
    );
    let path = Path::new("runtime.yaml");
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("two entries naming one issuer refuse at startup");
    let diagnostics = error.diagnostics(None);
    assert_eq!(
        diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
            .collect::<Vec<_>>(),
        [(
            "platform.oidc.duplicate-issuer",
            "/authentication/oidc/issuers/primary/issuer"
        )],
        "the second entry in issuer id order is the one refused"
    );
    let rendered = error.render_human(Some(path));
    assert!(rendered.contains("partners"), "{rendered}");
    assert!(!rendered.contains("issuer.example"), "{rendered}");
}

/// The runtime of `valid_runtime` with the `partners` entry, where `primary`
/// takes its issuer from `primary_issuer` and the partner entry is edited by
/// `partner`.
fn two_entry_runtime(
    fixture: &RuntimeFixture,
    primary_issuer: &str,
    partner: impl Fn(&str) -> String,
) -> String {
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "        issuer: https://issuer.example\n",
        &format!("        issuer: {primary_issuer}\n"),
    );
    with_partner_entry(&base, &partner(PARTNER_ENTRY))
}

#[test]
fn an_offline_check_says_it_stopped_where_two_entries_hold_issuer_expressions() {
    let fixture = RuntimeFixture::new();
    let raw = two_entry_runtime(&fixture, "${BREG_CHECK_TEST_ISSUER_A}", |entry| {
        entry.replace(
            "https://login.partner.example/v2.0",
            "${BREG_CHECK_TEST_ISSUER_B}",
        )
    });
    let path = fixture.path("runtime-two-issuer-expressions.yaml");
    fs::write(&path, &raw).expect("runtime fixture writes");
    let diagnostics = check_runtime_config(&path, false, None, PRODUCTION_POSTURE).diagnostics;
    assert!(
        diagnostics.iter().any(|diagnostic| diagnostic.code
            == registry_platform_config::INCOMPLETE_CODE
            && diagnostic.path == "/authentication/oidc/issuers"
            && diagnostic.severity == registry_platform_yaml::Severity::Warning),
        "the check says the rules after the issuer set were not checked: {diagnostics:?}"
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity != registry_platform_yaml::Severity::Error),
        "two stand-ins are not a repeated issuer: {diagnostics:?}"
    );
}

#[test]
fn an_invalid_member_of_one_issuer_entry_is_refused_at_that_entry() {
    let fixture = RuntimeFixture::new();
    let raw = two_entry_runtime(&fixture, "${BREG_CHECK_TEST_STAFF_ISSUER}", |entry| {
        entry.replace(
            "        allowedClients: [partner-batch]\n",
            "        allowedClients: [partner-batch]\n        revokedKeyIds: [k1, k1]\n",
        )
    });
    let partners = "/authentication/oidc/issuers/partners";
    // Offline, the expression in `primary` does not defer the refusal in
    // `partners`.
    let path = fixture.path("runtime-partner-refusal.yaml");
    fs::write(&path, &raw).expect("runtime fixture writes");
    let diagnostics = check_runtime_config(&path, false, None, PRODUCTION_POSTURE).diagnostics;
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.runtime.invalid-oidc"
                && diagnostic.path == partners
                && diagnostic.severity == registry_platform_yaml::Severity::Error),
        "{diagnostics:?}"
    );
    // With the environment, the refusal names the entry.
    let error = parse_runtime_config_with_env(
        &raw,
        |name| match name {
            "BREG_CHECK_TEST_STAFF_ISSUER" => Some("https://issuer.example".to_owned()),
            other => env_lookup(other),
        },
        PRODUCTION_POSTURE,
    )
    .expect_err("a repeated revoked key id is refused");
    assert_eq!(
        error,
        RuntimeConfigError::IssuerEntry {
            pointer: partners.to_owned(),
            refusal: Box::new(RuntimeConfigError::InvalidOidc),
        }
    );
    assert_eq!(code_of(&error), "breg.runtime.invalid-oidc");
    assert_eq!(path_of(&error), partners);
}

/// With more than one issuer entry, BReg records the writes it starts
/// itself (record timers, the review authority, hook-declared proposals, the
/// embedded client) under the issuer of the entry whose id sorts first:
/// those writes carry no caller issuer, so the idempotency policy's issuer
/// names them. Renaming the entries so another id sorts first moves them to
/// that entry's issuer.
#[test]
fn the_registry_records_its_own_writes_under_the_entry_whose_id_sorts_first() {
    let fixture = RuntimeFixture::new();
    let policy_issuer = |partner: &str| {
        let runtime = with_partner_entry(
            &valid_runtime(&fixture.secret_root, &fixture.package_root),
            partner,
        );
        parse_runtime_config_with_env(&runtime, env_lookup, PRODUCTION_POSTURE)
            .expect("two issuer entries load")
            .idempotency_policy()
            .expect("the idempotency policy builds")
            .caller_issuer()
            .to_owned()
    };
    assert_eq!(
        policy_issuer(PARTNER_ENTRY),
        "https://login.partner.example/v2.0",
        "`partners` sorts before `primary`"
    );
    assert_eq!(
        policy_issuer(&PARTNER_ENTRY.replace("      partners:", "      secondary:")),
        "https://issuer.example",
        "`primary` sorts before `secondary`"
    );
}

/// Task-grant status reads every token with one audience, so where it is
/// configured, issuer entries that name different audiences are refused, at
/// load and in an offline check. Without it, each entry keeps its own.
#[test]
fn task_grant_status_needs_one_audience_across_issuer_entries() {
    let fixture = RuntimeFixture::new();
    let status = json!({
        "sourceIssuer":"urn:casework:source",
        "baseUrl":"https://unreachable-status.invalid",
        "tokenEndpoint":"https://identity.example/token",
        "clientAssertionAudience":"urn:identity:test",
        "clientId":"breg-task-status",
        "privateKeyRef":"secret:file/missing-task-status-key",
        "statusResource":"urn:casework:test"
    });
    let two = with_partner_entry(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        PARTNER_ENTRY,
    );
    parse_runtime_config_with_env(&two, env_lookup, PRODUCTION_POSTURE)
        .expect("without task-grant status each entry keeps its audience");
    let with_status = |runtime: &str| format!("{runtime}\ntaskGrantStatus: {}\n", json!([status]));
    // `partners` is first in issuer id order, so `primary` is the entry
    // whose audience differs.
    let differs = "/authentication/oidc/issuers/primary/audience";
    let error = parse_runtime_config_with_env(&with_status(&two), env_lookup, PRODUCTION_POSTURE)
        .expect_err("task-grant status needs one audience");
    assert_eq!(code_of(&error), "platform.oidc.audiences-differ");
    assert_eq!(path_of(&error), differs);

    let path = fixture.path("runtime-task-status-audiences.yaml");
    fs::write(&path, with_status(&two)).expect("runtime fixture writes");
    let diagnostics = check_runtime_config(&path, false, None, PRODUCTION_POSTURE).diagnostics;
    assert!(
        diagnostics.iter().any(
            |diagnostic| diagnostic.code == "platform.oidc.audiences-differ"
                && diagnostic.path == differs
                && diagnostic.severity == registry_platform_yaml::Severity::Error
        ),
        "{diagnostics:?}"
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != registry_platform_config::INCOMPLETE_CODE),
        "the refusal is reported, not deferred: {diagnostics:?}"
    );

    let one_audience = with_partner_entry(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        &PARTNER_ENTRY.replace("audience: api://registry", "audience: urn:breg:test"),
    );
    parse_runtime_config_with_env(&with_status(&one_audience), env_lookup, PRODUCTION_POSTURE)
        .expect("entries that name one audience load with task-grant status");
}

/// `valid_runtime` written in the shape that held one issuer's members
/// directly under `authentication.oidc`, with the members the base leaves
/// out added.
fn single_issuer_shape(base: &str) -> String {
    let flattened = base
        .replacen("    issuers:\n      primary:\n", "", 1)
        .replace("\n        ", "\n    ")
        .replacen(
            "    jwksCache:\n",
            "    allowInsecureHttp: false\n    jwksSource:\n      type: discovery\n    assertionIssuers:\n      registry-client: [https://issuer-a.example]\n    jwksCache:\n",
            1,
        );
    assert!(flattened.contains("\n  oidc:\n    issuer: https://issuer.example\n"));
    flattened
}

#[test]
fn each_member_that_moved_into_the_issuer_entry_is_refused_naming_its_place() {
    let fixture = RuntimeFixture::new();
    let raw = single_issuer_shape(&valid_runtime(&fixture.secret_root, &fixture.package_root));
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the single-issuer shape is refused");
    let diagnostics = error.diagnostics(None);
    for key in [
        "issuer",
        "audience",
        "jwksSource",
        "allowInsecureHttp",
        "allowedAlgorithm",
        "accessTokenType",
        "scopeClaim",
        "scopeSeparator",
        "allowedClients",
        "revokedKeyIds",
        "assertionIssuers",
        "maximumTokenLifetimeSeconds",
        "leewayMilliseconds",
        "jwksCache",
    ] {
        let pointer = format!("/authentication/oidc/{key}");
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.path == pointer)
            .unwrap_or_else(|| panic!("{key} is refused: {diagnostics:?}"));
        assert_eq!(diagnostic.code, "config.removed-key", "{key}");
        assert!(
            diagnostic
                .suggested_action
                .contains(&format!("authentication.oidc.issuers.ISSUER_ID.{key}")),
            "{key}: {}",
            diagnostic.suggested_action
        );
    }
}

#[test]
fn a_jwt_entry_is_listed_as_an_explicit_setting_and_ready_does_not_show_it() {
    let fixture = RuntimeFixture::new();
    let config = parse_runtime_config_with_env(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("an entry stating accessTokenType: JWT loads in production");
    let explicit = config.posture_report().explicit_settings();
    assert_eq!(
        explicit
            .iter()
            .map(|found| (found.setting.code, found.pointer.as_deref()))
            .collect::<Vec<_>>(),
        [(
            "platform.posture.jwt-access-token",
            Some("/authentication/oidc/issuers/primary/accessTokenType")
        )]
    );
    let ready = serde_json::Value::Object(config.posture_report().ready_member()).to_string();
    assert!(!ready.contains("jwt-access-token"), "{ready}");
    assert!(!ready.contains("accessTokenType"), "{ready}");
}

#[test]
fn each_issuer_entry_setting_production_must_state_is_listed_at_its_member() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let primary = "/authentication/oidc/issuers/primary";
    for (edit, code, member) in [
        (
            ("        scopeClaim: scope\n", "        scopeClaim: scp\n"),
            "platform.posture.scope-claim",
            "scopeClaim",
        ),
        (
            (
                "        allowedClients: [registry-client]\n",
                "        allowedClients: unrestricted\n",
            ),
            "platform.posture.unrestricted-clients",
            "allowedClients",
        ),
        (
            (
                "        allowedClients: [registry-client]\n",
                "        allowedClients: [registry-client]\n        actorKind: service\n",
            ),
            "platform.posture.issuer-actor-kind",
            "actorKind",
        ),
        (
            (
                "        allowedClients: [registry-client]\n",
                "        allowedClients: [registry-client]\n        clientActorKinds:\n          registry-client: service\n",
            ),
            "platform.posture.client-actor-kinds",
            "clientActorKinds",
        ),
    ] {
        let (before, after) = edit;
        let raw = base.replace(before, after);
        assert_ne!(raw, base, "{code}: the edit applies");
        let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .unwrap_or_else(|error| panic!("{code}: {error:?}"));
        let explicit = config
            .posture_report()
            .explicit_settings()
            .iter()
            .map(|found| (found.setting.code, found.pointer.clone()))
            .collect::<std::collections::BTreeSet<_>>();
        assert_eq!(
            explicit,
            std::collections::BTreeSet::from([
                (
                    "platform.posture.jwt-access-token",
                    Some(format!("{primary}/accessTokenType"))
                ),
                (code, Some(format!("{primary}/{member}"))),
            ]),
            "{code}"
        );
    }
}

#[test]
fn production_refuses_a_test_issuer_key_source_in_an_issuer_entry() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "        jwksCache:\n",
        "        jwksSource:\n          type: test-issuer\n          documentRef: secret:file/oidc-jwks\n        jwksCache:\n",
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("production refuses a test issuer");
    assert_eq!(code_of(&error), "platform.posture.test-issuer");
    assert!(
        path_of(&error).starts_with("/authentication/oidc/issuers/primary/jwksSource"),
        "{}",
        path_of(&error)
    );
}

#[test]
fn runtime_log_level_refuses_values_outside_the_closed_vocabulary() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);

    for refused in ["debug", "trace", "off", "Info", ""] {
        let yaml_value = if refused.is_empty() { "''" } else { refused };
        let configured = base.replacen(
            &format!("kind: {RUNTIME_CONFIG_KIND}\n"),
            &format!("kind: {RUNTIME_CONFIG_KIND}\nlogLevel: {yaml_value}\n"),
            1,
        );
        let error = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .expect_err("an unknown log level is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.unknown-variant", "/logLevel")
        );
    }
}

fn runtime_with_event_destinations(fixture: &RuntimeFixture, bindings: &str) -> String {
    valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "destinations:\n  hooks: {}\n",
        &format!("destinations:\n  hooks:\n{bindings}"),
    )
}

#[test]
fn runtime_reads_the_explicit_http_issuer_opt_in() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "        issuer: https://issuer.example",
        "        issuer: http://issuer.example\n        allowInsecureHttp: true",
    );
    let error = parse_runtime_config_with_env(&raw, |_| None, PRODUCTION_POSTURE)
        .expect_err("production refuses the HTTP issuer opt-in");
    assert_eq!(code_of(&error), "platform.posture.insecure-issuer-http");
    let config = parse_runtime_config_with_env(
        &raw,
        |_| None,
        registry_platform_config::DeclaredPosture {
            posture: registry_platform_config::Posture::Development,
            source: registry_platform_config::PostureSource::Flag,
        },
    )
    .expect("development accepts the HTTP issuer opt-in");
    assert_eq!(primary(&config).issuer(), "http://issuer.example");
    assert_eq!(
        config
            .authentication()
            .oidc()
            .insecure_http_startup_diagnostic(),
        Some("an authentication.oidc.issuers entry sets allowInsecureHttp, which permits plain HTTP to its issuer and to a JWKS URI declared in configuration")
    );
}

#[test]
fn local_key_custody_is_gated_even_without_encrypted_fields() {
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let raw = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/data-key\n"
    );
    for posture in [
        PRODUCTION_POSTURE,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Flag,
        },
    ] {
        let error = parse_runtime_config_with_env(&raw, env_lookup, posture).unwrap_err();
        let diagnostics = error.diagnostics(None);
        let diagnostic = diagnostics
            .iter()
            .find(|diagnostic| diagnostic.code == "breg.posture.local-key-custody")
            .unwrap();
        assert_eq!(diagnostic.path, "/fieldEncryption/provider");
        for remedy in [
            "rstack dev",
            "REGISTRY_STACK_POSTURE=development",
            "--posture development",
        ] {
            assert!(diagnostic.suggested_action.contains(remedy));
        }
    }

    let development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let config = parse_runtime_config_with_env(&raw, env_lookup, development).unwrap();
    assert_eq!(
        config.posture_report().ready_member()["developmentSettings"],
        serde_json::json!([
            {"code": "breg.posture.local-key-custody", "pointer": "/fieldEncryption/provider"}
        ])
    );

    let transit = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: /run/transit.sock\n    mount: transit\n    keyName: breg\n"
    );
    for posture in [PRODUCTION_POSTURE, development] {
        let config = parse_runtime_config_with_env(&transit, env_lookup, posture).unwrap();
        assert!(config.posture_report().settings().is_empty());
    }
}

/// A mistake elsewhere in the file does not make a setting production refuses
/// a warning.
#[test]
fn a_development_setting_beside_another_mistake_is_refused_in_production() {
    use registry_platform_yaml::Severity;

    let fixture = RuntimeFixture::new();
    let path = fixture.path("runtime.yaml");
    let raw = runtime_with_database_members(
        &fixture,
        "  transport: private-network-plaintext\n  unknownMember: 1\n",
    );
    fs::write(&path, raw).unwrap();
    let development = registry_platform_config::DeclaredPosture {
        posture: registry_platform_config::Posture::Development,
        source: PRODUCTION_POSTURE.source,
    };
    for (posture, severity) in [
        (PRODUCTION_POSTURE, Severity::Error),
        (development, Severity::Warning),
    ] {
        let diagnostics = check_runtime_config(&path, false, None, posture).diagnostics;
        let mut found = diagnostics
            .iter()
            .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.severity))
            .collect::<Vec<_>>();
        found.sort_by_key(|(code, _)| *code);
        assert_eq!(
            found,
            [
                ("config.unknown-key", Severity::Error),
                ("platform.posture.database-private-plaintext", severity),
            ],
            "{diagnostics:?}"
        );
    }
}

#[test]
fn undeclared_laptop_configuration_lists_every_development_setting() {
    let fixture = RuntimeFixture::new();
    let base = runtime_with_database_members(&fixture, "  transport: private-network-plaintext\n")
        .replace(
            "        issuer: https://issuer.example",
            "        issuer: http://issuer.example\n        allowInsecureHttp: true",
        );
    let raw = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/data-key\n"
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).unwrap_err();
    let diagnostics = error.diagnostics(None);
    let expected = [
        (
            "platform.posture.database-private-plaintext",
            "/database/transport",
        ),
        (
            "platform.posture.insecure-issuer-http",
            "/authentication/oidc/issuers/primary/allowInsecureHttp",
        ),
        (
            "breg.posture.local-key-custody",
            "/fieldEncryption/provider",
        ),
    ];
    assert_eq!(diagnostics.len(), expected.len(), "{diagnostics:?}");
    for (code, pointer) in expected {
        let diagnostic = diagnostics
            .iter()
            .find(|finding| finding.code == code)
            .unwrap();
        assert_eq!(diagnostic.path, pointer);
        for remedy in [
            "rstack dev",
            "REGISTRY_STACK_POSTURE=development",
            "--posture development",
        ] {
            assert!(diagnostic.suggested_action.contains(remedy));
        }
    }
}

#[test]
fn non_loopback_http_issuer_refusal_names_the_opt_in() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("https://issuer.example", "http://issuer.example");
    let error = parse_runtime_config_with_env(&raw, |_| None, PRODUCTION_POSTURE)
        .expect_err("plain HTTP beyond loopback needs an explicit opt-in");
    assert_eq!(error, invalid_oidc_in_primary());
    let rendered = error.render_human(Some(Path::new("runtime.yaml")));
    assert!(
        rendered.contains("authentication.oidc.issuers entry"),
        "{rendered}"
    );
    assert!(rendered.contains("allowInsecureHttp: true"), "{rendered}");
    assert!(!rendered.contains("issuer.example"));
}

#[test]
fn shared_package_envelope_and_pin_are_checked_before_startup() {
    let fixture = RuntimeFixture::new();
    let governed = fixture.package_root.join("package.json");
    fs::write(&governed, b"governed-package\n").expect("governed package placeholder writes");
    let written = write_sum_file(
        &fixture.package_root,
        Some("source-1"),
        &PackageLimits::default(),
        "bregctl package",
    )
    .expect("shared package envelope writes");
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        &format!("  root: {}\n", fixture.package_root.display()),
        &format!(
            "  root: {}\n  expectedDigest: {}\n",
            fixture.package_root.display(),
            written.digest()
        ),
    );
    let config =
        parse_runtime_config(&raw, PRODUCTION_POSTURE).expect("runtime with matching pin parses");
    assert_eq!(
        config
            .verify_package_envelope()
            .expect("matching package pin verifies")
            .digest(),
        written.digest()
    );

    fs::write(&governed, b"changed\n").expect("governed package changes");
    let changed = config
        .verify_package_envelope()
        .expect_err("changed governed bytes are refused")
        .to_string();
    assert!(changed.contains("package.json"), "{changed}");

    fs::write(&governed, b"governed-package\n").expect("governed package restores");
    fs::write(fixture.package_root.join("extra.txt"), b"extra\n")
        .expect("extra package file writes");
    let extra = config
        .verify_package_envelope()
        .expect_err("extra package file is refused")
        .to_string();
    assert!(extra.contains("extra.txt"), "{extra}");
    fs::remove_file(fixture.package_root.join("extra.txt")).expect("extra package file removes");

    fs::remove_file(&governed).expect("governed package removes");
    let missing = config
        .verify_package_envelope()
        .expect_err("missing governed file is refused")
        .to_string();
    assert!(missing.contains("package.json"), "{missing}");

    fs::write(&governed, b"governed-package\n").expect("governed package restores again");
    let wrong = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let wrong_pin = raw.replace(written.digest(), wrong);
    let mismatch = parse_runtime_config(&wrong_pin, PRODUCTION_POSTURE)
        .expect("runtime with a well-formed wrong pin parses")
        .verify_package_envelope()
        .expect_err("wrong package pin is refused")
        .to_string();
    assert_eq!(
        mismatch,
        format!(
            "package.expectedDigest is {wrong} but the package at package.root is {}; \
             deploy the pinned package or update package.expectedDigest",
            written.digest()
        )
    );
}

#[test]
fn the_active_package_loaders_name_both_digests_of_a_package_pin_mismatch() {
    let fixture = RuntimeFixture::new();
    fs::write(
        fixture.package_root.join("package.json"),
        b"governed-package\n",
    )
    .expect("governed package placeholder writes");
    let written = write_sum_file(
        &fixture.package_root,
        Some("source-1"),
        &PackageLimits::default(),
        "bregctl package",
    )
    .expect("shared package envelope writes");
    let wrong = "sha256:0000000000000000000000000000000000000000000000000000000000000000";
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        &format!("  root: {}\n", fixture.package_root.display()),
        &format!(
            "  root: {}\n  expectedDigest: {wrong}\n",
            fixture.package_root.display()
        ),
    );
    let config = parse_runtime_config(&raw, PRODUCTION_POSTURE)
        .expect("runtime with a well-formed wrong pin parses");
    let expected = format!(
        "package.expectedDigest is {wrong} but the package at package.root is {}; \
         deploy the pinned package or update package.expectedDigest",
        written.digest()
    );
    let active = config
        .load_active_package()
        .err()
        .expect("the active package loader refuses a wrong pin");
    assert_eq!(active.to_string(), expected);
    let predecessor = config
        .load_active_predecessor_package()
        .err()
        .expect("the active predecessor loader refuses a wrong pin");
    assert_eq!(predecessor.to_string(), expected);
}

fn event_destination_binding(
    logical_id: &str,
    origin: &str,
    path: &str,
    key_ref: &str,
    timeout_ms: u32,
    maximum_attempts: u8,
) -> String {
    format!(
        r#"    {logical_id}:
      origin: {origin}
      path: {path}
      networkProfile: production-https
      dnsFamily: dual-stack-strict
      allowedPrivateCidrs: []
      hmacSha256KeyRef: {key_ref}
      classificationCeiling: restricted
      deliveryCeilings:
        attemptTimeoutMilliseconds: {timeout_ms}
        maximumAttempts: {maximum_attempts}
"#
    )
}

fn evidence_provider_binding(logical_id: &str) -> String {
    format!(
        r#"  {logical_id}:
    baseUrl: https://evidence.example/
    trustBindingId: civil
    tokenRef: secret:file/evidence-token
    trustedJwksRef: secret:file/evidence-jwks
"#
    )
}

fn review_authority_binding(logical_id: &str) -> String {
    format!(
        r#"  {logical_id}:
    endpoint: https://casework.example/reviews/
    profile: producer
    producerId: registry-producer
    recoveryDays: 7
    tokenRef: secret:file/review-token
"#
    )
}

#[test]
fn runtime_definition_ids_refuse_separator_collisions_at_both_authored_keys() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let event_destinations = runtime_with_event_destinations(
        &fixture,
        &format!(
            "{}{}",
            event_destination_binding(
                "notify-main",
                "https://events.example/",
                "/hooks/registry",
                "secret:file/event-hmac-key",
                4_000,
                4,
            ),
            event_destination_binding(
                "notify_main",
                "https://events.example/",
                "/hooks/registry",
                "secret:file/event-hmac-key",
                4_000,
                4,
            )
        ),
    );
    let evidence_providers = format!(
        "{base}evidenceProviders:\n{}{}",
        evidence_provider_binding("verify-main"),
        evidence_provider_binding("verify_main")
    );
    let review_authorities = format!(
        "{base}reviewAuthorities:\n{}{}",
        review_authority_binding("review-main"),
        review_authority_binding("review_main")
    );

    for (source, expected_error, code, first, second) in [
        (
            event_destinations,
            RuntimeConfigError::EventDestinationIdCollision,
            "breg.runtime.hook-destination-id-collision",
            "/destinations/hooks/notify-main",
            "/destinations/hooks/notify_main",
        ),
        (
            evidence_providers,
            RuntimeConfigError::EvidenceProviderIdCollision,
            "breg.runtime.evidence-provider-id-collision",
            "/evidenceProviders/verify-main",
            "/evidenceProviders/verify_main",
        ),
        (
            review_authorities,
            RuntimeConfigError::ReviewAuthorityIdCollision,
            "breg.runtime.review-authority-id-collision",
            "/reviewAuthorities/review-main",
            "/reviewAuthorities/review_main",
        ),
    ] {
        assert_eq!(
            parse_runtime_config_with_env(&source, env_lookup, PRODUCTION_POSTURE)
                .expect_err("startup refuses separator-colliding definition ids"),
            expected_error
        );

        let path = fixture.path("runtime-collision.yaml");
        fs::write(&path, &source).expect("runtime fixture writes");
        let check = check_runtime_config(&path, true, None, PRODUCTION_POSTURE);
        let [diagnostic] = check.diagnostics.as_slice() else {
            panic!("one collision is reported: {:?}", check.diagnostics);
        };
        assert_eq!(diagnostic.code, code);
        assert_eq!(diagnostic.path, second);
        assert_eq!(diagnostic.related.len(), 1);
        assert_eq!(diagnostic.related[0].path, first);
        let second_key = second.rsplit('/').next().unwrap();
        let first_key = first.rsplit('/').next().unwrap();
        let expected_line = |key: &str| {
            source
                .lines()
                .position(|line| line.trim_start().starts_with(&format!("{key}:")))
                .map(|line| line + 1)
        };
        assert_eq!(
            diagnostic.source.as_ref().unwrap().line,
            expected_line(second_key)
        );
        let expected_column = |key: &str| {
            source
                .lines()
                .find(|line| line.trim_start().starts_with(&format!("{key}:")))
                .map(|line| line.len() - line.trim_start().len() + 1)
        };
        assert_eq!(
            diagnostic.source.as_ref().unwrap().column,
            expected_column(second_key)
        );
        assert_eq!(diagnostic.related[0].line, expected_line(first_key));
        assert_eq!(diagnostic.related[0].column, expected_column(first_key));
    }
}

#[test]
fn runtime_definition_collision_findings_share_the_runtime_file_budget() {
    let fixture = RuntimeFixture::new();
    let mut bindings = String::new();
    for index in 0..101 {
        bindings.push_str(&evidence_provider_binding(&format!("provider-{index}")));
        bindings.push_str(&evidence_provider_binding(&format!("provider_{index}")));
    }
    let source = format!(
        "{}evidenceProviders:\n{bindings}",
        valid_runtime(&fixture.secret_root, &fixture.package_root)
    );
    let path = fixture.path("runtime-collision-overflow.yaml");
    fs::write(&path, source).expect("runtime fixture writes");

    let check = check_runtime_config(&path, true, None, PRODUCTION_POSTURE);
    assert_eq!(check.diagnostics.len(), 101);
    assert_eq!(
        check
            .diagnostics
            .iter()
            .filter(|diagnostic| {
                diagnostic.code == "breg.runtime.evidence-provider-id-collision"
            })
            .count(),
        100
    );
    let overflow = check.diagnostics.last().unwrap();
    assert_eq!(overflow.code, "config.too-many-problems");
    assert_eq!(overflow.message, "1 more problem in this file is not shown");
    assert_eq!(overflow.severity, registry_platform_yaml::Severity::Error);
    let visible_paths = check.diagnostics[..100]
        .iter()
        .map(|diagnostic| diagnostic.path.as_str())
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(
        visible_paths.len(),
        100,
        "the first collision is not duplicated"
    );
}

fn compiled_webhooks(destinations: &[(&str, u32, u8)]) -> registry_breg::CompiledRegistry {
    let events = destinations
        .iter()
        .enumerate()
        .map(
            |(index, (destination_id, _timeout_ms, _maximum_attempts))| {
                let mut event = json!({
                    "id": format!("case-event-{index}"),
                    "phase": "after",
                    "trigger": if index == 0 { "created" } else { "patched" },
                    "projection": ["label"],
                    "handler": {
                        "type": "url",
                        "destinationId": destination_id
                    }
                });
                if index == 0 {
                    event["when"] = json!({
                        "after": {"field": "eligibility", "equals": "eligible"}
                    });
                }
                event
            },
        )
        .collect::<Vec<Value>>();
    let project = json!({"datasets":{"test-dataset": {}},
        "apiVersion": "id.registrystack.org/formats/breg/project/v1",
        "kind": "BRegProject",
        "project": {"id": "runtime-event-destinations", "version": "1", "defaultLanguage": "en", "canonicalBaseIri": "https://authoring.example.test"},
        "recordTypes": {"case": {
            "primaryDataset": "test-dataset",
            "route": "cases",
            "mutationMode": "mutable",
            "tombstone": true,
            "classification": "internal",
            "fields": [
                {"id": "label", "type": "string", "maximumLength": 64, "classification": "internal"},
                {"id": "eligibility", "type": "string", "maximumLength": 32, "classification": "restricted"}
            ],
            "hooks": events
        }}
    });
    let parsed = parse_project_json(&serde_json::to_vec(&project).expect("project serializes"))
        .expect("project parses");
    compile_project(&parsed, &[], CompileProfile::Authoring).expect("hooks compile")
}

fn event_headers() -> SignedEventHeaders<'static> {
    SignedEventHeaders {
        id: b"event",
        timestamp: b"1000",
        signature: b"v1,caller-owned-signature",
    }
}

#[test]
fn strict_runtime_file_loads_and_constructs_existing_runtime_inputs() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let config_path = fixture.path("runtime.yaml");
    fs::write(
        &config_path,
        valid_runtime(&fixture.secret_root, &fixture.package_root),
    )
    .expect("runtime config writes");
    std::env::set_var("BREG_RUNTIME_CONFIG_DATABASE_URL", DATABASE_URL_CANARY);
    std::env::remove_var("BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL");

    let config =
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect("runtime config loads");

    assert_eq!(config.listener().bind().to_string(), "127.0.0.1:8080");
    assert_eq!(config.identity().environment(), "production");
    assert_eq!(
        config.database().pool_bounds().wait_timeout,
        Duration::from_secs(1)
    );
    assert_eq!(
        config.database().roles().migration().as_str(),
        "registry_migration"
    );
    assert_eq!(
        config.retention().payload_retention(),
        Duration::from_secs(7 * 24 * 60 * 60)
    );
    assert_eq!(config.identity().database_id(), "registry-db");
    assert_eq!(
        config.package_load_context().posture,
        registry_platform_config::Posture::Production
    );

    let verifier = primary(&config).token_verifier_config();
    assert_eq!(verifier.issuer, "https://issuer.example");
    assert_eq!(verifier.audiences, vec!["urn:breg:test"]);
    assert_eq!(
        verifier.allowed_algorithms,
        vec![jsonwebtoken::Algorithm::EdDSA]
    );
    assert_eq!(verifier.allowed_clients, vec!["registry-client"]);
    assert!(verifier.denied_kids.contains("denied-kid"));
    assert!(verifier.assertion_issuers.is_empty());

    let discovery = primary(&config).discovery_config();
    assert!(discovery.jwks_uri_override.is_none());
    assert_eq!(
        primary(&config).jwks_fetcher_config().request_timeout,
        Duration::from_secs(5)
    );
    let _claims = config.authentication().authority_claim_config();
    let database_result = config.runtime_database_connection_config();
    std::env::remove_var("BREG_RUNTIME_CONFIG_DATABASE_URL");
    if let Err(error) = database_result {
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains(DATABASE_URL_CANARY));
    }
    let _audit = config
        .audit_profile()
        .expect("keyed audit profile builds from protected file secret");
    let _cursor = config
        .cursor_codec()
        .expect("cursor codec builds from protected file secret");
}

const MIGRATION_URL_REF_LINE: &str =
    "  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n";

fn pem_of(certificate: &rcgen::Certificate) -> String {
    format!(
        "-----BEGIN CERTIFICATE-----\n{}\n-----END CERTIFICATE-----\n",
        base64::engine::general_purpose::STANDARD.encode(certificate.der().as_ref())
    )
}

/// `valid_runtime` with `members` added to its `database` block.
fn runtime_with_database_members(fixture: &RuntimeFixture, members: &str) -> String {
    let runtime = valid_runtime(&fixture.secret_root, &fixture.package_root);
    assert!(runtime.contains(MIGRATION_URL_REF_LINE));
    runtime.replace(
        MIGRATION_URL_REF_LINE,
        &format!("{MIGRATION_URL_REF_LINE}{members}"),
    )
}

#[test]
fn production_loopback_database_transport_refuses_non_loopback_endpoints() {
    let fixture = RuntimeFixture::new();
    let raw = runtime_with_database_members(&fixture, "  transport: loopback-plaintext\n")
        .replace(
            "secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL",
            "secret:file/runtime-db",
        )
        .replace(
            "secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
            "secret:file/migration-db",
        );
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).unwrap();
    for uri in [
        "postgresql://registry_runtime@127.0.0.1/registry",
        "host=/run/postgresql user=registry_runtime dbname=registry",
    ] {
        fixture.write_secret("runtime-db", uri.as_bytes());
        assert!(config.runtime_database_connection_config().is_ok());
    }
    for uri in [
        "postgresql://registry_runtime@10.0.0.5/registry",
        "host=localhost hostaddr=10.0.0.5 user=registry_runtime dbname=registry",
    ] {
        fixture.write_secret("runtime-db", uri.as_bytes());
        let error = config.runtime_database_connection_config().unwrap_err();
        assert_eq!(code_of(&error), "platform.database.transport-host-mismatch");
        assert_eq!(path_of(&error), "/database/transport");
    }
}

#[cfg(feature = "postgres-test")]
#[tokio::test]
async fn production_loopback_database_transport_connects_to_postgres() {
    let url = std::env::var("BREG_TEST_DATABASE_URL").expect("disposable PostgreSQL URL is set");
    let postgres: tokio_postgres::Config = url.parse().unwrap();
    let role = postgres.get_user().unwrap();
    let fixture = RuntimeFixture::new();
    fixture.write_secret("database", url.as_bytes());
    let raw = runtime_with_database_members(&fixture, "  transport: loopback-plaintext\n")
        .replace(
            "secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL",
            "secret:file/database",
        )
        .replace(
            "secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
            "secret:file/database",
        )
        .replace(
            "migration: registry_migration",
            &format!("migration: {role}"),
        )
        .replace("runtime: registry_runtime", &format!("runtime: {role}"));
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).unwrap();
    config
        .runtime_database_connection_config()
        .unwrap()
        .build_pool()
        .unwrap()
        .startup_probe()
        .await
        .unwrap();
}

#[tokio::test]
async fn companion_audit_records_the_runtime_posture() {
    use registry_breg::audit::RegistryAudit;
    use registry_platform_audit::AuditEntry;
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};

    let fixture = RuntimeFixture::new();
    fixture.write_secret("audit-key", &[0x51; 32]);
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for posture in [Posture::Production, Posture::Development] {
        let raw = base.replace("audit.jsonl", &format!("{}.jsonl", posture.as_str()));
        let config = parse_runtime_config_with_env(
            &raw,
            env_lookup,
            DeclaredPosture {
                posture,
                source: PostureSource::Flag,
            },
        )
        .unwrap();
        let writer = RegistryAudit::open_companion(&config).await.unwrap();
        let path = writer.writer().path().unwrap().to_path_buf();
        writer
            .append(AuditEntry::request(
                "breg-test/v1",
                "posture-check",
                serde_json::json!({}),
            ))
            .await
            .unwrap();
        let line = fs::read_to_string(path).unwrap();
        let entry: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(entry["posture"], posture.as_str());
    }
}

#[test]
fn database_trusted_root_applies_to_the_runtime_and_migration_connections() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let first = rcgen::generate_simple_self_signed(vec!["db.example".to_owned()])
        .expect("test root generates");
    let second = rcgen::generate_simple_self_signed(vec!["db.example".to_owned()])
        .expect("test root generates");
    fixture.write_secret(
        "database-roots",
        format!("{}{}", pem_of(&first.cert), pem_of(&second.cert)).as_bytes(),
    );
    let config_path = fixture.path("runtime.yaml");
    fs::write(
        &config_path,
        runtime_with_database_members(&fixture, "  caBundleRef: secret:file/database-roots\n"),
    )
    .expect("runtime config writes");
    std::env::set_var("BREG_RUNTIME_CONFIG_DATABASE_URL", DATABASE_URL_CANARY);
    std::env::set_var(
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        MIGRATION_DATABASE_URL_CANARY,
    );

    let config =
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect("runtime config loads");

    assert!(config.database().ca_bundle_ref().is_some());
    for connection in [
        config.runtime_database_connection_config(),
        config.migration_database_connection_config(),
    ] {
        let debug = format!("{:?}", connection.expect("connection configures"));
        assert!(debug.contains("RequireCustomCa"), "{debug}");
    }
}

#[test]
fn database_trusted_root_refuses_a_secret_holding_no_pem_certificate() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    fixture.write_secret("database-roots", b"not a certificate");
    let config_path = fixture.path("runtime.yaml");
    fs::write(
        &config_path,
        runtime_with_database_members(&fixture, "  caBundleRef: secret:file/database-roots\n"),
    )
    .expect("runtime config writes");
    std::env::set_var("BREG_RUNTIME_CONFIG_DATABASE_URL", DATABASE_URL_CANARY);
    std::env::set_var(
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        MIGRATION_DATABASE_URL_CANARY,
    );

    let config =
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect("runtime config loads");

    assert_eq!(
        config.runtime_database_connection_config().err(),
        Some(RuntimeConfigError::InvalidDatabase)
    );
}

#[test]
fn database_without_a_trusted_root_reads_as_absent() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let config_path = fixture.path("runtime.yaml");
    fs::write(
        &config_path,
        valid_runtime(&fixture.secret_root, &fixture.package_root),
    )
    .expect("runtime config writes");
    std::env::set_var("BREG_RUNTIME_CONFIG_DATABASE_URL", DATABASE_URL_CANARY);
    std::env::remove_var("BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL");

    let config =
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect("runtime config loads");

    assert!(config.database().ca_bundle_ref().is_none());
}

#[test]
fn database_refuses_the_retired_plaintext_key() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let config_path = fixture.path("runtime.yaml");
    let canary = "SYNTHETIC_PLAINTEXT_CANARY";
    let members = format!("  transport: verified-tls\n  testOnlyPlaintext: {canary}\n");
    fs::write(
        &config_path,
        runtime_with_database_members(&fixture, &members),
    )
    .expect("runtime config writes");

    let error =
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect_err("plaintext is refused");
    let rendered = format!("{error:?} {error} {}", error.render_human(None));
    assert!(!rendered.contains(canary), "canary leaked");

    let diagnostic = error
        .diagnostics(None)
        .into_iter()
        .find(|finding| finding.path == "/database/testOnlyPlaintext")
        .expect("retired key diagnostic");
    assert_eq!(diagnostic.code, "config.removed-key");
    assert!(
        diagnostic
            .source
            .as_ref()
            .is_some_and(|source| source.line.is_some() && source.column.is_some()),
        "missing source location"
    );
    assert!(
        diagnostic.suggested_action.contains("database.transport"),
        "missing database.transport guidance"
    );
    assert!(
        !diagnostic.message.contains(canary) && !diagnostic.suggested_action.contains(canary),
        "canary leaked in diagnostic"
    );

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_breg"))
        .env_remove("REGISTRY_STACK_POSTURE")
        .arg("--runtime-config")
        .arg(&config_path)
        .env_remove("RUST_LOG")
        .output()
        .expect("the default-feature runtime executes");
    assert!(!output.status.success());
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(
        !stdout.contains(canary) && !stderr.contains(canary),
        "canary leaked in breg output"
    );
    assert!(
        stderr.contains("config.removed-key")
            && stderr.contains("/database/testOnlyPlaintext")
            && stderr.contains(&format!("{}:", config_path.display()))
            && stderr.contains("database.transport"),
        "missing config.removed-key, pointer, source location, or database.transport guidance in breg stderr"
    );
}

#[test]
fn named_loopback_database_transport_disables_tls() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let config_path = fixture.path("runtime.yaml");
    fs::write(
        &config_path,
        runtime_with_database_members(&fixture, "  transport: loopback-plaintext\n"),
    )
    .expect("runtime config writes");
    std::env::set_var(
        "BREG_RUNTIME_CONFIG_DATABASE_URL",
        DATABASE_URL_CANARY.replace("db.example", "127.0.0.1"),
    );
    std::env::set_var(
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        MIGRATION_DATABASE_URL_CANARY.replace("db.example", "127.0.0.1"),
    );

    let config =
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect("runtime config loads");

    for connection in [
        config.runtime_database_connection_config(),
        config.migration_database_connection_config(),
    ] {
        let debug = format!("{:?}", connection.expect("connection configures"));
        assert!(debug.contains("tls_policy: Plaintext,"), "{debug}");
    }
}

#[test]
fn runtime_document_identity_is_required_and_exact() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);

    let unsupported = parse_runtime_config_with_env(
        &base.replace(
            RUNTIME_CONFIG_API_VERSION,
            "id.registrystack.org/formats/breg/runtime/v2",
        ),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("unsupported apiVersion refused");
    assert_eq!(
        reader_refusal(&unsupported),
        ("config.unsupported-api-version", "/apiVersion")
    );
    assert_eq!(
        RUNTIME_CONFIG_API_VERSION,
        "id.registrystack.org/formats/breg/runtime/v1"
    );
    parse_runtime_config_with_env(&base, env_lookup, PRODUCTION_POSTURE)
        .expect("the stable runtime envelope loads");
    for version in [
        "registry.registrystack.org/breg-runtime/v1alpha1",
        "id.registrystack.org/formats/breg/runtime/v1alpha1",
    ] {
        let retired = parse_runtime_config_with_env(
            &base.replace(RUNTIME_CONFIG_API_VERSION, version),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect_err("the retired apiVersion is refused");
        assert_eq!(
            reader_refusal(&retired),
            ("config.retired-api-version", "/apiVersion")
        );
        let RuntimeConfigError::Reader(refusal) = &retired else {
            panic!("the shared reader decides this refusal: {retired:?}");
        };
        assert!(
            refusal
                .deciding_diagnostic()
                .suggested_action
                .contains("id.registrystack.org/formats/breg/runtime/v1"),
            "the refusal names the replacement: {:?}",
            refusal.deciding_diagnostic()
        );
    }
    let wrong_kind = parse_runtime_config_with_env(
        &base.replace(RUNTIME_CONFIG_KIND, "RegistryProject"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("unsupported kind refused");
    assert_eq!(reader_refusal(&wrong_kind), ("config.wrong-kind", "/kind"));
    for (member, line) in [
        (
            "apiVersion",
            format!("apiVersion: {RUNTIME_CONFIG_API_VERSION}\n"),
        ),
        ("kind", format!("kind: {RUNTIME_CONFIG_KIND}\n")),
    ] {
        let missing =
            parse_runtime_config_with_env(&base.replace(&line, ""), env_lookup, PRODUCTION_POSTURE)
                .expect_err("a missing envelope member is refused");
        assert_eq!(
            reader_refusal(&missing),
            ("config.missing-envelope", ""),
            "{member}"
        );
    }
}

#[test]
fn audit_destination_defaults_to_a_rotated_file_and_refuses_incomplete_settings() {
    use registry_platform_audit::{
        AuditDestination, AuditDestinationKind, DEFAULT_AUDIT_ROTATE_BYTES,
    };

    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let audit_path = fixture
        .secret_root
        .with_file_name("audit")
        .join("audit.jsonl");
    let path_line = format!("  path: {}\n", audit_path.display());
    let audit_lines = format!("{path_line}  retentionDays: 90\n");
    assert!(base.contains(&audit_lines));

    let config = parse_runtime_config_with_env(&base, env_lookup, PRODUCTION_POSTURE)
        .expect("a file destination with path and retentionDays validates");
    let AuditDestination::File(file) = config.audit().destination() else {
        panic!("the audit destination defaults to a file");
    };
    assert_eq!(file.path(), audit_path);
    assert_eq!(file.rotate_bytes(), DEFAULT_AUDIT_ROTATE_BYTES);
    assert_eq!(file.retain_days(), 90);

    let tuned = base.replace(
        &audit_lines,
        &format!("{path_line}  rotateBytes: 2097152\n  retentionDays: 7\n"),
    );
    let config = parse_runtime_config_with_env(&tuned, env_lookup, PRODUCTION_POSTURE)
        .expect("explicit rotation and retention validate");
    let AuditDestination::File(file) = config.audit().destination() else {
        panic!("an explicit file destination stays a file");
    };
    assert_eq!(file.rotate_bytes(), 2_097_152);
    assert_eq!(file.retain_days(), 7);

    let stdout = base.replace(&audit_lines, "  destination: stdout\n");
    assert_eq!(
        parse_runtime_config_with_env(&stdout, env_lookup, PRODUCTION_POSTURE)
            .expect("stdout needs no path")
            .audit()
            .destination()
            .kind(),
        AuditDestinationKind::Stdout
    );

    for (document, reason) in [
        (
            base.replace(&audit_lines, ""),
            "a file destination needs a path",
        ),
        (
            base.replace(&path_line, "  path: relative/audit.jsonl\n"),
            "the path is absolute",
        ),
        (
            base.replace(&audit_lines, &format!("  destination: stdout\n{path_line}")),
            "stdout refuses a file path",
        ),
        (
            base.replace(&audit_lines, "  destination: stdout\n  retentionDays: 7\n"),
            "stdout refuses file retention",
        ),
    ] {
        assert_eq!(
            parse_runtime_config_with_env(&document, env_lookup, PRODUCTION_POSTURE)
                .expect_err(reason),
            RuntimeConfigError::InvalidAudit,
            "{reason}"
        );
    }
    // Only the missing retention period names retentionDays as the fix.
    let error = parse_runtime_config_with_env(
        &base.replace(&audit_lines, &path_line),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("a file destination needs retentionDays");
    assert_eq!(error, RuntimeConfigError::MissingAuditRetention);
    assert!(
        error
            .to_string()
            .contains("audit.retentionDays is required"),
        "{error}"
    );
    for (document, pointer) in [
        (
            base.replace(&audit_lines, &format!("{audit_lines}  rotateBytes: 1\n")),
            "/audit/rotateBytes",
        ),
        (
            base.replace(&audit_lines, &format!("{path_line}  retentionDays: 0\n")),
            "/audit/retentionDays",
        ),
    ] {
        let error = parse_runtime_config_with_env(&document, env_lookup, PRODUCTION_POSTURE)
            .expect_err("an audit bound is refused at decode");
        assert_eq!(reader_refusal(&error), ("config.out-of-range", pointer));
    }
    assert_eq!(
        refusal(
            parse_runtime_config_with_env(
                &base.replace(&audit_lines, "  destination: syslog\n"),
                env_lookup,
                PRODUCTION_POSTURE
            )
            .expect_err("the destination set is closed")
        ),
        READER
    );
    for retired in [
        "minimumRetentionDays: 400",
        "format: keyed-jsonl",
        "failClosed: true",
    ] {
        assert_eq!(
            refusal(
                parse_runtime_config_with_env(
                    &base.replace(&path_line, &format!("{path_line}  {retired}\n")),
                    env_lookup,
                    PRODUCTION_POSTURE
                )
                .expect_err("the audit block beside the flattened key is closed")
            ),
            READER,
            "{retired}"
        );
    }
}

#[test]
fn operational_defaults_materialize_without_defaulting_authority() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let raw = base
        .clone()
    .replace(
        "    waitTimeoutMilliseconds: 1000\n    createTimeoutMilliseconds: 1000\n    recycleTimeoutMilliseconds: 1000\n",
        "",
    )
    .replace(
        "        jwksCache:\n          cacheTtlSeconds: 600\n          negativeCacheTtlSeconds: 60\n          refreshCooldownSeconds: 30\n          maximumDocumentBytes: 65536\n          attemptTimeoutMilliseconds: 5000\n          outageToleranceSeconds: 900\n",
        "",
    )
    .replace("  maximumAgeSeconds: 300\n", "")
    .replace(
        "operationalTimeouts:\n  httpRequestMilliseconds: 10000\n  shutdownGraceMilliseconds: 30000\n  recordLockMilliseconds: 5000\n  migrationLockMilliseconds: 30000\n  migrationStatementMilliseconds: 60000\n",
        "",
    );

    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("safe operational defaults materialize");

    assert_eq!(config.database().pool_bounds().max_size, 4);
    assert_eq!(
        config.database().pool_bounds().wait_timeout,
        Duration::from_secs(1)
    );
    assert_eq!(
        config.database().pool_bounds().create_timeout,
        Duration::from_secs(2)
    );
    assert_eq!(
        config.database().pool_bounds().recycle_timeout,
        Duration::from_secs(2)
    );
    let jwks = primary(&config).jwks_fetcher_config();
    assert_eq!(jwks.cache_ttl, Duration::from_secs(600));
    assert_eq!(jwks.negative_cache_ttl, Duration::from_secs(60));
    assert_eq!(jwks.refresh_cooldown, Duration::from_secs(30));
    assert_eq!(jwks.max_doc_bytes, 65_536);
    assert_eq!(jwks.request_timeout, Duration::from_secs(5));
    assert_eq!(jwks.outage_tolerance, Duration::from_secs(900));
    assert_eq!(config.cursor().max_age(), Duration::from_secs(300));
    assert_eq!(
        config.retention().payload_retention(),
        Duration::from_secs(7 * 24 * 60 * 60)
    );
    assert_eq!(
        config.operational_timeouts().http_request,
        Duration::from_secs(10)
    );
    assert_eq!(
        config.operational_timeouts().shutdown_grace,
        Duration::from_secs(30)
    );
    assert_eq!(
        config.operational_timeouts().record_lock,
        Duration::from_secs(5)
    );
    assert_eq!(
        config.operational_timeouts().migration_lock,
        Duration::from_secs(30)
    );
    assert_eq!(
        config.operational_timeouts().migration_statement,
        Duration::from_secs(60)
    );

    let partial_raw = base
        .replace(
            "        jwksCache:\n          cacheTtlSeconds: 600\n          negativeCacheTtlSeconds: 60\n          refreshCooldownSeconds: 30\n          maximumDocumentBytes: 65536\n          attemptTimeoutMilliseconds: 5000\n          outageToleranceSeconds: 900\n",
            "        jwksCache:\n          attemptTimeoutMilliseconds: 5000\n",
        )
        .replace(
            "operationalTimeouts:\n  httpRequestMilliseconds: 10000\n  shutdownGraceMilliseconds: 30000\n  recordLockMilliseconds: 5000\n  migrationLockMilliseconds: 30000\n  migrationStatementMilliseconds: 60000\n",
            "operationalTimeouts:\n  httpRequestMilliseconds: 10000\n",
        );
    let partial = parse_runtime_config_with_env(&partial_raw, env_lookup, PRODUCTION_POSTURE)
        .expect("partial operational sections receive safe field defaults");
    let jwks = primary(&partial).jwks_fetcher_config();
    assert_eq!(jwks.cache_ttl, Duration::from_secs(600));
    assert_eq!(jwks.negative_cache_ttl, Duration::from_secs(60));
    assert_eq!(jwks.refresh_cooldown, Duration::from_secs(30));
    assert_eq!(jwks.max_doc_bytes, 65_536);
    assert_eq!(jwks.request_timeout, Duration::from_secs(5));
    assert_eq!(jwks.outage_tolerance, Duration::from_secs(900));
    assert_eq!(
        partial.operational_timeouts().http_request,
        Duration::from_secs(10)
    );
    assert_eq!(
        partial.operational_timeouts().shutdown_grace,
        Duration::from_secs(30)
    );
    assert_eq!(
        partial.operational_timeouts().record_lock,
        Duration::from_secs(5)
    );
    assert_eq!(
        partial.operational_timeouts().migration_lock,
        Duration::from_secs(30)
    );
    assert_eq!(
        partial.operational_timeouts().migration_statement,
        Duration::from_secs(60)
    );

    for required_authority in [
        ("identity:\n", READER),
        ("secretProviders:\n", READER),
        ("database:\n", READER),
        ("package:\n", READER),
        ("authentication:\n", READER),
        ("audit:\n", READER),
        ("cursor:\n", READER),
        (
            "  runtimeUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL\n",
            READER,
        ),
        ("  roles:\n", READER),
        ("        issuer: https://issuer.example\n", READER),
        ("  hashKeyRef: secret:file/audit-key\n", READER),
        ("  secretRef: secret:file/cursor-key\n", READER),
    ] {
        let (line, expected) = required_authority;
        assert_eq!(
            refusal(
                parse_runtime_config_with_env(
                    &raw.replace(line, ""),
                    env_lookup,
                    PRODUCTION_POSTURE
                )
                .expect_err("authority-bearing runtime member is never defaulted")
            ),
            expected,
            "removing {line:?}"
        );
    }
}

#[test]
fn pool_acquisition_budget_must_finish_before_the_http_deadline() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let with_pool_budget =
        |create_milliseconds: u64, recycle_milliseconds: u64, http_milliseconds: u64| {
            base.replace(
                "    createTimeoutMilliseconds: 1000\n",
                &format!("    createTimeoutMilliseconds: {create_milliseconds}\n"),
            )
            .replace(
                "    recycleTimeoutMilliseconds: 1000\n",
                &format!("    recycleTimeoutMilliseconds: {recycle_milliseconds}\n"),
            )
            .replace(
                "  httpRequestMilliseconds: 10000\n",
                &format!("  httpRequestMilliseconds: {http_milliseconds}\n"),
            )
        };

    parse_runtime_config_with_env(
        &with_pool_budget(2000, 1500, 3001),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("pool wait plus connection work finishes strictly before HTTP timeout");

    for (raw, milliseconds, relation) in [
        (with_pool_budget(2000, 1500, 3000), 3000, "equal to"),
        (with_pool_budget(1500, 2000, 2999), 2999, "longer than"),
    ] {
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("an HTTP deadline that cannot contain pool acquisition is refused");
        assert_eq!(code_of(&error), "breg.runtime.pool-budget-exceeded");
        assert_eq!(path_of(&error), "/database/pool");
        let diagnostics = error.diagnostics(None);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(
            diagnostics[0].suggested_action,
            "Lower database.pool.waitTimeoutMilliseconds, createTimeoutMilliseconds, or recycleTimeoutMilliseconds so the wait plus the longer connection operation is less than operationalTimeouts.httpRequestMilliseconds."
        );
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(!rendered.contains(&milliseconds.to_string()));
        assert!(
            rendered.contains("pool acquisition must finish before the HTTP request deadline"),
            "the {relation} budget gives an actionable value-free refusal: {rendered}"
        );
    }
}

#[test]
fn runtime_config_errors_expose_stable_value_free_metadata() {
    let cases = [
        (
            RuntimeConfigError::InvalidDatabase,
            "breg.runtime.invalid-database",
            "/database",
        ),
        (
            RuntimeConfigError::InvalidOidc,
            "breg.runtime.invalid-oidc",
            "/authentication/oidc/issuers",
        ),
        (
            RuntimeConfigError::IssuerEntry {
                pointer: "/authentication/oidc/issuers/partners".to_owned(),
                refusal: Box::new(RuntimeConfigError::InvalidOidc),
            },
            "breg.runtime.invalid-oidc",
            "/authentication/oidc/issuers/partners",
        ),
        (
            RuntimeConfigError::InvalidEventDestination,
            "breg.runtime.invalid-hook-destination",
            "/destinations/hooks",
        ),
        (
            RuntimeConfigError::DatabaseTransport(
                registry_platform_config::DatabaseTransportError::HostMismatch(
                    registry_platform_config::DatabaseTransport::LoopbackPlaintext,
                ),
            ),
            "platform.database.transport-host-mismatch",
            "/database/transport",
        ),
        (RuntimeConfigError::Secret, "breg.runtime.secret", ""),
        (
            RuntimeConfigError::PackageRootUnavailable,
            "breg.runtime.package-root-unavailable",
            "/package/root",
        ),
        (
            RuntimeConfigError::UnsafePackageRoot,
            "breg.runtime.unsafe-package-root",
            "/package/root",
        ),
        (
            RuntimeConfigError::SecretProviderRootUnavailable,
            "breg.runtime.secret-provider-root-unavailable",
            "/secretProviders/file/root",
        ),
        (
            RuntimeConfigError::UnsafeSecretProviderRoot,
            "breg.runtime.unsafe-secret-provider-root",
            "/secretProviders/file/root",
        ),
        (
            RuntimeConfigError::InvalidOidcLeeway {
                pointer: "/authentication/oidc/issuers/primary/leewayMilliseconds".to_owned(),
            },
            "breg.runtime.invalid-oidc-leeway",
            "/authentication/oidc/issuers/primary/leewayMilliseconds",
        ),
    ];

    for (error, code, path) in cases {
        let diagnostics = error.diagnostics(None);
        assert_eq!(diagnostics.len(), 1);
        assert_eq!(diagnostics[0].code, code);
        assert_eq!(diagnostics[0].path, path);
        assert!(
            !diagnostics[0].suggested_action.is_empty(),
            "{code} names its fix"
        );
        let rendered = format!(
            "{error:?} {error} {}",
            error.render_human(Some(Path::new("runtime.yaml")))
        );
        for canary in [
            DATABASE_URL_CANARY,
            MIGRATION_DATABASE_URL_CANARY,
            AUDIT_KEY_CANARY,
            "BREG_RUNTIME_CONFIG_DATABASE_URL",
            "registry_runtime",
            "https://issuer.example",
        ] {
            assert!(!rendered.contains(canary), "{code} leaked {canary}");
        }
    }
}

#[test]
fn webhook_payload_retention_is_deployment_selected_and_capped_at_thirty_days() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for days in [1_u8, 30_u8] {
        let config = parse_runtime_config(
            &format!("{base}\nretention:\n  hookPayloadRetentionDays: {days}\n"),
            PRODUCTION_POSTURE,
        )
        .expect("bounded deployment retention parses");
        assert_eq!(
            config.retention().payload_retention(),
            Duration::from_secs(u64::from(days) * 24 * 60 * 60)
        );
    }
    for days in [0_u8, 31_u8] {
        let error = parse_runtime_config(
            &format!("{base}\nretention:\n  hookPayloadRetentionDays: {days}\n"),
            PRODUCTION_POSTURE,
        )
        .expect_err("the horizon is bounded at decode");
        assert_eq!(
            reader_refusal(&error),
            ("config.out-of-range", "/retention/hookPayloadRetentionDays")
        );
    }
    let error = parse_runtime_config(
        &format!("{base}\nretention:\n  payloadRetentionDays: 7\n"),
        PRODUCTION_POSTURE,
    )
    .expect_err("the hook payload window has one name");
    assert_eq!(
        reader_refusal(&error),
        ("config.unknown-key", "/retention/payloadRetentionDays")
    );
}

#[test]
fn idempotency_receipt_horizon_defaults_to_seven_days_and_is_capped_at_a_year() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let config =
        parse_runtime_config(&base, PRODUCTION_POSTURE).expect("the retention section is optional");
    assert_eq!(config.retention().receipt_retention_days(), 7);
    let policy = config
        .idempotency_policy()
        .expect("the configured issuer scopes caller keys");
    assert_eq!(policy.caller_issuer(), primary(&config).issuer());
    assert_eq!(policy.receipt_retention_days(), 7);
    for days in [1_u16, 365_u16] {
        let config = parse_runtime_config(
            &format!("{base}\nretention:\n  receiptRetentionDays: {days}\n"),
            PRODUCTION_POSTURE,
        )
        .expect("a bounded receipt horizon parses");
        assert_eq!(config.retention().receipt_retention_days(), days);
    }
    for days in [0_u16, 366_u16] {
        let error = parse_runtime_config(
            &format!("{base}\nretention:\n  receiptRetentionDays: {days}\n"),
            PRODUCTION_POSTURE,
        )
        .expect_err("the horizon is bounded at decode");
        assert_eq!(
            reader_refusal(&error),
            ("config.out-of-range", "/retention/receiptRetentionDays")
        );
    }
}

#[test]
fn retention_windows_outside_the_retention_block_are_refused_naming_the_new_path() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (document, pointer, replacement) in [
        (
            "eventDelivery:\n  payloadRetentionDays: 7\n",
            "/eventDelivery",
            "retention.hookPayloadRetentionDays",
        ),
        (
            "eventDelivery: {}\n",
            "/eventDelivery",
            "retention.hookPayloadRetentionDays",
        ),
        (
            "idempotency:\n  receiptRetentionDays: 7\n",
            "/idempotency",
            "retention.receiptRetentionDays",
        ),
        (
            "idempotency: {}\n",
            "/idempotency",
            "retention.receiptRetentionDays",
        ),
    ] {
        let error = parse_runtime_config(&format!("{base}\n{document}"), PRODUCTION_POSTURE)
            .expect_err("the old retention location is refused");
        let (code, path) = reader_refusal(&error);
        assert_eq!(code, "config.removed-key", "{document}");
        assert!(path.starts_with(pointer), "{document}: {path}");
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(rendered.contains(replacement), "{rendered}");
    }
}

#[test]
fn hook_destinations_outside_the_destinations_block_are_refused_naming_the_new_path() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for document in [
        "eventDestinations: {}\n",
        "eventDestinations:\n  notify-main:\n    origin: https://events.example/\n",
    ] {
        let error = parse_runtime_config(&format!("{base}\n{document}"), PRODUCTION_POSTURE)
            .expect_err("the old hook destination location is refused");
        let (code, path) = reader_refusal(&error);
        assert_eq!(code, "config.removed-key", "{document}");
        assert!(path.starts_with("/eventDestinations"), "{document}: {path}");
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(rendered.contains("destinations.hooks"), "{rendered}");
    }
}

#[test]
fn retired_module_budget_requires_an_explicit_configuration_update() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let configured = format!("{base}wasmExecution:\n  backend: native\n");
    let Err(error) = parse_runtime_config(&configured, PRODUCTION_POSTURE) else {
        panic!("retired runtime settings must not be silently accepted");
    };
    assert_eq!(
        reader_refusal(&error),
        ("config.removed-key", "/wasmExecution")
    );
}

#[test]
fn unknown_package_keys_are_refused_as_document_errors_without_their_value() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for line in [
        "  trustAnchorPath: /etc/breg/unread-trust-anchor.json\n",
        "  activeRevision: sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n",
        "  activeSequence: 424242\n",
        "  compilerSourceRevision: unread-source-revision\n",
    ] {
        let raw = base.replace(
            &format!("  root: {}\n", fixture.package_root.display()),
            &format!("  root: {}\n{line}", fixture.package_root.display()),
        );
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("an unknown package key is refused");
        let key = line.trim().split(':').next().expect("line names a key");
        assert_eq!(
            reader_refusal(&error),
            ("config.unknown-key", format!("/package/{key}").as_str())
        );
        let message = error.to_string();
        assert!(message.contains(&format!("`{key}`")), "{message}");
        let value = line.split_once(": ").expect("line holds a value").1.trim();
        assert!(!message.contains(value), "{message}");
    }
}

/// The platform blocks are read through the shared-block recipe rather than
/// serde `flatten`, so every unknown key inside one is reported, each at its
/// own line and column, not only the first.
#[test]
fn two_unknown_keys_inside_each_shared_block_are_all_reported_with_positions() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace(
            &format!("  root: {}\n", fixture.package_root.display()),
            &format!(
                "  root: {}\n  rots: canary-a\n  expectedDigst: canary-b\n",
                fixture.package_root.display()
            ),
        )
        .replace(
            "        issuer: https://issuer.example\n",
            "        issuer: https://issuer.example\n        issuers: canary-c\n        audiences: canary-d\n",
        )
        .replace(
            "  hashKeyRef: secret:file/audit-key\n",
            "  hashKeyRef: secret:file/audit-key\n  hashKey: canary-e\n  paths: canary-f\n",
        );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("unknown keys inside the shared blocks are refused");
    reader_refusal(&error);
    let line_of = |key: &str| {
        raw.lines()
            .position(|line| line.trim_start().starts_with(&format!("{key}: canary-")))
            .map(|index| index + 1)
            .expect("the fixture holds the key")
    };
    let reported: Vec<(String, String, Option<usize>, Option<usize>)> = error
        .diagnostics(None)
        .into_iter()
        .map(|diagnostic| {
            let source = diagnostic.source.expect("a reader diagnostic has a source");
            (diagnostic.code, diagnostic.path, source.line, source.column)
        })
        .collect();
    for (path, key, column) in [
        ("/package/rots", "rots", 3),
        ("/package/expectedDigst", "expectedDigst", 3),
        ("/authentication/oidc/issuers/primary/issuers", "issuers", 9),
        (
            "/authentication/oidc/issuers/primary/audiences",
            "audiences",
            9,
        ),
        ("/audit/hashKey", "hashKey", 3),
        ("/audit/paths", "paths", 3),
    ] {
        let expected = (
            "config.unknown-key".to_owned(),
            path.to_owned(),
            Some(line_of(key)),
            Some(column),
        );
        assert!(reported.contains(&expected), "{expected:?} in {reported:?}");
    }
    let human = error.render_human(None);
    assert!(!human.contains("canary-"), "{human}");
}

/// A `taskGrantStatus` entry is the platform's shared status block, so every
/// unknown key inside one is reported at its own line and column, and the
/// refusal never repeats the value.
#[test]
fn unknown_keys_inside_a_task_grant_status_entry_are_reported_with_positions() {
    let fixture = RuntimeFixture::new();
    let raw = format!(
        "{}\ntaskGrantStatus:\n  - sourceIssuer: urn:casework:source\n    \
         baseUrl: https://status.example\n    \
         tokenEndpoint: https://identity.example/token\n    \
         clientAssertionAudience: urn:identity:test\n    \
         clientId: breg-task-status\n    \
         privateKeyRef: secret:file/task-status-key\n    \
         statusResource: urn:casework:test\n    \
         statusScopes: canary-a\n    \
         scopes: canary-b\n",
        valid_runtime(&fixture.secret_root, &fixture.package_root)
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("unknown keys inside a status entry are refused");
    reader_refusal(&error);
    let line_of = |key: &str| {
        raw.lines()
            .position(|line| line.trim_start().starts_with(&format!("{key}: canary-")))
            .map(|index| index + 1)
            .expect("the fixture holds the key")
    };
    let reported: Vec<(String, String, Option<usize>, Option<usize>)> = error
        .diagnostics(None)
        .into_iter()
        .map(|diagnostic| {
            let source = diagnostic.source.expect("a reader diagnostic has a source");
            (diagnostic.code, diagnostic.path, source.line, source.column)
        })
        .collect();
    for (path, key) in [
        ("/taskGrantStatus/0/statusScopes", "statusScopes"),
        ("/taskGrantStatus/0/scopes", "scopes"),
    ] {
        let expected = (
            "config.unknown-key".to_owned(),
            path.to_owned(),
            Some(line_of(key)),
            Some(5),
        );
        assert!(reported.contains(&expected), "{expected:?} in {reported:?}");
    }
    let human = error.render_human(None);
    assert!(!human.contains("canary-"), "{human}");
}

/// Substitution runs before the document is read, so an unknown key that
/// holds a set variable is refused as a document error naming the key, and
/// the refusal never repeats the substituted value.
#[test]
fn an_unknown_package_key_holding_a_set_variable_is_refused_without_the_substituted_value() {
    let fixture = RuntimeFixture::new();
    let lookup = |name: &str| match name {
        "BREG_RUNTIME_CONFIG_CANARY" => Some(EXPANDED_CANARY.to_owned()),
        other => env_lookup(other),
    };
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        &format!("  root: {}\n", fixture.package_root.display()),
        &format!(
            "  root: {}\n  trustAnchorPath: ${{BREG_RUNTIME_CONFIG_CANARY}}\n",
            fixture.package_root.display()
        ),
    );
    let error = parse_runtime_config_with_env(&raw, lookup, PRODUCTION_POSTURE)
        .expect_err("an unknown package key is refused after substitution");
    assert_eq!(
        reader_refusal(&error),
        ("config.unknown-key", "/package/trustAnchorPath")
    );
    let message = error.to_string();
    assert!(message.contains("`trustAnchorPath`"), "{message}");
    assert!(!message.contains(EXPANDED_CANARY), "{message}");
}

/// An unknown key that holds an unset variable is refused by substitution,
/// which names the variable to set and never a value.
#[test]
fn an_unknown_package_key_holding_an_unset_variable_is_refused_as_an_expansion_error() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        &format!("  root: {}\n", fixture.package_root.display()),
        &format!(
            "  root: {}\n  trustAnchorPath: ${{BREG_RUNTIME_CONFIG_UNSET_ANCHOR}}\n",
            fixture.package_root.display()
        ),
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("an unset variable in an unknown package key is refused");
    assert_eq!(
        reader_refusal(&error),
        ("config.substitution", "/package/trustAnchorPath")
    );
    let message = error.to_string();
    assert!(
        message.contains("BREG_RUNTIME_CONFIG_UNSET_ANCHOR"),
        "{message}"
    );
}

/// Every reader refusal carries the reader's code and the JSON Pointer of the
/// value it is about, and none repeats the value it refused, not even one
/// substituted from the environment.
#[test]
fn a_document_refusal_names_its_field_and_never_echoes_the_refused_value() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let lookup = |name: &str| match name {
        "BREG_RUNTIME_CONFIG_CANARY" => Some(EXPANDED_CANARY.to_owned()),
        other => env_lookup(other),
    };
    let audit_path = format!(
        "  path: {}\n",
        fixture.path("audit").join("audit.jsonl").display()
    );
    for (from, to, (code, path), value) in [
        (
            "    maximumConnections: 4\n".to_owned(),
            "    maximumConnections: .nan\n".to_owned(),
            ("yaml.ambiguous-number", "/database/pool/maximumConnections"),
            ".nan",
        ),
        (
            "  bind: 127.0.0.1:8080\n".to_owned(),
            "  bind: !canary runtime-tagged-canary\n".to_owned(),
            ("yaml.tag", "/listener/bind"),
            "runtime-tagged-canary",
        ),
        (
            audit_path.clone(),
            format!("{audit_path}  destination: ${{BREG_RUNTIME_CONFIG_CANARY}}\n"),
            ("config.unknown-variant", "/audit/destination"),
            EXPANDED_CANARY,
        ),
        (
            audit_path.clone(),
            format!("{audit_path}  rotateBytes: 18446744073709551615\n"),
            ("config.out-of-range", "/audit/rotateBytes"),
            "18446744073709551615",
        ),
        (
            "  maximumAgeSeconds: 300\n".to_owned(),
            "  maximumAgeSeconds: 300\n  runtimeMemberCanary: runtime-value-canary\n".to_owned(),
            ("config.unknown-key", "/cursor/runtimeMemberCanary"),
            "runtime-value-canary",
        ),
    ] {
        assert!(base.contains(&from), "fixture holds {from}");
        let raw = base.replace(&from, &to);
        let error = parse_runtime_config_with_env(&raw, lookup, PRODUCTION_POSTURE)
            .expect_err("a document the runtime cannot read is refused");
        assert_eq!(reader_refusal(&error), (code, path), "{error:?}");
        let rendered = format!("{error:?} {error} {}", error.render_human(None));
        assert!(!rendered.contains(value), "{path}: {rendered}");
    }
}

#[test]
fn a_runtime_file_that_is_not_utf8_is_refused_naming_the_encoding() {
    let fixture = RuntimeFixture::new();
    let config_path = fixture.path("runtime.yaml");
    let mut bytes = valid_runtime(&fixture.secret_root, &fixture.package_root).into_bytes();
    bytes.extend_from_slice(b"# \xff\xfe\n");
    fs::write(&config_path, bytes).expect("runtime config writes");
    let error = load_runtime_config_with_env(&config_path, env_lookup, PRODUCTION_POSTURE)
        .expect_err("a runtime file that is not UTF-8 is refused");
    assert_eq!(reader_refusal(&error), ("yaml.not-utf8", ""));
    assert!(error.to_string().contains("UTF-8"), "{error}");
}

#[test]
fn an_instance_id_outside_the_event_source_grammar_is_refused_naming_the_key() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for instance_id in [
        "Registry-Primary",
        "1-registry",
        "registry primary",
        &"r".repeat(65),
    ] {
        let raw = base.replace(
            "instanceId: registry-primary",
            &format!("instanceId: \"{instance_id}\""),
        );
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("an instance id outside the grammar is refused");
        assert_eq!(
            error,
            RuntimeConfigError::InvalidInstanceId,
            "{instance_id}"
        );
        assert_eq!(code_of(&error), "breg.runtime.invalid-instance-id");
        assert_eq!(path_of(&error), "/identity/instanceId");
        assert!(!error.to_string().contains(instance_id));
        assert!(error.to_string().contains("set identity.instanceId"));
    }
    let longest = "r".repeat(64);
    let config = parse_runtime_config_with_env(
        &base.replace(
            "instanceId: registry-primary",
            &format!("instanceId: {longest}"),
        ),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("an instance id at the grammar bound is accepted");
    assert_eq!(config.identity().instance_id(), longest);
}

#[test]
fn retired_database_initialization_environment_names_the_replacement() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("  environment: production\n", "  environment: local\n");
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("an environment label does not declare posture");
    assert_eq!(config.identity().environment(), "local");

    let old = raw.replace(
        "  environment: local\n",
        concat!(
            "  environment: local\n",
            "  databaseInitializationEnvironment: local\n"
        ),
    );
    let error = parse_runtime_config_with_env(&old, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the retired key is refused");
    let diagnostics = error.diagnostics(None);
    assert!(diagnostics.iter().any(|diagnostic| {
        diagnostic.path == "/identity/databaseInitializationEnvironment"
            && diagnostic.suggested_action.contains(
                "Delete identity.databaseInitializationEnvironment. If it said local, recreate the development database and apply the package with development declared.",
            )
    }), "{diagnostics:?}");
}

#[test]
fn governed_unknown_keys_are_refused_before_they_become_runtime() {
    let fixture = RuntimeFixture::new();
    let mut raw = valid_runtime(&fixture.secret_root, &fixture.package_root);
    raw.push_str("entities: []\n");
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("governed key refused");
    assert_eq!(reader_refusal(&error), ("config.unknown-key", "/entities"));
}

#[test]
fn review_authorities_accept_one_refreshing_or_static_credential() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let refreshing = format!(
        "{base}reviewAuthorities:\n  casework-a:\n    endpoint: https://casework.example/reviews/\n    profile: producer\n    producerId: registry-producer\n    recoveryDays: 7\n    privateKeyJwt:\n      tokenEndpoint: https://issuer.example/oauth2/token\n      clientIdRef: secret:file/review-producer-client-id\n      clientAssertionKeyRef: secret:file/review-producer-private-jwk\n      assertionAudience: https://issuer.example\n      resource: urn:casework:primary\n      scopes: [casework:reviews:request]\n"
    );
    parse_runtime_config_with_env(&refreshing, env_lookup, PRODUCTION_POSTURE)
        .expect("a refreshing review producer credential is accepted");
    let opaque = refreshing.replace(
        "    privateKeyJwt:\n      tokenEndpoint: https://issuer.example/oauth2/token\n      clientIdRef: secret:file/review-producer-client-id\n      clientAssertionKeyRef: secret:file/review-producer-private-jwk\n      assertionAudience: https://issuer.example\n      resource: urn:casework:primary\n      scopes: [casework:reviews:request]\n",
        "    tokenRef: secret:file/opaque-review-token\n",
    );
    parse_runtime_config_with_env(&opaque, env_lookup, PRODUCTION_POSTURE)
        .expect("an explicitly supplied opaque token remains supported");

    assert_eq!(
        refusal(
            parse_runtime_config_with_env(
                &refreshing.replace("    profile: producer\n", ""),
                env_lookup,
                PRODUCTION_POSTURE
            )
            .expect_err("a missing Casework profile is refused")
        ),
        READER
    );
    for invalid in [
        refreshing.replace("    profile: producer\n", "    profile: ''\n"),
        refreshing.replace(
            "    profile: producer\n",
            &format!("    profile: {}\n", "x".repeat(129)),
        ),
    ] {
        assert_eq!(
            parse_runtime_config_with_env(&invalid, env_lookup, PRODUCTION_POSTURE)
                .expect_err("a missing or invalid Casework profile is refused"),
            RuntimeConfigError::InvalidBinding
        );
    }

    for invalid in [
        refreshing.replace(
            "    privateKeyJwt:\n",
            "    tokenRef: secret:file/opaque-review-token\n    privateKeyJwt:\n",
        ),
        refreshing.replace(
            "    privateKeyJwt:\n      tokenEndpoint: https://issuer.example/oauth2/token\n      clientIdRef: secret:file/review-producer-client-id\n      clientAssertionKeyRef: secret:file/review-producer-private-jwk\n      assertionAudience: https://issuer.example\n      resource: urn:casework:primary\n      scopes: [casework:reviews:request]\n",
            "",
        ),
        refreshing.replace(
            "      scopes: [casework:reviews:request]\n",
            "      scopes: []\n",
        ),
        refreshing.replace(
            "      resource: urn:casework:primary\n",
            "      resource: not-a-resource\n",
        ),
    ] {
        assert_eq!(
            parse_runtime_config_with_env(&invalid, env_lookup, PRODUCTION_POSTURE)
                .expect_err("ambiguous or incomplete authority credentials are refused"),
            RuntimeConfigError::InvalidBinding
        );
    }
}

#[test]
fn review_authority_recovery_days_match_the_casework_bound() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let authority = |recovery_days| {
        format!(
            "{base}reviewAuthorities:\n  casework-a:\n    endpoint: https://casework.example/reviews/\n    profile: producer\n    producerId: registry-producer\n    recoveryDays: {recovery_days}\n    tokenRef: secret:file/opaque-review-token\n"
        )
    };

    parse_runtime_config_with_env(&authority(91), env_lookup, PRODUCTION_POSTURE)
        .expect("a recovery window above the former local ceiling is accepted");
    parse_runtime_config_with_env(&authority(3_650), env_lookup, PRODUCTION_POSTURE)
        .expect("the Casework recovery ceiling is accepted");
    for recovery_days in [0, 3_651] {
        let error = parse_runtime_config_with_env(
            &authority(recovery_days),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect_err("a recovery window outside the Casework bound is refused");
        assert_eq!(
            reader_refusal(&error),
            (
                "config.out-of-range",
                "/reviewAuthorities/casework-a/recoveryDays"
            )
        );
    }
}

#[test]
fn review_authority_completion_recipient_accepts_the_shared_byte_bound() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let recipient = "x".repeat(256);
    let valid = format!(
        "{base}reviewAuthorities:\n  casework-a:\n    endpoint: https://casework.example/reviews/\n    profile: producer\n    producerId: registry-producer\n    recoveryDays: 7\n    tokenRef: secret:file/opaque-review-token\n    completion:\n      hmacSha256KeyRef: secret:file/review-completion-key\n      recipientBinding: {recipient}\n"
    );
    parse_runtime_config_with_env(&valid, env_lookup, PRODUCTION_POSTURE)
        .expect("a completion recipient at the shared byte bound is accepted");

    let over_bound = valid.replace(&recipient, &"x".repeat(257));
    assert_eq!(
        parse_runtime_config_with_env(&over_bound, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a completion recipient over the shared byte bound is refused"),
        RuntimeConfigError::InvalidBinding
    );

    let non_ascii = valid.replace(&recipient, "récepteur");
    assert_eq!(
        parse_runtime_config_with_env(&non_ascii, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a completion recipient outside visible ASCII is refused"),
        RuntimeConfigError::InvalidBinding
    );
}

/// `base` with its listener block replaced by `bind` and the placement lines
/// in `placement`.
fn with_listener(base: &str, bind: &str, placement: &str) -> String {
    let block = "listener:\n  bind: 127.0.0.1:8080\n  tlsTermination: loopback-plaintext\n";
    assert!(base.contains(block), "the baseline states its placement");
    base.replace(block, &format!("listener:\n  bind: {bind}\n{placement}"))
}

/// The errors of the offline check and the deciding refusal of startup for
/// one runtime file, under `posture`.
fn listener_answers(
    fixture: &RuntimeFixture,
    source: &str,
    posture: registry_platform_config::DeclaredPosture,
) -> (
    Vec<registry_platform_yaml::Diagnostic>,
    Result<registry_breg::runtime_config::RuntimeConfig, RuntimeConfigError>,
) {
    let path = fixture.path("runtime-listener.yaml");
    fs::write(&path, source).expect("runtime fixture writes");
    let errors = check_runtime_config(&path, false, None, posture)
        .diagnostics
        .into_iter()
        .filter(|diagnostic| diagnostic.severity == registry_platform_yaml::Severity::Error)
        .collect();
    (errors, load_runtime_config(&path, posture))
}

#[test]
fn a_listener_address_its_placement_does_not_allow_is_refused() {
    const UPSTREAM: &str = "  tlsTermination: operator-controlled-upstream\n";
    const CONTAINER: &str =
        "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n";
    const PLAINTEXT: &str = "  tlsTermination: loopback-plaintext\n";
    const DEVELOPMENT: &str = "  tlsTermination: development-loopback\n";
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (bind, placement) in [
        ("8.8.8.8:8080", UPSTREAM),
        ("8.8.8.8:8080", CONTAINER),
        ("0.0.0.0:8080", UPSTREAM),
        ("\"[::]:8080\"", UPSTREAM),
        ("10.0.0.8:8080", PLAINTEXT),
        ("10.0.0.8:8080", DEVELOPMENT),
        ("0.0.0.0:8080", PLAINTEXT),
        ("0.0.0.0:8080", DEVELOPMENT),
    ] {
        let source = with_listener(&base, bind, placement);
        for posture in [PRODUCTION_POSTURE, DEVELOPMENT_POSTURE] {
            let (errors, loaded) = listener_answers(&fixture, &source, posture);
            let [checked] = errors.as_slice() else {
                panic!("one error for {bind} {placement:?} {posture:?}: {errors:?}");
            };
            assert_eq!(
                (checked.code.as_str(), checked.path.as_str()),
                ("breg.runtime.public-bind", "/listener/bind"),
                "{bind} {placement:?} {posture:?}"
            );
            // The bind value sits on the third line of the block.
            let position = checked.source.as_ref().expect("the finding has a source");
            assert_eq!((position.line, position.column), (Some(5), Some(9)));
            assert!(checked.message.contains("tlsTermination"));
            assert!(checked.suggested_action.contains("container-private"));
            assert!(!checked.message.contains(bind.trim_matches('"')));

            let refused = loaded.expect_err("startup refuses the address");
            assert_eq!(
                (code_of(&refused), path_of(&refused)),
                (checked.code.clone(), checked.path.clone()),
                "{bind} {placement:?} {posture:?}"
            );
        }
    }
}

#[test]
fn a_listener_without_tls_termination_is_refused_at_the_listener() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let source = with_listener(&base, "127.0.0.1:8080", "");
    for posture in [PRODUCTION_POSTURE, DEVELOPMENT_POSTURE] {
        let (errors, loaded) = listener_answers(&fixture, &source, posture);
        let refused = loaded.expect_err("startup refuses the missing member");
        assert_eq!(
            reader_refusal(&refused),
            ("config.missing-key", "/listener")
        );
        let checked = errors
            .iter()
            .find(|error| error.code == "config.missing-key")
            .unwrap_or_else(|| panic!("the check reports the missing member: {errors:?}"));
        assert_eq!(checked.path, "/listener");
        assert!(checked.message.contains("`tlsTermination`"), "{checked:?}");
        let position = checked.source.as_ref().expect("the finding has a source");
        assert!(position.line.is_some(), "{checked:?}");
    }
}

#[test]
fn each_allowed_listener_placement_loads_and_passes_the_check() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (bind, placement) in [
        ("127.0.0.1:8080", "  tlsTermination: loopback-plaintext\n"),
        ("127.0.0.1:8080", "  tlsTermination: development-loopback\n"),
        (
            "10.0.0.8:8080",
            "  tlsTermination: operator-controlled-upstream\n",
        ),
        (
            "0.0.0.0:8080",
            "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
        ),
    ] {
        let source = with_listener(&base, bind, placement);
        for posture in [PRODUCTION_POSTURE, DEVELOPMENT_POSTURE] {
            let (errors, loaded) = listener_answers(&fixture, &source, posture);
            assert!(errors.is_empty(), "{bind} {placement:?}: {errors:?}");
            let config = loaded.unwrap_or_else(|error| panic!("{bind} {placement:?}: {error:?}"));
            assert_eq!(config.listener().bind(), bind.parse().unwrap());
        }
    }
}

#[test]
fn a_development_loopback_listener_relaxes_nothing_else() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let source = with_listener(
        &base,
        "127.0.0.1:8080",
        "  tlsTermination: development-loopback\n  publicOrigin: http://127.0.0.1:8080\n",
    );
    let (errors, loaded) = listener_answers(&fixture, &source, PRODUCTION_POSTURE);
    let codes = errors
        .iter()
        .map(|error| error.code.as_str())
        .collect::<Vec<_>>();
    assert_eq!(codes, ["breg.posture.http-public-origin"]);
    assert_eq!(
        code_of(&loaded.expect_err("production refuses the origin")),
        "breg.posture.http-public-origin"
    );
}

#[test]
fn an_expression_in_a_listener_placement_member_defers_the_bind_refusal() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    // Each file is refused with the value the check stands in for the
    // expression, which the environment may fill with another.
    for (bind, placement) in [
        (
            "${LISTEN}",
            "  tlsTermination: loopback-plaintext\n  networkExposure: container-private\n",
        ),
        ("0.0.0.0:8080", "  tlsTermination: ${TLS}\n"),
        (
            "0.0.0.0:8080",
            "  tlsTermination: operator-controlled-upstream\n  networkExposure: ${EXPOSURE}\n",
        ),
    ] {
        let (path, source) = (
            fixture.path("runtime-deferred.yaml"),
            with_listener(&base, bind, placement),
        );
        fs::write(&path, source).expect("runtime fixture writes");
        let diagnostics = check_runtime_config(&path, false, None, PRODUCTION_POSTURE).diagnostics;
        assert!(
            diagnostics
                .iter()
                .all(|diagnostic| diagnostic.severity != registry_platform_yaml::Severity::Error),
            "{bind} {placement:?}: {diagnostics:?}"
        );
        assert!(
            diagnostics.iter().any(|diagnostic| {
                diagnostic.code == registry_platform_config::INCOMPLETE_CODE
                    && diagnostic.path == "/listener"
            }),
            "the check says it stopped for {bind} {placement:?}: {diagnostics:?}"
        );
    }
}

#[test]
fn listener_expressions_do_not_stop_the_offline_check() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (bind, placement) in [
        (
            "${LISTEN}",
            "  tlsTermination: ${TLS}\n  networkExposure: ${EXPOSURE}\n",
        ),
        ("${LISTEN}", "  tlsTermination: loopback-plaintext\n"),
        ("10.0.0.8:8080", "  tlsTermination: ${TLS}\n"),
        (
            "0.0.0.0:8080",
            "  tlsTermination: ${TLS}\n  networkExposure: container-private\n",
        ),
    ] {
        let path = fixture.path("runtime-deferred.yaml");
        fs::write(&path, with_listener(&base, bind, placement)).expect("runtime fixture writes");
        let diagnostics = check_runtime_config(&path, false, None, PRODUCTION_POSTURE).diagnostics;
        assert!(
            diagnostics.iter().all(|diagnostic| diagnostic.severity
                != registry_platform_yaml::Severity::Error
                && diagnostic.code != registry_platform_config::INCOMPLETE_CODE),
            "each member has a value that decodes for {bind} {placement:?}: {diagnostics:?}"
        );
    }
}

#[test]
fn metrics_listener_is_absent_by_default_and_optional() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let config = parse_runtime_config_with_env(&base, env_lookup, PRODUCTION_POSTURE)
        .expect("baseline runtime parses");
    assert!(
        config.metrics_listener().is_none(),
        "no metrics surface exists unless the operator names one"
    );

    let configured = format!("{base}metricsListener:\n  bind: 127.0.0.1:9100\n");
    let config = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
        .expect("private metrics listener");
    let listener = config.metrics_listener().expect("listener is configured");
    assert_eq!(listener.bind(), "127.0.0.1:9100".parse().unwrap());
    assert!(
        !format!("{listener:?}").contains("9100"),
        "bind stays redacted"
    );
}

#[test]
fn metrics_listener_refuses_public_unspecified_and_ephemeral_bindings() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for bind in ["localhost:9100", "127.0.0.1"] {
        let configured = format!("{base}metricsListener:\n  bind: {bind}\n");
        let error = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a metrics binding that is not a numeric socket address is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.invalid-value", "/metricsListener/bind"),
            "binding {bind} refused"
        );
    }
    for (bind, cause) in [
        ("0.0.0.0:9100", MetricsBindError::Unspecified),
        ("8.8.8.8:9100", MetricsBindError::NotPrivate),
        ("\"[::]:9100\"", MetricsBindError::Unspecified),
        ("127.0.0.1:0", MetricsBindError::PortZero),
    ] {
        let configured = format!("{base}metricsListener:\n  bind: {bind}\n");
        let error = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .expect_err("non-private metrics binding is refused");
        assert_eq!(
            error,
            RuntimeConfigError::InvalidMetricsListener(cause),
            "binding {bind} refused"
        );
        assert_eq!(path_of(&error), "/metricsListener");
        assert_eq!(code_of(&error), "breg.runtime.invalid-metrics-listener");
    }
}

#[test]
fn metrics_listener_container_private_permits_the_wildcard_only_when_declared() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let configured = format!(
        "{base}metricsListener:\n  bind: 0.0.0.0:9100\n  networkExposure: container-private\n"
    );
    let config = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
        .expect("container-private permits the wildcard");
    assert_eq!(
        config.metrics_listener().expect("configured").bind(),
        "0.0.0.0:9100".parse().unwrap()
    );
    for exposure in ["", "  networkExposure: private-address\n"] {
        let configured = format!("{base}metricsListener:\n  bind: 0.0.0.0:9100\n{exposure}");
        assert_eq!(
            parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
                .expect_err("the wildcard needs the declaration"),
            RuntimeConfigError::InvalidMetricsListener(MetricsBindError::Unspecified)
        );
    }
    // Container-private permits the wildcard and nothing else.
    for (bind, cause) in [
        ("8.8.8.8:9100", MetricsBindError::NotPrivate),
        ("169.254.1.1:9100", MetricsBindError::LinkLocal),
        ("0.0.0.0:0", MetricsBindError::PortZero),
        (
            "0.0.0.0:8080",
            MetricsBindError::OverlapsServedSocket("listener"),
        ),
    ] {
        let configured = format!(
            "{base}metricsListener:\n  bind: {bind}\n  networkExposure: container-private\n"
        );
        assert_eq!(
            parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
                .expect_err("still refused under container-private"),
            RuntimeConfigError::InvalidMetricsListener(cause),
            "{bind}"
        );
    }
}

#[test]
fn metrics_listener_refuses_shared_registry_binding() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    // Same address as the Registry listener itself, and the dual-stack
    // wildcard equivalent of it.
    for (bind, cause) in [
        (
            "127.0.0.1:8080",
            MetricsBindError::OverlapsServedSocket("listener"),
        ),
        // The wildcard is refused before the overlap is considered.
        ("\"[::]:8080\"", MetricsBindError::Unspecified),
    ] {
        let configured = format!("{base}metricsListener:\n  bind: {bind}\n");
        assert_eq!(
            parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
                .expect_err("shared binding is refused"),
            RuntimeConfigError::InvalidMetricsListener(cause)
        );
    }
    // An IPv6 wildcard Registry listener also covers the IPv4 metrics port
    // on hosts that create dual-stack sockets.
    let wildcard = with_listener(
        &base,
        "\"[::]:8080\"",
        "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
    );
    let configured = format!("{wildcard}metricsListener:\n  bind: 127.0.0.1:8080\n");
    assert_eq!(
        parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .expect_err("dual-stack overlap is refused"),
        RuntimeConfigError::InvalidMetricsListener(MetricsBindError::OverlapsServedSocket(
            "listener"
        ))
    );
}

#[test]
fn metrics_listener_refusal_names_its_cause_and_remedy() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let refusal = |bind: &str| {
        let configured = format!("{base}metricsListener:\n  bind: {bind}\n");
        let error = parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
            .expect_err("the metrics binding is refused");
        error.diagnostics(None).remove(0)
    };
    let public = refusal("8.8.8.8:9100");
    assert!(
        public.message.contains("must be loopback or private"),
        "{}",
        public.message
    );
    assert!(
        public
            .suggested_action
            .contains("keep metrics off public addresses"),
        "{}",
        public.suggested_action
    );
    assert!(
        !public.suggested_action.contains("container-private"),
        "{}",
        public.suggested_action
    );
    let port_zero = refusal("127.0.0.1:0");
    assert!(
        port_zero.suggested_action.contains("non-zero port"),
        "{}",
        port_zero.suggested_action
    );
    assert!(!port_zero.suggested_action.contains("container-private"));
    let wildcard = refusal("0.0.0.0:9100");
    assert!(
        wildcard
            .suggested_action
            .contains("metricsListener.networkExposure: container-private"),
        "{}",
        wildcard.suggested_action
    );
}

#[test]
fn metrics_listener_refuses_unknown_members() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let configured = format!("{base}metricsListener:\n  bind: 127.0.0.1:9100\n  labels: none\n");
    assert_eq!(
        refusal(
            parse_runtime_config_with_env(&configured, env_lookup, PRODUCTION_POSTURE)
                .expect_err("unknown metrics member is refused")
        ),
        READER
    );
}

/// The offline check of a runtime file whose `metricsListener` follows `base`
/// and whose `listener.bind` is replaced by `listener_bind`.
fn check_metrics_listener_file(
    fixture: &RuntimeFixture,
    listener_bind: &str,
    metrics: &str,
) -> Vec<registry_platform_yaml::Diagnostic> {
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("bind: 127.0.0.1:8080", &format!("bind: {listener_bind}"));
    let path = fixture.path("runtime-metrics.yaml");
    fs::write(&path, format!("{base}metricsListener:\n{metrics}")).expect("runtime fixture writes");
    check_runtime_config(&path, false, None, PRODUCTION_POSTURE).diagnostics
}

#[test]
fn a_deferred_network_exposure_does_not_stop_the_offline_check() {
    let fixture = RuntimeFixture::new();
    let diagnostics = check_metrics_listener_file(
        &fixture,
        "127.0.0.1:8080",
        "  bind: 127.0.0.1:9100\n  networkExposure: ${METRICS_EXPOSURE}\n",
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.severity != registry_platform_yaml::Severity::Error
                && diagnostic.code != registry_platform_config::INCOMPLETE_CODE),
        "a deferred exposure reads as private-address, not as an undecodable value: {diagnostics:?}"
    );
}

#[test]
fn a_deferred_listener_bind_defers_only_the_metrics_overlap_check() {
    let fixture = RuntimeFixture::new();
    // The wildcard overlaps the stand-in the deferred listener bind reads as,
    // which says nothing about the file.
    let diagnostics = check_metrics_listener_file(
        &fixture,
        "${LISTEN}",
        "  bind: 0.0.0.0:8080\n  networkExposure: container-private\n",
    );
    assert!(
        diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != "breg.runtime.invalid-metrics-listener"),
        "the overlap is not judged against a stand-in: {diagnostics:?}"
    );
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == registry_platform_config::INCOMPLETE_CODE),
        "the check says it stopped: {diagnostics:?}"
    );
    // A bind that is refused on its own is still a definite refusal.
    let diagnostics = check_metrics_listener_file(&fixture, "${LISTEN}", "  bind: 8.8.8.8:9100\n");
    assert!(
        diagnostics
            .iter()
            .any(|diagnostic| diagnostic.code == "breg.runtime.invalid-metrics-listener"),
        "the address refusal does not wait for the listener: {diagnostics:?}"
    );
}

/// Every bound, attempt timeout, and retention member is read under the
/// shared spelling, and the spelling it replaced is refused with the key to
/// write instead.
#[test]
fn bounds_timeouts_and_retention_are_read_under_the_shared_spellings() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace(
            "      attemptTimeoutMilliseconds: 5000\n",
            "      attemptTimeoutMilliseconds: 5001\n",
        )
        .replace(
            "  retentionDays: 90\ncursor:\n",
            "  retentionDays: 7\ncursor:\n",
        );
    let current = format!(
        "{base}fieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: /run/transit/proxy.sock\n    mount: transit\n    keyName: breg-field-dek\n    attemptTimeoutMilliseconds: 5002\n\
         attachmentStorage:\n  type: s3\n  url: https://storage.example\n  bucket: test-bucket\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n  attemptTimeoutMilliseconds: 5003\n\
         attachmentVerification:\n  type: http\n  url: https://scanner.example/verify\n  policyId: scanner-rules-v1\n  authorizationRef: secret:file/verifier-token\n  attemptTimeoutMilliseconds: 5004\n"
    );
    parse_runtime_config_with_env(&current, env_lookup, PRODUCTION_POSTURE)
        .expect("the shared spellings are read");

    for (current_line, retired_line, pointer, replacement) in [
        (
            "maximumConnections: 4",
            "maxSize: 4",
            "/database/pool/maxSize",
            "database.pool.maximumConnections",
        ),
        (
            "maximumTokenLifetimeSeconds: 300",
            "maxTokenLifetimeSeconds: 300",
            "/authentication/oidc/issuers/primary/maxTokenLifetimeSeconds",
            "authentication.oidc.issuers.ISSUER_ID.maximumTokenLifetimeSeconds",
        ),
        (
            "maximumDocumentBytes: 65536",
            "maxDocumentBytes: 65536",
            "/authentication/oidc/issuers/primary/jwksCache/maxDocumentBytes",
            "authentication.oidc.issuers.ISSUER_ID.jwksCache.maximumDocumentBytes",
        ),
        (
            "attemptTimeoutMilliseconds: 5001",
            "requestTimeoutMilliseconds: 5001",
            "/authentication/oidc/issuers/primary/jwksCache/requestTimeoutMilliseconds",
            "authentication.oidc.issuers.ISSUER_ID.jwksCache.attemptTimeoutMilliseconds",
        ),
        (
            "retentionDays: 7",
            "retainDays: 7",
            "/audit/retainDays",
            "audit.retentionDays",
        ),
        (
            "maximumAgeSeconds: 300",
            "maxAgeSeconds: 300",
            "/cursor/maxAgeSeconds",
            "cursor.maximumAgeSeconds",
        ),
        (
            "attemptTimeoutMilliseconds: 5002",
            "timeoutMilliseconds: 5002",
            "/fieldEncryption/provider/timeoutMilliseconds",
            "fieldEncryption.provider.attemptTimeoutMilliseconds",
        ),
        (
            "attemptTimeoutMilliseconds: 5003",
            "timeoutMilliseconds: 5003",
            "/attachmentStorage/timeoutMilliseconds",
            "attachmentStorage.attemptTimeoutMilliseconds",
        ),
        (
            "attemptTimeoutMilliseconds: 5004",
            "timeoutMilliseconds: 5004",
            "/attachmentVerification/timeoutMilliseconds",
            "attachmentVerification.attemptTimeoutMilliseconds",
        ),
    ] {
        assert_eq!(current.matches(current_line).count(), 1, "{current_line}");
        let retired = current.replace(current_line, retired_line);
        let error = parse_runtime_config_with_env(&retired, env_lookup, PRODUCTION_POSTURE)
            .expect_err("the replaced spelling is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.removed-key", pointer),
            "{retired_line}"
        );
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(rendered.contains(replacement), "{rendered}");
    }
}

/// Task-grant claim names are the fixed `registry_*` names Casework and the
/// exchange issuer write, so the block that renamed them is refused with the
/// edit to make, even when it spells every default.
#[test]
fn a_contextual_claim_name_block_is_refused_as_removed() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let claims = "    principal: registry_principal\n    purpose: registry_purpose\n";
    let contextual = base.replace(
        claims,
        &format!(
            "{claims}    contextual:\n      actorKind: registry_actor_kind\n      purpose: registry_purpose\n      grantId: registry_grant_id\n      grantSourceIssuer: registry_grant_source_issuer\n      grantClient: registry_grant_client\n      grantResource: registry_grant_resource\n      grantExp: registry_grant_exp\n      grantBounds: registry_grant_bounds\n      approver: registry_approver\n"
        ),
    );
    assert_ne!(contextual, base, "the contextual block is written");
    let error = parse_runtime_config_with_env(&contextual, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the removed block is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.removed-key",
            "/authentication/authorityClaims/contextual"
        )
    );
    let rendered = format!("{error} {}", error.render_human(None));
    assert!(rendered.contains("registry_grant_id"), "{rendered}");
}

/// CFG-ID-7: each union of the runtime file names its variant in a `type`
/// member, and the variant words are kebab-case. The `kind` member an earlier
/// release read is refused with the member to write instead.
#[test]
fn a_map_key_is_read_as_the_identifier_its_member_names() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let claims = "    principal: registry_principal\n    purpose: registry_purpose\n";
    let with_actors = |key: &str| {
        base.replace(
            claims,
            &format!("{claims}    trustedActors:\n      {key}: gateway-actor\n"),
        )
    };
    let with_issuers = |key: &str| {
        base.replace(
            "revokedKeyIds: [denied-kid]",
            &format!(
                "revokedKeyIds: [denied-kid]\n        assertionIssuers:\n          {key}:\n            - https://issuer-a.example"
            ),
        )
    };
    let with_destination = |key: &str| {
        runtime_with_event_destinations(
            &fixture,
            &event_destination_binding(
                "case-operations",
                "https://events.example/",
                "/hooks/registry",
                "secret:file/event-hmac-key",
                4_000,
                4,
            ),
        )
        .replace("    case-operations:\n", &format!("    {key}:\n"))
    };

    // A client identifier another system issues is kept exactly as written.
    let urn = "urn:example:client:Gateway_1";
    for raw in [
        with_actors(urn),
        with_issuers(urn),
        with_destination("case_operations-2"),
    ] {
        parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).expect("the keys read");
    }

    // An event destination is named by a local identifier this file defines.
    for key in ["Case-operations", "2nd", "case.operations", &"c".repeat(65)] {
        let error =
            parse_runtime_config_with_env(&with_destination(key), env_lookup, PRODUCTION_POSTURE)
                .expect_err("a destination key that is not a local identifier is refused");
        let (code, pointer) = reader_refusal(&error);
        assert_eq!(code, "config.invalid-value", "{key}");
        assert!(pointer.starts_with("/destinations/hooks"), "{pointer}");
    }

    // A client key is an external identifier: 1 to 512 characters, none of
    // them a control character. The shared reader refuses a control
    // character in any mapping key before the member is decoded.
    let long = "c".repeat(513);
    for (raw, member) in [
        (
            with_actors("\"gateway\\u0001client\""),
            "/authentication/authorityClaims/trustedActors",
        ),
        (
            with_issuers("\"gateway\\u0001client\""),
            "/authentication/oidc/issuers/primary/assertionIssuers",
        ),
    ] {
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a client key with a control character is refused");
        let (code, pointer) = reader_refusal(&error);
        assert_eq!(code, "yaml.control-character", "{member}");
        assert!(pointer.starts_with(member), "{member}");
    }
    let error = parse_runtime_config_with_env(&with_actors(&long), env_lookup, PRODUCTION_POSTURE)
        .expect_err("an over-long trustedActors client key is refused");
    let (code, pointer) = reader_refusal(&error);
    assert_eq!(code, "config.invalid-value");
    assert!(pointer.starts_with("/authentication/authorityClaims/trustedActors"));
    let error = parse_runtime_config_with_env(&with_issuers(&long), env_lookup, PRODUCTION_POSTURE)
        .expect_err("an over-long assertionIssuers client key is refused");
    assert_eq!(refusal(error), Refusal::Runtime(invalid_oidc_in_primary()));
}

#[test]
fn the_issuer_key_source_names_its_variant_in_a_type_member() {
    let fixture = RuntimeFixture::new();
    let current = runtime_with_discovery_source(&fixture);
    parse_runtime_config_with_env(&current, env_lookup, PRODUCTION_POSTURE)
        .expect("the type member is read");

    let retired = current.replace("      type: discovery\n", "      kind: discovery\n");
    assert_ne!(retired, current);
    let error = parse_runtime_config_with_env(&retired, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the kind member is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.removed-key",
            "/authentication/oidc/issuers/primary/jwksSource/kind"
        )
    );
    let rendered = format!("{error} {}", error.render_human(None));
    assert!(
        rendered.contains("authentication.oidc.issuers.ISSUER_ID.jwksSource.type"),
        "{rendered}"
    );
}

#[test]
fn attachment_destinations_are_named_url_and_the_endpoint_key_is_refused() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let current = format!(
        "{base}\nattachmentStorage:\n  type: s3\n  url: https://storage.example\n  bucket: test-bucket\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n\
         attachmentVerification:\n  type: http\n  url: https://scanner.example/verify\n  policyId: scanner-rules-v1\n  authorizationRef: secret:file/verifier-token\n"
    );
    parse_runtime_config_with_env(&current, env_lookup, PRODUCTION_POSTURE)
        .expect("the url member is read");

    for (current_line, retired_line, pointer, replacement) in [
        (
            "  url: https://storage.example\n",
            "  endpoint: https://storage.example\n",
            "/attachmentStorage/endpoint",
            "attachmentStorage.url",
        ),
        (
            "  url: https://scanner.example/verify\n",
            "  endpoint: https://scanner.example/verify\n",
            "/attachmentVerification/endpoint",
            "attachmentVerification.url",
        ),
    ] {
        assert_eq!(current.matches(current_line).count(), 1, "{current_line}");
        let retired = current.replace(current_line, retired_line);
        let error = parse_runtime_config_with_env(&retired, env_lookup, PRODUCTION_POSTURE)
            .expect_err("the endpoint member is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.removed-key", pointer),
            "{retired_line}"
        );
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(rendered.contains(replacement), "{rendered}");
    }
}

#[test]
fn the_endpoint_key_is_an_ordinary_unknown_key_under_variants_without_a_url() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (block, pointer) in [
        (
            "attachmentStorage:\n  type: database\n  endpoint: https://storage.example\n",
            "/attachmentStorage/endpoint",
        ),
        (
            "attachmentVerification:\n  type: disabled\n  endpoint: https://scanner.example/verify\n",
            "/attachmentVerification/endpoint",
        ),
    ] {
        let error = parse_runtime_config_with_env(&format!("{base}\n{block}"), env_lookup, PRODUCTION_POSTURE)
            .expect_err("the endpoint member is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.unknown-key", pointer),
            "{block}"
        );
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(!rendered.contains(".url"), "{rendered}");
    }
}

#[test]
fn a_runtime_union_names_its_variant_in_a_type_member() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let current = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: /run/transit/proxy.sock\n    mount: transit\n    keyName: breg-field-dek\n\
         attachmentStorage:\n  type: s3\n  url: https://storage.example\n  bucket: test-bucket\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n\
         attachmentVerification:\n  type: http\n  url: https://scanner.example/verify\n  policyId: scanner-rules-v1\n  authorizationRef: secret:file/verifier-token\n"
    );
    parse_runtime_config_with_env(&current, env_lookup, PRODUCTION_POSTURE)
        .expect("the type member is read");

    for (current_line, retired_line, pointer, replacement) in [
        (
            "    type: transit\n",
            "    kind: transit\n",
            "/fieldEncryption/provider/kind",
            "fieldEncryption.provider.type",
        ),
        (
            "  type: s3\n",
            "  kind: s3\n",
            "/attachmentStorage/kind",
            "attachmentStorage.type",
        ),
        (
            "  type: http\n",
            "  kind: http\n",
            "/attachmentVerification/kind",
            "attachmentVerification.type",
        ),
    ] {
        assert_eq!(current.matches(current_line).count(), 1, "{current_line}");
        let retired = current.replace(current_line, retired_line);
        let error = parse_runtime_config_with_env(&retired, env_lookup, PRODUCTION_POSTURE)
            .expect_err("the kind member is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.removed-key", pointer),
            "{retired_line}"
        );
        let rendered = format!("{error} {}", error.render_human(None));
        assert!(rendered.contains(replacement), "{rendered}");
    }

    for (block, posture) in [
        ("attachmentStorage: {type: database}\n", PRODUCTION_POSTURE),
        ("attachmentVerification: {type: disabled}\n", PRODUCTION_POSTURE),
        (
            "fieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/breg-field-dek\n",
            DEVELOPMENT_POSTURE,
        ),
    ] {
        parse_runtime_config_with_env(&format!("{base}\n{block}"), env_lookup, posture)
            .unwrap_or_else(|error| panic!("{block}: {error:?}"));
    }

    // The camelCase variant word an earlier release read is not a variant.
    let camel = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: localFile\n    dekRef: secret:file/breg-field-dek\n"
    );
    let error = parse_runtime_config_with_env(&camel, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the camelCase variant word is refused");
    assert_eq!(
        reader_refusal(&error),
        ("config.unknown-variant", "/fieldEncryption/provider/type")
    );
    let rendered = format!("{error} {}", error.render_human(None));
    assert!(rendered.contains("local-file"), "{rendered}");
}

#[test]
fn raw_database_urls_inline_secrets_and_plaintext_posture_are_refused() {
    let fixture = RuntimeFixture::new();
    for replacement in [
        format!(
            "runtimeUrlRef: {}\n  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n  pool:",
            "postgresql://registry_runtime:raw-secret@db.example/registry"
        ),
        "runtimeUrlRef: secret:env/lower_canary\n  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n  pool:".to_owned(),
    ] {
        let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
            .replace(
                "runtimeUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL\n  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n  pool:",
                &replacement,
            );
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("unsafe database material refused");
        assert_eq!(error, RuntimeConfigError::InvalidDatabase);
        let rendered = format!("{error:?} {error} {}", error.render_human(None));
        assert!(!rendered.contains("raw-secret"), "{rendered}");
        assert!(!rendered.contains("lower_canary"), "{rendered}");
    }
    for (member, line) in [
        ("plaintext", "plaintext: true"),
        ("password", "password: inline-secret"),
        (
            "url",
            "url: postgresql://registry_runtime:raw-secret@db.example/registry",
        ),
    ] {
        let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
            "  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n  pool:",
            &format!(
                "  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n  {line}\n  pool:"
            ),
        );
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a removed database member is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.removed-key", format!("/database/{member}").as_str())
        );
        let rendered = format!("{error:?} {error} {}", error.render_human(None));
        assert!(rendered.contains("runtimeUrlRef"), "{rendered}");
        assert!(!rendered.contains("raw-secret"), "{rendered}");
        assert!(!rendered.contains("inline-secret"), "{rendered}");
    }
}

#[test]
fn old_single_database_url_ref_is_refused_by_strict_schema() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace(
            "runtimeUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL\n  migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL\n",
            "urlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL\n",
        );

    assert_eq!(
        refusal(
            parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                .expect_err("legacy single database URL ref is refused")
        ),
        READER
    );
}

#[test]
fn database_role_specific_resolvers_refuse_wrong_role_without_leaking_values() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let config = parse_runtime_config_with_env(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("runtime parses");

    std::env::set_var(
        "BREG_RUNTIME_CONFIG_DATABASE_URL",
        MIGRATION_DATABASE_URL_CANARY,
    );
    let runtime_error = config
        .runtime_database_connection_config()
        .expect_err("migration URL cannot satisfy runtime connection");
    assert_eq!(runtime_error, RuntimeConfigError::InvalidDatabase);
    let rendered = format!("{runtime_error:?} {runtime_error}");
    assert!(!rendered.contains(MIGRATION_DATABASE_URL_CANARY));
    assert!(!rendered.contains("registry_migration"));

    std::env::remove_var("BREG_RUNTIME_CONFIG_DATABASE_URL");
    std::env::set_var(
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        DATABASE_URL_CANARY,
    );
    let migration_error = config
        .migration_database_connection_config()
        .expect_err("runtime URL cannot satisfy migration connection");
    assert_eq!(migration_error, RuntimeConfigError::InvalidDatabase);
    let rendered = format!("{migration_error:?} {migration_error}");
    assert!(!rendered.contains(DATABASE_URL_CANARY));
    assert!(!rendered.contains("registry_runtime"));
    std::env::remove_var("BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL");
}

#[test]
fn migration_database_resolver_uses_only_the_migration_reference() {
    let _guard = environment_lock();
    let fixture = RuntimeFixture::new();
    let config = parse_runtime_config_with_env(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("runtime parses");

    std::env::remove_var("BREG_RUNTIME_CONFIG_DATABASE_URL");
    std::env::set_var(
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        MIGRATION_DATABASE_URL_CANARY,
    );
    let migration_result = config.migration_database_connection_config();
    std::env::remove_var("BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL");
    if let Err(error) = migration_result {
        let rendered = format!("{error:?} {error}");
        assert_ne!(error, RuntimeConfigError::Secret);
        assert!(!rendered.contains(MIGRATION_DATABASE_URL_CANARY));
    }
}

#[test]
fn split_roles_need_structurally_distinct_database_references() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        "migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL",
    );

    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("one database reference for two roles is refused");
    assert_eq!(error, RuntimeConfigError::InvalidDatabase);
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains("BREG_RUNTIME_CONFIG_DATABASE_URL"));
}

#[test]
fn one_role_may_serve_as_runtime_and_migration_role() {
    let fixture = RuntimeFixture::new();
    let single_role = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("runtime: registry_runtime", "runtime: registry_migration");
    let config = parse_runtime_config_with_env(&single_role, env_lookup, PRODUCTION_POSTURE)
        .expect("one role with two database references parses");
    assert_eq!(
        config.database().roles().runtime(),
        config.database().roles().migration()
    );

    let single_reference = single_role.replace(
        "migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        "migrationUrlRef: secret:env/BREG_RUNTIME_CONFIG_DATABASE_URL",
    );
    parse_runtime_config_with_env(&single_reference, env_lookup, PRODUCTION_POSTURE)
        .expect("one role with one database reference parses");
}

#[test]
fn invalid_bounds_roles_paths_and_oidc_inputs_are_refused() {
    let fixture = RuntimeFixture::new();
    let oversized_pool = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("maximumConnections: 4", "maximumConnections: 129");
    let error = parse_runtime_config_with_env(&oversized_pool, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the pool size is bounded");
    assert_eq!(
        reader_refusal(&error),
        ("config.out-of-range", "/database/pool/maximumConnections")
    );
    for (raw, expected) in [
        (
            valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
                "migration: registry_migration",
                "migration: RegistryMigration",
            ),
            RuntimeConfigError::InvalidDatabase,
        ),
        (
            valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
                &fixture.package_root.display().to_string(),
                "relative/package",
            ),
            RuntimeConfigError::InvalidPackage,
        ),
        (
            valid_runtime(&fixture.secret_root, &fixture.package_root)
                .replace("principal: registry_principal", "principal: client_id"),
            RuntimeConfigError::InvalidOidc,
        ),
    ] {
        assert_eq!(
            refusal(
                parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                    .expect_err("invalid runtime refused")
            ),
            expected
        );
    }
}

#[test]
fn allowed_clients_is_written_as_unrestricted_or_as_a_list_of_at_least_one_client() {
    let fixture = RuntimeFixture::new();
    let baseline = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let written = |member: &str| {
        let raw = baseline.replace("        allowedClients: [registry-client]\n", member);
        assert_ne!(raw, baseline);
        raw
    };
    let clients = |raw: &str| {
        parse_runtime_config_with_env(raw, env_lookup, PRODUCTION_POSTURE)
            .map(|config| primary(&config).token_verifier_config().allowed_clients)
            .expect("the client decision is written")
    };

    assert_eq!(clients(&baseline), vec!["registry-client"]);
    assert!(clients(&written("        allowedClients: unrestricted\n")).is_empty());

    let error = parse_runtime_config_with_env(&written(""), env_lookup, PRODUCTION_POSTURE)
        .expect_err("leaving the client decision out is refused");
    assert_eq!(
        reader_refusal(&error),
        ("config.missing-key", "/authentication/oidc/issuers/primary")
    );
    let RuntimeConfigError::Reader(reader) = &error else {
        unreachable!("the shared reader decided this refusal");
    };
    assert!(reader.to_string().contains("allowedClients"), "{reader}");

    for refused in [
        "        allowedClients: []\n",
        "        allowedClients: every-client\n",
        "        allowedClients: \"*\"\n",
    ] {
        let error =
            parse_runtime_config_with_env(&written(refused), env_lookup, PRODUCTION_POSTURE)
                .expect_err("an empty list or another word is not a client decision");
        assert_eq!(
            reader_refusal(&error),
            (
                "config.invalid-value",
                "/authentication/oidc/issuers/primary/allowedClients"
            ),
            "{refused}"
        );
        let RuntimeConfigError::Reader(reader) = &error else {
            unreachable!("the shared reader decided this refusal");
        };
        let message = reader.to_string();
        assert!(
            message.contains("unrestricted, or a list of at least one OAuth client")
                && message.contains("write unrestricted to admit every client"),
            "{message}"
        );
        assert!(!message.contains("every-client"), "{message}");
    }
}

#[test]
fn assertion_issuers_reach_the_verifier_and_stay_out_of_redacted_debug_output() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "revokedKeyIds: [denied-kid]",
        concat!(
            "revokedKeyIds: [denied-kid]\n",
            "        assertionIssuers:\n",
            "          registry-client:\n",
            "            - https://assertion-issuer.example\n",
        ),
    );

    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("assertion issuers parse");
    let oidc = primary(&config);
    let verifier = oidc.token_verifier_config();
    assert_eq!(
        verifier
            .assertion_issuers
            .get("registry-client")
            .map(Vec::as_slice),
        Some(["https://assertion-issuer.example".to_owned()].as_slice())
    );

    let debug = format!("{oidc:?}");
    assert!(debug.contains("assertion_issuers_client_count: 1"));
    assert!(!debug.contains("registry-client"));
    assert!(!debug.contains("https://assertion-issuer.example"));
}

#[test]
fn invalid_assertion_issuer_shapes_are_refused() {
    let fixture = RuntimeFixture::new();
    let baseline = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let insert = |block: &str| {
        baseline.replace(
            "revokedKeyIds: [denied-kid]",
            &format!("revokedKeyIds: [denied-kid]\n{block}"),
        )
    };
    let too_many_clients = {
        let mut block = "        assertionIssuers:\n".to_owned();
        for index in 0..=128 {
            block.push_str(&format!(
                "          registry-client-{index}:\n            - https://issuer.example\n"
            ));
        }
        block
    };
    let too_many_issuers = {
        let mut block = "        assertionIssuers:\n          registry-client:\n".to_owned();
        for index in 0..=128 {
            block.push_str(&format!("            - https://issuer-{index}.example\n"));
        }
        block
    };
    for (name, raw, expected) in [
        (
            "duplicate client key",
            insert(concat!(
                "        assertionIssuers:\n",
                "          registry-client:\n",
                "            - https://issuer-a.example\n",
                "          registry-client:\n",
                "            - https://issuer-b.example\n",
            )),
            READER,
        ),
        (
            "duplicate issuer inside one client's list",
            insert(concat!(
                "        assertionIssuers:\n",
                "          registry-client:\n",
                "            - https://issuer-a.example\n",
                "            - https://issuer-a.example\n",
            )),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
        (
            "empty issuer string",
            insert(concat!(
                "        assertionIssuers:\n",
                "          registry-client:\n",
                "            - \"\"\n",
            )),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
        (
            "empty client key",
            insert(concat!(
                "        assertionIssuers:\n",
                "          \"\":\n",
                "            - https://issuer-a.example\n",
            )),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
        (
            "over-long client key",
            insert(&format!(
                "        assertionIssuers:\n          {}:\n            - https://issuer-a.example\n",
                "c".repeat(513)
            )),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
        (
            "over-long issuer value",
            insert(&format!(
                "        assertionIssuers:\n          registry-client:\n            - https://{}.example\n",
                "i".repeat(513)
            )),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
        (
            "too many client entries",
            insert(&too_many_clients),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
        (
            "too many issuers for one client",
            insert(&too_many_issuers),
            Refusal::Runtime(invalid_oidc_in_primary()),
        ),
    ] {
        assert_eq!(
            refusal(
                parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                    .expect_err("invalid runtime refused")
            ),
            expected,
            "{name}"
        );
    }

    // CFG-EMPTY-2: assertionIssuers restricts which authority each client
    // may exchange from, so an empty mapping is refused; omitting the member
    // is how a file refuses exchanged tokens.
    let error = parse_runtime_config_with_env(
        &insert("        assertionIssuers: {}\n"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("an empty assertion-issuer mapping is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.invalid-value",
            "/authentication/oidc/issuers/primary/assertionIssuers"
        )
    );
    assert!(
        error.render_human(None).contains("omit assertionIssuers"),
        "the refusal names its fix"
    );

    // CFG-EMPTY-2: a listed client names at least one authority. A client
    // that may exchange from none is left out, so `[]` is refused at the
    // client rather than read as a second way to write that.
    let error = parse_runtime_config_with_env(
        &insert(concat!(
            "        assertionIssuers:\n",
            "          registry-client: []\n",
            "          other-client:\n",
            "            - https://issuer-a.example\n",
        )),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("an empty per-client list is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.invalid-value",
            "/authentication/oidc/issuers/primary/assertionIssuers/registry-client"
        )
    );
    let rendered = error.render_human(None);
    assert!(
        rendered.contains("assertion issuer") && rendered.contains("remove the client"),
        "the refusal names its fix: {rendered}"
    );
}

#[test]
fn revoked_key_ids_are_canonical_and_an_empty_list_is_refused() {
    let fixture = RuntimeFixture::new();
    let baseline = valid_runtime(&fixture.secret_root, &fixture.package_root);

    // CFG-EMPTY-2: revokedKeyIds withdraws signing keys, so a list that names
    // none is refused; deleting the member is how a file denies no key.
    let error = parse_runtime_config_with_env(
        &baseline.replace("revokedKeyIds: [denied-kid]", "revokedKeyIds: []"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("an empty denied key list is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.invalid-value",
            "/authentication/oidc/issuers/primary/revokedKeyIds"
        )
    );
    assert!(
        error.render_human(None).contains("delete revokedKeyIds"),
        "the refusal names its fix"
    );

    let omitted = baseline.replace("        revokedKeyIds: [denied-kid]\n", "");
    assert!(!omitted.contains("revokedKeyIds"));
    let config = parse_runtime_config_with_env(&omitted, env_lookup, PRODUCTION_POSTURE)
        .expect("a runtime file with no revokedKeyIds member is accepted");
    let verifier = primary(&config).token_verifier_config();
    assert!(verifier.denied_kids.is_empty());
}

#[test]
fn denied_kids_is_a_value_free_removed_key_with_the_canonical_replacement() {
    let fixture = RuntimeFixture::new();
    let retired = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "revokedKeyIds: [denied-kid]",
        "deniedKids: [retired-key-canary]",
    );
    let error = parse_runtime_config_with_env(&retired, env_lookup, PRODUCTION_POSTURE)
        .expect_err("the retired OIDC key-list spelling is refused");
    let RuntimeConfigError::Reader(refusal) = &error else {
        panic!("the shared reader decides a removed key: {error:?}");
    };
    let diagnostic = refusal.deciding_diagnostic();
    assert_eq!(diagnostic.code, "config.removed-key");
    assert_eq!(
        diagnostic.path,
        "/authentication/oidc/issuers/primary/deniedKids"
    );
    assert_eq!(
        diagnostic.suggested_action,
        "Rename `authentication.oidc.issuers.ISSUER_ID.deniedKids` to `authentication.oidc.issuers.ISSUER_ID.revokedKeyIds`; the values stay as they are."
    );
    assert!(!error.render_human(None).contains("retired-key-canary"));
}

#[test]
fn explicit_subject_principal_and_operator_selected_token_lifetime_are_admitted() {
    let fixture = RuntimeFixture::new();
    let baseline = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for seconds in [1, 300, 3600, 5400, 7200] {
        let raw = baseline
            .replace("principal: registry_principal", "principal: sub")
            .replace(
                "maximumTokenLifetimeSeconds: 300",
                &format!("maximumTokenLifetimeSeconds: {seconds}"),
            );
        let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect("explicit issuer contract");
        assert_eq!(
            primary(&config).token_verifier_config().max_token_lifetime,
            Some(Duration::from_secs(seconds))
        );
    }
    for seconds in [0, 7201] {
        let raw = baseline.replace(
            "maximumTokenLifetimeSeconds: 300",
            &format!("maximumTokenLifetimeSeconds: {seconds}"),
        );
        assert!(parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).is_err());
    }
    for (before, after) in [
        ("principal: registry_principal", "principal: client_id"),
        ("principal: registry_principal", "principal: azp"),
        ("purpose: registry_purpose", "purpose: sub"),
    ] {
        assert_eq!(
            parse_runtime_config_with_env(
                &baseline.replace(before, after),
                env_lookup,
                PRODUCTION_POSTURE
            )
            .expect_err("registered claims do not become fallback authority"),
            RuntimeConfigError::InvalidOidc
        );
    }
}

#[test]
fn protocol_and_issuer_owned_claims_never_carry_authority() {
    let fixture = RuntimeFixture::new();
    let baseline = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for name in [
        "act",
        "may_act",
        "scope",
        "scp",
        "nonce",
        "sid",
        "identity",
        "registry_approver",
        "registry_grant_extra",
    ] {
        for (before, after) in [
            (
                "principal: registry_principal",
                format!("principal: {name}"),
            ),
            ("purpose: registry_purpose", format!("purpose: {name}")),
        ] {
            assert_eq!(
                parse_runtime_config_with_env(
                    &baseline.replace(before, &after),
                    env_lookup,
                    PRODUCTION_POSTURE
                )
                .expect_err("a protocol or issuer-owned claim carries no authority"),
                RuntimeConfigError::InvalidOidc,
                "{after}"
            );
        }
    }
    for (before, after) in [
        ("principal: registry_principal", "principal: acr"),
        ("purpose: registry_purpose", "purpose: acr"),
    ] {
        parse_runtime_config_with_env(
            &baseline.replace(before, after),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("an assurance claim may carry authority");
    }
}

#[test]
fn authored_jwks_uri_override_is_refused() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "        audience: urn:breg:test\n",
        "        audience: urn:breg:test\n        jwksUri: https://attacker.example/jwks.json\n",
    );
    assert_eq!(
        refusal(
            parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                .expect_err("JWKS override refused")
        ),
        READER
    );
}

#[test]
fn jwks_source_is_a_strict_tagged_oidc_member() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root);
    parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("omitted source keeps discovery");
    parse_runtime_config_with_env(
        &runtime_with_discovery_source(&fixture),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("explicit discovery source parses");
    parse_runtime_config_with_env(
        &runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("static file source parses without resolving the secret");
    parse_runtime_config_with_env(
        &runtime_with_static_jwks_ref(&fixture, "secret:env/BREG_RUNTIME_CONFIG_JWKS"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("static env source parses without resolving the secret");

    for raw in [
        runtime_with_discovery_source(&fixture).replace(
            "      type: discovery\n",
            "      type: discovery\n      documentRef: secret:file/oidc-jwks\n",
        ),
        runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks")
            .replace("      documentRef:", "      keys: []\n      documentRef:"),
        runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks")
            .replace("secret:file/oidc-jwks", "/direct/path/jwks.json"),
        runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks")
            .replace("secret:file/oidc-jwks", "secret:file/../jwks"),
        runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks")
            .replace("type: static", "type: remote"),
    ] {
        assert!(
            parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).is_err(),
            "invalid JWKS source shape refused"
        );
    }
}

#[tokio::test]
async fn static_jwks_file_and_env_refs_build_a_ready_key_source() {
    let fixture = RuntimeFixture::new();
    let kid = "static-ed25519";
    let jwks = static_jwks_document(&[static_ed25519_jwk(kid)]);
    fixture.write_secret("oidc-jwks", jwks.as_bytes());
    let file_config = parse_runtime_config_with_env(
        &runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("file-pinned runtime parses");
    let file_source = primary_key_source(&file_config)
        .await
        .expect("file-pinned static JWKS constructs");
    file_source
        .ensure_key_set()
        .await
        .expect("static file key set is ready");
    file_source
        .key_for_kid(kid)
        .await
        .expect("static file key is selectable by kid");

    let _guard = async_environment_lock().await;
    std::env::set_var(STATIC_JWKS_ENV, &jwks);
    let env_config = parse_runtime_config_with_env(
        &runtime_with_static_jwks_ref(&fixture, &format!("secret:env/{STATIC_JWKS_ENV}")),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("env-pinned runtime parses");
    let env_source = primary_key_source(&env_config)
        .await
        .expect("env-pinned static JWKS constructs");
    std::env::remove_var(STATIC_JWKS_ENV);
    env_source
        .ensure_key_set()
        .await
        .expect("resolved env key set remains ready");
    env_source
        .key_for_kid(kid)
        .await
        .expect("resolved env key is selectable by kid");
}

#[tokio::test]
async fn static_jwks_validation_refuses_unsafe_documents_value_free() {
    let fixture = RuntimeFixture::new();
    let denied = "denied-kid";
    let valid = static_ed25519_jwk("static-ed25519");
    let duplicate = static_jwks_document(&[
        static_ed25519_jwk("static-ed25519"),
        static_ed25519_jwk("static-ed25519"),
    ]);
    let too_many = {
        let keys = (0..=128)
            .map(|index| static_ed25519_jwk(&format!("static-ed25519-{index}")))
            .collect::<Vec<_>>();
        static_jwks_document(&keys)
    };
    let cases = [
        ("top-level-missing", "{}".to_owned(), "EdDSA"),
        ("empty-keys", r#"{"keys":[]}"#.to_owned(), "EdDSA"),
        (
            "keys-not-array",
            r#"{"keys":{"kty":"OKP"}}"#.to_owned(),
            "EdDSA",
        ),
        (
            "private-member",
            static_jwks_document(&[with_member(valid.clone(), "d", json!("private-canary"))]),
            "EdDSA",
        ),
        (
            "duplicate-json-field",
            format!(
                r#"{{"keys":[{{"kty":"OKP","kid":"duplicate-canary","kid":"duplicate-canary-2","alg":"EdDSA","crv":"Ed25519","x":"{}"}}]}}"#,
                valid["x"].as_str().expect("x is present")
            ),
            "EdDSA",
        ),
        (
            "oct-key",
            r#"{"keys":[{"kty":"oct","kid":"oct-canary","alg":"EdDSA","k":"AA"}]}"#.to_owned(),
            "EdDSA",
        ),
        (
            "missing-kid",
            static_jwks_document(&[without_member(valid.clone(), "kid")]),
            "EdDSA",
        ),
        ("duplicate-kid", duplicate, "EdDSA"),
        (
            "denied-kid",
            static_jwks_document(&[static_ed25519_jwk(denied)]),
            "EdDSA",
        ),
        (
            "empty-kid",
            static_jwks_document(&[with_member(valid.clone(), "kid", json!(""))]),
            "EdDSA",
        ),
        (
            "oversized-kid",
            static_jwks_document(&[with_member(valid.clone(), "kid", json!("k".repeat(513)))]),
            "EdDSA",
        ),
        ("too-many-keys", too_many, "EdDSA"),
        (
            "wrong-alg",
            static_jwks_document(&[with_member(valid.clone(), "alg", json!("ES256"))]),
            "EdDSA",
        ),
        (
            "wrong-type",
            static_jwks_document(&[with_member(valid.clone(), "kty", json!("EC"))]),
            "EdDSA",
        ),
        (
            "wrong-curve",
            static_jwks_document(&[with_member(valid.clone(), "crv", json!("P-256"))]),
            "EdDSA",
        ),
        (
            "bad-use",
            static_jwks_document(&[with_member(valid.clone(), "use", json!("enc"))]),
            "EdDSA",
        ),
        (
            "bad-key-ops",
            static_jwks_document(&[with_member(
                valid.clone(),
                "key_ops",
                json!(["verify", "verify"]),
            )]),
            "EdDSA",
        ),
        (
            "bad-base64",
            static_jwks_document(&[with_member(valid.clone(), "x", json!("not base64"))]),
            "EdDSA",
        ),
        (
            "bad-point",
            static_jwks_document(&[es256_jwk_with_point(
                "bad-point-canary",
                vec![0; 32],
                vec![0; 32],
            )]),
            "ES256",
        ),
        (
            "wrong-ec-curve",
            static_jwks_document(&[with_member(
                es256_jwk_with_point("wrong-curve-canary", vec![1; 32], vec![2; 32]),
                "crv",
                json!("P-384"),
            )]),
            "ES256",
        ),
        (
            "weak-rsa",
            static_jwks_document(&[rsa_jwk("weak-rsa-canary", 255, "AQAB")]),
            "RS256",
        ),
        (
            "oversized-rsa",
            static_jwks_document(&[rsa_jwk("oversized-rsa-canary", 1025, "AQAB")]),
            "RS256",
        ),
        (
            "bad-exponent",
            static_jwks_document(&[rsa_jwk("bad-exponent-canary", 256, "Ag")]),
            "RS256",
        ),
    ];

    for (name, jwks, algorithm) in cases {
        fixture.write_secret("oidc-jwks", jwks.as_bytes());
        let raw = runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks").replace(
            "allowedAlgorithm: EdDSA",
            &format!("allowedAlgorithm: {algorithm}"),
        );
        let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect("runtime shell parses");
        let error = primary_key_source(&config)
            .await
            .expect_err("invalid static JWKS refused");
        let expected = match name {
            "top-level-missing" | "keys-not-array" => {
                RuntimeConfigError::InvalidStaticJwks(StaticJwksError::NotAKeySet)
            }
            "empty-keys" => RuntimeConfigError::InvalidStaticJwks(StaticJwksError::Empty),
            "private-member" => {
                RuntimeConfigError::InvalidStaticJwks(StaticJwksError::PrivateKeyMember {
                    key: 0,
                    member: "d",
                })
            }
            "duplicate-json-field" => {
                RuntimeConfigError::InvalidStaticJwks(StaticJwksError::NotJson)
            }
            "oct-key" => {
                RuntimeConfigError::InvalidStaticJwks(StaticJwksError::SymmetricKey { key: 0 })
            }
            "missing-kid" | "empty-kid" => {
                RuntimeConfigError::InvalidStaticJwks(StaticJwksError::MissingKeyId { key: 0 })
            }
            "duplicate-kid" => {
                RuntimeConfigError::InvalidStaticJwks(StaticJwksError::RepeatedKeyId { key: 1 })
            }
            _ => RuntimeConfigError::InvalidOidc,
        };
        assert_eq!(
            error,
            RuntimeConfigError::IssuerEntry {
                pointer: "/authentication/oidc/issuers/primary".to_owned(),
                refusal: Box::new(expected),
            },
            "{name}"
        );
        let rendered = format!("{error:?} {error} {config:?}");
        for canary in [
            "oidc-jwks",
            "issuer-canary",
            "private-canary",
            "cert-canary",
            "duplicate-canary",
            "oct-canary",
            "bad-point-canary",
            "wrong-curve-canary",
            "weak-rsa-canary",
            "oversized-rsa-canary",
            "bad-exponent-canary",
        ] {
            assert!(!rendered.contains(canary), "{name} leaked {canary}");
        }
    }
}

#[tokio::test]
async fn a_static_key_set_with_unknown_public_members_loads() {
    let fixture = RuntimeFixture::new();
    let kid = "static-ed25519";
    let key = static_ed25519_jwk(kid);
    let documents = [
        (
            "x5c",
            static_jwks_document(&[with_member(key.clone(), "x5c", json!(["cert-canary"]))]),
        ),
        (
            "ext",
            static_jwks_document(&[with_member(key.clone(), "ext", json!(true))]),
        ),
        (
            "top-level",
            serde_json::to_string(&json!({"keys":[key.clone()],"issuer":"issuer-canary"}))
                .expect("JWKS serializes"),
        ),
    ];
    for (name, document) in documents {
        fixture.write_secret("oidc-jwks", document.as_bytes());
        let config = parse_runtime_config_with_env(
            &runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks"),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("runtime shell parses");
        let source = primary_key_source(&config)
            .await
            .unwrap_or_else(|error| panic!("{name} key set refused: {error}"));
        source
            .key_for_kid(kid)
            .await
            .unwrap_or_else(|_| panic!("{name} key set key is selectable by kid"));
    }
}

#[tokio::test]
async fn a_private_member_in_a_static_key_set_is_named_in_the_startup_refusal() {
    let fixture = RuntimeFixture::new();
    let document = static_jwks_document(&[with_member(
        static_ed25519_jwk("static-ed25519"),
        "d",
        json!("private-canary"),
    )]);
    fixture.write_secret("oidc-jwks", document.as_bytes());
    let config = parse_runtime_config_with_env(
        &runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("runtime shell parses");
    let error = primary_key_source(&config)
        .await
        .expect_err("private member refused");
    let rendered = error.render_human(None);
    assert!(rendered.contains("breg.runtime.invalid-oidc"), "{rendered}");
    assert!(rendered.contains("/authentication/oidc"), "{rendered}");
    assert!(rendered.contains("private-key member \"d\""), "{rendered}");
    assert!(!rendered.contains("private-canary"), "{rendered}");
    assert_eq!(
        rendered.matches("private-key member").count(),
        1,
        "the cause appears once: {rendered}"
    );

    // The startup surfaces keep the key-source class and carry the rule.
    let startup = registry_breg::startup::map_runtime_config_error(error);
    let registry_breg::startup::StartupError::StaticKeySet(cause) = &startup else {
        panic!("a refused static key set is a key-source startup refusal: {startup:?}");
    };
    assert!(cause.to_string().contains("private-key member \"d\""));
    let record = registry_breg::startup::OperationalEvent::StoppedWithError(startup).record();
    assert_eq!(
        record.error(),
        Some("the Registry OIDC key source was refused")
    );
}

#[tokio::test]
async fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (raw, endpoint) in [
        (
            base.replace("https://issuer.example", "https://169.254.169.254")
                .replace(
                    "        jwksCache:\n",
                    "        jwksSource:\n          type: discovery\n        jwksCache:\n",
                ),
            "issuer endpoint",
        ),
        (
            base.replace(
                "        jwksCache:\n",
                "        jwksSource:\n          type: uri\n          uri: https://169.254.169.254/keys\n        jwksCache:\n",
            ),
            "configured JWKS endpoint",
        ),
    ] {
        let expected = format!(
            "{endpoint} refused by the issuer network policy: cloud metadata addresses are \
             never fetched"
        );
        let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect("runtime shell parses");
        let error = primary_key_source(&config)
            .await
            .expect_err("the issuer network policy refuses the endpoint");
        let rendered = error.render_human(None);
        assert!(rendered.contains("breg.runtime.invalid-oidc"), "{rendered}");
        assert!(
            rendered.contains("/authentication/oidc/issuers/primary"),
            "{rendered}"
        );
        assert!(rendered.contains(&expected), "{rendered}");
        assert!(!rendered.contains("169.254.169.254"), "{rendered}");

        // Startup reports it as the configuration refusal it is, whose
        // diagnostics the operator reads, and the operational log carries
        // the remedy.
        let startup = registry_breg::startup::map_runtime_config_error(error.clone());
        assert_eq!(
            startup,
            registry_breg::startup::StartupError::RuntimeConfig(error)
        );
        let logs = registry_platform_testing::CapturedDiagnosticLogs::default();
        tracing::dispatcher::with_default(&logs.subscriber(), || {
            registry_breg::startup::OperationalEvent::StoppedWithError(startup).emit();
        });
        let log = logs.text();
        assert!(
            log.contains("the Registry runtime configuration was refused"),
            "{log}"
        );
        assert!(log.contains(&expected), "{log}");
        assert!(!log.contains("169.254.169.254"), "{log}");
    }
}

#[tokio::test]
async fn issuer_entry_refusals_keep_their_startup_class_and_locate_static_jwks_errors() {
    assert!(matches!(
        registry_breg::startup::map_runtime_config_error(invalid_oidc_in_primary()),
        registry_breg::startup::StartupError::Oidc
    ));

    let fixture = RuntimeFixture::new();
    let valid_jwks = static_jwks_document(&[static_ed25519_jwk("primary-kid")]);
    let bad_jwks = static_jwks_document(&[with_member(
        static_ed25519_jwk("partner-kid"),
        "d",
        json!("private-partner-canary"),
    )]);
    fixture.write_secret("primary-jwks", valid_jwks.as_bytes());
    fixture.write_secret("partner-jwks", bad_jwks.as_bytes());
    let base = runtime_with_static_jwks_ref(&fixture, "secret:file/primary-jwks");
    let partner = format!(
        "{PARTNER_ENTRY}        jwksSource:\n          type: static\n          documentRef: secret:file/partner-jwks\n"
    )
    .replace("allowedAlgorithm: ES256", "allowedAlgorithm: EdDSA");
    let raw = with_partner_entry(&base, &partner);
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("multi-issuer runtime shell parses");
    let error = config
        .authenticator_issuers()
        .await
        .expect_err("partner private member refused");
    assert_eq!(
        error,
        RuntimeConfigError::IssuerEntry {
            pointer: "/authentication/oidc/issuers/partners".to_owned(),
            refusal: Box::new(RuntimeConfigError::InvalidStaticJwks(
                StaticJwksError::PrivateKeyMember {
                    key: 0,
                    member: "d",
                }
            )),
        }
    );
    let rendered = error.render_human(None);
    assert!(
        rendered.contains("/authentication/oidc/issuers/partners"),
        "{rendered}"
    );
    assert!(rendered.contains("private-key member \"d\""), "{rendered}");
    assert!(!rendered.contains("private-partner-canary"), "{rendered}");
    assert!(matches!(
        registry_breg::startup::map_runtime_config_error(error),
        registry_breg::startup::StartupError::StaticKeySet(StaticJwksError::PrivateKeyMember {
            key: 0,
            member: "d"
        })
    ));
}

#[tokio::test]
async fn static_jwks_resolves_once_and_rotates_only_on_reconstruction() {
    let fixture = RuntimeFixture::new();
    let first_kid = "static-ed25519-first";
    let second_kid = "static-ed25519-second";
    fixture.write_secret(
        "oidc-jwks",
        static_jwks_document(&[static_ed25519_jwk(first_kid)]).as_bytes(),
    );
    let config = parse_runtime_config_with_env(
        &runtime_with_static_jwks_ref(&fixture, "secret:file/oidc-jwks"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("static runtime parses");
    let first_source = primary_key_source(&config)
        .await
        .expect("first static source constructs");
    first_source
        .ensure_key_set()
        .await
        .expect("first source is ready");
    fixture.write_secret(
        "oidc-jwks",
        static_jwks_document(&[static_ed25519_jwk(second_kid)]).as_bytes(),
    );

    first_source
        .key_for_kid(first_kid)
        .await
        .expect("already constructed source keeps the original key");
    assert!(
        first_source.key_for_kid(second_kid).await.is_err(),
        "already constructed source does not reload the rotated file"
    );
    let second_source = primary_key_source(&config)
        .await
        .expect("reconstructed source reads the rotated document");
    second_source
        .ensure_key_set()
        .await
        .expect("second source is ready");
    second_source
        .key_for_kid(second_kid)
        .await
        .expect("reconstructed source sees the rotated key");
    assert!(
        second_source.key_for_kid(first_kid).await.is_err(),
        "reconstructed source does not retain stale keys"
    );
}

#[test]
fn debug_and_errors_do_not_render_secret_or_expanded_canaries() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("production", "${ENVIRONMENT_CANARY}");
    let config = parse_runtime_config_with_env(
        &raw,
        |name| match name {
            "ENVIRONMENT_CANARY" => Some(EXPANDED_CANARY.to_owned()),
            _ => env_lookup(name),
        },
        PRODUCTION_POSTURE,
    )
    .expect("runtime config with env expansion parses");

    let debug = format!("{config:?}");
    for canary in [
        EXPANDED_CANARY,
        DATABASE_URL_CANARY,
        MIGRATION_DATABASE_URL_CANARY,
        AUDIT_KEY_CANARY,
        "BREG_RUNTIME_CONFIG_DATABASE_URL",
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL",
        "audit-key",
    ] {
        assert!(!debug.contains(canary), "debug leaked {canary}");
    }

    let unsafe_raw = raw.replace("registry_purpose", "purpose canary\nextra: true");
    let error = parse_runtime_config_with_env(
        &unsafe_raw,
        |name| match name {
            "ENVIRONMENT_CANARY" => Some(EXPANDED_CANARY.to_owned()),
            _ => env_lookup(name),
        },
        PRODUCTION_POSTURE,
    )
    .expect_err("invalid document refused");
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains(EXPANDED_CANARY));
    assert!(!rendered.contains("purpose canary"));
}

#[test]
fn a_substituted_value_cannot_inject_document_structure() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("https://issuer.example", "https://${OIDC_HOST}");
    let error = parse_runtime_config_with_env(
        &raw,
        |name| match name {
            "OIDC_HOST" => Some("issuer.example\nentities: []".to_owned()),
            _ => env_lookup(name),
        },
        PRODUCTION_POSTURE,
    )
    .expect_err("a substituted newline stays inside the issuer string");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.invalid-value",
            "/authentication/oidc/issuers/primary/issuer"
        )
    );
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains("issuer.example"));
    assert!(!rendered.contains("entities"));
}

/// A substituted value is bounded by the member that receives it, and its
/// refusal never repeats it.
#[test]
fn an_oversized_substituted_value_is_refused_by_its_member_without_echo() {
    let fixture = RuntimeFixture::new();
    let raw = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "instanceId: registry-primary",
        "instanceId: ${OVERSIZED_RUNTIME_VALUE}",
    );
    let error = parse_runtime_config_with_env(
        &raw,
        |name| match name {
            "OVERSIZED_RUNTIME_VALUE" => Some("runtime-bound-canary".repeat(4096)),
            _ => env_lookup(name),
        },
        PRODUCTION_POSTURE,
    )
    .expect_err("oversized substitution refused");

    assert_eq!(error, RuntimeConfigError::InvalidBinding);
    let rendered = format!("{error:?} {error}");
    assert!(!rendered.contains("runtime-bound-canary"));
}

#[test]
fn a_substitution_inside_a_secret_reference_is_refused() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let lookup = |name: &str| match name {
        "AUDIT_KEY_REF" => Some("secret:file/audit-key".to_owned()),
        "SECRET_ROOT" => Some(fixture.secret_root.display().to_string()),
        _ => env_lookup(name),
    };
    for raw in [
        base.replace(
            "hashKeyRef: secret:file/audit-key",
            "hashKeyRef: ${AUDIT_KEY_REF}",
        ),
        base.replace(
            "hashKeyRef: secret:file/audit-key",
            "hashKeyRef: secret:file/${AUDIT_KEY_REF}",
        ),
        base.replace(
            &format!("root: {}", fixture.secret_root.display()),
            "root: ${SECRET_ROOT}",
        ),
    ] {
        let error = parse_runtime_config_with_env(&raw, lookup, PRODUCTION_POSTURE)
            .expect_err("a secret reference or provider takes no substitution");
        assert_eq!(code_of(&error), "config.substitution-not-allowed");
        assert!(
            ["/audit/hashKeyRef", "/secretProviders/file/root"].contains(&path_of(&error).as_str()),
            "{}",
            path_of(&error)
        );
    }
}

#[test]
fn substituted_values_stay_strings() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let lookup = |name: &str| match name {
        "DATABASE_ID" => Some("12345".to_owned()),
        "POOL_SIZE" => Some("4".to_owned()),
        _ => env_lookup(name),
    };
    let config = parse_runtime_config_with_env(
        &base.replace("databaseId: registry-db", "databaseId: ${DATABASE_ID}"),
        lookup,
        PRODUCTION_POSTURE,
    )
    .expect("a numeric-looking substitution is the string it was written as");
    assert_eq!(config.identity().database_id(), "12345");

    assert_eq!(
        refusal(
            parse_runtime_config_with_env(
                &base.replace("maximumConnections: 4", "maximumConnections: ${POOL_SIZE}"),
                lookup,
                PRODUCTION_POSTURE
            )
            .expect_err("a substitution never becomes a number")
        ),
        READER
    );
}

#[test]
fn oidc_issuer_and_audience_follow_the_shared_issuer_block() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    parse_runtime_config_with_env(
        &base.replace("https://issuer.example", "http://127.0.0.1:8095"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("a loopback http issuer serves local development");
    for (issuer, typed_refusal) in [
        ("urn:breg:issuer", true),
        ("http://issuer.example", false),
        ("https://user:secret@issuer.example", true),
        ("https://issuer.example#fragment", false),
    ] {
        let error = parse_runtime_config_with_env(
            &base.replace("https://issuer.example", issuer),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect_err("issuer outside the shared block refused");
        if typed_refusal {
            assert_eq!(
                reader_refusal(&error),
                (
                    "config.invalid-value",
                    "/authentication/oidc/issuers/primary/issuer"
                ),
                "{issuer}"
            );
        } else {
            assert_eq!(error, invalid_oidc_in_primary(), "{issuer}");
        }
    }
    let long_audience = "a".repeat(513);
    assert_eq!(
        parse_runtime_config_with_env(
            &base.replace("urn:breg:test", &long_audience),
            env_lookup,
            PRODUCTION_POSTURE
        )
        .expect_err("audience above 512 characters refused"),
        invalid_oidc_in_primary()
    );
}

#[test]
fn jwks_source_uri_kind_skips_discovery_under_the_shared_rules() {
    let fixture = RuntimeFixture::new();
    let with_uri = |uri: &str| {
        valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
            "        jwksCache:\n",
            &format!("        jwksSource:\n          type: uri\n          uri: {uri}\n        jwksCache:\n"),
        )
    };
    let config = parse_runtime_config_with_env(
        &with_uri("https://issuer.example/jwks"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("uri source parses");
    let debug = format!("{config:?}");
    assert!(debug.contains("Uri"));
    assert!(!debug.contains("https://issuer.example/jwks"));
    parse_runtime_config_with_env(
        &with_uri("http://127.0.0.1:8095/jwks"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("loopback http uri source parses");
    for (uri, typed_refusal) in [
        ("http://issuer.example/jwks", false),
        ("https://user:secret@issuer.example/jwks", true),
        ("file:///etc/jwks.json", true),
    ] {
        let error = parse_runtime_config_with_env(&with_uri(uri), env_lookup, PRODUCTION_POSTURE)
            .expect_err("uri outside the shared rules refused");
        if typed_refusal {
            assert_eq!(
                reader_refusal(&error),
                (
                    "config.invalid-value",
                    "/authentication/oidc/issuers/primary/jwksSource/uri"
                ),
                "{uri}"
            );
        } else {
            assert_eq!(error, invalid_oidc_in_primary(), "{uri}");
        }
    }
}

#[cfg(unix)]
#[test]
fn runtime_config_file_must_not_be_a_symlink() {
    use std::os::unix::fs::symlink;

    let fixture = RuntimeFixture::new();
    let target = fixture.path("runtime-target.yaml");
    fs::write(
        &target,
        valid_runtime(&fixture.secret_root, &fixture.package_root),
    )
    .expect("runtime config target writes");
    let link = fixture.path("runtime-link.yaml");
    symlink(&target, &link).expect("runtime config symlink creates");

    let error = load_runtime_config_with_env(&link, env_lookup, PRODUCTION_POSTURE)
        .expect_err("symlinked runtime refused");
    assert_eq!(
        reader_refusal(&error),
        ("platform.runtime-config.unsafe-file", "")
    );
}

#[cfg(unix)]
#[test]
fn runtime_config_path_components_must_not_be_symlinks() {
    use std::os::unix::fs::symlink;

    let fixture = RuntimeFixture::new();
    let real_dir = fixture.path("real-config-dir");
    fs::create_dir(&real_dir).expect("real config dir creates");
    let config_path = real_dir.join("runtime.yaml");
    fs::write(
        &config_path,
        valid_runtime(&fixture.secret_root, &fixture.package_root),
    )
    .expect("runtime config writes");
    let linked_dir = fixture.path("linked-config-dir");
    symlink(&real_dir, &linked_dir).expect("runtime config ancestor symlink creates");
    let linked_config = linked_dir.join("runtime.yaml");

    let error = load_runtime_config_with_env(&linked_config, env_lookup, PRODUCTION_POSTURE)
        .expect_err("symlinked runtime ancestor refused");
    assert_eq!(
        reader_refusal(&error),
        ("platform.runtime-config.unsafe-file", "")
    );
}

#[cfg(unix)]
#[test]
fn runtime_config_file_and_ancestors_require_trusted_ownership_and_modes() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = RuntimeFixture::new();
    let runtime = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("        revokedKeyIds: [denied-kid]\n", "");
    let config_path = fixture.path("runtime.yaml");
    fs::write(&config_path, &runtime).expect("runtime config writes");
    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
        .expect("owner-only mode sets");
    load_runtime_config_with_env(&config_path, env_lookup, PRODUCTION_POSTURE)
        .expect("an owner-controlled development runtime file loads");

    let quoted_path = config_path.display().to_string().replace('\'', "'\\''");
    for (mode, permission) in [(0o620, "g-w"), (0o602, "o-w")] {
        fs::set_permissions(&config_path, fs::Permissions::from_mode(mode))
            .expect("unsafe runtime mode sets");
        let error = load_runtime_config_with_env(&config_path, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a runtime file writable outside its owner is refused");
        assert_eq!(
            reader_refusal(&error),
            ("platform.runtime-config.unsafe-file", "")
        );
        let rendered = error.render_human(None);
        let repair = format!("next: Run `chmod {permission} -- '{quoted_path}'`.");
        assert!(rendered.contains(&repair), "{rendered}");
    }

    fs::set_permissions(&config_path, fs::Permissions::from_mode(0o600))
        .expect("safe runtime mode restores");
    let unsafe_directory = fixture.path("group-writable-config");
    fs::create_dir(&unsafe_directory).expect("runtime directory creates");
    fs::set_permissions(&unsafe_directory, fs::Permissions::from_mode(0o770))
        .expect("unsafe directory mode sets");
    let nested_config = unsafe_directory.join("runtime.yaml");
    fs::write(&nested_config, runtime).expect("nested runtime config writes");
    fs::set_permissions(&nested_config, fs::Permissions::from_mode(0o600))
        .expect("nested runtime file mode sets");
    let error = load_runtime_config_with_env(&nested_config, env_lookup, PRODUCTION_POSTURE)
        .expect_err("a runtime file below a group-writable directory is refused");
    assert_eq!(
        reader_refusal(&error),
        ("platform.runtime-config.unsafe-file", "")
    );
}

#[cfg(unix)]
#[test]
fn offline_check_enforces_declared_posture_for_runtime_file_and_ancestor_modes() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = RuntimeFixture::new();
    let path = fixture.path("runtime.yaml");
    let runtime = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("        revokedKeyIds: [denied-kid]\n", "");
    fs::write(&path, runtime).expect("runtime config writes");

    let errors = |posture| {
        check_runtime_config(&path, false, None, posture)
            .diagnostics
            .into_iter()
            .filter(|diagnostic| diagnostic.severity == registry_platform_yaml::Severity::Error)
            .map(|diagnostic| diagnostic.code)
            .collect::<Vec<_>>()
    };
    let set_modes = |file, directory| {
        fs::set_permissions(&fixture.root, fs::Permissions::from_mode(directory))
            .expect("runtime directory mode sets");
        fs::set_permissions(&path, fs::Permissions::from_mode(file)).expect("runtime mode sets");
    };
    set_modes(0o600, 0o700);
    assert!(errors(PRODUCTION_POSTURE).is_empty());
    set_modes(0o644, 0o755);
    assert!(errors(PRODUCTION_POSTURE).is_empty());
    for (file, directory) in [(0o660, 0o700), (0o600, 0o770)] {
        set_modes(file, directory);
        assert!(errors(DEVELOPMENT_POSTURE).is_empty());
        assert_eq!(
            errors(PRODUCTION_POSTURE),
            ["platform.runtime-config.unsafe-file"],
            "file {file:o}, directory {directory:o}"
        );
    }
}

#[cfg(unix)]
#[test]
fn loaded_paths_must_not_be_symlinks() {
    use std::os::unix::fs::symlink;

    let fixture = RuntimeFixture::new();
    let linked_root = fixture.path("linked-package");
    symlink(&fixture.package_root, &linked_root).expect("package symlink creates");
    let raw = valid_runtime(&fixture.secret_root, &linked_root);
    let config_path = fixture.path("runtime-symlink.yaml");
    fs::write(&config_path, raw).expect("runtime config writes");

    assert_eq!(
        load_runtime_config(&config_path, PRODUCTION_POSTURE).expect_err("symlink path refused"),
        RuntimeConfigError::UnsafePackageRoot
    );

    let linked_secret_root = fixture.path("linked-secrets");
    symlink(&fixture.secret_root, &linked_secret_root).expect("secret root symlink creates");
    let raw = valid_runtime(&linked_secret_root, &fixture.package_root);
    let secret_config_path = fixture.path("runtime-secret-symlink.yaml");
    fs::write(&secret_config_path, raw).expect("runtime config writes");

    assert_eq!(
        load_runtime_config(&secret_config_path, PRODUCTION_POSTURE)
            .expect_err("symlinked secret provider root refused"),
        RuntimeConfigError::UnsafeSecretProviderRoot
    );
}

/// A mistyped `--runtime-config` path must read as a missing file, never as a
/// security refusal that accuses the operator of an unsafe deployment.
#[test]
fn a_missing_runtime_config_file_is_unavailable_rather_than_unsafe() {
    let fixture = RuntimeFixture::new();
    for missing in [
        fixture.path("runtme.yaml"),
        fixture.path("absent-directory").join("runtime.yaml"),
    ] {
        let error = load_runtime_config_with_env(&missing, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a missing runtime configuration file is refused");
        assert_eq!(
            reader_refusal(&error),
            ("platform.runtime-config.unavailable", ""),
            "{}",
            missing.display()
        );
    }
}

/// An unreadable parent directory is a permissions fault, not a symlink attack.
#[cfg(unix)]
#[test]
fn an_unreadable_runtime_config_directory_is_unavailable_rather_than_unsafe() {
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = RuntimeFixture::new();
    let closed = fixture.path("closed-config-directory");
    fs::create_dir(&closed).expect("closed config directory creates");
    let config_path = closed.join("runtime.yaml");
    fs::write(
        &config_path,
        valid_runtime(&fixture.secret_root, &fixture.package_root),
    )
    .expect("runtime config writes");
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o000))
        .expect("config directory permissions close");
    let privileged = fs::read_dir(&closed).is_ok();
    let result = load_runtime_config_with_env(&config_path, env_lookup, PRODUCTION_POSTURE);
    fs::set_permissions(&closed, fs::Permissions::from_mode(0o700))
        .expect("config directory permissions restore");

    if privileged {
        // A privileged process is not denied by the mode bits, so the refusal
        // this test describes cannot be observed here.
        return;
    }
    let error = result.expect_err("an unreadable runtime configuration directory is refused");
    assert_eq!(
        reader_refusal(&error),
        ("platform.runtime-config.unavailable", "")
    );
}

/// The package root and the file secret provider root are two separate
/// directories, so a missing one must not be reported as the other.
#[test]
fn missing_package_root_and_secret_root_are_reported_at_their_own_paths() {
    let fixture = RuntimeFixture::new();
    let missing_root_path = fixture.path("runtime-missing-package-root.yaml");
    fs::write(
        &missing_root_path,
        valid_runtime(&fixture.secret_root, &fixture.path("absent-package")),
    )
    .expect("runtime config writes");
    let missing_secret_root_path = fixture.path("runtime-missing-secret-root.yaml");
    fs::write(
        &missing_secret_root_path,
        valid_runtime(&fixture.path("absent-secrets"), &fixture.package_root),
    )
    .expect("runtime config writes");

    let root_error = load_runtime_config(&missing_root_path, PRODUCTION_POSTURE)
        .expect_err("a missing package root is refused");
    let secret_error = load_runtime_config(&missing_secret_root_path, PRODUCTION_POSTURE)
        .expect_err("a missing file secret provider root is refused");

    assert_eq!(root_error, RuntimeConfigError::PackageRootUnavailable);
    assert_eq!(path_of(&root_error), "/package/root");
    assert_eq!(
        code_of(&root_error),
        "breg.runtime.package-root-unavailable"
    );
    assert_eq!(
        secret_error,
        RuntimeConfigError::SecretProviderRootUnavailable
    );
    assert_eq!(path_of(&secret_error), "/secretProviders/file/root");
}

#[test]
fn load_without_package_root_allows_absent_package_but_still_checks_secrets_and_syntax() {
    let fixture = RuntimeFixture::new();
    let missing_root_path = fixture.path("runtime-missing-package-root.yaml");
    fs::write(
        &missing_root_path,
        valid_runtime(&fixture.secret_root, &fixture.path("absent-package")),
    )
    .expect("runtime config writes");
    let missing_secret_root_path = fixture.path("runtime-missing-secret-root.yaml");
    fs::write(
        &missing_secret_root_path,
        valid_runtime(
            &fixture.path("absent-secrets"),
            &fixture.path("absent-package"),
        ),
    )
    .expect("runtime config writes");
    let relative_package_root_path = fixture.path("runtime-relative-package-root.yaml");
    fs::write(
        &relative_package_root_path,
        valid_runtime(&fixture.secret_root, Path::new("relative/package")),
    )
    .expect("runtime config writes");

    let loaded = load_runtime_config_without_package_root(&missing_root_path, PRODUCTION_POSTURE)
        .expect("loading without package root accepts a missing package directory");
    assert_eq!(loaded.package().root(), fixture.path("absent-package"));
    assert_eq!(
        load_runtime_config(&missing_root_path, PRODUCTION_POSTURE)
            .expect_err("the full loader still refuses a missing package root"),
        RuntimeConfigError::PackageRootUnavailable
    );
    assert_eq!(
        load_runtime_config_without_package_root(&missing_secret_root_path, PRODUCTION_POSTURE)
            .expect_err("a missing file secret provider root is still refused"),
        RuntimeConfigError::SecretProviderRootUnavailable
    );
    assert_eq!(
        load_runtime_config_without_package_root(&relative_package_root_path, PRODUCTION_POSTURE)
            .expect_err("an invalid package root path is still refused"),
        RuntimeConfigError::InvalidPackage
    );
}

/// The verifier applies leeway in whole seconds, so a sub-second value would be
/// silently truncated. Refuse it at load time instead.
#[test]
fn oidc_leeway_must_be_whole_seconds_within_its_documented_range() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for accepted in [0_u64, 1_000, 60_000, 300_000] {
        let config = parse_runtime_config_with_env(
            &base.replace(
                "leewayMilliseconds: 60000",
                &format!("leewayMilliseconds: {accepted}"),
            ),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("a whole-second leeway is accepted");
        assert_eq!(
            primary(&config).token_verifier_config().leeway,
            Duration::from_millis(accepted)
        );
    }
    let error = parse_runtime_config_with_env(
        &base.replace("leewayMilliseconds: 60000", "leewayMilliseconds: 301000"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("a leeway above the documented range is refused at decode");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.out-of-range",
            "/authentication/oidc/issuers/primary/leewayMilliseconds"
        )
    );
    for refused in [1_u64, 500, 999, 1_500] {
        let error = parse_runtime_config_with_env(
            &base.replace(
                "leewayMilliseconds: 60000",
                &format!("leewayMilliseconds: {refused}"),
            ),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect_err("a leeway the verifier cannot apply exactly is refused");
        assert!(
            matches!(error, RuntimeConfigError::InvalidOidcLeeway { .. }),
            "{refused}"
        );
        assert_eq!(
            path_of(&error),
            "/authentication/oidc/issuers/primary/leewayMilliseconds"
        );
        assert_eq!(code_of(&error), "breg.runtime.invalid-oidc-leeway");
        let message = error.to_string();
        assert!(
            message.contains("whole number of seconds") && message.contains("300000"),
            "the leeway refusal states the accepted range: {message}"
        );
    }
}

/// `listener.trustedProxy` was removed: nothing in the runtime reads a
/// trusted-proxy posture. `RawListenerConfig` denies unknown fields, so a
/// runtime configuration that still carries `listener.trustedProxy: direct`
/// is refused rather than silently accepted.
#[test]
fn listener_trusted_proxy_is_refused_as_an_unknown_field() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root)
        .replace("  trustedProxy: direct\n", "");
    let with_trusted_proxy = base.replace(
        "listener:\n  bind: 127.0.0.1:8080\n",
        "listener:\n  bind: 127.0.0.1:8080\n  trustedProxy: direct\n",
    );
    assert_ne!(with_trusted_proxy, base);

    assert_eq!(
        refusal(
            parse_runtime_config_with_env(&with_trusted_proxy, env_lookup, PRODUCTION_POSTURE)
                .expect_err("listener.trustedProxy is refused as an unknown field")
        ),
        READER
    );
}

#[test]
fn event_destination_shape_is_strict_and_governed_webhooks_remain_refused() {
    let fixture = RuntimeFixture::new();
    let binding = event_destination_binding(
        "case-operations",
        "https://events.example/",
        "/hooks/registry",
        "secret:file/event-hmac-key",
        4_000,
        4,
    );
    let valid = runtime_with_event_destinations(&fixture, &binding);
    parse_runtime_config_with_env(&valid, env_lookup, PRODUCTION_POSTURE)
        .expect("strict event binding parses");
    parse_runtime_config_with_env(
        &valid.replace("    case-operations:\n", "    events:\n"),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("a compiler-valid logical id is not mistaken for a governed member");

    for raw in [
        valid.replace(
            "      path: /hooks/registry\n",
            "      path: /hooks/registry\n      headers: {}\n",
        ),
        valid.replace(
            "        maximumAttempts: 4\n",
            "        maximumAttempts: 4\n        retryPolicy: caller-controlled\n",
        ),
        valid.replace(
            "      deliveryCeilings:\n",
            "      tls:\n        caBundleRef: secret:file/event-ca\n        privateKey: inline-canary\n      deliveryCeilings:\n",
        ),
    ] {
        assert_eq!(
            refusal(parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                .expect_err("unknown event destination key refused")),
            READER
        );
    }

    let mut governed = valid;
    governed.push_str("webhooks: []\n");
    let error = parse_runtime_config_with_env(&governed, env_lookup, PRODUCTION_POSTURE)
        .expect_err("governed webhooks refused");
    assert_eq!(reader_refusal(&error), ("config.unknown-key", "/webhooks"));
}

#[test]
fn evidence_provider_logical_ids_are_not_governed_fields_and_bindings_stay_closed() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let bindings = r#"evidenceProviders:
  hooks:
    baseUrl: https://evidence-endpoint-canary.example
    trustBindingId: evidence-trust-canary
    tokenRef: secret:file/evidence-token-canary
    trustedJwksRef: secret:file/evidence-jwks-canary
  entities:
    baseUrl: https://evidence-endpoint-canary.example
    trustBindingId: evidence-trust-canary
    tokenRef: secret:file/evidence-token-canary
    trustedJwksRef: secret:file/evidence-jwks-canary
"#;
    let valid = format!("{base}{bindings}");
    let config = parse_runtime_config_with_env(&valid, env_lookup, PRODUCTION_POSTURE)
        .expect("compiler-valid provider ids may match governed field names");
    assert!(!format!("{config:?}").contains("canary"));

    // Only the logical-id map is exempted from the heuristic traversal. The
    // closed provider type still refuses actual governed or unknown members,
    // malformed binding values and missing members.
    for raw in [
        valid.replace("    tokenRef:", "    fields: []\n    tokenRef:"),
        valid.replace("    tokenRef:", "    hooks: []\n    tokenRef:"),
        valid.replace(
            "    tokenRef:",
            "    token: inline-secret-canary\n    tokenRef:",
        ),
        format!("{base}evidenceProviders:\n  hooks: []\n"),
        format!("{base}evidenceProviders:\n  entities: {{}}\n"),
    ] {
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("malformed or undeployed provider binding member is refused");
        assert_eq!(refusal(error.clone()), READER);
        assert!(!format!("{error:?}: {error}").contains("canary"));
    }
    for member in ["hooks", "entities"] {
        let raw = format!("{valid}{member}: []\n");
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("actual top-level governed members remain refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.unknown-key", format!("/{member}").as_str())
        );
    }
}

/// RFC 10070 section 4: an Evidence provider's client assertion names the
/// authorization server's issuer identifier as its audience. A `privateKeyJwt`
/// binding states it, and one without it is refused when the configuration is
/// read.
#[test]
fn evidence_provider_private_key_jwt_states_its_client_assertion_audience() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let audience = "      assertionAudience: https://issuer.example\n";
    let stated = format!(
        "{base}evidenceProviders:\n  verify-main:\n    baseUrl: https://evidence.example/\n    trustBindingId: civil\n    trustedJwksRef: secret:file/evidence-jwks\n    privateKeyJwt:\n      tokenEndpoint: https://issuer.example/oauth2/token\n      clientId: action-client\n      privateKeyRef: secret:file/evidence-client-key\n{audience}      resource: urn:example:evidence\n      scopes: [evidence:invoke]\n"
    );
    parse_runtime_config_with_env(&stated, env_lookup, PRODUCTION_POSTURE)
        .expect("a private-key JWT binding that states its assertion audience is accepted");

    let error = parse_runtime_config_with_env(
        &stated.replace(audience, ""),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("a private-key JWT binding without its assertion audience is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.missing-key",
            "/evidenceProviders/verify-main/privateKeyJwt"
        )
    );
    let RuntimeConfigError::Reader(reader) = &error else {
        unreachable!("the shared reader decided this refusal");
    };
    assert!(reader.to_string().contains("assertionAudience"), "{reader}");
}

#[test]
fn invalid_event_destination_ids_origins_paths_cidrs_refs_and_ceilings_are_refused() {
    let fixture = RuntimeFixture::new();
    let valid = runtime_with_event_destinations(
        &fixture,
        &event_destination_binding(
            "case-operations",
            "https://events.example/",
            "/hooks/registry",
            "secret:file/event-hmac-key",
            4_000,
            4,
        ),
    );
    let invalid_bindings = [
        valid.replace("https://events.example/", "not-a-url"),
        valid.replace("https://events.example/", "http://events.example/"),
        valid.replace("https://events.example/", "https://events.example/path"),
        valid.replace("https://events.example/", "https://localhost/"),
        valid.replace(
            "https://events.example/",
            "https://Receiver.Example.Localhost./",
        ),
        valid
            .replace("https://events.example/", "https://receiver.localhost./")
            .replace(
                "      allowedPrivateCidrs: []\n",
                "      allowedPrivateCidrs: [127.0.0.0/8]\n",
            ),
        valid.replace("/hooks/registry", "//authority-smuggling"),
        valid.replace("/hooks/registry", "/hooks?query=denied"),
        valid.replace(
            "      allowedPrivateCidrs: []\n",
            "      allowedPrivateCidrs: [10.1.2.3/8]\n",
        ),
        valid.replace(
            "      allowedPrivateCidrs: []\n",
            "      allowedPrivateCidrs: [203.0.113.0/24]\n",
        ),
        valid.replace(
            "      allowedPrivateCidrs: []\n",
            "      allowedPrivateCidrs: [192.168.0.0/16, 10.0.0.0/8]\n",
        ),
        valid.replace(
            "      deliveryCeilings:\n",
            "      tls: {}\n      deliveryCeilings:\n",
        ),
    ];
    for raw in invalid_bindings {
        assert_eq!(
            parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                .expect_err("invalid event binding refused"),
            RuntimeConfigError::InvalidEventDestination
        );
    }

    // The delivery ceilings are bounded at decode, at the member.
    let ceilings = "/destinations/hooks/case-operations/deliveryCeilings";
    for (from, to, member) in [
        (
            "attemptTimeoutMilliseconds: 4000",
            "attemptTimeoutMilliseconds: 99",
            "attemptTimeoutMilliseconds",
        ),
        (
            "attemptTimeoutMilliseconds: 4000",
            "attemptTimeoutMilliseconds: 10001",
            "attemptTimeoutMilliseconds",
        ),
        (
            "maximumAttempts: 4",
            "maximumAttempts: 0",
            "maximumAttempts",
        ),
        (
            "maximumAttempts: 4",
            "maximumAttempts: 101",
            "maximumAttempts",
        ),
    ] {
        let error =
            parse_runtime_config_with_env(&valid.replace(from, to), env_lookup, PRODUCTION_POSTURE)
                .expect_err("an out-of-range delivery ceiling is refused");
        let pointer = format!("{ceilings}/{member}");
        assert_eq!(
            reader_refusal(&error),
            ("config.out-of-range", pointer.as_str())
        );
    }

    // CFG-SEC-1: a key reference that is not an exact secret reference is
    // refused by the shared reader at the member, never echoing it.
    let error = parse_runtime_config_with_env(
        &valid.replace(
            "secret:file/event-hmac-key",
            "secret:file/../event-hmac-key",
        ),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("a traversing key reference is refused");
    assert_eq!(
        reader_refusal(&error),
        (
            "config.invalid-value",
            "/destinations/hooks/case-operations/hmacSha256KeyRef"
        )
    );
    let rendered = format!("{error:?} {error} {}", error.render_human(None));
    assert!(!rendered.contains("../event-hmac-key"), "{rendered}");

    for raw in [
        valid.replace("production-https", "private-service-http"),
        valid.replace("dual-stack-strict", "resolver-default"),
    ] {
        assert_eq!(
            refusal(
                parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                    .expect_err("non-closed event profile refused")
            ),
            READER
        );
    }
}

#[test]
fn an_omitted_attempt_limit_allows_a_hundred_attempts_and_a_stated_one_is_kept() {
    const DESTINATION: &str = "case-operations";
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[0x41; 32]);
    let stated = |attempts: u8| {
        runtime_with_event_destinations(
            &fixture,
            &event_destination_binding(
                DESTINATION,
                "https://events.example/",
                "/hooks/registry",
                "secret:file/event-hmac-key",
                2_500,
                attempts,
            ),
        )
    };
    let compiled = compiled_webhooks(&[(DESTINATION, 5_000, 100)]);
    let activated = |raw: &str| {
        let destinations = parse_runtime_config_with_env(raw, env_lookup, PRODUCTION_POSTURE)
            .expect("the destination parses")
            .activate_event_destinations(&compiled)
            .expect("the destination activates");
        let destination = destinations
            .lookup(DESTINATION)
            .expect("the compiled destination is active");
        (
            destination.maximum_attempts(),
            destination.binding_digest().to_owned(),
        )
    };
    let omitted = stated(3).replace("        maximumAttempts: 3\n", "");
    assert!(!omitted.contains("maximumAttempts"));

    assert_eq!(activated(&omitted), activated(&stated(100)));
    assert_eq!(activated(&omitted).0, 100);
    assert_eq!(activated(&stated(3)).0, 3);
    // The digest covers the limit, so an event keeps the digest of the limit
    // it was saved with.
    assert_ne!(activated(&stated(3)).1, activated(&omitted).1);
}

/// The last attempt has nothing to send once the body has expired, so a
/// retention shorter than the waits silently cuts them short.
#[test]
fn a_body_that_expires_before_the_last_attempt_is_reported_for_each_destination() {
    let fixture = RuntimeFixture::new();
    let findings = |attempts: &str, retention: &str| {
        let binding = event_destination_binding(
            "case-operations",
            "https://events.example/",
            "/hooks/registry",
            "secret:file/event-hmac-key",
            5_000,
            3,
        )
        .replace("        maximumAttempts: 3\n", attempts);
        let raw = format!(
            "{}{retention}",
            runtime_with_event_destinations(&fixture, &binding)
        );
        parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect("the runtime file parses")
            .hook_destination_diagnostics()
            .into_iter()
            .filter(|finding| finding.code == "hooks.retention.shorter-than-retries")
            .collect::<Vec<_>>()
    };
    let days = |days: u8| format!("retention:\n  hookPayloadRetentionDays: {days}\n");

    let short = findings("", &days(3));
    assert_eq!(short.len(), 1);
    assert_eq!(short[0].code, "hooks.retention.shorter-than-retries");
    assert_eq!(
        short[0].path,
        "/destinations/hooks/case-operations/deliveryCeilings"
    );
    assert_eq!(short[0].severity, registry_platform_yaml::Severity::Warning);
    assert!(
        short[0].message.contains("89 hours"),
        "{}",
        short[0].message
    );
    assert!(
        short[0].message.contains("72 hours"),
        "{}",
        short[0].message
    );
    assert!(
        short[0]
            .suggested_action
            .contains("retention.hookPayloadRetentionDays to 7: 4 days cover the retries only"),
        "{}",
        short[0].suggested_action
    );

    for (attempts, retention) in [
        ("", String::new()),
        ("", days(4)),
        ("        maximumAttempts: 3\n", days(1)),
    ] {
        assert!(findings(attempts, &retention).is_empty());
    }
}

/// Earlier releases required a number and accepted at most 5, so every file
/// from one stops after seconds until its operator removes the number.
#[test]
fn a_destination_that_keeps_an_earlier_attempt_limit_is_reported() {
    let fixture = RuntimeFixture::new();
    let findings = |attempts: &str| {
        let binding = event_destination_binding(
            "case-operations",
            "https://events.example/",
            "/hooks/registry",
            "secret:file/event-hmac-key",
            1_000,
            3,
        )
        .replace("        maximumAttempts: 3\n", attempts);
        parse_runtime_config_with_env(
            &runtime_with_event_destinations(&fixture, &binding),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("the runtime file parses")
        .hook_destination_diagnostics()
    };

    let earlier = findings("        maximumAttempts: 5\n");
    assert_eq!(earlier.len(), 1);
    assert_eq!(earlier[0].code, "hooks.retries.earlier-limit");
    assert_eq!(
        earlier[0].path,
        "/destinations/hooks/case-operations/deliveryCeilings/maximumAttempts"
    );
    assert_eq!(
        earlier[0].severity,
        registry_platform_yaml::Severity::Warning
    );
    assert!(
        earlier[0].message.contains("5 attempts and 20 seconds"),
        "{}",
        earlier[0].message
    );
    for words in [
        "activate a package of this release",
        "remove deliveryCeilings.maximumAttempts and restart BReg",
        "Events that already wait keep the old limit, also after a replay",
        "only if a late event is worse than a missing one",
    ] {
        assert!(
            earlier[0].suggested_action.contains(words),
            "{}",
            earlier[0].suggested_action
        );
    }

    for attempts in ["", "        maximumAttempts: 6\n"] {
        assert!(findings(attempts).is_empty());
    }
}

#[cfg(not(feature = "postgres-test"))]
#[test]
fn pinned_loopback_https_event_profile_is_absent_without_postgres_test() {
    let fixture = RuntimeFixture::new();
    let raw = runtime_with_event_destinations(
        &fixture,
        &event_destination_binding(
            "case-operations",
            "https://127.0.0.1:1/",
            "/hooks/registry",
            "secret:file/event-hmac-key",
            2_500,
            3,
        )
        .replace("production-https", "pinned-loopback-https-test"),
    );

    assert_eq!(
        refusal(
            parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
                .expect_err("test-only network profile is absent from production parsing")
        ),
        READER
    );
}

#[cfg(feature = "postgres-test")]
#[tokio::test]
async fn pinned_loopback_https_event_profile_activates_with_exact_test_tls_and_ceilings() {
    const DESTINATION: &str = "case-operations";
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[0x41; 32]);
    let binding = event_destination_binding(
        DESTINATION,
        "https://127.0.0.1:1/",
        "/hooks/registry",
        "secret:file/event-hmac-key",
        2_500,
        3,
    )
    .replace("production-https", "pinned-loopback-https-test");
    let raw = runtime_with_event_destinations(&fixture, &binding);
    let compiled = compiled_webhooks(&[(DESTINATION, 5_000, 5)]);

    let activate = |runtime: &str| {
        parse_runtime_config_with_env(runtime, env_lookup, PRODUCTION_POSTURE)
            .expect("test-only loopback HTTPS binding parses")
            .activate_event_destinations(&compiled)
            .expect("test-only loopback HTTPS binding activates")
    };
    let first = activate(&raw);
    let second = activate(&raw);
    assert_eq!(first.binding_digest(), second.binding_digest());
    let destination = first
        .lookup(DESTINATION)
        .expect("compiled logical destination is activated");
    assert_eq!(
        destination.policy().dns_family(),
        DestinationDnsFamily::DualStackStrict
    );
    assert_eq!(destination.attempt_timeout(), Duration::from_millis(2_500));
    assert_eq!(destination.maximum_attempts(), 3);
    assert_eq!(
        destination.binding_digest(),
        second
            .lookup(DESTINATION)
            .expect("second activation has the exact destination")
            .binding_digest()
    );

    let production = activate(&raw.replace("pinned-loopback-https-test", "production-https"));
    assert_ne!(first.binding_digest(), production.binding_digest());
    assert_ne!(
        destination.binding_digest(),
        production
            .lookup(DESTINATION)
            .expect("production comparison binding activates")
            .binding_digest(),
        "the test-only TLS confinement profile is digest-bound"
    );

    let request = destination
        .request_template()
        .render_signed_event(event_headers(), br#"{"label":"value"}"#.to_vec())
        .expect("closed event request renders");
    assert_eq!(
        destination
            .policy()
            .send(request, Duration::from_secs(1))
            .await
            .expect_err("closed loopback port has no TLS listener"),
        DestinationSendError::TransportFailed,
        "the pinned profile permits only the HTTPS transport attempt to loopback"
    );

    assert_eq!(
        parse_runtime_config_with_env(
            &raw.replace("https://127.0.0.1:1/", "http://127.0.0.1:1/"),
            env_lookup,
            PRODUCTION_POSTURE
        )
        .expect_err("the test profile never weakens HTTPS"),
        RuntimeConfigError::InvalidEventDestination
    );
}

#[test]
fn activation_constructs_the_exact_platform_policy_template_and_signing_material() {
    const ORIGIN_CANARY: &str = "event-origin-canary.example";
    const PATH_CANARY: &str = "/event-path-canary";
    const DESTINATION_CANARY: &str = "case-operations";
    const REF_CANARY: &str = "event-hmac-key";
    const KEY_CANARY: &[u8] = b"event-key-canary-012345678901234567890123456789";

    let fixture = RuntimeFixture::new();
    fixture.write_secret(REF_CANARY, KEY_CANARY);
    let raw = runtime_with_event_destinations(
        &fixture,
        &event_destination_binding(
            DESTINATION_CANARY,
            &format!("https://{ORIGIN_CANARY}/"),
            PATH_CANARY,
            &format!("secret:file/{REF_CANARY}"),
            4_000,
            4,
        ),
    );
    let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect("runtime parses");
    let compiled = compiled_webhooks(&[(DESTINATION_CANARY, 5_000, 5)]);
    let activated = config
        .activate_event_destinations(&compiled)
        .expect("exact event binding activates");

    assert!(activated.binding_digest().starts_with("sha256:"));
    assert_eq!(activated.binding_digest().len(), 71);
    assert!(activated.lookup("substituted-destination").is_none());
    let destination = activated
        .lookup(DESTINATION_CANARY)
        .expect("compiled logical destination is active");
    assert_eq!(destination.policy().origin_id(), DESTINATION_CANARY);
    assert_eq!(
        destination.policy().dns_family(),
        DestinationDnsFamily::DualStackStrict
    );
    assert_eq!(destination.attempt_timeout(), Duration::from_secs(4));
    assert_eq!(destination.maximum_attempts(), 4);
    assert!(destination.binding_digest().starts_with("sha256:"));
    assert_eq!(destination.binding_digest().len(), 71);
    let destination_binding_digest = destination.binding_digest().to_owned();
    use registry_platform_crypto::delivery_signature::{
        verify_authenticity, DeliveryKey, DeliveryKeys, SignedContent,
    };
    use registry_platform_hooks::delivery::{
        DeliverySignatureFields, HookDestination, SharedUrlDestination,
    };
    let shared = SharedUrlDestination(
        activated
            .lookup_shared(DESTINATION_CANARY)
            .expect("active destination"),
    );
    let body = br#"{"label":"value"}"#;
    let signature = shared
        .sign_delivery(DeliverySignatureFields {
            id: "event",
            timestamp: 1000,
            body,
        })
        .unwrap();
    let keys = DeliveryKeys::new(DeliveryKey::new(KEY_CANARY).unwrap(), None).unwrap();
    assert_eq!(
        verify_authenticity(
            &keys,
            SignedContent {
                id: "event",
                timestamp: "1000",
                signature: &signature,
                body
            }
        ),
        Ok(1000)
    );
    let request = destination
        .request_template()
        .render_signed_event(event_headers(), br#"{"label":"value"}"#.to_vec())
        .expect("closed event request renders");

    let diagnostic = format!("{config:?} {activated:?} {destination:?} {request:?}");
    for canary in [
        ORIGIN_CANARY,
        PATH_CANARY,
        DESTINATION_CANARY,
        REF_CANARY,
        std::str::from_utf8(KEY_CANARY).expect("key canary is text"),
        "label\":\"value",
    ] {
        assert!(!diagnostic.contains(canary), "debug leaked {canary}");
    }

    fixture.write_secret(REF_CANARY, &[0x5a; 32]);
    let same_references = config
        .activate_event_destinations(&compiled)
        .expect("rotated key activates under the same reference");
    assert_eq!(
        destination_binding_digest,
        same_references
            .lookup(DESTINATION_CANARY)
            .expect("rotated destination remains active")
            .binding_digest(),
        "binding identity must never digest secret bytes"
    );
}

#[test]
fn activation_requires_exact_compiled_and_runtime_destination_sets() {
    let fixture = RuntimeFixture::new();
    let compiled = compiled_webhooks(&[("case-operations", 5_000, 5)]);

    let missing = parse_runtime_config_with_env(
        &valid_runtime(&fixture.secret_root, &fixture.package_root),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("empty runtime parses");
    assert_eq!(
        missing
            .activate_event_destinations(&compiled)
            .expect_err("missing binding refused"),
        EventDestinationActivationError::InventoryMismatch
    );

    for bindings in [
        event_destination_binding(
            "substituted-destination",
            "https://events.example/",
            "/hooks/registry",
            "secret:file/missing-key",
            4_000,
            4,
        ),
        format!(
            "{}{}",
            event_destination_binding(
                "case-operations",
                "https://events.example/",
                "/hooks/registry",
                "secret:file/missing-key",
                4_000,
                4,
            ),
            event_destination_binding(
                "extra-destination",
                "https://extra.example/",
                "/hooks/extra",
                "secret:file/missing-key",
                4_000,
                4,
            )
        ),
    ] {
        let config = parse_runtime_config_with_env(
            &runtime_with_event_destinations(&fixture, &bindings),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("binding set parses");
        assert_eq!(
            config
                .activate_event_destinations(&compiled)
                .expect_err("non-exact binding set refused before secret lookup"),
            EventDestinationActivationError::InventoryMismatch
        );
    }
}

#[test]
fn runtime_destination_classification_ceiling_cannot_widen_compiled_event_disclosure() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[0x41; 32]);
    let compiled = compiled_webhooks(&[
        ("shared-destination", 5_000, 5),
        ("shared-destination", 3_000, 3),
    ]);

    let compatible = parse_runtime_config_with_env(
        &runtime_with_event_destinations(
            &fixture,
            &event_destination_binding(
                "shared-destination",
                "https://events.example/",
                "/hooks/shared",
                "secret:file/event-hmac-key",
                2_500,
                3,
            ),
        ),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("compatible shared binding parses");
    let activated = compatible
        .activate_event_destinations(&compiled)
        .expect("one narrowing ceiling is compatible with every subscription");
    assert_eq!(
        activated
            .lookup("shared-destination")
            .expect("shared destination is active")
            .attempt_timeout(),
        Duration::from_millis(2_500)
    );

    let below_compiled_classification = runtime_with_event_destinations(
        &fixture,
        &event_destination_binding(
            "shared-destination",
            "https://events.example/",
            "/hooks/shared",
            "secret:file/event-hmac-key",
            2_500,
            3,
        ),
    )
    .replace(
        "classificationCeiling: restricted",
        "classificationCeiling: public",
    );
    let below_compiled_classification = parse_runtime_config_with_env(
        &below_compiled_classification,
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("lower classification ceiling parses");
    assert_eq!(
        below_compiled_classification
            .activate_event_destinations(&compiled)
            .expect_err("runtime destination cannot accept a higher-classified event"),
        EventDestinationActivationError::ClassificationAboveCeiling {
            destination: "shared-destination".to_owned(),
            ceiling: "public",
            hook: "case-event-0".to_owned(),
            required: "restricted",
        }
    );
}

#[test]
fn event_destination_profiles_are_written_in_kebab_case_and_keep_their_binding_digest() {
    const DESTINATION: &str = "case-operations";
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[0x41; 32]);
    let compiled = compiled_webhooks(&[(DESTINATION, 5_000, 5)]);
    let production = event_destination_binding(
        DESTINATION,
        "https://events.example/",
        "/hooks/registry",
        "secret:file/event-hmac-key",
        2_500,
        3,
    );
    let loopback = event_destination_binding(
        DESTINATION,
        "http://localhost:8100/",
        "/hooks/registry",
        "secret:file/event-hmac-key",
        2_500,
        3,
    )
    .replace("production-https", "loopback-http")
    .replace("dual-stack-strict", "ipv4-only");
    assert!(loopback.contains("networkProfile: loopback-http"));
    assert!(loopback.contains("dnsFamily: ipv4-only"));

    // The digest of a binding is stored with every delivery it queued, so
    // the words it is computed over do not follow the authored spelling.
    for (binding, digest) in [
        (
            &production,
            "sha256:687eba190a76e7ad3d9d977beece7c1bd55b2acf82ad8dd40d3e98d37b574718",
        ),
        (
            &loopback,
            "sha256:13cc2c37e06901c8b28e879028fc62ee3b03dc47c9b13b9f09e3652f49ce855d",
        ),
    ] {
        let activated = parse_runtime_config_with_env(
            &runtime_with_event_destinations(&fixture, binding),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("kebab-case event profiles parse")
        .activate_event_destinations(&compiled)
        .expect("kebab-case event profiles activate");
        assert_eq!(
            activated
                .lookup(DESTINATION)
                .expect("the destination is active")
                .binding_digest(),
            digest
        );
    }

    let retired = production.replace(
        "networkProfile: production-https",
        "networkProfile: loopback-development-http",
    );
    let error = parse_runtime_config_with_env(
        &runtime_with_event_destinations(&fixture, &retired),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("the retired profile is refused");
    let diagnostic = &error.diagnostics(None)[0];
    assert_eq!(
        diagnostic.path,
        format!("/destinations/hooks/{DESTINATION}/networkProfile")
    );
    assert!(diagnostic.suggested_action.contains("Write loopback-http"));

    for (current, retired, member, spellings) in [
        (
            "networkProfile: production-https",
            "networkProfile: productionHttps",
            "networkProfile",
            &["production-https", "loopback-http"][..],
        ),
        (
            "dnsFamily: dual-stack-strict",
            "dnsFamily: dualStackStrict",
            "dnsFamily",
            &["dual-stack-strict", "ipv4-only"][..],
        ),
        (
            "dnsFamily: dual-stack-strict",
            "dnsFamily: ipv4Only",
            "dnsFamily",
            &["dual-stack-strict", "ipv4-only"][..],
        ),
    ] {
        assert!(production.contains(current), "{current}");
        let raw = runtime_with_event_destinations(&fixture, &production.replace(current, retired));
        let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("a retired event profile word is refused");
        let pointer = format!("/destinations/hooks/{DESTINATION}/{member}");
        assert_eq!(
            reader_refusal(&error),
            ("config.unknown-variant", pointer.as_str()),
            "{retired}"
        );
        let rendered = error.render_human(None);
        for &spelling in spellings {
            assert!(rendered.contains(spelling), "{retired}: {rendered}");
        }
    }
}

#[test]
fn event_destinations_refuse_non_loopback_plaintext_in_both_postures() {
    const POINTER: &str = "/destinations/hooks/case-operations/networkProfile";
    let fixture = RuntimeFixture::new();
    let binding = event_destination_binding(
        "case-operations",
        "http://10.42.0.2:8100/",
        "/hooks/registry",
        "secret:file/unavailable-hook-key",
        2_500,
        3,
    )
    .replace(
        "allowedPrivateCidrs: []",
        "allowedPrivateCidrs: [10.42.0.0/24]",
    );
    let path = fixture.path("runtime-private-hook.yaml");
    for posture in [PRODUCTION_POSTURE, DEVELOPMENT_POSTURE] {
        for (profile, code) in [
            ("private-network-plaintext", "config.unknown-variant"),
            ("production-https", "breg.runtime.invalid-hook-destination"),
            ("loopback-http", "breg.runtime.invalid-hook-destination"),
        ] {
            let raw = runtime_with_event_destinations(
                &fixture,
                &binding.replace("production-https", profile),
            );
            fs::write(&path, raw).expect("runtime fixture writes");

            let check = check_runtime_config(&path, false, None, posture);
            let Err(registry_breg::startup::StartupError::RuntimeConfig(refusal)) =
                registry_breg::startup::StartupInputs::load(&path, posture)
            else {
                panic!("startup must refuse the {profile} binding during configuration");
            };
            for diagnostics in [check.diagnostics, refusal.diagnostics(Some(&path))] {
                let diagnostic = diagnostics
                    .iter()
                    .find(|diagnostic| diagnostic.code == code)
                    .unwrap_or_else(|| panic!("expected {code} for {profile}: {diagnostics:?}"));
                if profile == "private-network-plaintext" {
                    assert_eq!(diagnostic.path, POINTER);
                    assert!(diagnostic.source.as_ref().unwrap().line.is_some());
                }
            }
        }
    }
}

#[test]
fn loopback_http_event_destination_refuses_tls_settings() {
    let fixture = RuntimeFixture::new();
    let binding = event_destination_binding(
        "case-operations",
        "http://127.0.0.1:8100/",
        "/events",
        "secret:file/unavailable-hook-key",
        2_500,
        3,
    )
    .replace("production-https", "loopback-http")
    .replace(
        "      deliveryCeilings:",
        "      tls: {caBundleRef: secret:file/absent-ca}\n      deliveryCeilings:",
    );
    let raw = runtime_with_event_destinations(&fixture, &binding);
    assert_eq!(
        parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
            .expect_err("loopback HTTP refuses TLS configuration"),
        RuntimeConfigError::InvalidEventDestination
    );
}

#[cfg(feature = "schema")]
#[test]
fn event_destination_runtime_schema_admits_only_supported_profiles() {
    let committed = include_str!("../../../products/breg/generated/runtime/runtime.schema.json");
    let generated = registry_breg::schema::runtime_documents().unwrap();
    assert!(
        generated
            .iter()
            .any(|(name, contents)| *name == "runtime.schema.json" && contents == committed),
        "the committed BReg runtime schema must match the owning generator"
    );
    let schema: serde_json::Value = serde_json::from_str(committed).unwrap();
    let validator = jsonschema::JSONSchema::compile(&schema).unwrap();
    let fixture = RuntimeFixture::new();
    let https = event_destination_binding(
        "case-operations",
        "https://events.example/",
        "/events",
        "secret:file/event-hmac-key",
        2_500,
        3,
    );
    let loopback = https
        .replace("https://events.example/", "http://127.0.0.1:8100/")
        .replace("production-https", "loopback-http");
    let private = https
        .replace("https://events.example/", "http://10.42.0.2:8100/")
        .replace("production-https", "private-network-plaintext")
        .replace(
            "allowedPrivateCidrs: []",
            "allowedPrivateCidrs: [10.42.0.0/24]",
        );
    let loopback_with_tls = loopback.replace(
        "      deliveryCeilings:",
        "      tls: {caBundleRef: secret:file/absent-ca}\n      deliveryCeilings:",
    );
    let test_only = https.replace("production-https", "pinned-loopback-https-test");
    for (binding, accepted) in [
        (https, true),
        (loopback, true),
        (private, false),
        (loopback_with_tls, false),
        (test_only, false),
    ] {
        let raw = runtime_with_event_destinations(&fixture, &binding);
        let config = registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(raw.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        assert_eq!(validator.is_valid(&config), accepted, "{binding}");
    }
}

#[test]
fn event_destination_digest_is_deterministic_across_yaml_map_order() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("alpha-key", &[0x41; 32]);
    fixture.write_secret("alpha-key-rotated-reference", &[0x41; 32]);
    fixture.write_secret("bravo-key", &[0x42; 32]);
    fixture.write_secret("bravo-key-rotated-reference", &[0x42; 32]);
    let alpha = event_destination_binding(
        "alpha-destination",
        "https://alpha.example/",
        "/hooks/alpha",
        "secret:file/alpha-key",
        3_000,
        3,
    );
    let bravo = event_destination_binding(
        "bravo-destination",
        "https://bravo.example/",
        "/hooks/bravo",
        "secret:file/bravo-key",
        4_000,
        4,
    );
    let compiled = compiled_webhooks(&[
        ("alpha-destination", 5_000, 5),
        ("bravo-destination", 5_000, 5),
    ]);

    let activate = |bindings: String| {
        parse_runtime_config_with_env(
            &runtime_with_event_destinations(&fixture, &bindings),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("ordered runtime parses")
        .activate_event_destinations(&compiled)
        .expect("ordered runtime activates")
    };
    let first = activate(format!("{alpha}{bravo}"));
    let second = activate(format!("{bravo}{alpha}"));
    assert_eq!(first.binding_digest(), second.binding_digest());
    assert!(first.lookup("alpha-destination").is_some());
    assert!(first.lookup("bravo-destination").is_some());
    assert!(first.lookup("charlie-destination").is_none());

    let changed_alpha_reference = activate(format!("{alpha}{bravo}").replace(
        "secret:file/alpha-key\n",
        "secret:file/alpha-key-rotated-reference\n",
    ));
    assert_ne!(
        first.binding_digest(),
        changed_alpha_reference.binding_digest()
    );
    assert_ne!(
        first
            .lookup("alpha-destination")
            .expect("alpha is active")
            .binding_digest(),
        changed_alpha_reference
            .lookup("alpha-destination")
            .expect("changed alpha is active")
            .binding_digest()
    );

    let changed_bravo_reference = activate(format!("{alpha}{bravo}").replace(
        "secret:file/bravo-key\n",
        "secret:file/bravo-key-rotated-reference\n",
    ));
    assert_ne!(
        first.binding_digest(),
        changed_bravo_reference.binding_digest()
    );
    assert_eq!(
        first
            .lookup("alpha-destination")
            .expect("alpha is active")
            .binding_digest(),
        changed_bravo_reference
            .lookup("alpha-destination")
            .expect("unchanged alpha is active")
            .binding_digest(),
        "an unrelated destination must not invalidate alpha"
    );
}

#[test]
fn a_destination_key_of_31_bytes_names_its_path_and_length() {
    assert_destination_key_error(&[b'a'; 31], "31 bytes");
}

#[test]
fn a_65_byte_destination_key_ending_in_a_newline_names_the_newline() {
    let mut key = [b'a'; 65];
    key[64] = b'\n';
    assert_destination_key_error(&key, "65 bytes (trailing newline: true)");
}

fn assert_destination_key_error(key: &[u8], expected: &str) {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", key);
    let binding = event_destination_binding(
        "case-operations",
        "https://events.example/",
        "/hooks/registry",
        "secret:file/event-hmac-key",
        4_000,
        4,
    );
    let runtime = parse_runtime_config_with_env(
        &runtime_with_event_destinations(&fixture, &binding),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("valid destination configuration");
    let error = runtime
        .activate_event_destinations(&compiled_webhooks(&[("case-operations", 5_000, 5)]))
        .expect_err("invalid key length")
        .to_string();
    assert!(
        error.contains("destinations.hooks.case-operations.hmacSha256KeyRef"),
        "{error}"
    );
    assert!(error.contains(expected), "{error}");
}

fn destination_key_config(id: &str) -> String {
    event_destination_binding(
        id,
        "https://events.example/",
        "/hooks/registry",
        "secret:file/event-hmac-key",
        4_000,
        4,
    )
}

fn previous_destination_key(binding: &str, reference: &str) -> String {
    binding.replace(
        "      deliveryCeilings:",
        &format!("      previousHmacSha256KeyRef: {reference}\n      deliveryCeilings:"),
    )
}

#[test]
fn two_destinations_sharing_key_bytes_are_refused_naming_both_paths() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[1; 32]);
    fixture.write_secret("second-key", &[1; 32]);
    let config = format!(
        "{}{}",
        destination_key_config("alpha"),
        destination_key_config("bravo")
            .replace("secret:file/event-hmac-key", "secret:file/second-key")
    );
    let runtime = parse_runtime_config_with_env(
        &runtime_with_event_destinations(&fixture, &config),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .unwrap();
    let error = runtime
        .activate_event_destinations(&compiled_webhooks(&[
            ("alpha", 5000, 5),
            ("bravo", 5000, 5),
        ]))
        .unwrap_err();
    assert_eq!(error.to_string(), "destinations.hooks.alpha.hmacSha256KeyRef and destinations.hooks.bravo.hmacSha256KeyRef resolve to the same key bytes. Give destinations.hooks.bravo.hmacSha256KeyRef its own key by writing 32 new random bytes to another secret and referencing it there.");
}

#[test]
fn a_previous_destination_key_equal_to_the_current_key_is_refused() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[1; 32]);
    fixture.write_secret("previous", &[1; 32]);
    let config = previous_destination_key(&destination_key_config("alpha"), "secret:file/previous");
    let runtime = parse_runtime_config_with_env(
        &runtime_with_event_destinations(&fixture, &config),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .unwrap();
    let error = runtime
        .activate_event_destinations(&compiled_webhooks(&[("alpha", 5000, 5)]))
        .unwrap_err();
    assert_eq!(error.to_string(), "destinations.hooks.alpha.previousHmacSha256KeyRef holds the same bytes as destinations.hooks.alpha.hmacSha256KeyRef. To rotate, write 32 new random bytes to the secret destinations.hooks.alpha.hmacSha256KeyRef references and keep the old bytes behind destinations.hooks.alpha.previousHmacSha256KeyRef.");
}

#[test]
fn an_explicit_null_previous_destination_key_is_refused() {
    let fixture = RuntimeFixture::new();
    let config = previous_destination_key(&destination_key_config("alpha"), "null");
    assert!(parse_runtime_config_with_env(
        &runtime_with_event_destinations(&fixture, &config),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .is_err());
}

#[test]
fn a_previous_destination_key_leaves_the_binding_digest_unchanged() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[1; 32]);
    fixture.write_secret("previous", &[2; 32]);
    let compiled = compiled_webhooks(&[("alpha", 5000, 5)]);
    let binding = destination_key_config("alpha");
    let activate = |config: &str| {
        parse_runtime_config_with_env(
            &runtime_with_event_destinations(&fixture, config),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .unwrap()
        .activate_event_destinations(&compiled)
        .unwrap()
    };
    let first = activate(&binding);
    let second = activate(&previous_destination_key(&binding, "secret:file/previous"));
    assert_eq!(first.binding_digest(), second.binding_digest());
    assert_eq!(
        first.lookup("alpha").unwrap().binding_digest(),
        second.lookup("alpha").unwrap().binding_digest()
    );
}

fn completion_binding(id: &str, recipient: &str) -> String {
    format!("{}    completion:\n      recipientBinding: {recipient}\n      hmacSha256KeyRef: secret:file/review-key\n", review_authority_binding(id))
}

#[test]
fn a_completion_token_names_its_replacement() {
    let fixture = RuntimeFixture::new();
    let raw = format!(
        "{}reviewAuthorities:\n{}    completionTokenRef: secret:file/old-token\n",
        valid_runtime(&fixture.secret_root, &fixture.package_root),
        review_authority_binding("casework")
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .unwrap_err()
        .render_human(None);
    assert!(
        error.contains("Replace completionTokenRef with completion.hmacSha256KeyRef."),
        "{error}"
    );
}

#[test]
fn a_completion_recipient_names_its_replacement() {
    let fixture = RuntimeFixture::new();
    let raw = format!(
        "{}reviewAuthorities:\n{}    completionRecipient: registry\n",
        valid_runtime(&fixture.secret_root, &fixture.package_root),
        review_authority_binding("casework")
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .unwrap_err()
        .render_human(None);
    assert!(
        error.contains("Move completionRecipient to completion.recipientBinding."),
        "{error}"
    );
}

#[test]
fn a_completion_block_without_a_key_is_refused() {
    let fixture = RuntimeFixture::new();
    let raw = format!(
        "{}reviewAuthorities:\n{}    completion:\n      recipientBinding: registry\n",
        valid_runtime(&fixture.secret_root, &fixture.package_root),
        review_authority_binding("casework")
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .unwrap_err()
        .render_human(None);
    assert!(error.contains("hmacSha256KeyRef"), "{error}");
}

#[test]
fn a_completion_key_equal_to_a_destination_key_is_refused_naming_both_paths() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[1; 32]);
    fixture.write_secret("review-key", &[1; 32]);
    fixture.write_secret("review-token", b"outgoing-review-token");
    let raw = format!(
        "{}reviewAuthorities:\n{}",
        runtime_with_event_destinations(&fixture, &destination_key_config("alpha")),
        completion_binding("casework", "registry")
    );
    let compiled = compiled_webhooks(&[("alpha", 5000, 5)]);
    let runtime = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).unwrap();
    let error = runtime.activate_event_destinations(&compiled).unwrap_err();
    assert_eq!(error.to_string(), "destinations.hooks.alpha.hmacSha256KeyRef and reviewAuthorities.casework.completion.hmacSha256KeyRef resolve to the same key bytes. Give reviewAuthorities.casework.completion.hmacSha256KeyRef its own key by writing 32 new random bytes to another secret and referencing it there.");
}

#[tokio::test]
async fn a_runtime_file_activates_a_previous_completion_key() {
    use registry_breg::postgres::{ConnectionConfig, PoolBounds};
    use registry_breg::review_store::ReviewCompletionReceiver;
    use registry_platform_crypto::delivery_signature::{
        self, DeliveryKey, DeliveryKeys, SignedContent,
    };
    use std::os::unix::fs::PermissionsExt as _;

    let fixture = RuntimeFixture::new();
    let previous = [
        uuid::Uuid::new_v4().as_bytes().as_slice(),
        uuid::Uuid::new_v4().as_bytes(),
    ]
    .concat();
    fixture.write_secret("review-key", &[1; 32]);
    fixture.write_secret("previous", &previous);
    fixture.write_secret("review-token", b"outgoing-review-token");
    let path = fixture.path("runtime.yaml");
    fs::write(
        &path,
        format!(
            "{}reviewAuthorities:\n{}      previousHmacSha256KeyRef: secret:file/previous\n",
            valid_runtime(&fixture.secret_root, &fixture.package_root),
            completion_binding("casework", "registry"),
        ),
    )
    .unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    let config = load_runtime_config_with_env(&path, env_lookup, PRODUCTION_POSTURE).unwrap();
    let authorities = config
        .activate_review_authorities(&compiled_webhooks(&[]))
        .unwrap()
        .unwrap();
    let timeout = Duration::from_millis(50);
    let ca = rcgen::generate_simple_self_signed(vec!["db.example.invalid".to_owned()]).unwrap();
    let pool = ConnectionConfig::require_tls_with_custom_ca(
        "postgresql://registry_runtime@db.example.invalid/registry",
        ca.cert.der(),
        PoolBounds::new(1, timeout, timeout, timeout).unwrap(),
    )
    .unwrap()
    .build_pool()
    .unwrap();
    let receiver = ReviewCompletionReceiver::new(pool, authorities);
    let now = UNIX_EPOCH + Duration::from_secs(1_800_000_000);
    let id = uuid::Uuid::new_v4().to_string();
    let body = b"{}";
    let keys = DeliveryKeys::new(DeliveryKey::new(&previous).unwrap(), None).unwrap();
    let signature = delivery_signature::sign(&keys, &id, 1_800_000_000, body).unwrap();
    assert_eq!(
        receiver
            .verify_completion(
                "registry",
                SignedContent {
                    id: &id,
                    timestamp: "1800000000",
                    signature: &signature,
                    body,
                },
                now
            )
            .unwrap(),
        ("casework", 7),
    );
}

#[test]
fn completion_key_refusals_render_each_sentence_once() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("review-token", b"outgoing-review-token");
    fixture.write_secret("review-key", &[1; 32]);
    fixture.write_secret("short", &[2; 31]);
    fixture.write_secret("previous", &[1; 32]);
    let current = "reviewAuthorities.casework.completion.hmacSha256KeyRef";
    let previous = "reviewAuthorities.casework.completion.previousHmacSha256KeyRef";
    for (binding, field, reason, action) in [
        (
            completion_binding("casework", "registry").replace("file/review-key", "file/short"),
            "hmacSha256KeyRef",
            format!("{current} has 31 bytes (trailing newline: false)."),
            "Supply 32 to 64 exact key bytes.".to_owned(),
        ),
        (
            completion_binding("casework", "registry").replace("file/review-key", "file/missing"),
            "hmacSha256KeyRef",
            format!("{current} could not be resolved: the referenced secret is unavailable."),
            "Create the secret under the configured provider, or correct the name.".to_owned(),
        ),
        (
            format!("{}      previousHmacSha256KeyRef: secret:file/previous\n", completion_binding("casework", "registry")),
            "previousHmacSha256KeyRef",
            format!("{previous} holds the same bytes as {current}."),
            format!("To rotate, write 32 new random bytes to the secret {current} references and keep the old bytes behind {previous}."),
        ),
    ] {
        let raw = format!("{}reviewAuthorities:\n{binding}", valid_runtime(&fixture.secret_root, &fixture.package_root));
        let config = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).unwrap();
        let error = config.activate_review_authorities(&compiled_webhooks(&[])).err().expect("key is refused");
        assert_eq!(error.to_string(), format!("{reason} {action}"));
        assert_eq!(
            error.render_human(None),
            format!("error[breg.runtime.invalid-delivery-key] /reviewAuthorities/casework/completion/{field}\n  {reason}\n  next: {action}\n1 error, 0 warnings in 1 file\n"),
        );
    }
}

#[test]
fn completion_authorities_with_distinct_references_to_equal_keys_are_refused() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("review-key", &[1; 32]);
    fixture.write_secret("second-key", &[1; 32]);
    let raw = format!(
        "{}reviewAuthorities:\n{}{}",
        valid_runtime(&fixture.secret_root, &fixture.package_root),
        completion_binding("casework-a", "registry-a"),
        completion_binding("casework-b", "registry-b")
            .replace("secret:file/review-key", "secret:file/second-key"),
    );
    let runtime = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE).unwrap();
    let error = runtime
        .activate_event_destinations(&compiled_webhooks(&[]))
        .unwrap_err();
    assert_eq!(error.to_string(), "reviewAuthorities.casework-a.completion.hmacSha256KeyRef and reviewAuthorities.casework-b.completion.hmacSha256KeyRef resolve to the same key bytes. Give reviewAuthorities.casework-b.completion.hmacSha256KeyRef its own key by writing 32 new random bytes to another secret and referencing it there.");
}

#[test]
fn two_authorities_sharing_a_recipient_binding_are_refused() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("review-token", b"outgoing-review-token");
    fixture.write_secret("review-key", &[1; 32]);
    let raw = format!(
        "{}reviewAuthorities:\n{}{}",
        valid_runtime(&fixture.secret_root, &fixture.package_root),
        completion_binding("casework-a", "registry"),
        completion_binding("casework-b", "registry")
    );
    let error = parse_runtime_config_with_env(&raw, env_lookup, PRODUCTION_POSTURE)
        .expect_err("duplicate recipient refused")
        .to_string();
    assert!(error.contains("reviewAuthorities.casework-a.completion.recipientBinding and reviewAuthorities.casework-b.completion.recipientBinding"), "{error}");
}

#[test]
fn event_destination_missing_oversized_and_unsafe_secrets_fail_value_free() {
    const SECRET_CANARY: &str = "event-secret-reference-canary";

    let fixture = RuntimeFixture::new();
    let compiled = compiled_webhooks(&[("case-operations", 5_000, 5)]);
    for (key_ref, tls) in [
        (format!("secret:file/{SECRET_CANARY}"), "".to_owned()),
        (
            "secret:file/event-hmac-key".to_owned(),
            format!("      tls:\n        caBundleRef: secret:file/{SECRET_CANARY}\n"),
        ),
    ] {
        if !tls.is_empty() {
            fixture.write_secret("event-hmac-key", &[0x41; 32]);
        }
        let binding = event_destination_binding(
            "case-operations",
            "https://events.example/",
            "/hooks/registry",
            &key_ref,
            4_000,
            4,
        )
        .replace(
            "      deliveryCeilings:\n",
            &format!("{tls}      deliveryCeilings:\n"),
        );
        let config = parse_runtime_config_with_env(
            &runtime_with_event_destinations(&fixture, &binding),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("secret-ref runtime parses");
        let error = config
            .activate_event_destinations(&compiled)
            .expect_err("missing secret refused");
        if tls.is_empty() {
            assert!(matches!(
                error,
                EventDestinationActivationError::SigningKeyUnavailable { .. }
            ));
        } else {
            assert_eq!(error, EventDestinationActivationError::Secret);
        }
        assert!(!format!("{error:?} {error}").contains(SECRET_CANARY));
    }

    let oversized_key = vec![0x51; 64 * 1024 + 1];
    fixture.write_secret("oversized-event-key", &oversized_key);
    let oversized = parse_runtime_config_with_env(
        &runtime_with_event_destinations(
            &fixture,
            &event_destination_binding(
                "case-operations",
                "https://events.example/",
                "/hooks/registry",
                "secret:file/oversized-event-key",
                4_000,
                4,
            ),
        ),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect("oversized secret ref parses");
    assert!(matches!(
        oversized
            .activate_event_destinations(&compiled)
            .expect_err("oversized secret refused by the shared loader"),
        EventDestinationActivationError::SigningKeyUnavailable { .. }
    ));

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;

        fixture.write_secret("unsafe-event-key", &[0x52; 32]);
        fs::set_permissions(
            fixture.secret_root.join("unsafe-event-key"),
            fs::Permissions::from_mode(0o644),
        )
        .expect("unsafe permissions set");
        let unsafe_file = parse_runtime_config_with_env(
            &runtime_with_event_destinations(
                &fixture,
                &event_destination_binding(
                    "case-operations",
                    "https://events.example/",
                    "/hooks/registry",
                    "secret:file/unsafe-event-key",
                    4_000,
                    4,
                ),
            ),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("unsafe secret ref parses");
        assert!(matches!(
            unsafe_file
                .activate_event_destinations(&compiled)
                .expect_err("unsafe secret file refused by the shared loader"),
            EventDestinationActivationError::SigningKeyUnavailable { .. }
        ));
    }
}

#[tokio::test]
async fn production_event_policy_refuses_literal_metadata_and_unallowed_private_destinations() {
    let fixture = RuntimeFixture::new();
    fixture.write_secret("event-hmac-key", &[0x41; 32]);
    let compiled = compiled_webhooks(&[("case-operations", 5_000, 5)]);

    for (origin, expected) in [
        (
            "https://169.254.169.254/",
            DestinationSendError::CloudMetadataDenied,
        ),
        (
            "https://10.20.30.40/",
            DestinationSendError::PrivateAddressNotAllowed,
        ),
    ] {
        let config = parse_runtime_config_with_env(
            &runtime_with_event_destinations(
                &fixture,
                &event_destination_binding(
                    "case-operations",
                    origin,
                    "/hooks/registry",
                    "secret:file/event-hmac-key",
                    4_000,
                    4,
                ),
            ),
            env_lookup,
            PRODUCTION_POSTURE,
        )
        .expect("literal HTTPS binding parses");
        let activated = config
            .activate_event_destinations(&compiled)
            .expect("literal HTTPS binding activates under platform authority");
        let destination = activated
            .lookup("case-operations")
            .expect("compiled destination is active");
        let request = destination
            .request_template()
            .render_signed_event(event_headers(), br#"{"label":"value"}"#.to_vec())
            .expect("event request renders");
        let error = destination
            .policy()
            .send(request, Duration::from_secs(1))
            .await
            .expect_err("platform policy refuses the literal address");
        assert_eq!(error, expected);
        let rendered = format!("{error:?} {error} {activated:?}");
        assert!(!rendered.contains(origin));
    }
}

fn env_lookup(name: &str) -> Option<String> {
    match name {
        "BREG_RUNTIME_CONFIG_DATABASE_URL" => Some(DATABASE_URL_CANARY.to_owned()),
        "BREG_RUNTIME_CONFIG_MIGRATION_DATABASE_URL" => {
            Some(MIGRATION_DATABASE_URL_CANARY.to_owned())
        }
        _ => None,
    }
}

fn runtime_with_discovery_source(fixture: &RuntimeFixture) -> String {
    valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "        jwksCache:\n",
        "        jwksSource:\n          type: discovery\n        jwksCache:\n",
    )
}

fn runtime_with_static_jwks_ref(fixture: &RuntimeFixture, document_ref: &str) -> String {
    valid_runtime(&fixture.secret_root, &fixture.package_root)
    .replace(
        "        jwksCache:\n",
        &format!("        jwksSource:\n          type: static\n          documentRef: {document_ref}\n        jwksCache:\n"),
    )
}

fn static_jwks_document(keys: &[Value]) -> String {
    let document = json!({ "keys": keys });
    serde_json::to_string(&document).expect("test JWKS serializes")
}

fn static_ed25519_jwk(kid: &str) -> Value {
    let mut public = PrivateJwk::parse(registry_platform_testing::fixtures::ED25519_PRIVATE_JWK)
        .expect("fixture private JWK parses")
        .public();
    public.kid = Some(kid.to_owned());
    serde_json::to_value(public).expect("public JWK serializes")
}

fn es256_jwk_with_point(kid: &str, x: Vec<u8>, y: Vec<u8>) -> Value {
    json!({
        "kty": "EC",
        "kid": kid,
        "alg": "ES256",
        "crv": "P-256",
        "x": URL_SAFE_NO_PAD.encode(x),
        "y": URL_SAFE_NO_PAD.encode(y),
    })
}

fn rsa_jwk(kid: &str, modulus_bytes: usize, exponent: &str) -> Value {
    json!({
        "kty": "RSA",
        "kid": kid,
        "alg": "RS256",
        "n": URL_SAFE_NO_PAD.encode(vec![0xff; modulus_bytes]),
        "e": exponent,
    })
}

fn with_member(mut value: Value, member: &str, replacement: Value) -> Value {
    value
        .as_object_mut()
        .expect("test JWK is an object")
        .insert(member.to_owned(), replacement);
    value
}

fn without_member(mut value: Value, member: &str) -> Value {
    value
        .as_object_mut()
        .expect("test JWK is an object")
        .remove(member);
    value
}

fn environment_lock() -> std::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

async fn async_environment_lock() -> tokio::sync::MutexGuard<'static, ()> {
    static LOCK: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| tokio::sync::Mutex::new(()))
        .lock()
        .await
}

struct RuntimeFixture {
    root: PathBuf,
    secret_root: PathBuf,
    package_root: PathBuf,
}

impl RuntimeFixture {
    fn new() -> Self {
        static COUNTER: AtomicUsize = AtomicUsize::new(0);
        let suffix = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("clock is after epoch")
            .as_nanos();
        let counter = COUNTER.fetch_add(1, Ordering::SeqCst);
        let root = std::env::temp_dir()
            .canonicalize()
            .expect("temporary parent canonicalizes")
            .join(format!(
                "breg-runtime-config-test-{suffix}-{}-{counter}",
                std::process::id()
            ));
        fs::create_dir(&root).expect("temporary fixture root creates");
        let secret_root = root.join("secrets");
        let package_root = root.join("package");
        fs::create_dir(&secret_root).expect("secret root creates");
        fs::create_dir(&package_root).expect("package root creates");
        fs::write(secret_root.join("audit-key"), AUDIT_KEY_CANARY).expect("audit secret writes");
        fs::write(secret_root.join("cursor-key"), [0x52_u8; 32]).expect("cursor secret writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(
                secret_root.join("audit-key"),
                fs::Permissions::from_mode(0o600),
            )
            .expect("audit secret permissions set");
            fs::set_permissions(
                secret_root.join("cursor-key"),
                fs::Permissions::from_mode(0o600),
            )
            .expect("cursor secret permissions set");
        }
        Self {
            root,
            secret_root,
            package_root,
        }
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root.join(name)
    }

    fn write_secret(&self, name: &str, bytes: &[u8]) {
        let path = self.secret_root.join(name);
        fs::write(&path, bytes).expect("event secret writes");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))
                .expect("event secret permissions set");
        }
    }
}

impl Drop for RuntimeFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

#[tokio::test]
async fn attachment_storage_defaults_to_database_and_validates_operator_binding() {
    use registry_breg::attachment_storage::AttachmentStorage;
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let default = parse_runtime_config(&base, PRODUCTION_POSTURE).unwrap();
    assert!(matches!(
        default
            .activate_attachment_storage("registry")
            .await
            .unwrap(),
        AttachmentStorage::Database
    ));
    let explicit = parse_runtime_config(
        &format!("{base}\nattachmentStorage: {{type: database}}\n"),
        PRODUCTION_POSTURE,
    )
    .unwrap();
    assert!(matches!(
        explicit
            .activate_attachment_storage("registry")
            .await
            .unwrap(),
        AttachmentStorage::Database
    ));
    let invalid = format!(
        "{base}\nattachmentStorage:\n  type: s3\n  url: http://public.example\n  bucket: test-bucket\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n"
    );
    let error = parse_runtime_config(&invalid, PRODUCTION_POSTURE).unwrap_err();
    assert_eq!(error, RuntimeConfigError::InvalidAttachmentStorage);
    assert_eq!(path_of(&error), "/attachmentStorage");
    assert_eq!(code_of(&error), "breg.runtime.invalid-attachment-storage");
    let valid = invalid.replace("http://public.example", "https://storage-canary.example");
    let config = parse_runtime_config(&valid, PRODUCTION_POSTURE).unwrap();
    assert!(!format!("{config:?}").contains("storage-canary"));
}

#[test]
fn attachment_verification_defaults_off_and_validates_operator_binding() {
    use registry_breg::attachment_verification::AttachmentVerification;
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    assert!(matches!(
        parse_runtime_config(&base, PRODUCTION_POSTURE)
            .unwrap()
            .activate_attachment_verification()
            .unwrap(),
        AttachmentVerification::Disabled
    ));
    assert!(matches!(
        parse_runtime_config(
            &format!("{base}\nattachmentVerification: {{type: disabled}}\n"),
            PRODUCTION_POSTURE
        )
        .unwrap()
        .activate_attachment_verification()
        .unwrap(),
        AttachmentVerification::Disabled
    ));
    let invalid = format!(
        "{base}\nattachmentVerification:\n  type: http\n  url: http://public.example/verify\n  policyId: scanner-rules-v1\n  authorizationRef: secret:file/verifier-token\n"
    );
    let error = parse_runtime_config(&invalid, PRODUCTION_POSTURE).unwrap_err();
    assert_eq!(error, RuntimeConfigError::InvalidAttachmentVerification);
    assert_eq!(path_of(&error), "/attachmentVerification");
    assert_eq!(
        code_of(&error),
        "breg.runtime.invalid-attachment-verification"
    );
    fixture.write_secret("verifier-token", b"verifier-token-canary");
    let valid = invalid.replace("http://public.example", "https://verifier-canary.example");
    let config = parse_runtime_config(&valid, PRODUCTION_POSTURE).unwrap();
    assert!(!format!("{config:?}").contains("verifier-canary"));
    assert!(matches!(
        config.activate_attachment_verification().unwrap(),
        AttachmentVerification::Http(_)
    ));
}

#[test]
fn one_attempt_budget_covers_the_storage_read_and_the_verifier_call() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let both = |storage: u32, verifier: u32| {
        format!(
            "{base}\nattachmentStorage:\n  type: s3\n  url: https://storage.example\n  bucket: test-bucket\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n  attemptTimeoutMilliseconds: {storage}\n\
             attachmentVerification:\n  type: http\n  url: https://scanner.example/verify\n  policyId: scanner-rules-v1\n  authorizationRef: secret:file/verifier-token\n  attemptTimeoutMilliseconds: {verifier}\n"
        )
    };
    parse_runtime_config(&both(30_000, 25_000), PRODUCTION_POSTURE)
        .expect("the largest pair the budget holds");

    let error = parse_runtime_config(&both(30_000, 25_001), PRODUCTION_POSTURE).unwrap_err();
    assert_eq!(error, RuntimeConfigError::AttachmentAttemptBudgetExceeded);
    assert_eq!(
        code_of(&error),
        "breg.runtime.attachment-attempt-budget-exceeded"
    );
    assert_eq!(
        path_of(&error),
        "/attachmentVerification/attemptTimeoutMilliseconds"
    );
    let [diagnostic] = <[_; 1]>::try_from(error.diagnostics(None)).unwrap();
    for named in [
        "attachmentStorage.attemptTimeoutMilliseconds",
        "attachmentVerification.attemptTimeoutMilliseconds",
        "55000",
    ] {
        assert!(diagnostic.message.contains(named), "{}", diagnostic.message);
        assert!(
            diagnostic.suggested_action.contains(named),
            "{}",
            diagnostic.suggested_action
        );
    }

    // Each timeout alone may reach the shared maximum when the other side
    // makes no network call.
    let database_storage = format!(
        "{base}\nattachmentVerification:\n  type: http\n  url: https://scanner.example/verify\n  policyId: scanner-rules-v1\n  authorizationRef: secret:file/verifier-token\n  attemptTimeoutMilliseconds: 55000\n"
    );
    parse_runtime_config(&database_storage, PRODUCTION_POSTURE)
        .expect("a database read takes no storage budget");
    let disabled_verification = format!(
        "{base}\nattachmentStorage:\n  type: s3\n  url: https://storage.example\n  bucket: test-bucket\n  region: us-east-1\n  accessKeyIdRef: secret:file/access\n  secretAccessKeyRef: secret:file/key\n  attemptTimeoutMilliseconds: 60000\n"
    );
    parse_runtime_config(&disabled_verification, PRODUCTION_POSTURE)
        .expect("storage alone serves requests, not verification attempts");
}

#[test]
fn field_encryption_is_absent_by_default_and_validates_operator_binding() {
    use registry_breg::field_encryption::FieldEncryptionProvider;
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let default = parse_runtime_config(&base, PRODUCTION_POSTURE).unwrap();
    assert!(
        default.field_encryption().provider().is_none(),
        "field encryption is unconfigured by default"
    );

    let transit = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: /run/transit/proxy.sock\n    mount: transit\n    keyName: breg-field-dek\n"
    );
    let config = parse_runtime_config(&transit, PRODUCTION_POSTURE).unwrap();
    assert!(matches!(
        config.field_encryption().provider(),
        Some(FieldEncryptionProvider::Transit(_))
    ));
    let rendered = format!("{config:?}");
    assert!(
        !rendered.contains("/run/transit"),
        "no socket path in debug"
    );
    assert!(!rendered.contains("breg-field-dek"), "no key name in debug");

    let local = format!(
        "{base}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/breg-field-dek\n"
    );
    let config = parse_runtime_config(&local, DEVELOPMENT_POSTURE).unwrap();
    assert!(matches!(
        config.field_encryption().provider(),
        Some(FieldEncryptionProvider::LocalFile { .. })
    ));

    for invalid in [
        // A relative socket path never reaches a provider.
        format!(
            "{base}\nfieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: transit.sock\n    mount: transit\n    keyName: breg-field-dek\n"
        ),
        // The local data key must come from a secret file.
        format!(
            "{base}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:env/BREG_FIELD_DEK\n"
        ),
    ] {
        let error = parse_runtime_config(&invalid, DEVELOPMENT_POSTURE).unwrap_err();
        assert_eq!(error, RuntimeConfigError::InvalidFieldEncryption);
        assert_eq!(path_of(&error), "/fieldEncryption");
        assert_eq!(code_of(&error), "breg.runtime.invalid-field-encryption");
    }
    // The request timeout stays above zero and at or below the provider
    // maximum, refused at decode where the member is.
    for timeout in ["0", "30001"] {
        let invalid = format!(
            "{base}\nfieldEncryption:\n  provider:\n    type: transit\n    unixSocketPath: /run/transit/proxy.sock\n    mount: transit\n    keyName: breg-field-dek\n    attemptTimeoutMilliseconds: {timeout}\n"
        );
        let error = parse_runtime_config(&invalid, PRODUCTION_POSTURE).unwrap_err();
        assert_eq!(
            reader_refusal(&error),
            (
                "config.out-of-range",
                "/fieldEncryption/provider/attemptTimeoutMilliseconds"
            )
        );
    }
    // An unknown provider type never parses as a document at all, so it is
    // refused before field-encryption validation runs.
    let unknown_type = format!("{base}\nfieldEncryption:\n  provider:\n    type: kms\n");
    assert_eq!(
        refusal(parse_runtime_config(&unknown_type, PRODUCTION_POSTURE).unwrap_err()),
        READER
    );
}

#[test]
fn an_audit_key_that_is_not_a_secret_reference_is_refused_at_the_reference() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for reference in ["audit-key", "secret:vault/audit-key", "\"\""] {
        let configured = base.replace(
            "  hashKeyRef: secret:file/audit-key\n",
            &format!("  hashKeyRef: {reference}\n"),
        );
        let error = parse_runtime_config(&configured, PRODUCTION_POSTURE)
            .expect_err("an audit key that is not a secret reference is refused");
        assert_eq!(
            reader_refusal(&error),
            ("config.invalid-value", "/audit/hashKeyRef"),
            "{reference} is refused as the audit key"
        );
    }
}

/// CFG-CHANGE-2: the status resource member is named for what it binds, and
/// the Casework-named spelling it replaced is refused with the key to write.
#[test]
fn a_task_status_casework_resource_is_refused_naming_status_resource() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let status = json!({
        "sourceIssuer":"urn:casework:source",
        "baseUrl":"https://unreachable-status.invalid",
        "tokenEndpoint":"https://identity.example/token",
        "clientAssertionAudience":"urn:identity:test",
        "clientId":"breg-task-status",
        "privateKeyRef":"secret:file/missing-task-status-key",
        "caseworkResource":"urn:casework:test"
    });
    let error = parse_runtime_config_with_env(
        &format!("{base}\ntaskGrantStatus: {}\n", json!([status])),
        env_lookup,
        PRODUCTION_POSTURE,
    )
    .expect_err("the Casework-named spelling is refused");
    assert_eq!(
        reader_refusal(&error),
        ("config.removed-key", "/taskGrantStatus/0/caseworkResource")
    );
    let rendered = format!("{error} {}", error.render_human(None));
    assert!(rendered.contains("statusResource"), "{rendered}");
}

#[test]
fn task_status_structural_bindings_are_refused_before_runtime_activation() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let status = json!({
        "sourceIssuer":"urn:casework:source",
        "baseUrl":"https://unreachable-status.invalid",
        "tokenEndpoint":"http://127.0.0.1:1/token",
        "clientAssertionAudience":"urn:identity:test",
        "clientId":"breg-task-status",
        "privateKeyRef":"secret:file/missing-task-status-key",
        "statusResource":"urn:casework:test",
        "caBundleRef":"secret:file/missing-task-status-ca"
    });
    parse_runtime_config(
        &format!("{base}\ntaskGrantStatus: {}\n", json!([status.clone()])),
        PRODUCTION_POSTURE,
    )
    .expect("nonsecret structural checking performs no secret/network I/O");
    for (field, value) in [
        ("sourceIssuer", "not-an-absolute-issuer"),
        ("baseUrl", "http://public.test"),
        ("tokenEndpoint", "https://user@identity.test/token"),
        ("clientId", ""),
        ("clientAssertionAudience", ""),
        ("statusResource", "not-an-absolute-resource"),
        ("statusScope", "two scopes"),
        ("statusPath", "/v1/task-grants/status"),
    ] {
        let mut invalid = status.clone();
        invalid[field] = json!(value);
        let error = parse_runtime_config(
            &format!("{base}\ntaskGrantStatus: {}\n", json!([invalid])),
            PRODUCTION_POSTURE,
        )
        .unwrap_err();
        if field == "tokenEndpoint" || field == "clientId" || field == "clientAssertionAudience" {
            let diagnostic = &error.diagnostics(None)[0];
            assert_eq!(diagnostic.path, format!("/taskGrantStatus/0/{field}"));
            assert_eq!(diagnostic.code, "config.invalid-value");
        } else {
            assert_eq!(error, RuntimeConfigError::InvalidTaskGrantStatus, "{field}");
        }
    }
    for count in [2, 33] {
        let entries: Vec<_> = (0..count)
            .map(|index| {
                let mut entry = status.clone();
                if count == 33 {
                    entry["sourceIssuer"] = json!(format!("urn:casework:source:{index}"));
                }
                entry
            })
            .collect();
        assert_eq!(
            parse_runtime_config(
                &format!("{base}\ntaskGrantStatus: {}\n", json!(entries)),
                PRODUCTION_POSTURE
            )
            .unwrap_err(),
            RuntimeConfigError::InvalidTaskGrantStatus
        );
    }
    let mut invalid = status.clone();
    invalid["statusResource"] = json!("not-an-absolute-resource");
    let error = parse_runtime_config(
        &format!("{base}\ntaskGrantStatus: {}\n", json!([invalid])),
        PRODUCTION_POSTURE,
    )
    .unwrap_err();
    let diagnostic = &error.diagnostics(None)[0];
    assert_eq!(diagnostic.path, "/taskGrantStatus");
    assert_eq!(diagnostic.code, "breg.runtime.invalid-task-grant-status");
    assert!(error.to_string().contains("at most 32"));
    assert!(!fixture.secret_root.join("missing-task-status-key").exists());
    assert!(!fixture.secret_root.join("missing-task-status-ca").exists());
}

fn external_source_entry(digest: &str, ca_file: &Path) -> Value {
    let pack = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/external-projections/pack.yaml")
        .canonicalize()
        .expect("example pack exists");
    json!({
        "packFile": pack.to_str().unwrap(),
        "packDigest": digest,
        "connection": {"id": "synthetic-licensing", "endpoints": [{
            "endpoint": "synthetic-registry",
            "baseUrl": "https://source.example.test",
            "tlsTrustProfile": "source-ca",
            "credential": {"type": "static-api-key", "valueRef": "secret:file/source-key"}}],
            "outboundTls": {"trustProfiles": {"source-ca": {"caBundleFile": ca_file.to_str().unwrap()}}}},
        "endpointPolicies": [{"endpoint": "synthetic-registry",
            "baseUrl": "https://source.example.test", "tlsTrustProfile": "source-ca",
            "clientIdentity": "forbidden", "authentication": {"type": "static-api-key"}}],
        "allowedFields": ["given-name", "family-name"],
        "grantValidUntil": "2030-01-01T00:00:00Z",
        "acquisition": {"maximumDataOperations": 8, "attemptTimeoutMilliseconds": 8000,
            "maximumResponseBytes": 262144}
    })
}

fn external_sources_runtime(fixture: &RuntimeFixture, entries: Value) -> String {
    format!(
        "{}externalSources: {entries}\n",
        valid_runtime(&fixture.secret_root, &fixture.package_root)
    )
}

#[test]
fn an_external_source_entry_is_keyed_by_its_projection_and_errors_name_its_member() {
    let fixture = RuntimeFixture::new();
    let ca = fixture.path("source-ca.pem");
    fs::write(&ca, "").expect("ca fixture writes");
    let entry = external_source_entry("sha256:not-a-digest", &ca);
    let error = parse_runtime_config(
        &external_sources_runtime(&fixture, json!({"person-indexed": entry})),
        PRODUCTION_POSTURE,
    )
    .unwrap_err();
    assert_eq!(
        path_of(&error),
        "/externalSources/person-indexed/packDigest"
    );
}

#[test]
fn retired_refresh_members_are_unknown_to_the_runtime_reader() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for (block, member) in [
        ("externalRefresh: {workers: {}}", "workers"),
        (
            "externalRefresh: {plans: {p: {target: {view: v, link: l}, worker: {accessProfile: a, requesterClient: c, principal: x, rowClaims: {}}, intervalSeconds: 1, refreshLabels: true}}}",
            "refreshLabels",
        ),
    ] {
        let error = parse_runtime_config(&format!("{base}{block}\n"), PRODUCTION_POSTURE).unwrap_err();
        assert!(
            path_of(&error).ends_with(member) || error.to_string().contains(member),
            "{member}: {} {error}",
            path_of(&error)
        );
    }
}

#[test]
fn the_offline_check_binds_an_external_source_against_the_package() {
    let fixture = RuntimeFixture::new();
    let ca = fixture.path("source-ca.pem");
    fs::write(&ca, "").expect("ca fixture writes");
    let pack = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/external-projections/pack.yaml");
    let digest = registry_platform_config::sha256_uri(&fs::read(&pack).expect("pack reads"));
    let source = external_sources_runtime(
        &fixture,
        json!({"person-indexed": external_source_entry(&digest, &ca)}),
    );
    let path = fixture.path("runtime-external.yaml");
    fs::write(&path, &source).expect("runtime fixture writes");
    let example = include_str!("../../../products/breg/examples/external-views/registry.yaml");
    let compile = |text: &str| {
        let project =
            registry_breg::contract::parse_project_yaml(text.as_bytes()).expect("example parses");
        compile_project(&project, &[], CompileProfile::Authoring).expect("example compiles")
    };
    let matching = check_runtime_config(&path, true, Some(&compile(example)), PRODUCTION_POSTURE);
    assert!(
        matching
            .diagnostics
            .iter()
            .all(|diagnostic| diagnostic.code != "breg.runtime.invalid-external-sources"),
        "{:?}",
        matching.diagnostics
    );
    let mismatched = check_runtime_config(
        &path,
        true,
        Some(&compile(
            &example.replace("scope: licensing-holders", "scope: another-scope"),
        )),
        PRODUCTION_POSTURE,
    );
    let diagnostic = mismatched
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.runtime.invalid-external-sources")
        .unwrap_or_else(|| panic!("{:?}", mismatched.diagnostics));
    assert_eq!(diagnostic.path, "/externalSources/person-indexed/packFile");
    assert!(diagnostic.message.contains("another-scope"));
    assert!(diagnostic.message.contains("licensing-holders"));
}

/// The serialized source writes an absent optional member as null, which an
/// authored file never carries.
fn without_nulls(value: &mut Value) {
    match value {
        Value::Object(members) => {
            members.retain(|_, member| !member.is_null());
            members.values_mut().for_each(without_nulls);
        }
        Value::Array(items) => items.iter_mut().for_each(without_nulls),
        _ => {}
    }
}

#[test]
fn a_refresh_worker_profile_with_a_consent_boundary_is_refused() {
    // The consent fixture declares a consent-gated service profile; a refresh
    // profile that keeps the gate has no recipient to satisfy it.
    let authored =
        registry_breg::contract::parse_project_yaml(include_bytes!("fixtures/consent-access.yaml"))
            .expect("the consent fixture parses");
    let mut project = serde_json::to_value(authored).expect("the project serializes");
    without_nulls(&mut project);
    project["externalRecordTypes"] = json!({"external-person": {"authority": "urn:example:population-register",
        "identifierScheme": "urn:example:person-number",
        "fields": [{"id": "family-name", "type": "string", "classification": "internal"}]
    }});
    project["externalProjections"] = json!({"person-indexed": {"recordType": "external-person",
        "sourceRoute": "person-batch", "sourceRouteVersion": "1",
        "purpose": "food-assistance", "scope": "population", "mode": "indexed",
        "cardinality": "one", "cacheTtlSeconds": 300, "fields": ["family-name"]
    }});
    project["externalViews"] = json!({"person-view": {"recordType": "person",
        "links": [{"id": "register", "projection": "person-indexed", "fromField": "district"}]
    }});
    let mut refresh = project["accessProfiles"]["food-targeting"].clone();
    refresh["default"] = json!(false);
    refresh["requesterClients"] = json!(["wfp-scope"]);
    refresh["permissions"] = json!({
        "records": [{
            "recordType": "person", "rowBoundaries": "unrestricted",
            "operations": ["list"], "readableFields": ["district"],
            "requireConsent": [{"record": "consent-decision", "on": "id"}]
        }],
        "refreshExternalProjections": ["person-indexed"]
    });
    project["accessProfiles"]["person-refresh"] = refresh;
    let registry = compile_project(
        &parse_project_json(&serde_json::to_vec(&project).unwrap()).expect("the project parses"),
        &[],
        CompileProfile::Authoring,
    )
    .expect("a refresh profile with a consent boundary compiles");

    let fixture = RuntimeFixture::new();
    let ca = fixture.path("source-ca.pem");
    fs::write(&ca, "").expect("ca fixture writes");
    let pack = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/external-projections/pack.yaml");
    let digest = registry_platform_config::sha256_uri(&fs::read(&pack).expect("pack reads"));
    let mut runtime = external_sources_runtime(
        &fixture,
        json!({"person-indexed": external_source_entry(&digest, &ca)}),
    );
    runtime.push_str(
        "externalRefresh:\n  plans:\n    people:\n      target: {view: person-view, link: register}\n      worker:\n        accessProfile: person-refresh\n        requesterClient: wfp-scope\n        principal: refresh-service\n      intervalSeconds: 60\n",
    );
    let path = fixture.path("runtime-refresh-consent.yaml");
    fs::write(&path, &runtime).expect("runtime fixture writes");
    let check = check_runtime_config(&path, true, Some(&registry), PRODUCTION_POSTURE);
    let diagnostic = check
        .diagnostics
        .iter()
        .find(|diagnostic| diagnostic.code == "breg.external-refresh.profile-authority-missing")
        .unwrap_or_else(|| panic!("{:?}", check.diagnostics));
    assert_eq!(
        diagnostic.path,
        "/externalRefresh/plans/people/worker/accessProfile"
    );
    assert!(diagnostic.message.contains("consent boundary"));
}

#[test]
fn http_public_origin_requires_development_posture() {
    let fixture = RuntimeFixture::new();
    let configured = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "  bind: 127.0.0.1:8080",
        "  bind: 127.0.0.1:8080\n  publicOrigin: http://127.0.0.1:8080",
    );
    let refusal = parse_runtime_config(&configured, PRODUCTION_POSTURE).unwrap_err();
    let diagnostics = refusal.diagnostics(None);
    let diagnostic = diagnostics
        .iter()
        .find(|item| item.code == "breg.posture.http-public-origin")
        .unwrap();
    assert_eq!(diagnostic.path, "/listener/publicOrigin");
    assert!(diagnostic.suggested_action.contains("HTTPS origin"));
    assert!(diagnostic
        .suggested_action
        .contains("--posture development"));
    let config = parse_runtime_config(&configured, DEVELOPMENT_POSTURE).unwrap();
    assert!(config.posture_report().settings().iter().any(|item| {
        item.setting.code == "breg.posture.http-public-origin"
            && item.pointer.as_deref() == Some("/listener/publicOrigin")
    }));
    let non_loopback = configured.replace(
        "publicOrigin: http://127.0.0.1:8080",
        "publicOrigin: http://registry.example.test",
    );
    for posture in [PRODUCTION_POSTURE, DEVELOPMENT_POSTURE] {
        let error = parse_runtime_config(&non_loopback, posture).unwrap_err();
        assert_eq!(error, RuntimeConfigError::InvalidListener);
        assert!(error.diagnostics(None)[0]
            .suggested_action
            .contains("HTTPS"));
    }
}

#[test]
fn malformed_loopback_public_origins_get_listener_diagnostics_in_both_postures() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    for origin in [
        "http://user@127.0.0.1:8080",
        "http://127.0.0.1:8080?query",
        "http://127.0.0.1:8080#fragment",
        "http://127.0.0.1:8080/path",
    ] {
        let configured = base.replace(
            "  bind: 127.0.0.1:8080",
            &format!("  bind: 127.0.0.1:8080\n  publicOrigin: '{origin}'"),
        );
        for posture in [PRODUCTION_POSTURE, DEVELOPMENT_POSTURE] {
            let error = parse_runtime_config(&configured, posture).unwrap_err();
            assert_eq!(
                error,
                RuntimeConfigError::InvalidListener,
                "{origin} {posture:?}"
            );
        }
    }
}

#[test]
fn offline_check_reports_invalid_field_encryption_alongside_custody_refusal() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root).replace(
        "  bind: 127.0.0.1:8080",
        "  bind: 127.0.0.1:8080\n  publicOrigin: http://127.0.0.1:8080",
    );
    let path = fixture.package_root.join("invalid-custody.yaml");
    fs::write(
        &path,
        format!("{base}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:env/FIELD_DEK\n"),
    )
    .unwrap();
    let check = check_runtime_config(&path, true, None, PRODUCTION_POSTURE);
    for code in [
        "breg.posture.http-public-origin",
        "breg.posture.local-key-custody",
        "breg.runtime.invalid-field-encryption",
    ] {
        assert!(
            check.diagnostics.iter().any(|item| item.code == code),
            "{code}"
        );
    }
}

#[test]
fn offline_check_reports_valid_local_file_custody_only_once() {
    let fixture = RuntimeFixture::new();
    let base = valid_runtime(&fixture.secret_root, &fixture.package_root);
    let path = fixture.package_root.join("local-custody.yaml");
    fs::write(
        &path,
        format!("{base}\nfieldEncryption:\n  provider:\n    type: local-file\n    dekRef: secret:file/dek\n"),
    )
    .unwrap();
    let check = check_runtime_config(&path, true, None, PRODUCTION_POSTURE);
    let errors = check
        .diagnostics
        .iter()
        .filter(|item| item.severity == registry_platform_yaml::Severity::Error)
        .map(|item| item.code.as_str())
        .collect::<Vec<_>>();
    assert_eq!(errors, ["breg.posture.local-key-custody"]);
}
