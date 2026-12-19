use super::*;
use registry_platform_yaml::{EnvelopeRule, Expect, FormatSpec, Reader, Report};

/// One shared block read alone, through the shared reader a runtime file's
/// members are read with, so these tests see what an operator sees.
const BLOCK: FormatSpec = FormatSpec {
    kind: "SharedRuntimeBlock",
    envelope: EnvelopeRule::Exempt {
        reason: "a shared runtime block read alone by its unit tests",
    },
    removed_keys: &[],
};

fn read_block<T: serde::de::DeserializeOwned>(yaml: &str) -> Result<T, Report> {
    Reader::new("block.yaml")
        .decode::<T>(yaml.as_bytes(), &Expect::one(&BLOCK))
        .map(|decoded| decoded.value)
}

fn codes(report: &Report) -> Vec<&str> {
    report
        .diagnostics()
        .iter()
        .map(|diagnostic| diagnostic.code.as_str())
        .collect()
}

fn providers(yaml: &str) -> SecretProvidersConfig {
    read_block(yaml).expect("providers parse")
}

#[test]
fn secret_providers_must_enable_at_least_one_provider_with_an_absolute_root() {
    let error = providers("{}").check().expect_err("none refuses");
    assert_eq!(error.kind(), ConfigBlockErrorKind::NoSecretProvider);
    assert_eq!(error.field(), "secretProviders");

    let error = providers("file: {root: relative/secrets}")
        .check()
        .expect_err("relative root refuses");
    assert_eq!(error.kind(), ConfigBlockErrorKind::RelativePath);
    assert_eq!(error.field(), "secretProviders.file.root");

    providers("environment: {}").check().expect("env only");
    providers("file: {root: /run/secrets}\nenvironment: {}")
        .check()
        .expect("both");
    assert!(read_block::<SecretProvidersConfig>("environment: {x: 1}").is_err());
}

#[test]
fn a_reference_must_be_exact_and_its_provider_enabled() {
    let file_only = providers("file: {root: /run/secrets}");
    file_only
        .check_reference("audit.hashKeyRef", "secret:file/audit-key")
        .expect("file reference");
    let error = file_only
        .check_reference("audit.hashKeyRef", "secret:env/AUDIT_KEY")
        .expect_err("env disabled");
    assert_eq!(error.kind(), ConfigBlockErrorKind::SecretProviderDisabled);
    assert!(error.to_string().contains("secretProviders.environment"));

    let error = file_only
        .check_reference("audit.hashKeyRef", "plaintext-literal-key")
        .expect_err("invalid");
    assert_eq!(error.kind(), ConfigBlockErrorKind::InvalidSecretReference);
    assert!(!error.to_string().contains("plaintext-literal-key"));
}

#[test]
fn the_resolver_enables_exactly_the_declared_providers() {
    let resolver = providers("environment: {}")
        .resolver(None)
        .expect("resolver");
    assert!(matches!(
        resolver.resolve("secret:file/x"),
        Err(SecretError::ProviderDisabled)
    ));
}

#[cfg(unix)]
#[test]
fn a_database_ca_bundle_reads_as_a_public_document_and_a_url_as_a_secret() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("tempdir");
    let canonical = std::fs::canonicalize(root.path()).expect("canonical root");
    let shared = canonical.join("shared");
    std::fs::write(&shared, b"-----BEGIN CERTIFICATE-----\n").expect("write file");
    std::fs::set_permissions(&shared, std::fs::Permissions::from_mode(0o644)).expect("set 0644");
    let resolver = SecretProvidersConfig {
        file: Some(FileSecretProviderConfig::new(canonical)),
        environment: None,
    }
    .resolver(None)
    .expect("production resolver");

    assert_eq!(DatabaseMember::CaBundle.key(), "caBundleRef");
    assert_eq!(DatabaseMember::MigrationUrl.to_string(), "migrationUrlRef");
    assert!(DatabaseMember::CaBundle
        .read(&resolver, "secret:file/shared")
        .is_ok());
    let reference = SecretReference::parse("secret:file/shared").unwrap();
    assert!(DatabaseMember::CaBundle
        .read_reference(&resolver, &reference)
        .is_ok());
    for member in [DatabaseMember::RuntimeUrl, DatabaseMember::MigrationUrl] {
        assert_eq!(
            member.read(&resolver, "secret:file/shared").unwrap_err(),
            SecretError::UnsafeFile(crate::SecretFileCheck::WorldReadable)
        );
        assert_eq!(
            member.read_reference(&resolver, &reference).unwrap_err(),
            SecretError::UnsafeFile(crate::SecretFileCheck::WorldReadable)
        );
    }
}

/// A resolver over a fresh root holding each `(name, bytes)` as a 0644 file,
/// the mode a public document may have whatever the process umask.
#[cfg(unix)]
fn public_documents(files: &[(&str, &[u8])]) -> (tempfile::TempDir, SecretResolver) {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("tempdir");
    let canonical = std::fs::canonicalize(root.path()).expect("canonical root");
    for (name, bytes) in files {
        let path = canonical.join(name);
        std::fs::write(&path, bytes).expect("write file");
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("0644");
    }
    let resolver = SecretProvidersConfig {
        file: Some(FileSecretProviderConfig::new(canonical)),
        environment: None,
    }
    .resolver(None)
    .expect("production resolver");
    (root, resolver)
}

#[cfg(unix)]
#[test]
fn a_database_ca_bundle_is_read_as_its_bytes() {
    // The certificates are read where the bundle is used, so bytes that are
    // not UTF-8 reach that reader unchanged.
    let bytes = [0xff, 0xfe, 0xfd];
    let (_root, resolver) = public_documents(&[("binary", &bytes)]);
    let reference = SecretReference::parse("secret:file/binary").unwrap();
    let read = DatabaseMember::CaBundle
        .read(&resolver, "secret:file/binary")
        .unwrap();
    assert_eq!(read.expose_secret(), bytes);
    let read = DatabaseMember::CaBundle
        .read_reference(&resolver, &reference)
        .unwrap();
    assert_eq!(read.expose_secret(), bytes);
}

#[cfg(unix)]
#[test]
fn a_database_ca_bundle_accepts_every_text_shape_of_pem() {
    let certificate = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n";
    let bom = [b"\xEF\xBB\xBF".as_slice(), certificate.as_bytes()].concat();
    let crlf = certificate.replace('\n', "\r\n");
    let several = format!("issuer comment\n{certificate}{certificate}  \n");
    let (_root, resolver) = public_documents(&[
        ("bom", &bom),
        ("crlf", crlf.as_bytes()),
        ("several", several.as_bytes()),
    ]);
    for name in ["bom", "crlf", "several"] {
        assert!(
            DatabaseMember::CaBundle
                .read(&resolver, &format!("secret:file/{name}"))
                .is_ok(),
            "{name}"
        );
    }
}

#[cfg(unix)]
#[test]
fn a_private_key_is_refused_in_a_ca_bundle_of_any_encoding() {
    let key = [
        &[0xff, 0xfe][..],
        b"\n-----BEGIN PRIVATE KEY-----\nMII\n-----END PRIVATE KEY-----\n",
    ]
    .concat();
    let (_root, resolver) = public_documents(&[("key", &key)]);
    assert_eq!(
        DatabaseMember::CaBundle
            .read(&resolver, "secret:file/key")
            .unwrap_err(),
        SecretError::PrivateKeyInPublicDocument
    );
}

#[cfg(unix)]
#[test]
fn secret_providers_resolver_relaxes_secret_file_permissions_only_with_a_development_witness() {
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().expect("tempdir");
    let canonical = std::fs::canonicalize(root.path()).expect("canonical root");
    let secret_path = canonical.join("token");
    std::fs::write(&secret_path, b"shared-secret-canary").expect("write secret");
    std::fs::set_permissions(&secret_path, std::fs::Permissions::from_mode(0o644))
        .expect("set 0644");

    let config = SecretProvidersConfig {
        file: Some(FileSecretProviderConfig::new(canonical)),
        environment: None,
    };

    assert_eq!(
        config
            .resolver(None)
            .expect("production resolver")
            .resolve("secret:file/token")
            .unwrap_err(),
        SecretError::UnsafeFile(crate::SecretFileCheck::WorldReadable)
    );

    let development = crate::RuntimeConfigLoader::new(
        crate::RuntimeEnvelope {
            api_version: "registry.registrystack.org/example/v1alpha1",
            kind: "ExampleRuntimeConfig",
        },
        crate::DeclaredPosture {
            posture: crate::Posture::Development,
            source: crate::PostureSource::Flag,
        },
    )
    .parse_str::<serde_json::Value>(
        "apiVersion: registry.registrystack.org/example/v1alpha1\nkind: ExampleRuntimeConfig\n",
        |_| None,
    )
    .expect("development witness");
    let resolver = config
        .resolver(development.development.as_ref())
        .expect("development resolver");
    let secret = resolver
        .resolve("secret:file/token")
        .expect("development loads 0644 secret file");
    assert_eq!(secret.expose_secret(), b"shared-secret-canary");
}

#[test]
fn compose_native_mount_is_an_explicit_production_setting_at_its_member() {
    #[derive(Deserialize)]
    #[serde(rename_all = "camelCase")]
    struct Runtime {
        secret_providers: SecretProvidersConfig,
    }

    let loader = crate::RuntimeConfigLoader::new(
        crate::RuntimeEnvelope {
            api_version: "registry.registrystack.org/example/v1alpha1",
            kind: "ExampleRuntimeConfig",
        },
        crate::DeclaredPosture {
            posture: crate::Posture::Production,
            source: crate::PostureSource::Flag,
        },
    );
    let strict = "apiVersion: registry.registrystack.org/example/v1alpha1\nkind: ExampleRuntimeConfig\nsecretProviders:\n  file:\n    root: /run/secrets\n";
    let omitted = loader.parse_str::<Runtime>(strict, |_| None).unwrap();
    assert!(omitted.posture.explicit_settings().is_empty());
    assert!(!omitted
        .config
        .secret_providers
        .resolver(None)
        .unwrap()
        .admits_compose_native_mounts());

    let explicit = format!("{strict}    mountPolicy: compose-native\n");
    let loaded = loader.parse_str::<Runtime>(&explicit, |_| None).unwrap();
    assert!(loaded.development.is_none());
    loaded.config.secret_providers.check().unwrap();
    // The member, and only the member, switches the resolver to the Compose rule.
    assert!(loaded
        .config
        .secret_providers
        .resolver(None)
        .unwrap()
        .admits_compose_native_mounts());
    let [notice] = loaded.posture.explicit_settings() else {
        panic!("one explicit setting is recorded");
    };
    assert_eq!(
        notice.setting.code,
        "platform.posture.compose-native-secret-mount"
    );
    assert_eq!(
        notice.pointer.as_deref(),
        Some("/secretProviders/file/mountPolicy")
    );
    assert!(notice.position.is_some());
    assert!(loaded
        .posture
        .ready_member()
        .get("explicitProductionSettings")
        .is_none());
    assert!(loader
        .parse_str::<Runtime>(
            &explicit.replace("compose-native", "allow-world-readable"),
            |_| None
        )
        .is_err());
}

#[test]
fn database_debug_redacts_every_reference() {
    let database: DatabaseConfig = read_block(
        "runtimeUrlRef: secret:env/RUNTIME_URL\nmigrationUrlRef: secret:env/MIGRATION_URL\ncaBundleRef: secret:file/ca",
    )
    .expect("database parses");
    let rendered = format!("{database:?}");
    assert!(!rendered.contains("secret:"), "{rendered}");
    assert_eq!(
        database.references(),
        [
            ("database.runtimeUrlRef", "secret:env/RUNTIME_URL"),
            ("database.migrationUrlRef", "secret:env/MIGRATION_URL"),
            ("database.caBundleRef", "secret:file/ca"),
        ]
    );
}

#[test]
fn database_refuses_the_retired_trust_anchor_spelling() {
    let error = read_block::<DatabaseConfig>(
        "runtimeUrlRef: secret:env/RUNTIME_URL\nmigrationUrlRef: secret:env/MIGRATION_URL\ntrustedRootCertificateRef: secret:file/ca",
    )
    .expect_err("the trust anchor is named caBundleRef");
    assert_eq!(codes(&error), ["config.unknown-key"], "{error}");
}

#[test]
fn database_pool_config_defaults_and_enforces_bounds() {
    let defaulted: crate::DatabasePoolConfig = read_block("{}").unwrap();
    assert_eq!(
        defaulted.maximum_connections,
        crate::DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS
    );
    assert_eq!(
        crate::DatabasePoolConfig::effective_maximum_connections(None),
        crate::DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS as usize
    );

    let custom: crate::DatabasePoolConfig = read_block("maximumConnections: 24").unwrap();
    assert_eq!(custom.maximum_connections, 24);
    assert_eq!(
        crate::DatabasePoolConfig::effective_maximum_connections(Some(&custom)),
        24
    );

    for bad in [
        "maximumConnections: 0",
        "maximumConnections: 1",
        "maximumConnections: 129",
    ] {
        let error = read_block::<crate::DatabasePoolConfig>(bad).unwrap_err();
        assert_eq!(codes(&error), ["config.out-of-range"], "{bad}: {error}");
    }
    let unknown = read_block::<crate::DatabasePoolConfig>("maxSize: 12").unwrap_err();
    assert_eq!(codes(&unknown), ["config.unknown-key"], "{unknown}");
}

#[cfg(feature = "schema")]
#[test]
fn database_pool_config_schema_declares_bounds_and_default() {
    let schema = serde_json::to_value(schemars::schema_for!(crate::DatabasePoolConfig)).unwrap();
    assert_eq!(schema["additionalProperties"], false);
    let max_conn = &schema["properties"]["maximumConnections"];
    assert_eq!(
        max_conn["minimum"],
        crate::MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS
    );
    assert_eq!(
        max_conn["maximum"],
        crate::MAX_DATABASE_POOL_MAXIMUM_CONNECTIONS
    );
    assert_eq!(
        max_conn["default"],
        crate::DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS
    );
}

#[test]
fn pooled_database_config_defaults_and_enforces_pool_bounds() {
    let base = "runtimeUrlRef: secret:env/RUNTIME_URL\nmigrationUrlRef: secret:env/MIGRATION_URL\n";
    let omitted: PooledDatabaseConfig = read_block(base).unwrap();
    assert!(omitted.pool.is_none());
    assert_eq!(
        omitted.effective_maximum_connections(),
        crate::DEFAULT_DATABASE_POOL_MAXIMUM_CONNECTIONS as usize
    );
    let rendered = format!("{omitted:?}");
    assert!(!rendered.contains("secret:"), "{rendered}");
    assert_eq!(
        omitted.references(),
        [
            ("database.runtimeUrlRef", "secret:env/RUNTIME_URL"),
            ("database.migrationUrlRef", "secret:env/MIGRATION_URL"),
        ]
    );
    let unpooled = omitted.as_database_config();
    assert_eq!(unpooled.runtime_url_ref, omitted.runtime_url_ref);
    assert_eq!(unpooled.migration_url_ref, omitted.migration_url_ref);
    assert_eq!(unpooled.ca_bundle_ref, omitted.ca_bundle_ref);
    assert_eq!(unpooled.transport, omitted.transport);

    for connections in [
        crate::MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS,
        24,
        crate::MAX_DATABASE_POOL_MAXIMUM_CONNECTIONS,
    ] {
        let yaml = format!("{base}pool:\n  maximumConnections: {connections}\n");
        let parsed: PooledDatabaseConfig = read_block(&yaml).unwrap();
        assert_eq!(parsed.effective_maximum_connections(), connections as usize);
    }

    for bad in [
        0_u32,
        crate::MIN_DATABASE_POOL_MAXIMUM_CONNECTIONS - 1,
        crate::MAX_DATABASE_POOL_MAXIMUM_CONNECTIONS + 1,
    ] {
        let yaml = format!("{base}pool:\n  maximumConnections: {bad}\n");
        let error = read_block::<PooledDatabaseConfig>(&yaml).unwrap_err();
        assert_eq!(codes(&error), ["config.out-of-range"], "{bad}: {error}");
    }

    for unknown in [
        format!("{base}pool:\n  maxSize: 12\n"),
        format!("{base}extraKey: true\n"),
    ] {
        let error = read_block::<PooledDatabaseConfig>(&unknown).unwrap_err();
        assert_eq!(codes(&error), ["config.unknown-key"], "{unknown}: {error}");
    }
}

#[cfg(feature = "schema")]
#[test]
fn pooled_database_config_schema_includes_pool_without_null() {
    let schema = serde_json::to_value(schemars::schema_for!(PooledDatabaseConfig)).unwrap();
    assert_eq!(schema["additionalProperties"], false);
    assert_eq!(
        schema["properties"]["pool"]["$ref"],
        "#/$defs/DatabasePoolConfig"
    );
    assert!(schema["properties"]["pool"].get("anyOf").is_none());
}

const CALL_CONTEXT: &str = "trustDomain: https://service.example.test:8443
jwksSource:
  type: static
  documentRef: secret:file/context-jwks
";

#[test]
fn call_context_embeds_as_an_optional_block_and_round_trips_the_static_source() {
    #[derive(Debug, Deserialize)]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Authentication {
        call_context: Option<crate::CallContextVerifierConfig>,
    }

    assert!(read_block::<Authentication>("{}")
        .unwrap()
        .call_context
        .is_none());
    let report = read_block::<Authentication>("callContext: null").unwrap_err();
    assert_eq!(codes(&report), ["config.null-value"]);
    assert_eq!(report.diagnostics()[0].path, "/callContext");

    let block = serde_json::json!({
        "trustDomain": "https://service.example.test:8443",
        "jwksSource": {"type": "static", "documentRef": "secret:file/context-jwks"}
    });
    let text = serde_json::json!({"callContext": block});
    let config = read_block::<Authentication>(&text.to_string())
        .unwrap()
        .call_context
        .unwrap();
    assert_eq!(
        config.trust_domain.as_str(),
        "https://service.example.test:8443"
    );
    assert_eq!(config.document_ref().as_str(), "secret:file/context-jwks");
    assert_eq!(
        format!("{config:?}"),
        "CallContextVerifierConfig(<configured>)"
    );
    assert_eq!(serde_json::to_value(&config).unwrap(), block);
}

#[test]
fn call_context_requires_every_member_and_refuses_unknown_keys_at_both_levels() {
    for (text, member, parent) in [
        (
            "jwksSource: {type: static, documentRef: secret:file/keys}",
            "trustDomain",
            "",
        ),
        ("trustDomain: https://service.example.test", "jwksSource", ""),
        (
            "trustDomain: https://service.example.test\njwksSource: {documentRef: secret:file/keys}",
            "type",
            "/jwksSource",
        ),
        (
            "trustDomain: https://service.example.test\njwksSource: {type: static}",
            "documentRef",
            "/jwksSource",
        ),
    ] {
        let report = read_block::<CallContextVerifierConfig>(text).unwrap_err();
        assert_eq!(codes(&report), ["config.missing-key"]);
        assert_eq!(report.diagnostics()[0].path, parent);
        assert!(report.diagnostics()[0].message.contains(member));
    }
    let text = format!("{CALL_CONTEXT}  uri: canary-uri\nfallback: canary-fallback\n");
    let report = read_block::<CallContextVerifierConfig>(&text).unwrap_err();
    assert_eq!(codes(&report), ["config.unknown-key", "config.unknown-key"]);
    for (diagnostic, (path, line, column)) in report
        .diagnostics()
        .iter()
        .zip([("/jwksSource/uri", 5, 3), ("/fallback", 6, 1)])
    {
        assert_eq!(diagnostic.path, path);
        let position = diagnostic.source.as_ref().unwrap();
        assert_eq!((position.line, position.column), (Some(line), Some(column)));
    }
    assert!(!report.to_string().contains("canary"));
}

#[test]
fn call_context_refuses_other_key_sources_and_invalid_values_without_echoing_them() {
    for kind in ["discovery", "uri", "test-issuer", "canary-type"] {
        let text = CALL_CONTEXT.replace("static", kind);
        let report = read_block::<CallContextVerifierConfig>(&text).unwrap_err();
        assert_eq!(codes(&report), ["config.unknown-variant"]);
        assert_eq!(report.diagnostics()[0].path, "/jwksSource/type");
        assert!(!report.to_string().contains(kind));
    }
    let invalid = |text: String, path: &str| {
        let report = read_block::<CallContextVerifierConfig>(&text).unwrap_err();
        assert_eq!(codes(&report), ["config.invalid-value"]);
        assert_eq!(report.diagnostics()[0].path, path);
        assert!(!report.to_string().to_lowercase().contains("canary"));
    };
    for value in ["canary", "secret:env/CANARY", "secret:file/../canary", "''"] {
        invalid(
            CALL_CONTEXT.replace("secret:file/context-jwks", value),
            "/jwksSource/documentRef",
        );
    }
    for value in [
        "''",
        "canary",
        "https://canary.example.test/path",
        "https://canary.example.test/",
        "https://CANARY.example.test",
        "https://canary.example.test:443",
        "http://canary.example.test:80",
    ] {
        invalid(
            CALL_CONTEXT.replace("https://service.example.test:8443", value),
            "/trustDomain",
        );
    }
}

#[cfg(feature = "schema")]
#[test]
fn call_context_schema_requires_only_the_origin_and_static_file_source() {
    let schema = serde_json::to_value(schemars::schema_for!(CallContextVerifierConfig)).unwrap();
    let source = &schema["properties"]["jwksSource"];
    for (block, keys) in [
        (&schema, ["trustDomain", "jwksSource"]),
        (source, ["type", "documentRef"]),
    ] {
        assert_eq!(block["additionalProperties"], false);
        assert_eq!(block["properties"].as_object().unwrap().len(), keys.len());
        assert_eq!(block["required"], serde_json::json!(keys));
    }
    let domain = &schema["properties"]["trustDomain"];
    assert_eq!(domain["$ref"], "#/$defs/Url");
    assert_eq!(domain["pattern"], "^https?://[^A-Z/?#]+$");
    assert_eq!(domain["not"]["pattern"], "^https://.*:443$|^http://.*:80$");
    assert_eq!(
        source["properties"]["type"]["enum"],
        serde_json::json!(["static"])
    );
    let reference = &source["properties"]["documentRef"];
    assert_eq!(reference["$ref"], "#/$defs/SecretReference");
    assert_eq!(reference["pattern"], "^secret:file/");
}

#[test]
fn a_discovery_jwks_source_refuses_the_members_of_the_other_types() {
    for text in [
        "type: discovery\nuri: https://keys.example.test/jwks",
        "type: discovery\ndocumentRef: secret:file/jwks",
    ] {
        let error =
            read_block::<JwksSource>(text).expect_err("a discovery source carries no other member");
        assert_eq!(codes(&error), ["config.unknown-key"], "{error}");
    }
    let discovery: JwksSource = read_block("type: discovery").unwrap();
    assert_eq!(discovery, JwksSource::Discovery {});
}

#[test]
fn a_jwks_source_refuses_a_missing_or_unknown_type() {
    for text in ["uri: https://keys.example.test/jwks", "type: remote"] {
        assert!(read_block::<JwksSource>(text).is_err(), "{text}");
    }
}

#[test]
fn a_jwks_source_tagged_by_kind_is_refused() {
    for text in [
        "kind: discovery",
        "kind: uri\nuri: https://keys.example.test/jwks",
        "kind: static\ndocumentRef: secret:file/jwks",
    ] {
        let error = read_block::<JwksSource>(text).expect_err("the tag is spelled type");
        assert!(!error.to_string().contains("keys.example.test"), "{error}");
        assert!(!error.to_string().contains("secret:file/jwks"), "{error}");
    }
}

#[test]
fn jwks_source_has_three_types_and_defaults_to_discovery() {
    assert_eq!(JwksSource::default(), JwksSource::Discovery {});
    let uri: JwksSource = read_block("type: uri\nuri: https://issuer.example.test/jwks").unwrap();
    assert_eq!(uri.uri(), Some("https://issuer.example.test/jwks"));
    uri.check("authentication.oidc.jwksSource", false)
        .expect("https uri");
    let static_source: JwksSource =
        read_block("type: static\ndocumentRef: secret:file/jwks").unwrap();
    assert_eq!(static_source.document_ref(), Some("secret:file/jwks"));
    assert!(read_block::<JwksSource>("type: static\nuri: x").is_err());

    for (uri, loopback) in [
        ("http://issuer.example.test/jwks", true),
        ("http://127.0.0.1:1/jwks", false),
    ] {
        let source = JwksSource::Uri {
            uri: Url::new(uri).unwrap(),
        };
        let error = source
            .check("authentication.oidc.jwksSource", loopback)
            .expect_err("refused uri");
        assert_eq!(error.field(), "authentication.oidc.jwksSource.uri");
    }
    JwksSource::Uri {
        uri: Url::new("http://127.0.0.1:1/jwks").unwrap(),
    }
    .check("authentication.oidc.jwksSource", true)
    .expect("supervised loopback");
    for uri in ["https://user:pass@issuer.example.test/jwks", "not a url"] {
        let report =
            read_block::<JwksSource>(&serde_json::json!({"type": "uri", "uri": uri}).to_string())
                .expect_err("invalid URL is refused before key source policy");
        assert_eq!(report.diagnostics()[0].path, "/uri");
    }
}

#[test]
fn jwks_uri_loopback_follows_the_shared_definition() {
    let check = |uri: &str| {
        JwksSource::Uri {
            uri: Url::new(uri).unwrap(),
        }
        .check("authentication.oidc.jwksSource", true)
    };
    for uri in [
        "http://127.0.0.1:1/jwks",
        "http://127.0.0.2:1/jwks",
        "http://[::1]:1/jwks",
        "http://[::ffff:127.0.0.1]:1/jwks",
        "http://localhost:1/jwks",
        "http://LOCALHOST:1/jwks",
    ] {
        check(uri).unwrap_or_else(|error| panic!("{uri}: {error:?}"));
    }
    for uri in [
        "http://localhost.:1/jwks",
        "http://issuer.localhost:1/jwks",
        "http://0.0.0.0:1/jwks",
        "http://[::ffff:10.0.0.1]:1/jwks",
    ] {
        assert!(check(uri).is_err(), "{uri}");
    }
}

#[test]
fn issuer_and_jwks_uri_are_checked_urls_when_read() {
    for text in [
        "https://issuer.example/a\\b".to_owned(),
        "https://iss\u{200b}uer.example".to_owned(),
        "https://issuer\u{3002}example".to_owned(),
        format!("https://issuer.example/{}", "x".repeat(2048)),
        " https://issuer.example".to_owned(),
    ] {
        let uri = serde_json::json!({"type": "uri", "uri": text}).to_string();
        let report = read_block::<JwksSource>(&uri).expect_err("typed JWKS URL");
        assert_eq!(report.diagnostics()[0].path, "/uri");
        assert_eq!(report.diagnostics()[0].code, "config.invalid-value");
        assert!(!report.to_string().contains(&text));
        let issuer = serde_json::json!({"issuer": text, "audience": "api"}).to_string();
        let report = read_block::<OidcIssuerConfig>(&issuer).expect_err("typed issuer URL");
        assert_eq!(report.diagnostics()[0].path, "/issuer");
        assert_eq!(report.diagnostics()[0].code, "config.invalid-value");
        assert!(!report.to_string().contains(&text));
    }
    for text in [
        "https://Issuer.Example/realms/pilot",
        "https://xn--caf-dma.example/realms/pilot",
        "https://[2001:db8::1]/realms/pilot",
    ] {
        let source: JwksSource =
            read_block(&serde_json::json!({"type": "uri", "uri": text}).to_string())
                .expect("ordinary JWKS URL");
        source
            .check("authentication.oidc.jwksSource", false)
            .unwrap();
        assert_eq!(source.uri(), Some(text));
        let issuer: OidcIssuerConfig =
            read_block(&serde_json::json!({"issuer": text, "audience": "api"}).to_string())
                .expect("ordinary issuer URL");
        issuer
            .check_without_posture("authentication.oidc", false)
            .unwrap();
        assert_eq!(issuer.issuer.as_str(), text);
    }
}

#[test]
fn package_root_is_absolute_and_the_pin_is_a_sha256_label() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let package = PackageConfig {
        root: PathBuf::from("/srv/package"),
        expected_digest: Some(digest.clone()),
    };
    package.check().expect("valid package");
    package.verify_digest(&digest).expect("matches");

    let other = format!("sha256:{}", "b".repeat(64));
    let mismatch = package.verify_digest(&other).expect_err("mismatch");
    assert_eq!(
        mismatch.to_string(),
        format!(
            "package.expectedDigest is {digest} but the package at package.root is {other}; \
             deploy the pinned package or update package.expectedDigest"
        )
    );

    PackageConfig {
        root: PathBuf::from("/srv/package"),
        expected_digest: None,
    }
    .verify_digest(&other)
    .expect("no pin, no check");

    let error = PackageConfig {
        root: PathBuf::from("package"),
        expected_digest: None,
    }
    .check()
    .expect_err("relative");
    assert_eq!(error.field(), "package.root");

    for bad in [
        "sha256:ABC",
        "sha512:aa",
        &format!("sha256:{}", "A".repeat(64)),
    ] {
        let error = PackageConfig {
            root: PathBuf::from("/srv/package"),
            expected_digest: Some(bad.to_owned()),
        }
        .check()
        .expect_err("bad digest");
        assert_eq!(error.kind(), ConfigBlockErrorKind::InvalidDigest);
    }
}

#[test]
fn listener_bind_is_an_ip_socket_address() {
    let listener: ListenerConfig = read_block("bind: \"[::1]:8080\"").unwrap();
    assert_eq!(listener.bind.socket_addr().port(), 8080);
    for bad in ["localhost:8080", "127.0.0.1", "8080"] {
        let error =
            read_block::<ListenerConfig>(&format!("bind: \"{bad}\"")).expect_err("refused bind");
        assert!(error
            .to_string()
            .contains("expected host:port with an IP address host"));
    }
    assert!(read_block::<ListenerConfig>("address: 127.0.0.1:1").is_err());

    let padded = |port: &str| {
        let width = MAX_LISTENER_BIND_CHARACTERS - "127.0.0.1:".len();
        format!("bind: \"127.0.0.1:{port:0>width$}\"")
    };
    read_block::<ListenerConfig>(&padded("80")).expect("bound length");
    let overlong = padded("80").replacen(":0", ":00", 1);
    let error = read_block::<ListenerConfig>(&overlong).expect_err("overlong bind");
    assert!(error
        .to_string()
        .contains("expected host:port with an IP address host"));
}

#[test]
fn private_listener_follows_the_declared_boundary() {
    let listener = |bind: &str, tls: TlsTermination, exposure: ListenerNetworkExposure| {
        PrivateListenerConfig {
            bind: bind.parse().unwrap(),
            tls_termination: tls,
            network_exposure: exposure,
        }
        .is_valid()
    };
    use ListenerNetworkExposure::{ContainerPrivate, PrivateAddress};
    use TlsTermination::{DevelopmentLoopback, OperatorControlledUpstream};
    assert!(listener("127.0.0.1:1", DevelopmentLoopback, PrivateAddress));
    assert!(!listener("10.0.0.1:1", DevelopmentLoopback, PrivateAddress));
    assert!(!listener(
        "127.0.0.1:1",
        DevelopmentLoopback,
        ContainerPrivate
    ));
    assert!(listener(
        "10.0.0.1:1",
        OperatorControlledUpstream,
        PrivateAddress
    ));
    assert!(listener(
        "[fd00::1]:1",
        OperatorControlledUpstream,
        PrivateAddress
    ));
    assert!(!listener(
        "0.0.0.0:1",
        OperatorControlledUpstream,
        PrivateAddress
    ));
    assert!(listener(
        "0.0.0.0:1",
        OperatorControlledUpstream,
        ContainerPrivate
    ));
    assert!(!listener(
        "8.8.8.8:1",
        OperatorControlledUpstream,
        ContainerPrivate
    ));
    assert!(!listener(
        "224.0.0.1:1",
        OperatorControlledUpstream,
        ContainerPrivate
    ));
}

#[test]
fn loopback_plaintext_is_placement_only_and_follows_the_loopback_rule() {
    use ListenerNetworkExposure::{ContainerPrivate, PrivateAddress};
    use TlsTermination::{DevelopmentLoopback, LoopbackPlaintext};
    let listener: PrivateListenerConfig =
        read_block("bind: 127.0.0.1:8080\ntlsTermination: loopback-plaintext")
            .expect("loopback-plaintext decodes");
    assert_eq!(listener.tls_termination, LoopbackPlaintext);
    assert!(listener.is_valid());
    let unknown = read_block::<PrivateListenerConfig>(
        "bind: 127.0.0.1:8080\ntlsTermination: loopback-plaintxt",
    );
    assert!(unknown.is_err(), "a misspelt value is refused");

    let valid = |bind: &str, tls, exposure| {
        PrivateListenerConfig {
            bind: bind.parse().unwrap(),
            tls_termination: tls,
            network_exposure: exposure,
        }
        .is_valid()
    };
    for bind in ["127.0.0.1:1", "[::1]:1", "127.0.0.2:1"] {
        assert!(valid(bind, LoopbackPlaintext, PrivateAddress), "{bind}");
    }
    // The refusals match `development-loopback` for every bind and exposure.
    for bind in [
        "127.0.0.1:1",
        "[::1]:1",
        "127.0.0.2:1",
        "10.0.0.1:1",
        "[fd00::1]:1",
        "0.0.0.0:1",
        "[::]:1",
        "8.8.8.8:1",
        "224.0.0.1:1",
    ] {
        for exposure in [PrivateAddress, ContainerPrivate] {
            assert_eq!(
                valid(bind, LoopbackPlaintext, exposure),
                valid(bind, DevelopmentLoopback, exposure),
                "{bind} {exposure:?}"
            );
        }
    }
    assert!(!valid("10.0.0.1:1", LoopbackPlaintext, PrivateAddress));
    assert!(!valid("127.0.0.1:1", LoopbackPlaintext, ContainerPrivate));
    assert_eq!(
        serde_json::to_value(LoopbackPlaintext).unwrap(),
        "loopback-plaintext"
    );
}

#[test]
fn test_issuer_reads_a_secret_reference_like_static_and_nothing_else() {
    let source: JwksSource =
        read_block("type: test-issuer\ndocumentRef: secret:env/TEST_JWKS").expect("decodes");
    assert_eq!(
        source,
        JwksSource::TestIssuer {
            document_ref: "secret:env/TEST_JWKS".to_owned()
        }
    );
    assert_eq!(source.document_ref(), Some("secret:env/TEST_JWKS"));
    source
        .check("authentication.oidc", false)
        .expect("a reference passes");
    let empty = JwksSource::TestIssuer {
        document_ref: String::new(),
    };
    assert_eq!(
        empty
            .check("authentication.oidc", false)
            .expect_err("empty reference")
            .field(),
        "authentication.oidc.documentRef"
    );
    assert_eq!(
        serde_json::to_value(&source).unwrap(),
        serde_json::json!({"type": "test-issuer", "documentRef": "secret:env/TEST_JWKS"})
    );
    for text in [
        "type: test-issuer",
        "type: test-issuer\ndocumentRef: secret:env/X\nuri: https://x.example.test",
        "type: test-issuer\ndocumentRef: secret:env/X\nunknown: 1",
        "type: test-issuer\ndocumentRf: secret:env/X",
    ] {
        assert!(read_block::<JwksSource>(text).is_err(), "{text}");
    }
}

#[test]
fn sha256_label_shape() {
    assert!(is_sha256_label(&crate::sha256_uri(b"x")));
    assert!(!is_sha256_label("sha256:"));
}

#[test]
fn blocks_serialize_back_to_the_form_they_were_read_from() {
    let providers: SecretProvidersConfig =
        read_block("file: {root: /run/secrets}\nenvironment: {}").unwrap();
    let package: PackageConfig = read_block("root: /srv/package").unwrap();
    let listener: ListenerConfig = read_block("bind: \"[::1]:8080\"").unwrap();
    let jwks: JwksSource = read_block("type: uri\nuri: https://issuer.example.test/jwks").unwrap();
    assert_eq!(
        serde_json::to_value(&providers).unwrap(),
        serde_json::json!({"file": {"root": "/run/secrets"}, "environment": {}})
    );
    assert_eq!(
        serde_json::to_value(&package).unwrap(),
        serde_json::json!({"root": "/srv/package"})
    );
    assert_eq!(
        serde_json::to_value(listener).unwrap(),
        serde_json::json!({"bind": "[::1]:8080"})
    );
    assert_eq!(
        serde_json::to_value(&jwks).unwrap(),
        serde_json::json!({"type": "uri", "uri": "https://issuer.example.test/jwks"})
    );
    assert_eq!(
        serde_json::to_value(JwksSource::Discovery {}).unwrap(),
        serde_json::json!({"type": "discovery"})
    );
    for (value, text) in [
        (serde_json::to_value(&providers).unwrap(), "providers"),
        (serde_json::to_value(&package).unwrap(), "package"),
    ] {
        assert!(value.is_object(), "{text}");
    }
    assert_eq!(
        serde_json::from_value::<SecretProvidersConfig>(serde_json::to_value(&providers).unwrap())
            .unwrap(),
        providers
    );
}

/// A product audit block embedding the shared key beside its own sink setting.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProductAudit {
    path: String,
    #[serde(flatten)]
    key: AuditKeyConfig,
}

#[test]
fn the_audit_key_embeds_beside_product_members_and_redacts_its_reference() {
    let audit: ProductAudit = read_block("path: /var/lib/audit\nhashKeyRef: secret:file/audit-key")
        .expect("embedded audit key parses");
    assert_eq!(audit.path, "/var/lib/audit");
    assert_eq!(audit.key.hash_key_ref.as_str(), "secret:file/audit-key");
    assert!(!format!("{audit:?}").contains("audit-key"), "{audit:?}");

    for (text, reason) in [
        (
            "path: /var/lib/audit\nhashKeyRef: secret:file/audit-key\nother: 1",
            "an unknown member beside the embedded key",
        ),
        (
            "path: /var/lib/audit\nhashSecretRef: secret:file/audit-key",
            "the key under another name",
        ),
        ("path: /var/lib/audit", "no key"),
    ] {
        assert!(
            read_block::<ProductAudit>(text).is_err(),
            "{reason} must be refused"
        );
    }

    let error =
        read_block::<ProductAudit>("path: /var/lib/audit\nhashKeyRef: plaintext-literal-key")
            .expect_err("a literal is not a reference");
    assert!(
        !error.to_string().contains("plaintext-literal-key"),
        "{error}"
    );
}

#[test]
fn the_audit_key_names_an_enabled_provider() {
    let key: AuditKeyConfig = read_block("hashKeyRef: secret:env/AUDIT_KEY").unwrap();
    key.check(&providers("environment: {}"))
        .expect("enabled provider");
    let error = key
        .check(&providers("file: {root: /run/secrets}"))
        .expect_err("disabled provider");
    assert_eq!(error.kind(), ConfigBlockErrorKind::SecretProviderDisabled);
    assert_eq!(error.field(), "audit.hashKeyRef");
    assert_eq!(
        serde_json::to_value(&key).unwrap(),
        serde_json::json!({"hashKeyRef": "secret:env/AUDIT_KEY"})
    );
}

/// A product OIDC block embedding the shared issuer beside its own members.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ProductOidc {
    #[serde(flatten)]
    issuer: OidcIssuerConfig,
    token_types: Vec<String>,
}

#[test]
fn the_oidc_issuer_embeds_beside_product_members() {
    let oidc: ProductOidc = read_block(
        "issuer: https://issuer.example.test\naudience: urn:example:api\n\
         jwksSource: {type: uri, uri: https://issuer.example.test/jwks}\ntokenTypes: [at+jwt]",
    )
    .expect("embedded issuer parses");
    assert_eq!(oidc.issuer.issuer.as_str(), "https://issuer.example.test");
    assert_eq!(oidc.issuer.audience, "urn:example:api");
    assert_eq!(
        oidc.issuer.jwks_source.uri(),
        Some("https://issuer.example.test/jwks")
    );
    assert_eq!(oidc.token_types, ["at+jwt"]);

    let defaulted: ProductOidc = read_block(
        "issuer: https://issuer.example.test\naudience: urn:example:api\ntokenTypes: []",
    )
    .unwrap();
    assert_eq!(defaulted.issuer.jwks_source, JwksSource::Discovery {});

    for (text, reason) in [
        (
            "issuer: https://issuer.example.test\naudience: a\ntokenTypes: []\nother: 1",
            "an unknown member",
        ),
        (
            "issuer: https://issuer.example.test\naudiences: [a]\ntokenTypes: []",
            "a plural audience",
        ),
        (
            "issuer: https://issuer.example.test\naudience: a\njwksUri: https://issuer.example.test/jwks\ntokenTypes: []",
            "a bare JWKS URI",
        ),
    ] {
        assert!(
            read_block::<ProductOidc>(text).is_err(),
            "{reason} must be refused"
        );
    }
}

fn issuer(issuer: &str, audience: &str, jwks_source: JwksSource) -> OidcIssuerConfig {
    OidcIssuerConfig {
        issuer: Url::new(issuer).unwrap(),
        audience: audience.to_owned(),
        jwks_source,
        allow_insecure_http: false,
    }
}

#[test]
fn the_oidc_issuer_is_an_https_url_and_the_audience_is_bounded_text() {
    let field = "authentication.oidc";
    issuer(
        "https://issuer.example.test",
        "urn:example:api",
        JwksSource::default(),
    )
    .check_without_posture(field, false)
    .expect("https issuer");
    issuer("http://127.0.0.1:8082", "api", JwksSource::default())
        .check_without_posture(field, true)
        .expect("supervised loopback issuer");
    for loopback in ["http://localhost:8082", "http://[::1]:8082"] {
        issuer(loopback, "api", JwksSource::default())
            .check_without_posture(field, true)
            .expect("every loopback spelling is admitted");
    }

    let opted_in: ProductOidc = read_block(
        "issuer: http://issuer.example.test\naudience: urn:example:api\n\
         allowInsecureHttp: true\ntokenTypes: [at+jwt]",
    )
    .expect("explicit HTTP issuer opt-in parses");
    assert!(opted_in.issuer.allow_insecure_http);
    opted_in
        .issuer
        .check_without_posture(field, false)
        .expect("explicit HTTP issuer opt-in validates");

    for (candidate, loopback, expected_field) in [
        (
            issuer("http://issuer.example.test", "api", JwksSource::default()),
            true,
            "authentication.oidc.issuer",
        ),
        (
            issuer("http://127.0.0.1:8082", "api", JwksSource::default()),
            false,
            "authentication.oidc.issuer",
        ),
        (
            issuer(
                "https://issuer.example.test#fragment",
                "api",
                JwksSource::default(),
            ),
            false,
            "authentication.oidc.issuer",
        ),
        (
            issuer("https://issuer.example.test", "", JwksSource::default()),
            false,
            "authentication.oidc.audience",
        ),
        (
            issuer("https://issuer.example.test", "a\nb", JwksSource::default()),
            false,
            "authentication.oidc.audience",
        ),
        (
            issuer(
                "https://issuer.example.test",
                &"a".repeat(MAX_OIDC_AUDIENCE_CHARACTERS + 1),
                JwksSource::default(),
            ),
            false,
            "authentication.oidc.audience",
        ),
        (
            issuer(
                "https://issuer.example.test",
                "api",
                JwksSource::Uri {
                    uri: Url::new("http://keys.example.test/jwks").unwrap(),
                },
            ),
            false,
            "authentication.oidc.jwksSource.uri",
        ),
    ] {
        let error = candidate
            .check_without_posture(field, loopback)
            .expect_err("refused issuer");
        assert_eq!(error.field(), expected_field, "{error}");
        assert!(!error.to_string().contains("user:pass"), "{error}");
    }
    for text in [
        "https://user:pass@issuer.example.test",
        "issuer.example.test",
    ] {
        let report = read_block::<OidcIssuerConfig>(
            &serde_json::json!({"issuer": text, "audience": "api"}).to_string(),
        )
        .expect_err("invalid URL is refused before issuer policy");
        assert_eq!(report.diagnostics()[0].path, "/issuer");
        assert!(!report.to_string().contains("user:pass"));
    }
}

#[test]
fn the_insecure_http_opt_in_also_admits_a_declared_http_jwks_uri() {
    let field = "authentication.oidc";
    let mut candidate = issuer(
        "https://issuer.example.test",
        "api",
        JwksSource::Uri {
            uri: Url::new("http://keys.internal/jwks").unwrap(),
        },
    );
    let error = candidate
        .check_without_posture(field, false)
        .expect_err("a plain HTTP key URI needs the opt-in");
    assert_eq!(error.field(), "authentication.oidc.jwksSource.uri");
    assert!(error.to_string().contains("allowInsecureHttp: true"));
    assert!(!error.to_string().contains("keys.internal"), "{error}");

    candidate.allow_insecure_http = true;
    candidate
        .check_without_posture(field, false)
        .expect("the opt-in admits a declared HTTP key URI under an HTTPS issuer");
}

#[test]
fn an_oidc_issuer_with_a_query_is_refused_without_echoing_it() {
    let field = "authentication.oidc";
    issuer(
        "https://issuer.example.test/realms/pilot",
        "api",
        JwksSource::default(),
    )
    .check_without_posture(field, false)
    .expect("an issuer with a path");
    for candidate in [
        "https://issuer.example.test/realms/pilot?tenant=query-canary",
        "https://issuer.example.test/?",
    ] {
        let error = issuer(candidate, "api", JwksSource::default())
            .check_without_posture(field, false)
            .expect_err("an issuer with a query is refused");
        assert_eq!(error.field(), "authentication.oidc.issuer", "{error}");
        assert!(error.to_string().contains("query"), "{error}");
        assert!(!error.to_string().contains("query-canary"), "{error}");
    }
}

#[test]
fn a_secret_reference_reads_and_writes_as_its_text() {
    let reference: SecretReference =
        serde_json::from_value(serde_json::json!("secret:file/a")).expect("reference parses");
    assert_eq!(
        serde_json::to_value(&reference).unwrap(),
        serde_json::json!("secret:file/a")
    );
    let error = serde_json::from_value::<SecretReference>(serde_json::json!("literal-value"))
        .expect_err("literal refused");
    assert!(!error.to_string().contains("literal-value"), "{error}");
    assert!(!error.to_string().contains('\u{1f}'), "{error:?}");
    assert!(
        error
            .to_string()
            .starts_with("expected an exact secret:env/NAME or secret:file/name reference"),
        "{error}"
    );
    let ordered = std::collections::BTreeSet::from([
        SecretReference::parse("secret:file/b").unwrap(),
        SecretReference::parse("secret:file/a").unwrap(),
    ]);
    assert_eq!(
        ordered
            .iter()
            .map(SecretReference::as_str)
            .collect::<Vec<_>>(),
        ["secret:file/a", "secret:file/b"]
    );
}

fn clients(yaml: &str) -> OidcClientsConfig {
    read_block(yaml).expect("clients parse")
}

#[test]
fn oidc_clients_default_to_no_rule_and_bound_the_assertion_issuer_map() {
    let field = "authentication.oidc";
    let empty = clients("allowedClients: unrestricted");
    assert!(empty.allowed_clients.is_empty());
    assert!(empty.assertion_issuers.is_empty());
    empty.check(field).expect("no rule");
    clients("allowedClients: [portal]\nassertionIssuers: {portal: [https://assert.example.test]}")
        .check(field)
        .expect("one client, one authority");

    let many_clients = (0..=MAX_ASSERTION_ISSUER_CLIENTS)
        .map(|index| format!("c{index}: [https://a.example.test]"))
        .collect::<Vec<_>>()
        .join(", ");
    let many_issuers = (0..=MAX_ASSERTION_ISSUERS_PER_CLIENT)
        .map(|index| format!("https://a{index}.example.test"))
        .collect::<Vec<_>>()
        .join(", ");
    for (reason, yaml) in [
        (
            "too many clients",
            format!("allowedClients: unrestricted\nassertionIssuers: {{{many_clients}}}"),
        ),
        (
            "an empty client",
            "allowedClients: unrestricted\nassertionIssuers: {'': [https://a.example.test]}".to_owned(),
        ),
        (
            "an oversized client",
            format!(
                "allowedClients: unrestricted\nassertionIssuers: {{{}: [https://a.example.test]}}",
                "c".repeat(MAX_ASSERTION_ISSUER_CLIENT_BYTES + 1)
            ),
        ),
        (
            "too many issuers for one client",
            format!("allowedClients: unrestricted\nassertionIssuers: {{portal: [{many_issuers}]}}"),
        ),
        (
            "an empty issuer",
            "allowedClients: unrestricted\nassertionIssuers: {portal: ['']}".to_owned(),
        ),
        (
            "an oversized issuer",
            format!(
                "allowedClients: unrestricted\nassertionIssuers: {{portal: [{}]}}",
                "i".repeat(MAX_ASSERTION_ISSUER_BYTES + 1)
            ),
        ),
        (
            "a repeated issuer",
            "allowedClients: unrestricted\nassertionIssuers: {portal: [https://a.example.test, https://a.example.test]}"
                .to_owned(),
        ),
    ] {
        let error = clients(&yaml).check(field).expect_err(reason);
        assert_eq!(
            error.kind(),
            ConfigBlockErrorKind::InvalidAssertionIssuers,
            "{reason}"
        );
        assert_eq!(error.field(), "authentication.oidc.assertionIssuers");
        assert!(!error.to_string().contains("example.test"), "{reason}");
    }
}

#[test]
fn cfg_empty_2_the_allowed_clients_are_decided_in_every_file() {
    let listed = clients("allowedClients: [portal, kiosk]");
    assert_eq!(listed.allowed_clients, ["portal", "kiosk"]);
    assert_eq!(
        serde_json::to_value(&listed).unwrap(),
        serde_json::json!({"allowedClients": ["portal", "kiosk"]})
    );
    let unrestricted = clients("allowedClients: unrestricted");
    assert!(unrestricted.allowed_clients.is_empty());
    assert_eq!(
        serde_json::to_value(&unrestricted).unwrap(),
        serde_json::json!({"allowedClients": "unrestricted"})
    );

    let omitted = read_block::<OidcClientsConfig>("{}").expect_err("the omission is refused");
    assert_eq!(codes(&omitted), ["config.missing-key"]);
    assert!(
        omitted.diagnostics()[0].message.contains("allowedClients"),
        "{}",
        omitted.diagnostics()[0].message
    );

    for refused in ["allowedClients: []", "allowedClients: portal"] {
        let report = read_block::<OidcClientsConfig>(refused).expect_err(refused);
        assert_eq!(codes(&report), ["config.invalid-value"], "{refused}");
        let diagnostic = &report.diagnostics()[0];
        assert_eq!(diagnostic.path, "/allowedClients", "{refused}");
        assert!(
            diagnostic.suggested_action.contains("write unrestricted"),
            "{}",
            diagnostic.suggested_action
        );
        assert!(
            !diagnostic.message.contains("portal"),
            "{}",
            diagnostic.message
        );
    }
}

#[test]
fn cfg_id_6_a_repeated_allowed_client_is_refused_at_the_repeated_item() {
    let report = read_block::<OidcClientsConfig>("allowedClients: [portal, kiosk, portal]")
        .expect_err("a repeated client is refused");
    assert_eq!(codes(&report), ["config.duplicate-item"]);
    assert_eq!(report.diagnostics()[0].path, "/allowedClients/2");
}

#[test]
fn an_empty_assertion_issuer_map_is_refused_and_omission_applies_no_rule() {
    let error = read_block::<OidcClientsConfig>("assertionIssuers: {}")
        .expect_err("an empty map is not how a file says no rule");
    assert!(error.to_string().contains("at least one client"), "{error}");
    let omitted =
        serde_json::to_string(&clients("allowedClients: unrestricted")).expect("serialize");
    assert!(!omitted.contains("assertionIssuers"), "{omitted}");
}

#[test]
fn a_listed_client_with_no_assertion_issuers_is_refused_at_that_client() {
    let report = read_block::<OidcClientsConfig>(
        "allowedClients: unrestricted\nassertionIssuers:\n  portal: [https://assert.example.test]\n  kiosk: []\n",
    )
    .expect_err("an empty issuer list is not how a file says no authority");
    assert_eq!(codes(&report), ["config.invalid-value"]);
    let diagnostic = &report.diagnostics()[0];
    assert_eq!(diagnostic.path, "/assertionIssuers/kiosk");
    assert!(
        diagnostic.message.contains("at least one assertion issuer"),
        "{}",
        diagnostic.message
    );
    assert!(
        diagnostic.suggested_action.contains("remove the client"),
        "{}",
        diagnostic.suggested_action
    );
}

#[test]
fn a_secret_failure_names_the_member_and_never_the_reference() {
    for error in [
        SecretError::InvalidReference,
        SecretError::ProviderDisabled,
        SecretError::InvalidProviderConfiguration,
        SecretError::Unavailable,
        SecretError::UnsafeFile(crate::SecretFileCheck::WorldReadable),
        SecretError::Read,
        SecretError::InvalidValue,
    ] {
        let sentence = describe_secret_failure(
            "tokenClient.privateKeyRef",
            "secret:file/reference-canary",
            &error,
        );
        assert!(sentence.contains("tokenClient.privateKeyRef"), "{sentence}");
        assert!(!sentence.contains("reference-canary"), "{sentence}");
    }
}

#[test]
fn a_secret_reason_is_the_failure_without_its_fix() {
    use crate::SecretFileCheck::WorldReadable;

    for error in [
        SecretError::InvalidReference,
        SecretError::ProviderDisabled,
        SecretError::InvalidProviderConfiguration,
        SecretError::Unavailable,
        SecretError::UnsafeFile(WorldReadable),
        SecretError::UnsafePublicDocument(WorldReadable),
        SecretError::PrivateKeyInPublicDocument,
        SecretError::Read,
        SecretError::InvalidValue,
    ] {
        let reason = describe_secret_reason("database.caBundleRef", &error);
        let failure = describe_secret_failure("database.caBundleRef", "secret:file/canary", &error);
        assert!(reason.contains("database.caBundleRef"), "{reason}");
        assert!(!reason.contains(error.suggested_action()), "{reason}");
        // The failure is the reason, with the fix appended where the runtime
        // refusal carries no separate fix field.
        assert!(failure.starts_with(&reason), "{failure}");
        match error {
            SecretError::UnsafeFile(_)
            | SecretError::UnsafePublicDocument(_)
            | SecretError::PrivateKeyInPublicDocument => {
                assert_eq!(failure, format!("{reason}. {}", error.suggested_action()));
            }
            _ => assert_eq!(failure, reason),
        }
    }
}

const TASK_GRANT_STATUS: &str = "sourceIssuer: urn:authority:source\n\
baseUrl: https://authority.example.test\n\
tokenEndpoint: https://identity.example.test/oauth2/token\n\
clientAssertionAudience: https://identity.example.test\n\
clientId: status-client\n\
privateKeyRef: secret:file/status-key\n\
statusResource: urn:authority:status\n";

#[test]
fn task_grant_status_defaults_to_the_casework_route_and_scope_and_accepts_operator_values() {
    let defaults: TaskGrantStatusConfig = read_block(TASK_GRANT_STATUS).unwrap();
    assert_eq!(defaults.source_issuer.as_str(), "urn:authority:source");
    assert_eq!(defaults.status_resource.as_str(), "urn:authority:status");
    assert_eq!(defaults.status_scope.as_str(), "casework:grants:status");
    assert_eq!(defaults.status_path, "/v1/task-grants/{grantId}/status");
    assert_eq!(defaults.ca_bundle_ref, None);

    let configured: TaskGrantStatusConfig = read_block(&format!(
        "{TASK_GRANT_STATUS}statusScope: grants:status\n\
         statusPath: /api/grants/{{grantId}}\n\
         caBundleRef: secret:file/status-ca\n"
    ))
    .unwrap();
    assert_eq!(configured.status_scope.as_str(), "grants:status");
    assert_eq!(configured.status_path, "/api/grants/{grantId}");
    assert_eq!(
        configured
            .ca_bundle_ref
            .as_ref()
            .map(SecretReference::as_str),
        Some("secret:file/status-ca")
    );
    assert_eq!(
        serde_json::from_value::<TaskGrantStatusConfig>(serde_json::to_value(&configured).unwrap())
            .unwrap(),
        configured
    );
    assert!(serde_json::to_value(&defaults)
        .unwrap()
        .get("caBundleRef")
        .is_none());
    assert_eq!(
        format!("{configured:?}"),
        "TaskGrantStatusConfig(<configured>)"
    );
}

#[test]
fn task_grant_status_refuses_an_unknown_key_with_its_position_and_never_its_value() {
    let yaml = format!("{TASK_GRANT_STATUS}statusScopes: canary-a\nscopes: canary-b\n");
    let report = read_block::<TaskGrantStatusConfig>(&yaml).unwrap_err();
    let reported: Vec<_> = report
        .diagnostics()
        .iter()
        .map(|diagnostic| {
            let source = diagnostic
                .source
                .as_ref()
                .expect("a reader diagnostic has a source");
            (
                diagnostic.code.as_str(),
                diagnostic.path.as_str(),
                source.line,
                source.column,
            )
        })
        .collect();
    assert_eq!(
        reported,
        [
            ("config.unknown-key", "/statusScopes", Some(8), Some(1)),
            ("config.unknown-key", "/scopes", Some(9), Some(1)),
        ]
    );
    assert!(!report.to_string().contains("canary-"), "{report}");
}

const OBJECT_STORAGE: &str = "url: https://objects.example.test\n\
bucket: registry-content\n\
region: us-east-1\n\
accessKeyIdRef: secret:file/s3-access-key\n\
secretAccessKeyRef: secret:file/s3-secret-key\n";

const ATTACHMENT_VERIFIER: &str = "url: https://scanner.example.test/verify\n\
authorizationRef: secret:file/scanner-token\n\
policyId: scanner-rules-2026-09\n";

#[test]
fn object_storage_defaults_to_path_style_and_the_attempt_timeout() {
    let defaults: ObjectStorageConfig = read_block(OBJECT_STORAGE).unwrap();
    assert_eq!(defaults.url.as_str(), "https://objects.example.test");
    assert!(defaults.path_style);
    assert_eq!(
        defaults.attempt_timeout_milliseconds.get(),
        DEFAULT_ATTEMPT_TIMEOUT_MILLISECONDS
    );
    assert_eq!(defaults.session_token_ref, None);
    assert_eq!(defaults.ca_bundle_ref, None);
    let serialized = serde_json::to_value(&defaults).unwrap();
    assert!(serialized.get("sessionTokenRef").is_none());
    assert!(serialized.get("caBundleRef").is_none());
    assert_eq!(
        serde_json::from_value::<ObjectStorageConfig>(serialized).unwrap(),
        defaults
    );

    let configured: ObjectStorageConfig = read_block(&format!(
        "{OBJECT_STORAGE}pathStyle: false\n\
         sessionTokenRef: secret:file/s3-session\n\
         caBundleRef: secret:file/s3-ca\n\
         attemptTimeoutMilliseconds: 60000\n"
    ))
    .unwrap();
    assert!(!configured.path_style);
    assert_eq!(configured.attempt_timeout_milliseconds.get(), 60_000);
    assert_eq!(
        configured
            .session_token_ref
            .as_ref()
            .map(SecretReference::as_str),
        Some("secret:file/s3-session")
    );
    assert_eq!(
        format!("{configured:?}"),
        "ObjectStorageConfig(<configured>)"
    );
}

#[test]
fn attachment_verifier_requires_its_policy_and_has_no_default_form() {
    let configured: AttachmentVerifierConfig = read_block(ATTACHMENT_VERIFIER).unwrap();
    assert_eq!(
        configured.url.as_str(),
        "https://scanner.example.test/verify"
    );
    assert_eq!(configured.policy_id, "scanner-rules-2026-09");
    assert_eq!(
        configured.attempt_timeout_milliseconds.get(),
        DEFAULT_ATTEMPT_TIMEOUT_MILLISECONDS
    );
    assert_eq!(
        format!("{configured:?}"),
        "AttachmentVerifierConfig(<configured>)"
    );
    assert!(read_block::<AttachmentVerifierConfig>("{}\n").is_err());
    assert!(read_block::<AttachmentVerifierConfig>(
        "url: https://scanner.example.test/verify\nauthorizationRef: secret:file/scanner-token\n"
    )
    .is_err());
}

#[test]
fn cfg_val_7_both_blocks_name_their_destination_url_and_refuse_endpoint() {
    for yaml in [
        OBJECT_STORAGE.replace("url:", "endpoint:"),
        ATTACHMENT_VERIFIER.replace("url:", "endpoint:"),
    ] {
        let report = if yaml.contains("bucket") {
            read_block::<ObjectStorageConfig>(&yaml).unwrap_err()
        } else {
            read_block::<AttachmentVerifierConfig>(&yaml).unwrap_err()
        };
        assert!(codes(&report).contains(&"config.unknown-key"), "{report}");
    }
    for url in [
        "https://user:secret@objects.example.test",
        "ftp://objects.example.test",
    ] {
        let yaml = OBJECT_STORAGE.replace("https://objects.example.test", url);
        let report = read_block::<ObjectStorageConfig>(&yaml).unwrap_err();
        assert!(!report.to_string().contains("secret@"), "{report}");
    }
}

#[test]
fn attempt_timeouts_are_bounded_in_both_blocks() {
    for timeout in [0, 99, 60_001] {
        assert!(read_block::<ObjectStorageConfig>(&format!(
            "{OBJECT_STORAGE}attemptTimeoutMilliseconds: {timeout}\n"
        ))
        .is_err());
        assert!(read_block::<AttachmentVerifierConfig>(&format!(
            "{ATTACHMENT_VERIFIER}attemptTimeoutMilliseconds: {timeout}\n"
        ))
        .is_err());
    }
    let short: AttachmentVerifierConfig = read_block(&format!(
        "{ATTACHMENT_VERIFIER}attemptTimeoutMilliseconds: 100\n"
    ))
    .unwrap();
    assert_eq!(short.attempt_timeout_milliseconds.get(), 100);
}

#[test]
fn storage_and_verifier_secret_members_are_references_never_values() {
    let yaml = OBJECT_STORAGE.replace("secret:file/s3-secret-key", "inline-secret-canary");
    let report = read_block::<ObjectStorageConfig>(&yaml).unwrap_err();
    assert!(
        !report.to_string().contains("inline-secret-canary"),
        "{report}"
    );
    let yaml = ATTACHMENT_VERIFIER.replace("secret:file/scanner-token", "inline-token-canary");
    let report = read_block::<AttachmentVerifierConfig>(&yaml).unwrap_err();
    assert!(
        !report.to_string().contains("inline-token-canary"),
        "{report}"
    );
}

const URL_HOOK_DESTINATION: &str = "url: https://events.example.test/hooks\n\
hmacSha256KeyRef: secret:file/hook-key\n";

#[test]
fn a_present_previous_hook_key_reference_cannot_be_null() {
    let input = format!("{URL_HOOK_DESTINATION}previousHmacSha256KeyRef: null\n");
    assert!(read_block::<UrlHookDestinationConfig>(&input).is_err());
}

#[test]
fn a_url_hook_destination_accepts_a_previous_key_reference() {
    let yaml =
        format!("{URL_HOOK_DESTINATION}previousHmacSha256KeyRef: secret:file/old-hook-key\n");
    let destination: UrlHookDestinationConfig = read_block(&yaml).unwrap();
    assert_eq!(
        destination
            .previous_hmac_sha256_key_ref
            .as_ref()
            .unwrap()
            .as_str(),
        "secret:file/old-hook-key"
    );
    let serialized = serde_json::to_string(&destination).unwrap();
    assert_eq!(
        read_block::<UrlHookDestinationConfig>(&serialized).unwrap(),
        destination
    );
}

#[test]
fn a_url_hook_destination_refuses_an_unknown_member_beside_the_previous_key_reference() {
    let yaml = format!(
        "{URL_HOOK_DESTINATION}previousHmacSha256KeyRef: secret:file/old-hook-key\nunknown: true\n"
    );
    assert!(read_block::<UrlHookDestinationConfig>(&yaml).is_err());
}

#[test]
fn a_url_hook_destination_can_omit_the_previous_key_reference() {
    let destination: UrlHookDestinationConfig = read_block(URL_HOOK_DESTINATION).unwrap();
    assert!(destination.previous_hmac_sha256_key_ref.is_none());
    let serialized = serde_json::to_value(&destination).unwrap();
    assert!(serialized.get("previousHmacSha256KeyRef").is_none());
}

#[test]
fn url_hook_destination_defaults_its_delivery_budget_and_never_prints_its_binding() {
    let defaults: UrlHookDestinationConfig = read_block(URL_HOOK_DESTINATION).unwrap();
    assert_eq!(defaults.url.as_str(), "https://events.example.test/hooks");
    assert_eq!(
        defaults.hmac_sha256_key_ref.as_str(),
        "secret:file/hook-key"
    );
    assert_eq!(
        defaults.attempt_timeout_milliseconds,
        DEFAULT_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS
    );
    assert_eq!(defaults.attempt_timeout_milliseconds, 5_000);
    assert_eq!(defaults.maximum_attempts, DEFAULT_HOOK_MAXIMUM_ATTEMPTS);
    assert_eq!(defaults.maximum_attempts, 8);
    assert!(defaults.within_delivery_budget());
    let printed = format!("{defaults:?}");
    assert_eq!(printed, "UrlHookDestinationConfig(<configured>)");
    assert!(!printed.contains("events.example.test"));
    assert!(!printed.contains("hook-key"));
}

#[test]
fn url_hook_destination_bounds_its_attempt_timeout_and_attempt_count() {
    for (timeout, accepted) in [
        (0, false),
        (MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS - 1, false),
        (MIN_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS, true),
        (MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS, true),
        (MAX_HOOK_ATTEMPT_TIMEOUT_MILLISECONDS + 1, false),
    ] {
        let read = read_block::<UrlHookDestinationConfig>(&format!(
            "{URL_HOOK_DESTINATION}attemptTimeoutMilliseconds: {timeout}\n"
        ));
        assert_eq!(
            read.is_ok(),
            accepted,
            "attemptTimeoutMilliseconds {timeout}"
        );
    }
    for (attempts, accepted) in [
        (0, false),
        (1, true),
        (u32::from(MAX_HOOK_ATTEMPTS), true),
        (u32::from(MAX_HOOK_ATTEMPTS) + 1, false),
        (256, false),
    ] {
        let read = read_block::<UrlHookDestinationConfig>(&format!(
            "{URL_HOOK_DESTINATION}maximumAttempts: {attempts}\n"
        ));
        assert_eq!(read.is_ok(), accepted, "maximumAttempts {attempts}");
    }
    let mut widened: UrlHookDestinationConfig = read_block(URL_HOOK_DESTINATION).unwrap();
    widened.maximum_attempts = MAX_HOOK_ATTEMPTS + 1;
    assert!(!widened.within_delivery_budget());
}

#[test]
fn url_hook_destination_refuses_unknown_keys_and_inline_signing_keys() {
    let report = read_block::<UrlHookDestinationConfig>(&format!(
        "{URL_HOOK_DESTINATION}networkProfile: private\n"
    ))
    .unwrap_err();
    assert!(codes(&report).contains(&"config.unknown-key"), "{report}");
    let yaml = URL_HOOK_DESTINATION.replace("secret:file/hook-key", "inline-hook-key-canary");
    let report = read_block::<UrlHookDestinationConfig>(&yaml).unwrap_err();
    assert!(
        !report.to_string().contains("inline-hook-key-canary"),
        "{report}"
    );
    assert!(read_block::<UrlHookDestinationConfig>("url: https://events.example.test\n").is_err());
}

const PRIVATE_URL_HOOK_DESTINATION: &str = "url: http://receiver:9000/hook\n\
transport: private-network-plaintext\n\
allowedPrivateCidrs: [10.42.0.0/16]\n\
hmacSha256KeyRef: secret:file/hook-key\n";

#[test]
fn a_url_hook_destination_declares_its_transport_and_private_ranges() {
    let destination: UrlHookDestinationConfig =
        read_block(PRIVATE_URL_HOOK_DESTINATION).expect("the block reads both members");
    let serialized = serde_json::to_value(&destination).unwrap();
    assert_eq!(serialized["transport"], "private-network-plaintext");
    assert_eq!(
        serialized["allowedPrivateCidrs"],
        serde_json::json!(["10.42.0.0/16"])
    );
    let text = serde_json::to_string(&destination).unwrap();
    assert_eq!(
        read_block::<UrlHookDestinationConfig>(&text).unwrap(),
        destination
    );

    // A refused range decodes, so the check can name it, and never
    // serialises back as a range.
    let refused: UrlHookDestinationConfig =
        read_block(&PRIVATE_URL_HOOK_DESTINATION.replace("10.42.0.0/16", "169.254.0.0/16"))
            .expect("a refused range is reported by the check, not at decode");
    assert!(serde_json::to_string(&refused).is_err());
}

#[test]
fn a_url_hook_destination_without_a_transport_serialises_as_before() {
    let destination: UrlHookDestinationConfig = read_block(URL_HOOK_DESTINATION).unwrap();
    let serialized = serde_json::to_value(&destination).unwrap();
    assert!(serialized.get("transport").is_none(), "{serialized}");
    assert!(
        serialized.get("allowedPrivateCidrs").is_none(),
        "{serialized}"
    );
}

#[test]
fn a_url_hook_destination_refuses_a_null_or_unknown_transport_and_a_null_range_list() {
    for (member, value) in [("transport", "null"), ("allowedPrivateCidrs", "null")] {
        let report = read_block::<UrlHookDestinationConfig>(&format!(
            "{URL_HOOK_DESTINATION}{member}: {value}\n"
        ))
        .unwrap_err();
        assert_eq!(codes(&report), ["config.null-value"], "{member}: {report}");
    }
    for value in ["private", "private-service-http", "any-private"] {
        let report = read_block::<UrlHookDestinationConfig>(&format!(
            "{URL_HOOK_DESTINATION}transport: {value}\n"
        ))
        .unwrap_err();
        assert!(
            !codes(&report).contains(&"config.unknown-key"),
            "{value}: {report}"
        );
    }
}

#[test]
fn a_hook_destination_records_private_plain_text_as_an_explicit_setting_at_its_pointer() {
    let hooks = |transport: &str, url: &str| {
        format!(
            "hooks:\n  events:\n    url: {url}\n    transport: {transport}\n    \
             allowedPrivateCidrs: [10.42.0.0/16]\n    hmacSha256KeyRef: secret:file/hook-key\n"
        )
    };
    let (read, collected) = crate::collect_posture_settings(|| {
        read_block::<HookDestinationsHost>(&hooks(
            "private-network-plaintext",
            "http://receiver:9000/hook",
        ))
    });
    read.expect("an explicit setting never refuses");
    assert_eq!(collected.explicit.len(), 1);
    let found = &collected.explicit[0];
    assert_eq!(
        found.setting.code,
        "platform.posture.destination-private-plaintext"
    );
    assert_eq!(found.pointer.as_deref(), Some("/hooks/events/transport"));
    assert!(collected.development.is_empty());

    let (read, collected) = crate::collect_posture_settings(|| {
        read_block::<HookDestinationsHost>(&hooks("verified-tls", "https://receiver/hook"))
    });
    read.expect("verified TLS reads");
    assert!(collected.explicit.is_empty());
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HookDestinationsHost {
    #[serde(deserialize_with = "url_hook_destinations")]
    hooks: BTreeMap<String, UrlHookDestinationConfig>,
}

fn hook_destinations_yaml(ids: impl IntoIterator<Item = String>) -> String {
    let mut yaml = "hooks:\n".to_owned();
    for id in ids {
        yaml.push_str(&format!(
            "  {id}: {{url: https://events.example.test/hooks, hmacSha256KeyRef: secret:file/hook-key}}\n"
        ));
    }
    yaml
}

#[test]
fn url_hook_destinations_are_keyed_by_local_identifiers_and_bounded() {
    let bound = read_block::<HookDestinationsHost>(&hook_destinations_yaml(
        (0..MAX_HOOK_DESTINATIONS).map(|index| format!("events-{index}")),
    ))
    .unwrap();
    assert_eq!(bound.hooks.len(), MAX_HOOK_DESTINATIONS);
    assert!(read_block::<HookDestinationsHost>(&hook_destinations_yaml(
        (0..=MAX_HOOK_DESTINATIONS).map(|index| format!("events-{index}")),
    ))
    .is_err());
    for id in ["Events", "2events", "-events", "events.v1"] {
        assert!(
            read_block::<HookDestinationsHost>(&hook_destinations_yaml([id.to_owned()])).is_err(),
            "{id}"
        );
    }
}

fn package_clients(yaml: &str) -> OidcPackageClientsConfig {
    read_block(yaml).expect("package clients parse")
}

fn strings(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn from_package_keyword_parses() {
    let block = package_clients("allowedClients: from-package");
    assert_eq!(block.allowed_clients, PackageClients::FromPackage);
    assert_eq!(
        serde_json::to_value(&block).expect("serialize"),
        serde_json::json!({"allowedClients": "from-package"})
    );
}

#[test]
fn unrestricted_parses() {
    let block = package_clients("allowedClients: unrestricted");
    assert_eq!(block.allowed_clients, PackageClients::Unrestricted);
    assert_eq!(
        serde_json::to_value(&block).expect("serialize"),
        serde_json::json!({"allowedClients": "unrestricted"})
    );
}

#[test]
fn list_parses() {
    let block = package_clients(
        "allowedClients: [portal, kiosk]\nassertionIssuers: {portal: [https://assert.example.test]}",
    );
    assert_eq!(
        block.allowed_clients,
        PackageClients::Listed(strings(&["portal", "kiosk"]))
    );
    assert_eq!(
        block.assertion_issuers["portal"],
        ["https://assert.example.test"]
    );
    block.check("authentication.oidc").expect("within bounds");
    assert_eq!(
        serde_json::to_value(&block).expect("serialize"),
        serde_json::json!({
            "allowedClients": ["portal", "kiosk"],
            "assertionIssuers": {"portal": ["https://assert.example.test"]},
        })
    );
}

#[test]
fn empty_list_is_refused() {
    let report = read_block::<OidcPackageClientsConfig>("allowedClients: []")
        .expect_err("an empty list is refused");
    assert_eq!(report.diagnostics()[0].path, "/allowedClients");
}

#[test]
fn unknown_keyword_is_refused() {
    for refused in [
        "allowedClients: portal",
        "allowedClients: From-Package",
        "allowedClients: from_package",
        "allowedClients: 7",
    ] {
        let report = read_block::<OidcPackageClientsConfig>(refused).expect_err(refused);
        assert_eq!(report.diagnostics()[0].path, "/allowedClients", "{refused}");
    }
}

#[test]
fn absent_member_is_refused() {
    let report = read_block::<OidcPackageClientsConfig>("{}").expect_err("omission is refused");
    assert!(
        report.diagnostics()[0].message.contains("allowedClients"),
        "{:?}",
        report.diagnostics()
    );
}

#[test]
fn a_repeated_listed_client_is_refused() {
    let report = read_block::<OidcPackageClientsConfig>("allowedClients: [portal, portal]")
        .expect_err("repeat refused");
    assert_eq!(report.diagnostics()[0].path, "/allowedClients/1");
}

#[test]
fn resolve_from_package_returns_the_sorted_union() {
    let admitted = PackageClients::FromPackage
        .resolve(&strings(&["c3", "c1", "c2", "c3", "c1"]))
        .expect("resolves");
    assert_eq!(admitted.as_slice(), ["c1", "c2", "c3"]);
}

#[test]
fn resolve_never_returns_an_empty_list() {
    assert_eq!(
        PackageClients::FromPackage
            .resolve(&[])
            .expect_err("empty package"),
        PackageClientsError::Empty
    );
    assert_eq!(
        PackageClients::Unrestricted
            .resolve(&strings(&["c1"]))
            .expect_err("unrestricted"),
        PackageClientsError::Unrestricted
    );
    assert_eq!(
        PackageClients::Listed(Vec::new())
            .resolve(&strings(&["c1"]))
            .expect_err("an unparsed empty list"),
        PackageClientsError::Empty
    );
    assert!(AdmittedClients::new(Vec::new()).is_none());
}

#[test]
fn resolve_listed_missing_a_package_client_names_the_client() {
    let listed = PackageClients::Listed(strings(&["c1", "c2"]));
    let error = listed
        .resolve(&strings(&["c1", "c3", "c4"]))
        .expect_err("c3 is missing");
    assert_eq!(error, PackageClientsError::Missing("c3".to_owned()));
    assert!(error.to_string().contains("c3"));
}

#[test]
fn resolve_listed_covering_the_package_keeps_extra_clients() {
    let listed = PackageClients::Listed(strings(&["c1", "c2", "extra"]));
    let admitted = listed.resolve(&strings(&["c2", "c1"])).expect("covers");
    assert_eq!(admitted.as_slice(), ["c1", "c2", "extra"]);
}
