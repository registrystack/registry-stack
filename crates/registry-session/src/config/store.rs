// SPDX-License-Identifier: Apache-2.0

//! The `session.store` block.
//!
//! Session keeps its sessions and its sign-ins in progress in its own
//! PostgreSQL database, sealed. `store.database` is the shared
//! [`DatabaseConfig`] block: `runtimeUrlRef`, `migrationUrlRef`, the optional
//! `caBundleRef`, and the optional `transport` (defaulting to `verified-tls`
//! with the platform's root certificates when absent). `store.sealingKeys`
//! names the key that seals every write and, while keys rotate, the previous
//! one a read may still open. The file holds only secret references, and
//! reading it resolves none. Database references are stored as raw strings in
//! [`DatabaseConfig`] and validated offline by
//! [`StoreConfig::check_references`] (both exact secret-reference syntax and
//! enabled provider, without repeating configured values), while sealing key
//! references decode as [`SecretReference`] directly. Each database reference
//! may name either provider `secretProviders` enables. Each key is 32 random
//! bytes in a secret file: a `secret:env/` key reference decodes, and the
//! check refuses it.

use registry_platform_config::{
    blocks::ConfigBlockError, DatabaseConfig, SecretProvider, SecretProvidersConfig,
    SecretReference,
};
use registry_platform_yaml::BoundedU64;
use serde::Deserialize;

/// Where Session keeps its sealed rows, and the keys that seal them.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct StoreConfig {
    /// The PostgreSQL database Session alone uses.
    pub(crate) database: DatabaseConfig,
    /// The keys that seal and open each stored row.
    pub(crate) sealing_keys: SealingKeysConfig,
}

/// The key every write seals with, and the optional previous key a read may
/// still open with while keys rotate.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealingKeysConfig {
    /// The key every write seals with.
    pub(crate) current: SealingKeyConfig,
    /// The key the rows sealed before the last rotation name, which a read
    /// may still open them with.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "SealingKeyConfig", skip_serializing_if = "Option::is_none")
    )]
    pub(crate) previous: Option<SealingKeyConfig>,
}

impl StoreConfig {
    /// A refusal for each reference that is not an exact secret reference or
    /// whose provider `providers` does not enable. Offline: no reference is
    /// resolved.
    ///
    /// [`DatabaseConfig`] stores its references as raw strings, so malformed
    /// database URLs and CA bundle references are refused here with
    /// `InvalidSecretReference` at `session.store.database.*` without
    /// repeating the configured value.
    pub(crate) fn check_references(
        &self,
        providers: &SecretProvidersConfig,
    ) -> Vec<ConfigBlockError> {
        self.database
            .references()
            .into_iter()
            .map(|(field, reference)| (format!("session.store.{field}"), reference))
            .chain(
                self.sealing_keys
                    .references()
                    .map(|(field, reference)| (field.to_owned(), reference.as_str())),
            )
            .filter_map(|(field, reference)| providers.check_reference(&field, reference).err())
            .collect()
    }
}

impl SealingKeysConfig {
    /// Whether the current and the previous key name different versions. A
    /// stored row names its key by version alone, so two keys of one version
    /// cannot both be configured.
    pub(crate) fn versions_are_distinct(&self) -> bool {
        self.previous
            .as_ref()
            .is_none_or(|previous| previous.version != self.current.version)
    }

    /// The dotted field of each key reference that does not name a secret
    /// file. A key is 32 random bytes in a secret file, so each one named
    /// here is refused, whichever providers are enabled.
    pub(crate) fn references_outside_files(&self) -> Vec<&'static str> {
        self.references()
            .filter(|(_, reference)| reference.provider() != SecretProvider::File)
            .map(|(field, _)| field)
            .collect()
    }

    fn references(&self) -> impl Iterator<Item = (&'static str, &SecretReference)> {
        std::iter::once((
            "session.store.sealingKeys.current.keyRef",
            &self.current.key_ref,
        ))
        .chain(self.previous.as_ref().map(|previous| {
            (
                "session.store.sealingKeys.previous.keyRef",
                &previous.key_ref,
            )
        }))
    }
}

/// One sealing key: the version stored rows name it by, and the secret that
/// holds its 32 random bytes.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SealingKeyConfig {
    /// The version every row sealed under this key names.
    pub(crate) version: BoundedU64<0, { u32::MAX as u64 }>,
    /// The secret holding the key.
    pub(crate) key_ref: SecretReference,
}

#[cfg(test)]
mod tests {
    use registry_platform_config::{
        blocks::{ConfigBlockErrorKind, EnvironmentSecretProviderConfig, FileSecretProviderConfig},
        collect_development_settings,
        session_functions::SESSION_RUNTIME_FORMAT,
        DatabaseTransport, DatabaseTransportError, SecretProvidersConfig,
    };
    use registry_platform_yaml::{Expect, Reader, Report};
    use serde::Deserialize;

    use super::StoreConfig;

    /// The smallest document that places the store where the runtime file
    /// does, under `session`.
    #[derive(Debug, Deserialize)]
    #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
    struct Runtime {
        session: Session,
    }

    #[derive(Debug, Deserialize)]
    #[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
    #[serde(rename_all = "camelCase", deny_unknown_fields)]
    struct Session {
        store: StoreConfig,
    }

    const RUNTIME_URL: &str = "secret:file/session-store-runtime-url";
    const MIGRATION_URL: &str = "secret:env/SESSION_STORE_MIGRATION_URL";
    const CA_BUNDLE: &str = "secret:file/session-store-ca";
    const CURRENT_KEY: &str = "secret:file/session-sealing-key-2";
    const PREVIOUS_KEY: &str = "secret:file/session-sealing-key-1";

    fn store(database: &str, sealing_keys: &str) -> String {
        format!("  store:\n    database:\n{database}    sealingKeys:\n{sealing_keys}")
    }

    fn database() -> String {
        format!("      runtimeUrlRef: {RUNTIME_URL}\n      migrationUrlRef: {MIGRATION_URL}\n")
    }

    fn current_only() -> String {
        format!("      current:\n        version: 2\n        keyRef: {CURRENT_KEY}\n")
    }

    fn both_keys() -> String {
        format!(
            "{}      previous:\n        version: 1\n        keyRef: {PREVIOUS_KEY}\n",
            current_only()
        )
    }

    fn decode(session: &str) -> Result<Session, Report> {
        let text = format!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\n\
             kind: PlatformSessionRuntimeConfig\n\
             session:\n{session}"
        );
        Reader::new("runtime.yaml")
            .decode::<Runtime>(text.as_bytes(), &Expect::one(&SESSION_RUNTIME_FORMAT))
            .map(|decoded| decoded.value.session)
    }

    /// The one refusal a document produces, as its code and pointer.
    fn refusal(session: &str) -> (String, String) {
        let report = decode(session).expect_err("the document is refused");
        let found: Vec<_> = report
            .diagnostics()
            .iter()
            .map(|diagnostic| (diagnostic.code.clone(), diagnostic.path.clone()))
            .collect();
        let [only] = &found[..] else {
            panic!("expected one refusal: {found:?}");
        };
        only.clone()
    }

    #[test]
    fn a_store_with_both_keys_decodes() {
        let session = decode(&store(&database(), &both_keys())).unwrap();

        let database = &session.store.database;
        assert_eq!(database.runtime_url_ref, RUNTIME_URL);
        assert_eq!(database.migration_url_ref, MIGRATION_URL);
        assert!(database.ca_bundle_ref.is_none());
        assert_eq!(
            database.declared_transport(None),
            Ok(DatabaseTransport::VerifiedTls)
        );
        let keys = &session.store.sealing_keys;
        assert_eq!(keys.current.version.get(), 2);
        assert_eq!(keys.current.key_ref.as_str(), CURRENT_KEY);
        let previous = keys.previous.as_ref().unwrap();
        assert_eq!(previous.version.get(), 1);
        assert_eq!(previous.key_ref.as_str(), PREVIOUS_KEY);
    }

    #[test]
    fn the_previous_key_is_optional() {
        let session = decode(&store(&database(), &current_only())).unwrap();

        assert!(session.store.sealing_keys.previous.is_none());
    }

    #[test]
    fn decoding_resolves_no_reference() {
        // Neither the environment variable nor the file exists: decoding keeps
        // the references and reads nothing.
        let unset = "SESSION_STORE_UNSET_FOR_THIS_TEST";
        assert!(std::env::var_os(unset).is_none());
        let database = format!(
            "      runtimeUrlRef: secret:env/{unset}\n      migrationUrlRef: secret:file/absent-url\n      caBundleRef: secret:file/absent-ca\n"
        );
        let keys = "      current:\n        version: 7\n        keyRef: secret:env/SESSION_STORE_UNSET_KEY\n";

        let session = decode(&store(&database, keys)).unwrap();

        assert_eq!(
            session.store.database.runtime_url_ref,
            format!("secret:env/{unset}"),
            "the reference is kept as written"
        );
        assert_eq!(
            session.store.database.ca_bundle_ref.as_deref(),
            Some("secret:file/absent-ca")
        );
        assert_eq!(session.store.sealing_keys.current.version.get(), 7);
    }

    #[test]
    fn any_u32_names_a_key_version() {
        for version in ["0", "4294967295"] {
            let keys = format!(
                "      current:\n        version: {version}\n        keyRef: {CURRENT_KEY}\n"
            );
            let session = decode(&store(&database(), &keys)).unwrap();
            assert_eq!(
                session.store.sealing_keys.current.version.to_string(),
                version
            );
        }
    }

    #[test]
    fn a_key_version_outside_u32_or_not_an_integer_is_refused() {
        for (version, code) in [
            ("4294967296", "config.out-of-range"),
            ("-1", "config.out-of-range"),
            ("1.5", "config.expected-integer"),
            ("\"2\"", "config.expected-integer"),
        ] {
            let keys = format!(
                "      current:\n        version: {version}\n        keyRef: {CURRENT_KEY}\n"
            );
            assert_eq!(
                refusal(&store(&database(), &keys)),
                (
                    code.to_owned(),
                    "/session/store/sealingKeys/current/version".to_owned()
                ),
                "{version}"
            );
        }
    }

    #[test]
    fn a_replica_count_is_refused_as_an_unknown_key() {
        for replicas in [
            "1",
            "2",
            "0",
            "-1",
            "4294967295",
            "4294967296",
            "1.5",
            "two",
        ] {
            let text = format!(
                "{}  replicas: {replicas}\n",
                store(&database(), &current_only())
            );
            assert_eq!(
                refusal(&text),
                (
                    "config.unknown-key".to_owned(),
                    "/session/replicas".to_owned()
                ),
                "{replicas}"
            );
        }
    }

    #[test]
    fn every_required_member_is_refused_when_missing() {
        let runtime_only = format!("      runtimeUrlRef: {RUNTIME_URL}\n");
        let migration_only = format!("      migrationUrlRef: {MIGRATION_URL}\n");
        let version_only = "      current:\n        version: 2\n";
        let key_only = format!("      current:\n        keyRef: {CURRENT_KEY}\n");
        let previous_without_key =
            format!("{}      previous:\n        version: 1\n", current_only());
        for (text, pointer) in [
            ("  {}\n".to_owned(), "/session"),
            (
                format!("  store:\n    sealingKeys:\n{}", current_only()),
                "/session/store",
            ),
            (
                format!("  store:\n    database:\n{}", database()),
                "/session/store",
            ),
            (
                store(&runtime_only, &current_only()),
                "/session/store/database",
            ),
            (
                store(&migration_only, &current_only()),
                "/session/store/database",
            ),
            (
                store(
                    &database(),
                    "      previous:\n        version: 1\n        keyRef: secret:file/k\n",
                ),
                "/session/store/sealingKeys",
            ),
            (
                store(&database(), version_only),
                "/session/store/sealingKeys/current",
            ),
            (
                store(&database(), &key_only),
                "/session/store/sealingKeys/current",
            ),
            (
                store(&database(), &previous_without_key),
                "/session/store/sealingKeys/previous",
            ),
        ] {
            assert_eq!(
                refusal(&text),
                ("config.missing-key".to_owned(), pointer.to_owned()),
                "{text}"
            );
        }
    }

    #[test]
    fn an_unknown_member_is_refused_at_every_level() {
        let with_database = |extra: &str| store(&format!("{}{extra}", database()), &current_only());
        let with_keys = |extra: &str| store(&database(), &format!("{}{extra}", current_only()));
        for (text, pointer) in [
            (
                format!("{}  replica: 2\n", store(&database(), &current_only())),
                "/session/replica",
            ),
            (
                format!("{}    pool: 16\n", store(&database(), &current_only())),
                "/session/store/pool",
            ),
            (
                with_database("      url: secret:file/u\n"),
                "/session/store/database/url",
            ),
            (
                with_database("      pool: {}\n"),
                "/session/store/database/pool",
            ),
            (
                with_database("      roles: {}\n"),
                "/session/store/database/roles",
            ),
            (
                with_keys("      next:\n        version: 3\n        keyRef: secret:file/k\n"),
                "/session/store/sealingKeys/next",
            ),
            (
                with_keys("        algorithm: xchacha20poly1305\n"),
                "/session/store/sealingKeys/current/algorithm",
            ),
        ] {
            assert_eq!(
                refusal(&text),
                ("config.unknown-key".to_owned(), pointer.to_owned()),
                "{text}"
            );
        }
    }

    #[test]
    fn an_inline_url_or_key_is_refused_without_repeating_it() {
        let url = "postgres://session:synthetic-password@db.invalid:5432/session";
        let key = "c3ludGhldGljLWtleS1vZi10aGlydHktdHdvLWJ5dGVzIQ";
        let inline_url =
            format!("      runtimeUrlRef: \"{url}\"\n      migrationUrlRef: {MIGRATION_URL}\n");
        let inline_migration =
            format!("      runtimeUrlRef: {RUNTIME_URL}\n      migrationUrlRef: \"{url}\"\n");
        let inline_current_key =
            format!("      current:\n        version: 2\n        keyRef: {key}\n");
        let inline_previous_key = format!(
            "{}      previous:\n        version: 1\n        keyRef: {key}\n",
            current_only()
        );

        // Shared `DatabaseConfig` stores URL references as raw strings, so
        // inline URLs are refused during reference validation rather than YAML
        // decoding, still without repeating the value in errors or Debug.
        for (text, field) in [
            (
                store(&inline_url, &current_only()),
                "session.store.database.runtimeUrlRef",
            ),
            (
                store(&inline_migration, &current_only()),
                "session.store.database.migrationUrlRef",
            ),
        ] {
            let session = decode(&text).expect("raw string field decodes before validation");
            let debug_session = format!("{session:?}");
            for part in [url, "synthetic-password", "db.invalid"] {
                assert!(
                    !debug_session.contains(part),
                    "{field} debug repeats {part}"
                );
            }
            for enabled in [providers(true, true), providers(false, false)] {
                let errors = session.store.check_references(&enabled);
                let matching: Vec<_> = errors
                    .iter()
                    .filter(|error| error.field() == field)
                    .collect();
                let [error] = matching.as_slice() else {
                    panic!("expected one refusal for {field}: {errors:?}");
                };
                assert_eq!(error.kind(), ConfigBlockErrorKind::InvalidSecretReference);
                let shown = format!("{error}\n{error:?}");
                for part in [url, "synthetic-password", "db.invalid"] {
                    assert!(!shown.contains(part), "{field} repeats {part}");
                }
            }
        }

        for (text, pointer) in [
            (
                store(&database(), &inline_current_key),
                "/session/store/sealingKeys/current/keyRef",
            ),
            (
                store(&database(), &inline_previous_key),
                "/session/store/sealingKeys/previous/keyRef",
            ),
        ] {
            let report = decode(&text).expect_err("an inline key is refused");
            let [diagnostic] = report.diagnostics() else {
                panic!("expected one refusal: {report:?}");
            };
            assert_eq!(diagnostic.code, "config.invalid-value");
            assert_eq!(diagnostic.path, pointer);
            let shown = format!("{report}\n{report:?}");
            assert!(!shown.contains(key), "{pointer} repeats {key}");
        }
    }

    #[test]
    fn the_two_keys_must_name_different_versions() {
        let keys = |previous: u32| {
            format!(
                "{}      previous:\n        version: {previous}\n        keyRef: {PREVIOUS_KEY}\n",
                current_only()
            )
        };
        let distinct = decode(&store(&database(), &keys(1))).unwrap();
        assert!(distinct.store.sealing_keys.versions_are_distinct());

        let same = decode(&store(&database(), &keys(2))).unwrap();
        assert!(!same.store.sealing_keys.versions_are_distinct());

        let alone = decode(&store(&database(), &current_only())).unwrap();
        assert!(alone.store.sealing_keys.versions_are_distinct());
    }

    fn providers(file: bool, environment: bool) -> SecretProvidersConfig {
        SecretProvidersConfig {
            file: file.then(|| FileSecretProviderConfig::new("/run/session-secrets".into())),
            environment: environment.then(EnvironmentSecretProviderConfig::default),
        }
    }

    /// The kind and dotted field of each refusal, after checking that none
    /// repeats a reference it concerns.
    fn refused(
        session: &Session,
        providers: &SecretProvidersConfig,
        references: &[&str],
    ) -> Vec<(ConfigBlockErrorKind, String)> {
        session
            .store
            .check_references(providers)
            .iter()
            .map(|error| {
                let shown = format!("{error}\n{error:?}");
                for reference in references {
                    let name = reference.rsplit('/').next().unwrap();
                    assert!(!shown.contains(name), "{shown}");
                }
                (error.kind(), error.field().to_owned())
            })
            .collect()
    }

    const CA_BUNDLE_FIELD: &str = "session.store.database.caBundleRef";
    const CURRENT_KEY_FIELD: &str = "session.store.sealingKeys.current.keyRef";
    const PREVIOUS_KEY_FIELD: &str = "session.store.sealingKeys.previous.keyRef";

    #[test]
    fn optional_ca_bundle_and_transport_decode_with_safe_defaults() {
        let (default_result, default_dev) =
            collect_development_settings(|| decode(&store(&database(), &current_only())));
        let default_session = default_result.unwrap();
        assert!(default_dev.is_empty());
        assert!(default_session.store.database.ca_bundle_ref.is_none());
        assert!(default_session.store.database.transport.is_none());
        assert_eq!(
            default_session.store.database.declared_transport(None),
            Ok(DatabaseTransport::VerifiedTls)
        );

        let with_ca_and_tls = format!(
            "{}      caBundleRef: {CA_BUNDLE}\n      transport: verified-tls\n",
            database()
        );
        let (tls_result, tls_dev) =
            collect_development_settings(|| decode(&store(&with_ca_and_tls, &current_only())));
        let tls_session = tls_result.unwrap();
        assert!(tls_dev.is_empty());
        assert_eq!(
            tls_session.store.database.ca_bundle_ref.as_deref(),
            Some(CA_BUNDLE)
        );
        assert_eq!(
            tls_session.store.database.declared_transport(None),
            Ok(DatabaseTransport::VerifiedTls)
        );

        let with_loopback = format!("{}      transport: loopback-plaintext\n", database());
        let (loopback_result, loopback_dev) =
            collect_development_settings(|| decode(&store(&with_loopback, &current_only())));
        let loopback_session = loopback_result.unwrap();
        assert!(loopback_dev.is_empty());
        assert!(loopback_session.store.database.ca_bundle_ref.is_none());
        assert_eq!(
            loopback_session.store.database.declared_transport(None),
            Ok(DatabaseTransport::LoopbackPlaintext)
        );

        let with_private = format!("{}      transport: private-network-plaintext\n", database());
        let (private_result, private_dev) =
            collect_development_settings(|| decode(&store(&with_private, &current_only())));
        let private_session = private_result.unwrap();
        assert!(matches!(
            private_session.store.database.declared_transport(None),
            Err(DatabaseTransportError::DevelopmentOnly(_))
        ));
        let [found] = private_dev.as_slice() else {
            panic!("expected one development setting: {private_dev:?}");
        };
        assert_eq!(
            found.setting.code,
            "platform.posture.database-private-plaintext"
        );
        assert_eq!(
            found.pointer.as_deref(),
            Some("/session/store/database/transport")
        );

        let unknown_transport = "insecure-custom-transport";
        let with_unknown = format!("{}      transport: {unknown_transport}\n", database());
        let report = decode(&store(&with_unknown, &current_only()))
            .expect_err("an unknown transport value is refused");
        let [diagnostic] = report.diagnostics() else {
            panic!("expected one refusal: {report:?}");
        };
        assert_eq!(diagnostic.code, "config.unknown-variant");
        assert_eq!(diagnostic.path, "/session/store/database/transport");
        let shown = format!("{report}\n{report:?}");
        assert!(!shown.contains(unknown_transport), "{shown}");

        for (member, pointer) in [
            ("caBundleRef", "/session/store/database/caBundleRef"),
            ("transport", "/session/store/database/transport"),
        ] {
            let with_null = format!("{}      {member}: null\n", database());
            assert_eq!(
                refusal(&store(&with_null, &current_only())),
                ("config.null-value".to_owned(), pointer.to_owned()),
                "{member}"
            );
        }
    }

    #[test]
    fn ca_bundle_reference_must_name_an_enabled_provider_and_is_redacted() {
        let file_ca = format!("{}      caBundleRef: {CA_BUNDLE}\n", database());
        let session = decode(&store(&file_ca, &current_only())).unwrap();
        let file_references = [RUNTIME_URL, MIGRATION_URL, CA_BUNDLE, CURRENT_KEY];

        assert_eq!(
            refused(&session, &providers(true, true), &file_references),
            []
        );
        assert_eq!(
            refused(&session, &providers(true, false), &file_references),
            [(
                ConfigBlockErrorKind::SecretProviderDisabled,
                "session.store.database.migrationUrlRef".to_owned()
            )]
        );
        assert_eq!(
            refused(&session, &providers(false, true), &file_references),
            [
                "session.store.database.runtimeUrlRef",
                CA_BUNDLE_FIELD,
                CURRENT_KEY_FIELD,
            ]
            .map(|field| (
                ConfigBlockErrorKind::SecretProviderDisabled,
                field.to_owned()
            ))
        );
        let shown = format!("{session:?}");
        for reference in file_references {
            let name = reference.rsplit('/').next().unwrap();
            assert!(!shown.contains(name), "{shown}");
        }

        let env_ca_ref = "secret:env/SESSION_STORE_CA";
        let env_ca = format!("{}      caBundleRef: {env_ca_ref}\n", database());
        let session = decode(&store(&env_ca, &current_only())).unwrap();
        let env_references = [RUNTIME_URL, MIGRATION_URL, env_ca_ref, CURRENT_KEY];
        assert_eq!(
            refused(&session, &providers(true, true), &env_references),
            []
        );
        assert_eq!(
            refused(&session, &providers(true, false), &env_references),
            ["session.store.database.migrationUrlRef", CA_BUNDLE_FIELD].map(|field| (
                ConfigBlockErrorKind::SecretProviderDisabled,
                field.to_owned()
            ))
        );
        let shown = format!("{session:?}");
        assert!(!shown.contains("SESSION_STORE_CA"), "{shown}");
    }

    #[test]
    fn an_inline_ca_bundle_is_refused_without_repeating_it() {
        let inline_pem =
            "-----BEGIN CERTIFICATE-----\\nSYNTHETIC-CA-BODY\\n-----END CERTIFICATE-----";
        let bare_path = "/etc/ssl/certs/synthetic-ca.pem";
        for (raw, secrets) in [
            (inline_pem, &["SYNTHETIC-CA-BODY", "BEGIN CERTIFICATE"][..]),
            (bare_path, &[bare_path, "synthetic-ca.pem"][..]),
        ] {
            let db = format!("{}      caBundleRef: \"{raw}\"\n", database());
            let session = decode(&store(&db, &current_only())).unwrap();
            let debug_session = format!("{session:?}");
            for secret in secrets {
                assert!(!debug_session.contains(secret), "{debug_session}");
            }
            for enabled in [providers(true, true), providers(false, false)] {
                let errors = session.store.check_references(&enabled);
                let ca_errors: Vec<_> = errors
                    .iter()
                    .filter(|error| error.field() == CA_BUNDLE_FIELD)
                    .collect();
                let [error] = ca_errors.as_slice() else {
                    panic!("expected one caBundleRef refusal: {errors:?}");
                };
                assert_eq!(error.kind(), ConfigBlockErrorKind::InvalidSecretReference);
                let shown = format!("{error}\n{error:?}");
                for secret in secrets {
                    assert!(!shown.contains(secret), "{shown}");
                }
            }
        }
    }

    #[test]
    fn an_environment_key_reference_decodes_but_is_not_a_sealing_key() {
        let env_key = |version: u32, name: &str| {
            format!("        version: {version}\n        keyRef: secret:env/{name}\n")
        };
        let keys = format!(
            "      current:\n{}      previous:\n{}",
            env_key(2, "SESSION_SEALING_KEY_TWO"),
            env_key(1, "SESSION_SEALING_KEY_ONE")
        );
        let session = decode(&store(&database(), &keys)).unwrap();

        // Both references are well formed and the environment provider is
        // enabled, so the provider check passes them.
        assert_eq!(refused(&session, &providers(true, true), &[]), []);
        // The key is 32 random bytes in a secret file, so neither is a key.
        assert_eq!(
            session.store.sealing_keys.references_outside_files(),
            [CURRENT_KEY_FIELD, PREVIOUS_KEY_FIELD]
        );

        let only_current = format!("      current:\n{}", env_key(2, "SESSION_SEALING_KEY"));
        let session = decode(&store(&database(), &only_current)).unwrap();
        assert_eq!(
            session.store.sealing_keys.references_outside_files(),
            [CURRENT_KEY_FIELD]
        );

        let previous_only = format!(
            "{}      previous:\n{}",
            current_only(),
            env_key(1, "SESSION_SEALING_KEY")
        );
        let session = decode(&store(&database(), &previous_only)).unwrap();
        assert_eq!(
            session.store.sealing_keys.references_outside_files(),
            [PREVIOUS_KEY_FIELD]
        );
    }

    #[test]
    fn file_key_references_are_sealing_keys() {
        for keys in [current_only(), both_keys()] {
            let session = decode(&store(&database(), &keys)).unwrap();
            assert!(session
                .store
                .sealing_keys
                .references_outside_files()
                .is_empty());
        }
    }

    #[test]
    fn every_present_reference_must_name_an_enabled_provider() {
        let session = decode(&store(&database(), &both_keys())).unwrap();
        let references = [RUNTIME_URL, MIGRATION_URL, CURRENT_KEY, PREVIOUS_KEY];

        assert_eq!(refused(&session, &providers(true, true), &references), []);
        assert_eq!(
            refused(&session, &providers(true, false), &references),
            [(
                ConfigBlockErrorKind::SecretProviderDisabled,
                "session.store.database.migrationUrlRef".to_owned()
            )]
        );
        assert_eq!(
            refused(&session, &providers(false, true), &references),
            [
                "session.store.database.runtimeUrlRef",
                CURRENT_KEY_FIELD,
                PREVIOUS_KEY_FIELD,
            ]
            .map(|field| (
                ConfigBlockErrorKind::SecretProviderDisabled,
                field.to_owned()
            ))
        );

        let without_previous = decode(&store(&database(), &current_only())).unwrap();
        assert_eq!(
            refused(&without_previous, &providers(false, true), &references),
            ["session.store.database.runtimeUrlRef", CURRENT_KEY_FIELD].map(|field| (
                ConfigBlockErrorKind::SecretProviderDisabled,
                field.to_owned()
            ))
        );
    }

    #[test]
    fn the_url_references_may_name_either_enabled_provider() {
        let env_urls = "      runtimeUrlRef: secret:env/SESSION_STORE_RUNTIME_URL\n      migrationUrlRef: secret:env/SESSION_STORE_MIGRATION_URL\n";
        let file_urls = "      runtimeUrlRef: secret:file/session-store-runtime-url\n      migrationUrlRef: secret:file/session-store-migration-url\n";
        for database in [env_urls, file_urls] {
            let session = decode(&store(database, &current_only())).unwrap();
            assert_eq!(refused(&session, &providers(true, true), &[]), []);
            assert!(session
                .store
                .sealing_keys
                .references_outside_files()
                .is_empty());
        }
    }

    #[test]
    fn debug_output_names_no_reference() {
        let session = decode(&store(&database(), &both_keys())).unwrap();
        let shown = format!("{session:?}");
        for reference in [RUNTIME_URL, MIGRATION_URL, CURRENT_KEY, PREVIOUS_KEY] {
            let name = reference.rsplit('/').next().unwrap();
            assert!(!shown.contains(name), "{shown}");
        }
    }

    #[cfg(feature = "schema")]
    #[test]
    fn the_schema_requires_the_store_and_omits_replicas() {
        let schema = serde_json::to_value(schemars::schema_for!(Session)).unwrap();
        let at = |pointer: &str| {
            schema
                .pointer(pointer)
                .unwrap_or_else(|| panic!("{pointer}: {schema}"))
                .clone()
        };
        assert_eq!(at("/required"), serde_json::json!(["store"]));
        assert!(schema.pointer("/properties/replicas").is_none(), "{schema}");
        assert_eq!(
            at("/$defs/StoreConfig/required"),
            serde_json::json!(["database", "sealingKeys"])
        );
        assert_eq!(
            at("/$defs/StoreConfig/properties/database/$ref"),
            serde_json::json!("#/$defs/DatabaseConfig")
        );
        assert!(schema.pointer("/$defs/StoreDatabaseConfig").is_none());
        assert_eq!(
            at("/$defs/DatabaseConfig/required"),
            serde_json::json!(["runtimeUrlRef", "migrationUrlRef"])
        );
        for member in ["runtimeUrlRef", "migrationUrlRef", "caBundleRef"] {
            assert_eq!(
                at(&format!("/$defs/DatabaseConfig/properties/{member}/$ref")),
                serde_json::json!("#/$defs/SecretReference"),
                "{member}"
            );
        }
        assert_eq!(
            at("/$defs/DatabaseConfig/properties/transport/$ref"),
            serde_json::json!("#/$defs/DatabaseTransport")
        );
        assert_eq!(
            at("/$defs/DatabaseConfig/properties/transport/x-registry-development-only"),
            serde_json::json!(["platform.posture.database-private-plaintext"])
        );
        for forbidden in ["pool", "roles"] {
            assert!(
                schema
                    .pointer(&format!("/$defs/DatabaseConfig/properties/{forbidden}"))
                    .is_none(),
                "{forbidden}"
            );
        }
        let transports: Vec<_> = at("/$defs/DatabaseTransport/oneOf")
            .as_array()
            .unwrap()
            .iter()
            .map(|variant| variant.get("const").unwrap().as_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            transports,
            [
                "verified-tls",
                "loopback-plaintext",
                "private-network-plaintext",
            ]
        );
        assert_eq!(
            at("/$defs/SealingKeysConfig/required"),
            serde_json::json!(["current"])
        );
        assert_eq!(
            at("/$defs/SealingKeyConfig/required"),
            serde_json::json!(["version", "keyRef"])
        );
        for definition in [
            "StoreConfig",
            "DatabaseConfig",
            "SealingKeysConfig",
            "SealingKeyConfig",
        ] {
            assert_eq!(
                at(&format!("/$defs/{definition}/additionalProperties")),
                serde_json::json!(false),
                "{definition}"
            );
        }
        assert_eq!(
            at("/$defs/SealingKeyConfig/properties/version/format"),
            serde_json::json!("uint64")
        );
        assert_eq!(
            at("/$defs/SealingKeyConfig/properties/version/minimum"),
            serde_json::json!(0)
        );
        assert_eq!(
            at("/$defs/SealingKeyConfig/properties/version/maximum"),
            serde_json::json!(u32::MAX)
        );
    }
}
