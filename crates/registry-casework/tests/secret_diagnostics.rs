// SPDX-License-Identifier: Apache-2.0

//! A startup secret failure names the member and the rule it broke.
//!
//! `migrate` and the audit journal resolve operator secrets before anything
//! else runs, so their failures are the first thing an operator reads. The
//! assertions prove valid references remain actionable while invalid configured
//! text is replaced by its flattened field path and never retained.

use registry_casework::{DatabaseConfig, PostgresStore};
use registry_platform_config::{SecretProvider, SecretResolver};

const DATABASE_URL: &[u8] = b"postgresql://casework@localhost/casework";

fn database(reference: &str) -> DatabaseConfig {
    DatabaseConfig {
        runtime_url_ref: reference.to_owned(),
        migration_url_ref: reference.to_owned(),
        ca_bundle_ref: None,
        test_only_plaintext: false,
        transport: None,
    }
}

#[test]
fn a_missing_database_reference_names_the_member_and_says_it_is_missing() {
    let root = tempfile::tempdir().expect("temporary secret root");
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).expect("resolver");

    let error = PostgresStore::connect_migration(
        &database("secret:file/casework-database-url"),
        &secrets,
        None,
    )
    .expect_err("an absent secret file cannot resolve");

    let message = error.to_string();
    assert!(
        message.contains("database.migrationUrlRef")
            && !message.contains("secret:file/casework-database-url"),
        "the failure does not name the member alone: {message}"
    );
    assert!(
        message.contains("no readable"),
        "the failure does not say the secret is missing: {message}"
    );
}

#[test]
fn a_literal_database_credential_is_never_rendered_in_the_diagnostic() {
    let root = tempfile::tempdir().expect("temporary secret root");
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).expect("resolver");
    let literal_credential = "postgresql://casework:literal-password-canary@localhost/casework";

    let error = PostgresStore::connect_migration(&database(literal_credential), &secrets, None)
        .expect_err("a literal credential is not a secret reference");

    let message = error.to_string();
    assert!(
        message.contains("database.migrationUrlRef")
            && message.contains("secret:env/NAME or secret:file/name"),
        "the failure does not name the field and reference grammar: {message}"
    );
    assert!(
        !message.contains(literal_credential) && !message.contains("literal-password-canary"),
        "the failure renders the literal credential: {message}"
    );
}

#[cfg(unix)]
mod unix {
    use super::*;

    use std::fs;
    use std::os::unix::fs::PermissionsExt as _;
    use std::path::Path;

    fn write_secret(root: &Path, name: &str, value: &[u8], mode: u32) {
        let path = root.join(name);
        fs::write(&path, value).expect("write secret");
        fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("set mode");
    }

    #[test]
    fn a_group_readable_database_reference_names_the_mode_rule_without_the_reference() {
        let root = tempfile::tempdir().expect("temporary secret root");
        write_secret(root.path(), "casework-database-url", DATABASE_URL, 0o644);
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).expect("resolver");

        let error = PostgresStore::connect_migration(
            &database("secret:file/casework-database-url"),
            &secrets,
            None,
        )
        .expect_err("a group-readable secret file is refused");

        let message = error.to_string();
        assert!(
            !message.contains("secret:file/casework-database-url"),
            "the failure repeats the reference: {message}"
        );
        assert!(
            message.contains("0400 or 0600"),
            "the failure does not name the mode rule: {message}"
        );
        assert!(
            !message.contains("postgresql://"),
            "the failure echoes the resolved secret: {message}"
        );
    }

    #[test]
    fn a_group_readable_trusted_root_is_read_as_a_public_document() {
        let root = tempfile::tempdir().expect("temporary secret root");
        write_secret(root.path(), "casework-database-url", DATABASE_URL, 0o600);
        write_secret(
            root.path(),
            "database-root.pem",
            b"-----BEGIN CERTIFICATE-----",
            0o644,
        );
        let secrets = SecretResolver::new([SecretProvider::File], root.path()).expect("resolver");
        let mut config = database("secret:file/casework-database-url");
        config.ca_bundle_ref = Some("secret:file/database-root.pem".to_owned());

        let error = PostgresStore::connect_runtime(&config, &secrets, None)
            .expect_err("the truncated certificate holds no trusted root");

        // A CA bundle is public: the mode rule does not apply, and the
        // refusal comes from the certificate content instead.
        let message = error.to_string();
        assert!(
            !message.contains("secret:file/database-root.pem"),
            "the failure repeats the certificate reference: {message}"
        );
        assert!(
            !message.contains("0400 or 0600"),
            "a public CA bundle was held to the secret mode rule: {message}"
        );
    }
}

#[cfg(unix)]
#[test]
fn loopback_plaintext_checks_the_driver_host_address() {
    use std::os::unix::fs::PermissionsExt as _;

    use registry_platform_config::{DatabaseTransport, Gated};
    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("url");
    std::fs::write(
        &file,
        "host=localhost hostaddr=10.0.0.5 user=casework dbname=casework",
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
    let mut config = database("secret:file/url");
    config.transport = Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap());
    let error = PostgresStore::connect_runtime(&config, &secrets, None).unwrap_err();
    assert!(
        matches!(error, registry_casework::StoreError::DatabaseTransport(error)
        if error.code() == "platform.database.transport-host-mismatch")
    );
}

#[cfg(unix)]
#[test]
fn production_loopback_plaintext_accepts_a_unix_socket_host() {
    use registry_platform_config::{DatabaseTransport, Gated};
    use std::os::unix::fs::PermissionsExt as _;

    let root = tempfile::tempdir().unwrap();
    let file = root.path().join("url");
    std::fs::write(
        &file,
        "host=/var/run/postgresql user=casework dbname=casework",
    )
    .unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let secrets = SecretResolver::new([SecretProvider::File], root.path()).unwrap();
    let mut config = database("secret:file/url");
    config.transport = Some(Gated::everywhere(DatabaseTransport::LoopbackPlaintext).unwrap());
    PostgresStore::connect_runtime(&config, &secrets, None).unwrap();
}
