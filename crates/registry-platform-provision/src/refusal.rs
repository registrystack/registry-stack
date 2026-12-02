// SPDX-License-Identifier: Apache-2.0
//! The one diagnostic every `provision` tool reports when it cannot read a
//! database member's secret or public document, or the CA bundle holds no
//! usable trust root.
//!
//! The code names the [`SecretError`] or [`PemRootsError`] kind under
//! `platform.provision.`, the path is the member's pointer, the message is
//! the value-free reason and the suggested action is the error's fix, stated
//! once.

use registry_platform_config::{
    describe_secret_reason, DatabaseMember, SecretError, SecretResolver,
};
use registry_platform_postgres::{pem_roots, PemRootsError};
use registry_platform_yaml::Diagnostic;

/// The `platform.provision.*` code for a secret or public-document refusal.
#[must_use]
pub fn secret_refusal_code(error: &SecretError) -> &'static str {
    match error {
        SecretError::InvalidReference => "platform.provision.secret-reference-invalid",
        SecretError::ProviderDisabled => "platform.provision.secret-provider-disabled",
        SecretError::InvalidProviderConfiguration => "platform.provision.secret-providers-invalid",
        SecretError::Unavailable => "platform.provision.secret-unavailable",
        SecretError::UnsafeFile(_) => "platform.provision.secret-file-unsafe",
        SecretError::UnsafePublicDocument(_) => "platform.provision.public-document-unsafe",
        SecretError::PrivateKeyInPublicDocument => "platform.provision.public-document-private-key",
        SecretError::Read => "platform.provision.secret-unreadable",
        SecretError::InvalidValue => "platform.provision.secret-value-invalid",
    }
}

/// A refusal of `block.member`, such as `database.caBundleRef`, at
/// `/block/member`.
#[must_use]
pub fn secret_refusal(block: &str, member: DatabaseMember, error: &SecretError) -> Diagnostic {
    Diagnostic::error(
        secret_refusal_code(error),
        format!("/{block}/{member}"),
        describe_secret_reason(&format!("{block}.{member}"), error),
        error.suggested_action(),
    )
}

/// A refusal of a database URL secret, such as `database.runtimeUrlRef`,
/// whose value is not UTF-8 text. It shares the code of a refused value and
/// names the encoding, which the runtime's value rule does not require of a
/// binary secret.
#[must_use]
pub fn url_not_text_refusal(block: &str, member: DatabaseMember) -> Diagnostic {
    Diagnostic::error(
        secret_refusal_code(&SecretError::InvalidValue),
        format!("/{block}/{member}"),
        format!("{block}.{member}: the PostgreSQL URL secret is not UTF-8 text"),
        "Store the PostgreSQL URL in the secret as UTF-8 text.",
    )
}

/// The `platform.provision.*` code for a CA bundle with no usable root.
#[must_use]
pub fn ca_bundle_refusal_code(error: PemRootsError) -> &'static str {
    match error {
        PemRootsError::TooLarge => "platform.provision.ca-bundle-too-large",
        PemRootsError::InvalidPem => "platform.provision.ca-bundle-invalid-pem",
        PemRootsError::UnusableCertificate => "platform.provision.ca-bundle-unusable-certificate",
        PemRootsError::NoCertificate => "platform.provision.ca-bundle-no-certificate",
    }
}

/// A refusal of `block.caBundleRef` whose certificates cannot be trusted.
#[must_use]
pub fn ca_bundle_refusal(block: &str, error: PemRootsError) -> Diagnostic {
    let member = DatabaseMember::CaBundle;
    Diagnostic::error(
        ca_bundle_refusal_code(error),
        format!("/{block}/{member}"),
        format!("{block}.{member}: {}", error.message()),
        error.suggested_action(),
    )
}

/// Read `block.caBundleRef` and its trust roots as the runtime reads them, so
/// `--print-sql` refuses what apply and the runtime would.
pub fn read_ca_bundle(
    secrets: &SecretResolver,
    block: &str,
    reference: &str,
) -> Result<Vec<u8>, Box<Diagnostic>> {
    let member = DatabaseMember::CaBundle;
    let bundle = member
        .read(secrets, reference)
        .map_err(|error| Box::new(secret_refusal(block, member, &error)))?;
    pem_roots(bundle.expose_secret()).map_err(|error| Box::new(ca_bundle_refusal(block, error)))?;
    Ok(bundle.expose_secret().to_vec())
}

#[cfg(test)]
mod tests {
    use registry_platform_config::SecretFileCheck;

    use super::*;

    const KINDS: [SecretError; 9] = [
        SecretError::InvalidReference,
        SecretError::ProviderDisabled,
        SecretError::InvalidProviderConfiguration,
        SecretError::Unavailable,
        SecretError::UnsafeFile(SecretFileCheck::WorldReadable),
        SecretError::UnsafePublicDocument(SecretFileCheck::WorldWritable),
        SecretError::PrivateKeyInPublicDocument,
        SecretError::Read,
        SecretError::InvalidValue,
    ];

    #[test]
    fn each_kind_has_its_own_provision_code() {
        let codes: Vec<_> = KINDS.iter().map(secret_refusal_code).collect();
        assert_eq!(
            codes,
            [
                "platform.provision.secret-reference-invalid",
                "platform.provision.secret-provider-disabled",
                "platform.provision.secret-providers-invalid",
                "platform.provision.secret-unavailable",
                "platform.provision.secret-file-unsafe",
                "platform.provision.public-document-unsafe",
                "platform.provision.public-document-private-key",
                "platform.provision.secret-unreadable",
                "platform.provision.secret-value-invalid",
            ]
        );
        // A secret refusal is not a shared reader problem (CFG-DIAG-3).
        assert!(codes.iter().all(|code| !code.starts_with("config.")));
    }

    #[test]
    fn a_refusal_names_the_member_and_states_its_fix_once() {
        for error in KINDS {
            let diagnostic = secret_refusal("store", DatabaseMember::CaBundle, &error);
            assert_eq!(diagnostic.code, secret_refusal_code(&error));
            assert_eq!(diagnostic.path, "/store/caBundleRef");
            assert!(diagnostic.message.contains("store.caBundleRef"));
            assert_eq!(diagnostic.suggested_action, error.suggested_action());
            assert!(!diagnostic.message.contains(error.suggested_action()));
        }
    }

    #[test]
    fn a_ca_bundle_without_a_usable_root_is_refused_at_its_member() {
        for (error, code) in [
            (
                PemRootsError::TooLarge,
                "platform.provision.ca-bundle-too-large",
            ),
            (
                PemRootsError::InvalidPem,
                "platform.provision.ca-bundle-invalid-pem",
            ),
            (
                PemRootsError::UnusableCertificate,
                "platform.provision.ca-bundle-unusable-certificate",
            ),
            (
                PemRootsError::NoCertificate,
                "platform.provision.ca-bundle-no-certificate",
            ),
        ] {
            assert_eq!(ca_bundle_refusal_code(error), code);
            let diagnostic = ca_bundle_refusal("database", error);
            assert_eq!(diagnostic.code, code);
            assert_eq!(diagnostic.path, "/database/caBundleRef");
            assert!(diagnostic.message.contains("database.caBundleRef"));
            assert!(diagnostic.message.contains(error.message()));
            assert_eq!(diagnostic.suggested_action, error.suggested_action());
        }
    }

    #[cfg(unix)]
    #[test]
    fn reading_a_ca_bundle_refuses_a_missing_document_and_one_without_a_root() {
        use std::os::unix::fs::PermissionsExt as _;

        let root = tempfile::tempdir().unwrap();
        let canonical = std::fs::canonicalize(root.path()).unwrap();
        let path = canonical.join("ca");
        std::fs::write(&path, "no certificate here\n").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let secrets = registry_platform_config::SecretProvidersConfig {
            file: Some(registry_platform_config::FileSecretProviderConfig::new(
                canonical,
            )),
            environment: None,
        }
        .resolver(None)
        .unwrap();

        let refused = read_ca_bundle(&secrets, "store", "secret:file/ca").unwrap_err();
        assert_eq!(refused.code, "platform.provision.ca-bundle-no-certificate");
        assert_eq!(refused.path, "/store/caBundleRef");
        let missing = read_ca_bundle(&secrets, "store", "secret:file/absent").unwrap_err();
        assert_eq!(missing.code, "platform.provision.secret-unavailable");
        assert_eq!(missing.path, "/store/caBundleRef");
    }

    #[test]
    fn a_url_that_is_not_text_is_a_refused_value_that_names_utf8() {
        let diagnostic = url_not_text_refusal("store", DatabaseMember::MigrationUrl);
        assert_eq!(diagnostic.code, "platform.provision.secret-value-invalid");
        assert_eq!(diagnostic.path, "/store/migrationUrlRef");
        assert!(diagnostic.message.contains("store.migrationUrlRef"));
        assert!(
            diagnostic.message.contains("UTF-8"),
            "{}",
            diagnostic.message
        );
        assert!(
            diagnostic.suggested_action.contains("UTF-8"),
            "{}",
            diagnostic.suggested_action
        );
        assert!(!diagnostic.message.contains(&diagnostic.suggested_action));
    }
}
