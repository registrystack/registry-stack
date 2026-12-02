// SPDX-License-Identifier: Apache-2.0
//! The one diagnostic every `provision` tool reports when it cannot read a
//! database member's secret or public document.
//!
//! The code names the [`SecretError`] kind under `platform.provision.`, the
//! path is the member's pointer, the message is the value-free reason and the
//! suggested action is the error's fix, stated once.

use registry_platform_config::{describe_secret_reason, DatabaseMember, SecretError};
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
        SecretError::PublicDocumentNotText => "platform.provision.public-document-not-text",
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

#[cfg(test)]
mod tests {
    use registry_platform_config::SecretFileCheck;

    use super::*;

    const KINDS: [SecretError; 10] = [
        SecretError::InvalidReference,
        SecretError::ProviderDisabled,
        SecretError::InvalidProviderConfiguration,
        SecretError::Unavailable,
        SecretError::UnsafeFile(SecretFileCheck::WorldReadable),
        SecretError::UnsafePublicDocument(SecretFileCheck::WorldWritable),
        SecretError::PrivateKeyInPublicDocument,
        SecretError::PublicDocumentNotText,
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
                "platform.provision.public-document-not-text",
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
}
