// SPDX-License-Identifier: Apache-2.0
//! Only the installed directory may resolve a contact reference. A matching
//! telephone number confers no entitlement to a different application.

use crate::documents::DocumentContacts;
use registry_flow::{Error, Result};
use registry_messaging_client::Recipient;
use registry_platform_config::{SecretReference, SecretResolver};
use registry_platform_yaml::Digest;
use registry_platform_yaml::{ExternalId, Url};
use serde::Deserialize;
use std::sync::Arc;

pub(super) struct Directory {
    resolver: Arc<SecretResolver>,
    reference: SecretReference,
    expected: Digest,
}

impl Directory {
    pub(super) fn new(
        resolver: Arc<SecretResolver>,
        reference: SecretReference,
        expected: Digest,
    ) -> Result<Self> {
        let source = Self {
            resolver,
            reference,
            expected,
        };
        let bytes = source
            .resolver
            .resolve_binary_reference(&source.reference)
            .map_err(|_| Error::Unavailable)?;
        entries(bytes.expose_secret(), source.expected.as_str())?;
        Ok(source)
    }
}

#[async_trait::async_trait]
impl DocumentContacts for Directory {
    async fn resolve(
        &self,
        issuer: &str,
        subject: &str,
        application: &str,
        recipient: &str,
        contact: &str,
    ) -> Result<Recipient> {
        let bytes = self
            .resolver
            .resolve_binary_reference(&self.reference)
            .map_err(|_| Error::Unavailable)?;
        select(
            bytes.expose_secret(),
            self.expected.as_str(),
            [issuer, subject, application, recipient, contact],
        )
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    issuer: Url,
    subject: ExternalId,
    application: ExternalId,
    recipient: ExternalId,
    contact: ExternalId,
    phone: String,
}

fn entries(bytes: &[u8], digest: &str) -> Result<Vec<Entry>> {
    if registry_platform_config::sha256_uri(bytes) != digest {
        return Err(Error::Denied);
    }
    let entries: Vec<Entry> = serde_json::from_slice(bytes).map_err(|_| Error::Invalid)?;
    if entries.is_empty() {
        return Err(Error::Denied);
    }
    Ok(entries)
}

fn select(bytes: &[u8], digest: &str, identity: [&str; 5]) -> Result<Recipient> {
    let mut matches = entries(bytes, digest)?.into_iter().filter(|row| {
        [
            row.issuer.as_str(),
            row.subject.as_str(),
            row.application.as_str(),
            row.recipient.as_str(),
            row.contact.as_str(),
        ] == identity
    });
    let address = Recipient::Phone(matches.next().ok_or(Error::Denied)?.phone);
    if matches.next().is_some() || !address.is_well_formed() {
        return Err(Error::Denied);
    }
    Ok(address)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contact_authority_binds_the_caller_application_reader_and_handle() {
        let first = serde_json::json!({"issuer":"https://issuer.example", "subject":"counter",
            "application":"application-1", "recipient":"reader-1", "contact":"contact:1",
            "phone":"+15555550101"});
        let mut second = first.clone();
        second["recipient"] = serde_json::json!("reader-2");
        second["contact"] = serde_json::json!("contact:2");
        second["application"] = serde_json::json!("application-2");
        let bytes = serde_json::to_vec(&[&first, &second]).unwrap();
        let digest = registry_platform_config::sha256_uri(&bytes);
        let expected = [
            "https://issuer.example",
            "counter",
            "application-1",
            "reader-1",
            "contact:1",
        ];
        assert!(select(&bytes, &digest, expected).is_ok());
        for i in 0..expected.len() {
            let mut wrong = expected;
            wrong[i] = "another";
            assert!(select(&bytes, &digest, wrong).is_err());
        }
        let mut swapped = expected;
        swapped[3] = "reader-2";
        swapped[4] = "contact:2";
        assert!(select(&bytes, &digest, swapped).is_err());
        let duplicate = serde_json::to_vec(&[&first, &first]).unwrap();
        assert!(select(
            &duplicate,
            &registry_platform_config::sha256_uri(&duplicate),
            expected
        )
        .is_err());
        assert!(select(
            &bytes,
            &registry_platform_config::sha256_uri(b"different"),
            expected
        )
        .is_err());
    }
}
