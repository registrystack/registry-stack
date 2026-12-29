// SPDX-License-Identifier: Apache-2.0

use crate::PeerPolicy;
use std::{fmt, time::Duration};

use registry_platform_httputil::client::{
    ServiceBaseUrl, DEFAULT_CONNECT_TIMEOUT, DEFAULT_MUTATION_RETRIES, DEFAULT_REQUEST_TIMEOUT,
    MAXIMUM_MUTATION_RETRIES, MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES,
};
use url::Url;

use crate::NotificationsClientError;

const DEFAULT_MAXIMUM_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const MAXIMUM_RESPONSE_BYTES: u64 = 16 * 1024 * 1024;

/// Where the Notifications service lives and the bounds every exchange with it
/// is held to. Nothing here is checked until `NotificationsClient::new`, which
/// refuses an unusable configuration before any client exists.
#[derive(Clone)]
pub struct NotificationsClientConfig {
    pub(crate) peer_policy: PeerPolicy,
    pub(crate) base_url: Url,
    pub(crate) attempt_timeout: Duration,
    pub(crate) connect_timeout: Duration,
    pub(crate) maximum_response_bytes: u64,
    pub(crate) user_agent: Option<String>,
    pub(crate) trusted_root_certificates: Option<Vec<u8>>,
    pub(crate) maximum_mutation_retries: u8,
}

impl NotificationsClientConfig {
    pub fn new_without_peer_policy(base_url: Url) -> Self {
        Self::new(base_url, PeerPolicy::RefuseDevelopmentPeer)
    }

    #[must_use]
    pub fn new(base_url: Url, peer_policy: PeerPolicy) -> Self {
        Self {
            peer_policy,
            base_url,
            attempt_timeout: DEFAULT_REQUEST_TIMEOUT,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            maximum_response_bytes: DEFAULT_MAXIMUM_RESPONSE_BYTES,
            user_agent: None,
            trusted_root_certificates: None,
            maximum_mutation_retries: DEFAULT_MUTATION_RETRIES,
        }
    }

    #[must_use]
    pub fn with_attempt_timeout(mut self, value: Duration) -> Self {
        self.attempt_timeout = value;
        self
    }

    #[must_use]
    pub fn with_connect_timeout(mut self, value: Duration) -> Self {
        self.connect_timeout = value;
        self
    }

    #[must_use]
    pub fn with_maximum_response_bytes(mut self, value: u64) -> Self {
        self.maximum_response_bytes = value;
        self
    }

    #[must_use]
    pub fn with_user_agent(mut self, value: impl Into<String>) -> Self {
        self.user_agent = Some(value.into());
        self
    }

    #[must_use]
    pub fn with_trusted_root_certificates(mut self, value: Vec<u8>) -> Self {
        self.trusted_root_certificates = Some(value);
        self
    }

    /// How many times a submission whose outcome is unknown is resent,
    /// identically and under the same idempotency key, before its error is
    /// returned. Defaults to 2, accepts at most 2, and 0 disables the
    /// resend.
    #[must_use]
    pub fn with_maximum_mutation_retries(mut self, value: u8) -> Self {
        self.maximum_mutation_retries = value;
        self
    }

    pub(crate) fn validate(&self) -> Result<ServiceBaseUrl, NotificationsClientError> {
        let base_url = ServiceBaseUrl::new(self.base_url.clone()).map_err(|_| {
            NotificationsClientError::configuration("the service base URL is not usable")
        })?;
        if self.attempt_timeout.is_zero() || self.connect_timeout.is_zero() {
            return Err(NotificationsClientError::configuration(
                "client timeouts must be greater than zero",
            ));
        }
        if self.maximum_response_bytes == 0 || self.maximum_response_bytes > MAXIMUM_RESPONSE_BYTES
        {
            return Err(NotificationsClientError::configuration(
                "the response body bound is outside the accepted range",
            ));
        }
        if self
            .trusted_root_certificates
            .as_ref()
            .is_some_and(|value| value.len() > MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES)
        {
            return Err(NotificationsClientError::configuration(
                "the trusted root certificate bundle exceeds the accepted bound",
            ));
        }
        if self.maximum_mutation_retries > MAXIMUM_MUTATION_RETRIES {
            return Err(NotificationsClientError::configuration(
                "the mutation retry count exceeds the accepted bound",
            ));
        }
        Ok(base_url)
    }
}

impl fmt::Debug for NotificationsClientConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("NotificationsClientConfig")
            .field("base_url", &"<validated service URL>")
            .field("attempt_timeout", &self.attempt_timeout)
            .field("connect_timeout", &self.connect_timeout)
            .field("maximum_response_bytes", &self.maximum_response_bytes)
            .field("user_agent_present", &self.user_agent.is_some())
            .field(
                "trusted_root_certificates_present",
                &self.trusted_root_certificates.is_some(),
            )
            .field("maximum_mutation_retries", &self.maximum_mutation_retries)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_withholds_url_and_certificate_material() {
        let config = NotificationsClientConfig::new_without_peer_policy(
            Url::parse("https://secret.example.invalid/private").expect("fixture URL"),
        )
        .with_user_agent("secret-agent")
        .with_trusted_root_certificates(b"secret-certificate".to_vec());
        let debug = format!("{config:?}");
        assert!(!debug.contains("secret.example"));
        assert!(!debug.contains("private"));
        assert!(!debug.contains("secret-agent"));
        assert!(!debug.contains("secret-certificate"));
    }

    #[test]
    fn configuration_bounds_are_enforced_before_any_client_exists() {
        let url = Url::parse("https://notifications.example.invalid/").expect("fixture URL");
        assert_eq!(
            NotificationsClientConfig::new_without_peer_policy(url.clone()).maximum_response_bytes,
            DEFAULT_MAXIMUM_RESPONSE_BYTES
        );
        let refused = [
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_attempt_timeout(Duration::ZERO),
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_connect_timeout(Duration::ZERO),
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_maximum_response_bytes(0),
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_maximum_response_bytes(MAXIMUM_RESPONSE_BYTES + 1),
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_trusted_root_certificates(vec![
                    0;
                    MAXIMUM_TRUSTED_ROOT_CERTIFICATE_BUNDLE_BYTES
                        + 1
                ]),
            NotificationsClientConfig::new_without_peer_policy(
                Url::parse("https://user:pass@notifications.example.invalid/")
                    .expect("fixture URL"),
            ),
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_maximum_mutation_retries(MAXIMUM_MUTATION_RETRIES + 1),
        ];
        for config in refused {
            assert!(
                matches!(
                    config.validate(),
                    Err(NotificationsClientError::Configuration { .. })
                ),
                "{config:?}"
            );
        }
        for retries in 0..=MAXIMUM_MUTATION_RETRIES {
            assert!(
                NotificationsClientConfig::new_without_peer_policy(url.clone())
                    .with_maximum_mutation_retries(retries)
                    .validate()
                    .is_ok()
            );
        }
        assert!(
            NotificationsClientConfig::new_without_peer_policy(url.clone())
                .with_maximum_response_bytes(MAXIMUM_RESPONSE_BYTES)
                .validate()
                .is_ok()
        );
        assert!(NotificationsClientConfig::new_without_peer_policy(url)
            .validate()
            .is_ok());
    }
}
