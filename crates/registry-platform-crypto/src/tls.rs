// SPDX-License-Identifier: Apache-2.0

//! The one TLS provider for every connection a Registry Stack process makes
//! or accepts. The exception is `registry-manifest`, which ships as one bare
//! file and installs rustls's own AWS-LC provider, without the FIPS module.
//!
//! The provider is rustls on AWS-LC. It offers the hybrid key exchange group
//! X25519MLKEM768 first, so a peer that supports it negotiates it, and keeps
//! the classical groups after it, so a peer without it still completes a
//! classical handshake. When rustls is built with its `fips` feature, the
//! classical groups are the FIPS-approved ones (X25519 is not).
//!
//! Install it with [`install_default_provider`] before building any TLS
//! client or server that uses the process default, such as a reqwest client,
//! a PostgreSQL connector, or `rustls::ClientConfig::builder()`. Code that
//! builds a configuration with `builder_with_provider` passes [`provider`].

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::NamedGroup;

/// The key exchange group offered first.
pub const PREFERRED_KEY_EXCHANGE_GROUP: NamedGroup = NamedGroup::X25519MLKEM768;

/// The provider every Registry Stack TLS configuration uses: the AWS-LC
/// provider with [`PREFERRED_KEY_EXCHANGE_GROUP`] first and its other default
/// groups after it in their default order.
#[must_use]
pub fn provider() -> Arc<CryptoProvider> {
    Arc::new(build())
}

fn build() -> CryptoProvider {
    let mut provider = rustls::crypto::aws_lc_rs::default_provider();
    provider
        .kx_groups
        .retain(|group| group.name() != PREFERRED_KEY_EXCHANGE_GROUP);
    provider
        .kx_groups
        .insert(0, rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768);
    provider
}

/// Another TLS provider is installed in this process. Carries no values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("a different TLS provider is already installed in this process")]
pub struct TlsProviderConflict;

/// Install [`provider`] as the process default. Calling it again, or after
/// rustls installed the identical provider from its crate features, succeeds.
///
/// # Errors
///
/// [`TlsProviderConflict`] when a different provider is already installed:
/// the process would otherwise negotiate with key exchange groups or cipher
/// suites this crate did not choose.
#[expect(
    clippy::disallowed_methods,
    reason = "the one place that installs the provider"
)]
pub fn install_default_provider() -> Result<(), TlsProviderConflict> {
    let expected = build();
    if let Some(installed) = CryptoProvider::get_default() {
        return same(installed, &expected)
            .then_some(())
            .ok_or(TlsProviderConflict);
    }
    if expected.clone().install_default().is_ok() {
        return Ok(());
    }
    // A concurrent caller won the installation race. Its provider must be
    // the same one.
    CryptoProvider::get_default()
        .is_some_and(|installed| same(installed, &expected))
        .then_some(())
        .ok_or(TlsProviderConflict)
}

/// Two providers are the same when they offer the same key exchange groups
/// and cipher suites in the same order and agree on FIPS status.
fn same(left: &CryptoProvider, right: &CryptoProvider) -> bool {
    left.kx_groups
        .iter()
        .map(|group| group.name())
        .eq(right.kx_groups.iter().map(|group| group.name()))
        && left
            .cipher_suites
            .iter()
            .map(|suite| suite.suite())
            .eq(right.cipher_suites.iter().map(|suite| suite.suite()))
        && left.fips() == right.fips()
}
