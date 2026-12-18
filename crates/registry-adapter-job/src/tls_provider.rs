// SPDX-License-Identifier: Apache-2.0

//! One process TLS provider for the optional RabbitMQ host and its companion
//! clients. Client construction order must not select a different provider.

/// The process selected an incompatible TLS provider, or the selected provider
/// cannot supply the required FIPS cryptography. This error carries no values.
#[derive(Clone, Copy, Debug, Eq, PartialEq, thiserror::Error)]
#[error("the Adapter job requires its FIPS TLS provider before constructing clients")]
pub struct TlsProviderRefused;

/// Install the Registry Stack TLS provider
/// ([`registry_platform_crypto::tls::install_default_provider`]) before
/// constructing any TLS client, and require it to be in FIPS mode. Repeated
/// initialization is safe; an already installed different or non-FIPS
/// provider refuses instead of silently changing the broker's cryptographic
/// backend.
///
/// # Errors
///
/// The provider is not in FIPS mode, or another client installed an
/// incompatible process provider first.
pub fn initialize() -> Result<(), TlsProviderRefused> {
    if !registry_platform_crypto::tls::provider().fips() {
        return Err(TlsProviderRefused);
    }
    registry_platform_crypto::tls::install_default_provider().map_err(|_| TlsProviderRefused)?;
    // The installed provider must satisfy the same policy before any I/O
    // starts, whichever caller installed it.
    if rustls::crypto::CryptoProvider::get_default().is_some_and(|provider| provider.fips()) {
        Ok(())
    } else {
        Err(TlsProviderRefused)
    }
}
