// SPDX-License-Identifier: Apache-2.0

//! Building the first outbound client installs the Registry Stack TLS
//! provider, so a product client or language binding needs no setup call.
//! This file runs in its own process.

use registry_platform_httputil::OutboundClientBuilder;

#[test]
fn the_first_outbound_client_installs_the_hybrid_first_provider() {
    assert!(rustls::crypto::CryptoProvider::get_default().is_none());
    OutboundClientBuilder::new()
        .try_build()
        .expect("the first client builds");
    let installed =
        rustls::crypto::CryptoProvider::get_default().expect("building a client installs one");
    assert_eq!(
        installed.kx_groups.first().map(|group| group.name()),
        Some(registry_platform_crypto::tls::PREFERRED_KEY_EXCHANGE_GROUP)
    );
}
