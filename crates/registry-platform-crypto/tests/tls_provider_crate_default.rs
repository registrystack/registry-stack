// SPDX-License-Identifier: Apache-2.0

//! A library that builds a rustls configuration before the seam runs makes
//! rustls install its provider from crate features. The workspace features
//! make that provider the seam's own, so installing the seam afterwards is
//! accepted. This file runs in its own process.
//! Assumes rustls has no `ring` feature (`registry-rstack` in the same build turns it on).

use registry_platform_crypto::tls;
use rustls::crypto::CryptoProvider;

#[test]
fn the_provider_rustls_installs_from_crate_features_is_the_seam_provider() {
    assert!(CryptoProvider::get_default().is_none());
    let _ = rustls::ClientConfig::builder();
    let installed = CryptoProvider::get_default().expect("rustls installed its provider");
    assert_eq!(
        installed.kx_groups.first().map(|group| group.name()),
        Some(tls::PREFERRED_KEY_EXCHANGE_GROUP)
    );
    tls::install_default_provider().expect("the crate-feature provider is the seam provider");
}
