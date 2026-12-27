// SPDX-License-Identifier: Apache-2.0

//! A process that already installed a different TLS provider is refused
//! instead of silently keeping it. This file runs in its own process so the
//! installation it makes reaches no other test.

use registry_platform_crypto::tls;
use rustls::crypto::{aws_lc_rs, CryptoProvider};

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the test installs a provider the crate must refuse"
)]
fn a_different_installed_provider_is_refused() {
    CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    }
    .install_default()
    .expect("the test installs first");
    let refused = tls::install_default_provider().expect_err("a different provider is refused");
    assert_eq!(
        refused.to_string(),
        "a different TLS provider is already installed in this process"
    );
    assert_eq!(format!("{refused:?}"), "TlsProviderConflict");
}
