// SPDX-License-Identifier: Apache-2.0

//! Process-isolated proof that the optional broker host cannot inherit a
//! non-FIPS provider from an earlier TLS client and silently use it instead of
//! its FIPS provider, and that the FIPS provider offers X25519MLKEM768 first.
#![cfg(feature = "job-rabbitmq")]

use std::process::Command;

use registry_adapter_job::tls_provider::initialize;

const PROBE: &str = "ADAPTER_TLS_PROVIDER_PROBE";

#[test]
fn broker_provider_policy_is_independent_of_client_construction_order() {
    for mode in ["fresh", "aws-first", "non-fips-first"] {
        let output = Command::new(std::env::current_exe().expect("current test executable"))
            .args(["--exact", "provider_process_probe", "--nocapture"])
            .env(PROBE, mode)
            .output()
            .expect("run the isolated provider probe");
        assert!(
            output.status.success(),
            "provider probe {mode} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
#[expect(
    clippy::disallowed_methods,
    reason = "the probe installs the provider an earlier client would"
)]
fn provider_process_probe() {
    let Ok(mode) = std::env::var(PROBE) else {
        return;
    };
    match mode.as_str() {
        "fresh" => {
            assert!(rustls::crypto::CryptoProvider::get_default().is_none());
            initialize().expect("the broker installs its FIPS provider first");
            initialize().expect("matching initialization is idempotent");
        }
        "aws-first" => {
            rustls::crypto::aws_lc_rs::default_provider()
                .install_default()
                .expect("the first client selects AWS-LC");
            initialize().expect("an existing matching provider is accepted");
        }
        "non-fips-first" => {
            // X25519 alone is not a FIPS-approved key exchange.
            rustls::crypto::CryptoProvider {
                kx_groups: vec![rustls::crypto::aws_lc_rs::kx_group::X25519],
                ..rustls::crypto::aws_lc_rs::default_provider()
            }
            .install_default()
            .expect("the first client selects a non-FIPS provider");
            let error = initialize().expect_err("a conflicting provider refuses before broker I/O");
            assert_eq!(
                error.to_string(),
                "the Adapter job requires its FIPS TLS provider before constructing clients"
            );
            assert!(!rustls::crypto::CryptoProvider::get_default()
                .expect("the original provider remains installed")
                .fips());
            return;
        }
        _ => panic!("the probe mode is fixed by this test"),
    }
    let installed =
        rustls::crypto::CryptoProvider::get_default().expect("the provider is installed");
    assert!(installed.fips());
    // FIPS mode drops X25519 on its own; the hybrid group leads and the
    // approved NIST curves follow for a peer without it.
    let groups: Vec<_> = installed
        .kx_groups
        .iter()
        .map(|group| group.name())
        .collect();
    assert_eq!(
        groups,
        [
            rustls::NamedGroup::X25519MLKEM768,
            rustls::NamedGroup::secp256r1,
            rustls::NamedGroup::secp384r1,
        ]
    );
    let config = rustls::ClientConfig::builder()
        .with_root_certificates(rustls::RootCertStore::empty())
        .with_no_client_auth();
    assert!(
        config.fips(),
        "the TLS profile retains protocol-level FIPS requirements"
    );
    assert_eq!(
        negotiated_group(installed.clone()),
        rustls::NamedGroup::X25519MLKEM768,
        "two FIPS peers negotiate the hybrid group"
    );
}

/// Complete one in-memory handshake between a client and a server that both
/// use `provider`, and return the group the client negotiated.
fn negotiated_group(
    provider: std::sync::Arc<rustls::crypto::CryptoProvider>,
) -> rustls::NamedGroup {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
    let key = rcgen::KeyPair::generate().expect("key pair");
    let certificate = rcgen::CertificateParams::new(vec!["localhost".to_owned()])
        .expect("params")
        .self_signed(&key)
        .expect("certificate");
    let mut roots = rustls::RootCertStore::empty();
    roots.add(certificate.der().clone()).expect("root");
    let server = rustls::ServerConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_no_client_auth()
        .with_single_cert(
            vec![certificate.der().clone()],
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
        )
        .expect("server certificate");
    let client = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .expect("versions")
        .with_root_certificates(roots)
        .with_no_client_auth();
    let mut client = rustls::ClientConnection::new(
        std::sync::Arc::new(client),
        ServerName::try_from("localhost").expect("name"),
    )
    .expect("client");
    let mut server = rustls::ServerConnection::new(std::sync::Arc::new(server)).expect("server");
    while client.is_handshaking() || server.is_handshaking() {
        let mut buffer = Vec::new();
        client.write_tls(&mut buffer).expect("client writes");
        server
            .read_tls(&mut buffer.as_slice())
            .expect("server reads");
        server.process_new_packets().expect("server processes");
        let mut buffer = Vec::new();
        server.write_tls(&mut buffer).expect("server writes");
        client
            .read_tls(&mut buffer.as_slice())
            .expect("client reads");
        client.process_new_packets().expect("client processes");
    }
    client
        .negotiated_key_exchange_group()
        .expect("a negotiated group")
        .name()
}
