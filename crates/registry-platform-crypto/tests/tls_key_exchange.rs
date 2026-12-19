// SPDX-License-Identifier: Apache-2.0

//! The one TLS provider offers the hybrid X25519MLKEM768 group first and still
//! reaches a peer that knows only a classical group.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;

use registry_platform_crypto::tls;
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConfig};
use rustls::{ServerConnection, StreamOwned};

struct Identity {
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn identity() -> Identity {
    let key = rcgen::KeyPair::generate().expect("key pair");
    let params = rcgen::CertificateParams::new(vec!["localhost".to_owned()]).expect("params");
    let certificate = params.self_signed(&key).expect("self-signed certificate");
    Identity {
        certificate: certificate.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

fn server_config(provider: Arc<CryptoProvider>, identity: &Identity) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![identity.certificate.clone()],
                PrivateKeyDer::Pkcs8(identity.key.clone_key()),
            )
            .expect("server certificate"),
    )
}

fn client_config(identity: &Identity) -> Arc<ClientConfig> {
    let mut roots = RootCertStore::empty();
    roots.add(identity.certificate.clone()).expect("root");
    Arc::new(
        ClientConfig::builder_with_provider(tls::provider())
            .with_safe_default_protocol_versions()
            .expect("protocol versions")
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// Complete one handshake over a local socket and return the group each side
/// negotiated.
fn handshake(server: Arc<ServerConfig>, client: Arc<ClientConfig>) -> (NamedGroup, NamedGroup) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let address = listener.local_addr().expect("address");
    let accept = thread::spawn(move || {
        let (socket, _) = listener.accept().expect("accept");
        let connection = ServerConnection::new(server).expect("server connection");
        let mut stream = StreamOwned::new(connection, socket);
        let mut byte = [0_u8; 1];
        stream.read_exact(&mut byte).expect("read");
        stream.write_all(&byte).expect("write");
        stream.flush().expect("flush");
        stream
            .conn
            .negotiated_key_exchange_group()
            .expect("server negotiated a group")
            .name()
    });
    let socket = TcpStream::connect(address).expect("connect");
    let name = ServerName::try_from("localhost").expect("server name");
    let connection = ClientConnection::new(client, name).expect("client connection");
    let mut stream = StreamOwned::new(connection, socket);
    stream.write_all(b"x").expect("write");
    let mut byte = [0_u8; 1];
    stream.read_exact(&mut byte).expect("read");
    let client_group = stream
        .conn
        .negotiated_key_exchange_group()
        .expect("client negotiated a group")
        .name();
    (client_group, accept.join().expect("server thread"))
}

#[test]
fn the_provider_offers_the_hybrid_group_first() {
    let provider = tls::provider();
    let first = provider.kx_groups.first().expect("a key exchange group");
    assert_eq!(first.name(), NamedGroup::X25519MLKEM768);
    assert!(
        provider
            .kx_groups
            .iter()
            .skip(1)
            .all(|group| group.name() != NamedGroup::X25519MLKEM768),
        "the hybrid group is offered once"
    );
    assert!(
        provider.kx_groups.len() > 1,
        "a classical group stays available for a peer without the hybrid group"
    );
}

#[test]
fn two_seam_peers_negotiate_the_hybrid_group() {
    let identity = identity();
    let (client, server) = handshake(
        server_config(tls::provider(), &identity),
        client_config(&identity),
    );
    assert_eq!(client, NamedGroup::X25519MLKEM768);
    assert_eq!(server, NamedGroup::X25519MLKEM768);
}

// Assumes rustls `fips` is off (`registry-adapter-job/job-rabbitmq` in the same build turns it on).
#[test]
fn a_classical_only_server_still_completes_the_handshake() {
    let identity = identity();
    let classical = Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519],
        ..aws_lc_rs::default_provider()
    });
    let (client, server) = handshake(
        server_config(classical, &identity),
        client_config(&identity),
    );
    assert_eq!(client, NamedGroup::X25519);
    assert_eq!(server, NamedGroup::X25519);
}

#[test]
fn installing_twice_keeps_the_same_provider() {
    tls::install_default_provider().expect("first install");
    tls::install_default_provider().expect("second install accepts the identical provider");
    let installed = CryptoProvider::get_default().expect("an installed provider");
    assert_eq!(
        installed.kx_groups.first().map(|group| group.name()),
        Some(NamedGroup::X25519MLKEM768)
    );
}
