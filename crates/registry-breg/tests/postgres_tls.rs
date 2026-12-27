// SPDX-License-Identifier: Apache-2.0

#![cfg(feature = "postgres-tls-test")]

use std::{env, fs, os::unix::fs::PermissionsExt as _, str::FromStr, time::Duration};

use base64::Engine as _;
use registry_breg::postgres::{ConnectionConfig, DatabaseConnectionCause};
use registry_breg::runtime_config::load_runtime_config_without_package_root;
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use tokio::{net::TcpStream, time::timeout};
use tokio_postgres::{config::Host, Config};

fn required_env(name: &str) -> String {
    env::var(name)
        .ok()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| panic!("{name} must be set for the real PostgreSQL TLS test"))
}

fn read_required_der(path_env: &str) -> Vec<u8> {
    let path = required_env(path_env);
    fs::read(&path).unwrap_or_else(|error| panic!("failed to read {path_env} at {path}: {error}"))
}

fn tcp_connection_identity(url: &str) -> (String, u16, Option<String>, Option<String>) {
    let config = Config::from_str(url).expect("TLS test database URL must parse");
    let hosts = config.get_hosts();
    assert_eq!(hosts.len(), 1, "TLS test URL must name exactly one host");
    let host = match &hosts[0] {
        Host::Tcp(host) => host.clone(),
        #[cfg(unix)]
        Host::Unix(_) => panic!("TLS test URL must use a TCP host"),
    };
    let ports = config.get_ports();
    assert!(ports.len() <= 1, "TLS test URL must name at most one port");
    let port = ports.first().copied().unwrap_or(5432);
    (
        host,
        port,
        config.get_user().map(str::to_owned),
        config.get_dbname().map(str::to_owned),
    )
}

fn runtime_connection(input: &str, ca_der: &[u8]) -> ConnectionConfig {
    let directory = tempfile::tempdir().expect("private runtime fixture");
    let directory = directory.path().canonicalize().unwrap();
    let mut url = url::Url::parse(input).expect("TLS test database URL must parse");
    let user = url.username().to_owned();
    let retained: Vec<_> = url
        .query_pairs()
        .filter(|(key, _)| key != "sslmode")
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect();
    url.query_pairs_mut()
        .clear()
        .extend_pairs(retained)
        .append_pair("sslmode", "verify-full");
    let write = |name, contents: &str| {
        let path = directory.join(name);
        fs::write(&path, contents).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        path
    };
    write("runtime-database-url", url.as_str());
    let ca = base64::engine::general_purpose::STANDARD.encode(ca_der);
    write(
        "database-ca",
        &format!("-----BEGIN CERTIFICATE-----\n{ca}\n-----END CERTIFICATE-----\n"),
    );
    let runtime = include_str!("../../../products/breg/examples/minimal/runtime.example.yaml")
        .replace("/var/lib/breg/secrets", directory.to_str().unwrap())
        .replace("  runtime: breg_runtime", &format!("  runtime: {user}"))
        .replace(
            "database:\n",
            "database:\n  caBundleRef: secret:file/database-ca\n",
        );
    let path = write("runtime.yaml", &runtime);
    let config = load_runtime_config_without_package_root(
        &path,
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Default,
        },
    )
    .expect("load the BReg runtime configuration");
    config
        .runtime_database_connection_config()
        .expect("parse the verified TLS URL and configured CA")
}

#[tokio::test]
async fn custom_ca_requires_a_trusted_tls_server() {
    let database_url = required_env("BREG_TEST_TLS_DATABASE_URL");
    let hostname_mismatch_url = required_env("BREG_TEST_TLS_HOSTNAME_MISMATCH_DATABASE_URL");
    let trusted_ca = read_required_der("BREG_TEST_TLS_CA_DER_PATH");
    let wrong_ca = read_required_der("BREG_TEST_TLS_WRONG_CA_DER_PATH");
    assert_ne!(
        trusted_ca, wrong_ca,
        "the wrong-root fixture must differ from the trusted CA"
    );

    let trusted = runtime_connection(&database_url, &trusted_ca);
    assert!(format!("{trusted:?}").contains("RequireCustomCa"));
    assert!(!format!("{trusted:?}").contains(&database_url));

    let trusted_pool = trusted.build_pool().expect("TLS pool must build");
    trusted_pool
        .startup_connection_cause_for_test()
        .await
        .expect("the trusted TLS startup acquisition succeeds");
    trusted_pool
        .startup_probe()
        .await
        .expect("trusted custom CA must establish a PostgreSQL connection");
    let client = trusted_pool
        .get_for_test()
        .await
        .expect("trusted TLS connection must be reusable");
    let ssl: bool = client
        .query_one(
            "SELECT ssl FROM pg_stat_ssl WHERE pid = pg_backend_pid()",
            &[],
        )
        .await
        .expect("PostgreSQL must report the transport state")
        .get(0);
    assert!(ssl, "the accepted PostgreSQL connection must use TLS");
    drop(client);
    drop(trusted_pool);

    let (trusted_host, trusted_port, trusted_user, trusted_database) =
        tcp_connection_identity(&database_url);
    let (mismatch_host, mismatch_port, mismatch_user, mismatch_database) =
        tcp_connection_identity(&hostname_mismatch_url);
    assert_ne!(
        trusted_host, mismatch_host,
        "the hostname-mismatch URL must use a different host"
    );
    assert_eq!(
        (trusted_port, trusted_user, trusted_database),
        (mismatch_port, mismatch_user, mismatch_database),
        "the hostname-mismatch URL may differ only in its host"
    );
    let mismatch_tcp = timeout(
        Duration::from_secs(30),
        TcpStream::connect((mismatch_host.as_str(), mismatch_port)),
    )
    .await
    .expect("hostname-mismatch TCP reachability probe must not time out")
    .expect("hostname-mismatch URL must reach the PostgreSQL listener");
    drop(mismatch_tcp);

    let hostname_mismatch = runtime_connection(&hostname_mismatch_url, &trusted_ca);
    let hostname_mismatch_pool = hostname_mismatch
        .build_pool()
        .expect("hostname-mismatch pool must build");
    assert_eq!(
        hostname_mismatch_pool
            .startup_connection_cause_for_test()
            .await,
        Err(DatabaseConnectionCause::Tls),
        "a trusted chain with a hostname absent from the certificate SAN is a TLS refusal"
    );

    let untrusted = runtime_connection(&database_url, &wrong_ca);
    let untrusted_pool = untrusted.build_pool().expect("wrong-root pool must build");
    assert_eq!(
        untrusted_pool.startup_connection_cause_for_test().await,
        Err(DatabaseConnectionCause::Tls),
        "a valid but untrusted CA is classified as a TLS refusal"
    );
}
