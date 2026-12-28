// SPDX-License-Identifier: Apache-2.0
//! Both hosts of `adapter serve`, the record service and the payment service,
//! refuse a runtime file whose `listener.bind` does not fit the placement the
//! file declares, before they open a socket.

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

const PUBLIC_BIND: &str = "adapter.runtime.public-bind";

/// What each host logs when it starts on a runtime file with `listener`. The
/// file declares no usable secret or endpoint, so a host that accepts the
/// listener still stops, for a later reason.
fn startup_logs(listener: &str) -> [(&'static str, String); 2] {
    let root = tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize().unwrap())
        .unwrap();
    let runtime = root.path().join("runtime.yaml");
    std::fs::write(
        &runtime,
        format!(
            "apiVersion: id.registrystack.org/formats/adapter/runtime/v1alpha1
kind: AdapterRuntimeConfig
id: listener-placement-test
endpoints: []
listener:
{listener}database:
  runtimeUrlRef: secret:env/LISTENER_TEST_DB
  migrationUrlRef: secret:env/LISTENER_TEST_DB
oidc:
  issuers:
    primary:
      issuer: https://issuer.example.invalid
      audience: test
      allowedClients: [test]
allowedPrivateCidrs: [192.168.0.0/16]
audit:
  hashKeyRef: secret:env/LISTENER_TEST_AUDIT_KEY
  destination: stdout
"
        ),
    )
    .unwrap();
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
    let payments = root.path().join("payments.yaml");
    std::fs::copy(
        crates.join("../products/adapter/examples/payment-collections/payments.example.yaml"),
        &payments,
    )
    .unwrap();
    for path in [&runtime, &payments] {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let project = crates.join("registry-adapterctl/tests/fixtures/minimal");
    [
        ("record service", "--project", project.as_path()),
        ("payment service", "--payments-config", payments.as_path()),
    ]
    .map(|(host, flag, path)| {
        let output = Command::new(env!("CARGO_BIN_EXE_adapter"))
            .args(["serve", "--posture", "development", "--runtime-config"])
            .arg(&runtime)
            .arg(flag)
            .arg(path)
            .env_remove("LISTENER_TEST_DB")
            .env_remove("LISTENER_TEST_AUDIT_KEY")
            .output()
            .unwrap();
        let logs = format!(
            "{}{}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!output.status.success(), "{host}: {logs}");
        (host, logs)
    })
}

#[test]
fn both_hosts_refuse_a_listener_that_states_no_placement() {
    for (host, logs) in startup_logs("  bind: 203.0.113.10:8080\n") {
        assert!(
            logs.contains("error[config.missing-key]")
                && logs.contains("runtime.yaml:5:1 /listener")
                && logs.contains("tlsTermination"),
            "{host}: {logs}"
        );
    }
}

#[test]
fn both_hosts_refuse_an_address_the_placement_does_not_allow() {
    for (bind, termination) in [
        ("203.0.113.10:8080", "operator-controlled-upstream"),
        ("0.0.0.0:8080", "operator-controlled-upstream"),
        ("10.0.0.10:8080", "loopback-plaintext"),
        ("10.0.0.10:8080", "development-loopback"),
    ] {
        for (host, logs) in startup_logs(&format!(
            "  bind: {bind}\n  tlsTermination: {termination}\n"
        )) {
            assert!(
                logs.contains(&format!("error[{PUBLIC_BIND}]"))
                    && logs.contains("runtime.yaml:6:9 /listener/bind")
                    && logs.contains("networkExposure: container-private"),
                "{host} {bind} {termination}: {logs}"
            );
        }
    }
}

#[test]
fn both_hosts_accept_an_address_the_placement_allows() {
    for (bind, placement) in [
        ("127.0.0.1:8080", "loopback-plaintext"),
        ("127.0.0.1:8080", "development-loopback"),
        ("10.0.0.10:8080", "operator-controlled-upstream"),
        (
            "0.0.0.0:8080",
            "operator-controlled-upstream\n  networkExposure: container-private",
        ),
    ] {
        for (host, logs) in
            startup_logs(&format!("  bind: {bind}\n  tlsTermination: {placement}\n"))
        {
            assert!(!logs.contains("/listener"), "{host} {bind}: {logs}");
            assert!(
                logs.contains("posture declared"),
                "{host} {bind}: the runtime file was accepted: {logs}"
            );
        }
    }
}
