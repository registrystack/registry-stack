//! What the service refuses to start on, and what the offline file check
//! refuses, each with the shared diagnostic.

mod common;

use common::{Harness, Options};
use registry_evidence_oid4vp::config::{check_file, Oid4vpConfig};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_yaml::Severity;
const PRODUCTION: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

async fn startup_code(options: Options) -> String {
    let harness = Harness::new(&options).await;
    let error = harness
        .try_service()
        .await
        .expect_err("the service must refuse to start");
    let diagnostic = error.diagnostic();
    assert_eq!(diagnostic.severity, Severity::Error);
    assert!(!diagnostic.message.is_empty());
    assert!(!diagnostic.suggested_action.is_empty());
    assert!(diagnostic.path.starts_with("/clientIdentifier"));
    diagnostic.code.clone()
}

#[test]
fn openapi_write_failure_uses_the_operational_log() {
    let directory = tempfile::tempdir().unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args(["openapi", "--output"])
        .arg(directory.path())
        .env_remove("RUST_LOG")
        .output()
        .unwrap();
    assert!(!output.status.success());
    let event: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(event["level"], "ERROR");
    assert_eq!(event["target"], "registry_evidence_oid4vp");
    assert!(output.stderr.is_empty());
}

#[tokio::test]
async fn a_certificate_that_does_not_name_the_public_host_is_refused() {
    let code = startup_code(Options {
        sans: vec!["other.example.net".to_owned()],
        ..Options::default()
    })
    .await;
    assert_eq!(code, "evidence.oid4vp.certificate-san-host");
}

#[tokio::test]
async fn the_hash_identifier_does_not_need_the_host_in_the_certificate() {
    let harness = Harness::new(&Options {
        client_identifier: "x509-hash",
        sans: vec!["other.example.net".to_owned()],
        ..Options::default()
    })
    .await;
    harness.try_service().await.expect("x509_hash starts");
}

#[tokio::test]
async fn a_signing_key_that_is_not_the_leaf_key_is_refused() {
    let code = startup_code(Options {
        mismatched_key: true,
        ..Options::default()
    })
    .await;
    assert_eq!(code, "evidence.oid4vp.signing-key-mismatch");
}

#[tokio::test]
async fn an_expired_request_signing_certificate_is_refused() {
    let code = startup_code(Options {
        not_before_year: 2019,
        not_after_year: 2021,
        ..Options::default()
    })
    .await;
    assert_eq!(code, "evidence.oid4vp.certificate-expired");
}

#[tokio::test]
async fn a_certificate_that_is_not_yet_valid_is_refused() {
    let code = startup_code(Options {
        not_before_year: 2080,
        not_after_year: 2090,
        ..Options::default()
    })
    .await;
    assert_eq!(code, "evidence.oid4vp.certificate-not-yet-valid");
}

#[tokio::test]
async fn a_missing_secret_is_refused_without_naming_its_contents() {
    let harness = Harness::new(&Options::default()).await;
    std::fs::remove_file(harness.dir.path().join("secrets/signing.jwk.json")).unwrap();
    let error = harness.try_service().await.expect_err("no signing key");
    assert_eq!(
        error.diagnostic().code,
        "evidence.oid4vp.secret-unavailable"
    );
    assert_eq!(
        error.diagnostic().path,
        "/clientIdentifiers/0/signingKeyRef"
    );
}

fn codes(harness: &Harness) -> Vec<String> {
    check_file(&harness.config_path, false, PRODUCTION)
        .diagnostics
        .iter()
        .map(|diagnostic| diagnostic.code.clone())
        .collect()
}

fn edit(harness: &Harness, from: &str, to: &str) {
    let text = std::fs::read_to_string(&harness.config_path).unwrap();
    assert!(text.contains(from), "{from} is in the file");
    std::fs::write(&harness.config_path, text.replacen(from, to, 1)).unwrap();
}

#[tokio::test]
async fn posture_loopback_issuers_need_no_opt_in() {
    let harness = Harness::new(&Options::default()).await;
    assert_eq!(codes(&harness), Vec::<String>::new());
    let service = harness.service().await;
    let server = axum_test::TestServer::new(registry_evidence_oid4vp::service::build_app(service));
    let ready = server.get("/ready").await;
    ready.assert_status_ok();
    assert_eq!(
        ready.json::<serde_json::Value>(),
        serde_json::json!({
            "status": "ready", "posture": "production", "developmentSettings": []
        })
    );
    assert!(ready.maybe_header("registry-posture").is_none());
    let token = harness.applicant_token("portal", "user-1");
    server
        .post("/v1/sessions")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&serde_json::json!({"policy": "national-id"}))
        .await
        .assert_status(axum::http::StatusCode::CREATED);

    edit(
        &harness,
        "issuer: http://127.0.0.1:",
        "issuer: http://local.example.invalid:",
    );
    assert!(!codes(&harness).is_empty());
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
}

#[tokio::test]
async fn development_audit_records_the_declared_posture() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "    primary:\n",
        "    primary:\n      allowInsecureHttp: true\n",
    );
    let declared = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let config = Oid4vpConfig::load(&harness.config_path, declared).unwrap();
    let service = registry_evidence_oid4vp::service::VerifierService::load_with_clock(
        config,
        harness.clock(),
    )
    .await
    .unwrap();
    let server = axum_test::TestServer::new(registry_evidence_oid4vp::service::build_app(
        std::sync::Arc::new(service),
    ));
    let token = harness.applicant_token("portal", "user-1");
    server
        .post("/v1/sessions")
        .add_header("authorization", format!("Bearer {token}"))
        .json(&serde_json::json!({"policy": "national-id"}))
        .await
        .assert_status(axum::http::StatusCode::CREATED);
    let audit = harness.audit_journal();
    let entry: serde_json::Value = serde_json::from_str(audit.lines().next().unwrap()).unwrap();
    assert_eq!(entry["posture"], "development");
}

#[tokio::test]
async fn posture_insecure_issuers_are_development_only() {
    let harness = Harness::new(&Options::default()).await;
    let text = std::fs::read_to_string(&harness.config_path).unwrap();
    let text = text
        .replacen("issuer: http://127.0.0.1", "issuer: http://10.0.0.5", 1)
        .replacen(
            "    primary:\n",
            "    primary:\n      allowInsecureHttp: true\n",
            1,
        );
    std::fs::write(&harness.config_path, text).unwrap();
    assert!(codes(&harness)
        .iter()
        .any(|code| code == "platform.posture.insecure-issuer-http"));
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
    let binary = env!("CARGO_BIN_EXE_evidence-oid4vp");
    let checked = std::process::Command::new(binary)
        .args([
            "check",
            "--posture",
            "development",
            "--deny-warnings",
            "--runtime-config",
        ])
        .arg(&harness.config_path)
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let warnings = String::from_utf8_lossy(&checked.stderr);
    assert!(checked.status.success(), "{warnings}");
    assert!(
        warnings.contains("platform.posture.insecure-issuer-http"),
        "{warnings}"
    );
    let development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let config = Oid4vpConfig::load(&harness.config_path, development)
        .expect("development accepts the setting");
    assert_eq!(
        config.posture.settings()[0].pointer.as_deref(),
        Some("/applicantTokens/issuers/primary/allowInsecureHttp")
    );
    let service = registry_evidence_oid4vp::service::VerifierService::load_with_clock(
        config,
        harness.clock(),
    )
    .await
    .unwrap();
    let server = axum_test::TestServer::new(registry_evidence_oid4vp::service::build_app(
        std::sync::Arc::new(service),
    ));
    let ready = server.get("/ready").await;
    ready.assert_status_ok();
    ready.assert_header("registry-posture", "development");
    let ready = ready.json::<serde_json::Value>();
    assert_eq!(
        ready,
        serde_json::json!({
            "status": "ready",
            "posture": "development",
            "developmentSettings": [{
                "code": "platform.posture.insecure-issuer-http",
                "pointer": "/applicantTokens/issuers/primary/allowInsecureHttp"
            }]
        })
    );
    // The service above holds the writer lock, so the second process logs
    // its posture and then exits without binding a listener.
    let mut child = std::process::Command::new(binary)
        .args(["serve", "--posture", "development", "--runtime-config"])
        .arg(&harness.config_path)
        .env("RUST_LOG", "info")
        .env_remove("REGISTRY_STACK_POSTURE")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();
    let mut stdout = child.stdout.take().unwrap();
    let drain = std::thread::spawn(move || {
        let mut output = Vec::new();
        std::io::Read::read_to_end(&mut stdout, &mut output).unwrap();
        output
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if std::time::Instant::now() >= deadline {
            let _ = child.kill();
            child.wait().unwrap();
            drain.join().unwrap();
            panic!("the second verifier did not exit after the audit writer lock refusal");
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    };
    assert!(!status.success());
    let output = drain.join().unwrap();
    let listing = String::from_utf8_lossy(&output);
    let logs: Vec<serde_json::Value> = listing
        .lines()
        .filter_map(|line| serde_json::from_str(line).ok())
        .collect();
    for setting in ready["developmentSettings"].as_array().unwrap() {
        assert!(
            logs.iter()
                .any(|entry| entry["fields"]["error_code"] == setting["code"]
                    && entry["fields"]["pointer"] == setting["pointer"]),
            "{listing}"
        );
    }
}

#[tokio::test]
async fn the_unedited_deployment_passes_the_offline_check() {
    let harness = Harness::new(&Options::default()).await;
    assert_eq!(codes(&harness), Vec::<String>::new());
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_ok());
}

#[tokio::test]
async fn an_empty_policy_identifier_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "- id: national-id", "- id: \"\"");
    let codes = codes(&harness);
    assert!(!codes.is_empty());
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
}

#[tokio::test]
async fn a_duplicate_policy_identifier_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "- id: age-check", "- id: national-id");
    assert_eq!(codes(&harness), vec!["config.duplicate-id".to_owned()]);
}

#[tokio::test]
async fn a_file_without_policies_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    let text = std::fs::read_to_string(&harness.config_path).unwrap();
    let start = text.find("policies:").unwrap();
    let end = text.find("sessions:").unwrap();
    std::fs::write(
        &harness.config_path,
        format!("{}policies: []\n{}", &text[..start], &text[end..]),
    )
    .unwrap();
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.no-policies".to_owned()]
    );
}

#[tokio::test]
async fn a_camel_case_client_identifier_tag_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "type: x509-san-dns", "type: x509SanDns");
    assert!(!codes(&harness).is_empty());
}

#[tokio::test]
async fn a_public_base_url_with_a_path_or_plain_http_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        &format!("publicBaseUrl: https://{}", common::HOST),
        &format!("publicBaseUrl: https://{}/wallet", common::HOST),
    );
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.public-base-path".to_owned()]
    );

    edit(
        &harness,
        "publicBaseUrl: https://",
        "publicBaseUrl: http://",
    );
    assert!(codes(&harness).contains(&"evidence.oid4vp.https-required".to_owned()));
}

fn with_metrics(harness: &Harness, metrics: &str, exposure: Option<&str>) {
    let exposure =
        exposure.map_or_else(String::new, |value| format!("  networkExposure: {value}\n"));
    edit(
        harness,
        "listener:\n  bind: 127.0.0.1:8095\n  tlsTermination: loopback-plaintext\n",
        &format!(
            "listener:\n  bind: 127.0.0.1:8095\n  tlsTermination: loopback-plaintext\nmetricsListener:\n  bind: \"{metrics}\"\n{exposure}"
        ),
    );
}

#[tokio::test]
async fn metrics_accept_loopback_and_private_addresses_and_refuse_link_local_and_mapped_forms() {
    for accepted in [
        "127.0.0.1:9095",
        "10.0.0.1:9095",
        "[::1]:9095",
        "[fd00::1]:9095",
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_metrics(&harness, accepted, None);
        assert_eq!(codes(&harness), Vec::<String>::new(), "refused {accepted}");
    }
    for refused in [
        "169.254.1.1:9095",
        "[fe80::1]:9095",
        "[::ffff:127.0.0.1]:9095",
        "[::ffff:10.0.0.1]:9095",
        "8.8.8.8:9095",
        "0.0.0.0:9095",
        "[::]:9095",
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_metrics(&harness, refused, None);
        assert_eq!(
            codes(&harness),
            vec!["evidence.oid4vp.metrics-address".to_owned()],
            "accepted {refused}"
        );
        assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
    }
}

/// Each metrics refusal carries its own remedy, and only the wildcard
/// refusal points at `container-private`.
#[tokio::test]
async fn a_metrics_refusal_names_its_cause_and_remedy() {
    for (bind, remedy, names_container_private) in [
        ("0.0.0.0:9095", "container-private", true),
        ("[::]:9095", "container-private", true),
        ("8.8.8.8:9095", "keep metrics off public addresses", false),
        ("169.254.1.1:9095", "link-local", false),
        ("127.0.0.1:8095", "its own port", false),
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_metrics(&harness, bind, None);
        let diagnostics = check_file(&harness.config_path, false, PRODUCTION).diagnostics;
        let action = &diagnostics
            .first()
            .unwrap_or_else(|| panic!("{bind} should be refused"))
            .suggested_action;
        assert!(action.contains(remedy), "{bind}: {action}");
        assert_eq!(
            action.contains("container-private"),
            names_container_private,
            "{bind}: {action}"
        );
    }
}

#[tokio::test]
async fn the_metrics_wildcard_needs_container_private_exposure() {
    for wildcard in ["0.0.0.0:9095", "[::]:9095"] {
        let harness = Harness::new(&Options::default()).await;
        with_metrics(&harness, wildcard, Some("container-private"));
        assert_eq!(codes(&harness), Vec::<String>::new(), "refused {wildcard}");
        assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_ok());
    }
    for (bind, code) in [
        ("169.254.1.1:9095", "evidence.oid4vp.metrics-address"),
        ("8.8.8.8:9095", "evidence.oid4vp.metrics-address"),
        ("[::ffff:10.0.0.1]:9095", "evidence.oid4vp.metrics-address"),
        ("0.0.0.0:0", "evidence.oid4vp.metrics-port"),
        ("0.0.0.0:8095", "evidence.oid4vp.metrics-shared-binding"),
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_metrics(&harness, bind, Some("container-private"));
        assert_eq!(codes(&harness), vec![code.to_owned()], "accepted {bind}");
    }
}

#[tokio::test]
async fn serve_revalidates_the_metrics_listener_before_any_socket_is_bound() {
    use registry_evidence_oid4vp::config::MetricsListenerConfig;
    use registry_evidence_oid4vp::service::{serve, VerifierService};
    use registry_platform_config::ListenerNetworkExposure;

    for bind in ["0.0.0.0:9090", "127.0.0.1:8095"] {
        let harness = Harness::new(&Options::default()).await;
        let mut config = harness.config();
        config.listener.bind = "127.0.0.1:8095".parse().expect("a socket address");
        config.metrics_listener = Some(MetricsListenerConfig {
            bind: bind.parse().expect("a socket address"),
            network_exposure: ListenerNetworkExposure::PrivateAddress,
        });
        let service = std::sync::Arc::new(
            VerifierService::load_with_clock(config, harness.clock())
                .await
                .expect("the service starts"),
        );
        // A service that does not refuse binds and serves until shutdown, so
        // the wait is bounded.
        let served = tokio::time::timeout(
            std::time::Duration::from_secs(60),
            serve(service, std::future::pending()),
        )
        .await
        .unwrap_or_else(|_| panic!("{bind}: serve bound its sockets instead of refusing"));
        let error = served.expect_err("a mutated unsafe metrics listener is refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{bind}");
    }
}

fn with_listener(harness: &Harness, members: &str) {
    edit(
        harness,
        "  bind: 127.0.0.1:8095\n  tlsTermination: loopback-plaintext\n",
        members,
    );
}

#[tokio::test]
async fn a_listener_address_its_placement_does_not_allow_is_refused() {
    const UPSTREAM: &str = "tlsTermination: operator-controlled-upstream";
    for (bind, placement) in [
        ("8.8.8.8:8095", UPSTREAM),
        ("0.0.0.0:8095", UPSTREAM),
        ("[::]:8095", UPSTREAM),
        ("10.0.0.10:8095", "tlsTermination: loopback-plaintext"),
        ("10.0.0.10:8095", "tlsTermination: development-loopback"),
        (
            "8.8.8.8:8095",
            "tlsTermination: operator-controlled-upstream\n  networkExposure: container-private",
        ),
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_listener(&harness, &format!("  bind: \"{bind}\"\n  {placement}\n"));
        let offline = check_file(&harness.config_path, false, PRODUCTION).diagnostics;
        let loaded = Oid4vpConfig::load(&harness.config_path, PRODUCTION)
            .expect_err("the address is refused");
        for diagnostics in [offline.as_slice(), loaded.diagnostics()] {
            let [refusal] = diagnostics else {
                panic!("{bind} {placement}: one refusal: {diagnostics:?}");
            };
            assert_eq!(refusal.code, "evidence.oid4vp.public-bind", "{bind}");
            assert_eq!(refusal.path, "/listener/bind", "{bind}");
            assert_eq!(refusal.source.as_ref().unwrap().line, Some(5), "{bind}");
        }
    }
}

#[tokio::test]
async fn each_listener_placement_loads() {
    for (bind, placement) in [
        ("127.0.0.1:8095", "tlsTermination: loopback-plaintext"),
        ("127.0.0.1:8095", "tlsTermination: development-loopback"),
        (
            "10.0.0.10:8095",
            "tlsTermination: operator-controlled-upstream",
        ),
        (
            "0.0.0.0:8095",
            "tlsTermination: operator-controlled-upstream\n  networkExposure: container-private",
        ),
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_listener(&harness, &format!("  bind: {bind}\n  {placement}\n"));
        assert_eq!(codes(&harness), Vec::<String>::new(), "{bind} {placement}");
        let config = Oid4vpConfig::load(&harness.config_path, PRODUCTION)
            .unwrap_or_else(|error| panic!("{bind} {placement}: {error}"));
        assert_eq!(config.binding_fault(), None, "{bind} {placement}");
    }
}

#[tokio::test]
async fn a_listener_without_tls_termination_is_refused_where_it_stands() {
    let harness = Harness::new(&Options::default()).await;
    with_listener(&harness, "  bind: 127.0.0.1:8095\n");
    let offline = check_file(&harness.config_path, false, PRODUCTION).diagnostics;
    let loaded = Oid4vpConfig::load(&harness.config_path, PRODUCTION)
        .expect_err("the missing member is refused");
    for diagnostics in [offline.as_slice(), loaded.diagnostics()] {
        let [missing] = diagnostics else {
            panic!("one refusal: {diagnostics:?}");
        };
        assert_eq!(missing.code, "config.missing-key");
        assert!(missing.path.starts_with("/listener"), "{missing:?}");
        assert!(
            format!("{} {}", missing.path, missing.message).contains("tlsTermination"),
            "{missing:?}"
        );
        assert!(missing.source.as_ref().unwrap().line.is_some());
    }
}

#[tokio::test]
async fn an_unfilled_listener_member_defers_the_address_rule() {
    for members in [
        "  bind: ${EVIDENCE_OID4VP_TEST_UNSET_BIND}\n  tlsTermination: loopback-plaintext\n",
        "  bind: 10.0.0.10:8095\n  tlsTermination: ${EVIDENCE_OID4VP_TEST_UNSET_TLS}\n",
        "  bind: 8.8.8.8:8095\n  tlsTermination: ${EVIDENCE_OID4VP_TEST_UNSET_TLS}\n",
        "  bind: 0.0.0.0:8095\n  tlsTermination: operator-controlled-upstream\n  networkExposure: ${EVIDENCE_OID4VP_TEST_UNSET_EXPOSURE}\n",
    ] {
        let harness = Harness::new(&Options::default()).await;
        with_listener(&harness, members);
        assert_eq!(codes(&harness), Vec::<String>::new(), "{members}");
    }
}

#[tokio::test]
async fn serve_revalidates_the_listener_address_before_any_socket_is_bound() {
    use registry_evidence_oid4vp::service::{serve, VerifierService};

    for bind in ["8.8.8.8:8095", "0.0.0.0:8095"] {
        let harness = Harness::new(&Options::default()).await;
        let mut config = harness.config();
        config.listener.bind = bind.parse().expect("a socket address");
        let service = std::sync::Arc::new(
            VerifierService::load_with_clock(config, harness.clock())
                .await
                .expect("the service starts"),
        );
        // A service that does not refuse binds and stops at once.
        let error = serve(service, std::future::ready(()))
            .await
            .expect_err("a listener address the placement does not allow is refused");
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{bind}");
    }
}

#[tokio::test]
async fn a_secret_reference_to_a_disabled_provider_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "certificateChainRef: secret:file/chain.pem",
        "certificateChainRef: secret:env/CHAIN",
    );
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.secret-provider-disabled".to_owned()]
    );
}

#[tokio::test]
async fn an_authority_key_identifier_that_is_not_base64url_is_refused() {
    let harness = Harness::new(&Options {
        trusted_authorities: true,
        ..Options::default()
    })
    .await;
    edit(
        &harness,
        "values: [c2lnbmluZy1rZXktaWRlbnRpZmllcg]",
        "values: [\"not base64!\"]",
    );
    assert!(
        codes(&harness).contains(&"evidence.oid4vp.invalid-authority-key-identifier".to_owned())
    );
}

#[tokio::test]
async fn session_lifetimes_and_limits_have_bounds() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "sessionTtlSeconds: 300", "sessionTtlSeconds: 5");
    assert!(!codes(&harness).is_empty());
    edit(&harness, "sessionTtlSeconds: 5", "sessionTtlSeconds: 300");
    edit(
        &harness,
        "maximumLiveSessions: 64",
        "maximumLiveSessions: 0",
    );
    assert!(!codes(&harness).is_empty());
}

#[tokio::test]
async fn an_empty_claim_path_segment_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "- path: [given_name]", "- path: [\"\"]");
    assert!(!codes(&harness).is_empty());
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
}

#[tokio::test]
async fn a_claim_path_may_repeat_a_name() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "- path: [given_name]",
        "- path: [address, address]",
    );
    assert_eq!(codes(&harness), Vec::<String>::new());
}

#[tokio::test]
async fn response_and_read_rate_limits_have_bounds() {
    for member in [
        "walletResponsesPerMinute",
        "walletResponseBurst",
        "responsesPerRequestPerMinute",
        "responseBurstPerRequest",
        "evidenceReadsPerMinute",
        "evidenceReadBurst",
    ] {
        for bad in ["0", "99999999999", "-1", "\"fast\""] {
            let harness = Harness::new(&Options::default()).await;
            let text = std::fs::read_to_string(&harness.config_path).unwrap();
            let line = text
                .lines()
                .find(|line| line.trim_start().starts_with(&format!("{member}:")))
                .unwrap_or_else(|| panic!("{member} is in the deployment"))
                .to_owned();
            edit(&harness, &line, &format!("  {member}: {bad}"));
            assert!(!codes(&harness).is_empty(), "{member}: {bad}");
            assert!(
                Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err(),
                "{member}: {bad}"
            );
        }
    }
}

#[tokio::test]
async fn the_response_and_read_limits_default_when_omitted() {
    let harness = Harness::new(&Options::default()).await;
    let text = std::fs::read_to_string(&harness.config_path).unwrap();
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            ![
                "walletResponsesPerMinute",
                "walletResponseBurst",
                "responsesPerRequestPerMinute",
                "responseBurstPerRequest",
                "evidenceReadsPerMinute",
                "evidenceReadBurst",
            ]
            .iter()
            .any(|member| line.trim_start().starts_with(&format!("{member}:")))
        })
        .collect();
    std::fs::write(&harness.config_path, kept.join("\n")).unwrap();
    let config = Oid4vpConfig::load(&harness.config_path, PRODUCTION).expect("defaults apply");
    assert_eq!(config.rate_limits.wallet_responses_per_minute, 600);
    assert_eq!(config.rate_limits.responses_per_request_per_minute, 12);
    assert_eq!(config.rate_limits.evidence_read_burst, 100);
}

#[tokio::test]
async fn a_policy_naming_an_unknown_client_identifier_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "clientIdentifier: haip",
        "clientIdentifier: missing",
    );
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.unknown-client-identifier".to_owned()]
    );
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
}

#[tokio::test]
async fn a_client_identifier_no_policy_uses_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "clientIdentifier: inji-registered",
        "clientIdentifier: inji-did",
    );
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.unused-client-identifier".to_owned()]
    );
}

#[tokio::test]
async fn a_duplicate_client_identifier_id_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "- id: inji-registered\n", "- id: inji-did\n");
    assert!(codes(&harness).contains(&"config.duplicate-id".to_owned()));
}

#[tokio::test]
async fn a_policy_must_name_its_client_identifier() {
    let harness = Harness::new(&Options::default()).await;
    edit(&harness, "    clientIdentifier: haip\n", "");
    assert!(!codes(&harness).is_empty());
    assert!(Oid4vpConfig::load(&harness.config_path, PRODUCTION).is_err());
}

#[tokio::test]
async fn a_did_web_identifier_must_name_the_public_host_alone() {
    for (did, code) in [
        ("did:web:other.example.net", "evidence.oid4vp.did-web-host"),
        (
            "did:web:verifier.example.org%3A8443",
            "evidence.oid4vp.did-web-port-or-path",
        ),
        (
            "did:web:verifier.example.org:users:verifier",
            "evidence.oid4vp.did-web-port-or-path",
        ),
        ("did:key:z6MkExample", "evidence.oid4vp.did-web-invalid"),
        ("did:web:", "evidence.oid4vp.did-web-invalid"),
    ] {
        let harness = Harness::new(&Options::default()).await;
        edit(
            &harness,
            "did: did:web:verifier.example.org",
            &format!("did: \"{did}\""),
        );
        assert_eq!(codes(&harness), vec![code.to_owned()], "{did}");
    }
}

#[tokio::test]
async fn a_did_web_identifier_is_refused_when_the_public_url_has_a_port() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "publicBaseUrl: https://verifier.example.org",
        "publicBaseUrl: https://verifier.example.org:8443",
    );
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.did-web-public-port".to_owned()]
    );
}

#[tokio::test]
async fn a_pre_registered_client_id_with_a_colon_is_refused() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "clientId: evidence-verifier",
        "clientId: x509_san_dns:verifier.example.org",
    );
    assert_eq!(
        codes(&harness),
        vec!["evidence.oid4vp.pre-registered-client-id".to_owned()]
    );
}

#[tokio::test]
async fn a_signing_key_that_is_not_ed25519_is_refused_for_the_inji_identifiers() {
    for (secret, index) in [
        ("did-signing.jwk.json", 1),
        ("registered-signing.jwk.json", 2),
    ] {
        let harness = Harness::new(&Options::default()).await;
        std::fs::write(
            harness.dir.path().join("secrets").join(secret),
            &harness.keys.private_jwk,
        )
        .unwrap();
        let error = harness
            .try_service()
            .await
            .expect_err("a P-256 key cannot sign for Inji");
        assert_eq!(
            error.diagnostic().code,
            "evidence.oid4vp.signing-key-not-ed25519"
        );
        assert_eq!(
            error.diagnostic().path,
            format!("/clientIdentifiers/{index}/signingKeyRef")
        );
    }
}

#[tokio::test]
async fn two_identifiers_with_one_client_id_are_refused_at_startup() {
    let harness = Harness::new(&Options::default()).await;
    edit(
        &harness,
        "type: pre-registered\n    clientId: evidence-verifier",
        "type: decentralized-identifier\n    did: did:web:verifier.example.org",
    );
    assert_eq!(codes(&harness), Vec::<String>::new());
    let code = startup_code_for(&harness).await;
    assert_eq!(code, "evidence.oid4vp.duplicate-client-identifier");
}

async fn startup_code_for(harness: &Harness) -> String {
    harness
        .try_service()
        .await
        .expect_err("the service must refuse to start")
        .diagnostic()
        .code
        .clone()
}

const PUBLIC_KEY_WITH_EXT: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"issuer-key","ext":true,"x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#;
const KEY_WITH_PRIVATE_MEMBER: &str = r#"{"keys":[{"kty":"EC","crv":"P-256","kid":"issuer-key","d":"jpsQnnGQmL-YBIffH1136cspYG6-0iY7X1fCE9-E9LI","x":"f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU","y":"x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0"}]}"#;

#[tokio::test]
async fn a_static_key_set_with_an_ext_member_loads() {
    let harness = Harness::new(&Options {
        applicant_static_jwks: Some(PUBLIC_KEY_WITH_EXT),
        ..Options::default()
    })
    .await;
    harness
        .try_service()
        .await
        .expect("a public key with an ext member is a valid static key set");
}

#[tokio::test]
async fn a_static_key_set_with_a_private_member_is_refused_with_the_validator_text() {
    let harness = Harness::new(&Options {
        applicant_static_jwks: Some(KEY_WITH_PRIVATE_MEMBER),
        ..Options::default()
    })
    .await;
    let error = harness
        .try_service()
        .await
        .expect_err("a key set holding a private member is refused at startup");
    let diagnostic = error.diagnostic();
    assert_eq!(diagnostic.code, "evidence.oid4vp.issuer-unavailable");
    assert_eq!(
        diagnostic.path,
        "/applicantTokens/issuers/primary/jwksSource/documentRef"
    );
    assert!(
        diagnostic.message.contains("private-key member \"d\""),
        "the startup message names the broken rule: {}",
        diagnostic.message
    );
    assert!(
        !diagnostic.message.contains("jpsQnnGQmL"),
        "the key material is never repeated"
    );
}

fn write_issuer_sets(harness: &Harness, applicants: &str, evidence: &str) {
    let text = std::fs::read_to_string(&harness.config_path).unwrap();
    let start = text.find("applicantTokens:\n").expect("applicant block");
    let end = text
        .find("clientIdentifiers:\n")
        .expect("client identifiers");
    std::fs::write(
        &harness.config_path,
        format!(
            "{}applicantTokens:\n  issuers:\n{applicants}  requiredScope: oid4vp:create-session\nevidenceCredentials:\n  issuers:\n{evidence}  requiredScope: oid4vp:read-result\n{}",
            &text[..start], &text[end..]
        ),
    ).unwrap();
}

fn caller_issuer(id: &str, issuer: &str, clients: Option<&str>) -> String {
    let clients = clients.map_or_else(String::new, |list| {
        format!("      allowedClients: {list}\n")
    });
    format!(
        "    {id}:\n      issuer: {issuer}\n      audience: resource\n      jwksSource: {{type: uri, uri: https://key-source.invalid/jwks}}\n{clients}"
    )
}

#[tokio::test]
async fn both_roles_refuse_two_issuers_with_the_same_iss_at_startup() {
    let harness = Harness::new(&Options::default()).await;
    let primary = caller_issuer("first", "https://issuer.invalid", Some("[client-a]"));
    let second = caller_issuer("second", "https://issuer.invalid", Some("[client-b]"));
    write_issuer_sets(
        &harness,
        &format!("{primary}{second}"),
        &format!("{primary}{second}"),
    );
    let error = Oid4vpConfig::load(&harness.config_path, PRODUCTION).unwrap_err();
    for role in ["applicantTokens", "evidenceCredentials"] {
        assert!(error.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "platform.oidc.duplicate-issuer"
                && diagnostic.path == format!("/{role}/issuers/second/issuer")
        }));
    }
}

#[tokio::test]
async fn an_applicant_entry_requires_allowed_clients() {
    let harness = Harness::new(&Options::default()).await;
    let applicant = caller_issuer("first", "https://issuer.invalid", None);
    let evidence = caller_issuer("first", "https://issuer.invalid", Some("[evidence]"));
    write_issuer_sets(&harness, &applicant, &evidence);
    let error = Oid4vpConfig::load(&harness.config_path, PRODUCTION).unwrap_err();
    assert!(error.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "config.missing-key"
            && diagnostic.path == "/applicantTokens/issuers/first"
            && diagnostic.message.contains("allowedClients")
    }));
}

#[tokio::test]
async fn an_evidence_issuer_entry_refuses_two_clients() {
    let harness = Harness::new(&Options::default()).await;
    let applicant = caller_issuer("first", "https://issuer.invalid", Some("[portal]"));
    let evidence = caller_issuer(
        "first",
        "https://issuer.invalid",
        Some("[evidence, another]"),
    );
    write_issuer_sets(&harness, &applicant, &evidence);
    let error = Oid4vpConfig::load(&harness.config_path, PRODUCTION).unwrap_err();
    assert!(error.diagnostics().iter().any(|diagnostic| {
        diagnostic
            .path
            .starts_with("/evidenceCredentials/issuers/first/allowedClients")
    }));
}

#[tokio::test]
async fn an_unfilled_issuer_does_not_defer_a_client_conflict() {
    let harness = Harness::new(&Options::default()).await;
    let deferred = caller_issuer("first", "${UNSET_APPLICANT_ISSUER}", Some("[portal]"));
    let other = caller_issuer("second", "https://issuer.invalid", Some("[portal]"));
    let evidence = caller_issuer("first", "https://issuer.invalid", Some("[evidence]"));
    write_issuer_sets(&harness, &format!("{deferred}{other}"), &evidence);
    let check = check_file(&harness.config_path, false, PRODUCTION);
    assert!(check.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "platform.oidc.client-in-two-issuers"
            && diagnostic.path == "/applicantTokens/issuers/second/allowedClients/0"
            && !diagnostic.related.is_empty()
    }));
}

#[tokio::test]
async fn an_unrestricted_applicant_issuer_cannot_assign_a_kind_to_another_issuers_client() {
    let harness = Harness::new(&Options::default()).await;
    let first = caller_issuer("first", "https://first.invalid", Some("[portal-a]"));
    let second = caller_issuer("second", "https://second.invalid", Some("unrestricted"))
        + "      clientActorKinds:\n        portal-a: human\n";
    let evidence = caller_issuer("first", "https://first.invalid", Some("[evidence]"));
    write_issuer_sets(&harness, &format!("{first}{second}"), &evidence);
    let error = Oid4vpConfig::load(&harness.config_path, PRODUCTION).unwrap_err();
    assert!(
        error.diagnostics().iter().any(|diagnostic| {
            diagnostic.code == "platform.oidc.actor-kind-for-unadmitted-client"
                && diagnostic.path == "/applicantTokens/issuers/second/clientActorKinds/portal-a"
        }),
        "{:?}",
        error.diagnostics()
    );
}

#[tokio::test]
async fn an_unfilled_client_defers_the_client_conflict_only() {
    let harness = Harness::new(&Options::default()).await;
    let first = caller_issuer(
        "first",
        "https://issuer.invalid",
        Some(r#"[other-portal, "${UNSET_APPLICANT_CLIENT}"]"#),
    );
    let second = caller_issuer("second", "https://issuer.invalid", Some("[portal]"));
    let evidence = caller_issuer("first", "https://issuer.invalid", Some("[evidence]"));
    let third = caller_issuer("third", "https://third.invalid", Some("[portal]"));
    write_issuer_sets(&harness, &format!("{first}{second}{third}"), &evidence);
    let check = check_file(&harness.config_path, false, PRODUCTION);
    assert!(check
        .diagnostics
        .iter()
        .any(|diagnostic| diagnostic.code == "platform.oidc.duplicate-issuer"));
    assert!(check.diagnostics.iter().any(|diagnostic| {
        diagnostic.code == "platform.oidc.client-in-two-issuers"
            && diagnostic.path == "/applicantTokens/issuers/third/allowedClients/0"
            && diagnostic
                .related
                .iter()
                .any(|related| related.path == "/applicantTokens/issuers/second/allowedClients/0")
    }));
}

#[tokio::test]
async fn a_refused_check_lists_explicit_settings_after_posture() {
    let harness = Harness::new(&Options::default()).await;
    let applicant = caller_issuer("first", "https://issuer.invalid", Some("[portal]"))
        + "      accessTokenType: JWT\n";
    let first = caller_issuer("first", "https://issuer.invalid", Some("[evidence]"));
    let second = caller_issuer("second", "https://issuer.invalid", Some("[another]"));
    write_issuer_sets(&harness, &applicant, &format!("{first}{second}"));
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(&harness.config_path)
        .output()
        .unwrap();
    assert!(!output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    let report: serde_json::Value = serde_json::from_str(&text).unwrap();
    let settings = report["explicitProductionSettings"].as_array().unwrap();
    assert_eq!(settings.len(), 1);
    assert_eq!(settings[0]["code"], "platform.posture.jwt-access-token");
    assert_eq!(
        settings[0]["pointer"],
        "/applicantTokens/issuers/first/accessTokenType"
    );
    assert_eq!(
        settings[0]["file"],
        harness.config_path.to_string_lossy().as_ref()
    );
    assert!(
        text.find("\"posture\"").unwrap() < text.find("\"explicitProductionSettings\"").unwrap()
    );

    let human = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args(["check", "--format", "human", "--runtime-config"])
        .arg(&harness.config_path)
        .output()
        .unwrap();
    assert!(!human.status.success());
    let human_stderr = String::from_utf8(human.stderr).unwrap();
    assert!(
        human_stderr.contains(
            "Explicit production setting platform.posture.jwt-access-token at /applicantTokens/issuers/first/accessTokenType."
        ),
        "{human_stderr}"
    );
}

struct RoleIssuers {
    _keys: registry_platform_testing::MockHttpUpstream,
    applicant: registry_evidence_oid4vp::auth::TokenAuthenticator,
    evidence: registry_evidence_oid4vp::auth::TokenAuthenticator,
    first: registry_platform_crypto::PrivateJwk,
    second: registry_platform_crypto::PrivateJwk,
}

impl RoleIssuers {
    async fn build(second_type: Option<&str>) -> Self {
        Self::with_first_clients(second_type, "[first-client]").await
    }

    async fn with_first_clients(second_type: Option<&str>, first_clients: &str) -> Self {
        use registry_evidence_oid4vp::auth::TokenAuthenticator;
        use registry_platform_crypto::{generate_private_jwk, GeneratedKeyAlgorithm};
        let harness = Harness::new(&Options::default()).await;
        let keys = registry_platform_testing::MockHttpUpstream::start().await;
        let first = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        let second = generate_private_jwk(GeneratedKeyAlgorithm::Es256).unwrap();
        for (path, key) in [("/first", &first), ("/second", &second)] {
            let public = key.public();
            keys.expect("GET", path)
                .respond_json(200, serde_json::json!({"keys": [public]}))
                .await;
        }
        let config = format!(
            "    first:\n      issuer: https://first.invalid\n      audience: first-resource\n      allowedClients: {first_clients}\n      jwksSource: {{type: uri, uri: {url}/first}}\n      algorithms: [ES256]\n    second:\n      issuer: https://second.invalid\n      audience: second-resource\n      allowedClients: [second-client]\n      jwksSource: {{type: uri, uri: {url}/second}}\n      algorithms: [ES256]\n      scopeClaim: permissions\n",
            url = keys.url(),
        );
        let config = match second_type {
            Some(typ) => format!("{config}      accessTokenType: {typ}\n"),
            None => config,
        };
        let evidence_config = config.replacen(
            &format!("allowedClients: {first_clients}"),
            "allowedClients: [first-client]",
            1,
        );
        write_issuer_sets(&harness, &config, &evidence_config);
        let config = harness.config();
        let resolver = config.secret_providers.resolver(None).unwrap();
        let applicant =
            TokenAuthenticator::build(&config.applicant_tokens, &resolver, Posture::Production)
                .await
                .unwrap();
        let evidence =
            TokenAuthenticator::build(&config.evidence_credentials, &resolver, Posture::Production)
                .await
                .unwrap();
        Self {
            _keys: keys,
            applicant,
            evidence,
            first,
            second,
        }
    }

    fn roles(&self) -> [(&registry_evidence_oid4vp::auth::TokenAuthenticator, &str); 2] {
        [
            (&self.applicant, "oid4vp:create-session"),
            (&self.evidence, "oid4vp:read-result"),
        ]
    }

    fn token(
        typ: &str,
        key: &registry_platform_crypto::PrivateJwk,
        issuer: &str,
        claims: serde_json::Value,
    ) -> String {
        use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
        use serde_json::json;
        let header = json!({"alg": "ES256", "typ": typ, "kid": key.kid});
        let now = common::now();
        let mut body = json!({"iss": issuer, "sub": "caller", "iat": now, "exp": now + 120});
        body.as_object_mut()
            .unwrap()
            .extend(claims.as_object().unwrap().clone());
        let header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
        let body = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&body).unwrap());
        let signed = format!("{header}.{body}");
        let signature =
            URL_SAFE_NO_PAD.encode(registry_platform_crypto::sign(signed.as_bytes(), key).unwrap());
        format!("Bearer {signed}.{signature}")
    }
}

#[tokio::test]
async fn a_token_from_each_configured_issuer_is_verified_under_its_own_rules() {
    use serde_json::json;
    let fixture = RoleIssuers::build(None).await;
    for (auth, scope) in fixture.roles() {
        let first = RoleIssuers::token(
            "at+jwt",
            &fixture.first,
            "https://first.invalid",
            json!({"aud":"first-resource", "client_id":"first-client", "scope":scope}),
        );
        let second = RoleIssuers::token(
            "application/at+jwt",
            &fixture.second,
            "https://second.invalid",
            json!({"aud":"second-resource", "client_id":"second-client", "permissions":scope}),
        );
        assert_eq!(
            auth.authenticate(Some(&first))
                .await
                .unwrap()
                .client
                .as_deref(),
            Some("first-client")
        );
        assert_eq!(
            auth.authenticate(Some(&second))
                .await
                .unwrap()
                .client
                .as_deref(),
            Some("second-client")
        );
    }
}

#[tokio::test]
async fn a_token_naming_one_issuer_signed_by_the_other_is_refused() {
    use registry_platform_authcommon::FailedCheck;
    use serde_json::json;
    let fixture = RoleIssuers::build(None).await;
    for (auth, scope) in fixture.roles() {
        let token = RoleIssuers::token(
            "at+jwt",
            &fixture.first,
            "https://second.invalid",
            json!({"aud":"second-resource", "client_id":"second-client", "permissions":scope}),
        );
        assert_eq!(
            auth.authenticate(Some(&token))
                .await
                .unwrap_err()
                .failed_check(),
            FailedCheck::TokenKey
        );
    }
}

#[tokio::test]
async fn a_token_from_an_unconfigured_issuer_is_refused() {
    use registry_platform_authcommon::FailedCheck;
    use serde_json::json;
    let fixture = RoleIssuers::build(None).await;
    for (auth, scope) in fixture.roles() {
        let token = RoleIssuers::token(
            "at+jwt",
            &fixture.first,
            "https://unconfigured.invalid",
            json!({"aud":"first-resource", "client_id":"first-client", "scope":scope}),
        );
        assert_eq!(
            auth.authenticate(Some(&token))
                .await
                .unwrap_err()
                .failed_check(),
            FailedCheck::TokenIssuer
        );
    }
}

#[tokio::test]
async fn a_jwt_typed_token_is_admitted_when_the_issuer_states_it() {
    use serde_json::json;
    let fixture = RoleIssuers::build(Some("JWT")).await;
    for (auth, scope) in fixture.roles() {
        let token = RoleIssuers::token(
            "JWT",
            &fixture.second,
            "https://second.invalid",
            json!({"aud":"second-resource", "client_id":"second-client", "permissions":scope}),
        );
        assert!(auth.authenticate(Some(&token)).await.is_ok());
    }
}

#[tokio::test]
async fn a_jwt_typed_token_is_refused_by_default_and_the_log_names_the_setting() {
    use registry_evidence_oid4vp::auth::AuthError;
    use serde_json::json;
    let fixture = RoleIssuers::build(None).await;
    for (auth, scope) in fixture.roles() {
        let token = RoleIssuers::token(
            "JWT",
            &fixture.second,
            "https://second.invalid",
            json!({"aud":"second-resource", "client_id":"second-client", "permissions":scope}),
        );
        let AuthError::Caller(note) = auth.authenticate(Some(&token)).await.unwrap_err() else {
            panic!("expected a caller refusal");
        };
        assert!(note.remedy.unwrap().contains("accessTokenType"));
    }
}

#[tokio::test]
async fn an_id_token_is_refused_whether_or_not_jwt_is_admitted() {
    use registry_platform_authcommon::FailedCheck;
    use serde_json::json;
    for accepted_type in [None, Some("JWT")] {
        let fixture = RoleIssuers::build(accepted_type).await;
        for (auth, scope) in fixture.roles() {
            let token = RoleIssuers::token(
                "JWT",
                &fixture.second,
                "https://second.invalid",
                json!({"aud":"second-resource", "client_id":"second-client", "permissions":scope, "nonce":"id-token-marker"}),
            );
            assert_eq!(
                auth.authenticate(Some(&token))
                    .await
                    .unwrap_err()
                    .failed_check(),
                FailedCheck::TokenType
            );
        }
    }
}

#[tokio::test]
async fn each_removed_member_names_its_place_in_the_issuer_entry() {
    let harness = Harness::new(&Options::default()).await;
    let original = std::fs::read_to_string(&harness.config_path).unwrap();
    for role in ["applicantTokens", "evidenceCredentials"] {
        let mut members = vec![
            ("issuer", "https://legacy.invalid"),
            ("audience", "legacy"),
            ("jwksSource", "{type: discovery}"),
            ("allowInsecureHttp", "false"),
            ("algorithms", "[ES256]"),
            ("maximumTokenLifetimeSeconds", "300"),
        ];
        if role == "evidenceCredentials" {
            members.push(("allowedClient", "legacy"));
        }
        for (member, value) in members {
            let source = original.replace(
                &format!("{role}:\n"),
                &format!("{role}:\n  {member}: {value}\n"),
            );
            std::fs::write(&harness.config_path, source).unwrap();
            let report = check_file(&harness.config_path, false, PRODUCTION);
            let pointer = format!("/{role}/{member}");
            let replacement = format!("{role}.issuers.ISSUER_ID");
            assert!(
                report.diagnostics.iter().any(|diagnostic| {
                    diagnostic.path == pointer && diagnostic.suggested_action.contains(&replacement)
                }),
                "{role}.{member} must name {replacement}"
            );
        }
    }
}

#[tokio::test]
async fn an_unrestricted_applicant_entry_drops_another_entrys_listed_client() {
    let fixture = RoleIssuers::with_first_clients(None, "unrestricted").await;
    let token = RoleIssuers::token(
        "at+jwt",
        &fixture.first,
        "https://first.invalid",
        serde_json::json!({"aud":"first-resource", "client_id":"second-client", "scope":"oid4vp:create-session"}),
    );
    let principal = fixture.applicant.authenticate(Some(&token)).await.unwrap();
    assert!(principal.client.is_none());
    assert_eq!(principal.subject.as_deref(), Some("caller"));
}

#[tokio::test]
async fn an_identity_only_credential_names_the_actor_kind_check() {
    let fixture = RoleIssuers::build(None).await;
    for (auth, _) in fixture.roles() {
        let token = RoleIssuers::token(
            "at+jwt",
            &fixture.first,
            "https://first.invalid",
            serde_json::json!({"aud":"first-resource", "client_id":"first-client", "scope":"openid profile"}),
        );
        assert_eq!(
            auth.authenticate(Some(&token))
                .await
                .unwrap_err()
                .failed_check(),
            registry_platform_authcommon::FailedCheck::ActorKind
        );
    }
}

#[tokio::test]
async fn a_test_issuer_entry_requires_development_posture() {
    let harness = Harness::new(&Options::default()).await;
    let applicant = caller_issuer("first", "https://issuer.invalid", Some("[portal]"))
        .lines()
        .map(|line| {
            if line.contains("jwksSource:") {
                "      jwksSource: {type: test-issuer, documentRef: 'secret:file/issuer.jwks.json'}"
            } else {
                line
            }
        })
        .collect::<Vec<_>>()
        .join(
            "
",
        )
        + "
";
    let evidence = caller_issuer("first", "https://issuer.invalid", Some("[evidence]"));
    write_issuer_sets(&harness, &applicant, &evidence);
    let production = Oid4vpConfig::load(&harness.config_path, PRODUCTION).unwrap_err();
    assert!(production.diagnostics().iter().any(|diagnostic| {
        diagnostic.code == "platform.posture.test-issuer"
            && diagnostic
                .path
                .starts_with("/applicantTokens/issuers/first/jwksSource")
    }));
    let development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    Oid4vpConfig::load(&harness.config_path, development).unwrap();
}

#[cfg(target_os = "linux")]
#[tokio::test]
async fn check_returns_an_operational_failure_when_the_report_cannot_be_written() {
    let harness = Harness::new(&Options::default()).await;
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(&harness.config_path)
        .stdout(sink)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("the check report could not be written")
    );
    let refused =
        std::fs::read_to_string(&harness.config_path).unwrap() + "\nunknownMember: true\n";
    std::fs::write(&harness.config_path, refused).unwrap();
    let sink = std::fs::OpenOptions::new()
        .write(true)
        .open("/dev/full")
        .unwrap();
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args(["check", "--format", "human", "--runtime-config"])
        .arg(&harness.config_path)
        .stderr(sink)
        .output()
        .unwrap();
    assert_eq!(output.status.code(), Some(3));
}

#[tokio::test]
async fn a_deferred_scope_claim_is_absent_from_explicit_settings() {
    let harness = Harness::new(&Options::default()).await;
    let applicant = caller_issuer(
        "first",
        "https://issuer.invalid",
        Some("\"${UNSET_APPLICANT_CLIENTS}\""),
    ) + "      scopeClaim: \"${UNSET_APPLICANT_SCOPE_CLAIM}\"\n"
        + "      accessTokenType: \"${UNSET_APPLICANT_TOKEN_TYPE}\"\n"
        + "      actorKind: \"${UNSET_APPLICANT_ACTOR_KIND}\"\n";
    let evidence = caller_issuer("first", "https://issuer.invalid", Some("[evidence]"));
    write_issuer_sets(&harness, &applicant, &evidence);
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args(["check", "--format", "json", "--runtime-config"])
        .arg(&harness.config_path)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(report["explicitProductionSettings"], serde_json::json!([]));
    assert_eq!(report["diagnostics"], serde_json::json!([]));

    let with_env = std::process::Command::new(env!("CARGO_BIN_EXE_evidence-oid4vp"))
        .args([
            "check",
            "--format",
            "json",
            "--environment",
            "--runtime-config",
        ])
        .arg(&harness.config_path)
        .output()
        .unwrap();
    assert!(!with_env.status.success());
    let env_report: serde_json::Value = serde_json::from_slice(&with_env.stdout).unwrap();
    for pointer in [
        "/applicantTokens/issuers/first/allowedClients",
        "/applicantTokens/issuers/first/scopeClaim",
        "/applicantTokens/issuers/first/accessTokenType",
        "/applicantTokens/issuers/first/actorKind",
    ] {
        assert!(
            env_report["diagnostics"]
                .as_array()
                .unwrap()
                .iter()
                .any(|diagnostic| {
                    diagnostic["code"] == "config.substitution" && diagnostic["path"] == pointer
                }),
            "expected config.substitution at {pointer}: {env_report}"
        );
    }
}

#[tokio::test]
async fn startup_names_the_remedy_when_the_policy_refuses_the_issuer_or_declared_keys() {
    for (issuer, jwks_source, endpoint) in [
        (
            "https://169.254.169.254",
            "{type: discovery}",
            "issuer endpoint",
        ),
        (
            "https://issuer.invalid",
            "{type: uri, uri: https://169.254.169.254/keys}",
            "configured JWKS endpoint",
        ),
    ] {
        let harness = Harness::new(&Options::default()).await;
        let entry = format!(
            "    first:\n      issuer: {issuer}\n      audience: resource\n      jwksSource: {jwks_source}\n      allowedClients: [portal]\n"
        );
        write_issuer_sets(&harness, &entry, &entry);
        let error = harness
            .try_service()
            .await
            .expect_err("the issuer network policy refuses the endpoint");
        let diagnostic = error.diagnostic();
        assert_eq!(diagnostic.code, "evidence.oid4vp.issuer-unavailable");
        assert_eq!(diagnostic.path, "/applicantTokens/issuers/first/jwksSource");
        assert!(
            diagnostic.message.contains(&format!(
                "{endpoint} refused by the issuer network policy: cloud metadata addresses are never fetched"
            )),
            "{}",
            diagnostic.message
        );
        assert!(!diagnostic.message.contains("169.254.169.254"));
        assert!(!diagnostic.suggested_action.contains("169.254.169.254"));
    }
}
