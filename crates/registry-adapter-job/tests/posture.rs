// SPDX-License-Identifier: Apache-2.0

use std::process::Command;

fn private_fixture_directory() -> std::io::Result<tempfile::TempDir> {
    use std::os::unix::fs::PermissionsExt as _;
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir_in(std::env::temp_dir().canonicalize()?)
}

#[test]
fn job_host_logs_posture_before_refusing_a_missing_store() {
    let directory = private_fixture_directory().unwrap();
    let runtime = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    std::fs::write(
        &runtime,
        format!(
            "apiVersion: {}\nkind: {}\nid: lane-test\nendpoints: []\n",
            registry_adapter_core::ADAPTER_JOB_RUNTIME_API_VERSION,
            registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND,
        ),
    )
    .unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_adapter-job"))
        .arg("init-store")
        .arg("--runtime")
        .arg(&runtime)
        .args(["--posture", "development"])
        .env_remove("REGISTRY_STACK_POSTURE")
        .output()
        .unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(!output.status.success(), "{stderr}");
    let fields = stderr
        .lines()
        .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
        .find(|line| line["fields"]["message"] == "posture declared")
        .unwrap_or_else(|| panic!("startup did not log posture: {stderr}"));
    assert_eq!(fields["fields"]["posture"], "development");
    assert_eq!(fields["fields"]["posture_source"], "flag");
}

#[test]
fn job_store_reuses_the_shared_transport_rule() {
    use registry_adapter_engine::job_sources::JobRuntimeConfig;
    use registry_platform_config::{
        DeclaredPosture, Posture, PostureSource, RuntimeConfigLoader, RuntimeEnvelope,
        SecretProvider, SecretResolver,
    };
    use std::os::unix::fs::PermissionsExt;

    let mut development = DeclaredPosture {
        posture: Posture::Development,
        source: PostureSource::Flag,
    };
    let api_version = registry_adapter_core::ADAPTER_JOB_RUNTIME_API_VERSION;
    let kind = registry_adapter_core::ADAPTER_JOB_RUNTIME_KIND;
    let yaml = |transport, extra| {
        format!(
            "apiVersion: {api_version}\nkind: {kind}\nid: lane-test\nendpoints: []\nstore:\n  runtimeUrlRef: secret:file/job-db\n  transport: {transport}\n{extra}"
        )
    };
    let directory = private_fixture_directory().unwrap();
    let root = directory.path().canonicalize().unwrap();
    let file = root.join("job-db");
    std::fs::write(&file, "postgresql://test@10.0.0.5/job").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let resolver = SecretResolver::new([SecretProvider::File], root.clone()).unwrap();
    let envelope = RuntimeEnvelope { api_version, kind };

    let parsed = RuntimeConfigLoader::new(envelope, development)
        .parse_str::<JobRuntimeConfig>(&yaml("private-network-plaintext", ""), |_| None)
        .unwrap();
    assert!(registry_adapter_job::store::build_pool_in_posture(
        parsed.config.store.as_ref().unwrap(),
        &resolver,
        parsed.development.as_ref(),
    )
    .is_ok());

    development.posture = Posture::Production;
    let production = RuntimeConfigLoader::new(envelope, development);
    let error = production
        .parse_str::<JobRuntimeConfig>(&yaml("private-network-plaintext", ""), |_| None)
        .unwrap_err();
    assert!(error.diagnostics().iter().any(|diagnostic| diagnostic.code
        == "platform.posture.database-private-plaintext"
        && diagnostic.path == "/store/transport"));

    let parsed = production
        .parse_str::<JobRuntimeConfig>(&yaml("loopback-plaintext", ""), |_| None)
        .unwrap();
    let error =
        registry_adapter_job::store::build_pool(parsed.config.store.as_ref().unwrap(), &resolver)
            .unwrap_err();
    // Failure messages are fixed text: the store error comes from the
    // credential-resolving flow, so it is never formatted into test output.
    let message = error.to_string();
    assert!(
        message.contains("platform.database.transport-host-mismatch"),
        "the store refusal does not carry platform.database.transport-host-mismatch"
    );
    assert!(
        message.contains("store.transport"),
        "the store refusal does not name the authored store.transport field"
    );
    assert!(
        !message.contains("write database.transport"),
        "the store refusal names database.transport instead of store.transport"
    );

    let write_private = |path: &std::path::Path, text: String| {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };

    let facade_database_path = root.join("facade-database-runtime.yaml");
    write_private(
        &facade_database_path,
        format!(
            "apiVersion: {api_version}\nkind: {kind}\nid: lane-test\nendpoints: []\ndatabase:\n  testOnlyPlaintext: true\n"
        ),
    );
    let error = JobRuntimeConfig::load(&facade_database_path).unwrap_err();
    assert!(
        error
            .diagnostics()
            .iter()
            .any(|finding| finding.code == "config.unknown-key" && finding.path == "/database")
            && error.diagnostics().iter().all(|finding| {
                finding.code != "config.removed-key"
                    && !finding.suggested_action.contains("database.transport")
            }),
        "job runtime must reject database at /database without mislabeling a removed key"
    );

    let retired_path = root.join("retired-runtime.yaml");
    let canary = "SYNTHETIC_JOB_STORE_CANARY";
    for (label, transport, scalar) in [
        (
            "loopback/canary",
            "  transport: loopback-plaintext\n",
            canary,
        ),
        ("omitted/true", "", "true"),
    ] {
        let text = format!(
            "apiVersion: {api_version}\nkind: {kind}\nid: lane-test\nendpoints: []\nstore:\n  runtimeUrlRef: secret:env/JOB_DB\n{transport}  testOnlyPlaintext: {scalar}\n"
        );
        let expected_line = text.lines().count();
        write_private(&retired_path, text);
        let error = JobRuntimeConfig::load_in_posture(&retired_path, development).unwrap_err();
        let rendered = format!("{error:?} {error}");
        assert!(!rendered.contains(canary), "{label}: canary leaked");
        let finding = error
            .diagnostics()
            .iter()
            .find(|finding| finding.path == "/store/testOnlyPlaintext")
            .unwrap_or_else(|| panic!("{label}: missing /store/testOnlyPlaintext diagnostic"));
        assert!(
            finding.code == "config.removed-key"
                && finding.suggested_action.contains("store.transport")
                && finding.source.as_ref().is_some_and(|source| {
                    source.line == Some(expected_line) && source.column == Some(3)
                }),
            "{label}: unexpected removed-key diagnostic code, guidance, or source position"
        );
        assert!(
            [canary, "database."].iter().all(|forbidden| {
                !finding.message.contains(forbidden)
                    && !finding.suggested_action.contains(forbidden)
            }),
            "{label}: diagnostic leaked canary or mislabeled database path"
        );
    }
}

#[cfg(all(feature = "job-file", feature = "direct-breg"))]
#[test]
fn job_check_enforces_and_lists_the_posture() {
    use std::os::unix::fs::PermissionsExt as _;

    let base = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/fixtures/corpus/base-job");
    let directory = private_fixture_directory().unwrap();
    let runtime = directory
        .path()
        .canonicalize()
        .unwrap()
        .join("runtime.yaml");
    let yaml = std::fs::read_to_string(base.join("job-runtime.yaml")).unwrap();
    let destination = "
destinations:
  breg-test:
    type: direct-breg
    baseUrl: http://127.0.0.1:9
    tokenEndpoint: http://127.0.0.1:9/token
    clientAssertionAudience: http://127.0.0.1:9
    clientId: ingestion
    scopes: [registry:write]
    resource: urn:example:registry
    privateKeyRef: secret:env/JOB_PRIVATE_KEY
    attemptTimeoutMilliseconds: 1000
";
    let run = |flag: Option<&str>, environment: Option<&str>| {
        let mut command = Command::new(env!("CARGO_BIN_EXE_adapter-job"));
        command
            .arg("check")
            .arg(base.join("job.yaml"))
            .arg("--pack")
            .arg(base.join("pack.yaml"))
            .arg("--runtime")
            .arg(&runtime);
        command.env_remove("REGISTRY_STACK_POSTURE");
        if let Some(flag) = flag {
            command.args(["--posture", flag]);
        }
        if let Some(environment) = environment {
            command.env("REGISTRY_STACK_POSTURE", environment);
        }
        command.output().unwrap()
    };
    std::fs::write(&runtime, format!("{yaml}{destination}store:\n  runtimeUrlRef: secret:env/JOB_DB\n  transport: private-network-plaintext\n")).unwrap();
    std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600)).unwrap();
    for flag in [None, Some("production")] {
        let output = run(flag, None);
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        for expected in [
            "platform.posture.database-private-plaintext",
            "/store/transport",
            "store.transport selects an unencrypted connection to a private network; it is accepted only when the process declares development",
            "Write store.transport: verified-tls, and give the database a certificate the runtime trusts.",
            "REGISTRY_STACK_POSTURE=development",
            "--posture development",
        ] {
            assert!(stderr.contains(expected), "{stderr}");
        }
    }
    for (flag, environment) in [(Some("development"), None), (None, Some("development"))] {
        let output = run(flag, environment);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
        assert_eq!(
            report["posture"],
            serde_json::json!({
                "value": "development",
                "source": if flag.is_some() { "flag" } else { "environment" }
            })
        );
        assert_eq!(
            report["developmentSettings"],
            serde_json::json!([{
                "code": "platform.posture.database-private-plaintext",
                "pointer": "/store/transport"
            }])
        );
        assert_eq!(
            report["explicitProductionSettings"],
            serde_json::json!([{
                "code": "adapter.posture.anonymous-https",
                "pointer": "/endpoints/0/anonymousHttps"
            }])
        );
    }
    std::fs::write(&runtime, format!("{yaml}{destination}store:\n  runtimeUrlRef: secret:env/JOB_DB\n  transport: loopback-plaintext\n")).unwrap();
    let output = run(None, None);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(
        report["posture"],
        serde_json::json!({"value": "production", "source": "default"})
    );
    let canary = "SYNTHETIC_JOB_CLI_CANARY";
    for (label, transport, scalar) in [
        ("omitted/false", "", "false"),
        (
            "loopback/canary",
            "  transport: loopback-plaintext\n",
            canary,
        ),
    ] {
        let text = format!(
            "{yaml}{destination}store:\n  runtimeUrlRef: secret:env/JOB_DB\n{transport}  testOnlyPlaintext: {scalar}\n"
        );
        let expected_line = text.lines().count();
        std::fs::write(&runtime, text).unwrap();
        let output = run(None, None);
        let stdout = String::from_utf8(output.stdout).unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(
            output.status.code() == Some(1) && stdout.is_empty(),
            "{label}: expected exit 1 with empty stdout"
        );
        assert!(
            !stdout.contains(canary) && !stderr.contains(canary) && !stderr.contains("database."),
            "{label}: refusal leaked canary or mislabeled database path"
        );
        let position = format!("{}:{expected_line}:3", runtime.display());
        for expected in [
            "config.removed-key",
            "/store/testOnlyPlaintext",
            "store.transport",
            position.as_str(),
        ] {
            assert!(
                stderr.contains(expected),
                "{label}: stderr missing {expected}"
            );
        }
    }
}

#[test]
fn job_init_store_refuses_the_retired_plaintext_key() {
    use registry_adapter_engine::job_sources::JobRuntimeConfig;
    use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
    use std::os::unix::fs::PermissionsExt as _;

    const CANARY: &str = "SYNTHETIC_JOB_INIT_STORE_CANARY";
    const SQL_TOKENS: [&str; 6] = [
        "CREATE TABLE",
        "CREATE ROLE",
        "CREATE DATABASE",
        "ALTER TABLE",
        "GRANT ",
        "INSERT INTO",
    ];
    const RUNTIME_ENV: &str = "UNAVAILABLE_JOB_INIT_STORE_RUNTIME_URL";
    const MIGRATION_ENV: &str = "UNAVAILABLE_JOB_INIT_STORE_MIGRATION_URL";

    let base_yaml = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/adapter/fixtures/corpus/base-job/job-runtime.yaml"),
    )
    .expect("read base job runtime fixture");
    let directory = private_fixture_directory().expect("private fixture directory");
    let runtime = directory
        .path()
        .canonicalize()
        .expect("canonical fixture directory")
        .join("runtime.yaml");
    let production = DeclaredPosture {
        posture: Posture::Production,
        source: PostureSource::Default,
    };

    for (label, store_body, retired_line) in [
        (
            "split-role/omitted/false",
            format!(
                "store:\n  runtimeUrlRef: secret:env/{RUNTIME_ENV}\n  migrationUrlRef: secret:env/{MIGRATION_ENV}\n"
            ),
            "  testOnlyPlaintext: false\n".to_owned(),
        ),
        (
            "single-role/loopback/canary",
            format!(
                "store:\n  runtimeUrlRef: secret:env/{RUNTIME_ENV}\n  transport: loopback-plaintext\n"
            ),
            format!("  testOnlyPlaintext: {CANARY}\n"),
        ),
    ] {
        // Control: the same fixture with unavailable secret refs loads cleanly
        // under trusted ownership before adding the retired key.
        let control_text = format!("{base_yaml}{store_body}");
        std::fs::write(&runtime, &control_text).expect("write control runtime fixture");
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600))
            .expect("private runtime fixture permissions");
        assert!(
            JobRuntimeConfig::load_trusted(&runtime, production).is_ok(),
            "{label}: control fixture must load before adding the retired key"
        );

        let retired_text = format!("{control_text}{retired_line}");
        let expected_line = retired_text.lines().count();
        std::fs::write(&runtime, &retired_text).expect("write retired runtime fixture");
        std::fs::set_permissions(&runtime, std::fs::Permissions::from_mode(0o600))
            .expect("private runtime fixture permissions");

        let output = Command::new(env!("CARGO_BIN_EXE_adapter-job"))
            .arg("init-store")
            .arg("--runtime")
            .arg(&runtime)
            .env_remove("REGISTRY_STACK_POSTURE")
            .env_remove(RUNTIME_ENV)
            .env_remove(MIGRATION_ENV)
            .output()
            .expect("execute adapter-job init-store");
        let Ok(stdout) = std::str::from_utf8(&output.stdout) else {
            panic!("{label}: stdout must be UTF-8");
        };
        let Ok(stderr) = std::str::from_utf8(&output.stderr) else {
            panic!("{label}: stderr must be UTF-8");
        };

        assert!(
            output.status.code() == Some(1) && stdout.is_empty(),
            "{label}: expected exit 1 with empty stdout"
        );
        for forbidden in [
            CANARY,
            "database.",
            "config.unknown-key",
            "posture declared",
            "could not connect",
            "migration failed",
            "split-role initialization",
            "secret resolver",
        ]
        .into_iter()
        .chain(SQL_TOKENS)
        {
            assert!(
                !stdout.contains(forbidden) && !stderr.contains(forbidden),
                "{label}: init-store refusal leaked SQL, synthetic input, or a wrong failure path"
            );
        }

        let position = format!("{}:{expected_line}:3", runtime.display());
        for expected in [
            "adapter-job: the runtime config was refused:",
            "config.removed-key",
            "/store/testOnlyPlaintext",
            "`testOnlyPlaintext` is no longer accepted",
            "store.transport",
            position.as_str(),
        ] {
            assert!(
                stderr.contains(expected),
                "{label}: stderr missing expected diagnostic contract text"
            );
        }
    }
}
