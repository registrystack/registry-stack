// SPDX-License-Identifier: Apache-2.0

//! Run this target explicitly with `--features postgres-test` and the
//! disposable verified-TLS fixture named by PROVISION_TEST_DATABASE_URL
//! (superuser) and PROVISION_TEST_DATABASE_CA (PEM file). ADAPTER_JOB_BIN
//! names the adapter-job binary built from the same checkout.
#![cfg(feature = "postgres-test")]

#[path = "../../registry-adapter-job/tests/support/fixture_receiver.rs"]
mod fixture_receiver;
#[path = "../../registry-adapter-job/tests/support/job_fixture.rs"]
mod job_fixture;

use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::process::Command;

use fixture_receiver::{FixtureReceiver, Scripted};
use job_fixture::{reply_page, reply_page_end, Edits, JobFixture, PAGE_SCRIPT};
use registry_platform_provision::test_support::{connect_verified, provision_test_env};
use serde_json::{json, Value};
use uuid::Uuid;

fn private_file(path: &Path, bytes: impl AsRef<[u8]>) {
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

async fn run_output(binary: std::ffi::OsString, arguments: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(binary)
            .args(arguments)
            .env_remove("REGISTRY_STACK_POSTURE")
            .output()
            .unwrap()
    })
    .await
    .unwrap()
}

async fn run(binary: std::ffi::OsString, arguments: Vec<String>) -> Value {
    let output = run_output(binary, arguments).await;
    assert!(
        output.status.success(),
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[tokio::test]
async fn provision_then_initialize_and_run_with_split_roles() {
    let job = std::env::var_os("ADAPTER_JOB_BIN")
        .expect("ADAPTER_JOB_BIN names the built adapter-job binary");
    let ctl = std::ffi::OsString::from(env!("CARGO_BIN_EXE_adapterctl"));
    let (base_url, ca) = provision_test_env();
    let superuser = connect_verified(&base_url, &ca, None).await;
    let base = registry_platform_provision::admin_config(&base_url, Some(&ca)).unwrap();
    let suffix = Uuid::new_v4().simple().to_string();
    let owner = format!("job_owner_{suffix}");
    let migration = format!("job_mig_{suffix}");
    let runtime_role = format!("job_rt_{suffix}");
    let database = format!("job_db_{suffix}");
    let owner_password = Uuid::new_v4().simple().to_string();
    let migration_password = Uuid::new_v4().simple().to_string();
    let runtime_password = Uuid::new_v4().simple().to_string();
    superuser
        .batch_execute(&format!(
            "CREATE ROLE {owner} LOGIN PASSWORD '{owner_password}' NOSUPERUSER CREATEROLE CREATEDB"
        ))
        .await
        .unwrap();

    let url = |role: &str, password: &str, database: &str| {
        format!(
            "postgresql://{role}:{password}@{}:{}/{database}",
            base.host(),
            base.port()
        )
    };
    let runtime_url = url(&runtime_role, &runtime_password, &database);
    let fixture = JobFixture::start(
        PAGE_SCRIPT,
        vec![(200, reply_page()), (200, reply_page_end())],
        Edits::Ordered,
    )
    .await;
    let secrets = fixture.runtime.parent().unwrap().join("secrets");
    std::fs::create_dir(&secrets).unwrap();
    std::fs::set_permissions(&secrets, std::fs::Permissions::from_mode(0o700)).unwrap();
    private_file(&secrets.join("runtime-url"), &runtime_url);
    private_file(
        &secrets.join("migration-url"),
        url(&migration, &migration_password, &database),
    );
    private_file(&secrets.join("ca.pem"), &ca);
    let admin_file = secrets.join("admin-url");
    private_file(
        &admin_file,
        format!(
            "{}?sslmode=verify-full",
            url(&owner, &owner_password, "postgres")
        ),
    );

    let mut document: Value =
        serde_json::from_slice(&std::fs::read(&fixture.runtime).unwrap()).unwrap();
    document["secretProviders"] = json!({"file": {"root": secrets}});
    document["store"] = json!({
        "runtimeUrlRef": "secret:file/runtime-url",
        "migrationUrlRef": "secret:file/migration-url",
        "caBundleRef": "secret:file/ca.pem",
    });
    private_file(&fixture.runtime, serde_json::to_vec(&document).unwrap());
    let runtime = fixture.runtime.to_str().unwrap();
    let provision = [
        "--format",
        "json",
        "job",
        "provision",
        "--runtime-config",
        runtime,
        "--admin-url-file",
        admin_file.to_str().unwrap(),
    ]
    .map(str::to_owned)
    .to_vec();
    let first = run(ctl.clone(), provision.clone()).await;
    let again = run(ctl, provision).await;
    for report in [&first, &again] {
        assert_eq!(report["status"], "complete", "{report}");
        assert_eq!(report["executed"], true);
        assert_eq!(report["roleMode"], "split");
        assert_eq!(report["database"], database);
        for password in [&owner_password, &migration_password, &runtime_password] {
            assert!(!report.to_string().contains(password.as_str()));
        }
    }
    let first_statements = first["statements"].as_array().unwrap();
    let repeated_statements = again["statements"].as_array().unwrap();
    assert_eq!(first_statements.len(), repeated_statements.len());
    assert!(first_statements
        .iter()
        .any(|statement| statement["outcome"] == "created"));
    for (first, repeated) in first_statements.iter().zip(repeated_statements) {
        assert_eq!(first["step"], repeated["step"]);
        if first["outcome"] == "created" {
            assert_eq!(repeated["outcome"], "present");
        } else {
            assert_eq!(first["outcome"], repeated["outcome"]);
        }
    }

    let init_args = || {
        ["init-store", "--runtime", runtime]
            .map(str::to_owned)
            .to_vec()
    };
    for (member, name) in [
        ("runtimeUrlRef", "runtime-url"),
        ("migrationUrlRef", "migration-url"),
    ] {
        let secret = secrets.join(name);
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o644)).unwrap();
        let output = run_output(job.clone(), init_args()).await;
        std::fs::set_permissions(&secret, std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!output.status.success() && output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(&format!("store.{member}")), "{stderr}");
        assert!(
            stderr.contains("platform.secret-file.world-readable"),
            "{stderr}"
        );
        assert!(!stderr.contains(&format!("secret:file/{name}")));
        for password in [&migration_password, &runtime_password] {
            assert!(!stderr.contains(password));
        }
    }
    let admin = connect_verified(&base_url, &ca, Some(&database)).await;
    admin.batch_execute(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {migration} IN SCHEMA public GRANT DELETE ON TABLES TO {runtime_role}"
    )).await.unwrap();
    let refused = run_output(job.clone(), init_args()).await;
    admin.batch_execute(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {migration} IN SCHEMA public REVOKE DELETE ON TABLES FROM {runtime_role}"
    )).await.unwrap();
    assert!(!refused.status.success() && refused.stdout.is_empty());
    let stderr = String::from_utf8(refused.stderr).unwrap();
    assert!(
        stderr.contains("correct the runtime role's job store table grants"),
        "{stderr}"
    );
    let absent: bool = admin
        .query_one(
            "SELECT to_regclass('public.adapter_job_schema_migrations') IS NULL
            AND to_regclass('public.adapter_job_items') IS NULL
            AND to_regclass('public.adapter_job_state') IS NULL",
            &[],
        )
        .await
        .unwrap()
        .get(0);
    assert!(
        absent,
        "the failed initialization committed part of the schema"
    );

    // A CA bundle is a public document: a world-readable one is read.
    let ca_file = secrets.join("ca.pem");
    std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let (first, second) =
        tokio::join!(run(job.clone(), init_args()), run(job.clone(), init_args()));
    std::fs::set_permissions(&ca_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert_eq!(first["ok"], true);
    assert_eq!(second["ok"], true);

    for (change, restore, diagnostic) in [
        (
            format!(
                "GRANT DELETE ON public.adapter_job_state TO {runtime_role};
                     REVOKE UPDATE ON public.adapter_job_state FROM {runtime_role}"
            ),
            format!(
                "REVOKE DELETE ON public.adapter_job_state FROM {runtime_role};
                     GRANT UPDATE ON public.adapter_job_state TO {runtime_role}"
            ),
            "correct the runtime role's job store table grants",
        ),
        (
            format!("ALTER TABLE public.adapter_job_state OWNER TO {owner}"),
            format!("ALTER TABLE public.adapter_job_state OWNER TO {migration}"),
            "make the migration role the owner",
        ),
        (
            format!("GRANT {runtime_role} TO {migration}"),
            format!("REVOKE {runtime_role} FROM {migration}"),
            "remove unexpected runtime privileges or role memberships",
        ),
    ] {
        admin.batch_execute(&change).await.unwrap();
        let output = run_output(job.clone(), init_args()).await;
        let has_update: bool = admin
            .query_one(
                "SELECT has_table_privilege($1::text, 'public.adapter_job_state', 'UPDATE')",
                &[&runtime_role],
            )
            .await
            .unwrap()
            .get(0);
        admin.batch_execute(&restore).await.unwrap();
        assert!(!output.status.success(), "initialization accepted {change}");
        assert!(output.stdout.is_empty());
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert!(stderr.contains(diagnostic), "{stderr}");
        if change.starts_with("GRANT DELETE") {
            assert!(
                !has_update,
                "the failed initialization committed a partial grant"
            );
        }
    }
    drop(admin);
    // Only init-store needs the migration credential in a split deployment.
    let mut serve_document = document;
    serve_document["store"]["migrationUrlRef"] = json!("secret:file/unavailable-to-runtime");
    private_file(
        &fixture.runtime,
        serde_json::to_vec(&serve_document).unwrap(),
    );
    let destination = FixtureReceiver::start(vec![Scripted::Acknowledge { run_id: None }; 2]).await;
    let pass = run(
        job,
        [
            "pass",
            fixture.job.to_str().unwrap(),
            "--pack",
            fixture.pack.to_str().unwrap(),
            "--runtime",
            runtime,
            "--fixture",
            "--fixture-url",
            &destination.url,
        ]
        .map(str::to_owned)
        .to_vec(),
    )
    .await;
    assert_eq!(pass["itemsRead"], 2, "{pass}");
    assert_eq!(destination.requests().len(), 2);

    let session = connect_verified(&runtime_url, &ca, None).await;
    let row = session
        .query_one(
            "SELECT has_schema_privilege('public', 'CREATE'),
                has_table_privilege('adapter_job_schema_migrations', 'SELECT'),
                has_table_privilege('adapter_job_schema_migrations', 'INSERT'),
                has_table_privilege('adapter_job_schema_migrations', 'UPDATE'),
                has_table_privilege('adapter_job_items', 'DELETE'),
                has_table_privilege('adapter_job_state', 'DELETE'),
                (SELECT count(*) FROM adapter_job_items WHERE status = 'acknowledged')",
            &[],
        )
        .await
        .unwrap();
    assert!(
        !row.get::<_, bool>(0),
        "runtime cannot create schema objects"
    );
    assert!(
        row.get::<_, bool>(1),
        "runtime can verify the schema version"
    );
    for index in 2..6 {
        assert!(
            !row.get::<_, bool>(index),
            "unexpected runtime grant at index {index}"
        );
    }
    assert_eq!(row.get::<_, i64>(6), 2);
    drop(session);

    for statement in [
        format!("DROP DATABASE {database} WITH (FORCE)"),
        format!("DROP ROLE {runtime_role}"),
        format!("DROP ROLE {migration}"),
        format!("DROP ROLE {owner}"),
    ] {
        superuser.batch_execute(&statement).await.unwrap();
    }
}
