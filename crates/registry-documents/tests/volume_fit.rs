// SPDX-License-Identifier: Apache-2.0

//! One volume-fit measurement of database storage against the database
//! `DOCUMENTS_TEST_DATABASE_URL` names, with `pg_dump` and `pg_restore`
//! from `PATH`.
//!
//! The measurement is something an operator runs to size a deployment, not
//! verification, so it is ignored and never part of a test run. It places
//! `DOCUMENTS_VOLUME_COUNT` documents (default 1000) of
//! `DOCUMENTS_VOLUME_BYTES` bytes each (default 262144) into custody
//! through the runtime's own router: each one is reserved by the owning
//! system under `citizen-delivery`, uploaded, and approved by the served
//! verification worker, so the store holds exactly the rows and bytes the
//! HTTP path writes. Only the socket is skipped. The content is
//! incompressible, the worst case for both the table and the dump, as a
//! compressed PDF nearly is.
//!
//! It then reads the size of the suite's schema, times a custom-format
//! `pg_dump` of it, times a `pg_restore` of that dump into a fresh
//! database, and prints one JSON line. It drops the fresh database and its
//! own schema before it ends, so a run leaves nothing behind but what it
//! printed. The connection's password reaches `pg_dump` and `pg_restore`
//! through their environment, never their command line.

mod support;

use std::time::Instant;

use axum::body::Body;
use futures::StreamExt as _;
use registry_documents::runtime::prepare_with_verifier;
use support::{
    libpq, reservation, succeed, Api, Deployment, FakeVerifier, APP, APPROVE, DATABASE_STORAGE,
    DISABLED_VERIFIER,
};

const PDF: &str = "application/pdf";
/// Uploads in flight at once.
const CONCURRENCY: usize = 8;
/// Custodians the documents are spread over, so no one custodian reaches
/// the policy's `maximumCustodianBytes`.
const CUSTODIANS: usize = 64;

fn setting(name: &str, default: usize) -> usize {
    match std::env::var(name) {
        Ok(value) => value
            .parse()
            .unwrap_or_else(|_| panic!("{name} is a positive whole number, not {value:?}")),
        Err(std::env::VarError::NotPresent) => default,
        Err(error) => panic!("{name} is unreadable: {error}"),
    }
}

/// `length` bytes of a PDF header followed by xorshift output seeded by
/// `seed`: content neither PostgreSQL nor `pg_dump` can compress.
fn incompressible(length: usize, seed: u64) -> Vec<u8> {
    let mut bytes = b"%PDF-1.7\n".to_vec();
    let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    while bytes.len() < length {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        bytes.extend_from_slice(&state.to_le_bytes());
    }
    bytes.truncate(length);
    bytes
}

async fn place(api: &Api, index: usize, length: usize) {
    let content = incompressible(length, index as u64);
    let custodian = format!("volume-custodian-{}", index % CUSTODIANS);
    let reserved = api
        .reserve(APP, "citizen-delivery", &custodian, &content, PDF)
        .await;
    let (_, _, path) = reservation(&reserved);
    let put = api.put(APP, &path, PDF, Body::from(content)).await;
    assert_eq!(put.status, 200, "{}", String::from_utf8_lossy(&put.body));
}

#[tokio::test]
#[ignore = "measurement: sizes database storage, pg_dump, and pg_restore on demand"]
async fn measure_the_volume_fit_of_database_storage() {
    let count = setting("DOCUMENTS_VOLUME_COUNT", 1000);
    let length = setting("DOCUMENTS_VOLUME_BYTES", 262_144);
    assert!(count > 0 && length > 9, "a measurement needs documents");
    let deployment = Deployment::new(DATABASE_STORAGE, DISABLED_VERIFIER).await;
    deployment.migrate().await;
    let verifier = FakeVerifier::new("volume-fit", APPROVE);
    let prepared = prepare_with_verifier(&deployment.runtime, verifier, support::TEST_POSTURE)
        .await
        .expect("the runtime prepares");
    let api = Api::new(&prepared);

    let started = Instant::now();
    futures::stream::iter(0..count)
        .for_each_concurrent(CONCURRENCY, |index| {
            let api = api.clone();
            async move { place(&api, index, length).await }
        })
        .await;
    let mut verified = 0;
    while verified < count {
        let moved = prepared.verify_due().await;
        assert!(moved > 0, "verification stalled at {verified} of {count}");
        verified += moved;
    }
    let ingest_seconds = started.elapsed().as_secs_f64();
    let ready: i64 = deployment
        .scalar("SELECT count(*) FROM documents_versions WHERE eligibility = 'releasable'")
        .await;
    assert_eq!(ready, i64::try_from(count).unwrap());
    drop(api);
    drop(prepared);

    let schema = deployment.schema.clone();
    let server_version: String = deployment.scalar("SHOW server_version").await;
    let schema_bytes: i64 = deployment
        .scalar(&format!(
            "SELECT sum(pg_total_relation_size(class.oid))::bigint
               FROM pg_class AS class
               JOIN pg_namespace AS namespace ON namespace.oid = class.relnamespace
              WHERE namespace.nspname = '{schema}' AND class.relkind IN ('r', 'm')"
        ))
        .await;
    let contents_bytes: i64 = deployment
        .scalar("SELECT pg_total_relation_size('documents_contents')")
        .await;

    let backup = deployment.path().join("volume.dump");
    let started = Instant::now();
    succeed(
        libpq("pg_dump")
            .args(["--format=custom", "--no-owner", "--no-privileges"])
            .arg(format!("--schema={schema}"))
            .arg("--file")
            .arg(&backup),
        "pg_dump",
    );
    let dump_seconds = started.elapsed().as_secs_f64();
    let dump_bytes = std::fs::metadata(&backup).unwrap().len();

    let restored = format!("{schema}_restored");
    deployment
        .admin
        .batch_execute(&format!("CREATE DATABASE {restored}"))
        .await
        .expect("a fresh database for the restore");
    let started = Instant::now();
    succeed(
        libpq("pg_restore")
            .args(["--no-owner", "--no-privileges", "--exit-on-error"])
            .arg("--dbname")
            .arg(&restored)
            .arg(&backup),
        "pg_restore",
    );
    let restore_seconds = started.elapsed().as_secs_f64();
    let restored_database_bytes: i64 = deployment
        .scalar(&format!("SELECT pg_database_size('{restored}')"))
        .await;

    println!(
        "{}",
        serde_json::json!({
            "postgresqlVersion": server_version,
            "storageBackend": "database",
            "documents": count,
            "documentBytes": length,
            "contentBytes": count * length,
            "ingestSeconds": ingest_seconds,
            "schemaBytes": schema_bytes,
            "contentsTableBytes": contents_bytes,
            "dumpBytes": dump_bytes,
            "dumpSeconds": dump_seconds,
            "restoreSeconds": restore_seconds,
            "restoredDatabaseBytes": restored_database_bytes,
        })
    );

    // Leave nothing behind: the measurement's data is large.
    deployment
        .admin
        .batch_execute(&format!("DROP DATABASE {restored}"))
        .await
        .expect("drop the restored database");
    deployment
        .execute(&format!("DROP SCHEMA {schema} CASCADE"))
        .await;
}
