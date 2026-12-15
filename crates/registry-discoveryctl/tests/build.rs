// SPDX-License-Identifier: Apache-2.0

use std::fs;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use axum::body::Body;
use axum::http::header::CONTENT_TYPE;
use axum::http::{Response, StatusCode};
use axum::routing::get;
use axum::Router;
use registry_discovery::{parse_index, INDEX_FILE};
use registry_discovery_profile::{
    render_description, DiscoveryDescription, ServiceDescription, ServiceKind, ServiceRoles,
    MEDIA_TYPE,
};
use registry_discoveryctl::{package_project, package_project_at, BuildError};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use tempfile::TempDir;

fn declaration(development: bool) -> DeclaredPosture {
    if development {
        DeclaredPosture {
            posture: Posture::Development,
            source: PostureSource::Flag,
        }
    } else {
        DeclaredPosture {
            posture: Posture::Production,
            source: PostureSource::Default,
        }
    }
}
use time::{macros::datetime, OffsetDateTime};

async fn build_project(
    project: &std::path::Path,
    output: &std::path::Path,
    allow_loopback: bool,
) -> Result<registry_discovery::DiscoveryIndex, BuildError> {
    package_project(project, output, declaration(allow_loopback), None)
        .await
        .map(|package| package.index)
}

async fn build_project_at(
    project: &std::path::Path,
    output: &std::path::Path,
    allow_loopback: bool,
    built_at: OffsetDateTime,
) -> Result<registry_discovery::DiscoveryIndex, BuildError> {
    package_project_at(project, output, declaration(allow_loopback), None, built_at)
        .await
        .map(|package| package.index)
}

fn description() -> Vec<u8> {
    let service = ServiceDescription::new(
        "urn:example:service:evidence".into(),
        ServiceKind::Evidence,
        "Example Evidence".into(),
        "Public minimum-disclosure assertions".into(),
        "https://evidence.example.org".into(),
        ServiceRoles {
            publisher_id: Some("urn:example:publisher".into()),
            legal_issuer_id: Some("urn:example:issuer".into()),
            technical_provider_id: Some("urn:example:provider".into()),
            ..ServiceRoles::default()
        },
        vec!["urn:example:jurisdiction".into()],
        vec!["https://registrystack.org/evidence/profile/v1".into()],
        vec!["urn:example:evidence-type:adult-status".into()],
        Vec::new(),
        Vec::new(),
    )
    .expect("service");
    render_description(&DiscoveryDescription::new(vec![service]).expect("description"))
        .expect("render")
}

fn description_with_service_count(count: usize) -> Vec<u8> {
    let services = (0..count)
        .map(|index| {
            ServiceDescription::new(
                format!("urn:s:{index}"),
                ServiceKind::Evidence,
                "S".into(),
                "D".into(),
                "https://e.example".into(),
                ServiceRoles::default(),
                vec!["urn:j".into()],
                vec!["urn:p".into()],
                vec!["urn:e".into()],
                Vec::new(),
                Vec::new(),
            )
            .expect("service")
        })
        .collect();
    render_description(&DiscoveryDescription::new(services).expect("description")).expect("render")
}

async fn provider(
    body: Vec<u8>,
    status: StatusCode,
    counter: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    provider_with_content_encoding(body, status, counter, None).await
}

async fn provider_with_content_encoding(
    body: Vec<u8>,
    status: StatusCode,
    counter: Arc<AtomicUsize>,
    content_encoding: Option<&'static str>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/catalog.jsonld",
        get(move || {
            let body = body.clone();
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                let mut response = Response::builder()
                    .status(status)
                    .header(CONTENT_TYPE, MEDIA_TYPE);
                if let Some(content_encoding) = content_encoding {
                    response = response.header("content-encoding", content_encoding);
                }
                response.body(Body::from(body)).expect("response")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("provider server");
    });
    (format!("http://{address}/catalog.jsonld"), task)
}

async fn any_path_provider(
    body: Vec<u8>,
    counter: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/{*path}",
        get(move || {
            let body = body.clone();
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, MEDIA_TYPE)
                    .body(Body::from(body))
                    .expect("response")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("provider server");
    });
    (format!("http://{address}"), task)
}

async fn provider_with_media_type(
    body: Vec<u8>,
    media_type: &'static str,
    counter: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/catalog.jsonld",
        get(move || {
            let body = body.clone();
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, media_type)
                    .body(Body::from(body))
                    .expect("response")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("provider server");
    });
    (format!("http://{address}/catalog.jsonld"), task)
}

async fn provider_with_duplicate_media_type(
    body: Vec<u8>,
    counter: Arc<AtomicUsize>,
) -> (String, tokio::task::JoinHandle<()>) {
    let app = Router::new().route(
        "/catalog.jsonld",
        get(move || {
            let body = body.clone();
            let counter = Arc::clone(&counter);
            async move {
                counter.fetch_add(1, Ordering::SeqCst);
                Response::builder()
                    .status(StatusCode::OK)
                    .header(CONTENT_TYPE, MEDIA_TYPE)
                    .header(CONTENT_TYPE, MEDIA_TYPE)
                    .body(Body::from(body))
                    .expect("response")
            }
        }),
    );
    let listener = tokio::net::TcpListener::bind(("127.0.0.1", 0))
        .await
        .expect("listener");
    let address = listener.local_addr().expect("address");
    let task = tokio::spawn(async move {
        axum::serve(listener, app).await.expect("provider server");
    });
    (format!("http://{address}/catalog.jsonld"), task)
}

fn authoring_project(catalog_url: &str) -> TempDir {
    let project = TempDir::new().expect("project");
    fs::write(
        project.path().join("origins.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/discovery/origins/v1\nkind: DiscoveryOrigins\norigins:\n  evidence-one:\n    catalogUrl: {catalog_url}\n    profile: registry-discovery-v1\n"
        ),
    )
    .expect("origins");
    fs::create_dir(project.path().join("mappings")).expect("mappings");
    fs::write(
        project.path().join("mappings/adult-status.yaml"),
        "apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1\nkind: DiscoveryEvidenceMapping\nmappingId: urn:example:mapping:adult-status\nmappingAuthorityId: urn:example:authority\nrequirementId: urn:example:requirement:adult-status\njurisdiction: urn:example:jurisdiction\nalternatives:\n  - evidenceTypeListId: urn:example:list:adult-status\n    evidenceTypeIds:\n      - urn:example:evidence-type:adult-status\n",
    )
    .expect("mapping");
    project
}

#[tokio::test]
async fn package_fetches_each_origin_once_and_preserves_semantic_revisions() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(description(), StatusCode::OK, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let first_output = project.path().join("first-package");
    let first = build_project_at(
        project.path(),
        &first_output,
        true,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("first build");
    assert_eq!(
        first.api_version,
        "id.registrystack.org/formats/discovery/index/v1"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_ne!(
        first.origins[0].fetched_at, first.built_at,
        "origin provenance must record its own completed fetch time"
    );
    assert_eq!(
        first.origins[0].fetched_at,
        first.services[0].origin_fetched_at
    );
    assert_eq!(
        parse_index(&fs::read(first_output.join(INDEX_FILE)).expect("index")).expect("valid index"),
        first
    );

    let second_output = project.path().join("second-package");
    let second = build_project_at(
        project.path(),
        &second_output,
        true,
        datetime!(2026-08-15 00:00:00 UTC),
    )
    .await
    .expect("second build");
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    assert_eq!(first.catalog_revision, second.catalog_revision);
    assert_eq!(first.mapping_revision, second.mapping_revision);
    assert_ne!(first.built_at, second.built_at);
    task.abort();
}

#[tokio::test]
async fn record_id_is_pinned_for_a_fixed_origin_and_binding() {
    // The expected value is the SHA-256 of the RFC 8785 form of
    // {"bindingId":"urn:registrystack:discovery:binding:sha256:2f9ccc46...","originId":"evidence-one"},
    // computed outside this crate. A change to the hash input changes every
    // published record id, so it must show up here.
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(description(), StatusCode::OK, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let index = build_project_at(
        project.path(),
        &project.path().join("package"),
        true,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("build");
    assert_eq!(index.services.len(), 1);
    assert_eq!(index.services[0].origin_id, "evidence-one");
    assert_eq!(
        index.services[0].binding_id,
        "urn:registrystack:discovery:binding:sha256:2f9ccc4629c7ea2409d986a9c0ee6e3afe6e63326ca7b1be7d9eb8c69082d96c"
    );
    assert_eq!(
        index.services[0].record_id,
        "urn:registrystack:discovery:record:sha256:046e636fff8b099ad08c28d16d4cd4ad3948156b41c0b62088ec7f65431475b1"
    );
    task.abort();
}

#[tokio::test]
async fn production_package_time_is_captured_after_origin_collection() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(description(), StatusCode::OK, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("package");

    let index = build_project(project.path(), &output, true)
        .await
        .expect("production build");
    let fetched_at = OffsetDateTime::parse(
        &index.origins[0].fetched_at,
        &time::format_description::well_known::Rfc3339,
    )
    .expect("origin fetch timestamp");
    let built_at = OffsetDateTime::parse(
        &index.built_at,
        &time::format_description::well_known::Rfc3339,
    )
    .expect("build timestamp");

    assert!(built_at >= fetched_at);
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    task.abort();
}

#[cfg(unix)]
#[tokio::test]
async fn successful_packages_publish_a_stable_runtime_readable_file_mode() {
    use std::os::unix::fs::PermissionsExt as _;

    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(description(), StatusCode::OK, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("first-package");

    build_project_at(
        project.path(),
        &output,
        true,
        datetime!(2026-08-14 00:00:00 UTC),
    )
    .await
    .expect("initial build");
    assert_eq!(
        fs::metadata(output.join(INDEX_FILE))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );

    let output = project.path().join("second-package");
    build_project_at(
        project.path(),
        &output,
        true,
        datetime!(2026-08-15 00:00:00 UTC),
    )
    .await
    .expect("replacement build");
    assert_eq!(
        fs::metadata(output.join(INDEX_FILE))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777,
        0o644
    );
    assert_eq!(counter.load(Ordering::SeqCst), 2);
    task.abort();
}

#[tokio::test]
async fn package_errors_identify_only_the_configured_origin() {
    for status in [StatusCode::FOUND, StatusCode::OK] {
        let (url, server) = provider(
            b"private-body-canary".to_vec(),
            status,
            Arc::new(AtomicUsize::new(0)),
        )
        .await;
        let project = authoring_project(&url);
        let output = tempfile::tempdir().unwrap();
        let result = tokio::task::spawn_blocking(move || {
            std::process::Command::new(env!("CARGO_BIN_EXE_discoveryctl"))
                .args(["package", "--project"])
                .arg(project.path())
                .arg("--output")
                .arg(output.path().join("package"))
                .args(["--posture", "development"])
                .output()
                .unwrap()
        })
        .await
        .unwrap();
        server.abort();
        assert!(!result.status.success());
        let diagnostic = String::from_utf8(result.stderr).unwrap();
        assert!(diagnostic.contains("evidence-one"), "{diagnostic}");
        assert!(!diagnostic.contains(&url));
        assert!(!diagnostic.contains("private-body-canary"));
    }
}

#[tokio::test]
async fn failed_origin_fetch_leaves_the_previous_output_untouched() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) =
        provider(description(), StatusCode::FOUND, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");
    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;
    assert!(matches!(result, Err(BuildError::Fetch)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn production_policy_refuses_loopback_before_connecting() {
    let project = authoring_project("https://127.0.0.1:9/catalog.jsonld");
    let output = project.path().join("index.json");
    let result = build_project_at(project.path(), &output, false, OffsetDateTime::UNIX_EPOCH).await;
    let Err(BuildError::Project(error)) = result else {
        panic!("the authored loopback claim must be refused before fetching");
    };
    assert_eq!(
        error.report.diagnostics()[0].code,
        "discovery.posture.loopback-catalog-url"
    );
    assert!(!output.exists());
}

#[tokio::test]
async fn identical_claimed_service_ids_from_distinct_origins_remain_separate() {
    let first_counter = Arc::new(AtomicUsize::new(0));
    let second_counter = Arc::new(AtomicUsize::new(0));
    let (first_url, first_task) =
        provider(description(), StatusCode::OK, Arc::clone(&first_counter)).await;
    let (second_url, second_task) =
        provider(description(), StatusCode::OK, Arc::clone(&second_counter)).await;
    let project = authoring_project(&first_url);
    fs::write(
        project.path().join("origins.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/discovery/origins/v1\nkind: DiscoveryOrigins\norigins:\n  evidence-one:\n    catalogUrl: {first_url}\n    profile: registry-discovery-v1\n  evidence-two:\n    catalogUrl: {second_url}\n    profile: registry-discovery-v1\n"
        ),
    )
    .expect("origins");

    let index = build_project_at(
        project.path(),
        &project.path().join("index.json"),
        true,
        OffsetDateTime::UNIX_EPOCH,
    )
    .await
    .expect("build");

    assert_eq!(first_counter.load(Ordering::SeqCst), 1);
    assert_eq!(second_counter.load(Ordering::SeqCst), 1);
    assert_eq!(index.services.len(), 2);
    assert_eq!(index.services[0].service_id, index.services[1].service_id);
    assert_ne!(index.services[0].record_id, index.services[1].record_id);
    assert_ne!(index.services[0].origin_id, index.services[1].origin_id);
    first_task.abort();
    second_task.abort();
}

#[tokio::test]
async fn unsupported_remote_context_leaves_the_previous_output_untouched() {
    let mut value: serde_json::Value =
        serde_json::from_slice(&description()).expect("description JSON");
    value["@context"] = serde_json::json!("https://attacker.invalid/context");
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(
        serde_json::to_vec(&value).expect("description bytes"),
        StatusCode::OK,
        Arc::clone(&counter),
    )
    .await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Description)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn relay_in_a_stable_description_is_invalid_and_leaves_the_previous_output_untouched() {
    let mut value: serde_json::Value =
        serde_json::from_slice(&description()).expect("description JSON");
    value["services"][0]["serviceKind"] = serde_json::json!("relay");
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(
        serde_json::to_vec(&value).expect("description bytes"),
        StatusCode::OK,
        Arc::clone(&counter),
    )
    .await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let error = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH)
        .await
        .expect_err("a retired service kind is refused");

    assert!(matches!(error, BuildError::Description));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn oversized_origin_body_leaves_the_previous_output_untouched() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(
        vec![b' '; registry_discovery_profile::MAX_DESCRIPTION_BYTES + 1],
        StatusCode::OK,
        Arc::clone(&counter),
    )
    .await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Fetch)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn encoded_origin_body_is_refused_without_replacing_the_output() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider_with_content_encoding(
        description(),
        StatusCode::OK,
        Arc::clone(&counter),
        Some("gzip"),
    )
    .await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Fetch)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn wrong_profile_media_type_is_refused_without_replacing_the_output() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) =
        provider_with_media_type(description(), "application/ld+json", Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Fetch)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn retired_profile_media_type_requires_republishing_before_rebuilding() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider_with_media_type(
        description(),
        "application/ld+json;profile=\"https://registrystack.org/discovery/profile/v1alpha1\"",
        Arc::clone(&counter),
    )
    .await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let error = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH)
        .await
        .expect_err("the alpha media type is refused");
    assert!(matches!(error, BuildError::RetiredMediaType));
    assert!(error.to_string().contains("registry-discovery-v1"));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(fs::read(&output).unwrap(), b"previous-index-canary");
    task.abort();
}

#[tokio::test]
async fn duplicate_profile_media_type_is_refused_without_replacing_the_output() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) =
        provider_with_duplicate_media_type(description(), Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Fetch)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn duplicate_binding_within_one_origin_is_refused_without_replacing_the_output() {
    let mut value: serde_json::Value =
        serde_json::from_slice(&description()).expect("description JSON");
    let services = value["services"].as_array_mut().expect("service array");
    let duplicate = services[0].clone();
    services.push(duplicate);
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(
        serde_json::to_vec(&value).expect("description bytes"),
        StatusCode::OK,
        Arc::clone(&counter),
    )
    .await;
    let project = authoring_project(&catalog_url);
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Description)));
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn invalid_mapping_is_refused_before_origin_io_and_preserves_previous_output() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(description(), StatusCode::OK, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    fs::write(
        project.path().join("mappings/adult-status.yaml"),
        "apiVersion: id.registrystack.org/formats/discovery/evidence-mapping/v1\nkind: DiscoveryEvidenceMapping\nunexpected: true\n",
    )
    .expect("invalid mapping");
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    let Err(BuildError::Project(refusal)) = result else {
        panic!("the invalid mapping is refused before any origin is fetched");
    };
    let rendered = refusal.to_string();
    assert!(rendered.contains("error[config.unknown-key]"), "{rendered}");
    assert!(
        rendered.contains("adult-status.yaml:3:1 /unexpected"),
        "{rendered}"
    );
    assert_eq!(counter.load(Ordering::SeqCst), 0);
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn compiled_service_bound_leaves_the_previous_output_untouched() {
    let per_origin = registry_discovery_profile::MAX_SERVICES;
    let origins_needed = registry_discovery::MAXIMUM_SERVICES / per_origin + 1;
    let body = description_with_service_count(per_origin);
    assert!(body.len() <= registry_discovery_profile::MAX_DESCRIPTION_BYTES);
    let counter = Arc::new(AtomicUsize::new(0));
    let (base_url, task) = any_path_provider(body, Arc::clone(&counter)).await;
    let project = TempDir::new().expect("project");
    let mut origins =
        String::from("apiVersion: id.registrystack.org/formats/discovery/origins/v1\nkind: DiscoveryOrigins\norigins:\n");
    for index in 0..origins_needed {
        origins.push_str(&format!(
            "  evidence-{index:03}:\n    catalogUrl: {base_url}/catalog-{index:03}.jsonld\n    profile: registry-discovery-v1\n"
        ));
    }
    fs::write(project.path().join("origins.yaml"), origins).expect("origins");
    fs::create_dir(project.path().join("mappings")).expect("mappings");
    let output = project.path().join("index.json");
    fs::write(&output, b"previous-index-canary").expect("previous index");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    assert!(matches!(result, Err(BuildError::Compile)));
    // The projected byte budget can stop collection before the record limit.
    // Both limits span origins and must refuse the entire build.
    assert!((2..=origins_needed).contains(&counter.load(Ordering::SeqCst)));
    assert_eq!(
        fs::read(&output).expect("previous output"),
        b"previous-index-canary"
    );
    task.abort();
}

#[tokio::test]
async fn package_refuses_an_existing_output_without_changing_it() {
    let counter = Arc::new(AtomicUsize::new(0));
    let (catalog_url, task) = provider(description(), StatusCode::OK, Arc::clone(&counter)).await;
    let project = authoring_project(&catalog_url);
    let deployment = project.path().join("deployment");
    fs::create_dir(&deployment).expect("deployment directory");
    let output = deployment.join("index.json");
    fs::create_dir(&output).expect("existing deployment target directory");
    let canary = output.join("previous-index-canary");
    fs::write(&canary, b"previous-index-canary").expect("previous target canary");

    let result = build_project_at(project.path(), &output, true, OffsetDateTime::UNIX_EPOCH).await;

    let message = result.unwrap_err().to_string();
    assert!(message.contains("already exists"), "{message}");
    assert!(message.contains("discoveryctl package"), "{message}");
    assert_eq!(counter.load(Ordering::SeqCst), 1);
    assert_eq!(
        fs::read(&canary).expect("previous target canary"),
        b"previous-index-canary"
    );
    let entries = fs::read_dir(&deployment)
        .expect("deployment entries")
        .map(|entry| entry.expect("entry").file_name())
        .collect::<Vec<_>>();
    assert_eq!(entries, [std::ffi::OsString::from("index.json")]);
    task.abort();
}

#[tokio::test]
async fn package_requires_declared_development_for_a_loopback_catalog() {
    let requests = Arc::new(AtomicUsize::new(0));
    let (url, server) = provider(description(), StatusCode::OK, Arc::clone(&requests)).await;
    let project = authoring_project(&url);
    let packages = tempfile::tempdir().unwrap();
    let binary = env!("CARGO_BIN_EXE_discoveryctl");
    let root = project.path().to_owned();
    let output = packages.path().join("package");
    tokio::task::spawn_blocking(move || {
        let command = |flags: &[&str]| {
            std::process::Command::new(binary)
                .env_remove("REGISTRY_STACK_POSTURE")
                .arg("package")
                .arg(&root)
                .arg("--output")
                .arg(&output)
                .args(flags)
                .output()
                .unwrap()
        };
        let retired_project = std::process::Command::new(binary)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["package", "--project"])
            .arg(&root)
            .arg("--output")
            .arg(&output)
            .args(["--posture", "development"])
            .output()
            .unwrap();
        assert_eq!(retired_project.status.code(), Some(2));
        let retired_project_stderr = String::from_utf8(retired_project.stderr).unwrap();
        assert!(
            retired_project_stderr.contains("discovery.usage.invalid-arguments"),
            "{retired_project_stderr}"
        );
        assert!(!output.exists());
        for flags in [&[][..], &["--posture", "production"][..]] {
            let result = command(flags);
            assert_eq!(result.status.code(), Some(1));
            let stderr = String::from_utf8(result.stderr).unwrap();
            assert!(
                stderr.contains("discovery.posture.loopback-catalog-url"),
                "{stderr}"
            );
            assert!(stderr.contains("rstack dev"), "{stderr}");
            assert!(!output.exists());
        }
        let retired = command(&["--allow-loopback"]);
        assert_eq!(retired.status.code(), Some(2));
        let development = command(&["--posture", "development"]);
        assert!(development.status.success(), "{development:?}");
        let stdout = String::from_utf8(development.stdout).unwrap();
        assert!(
            stdout.contains("discovery.posture.loopback-catalog-url"),
            "{stdout}"
        );
        assert!(output.join(INDEX_FILE).is_file());
    })
    .await
    .unwrap();
    assert_eq!(requests.load(Ordering::SeqCst), 1);
    server.abort();
}
