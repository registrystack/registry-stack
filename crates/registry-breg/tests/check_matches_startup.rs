// SPDX-License-Identifier: Apache-2.0

//! `bregctl check --runtime-config` and `breg` refuse the same runtime
//! documents.

#![cfg(feature = "runtime")]

use std::fs;
use std::os::unix::fs::PermissionsExt as _;
use std::path::Path;
use std::sync::Arc;

use registry_breg::auth::{AuthenticationConfigError, RegistryAuthenticator};
use registry_breg::contract::parse_project_json;
use registry_breg::event_destination::EventDestinationActivationError as DestinationError;
use registry_breg::package::{
    prepare_package_with_project_assets, PackageBuildRequest, PackageMigrationPlanInput,
    PackageSourceFile,
};
use registry_breg::runtime_config::{check_runtime_config, RuntimeConfig, RuntimeConfigError};
use registry_breg::startup::{StartupError, StartupInputs};
use registry_breg::{compile_project, CompileProfile, CompiledRegistry};
use registry_platform_config::{DeclaredPosture, Posture, PostureSource};
use registry_platform_oidc::{JwksFetcher, JwksFetcherConfig};
use registry_platform_testing::{
    assert_check_matches_startup, example_document, refusals, write_document, Expressions, Refusals,
};
use serde_json::{json, Value};

const DEFAULT_POSTURE: DeclaredPosture = DeclaredPosture {
    posture: Posture::Production,
    source: PostureSource::Default,
};

/// What startup refuses when it binds the file to the Registry. A refusal of a
/// secret says nothing here: the check does not read one.
fn bound(config: &RuntimeConfig, registry: &CompiledRegistry, keys: &Arc<JwksFetcher>) -> Refusals {
    let config_refusals = |error: &RuntimeConfigError| match error {
        RuntimeConfigError::Secret
        | RuntimeConfigError::SecretFile(_)
        | RuntimeConfigError::PublicDocumentFile(_)
        | RuntimeConfigError::PublicDocumentPrivateKey
        | RuntimeConfigError::InvalidDeliveryKey { .. } => Refusals::new(),
        error => refusals(&error.diagnostics(None)),
    };
    let mut refused = Refusals::new();
    let issuers = config.authentication().oidc().issuers();
    if let Err(error) = RegistryAuthenticator::with_issuers(
        registry,
        issuers
            .map(|entry| entry.authenticator_issuer(Arc::clone(keys)))
            .collect(),
        config.authentication().authority_claim_config(),
    ) {
        // Startup names no code for these.
        let code = match error {
            AuthenticationConfigError::NamedClientNotListed => "breg.runtime.clients-unlisted",
            AuthenticationConfigError::PrincipalClaimMismatch => {
                "breg.runtime.principal-claim-mismatch"
            }
            _ => "breg.runtime.invalid-authority-claims",
        };
        refused.insert(code.to_owned());
    }
    if let Err(error) = config.activate_review_authorities(registry) {
        refused.extend(config_refusals(&error));
    }
    match config.activate_event_destinations(registry) {
        Ok(_)
        | Err(
            DestinationError::Secret
            | DestinationError::SigningKeyUnavailable { .. }
            | DestinationError::InvalidSigningKey { .. }
            | DestinationError::RepeatedSigningKey { .. }
            | DestinationError::PreviousEqualsCurrent { .. }
            | DestinationError::InvalidTlsMaterial,
        ) => {}
        Err(_) => {
            refused.insert("breg.runtime.invalid-hook-destination".to_owned());
        }
    }
    if let Err(error) = config.activate_evidence(registry) {
        refused.extend(config_refusals(&error));
    }
    if let Err(error) = config.activate_task_status(registry) {
        refused.extend(config_refusals(&error));
    }
    refused
}

/// Whether the Evidence provider reads a secret of another kind, which startup
/// refuses for its content.
fn names_another_secret(document: &Value) -> bool {
    let provider = &document["evidenceProviders"]["farmer-registry"];
    [
        ("tokenRef", Some("secret:file/token")),
        ("trustedJwksRef", Some("secret:file/jwks")),
        ("caBundleRef", None),
    ]
    .iter()
    .any(|(member, fitting)| {
        let named = provider[member].as_str();
        named.is_some() && named != *fitting
    })
}

#[test]
fn the_offline_check_refuses_what_startup_refuses() {
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg");
    let directory = tempfile::tempdir().expect("a directory");
    let root = directory.path().canonicalize().expect("its real path");

    // A project that asks Evidence, with a hook, so that the runtime file binds
    // each kind of service the project names.
    let project = products.join("acceptance/farmer-landholding-evidence");
    let mut registry = example_document(&project.join("registry.yaml"));
    registry["recordTypes"]["landholding"]["hooks"] = json!([{
        "id": "landholding-created",
        "phase": "after",
        "trigger": "created",
        "projection": ["parcel-code"],
        "handler": {"type": "url", "destinationId": "observer"},
    }]);
    // Startup derives the package again for every change, so the parts that the
    // runtime file does not bind go.
    let without = |registry: &mut Value, block: &str, member: &str| {
        registry[block]
            .as_object_mut()
            .and_then(|block| block.remove(member))
            .unwrap_or_else(|| panic!("the project has {block}.{member}"));
    };
    without(&mut registry, "actions", "check-procedure");
    without(&mut registry, "actionPlans", "check-procedure-plan");
    without(&mut registry, "recordTypes", "procedure-check");
    without(&mut registry, "accessProfiles", "landholding-reader");
    registry["accessProfiles"]["landholding-registrar"]["permissions"]["actions"]
        .as_array_mut()
        .expect("the granted actions")
        .truncate(1);
    registry
        .as_object_mut()
        .and_then(|registry| registry.remove("manifestProjection"))
        .expect("a manifest projection");
    let source = |path: &str| PackageSourceFile {
        path: path.to_owned(),
        bytes: fs::read(project.join(path)).expect("a project file"),
    };
    let package = prepare_package_with_project_assets(
        PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: registry["package"]["sourceRevision"]
                .as_str()
                .expect("the project's source revision")
                .to_owned(),
            schema_fingerprint: format!("sha256:{}", "01".repeat(32)),
            project: PackageSourceFile {
                path: "source/registry.yaml".to_owned(),
                bytes: registry.to_string().into_bytes(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: "tests/journeys.yaml".to_owned(),
                bytes: fs::read(project.join("tests/journeys.yaml")).expect("the journeys"),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        },
        vec![
            source("evidence/farmer-contracts.json"),
            source("scripts/register-landholding.rhai"),
        ],
    )
    .expect("a package");
    package
        .publish_to_directory(&root.join("package"))
        .expect("the package directory");

    let secrets = root.join("secrets");
    fs::create_dir(&secrets).expect("a secret root");
    let key_set =
        products.join("../../crates/registry-evidence-client-node/tests/fixtures/jwks.json");
    for (name, bytes) in [
        ("token", b"a-token".to_vec()),
        ("hook-key", vec![1; 32]),
        ("completion-key", vec![2; 32]),
        ("jwks", fs::read(key_set).expect("a public key set")),
    ] {
        let path = secrets.join(name);
        fs::write(&path, bytes).expect("a secret");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).expect("a private file");
    }

    let mut valid = example_document(&products.join("examples/minimal/runtime.example.yaml"));
    valid["package"]["root"] = json!(root.join("package"));
    valid["secretProviders"]["file"]["root"] = json!(secrets);
    // The parity test also tries the audit path as each root. Only startup
    // checks for symlinked ancestors such as the example's /var on macOS.
    valid["audit"]["path"] = json!(root.join("audit.jsonl"));
    valid["destinations"] = json!({"hooks": {"observer": {
        "origin": "https://receiver.example.org",
        "path": "/events",
        "networkProfile": "production-https",
        "dnsFamily": "dual-stack-strict",
        "allowedPrivateCidrs": [],
        "hmacSha256KeyRef": "secret:file/hook-key",
        "classificationCeiling": "restricted",
        "deliveryCeilings": {"attemptTimeoutMilliseconds": 1000, "maximumAttempts": 3},
    }}});
    valid["evidenceProviders"] = json!({"farmer-registry": {
        "baseUrl": "https://evidence.example.org",
        "trustBindingId": "farmer-registry",
        "tokenRef": "secret:file/token",
        "trustedJwksRef": "secret:file/jwks",
    }});
    valid["reviewAuthorities"] = json!({"casework": {
        "endpoint": "https://casework.example.org/reviews/",
        "profile": "producer",
        "producerId": "registry",
        "recoveryDays": 7,
        "tokenRef": "secret:file/token",
        "completion": {
            "hmacSha256KeyRef": "secret:file/completion-key",
            "recipientBinding": "registry",
        },
    }});
    let schema = example_document(&products.join("generated/runtime/runtime.schema.json"));

    let keys = serde_json::from_value(json!({"keys": []})).expect("an empty key set");
    let keys = Arc::new(JwksFetcher::new_static(keys, JwksFetcherConfig::defaults()));

    let write = |document: &Value| write_document(&root, document);
    assert_check_matches_startup(
        &valid,
        &schema,
        |document| {
            let path = write(document);
            let mut refused = match StartupInputs::load(&path, DEFAULT_POSTURE) {
                Ok(inputs) => bound(inputs.config(), inputs.package().registry(), &keys),
                Err(StartupError::RuntimeConfig(error)) => {
                    refusals(&error.diagnostics(Some(&path)))
                }
                Err(StartupError::PackageEnvelopeRefused(_)) => Refusals::new(),
                Err(error) => Refusals::from([error.to_string()]),
            };
            // The check runs where the package and the secrets may not be, so
            // it does not look for them or at what they hold.
            refused.remove("breg.runtime.package-root-unavailable");
            refused.remove("breg.runtime.secret-provider-root-unavailable");
            if names_another_secret(document) {
                refused.remove("breg.runtime.invalid-binding");
            }
            refused
        },
        |document, expressions| {
            let path = write(document);
            let filled = expressions == Expressions::Filled;
            let checked =
                check_runtime_config(&path, filled, Some(package.registry()), DEFAULT_POSTURE);
            refusals(&checked.diagnostics)
        },
    );
}

/// The rules the comparison above cannot reach: startup reads some only after
/// it opened the database, and the others need a second package or two entries
/// with one value. Startup and the check call one function for each.
#[test]
fn the_check_names_what_the_package_needs_and_the_file_lacks() {
    let directory = tempfile::tempdir().expect("a directory");
    let path = directory
        .path()
        .canonicalize()
        .expect("its real path")
        .join("runtime.yaml");
    let products = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/breg");
    let mut valid = example_document(&products.join("examples/minimal/runtime.example.yaml"));
    valid["package"]["root"] = json!(directory.path().join("package"));
    let place = |fields: Value| {
        json!({
            "apiVersion": "id.registrystack.org/formats/breg/project/v1",
            "kind": "BRegProject",
            "project": {"id": "places", "version": "1", "defaultLanguage": "en",
                "canonicalBaseIri": "https://places.example.test"},
            "datasets": {"places": {}},
            "recordTypes": {"place": {"primaryDataset": "places", "route": "places",
                "mutationMode": "mutable", "classification": "internal", "fields": fields}},
            "accessProfiles": {"reader": {"default": true, "principalClaim": "registry_principal",
                "requiredScopes": "unrestricted", "permissions": {"records": [{
                    "recordType": "place", "operations": ["get", "list"],
                    "readableFields": ["label"], "rowBoundaries": "unrestricted"}]}}},
        })
    };
    let label = json!({"id": "label", "type": "string", "maximumLength": 32,
        "classification": "internal"});
    let mut map = place(json!([label, {"id": "location", "type": "crs84-point",
        "precision": 6, "required": true, "classification": "internal"}]));
    map["recordTypes"]["place"]["geojson"] = json!({"geometryField": "location"});
    map["accessProfiles"]["reader"]["permissions"]["records"][0]["spatialQueries"] = json!({
        "bbox": {"maximumLongitudeSpanDegrees": 0.25, "maximumLatitudeSpanDegrees": 1.5}});
    map["accessProfiles"]["reader"]["permissions"]["records"][0]["readableFields"] =
        json!(["label", "location"]);
    let mut delegated = place(json!([label]));
    delegated["accessProfiles"]["reader"]["actorKind"] = json!("agent");
    delegated["accessProfiles"]["reader"]["requesterClients"] = json!(["agent"]);
    delegated["accessProfiles"]["reader"]["requiredPurposes"] = json!(["review"]);
    delegated["accessProfiles"]["reader"]["taskGrant"] =
        json!({"sourceIssuer": "https://casework.example.test"});
    let sealed = place(
        json!([label, {"id": "note", "type": "string", "maximumLength": 32,
        "encrypted": true, "classification": "restricted"}]),
    );
    let views = example_document(&products.join("examples/external-views/registry.yaml"));

    let check = |registry: &CompiledRegistry, document: &Value| {
        fs::write(&path, document.to_string()).expect("the runtime document");
        check_runtime_config(&path, false, Some(registry), DEFAULT_POSTURE)
            .diagnostics
            .into_iter()
            .map(|finding| (finding.code, finding.path))
            .collect::<Vec<_>>()
    };
    let compile = |project: &Value| {
        let project = parse_project_json(project.to_string().as_bytes()).expect("a project");
        compile_project(&project, &[], CompileProfile::Authoring).expect("a registry")
    };
    let mut one_role = valid.clone();
    one_role["database"]["roles"]["runtime"] = valid["database"]["roles"]["migration"].clone();
    for (project, document, code, pointer) in [
        (&map, &valid, "breg.runtime.invalid-listener", "/listener"),
        (
            &delegated,
            &valid,
            "breg.runtime.invalid-binding",
            "/taskGrantStatus",
        ),
        (
            &sealed,
            &valid,
            "breg.runtime.invalid-field-encryption",
            "/fieldEncryption",
        ),
        (
            &views,
            &one_role,
            "breg.runtime.invalid-database",
            "/database/roles",
        ),
    ] {
        let found = check(&compile(project), document);
        assert!(
            found.contains(&(code.to_owned(), pointer.to_owned())),
            "{pointer}: {found:?}"
        );
    }

    let authority = |endpoint: &str| {
        json!({"endpoint": endpoint, "profile": "producer", "producerId": "registry",
            "recoveryDays": 7, "tokenRef": "secret:file/token",
            "completion": {"hmacSha256KeyRef": "secret:file/key", "recipientBinding": "registry"}})
    };
    let mut shared = valid.clone();
    shared["reviewAuthorities"] = json!({
        "first": authority("https://first.example.test"),
        "second": authority("https://second.example.test"),
    });
    assert_eq!(
        check(&compile(&place(json!([label]))), &shared),
        [(
            "breg.runtime.duplicate-completion-recipient".to_owned(),
            "/reviewAuthorities/second/completion/recipientBinding".to_owned()
        )]
    );
}
