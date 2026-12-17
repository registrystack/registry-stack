// SPDX-License-Identifier: Apache-2.0

//! Source compatibility for verified predecessor packages.

#![cfg(feature = "tooling")]

use super::*;
use crate::diagnostics::DiagnosticSeverity;
use crate::model::{CompiledAccessInventory, CompiledEventDeliveryInventory};
use serde_json::json;
use std::fs;
use std::path::Path;

const MEMBER_GRANT: &str = "/accessProfiles/member/permissions/records/0";
const STATISTICS_PROJECT: &str = include_str!(concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../products/breg/fixtures/authoring-display/registry.yaml"
));

#[test]
fn archived_generated_constraint_must_match_its_record_field_and_ordered_scope() {
    let source = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/acceptance/generated-identifiers/registry.yaml"
    ))
    .replace("scope: [jurisdiction]", "scope: [jurisdiction, applicant]");
    let request = PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "generated-identifiers-0.1.0".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: source.into_bytes(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    };
    let mut prepared = prepare_package(request.clone()).unwrap();
    let governed = prepared
        .manifest
        .files
        .iter()
        .position(|entry| entry.role == PackageFileRole::GovernedModel)
        .unwrap();
    let path = prepared.manifest.files[governed].path.clone();
    let model: Value = parse_canonical(&prepared.files[&path]).unwrap();
    let directory = tempfile::tempdir().unwrap();
    let original = directory.path().join("original");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    prepared.publish_to_directory(&original).unwrap();
    let predecessor = load_predecessor_package(&original, &context).unwrap();
    let (rehearsed, registry) = load_predecessor_rehearsal_baseline(&original, &context).unwrap();
    assert_eq!(rehearsed.package_digest(), predecessor.package_digest());
    assert_eq!(registry.entities(), prepared.registry.entities());
    let successor = prepare_package(PackageBuildRequest {
        from_package_digest: Some(predecessor.package_digest().to_owned()),
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(predecessor.migration_baseline().clone()),
        },
        ..request
    })
    .unwrap();
    let successor_root = directory.path().join("successor");
    successor.publish_to_directory(&successor_root).unwrap();
    let verified = load_package(&successor_root, &context).unwrap();
    let plan = &verified.manifest().migration_plan;
    assert_eq!(
        plan.prior_baseline.as_ref(),
        Some(predecessor.migration_baseline())
    );
    assert!(plan.changes.is_empty() && plan.statements.is_empty());
    assert_eq!(verified.registry().entities(), prepared.registry.entities());

    let baseline = serde_json::to_value(predecessor.migration_baseline()).unwrap();
    let mut reversed_scope = model["recordTypes"]["application"]["constraints"]["generated:number"]
        ["fields"]
        .as_array()
        .unwrap()
        .clone();
    assert_eq!(reversed_scope.len(), 3);
    reversed_scope.swap(0, 1);
    for (case, field, fields, scope) in [
        ("unknown-field", "unknown", json!(["unknown"]), None),
        (
            "ordinary-field",
            "jurisdiction",
            json!(["jurisdiction"]),
            None,
        ),
        (
            "wrong-scope-order",
            "number",
            Value::Array(reversed_scope),
            None,
        ),
        (
            "unknown-scope-field",
            "number",
            json!(["unknown", "number"]),
            Some(json!(["unknown"])),
        ),
        (
            "nonfinal-field",
            "number",
            json!(["jurisdiction", "number", "applicant"]),
            None,
        ),
    ] {
        let mut model = model.clone();
        if let Some(scope) = scope {
            model["recordTypes"]["application"]["fields"][field]["generate"]["scope"] = scope;
        }
        let constraints = model["recordTypes"]["application"]["constraints"]
            .as_object_mut()
            .unwrap();
        let mut constraint = constraints.remove("generated:number").unwrap();
        let key = format!("generated:{field}");
        constraint["id"] = json!(key);
        constraint["fields"] = fields;
        constraints.insert(key, constraint);

        let mut baseline = baseline.clone();
        baseline["entities"] = model["recordTypes"].clone();
        let error =
            serde_json::from_value::<CompiledRegistryMigrationBaseline>(baseline).expect_err(case);
        assert!(
            error
                .to_string()
                .contains("invalid generated identifier constraint"),
            "{case}: {error}"
        );

        let bytes = canonicalize_json(&model).unwrap();
        prepared.manifest.files[governed] =
            file_entry(&path, PackageFileRole::GovernedModel, &bytes).unwrap();
        prepared.files.insert(path.clone(), bytes);
        let candidate = directory.path().join(case);
        prepared.publish_to_directory(&candidate).unwrap();
        assert_eq!(
            load_predecessor_package(&candidate, &context).err(),
            Some(PackageError::PredecessorUnreadable),
            "{case}"
        );
    }
}

#[test]
fn historical_proposal_ownership_comparison_refuses_other_spellings() {
    for grant in [
        json!({"ownership": "caller", "party": "owner"}),
        json!({"ownership": "owner"}),
        json!({"ownership": "subject"}),
        json!({"ownership": true}),
    ] {
        let model = json!({"actionInventory": {"actions": [
            {"execution": {"mode": "proposal", "proposal": {
                "permissions": [{"ownership": null}, grant]
            }}}
        ]}});
        assert!(translate_historical_proposal_ownership(model)
            .unwrap()
            .is_none());
    }
}

#[test]
fn statistical_reader_grant_direction_survives_a_historical_spelling_upgrade() {
    use crate::tooling::{classify_registry_diff, DiffClassification};

    let historical = STATISTICS_PROJECT.replace(
        "    recordType: entry\n    population:",
        "    unit: entry\n    measures: [{id: count, type: count}]\n    population:",
    );
    let (baseline, _) = PackageSourceMode::Predecessor
        .project(historical.as_bytes())
        .unwrap();
    assert!(baseline.statistical_datasets[0].historical_statistics);
    let baseline = compile_project_with_assets(&baseline, &[], &[], CompileProfile::Authoring)
        .expect("the historical dataset compiles");

    let current = format!(
        "{STATISTICS_PROJECT}\n  directory-reader:\n    principalClaim: registry_principal\n    requiredScopes: [directory:read]\n    permissions:\n      datasets:\n        - {{dataset: entry-counts, operations: [read-releases]}}\n"
    );
    let current = parse_project_yaml(current.as_bytes()).expect("the successor project reads");
    let candidate = compile_project_with_assets(&current, &[], &[], CompileProfile::Authoring)
        .expect("the successor dataset compiles");
    assert_eq!(
        baseline.statistical_datasets()["entry-counts"].definition_digest,
        candidate.statistical_datasets()["entry-counts"].definition_digest
    );

    for (before, after, direction) in [
        (
            &baseline,
            &candidate,
            DiffClassification::DisclosureWidening,
        ),
        (
            &candidate,
            &baseline,
            DiffClassification::DisclosureNarrowing,
        ),
    ] {
        let diff = classify_registry_diff(before, after, "sha256:before");
        assert!(diff.changes.iter().any(|change| {
            change.change.code == CompiledRegistryChangeCode::StatisticalDatasetChanged
                && change.classification == direction
        }));
    }
}

#[test]
fn sealed_sources_refuse_mixed_statistical_spellings_at_the_conflicting_member() {
    let (prefix, rest) = STATISTICS_PROJECT
        .split_once("\nstatisticalDatasets:\n")
        .unwrap();
    let (_, suffix) = rest.split_once("\nactions:\n").unwrap();
    let source =
        |datasets: Value| format!("{prefix}\nstatisticalDatasets: {datasets}\nactions:\n{suffix}");
    let current = json!({
        "recordType":"entry", "population":"active eq true", "dimensions":["active"],
        "period":{"type":"flow","field":"recorded-on","granularity":"month","firstPeriod":"2025-01"}
    });
    let mut historical = current.clone();
    historical.as_object_mut().unwrap().remove("recordType");
    historical["unit"] = json!("entry");
    let mut duplicate = current.clone();
    duplicate["unit"] = json!("entry");
    let mut historical_with_keyed_measures = historical.clone();
    historical_with_keyed_measures["measures"] = json!({"count":{"type":"count"}});
    let mut current_with_list_measures = current.clone();
    current_with_list_measures["measures"] = json!([{"id":"count","type":"count"}]);

    for (datasets, code, member) in [
        (
            json!({"entry-counts": duplicate}),
            "yaml.duplicate-key",
            "entry-counts.unit",
        ),
        (
            json!({"entry-counts": historical_with_keyed_measures}),
            "breg.statistical-dataset.mixed-spelling",
            "entry-counts.measures",
        ),
        (
            json!({"entry-counts": current_with_list_measures}),
            "breg.statistical-dataset.mixed-spelling",
            "entry-counts.measures",
        ),
        (
            json!({"entry-counts": historical, "other-counts": current}),
            "breg.statistical-dataset.mixed-spelling",
            "other-counts.recordType",
        ),
        (
            json!({"entry-counts": current, "other-counts": historical}),
            "breg.statistical-dataset.mixed-spelling",
            "other-counts.unit",
        ),
    ] {
        let bytes = source(datasets);
        let error = parse_sealed_project_yaml(bytes.as_bytes()).unwrap_err();
        assert_eq!(error.diagnostics()[0].code, code, "{member}");
        assert_eq!(
            error.diagnostics()[0].path,
            format!("project.statisticalDatasets.{member}")
        );
        for mode in [PackageSourceMode::Strict, PackageSourceMode::Predecessor] {
            assert_eq!(
                mode.project(bytes.as_bytes()).err(),
                Some(PackageError::Integrity),
                "{member}"
            );
        }
    }

    for dataset in [current, historical] {
        let bytes = source(json!({"entry-counts": dataset, "other-counts": dataset}));
        for mode in [PackageSourceMode::Strict, PackageSourceMode::Predecessor] {
            let (project, _) = mode
                .project(bytes.as_bytes())
                .expect("one spelling per file reads");
            assert_eq!(project.statistical_datasets.len(), 2);
        }
    }
}

fn membership_source() -> Value {
    registry_platform_yaml::Reader::new("registry.yaml")
        .scan(include_bytes!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../products/breg/fixtures/organization-membership-access/registry.yaml"
        )))
        .expect("the maintained membership fixture uses the supported YAML subset")
        .expect("the maintained membership fixture is nonempty")
        .to_json_value()
}

fn historical_member_grant(source: &mut Value) {
    source["recordTypes"]["membership"]
        .as_object_mut()
        .unwrap()
        .remove("membership");
    let grant = source.pointer_mut(MEMBER_GRANT).unwrap();
    grant["rowBoundaries"] = json!([{"field":"label","claim":"label","operator":"equals"}]);
    grant["membershipBoundaries"] = json!([{
        "field": "organization",
        "membershipRecordType": "membership",
        "membershipKeyField": "organization",
        "principalField": "principal",
        "activeField": "active"
    }]);
}

#[test]
fn predecessor_sources_rehearse_a_historical_proposing_hook_profile() {
    let mut source = json!({
        "apiVersion": crate::compiler::AUTHORING_API_VERSION,
        "kind": "BRegProject",
        "project": {"id":"hook-rehearsal","version":"1","defaultLanguage":"en",
                    "canonicalBaseIri":"https://hook-rehearsal.example.test"},
        "package": {"sourceRevision":"hook-rehearsal-fixture"},
        "datasets": {"test-dataset": {}},
        "recordTypes": {
            "entry": {"primaryDataset":"test-dataset","route":"entries","mutationMode":"create-only",
                "fields":[{"id":"label","type":"string","maximumLength":64,"classification":"internal"}],
                "hooks":[{"id":"entry-created","phase":"after","trigger":"created","projection":["label"],
                    "handler":{"type":"url","destinationId":"observer"},"principal":"hook-worker"}]},
            "followup": {"primaryDataset":"test-dataset","route":"followups","mutationMode":"create-only",
                "fields":[{"id":"label","type":"string","maximumLength":64,"classification":"internal"}]}
        },
        "actions": {"open-followup": {"execution":{"mode":"immediate"},
            "inputs":[{"id":"label","type":"string","maximumLength":64,"classification":"internal"}],
            "plan":{"type":"fixed","effects":[{"id":"followup","target":{"recordType":"followup"},
                "operation":"create","set":{"label":{"fromInput":"label"}}}]}}},
        "accessProfiles": {"hook-worker": {"principalClaim":"principal","requiredScopes":"unrestricted",
            "permissions":{"actions":[{"action":"open-followup","operations":["invoke"],
                "targets":[{"recordType":"followup","rowBoundaries":"unrestricted"}],"results":["followup"]}]}}}
    });
    source["accessProfiles"]["operator"] = source["accessProfiles"]["hook-worker"].clone();
    source["accessProfiles"]["operator"]["requiredScopes"] = json!(["records:write"]);
    let prepare = |source: &Value| {
        prepare_package(PackageBuildRequest {
            from_package_digest: None,
            compiler_source_revision: "hook-rehearsal-fixture".to_owned(),
            schema_fingerprint:
                "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
            project: PackageSourceFile {
                path: "source/project.yaml".to_owned(),
                bytes: serde_json::to_vec(source).unwrap(),
            },
            modules: Vec::new(),
            fixture_journeys: PackageSourceFile {
                path: FIXTURE_JOURNEYS_PATH.to_owned(),
                bytes: b"journeys: []".to_vec(),
            },
            migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
        })
    };
    let candidate = prepare(&source).expect("the candidate compiles with a plain hook grant");

    // Archive a historical binding that carries a scope on its Action grant.
    source["recordTypes"]["entry"]["hooks"][0]["principal"] = json!("operator");
    source["accessProfiles"]["hook-worker"]["requiredScopes"] = json!(["hooks:invoke"]);
    let archived = prepare(&source).expect("the archived configuration compiles");

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("package");
    let envelope = archived
        .publish_to_directory(&root)
        .expect("the archived package seals");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let verified = load_predecessor_package(&root, &context)
        .expect("the archive is eligible for ordinary predecessor planning");
    assert_eq!(verified.package_digest(), envelope.digest());
    let active = load_package(&root, &context).expect("current derivation accepts the binding");
    assert_eq!(active.package_digest(), envelope.digest());
    assert_eq!(
        active.registry().event_deliveries(),
        archived.registry.event_deliveries()
    );
    let (predecessor, reconstructed) = load_predecessor_rehearsal_baseline(&root, &context)
        .expect("the verified predecessor still reconstructs for rehearsal");
    assert_eq!(predecessor.package_digest(), envelope.digest());
    assert_eq!(
        predecessor.schema_fingerprint(),
        archived.manifest.schema_fingerprint
    );
    assert_eq!(
        reconstructed.entities(),
        &verified.migration_baseline().entities
    );
    assert_eq!(
        reconstructed.actions(),
        &verified.migration_baseline().actions
    );
    assert_eq!(reconstructed.ddl(), archived.registry.ddl());
    assert_eq!(
        reconstructed.event_deliveries().deliveries[0]
            .principal
            .as_deref(),
        Some("operator")
    );

    let diff = crate::tooling::classify_registry_diff(
        &reconstructed,
        &candidate.registry,
        predecessor.package_digest(),
    );
    assert!(diff.changes.iter().any(|change| {
        change.change.code == CompiledRegistryChangeCode::EventChanged
            && change.change.target.member_id.as_deref() == Some("entry-created")
    }));
}

#[test]
fn unmarked_predecessors_are_supported_only_during_the_v055_release_line() {
    let mut compiler = CompilerIdentity {
        id: COMPILER_ID.to_owned(),
        source_revision: "fixture-project-revision".to_owned(),
        profile: PackageCompileProfile::Production,
        release: None,
    };
    for release in ["0.55.0", "0.55.1", "0.55.2"] {
        assert_eq!(
            validate_predecessor_compiler_release(&compiler, release),
            Ok(())
        );
    }
    let refusal = validate_predecessor_compiler_release(&compiler, "0.56.0").unwrap_err();
    assert_eq!(refusal, PackageError::PredecessorReleaseUnmarked);
    let message = refusal.to_string();
    assert!(message.contains("Retain the database"), "{message}");
    assert!(message.contains("v0.55.1"), "{message}");
    assert!(!message.contains(FRESH_DATABASE_PATH), "{message}");

    compiler.release = Some("0.55.0".to_owned());
    assert_eq!(
        validate_predecessor_compiler_release(&compiler, "0.56.0"),
        Ok(())
    );
}

#[test]
fn marked_predecessors_follow_the_forward_release_policy() {
    let mut compiler = CompilerIdentity {
        id: COMPILER_ID.to_owned(),
        source_revision: "fixture-project-revision".to_owned(),
        profile: PackageCompileProfile::Production,
        release: None,
    };
    for (producer, reader) in [
        ("0.55.0", "0.55.0"),
        ("0.55.0", "0.55.1"),
        ("0.55.0", "0.55.2"),
        ("0.55.0", "0.55.7"),
        ("0.55.2", "0.55.3"),
        ("0.55.1", "0.56.0"),
        ("0.56.1", "0.56.2"),
        ("0.58.7", "0.60.0"),
        ("0.58.0", "0.60.0"),
        ("0.59.1", "0.60.0"),
        ("0.60.0", "0.60.0"),
    ] {
        compiler.release = Some(producer.to_owned());
        assert_eq!(
            validate_predecessor_compiler_release(&compiler, reader),
            Ok(())
        );
    }
    for (producer, reader) in [
        ("0.54.0", "0.55.2"),
        ("0.55.1", "0.55.3"),
        ("0.55.3", "0.55.2"),
        ("0.55.0", "0.56.1"),
        ("0.55.0", "0.57.0"),
        ("0.55.3", "0.56.1"),
        ("0.56.0", "0.56.2"),
        ("0.55.1", "0.55.0"),
        ("0.56.0", "0.55.0"),
        ("0.57.7", "0.60.0"),
        ("0.58.0", "0.60.1"),
        ("0.58.0", "0.61.0"),
        ("0.99.0", "1.0.0"),
    ] {
        compiler.release = Some(producer.to_owned());
        let refusal = validate_predecessor_compiler_release(&compiler, reader)
            .expect_err("the producer is outside the supported upgrade path");
        assert!(matches!(
            refusal,
            PackageError::PredecessorReleaseUnsupported { .. }
        ));
        assert!(
            refusal.to_string().contains(&format!("v{producer}")),
            "{refusal}"
        );
    }
    for malformed in [
        "",
        "0.55",
        "0.55.0.0",
        "0.055.0",
        "0.55.+0",
        "v0.55.0",
        "0.55.0-dev",
    ] {
        compiler.release = Some(malformed.to_owned());
        assert_eq!(
            validate_predecessor_compiler_release(&compiler, "0.55.0"),
            Err(PackageError::Binding)
        );
    }
}

#[test]
fn v057_refusal_names_the_direct_v058_upgrade() {
    let compiler = CompilerIdentity {
        id: COMPILER_ID.to_owned(),
        source_revision: "fixture-project-revision".to_owned(),
        profile: PackageCompileProfile::Production,
        release: Some("0.57.0".to_owned()),
    };
    let refusal = validate_predecessor_compiler_release(&compiler, "0.60.0").unwrap_err();
    let message = refusal.to_string();
    assert!(message.contains("v0.57.0"), "{message}");
    assert!(
        message.contains("next minor release") || message.contains("v0.58.0"),
        "{message}"
    );
    for text in [message, PackageError::PredecessorUnreadable.to_string()] {
        assert!(!text.contains("Only the immediate predecessor"), "{text}");
        assert!(
            !text.contains("one release at a time, up to this one"),
            "{text}"
        );
        assert!(text.contains("v0.58.x"), "{text}");
        assert!(text.contains("directly to v0.60.0"), "{text}");
    }
}

/// The minimal example as `release` would have sealed it. `edit` changes the
/// prepared package before it is published.
fn package_sealed_by(
    parent: &Path,
    release: &str,
    edit: impl FnOnce(&mut PreparedPackage),
) -> PathBuf {
    let mut prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "local-directory-0.1.0".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: include_bytes!(concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../products/breg/examples/minimal/registry.yaml"
            ))
            .to_vec(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap();
    prepared.manifest.compiler.release = Some(release.to_owned());
    edit(&mut prepared);
    let root = parent.join(format!("sealed-by-{release}"));
    prepared.publish_to_directory(&root).unwrap();
    root
}

/// A release this one reads only when it reproduces the package: three minor
/// lines back, or the previous major line.
fn release_outside_the_window() -> String {
    let major: u64 = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap();
    let minor: u64 = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap();
    let release = if minor >= 3 {
        format!("{major}.{}.0", minor - 3)
    } else {
        format!("{}.0.0", major - 1)
    };
    let compiler = CompilerIdentity {
        id: COMPILER_ID.to_owned(),
        source_revision: "local-directory-0.1.0".to_owned(),
        profile: PackageCompileProfile::Production,
        release: Some(release.clone()),
    };
    assert!(matches!(
        validate_predecessor_compiler_release(&compiler, env!("CARGO_PKG_VERSION")),
        Err(PackageError::PredecessorReleaseUnsupported { .. })
    ));
    release
}

/// A package this release rebuilds to the same bytes is its own package,
/// whatever release sealed it: planning and `--baseline-package` read it.
#[test]
fn a_reproduced_package_from_outside_the_release_window_is_read_as_this_releases_own() {
    let parent = tempfile::tempdir().unwrap();
    let release = release_outside_the_window();
    let root = package_sealed_by(parent.path(), &release, |_| {});
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let predecessor = load_predecessor_package(&root, &context)
        .expect("a reproduced package is read whatever release sealed it");
    assert_eq!(
        predecessor.manifest.compiler.release.as_deref(),
        Some(release.as_str())
    );
    let (baseline, _) = load_predecessor_rehearsal_baseline(&root, &context)
        .expect("a reproduced package is a baseline whatever release sealed it");
    assert_eq!(baseline.package_digest(), predecessor.package_digest());
    // Serving reads the same package through the strict reader.
    load_package(&root, &context).expect("this release serves the package");
}

/// A package this release does not rebuild to the same bytes still goes
/// through the release window, and the refusal names the fix.
#[test]
fn an_unreproduced_package_from_outside_the_release_window_keeps_the_window_refusal() {
    let parent = tempfile::tempdir().unwrap();
    let release = release_outside_the_window();
    let root = package_sealed_by(parent.path(), &release, |prepared| {
        let entry = prepared
            .manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::GeneratedDdl)
            .unwrap();
        let mut bytes = prepared.files[&entry.path].clone();
        bytes.extend_from_slice(b"-- written by another compiler\n");
        *entry = file_entry(&entry.path.clone(), PackageFileRole::GeneratedDdl, &bytes).unwrap();
        prepared.files.insert(entry.path.clone(), bytes);
    });
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let refusal = load_predecessor_package(&root, &context)
        .err()
        .expect("an unreproduced package outside the window is refused");
    assert!(
        matches!(refusal, PackageError::PredecessorReleaseUnsupported { .. }),
        "{refusal:?}"
    );
    assert_eq!(
        load_predecessor_rehearsal_baseline(&root, &context).err(),
        Some(refusal.clone())
    );
    let message = refusal.to_string();
    assert!(message.contains(&format!("v{release}")), "{message}");
    assert!(
        message.contains("bregctl package --baseline-package"),
        "{message}"
    );
    assert!(message.contains("bregctl apply"), "{message}");
    assert!(message.contains("one release at a time"), "{message}");
}

/// A package sealed by a later release is refused even when this release
/// would rebuild it to the same bytes: packages apply forward only.
#[test]
fn a_package_sealed_by_a_later_release_is_refused_even_when_it_reproduces() {
    let parent = tempfile::tempdir().unwrap();
    let major: u64 = env!("CARGO_PKG_VERSION_MAJOR").parse().unwrap();
    let minor: u64 = env!("CARGO_PKG_VERSION_MINOR").parse().unwrap();
    let release = format!("{major}.{}.0", minor + 1);
    let root = package_sealed_by(parent.path(), &release, |_| {});
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let refusal = load_predecessor_package(&root, &context)
        .err()
        .expect("a later release's package is refused");
    assert!(
        matches!(refusal, PackageError::PredecessorReleaseUnsupported { .. }),
        "{refusal:?}"
    );
    let message = refusal.to_string();
    assert!(message.contains(&format!("v{release}")), "{message}");
    assert!(message.contains("later release"), "{message}");
    assert!(!message.contains("--baseline-package"), "{message}");
    assert!(!message.contains("v0.58.x"), "{message}");
}

#[test]
fn predecessor_refuses_the_v052_authoring_envelope_with_release_guidance() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.52.0-notification-predecessor/package");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let refusal = load_predecessor_package(&root, &context)
        .err()
        .expect("a package sealed before v0.53.0 is outside the compatibility window");
    let message = refusal.to_string();
    assert!(message.contains("v0.52.x"), "{message}");
    assert!(!message.contains("v0.47.0"), "{message}");
    assert!(message.contains("predecessor"), "{message}");
}

#[test]
fn predecessor_sources_read_the_original_display_shape_and_lock() {
    let project = serde_json::to_vec(&json!({
        "apiVersion": crate::compiler::AUTHORING_API_VERSION, "kind": "BRegProject",
        "project": {"id":"register", "version":"1", "defaultLanguage":"en",
            "canonicalBaseIri":"https://register.example.test",
            "display":{"label":"Reviewed register", "titleField":"reference"}}
    }))
    .unwrap();
    assert!(PackageSourceMode::Strict.project(&project).is_err());
    let (project, translated) = PackageSourceMode::Predecessor.project(&project).unwrap();
    assert!(translated.legacy_display);
    assert_eq!(project.project.label.as_deref(), Some("Reviewed register"));
    assert_eq!(project.project.title_field.as_deref(), Some("reference"));

    let module = serde_json::to_vec(&json!({
        "apiVersion": crate::contract::MODULE_API_VERSION, "kind": "BRegModule",
        "id":"entries", "version":"1",
        "recordTypes":{"entry":{ "primaryDataset":"entries", "route":"entries",
          "mutationMode":"mutable", "classification":"internal",
          "display":{"label":"Entry", "purpose":"domain"},
          "fields":[{"id":"code", "type":"string", "classification":"internal",
            "maximumLength":64}]}}
    }))
    .unwrap();
    let (module, translated) = PackageSourceMode::Predecessor.module(&module).unwrap();
    assert!(translated.legacy_display);
    let predecessor_digest = predecessor_module_digest(&module, &translated, &[], None).unwrap();
    let mut sealed_form = serde_json::to_value(&module).unwrap();
    let entry = sealed_form["recordTypes"]["entry"].as_object_mut().unwrap();
    entry.remove("label");
    entry.remove("presentation");
    entry.insert(
        "display".to_owned(),
        json!({"label":"Entry","purpose":"domain"}),
    );
    entry.get_mut("fields").unwrap()[0]["display"] = json!({});
    let members = sealed_form.as_object_mut().unwrap();
    assert_eq!(members.remove("actionPlans"), Some(json!({})));
    members.insert("functions".to_owned(), json!({}));
    assert_eq!(
        predecessor_digest,
        digest(&canonicalize_json(&sealed_form).unwrap())
    );
    assert_eq!(crate::compiler::module_digest(&module), predecessor_digest);
}

#[test]
fn a_format_only_successor_preserves_a_retained_module_lock() {
    let project = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/fixtures/generic-operator-workflows/registry.yaml"
    ));
    let module = include_str!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/fixtures/generic-operator-workflows/modules/record-notes/module.yaml"
    ));
    let module_path = "source/modules/record-notes/module.yaml";
    let request = PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "generic-registry-0.1.0".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/registry.yaml".to_owned(),
            bytes: project.to_vec(),
        },
        modules: vec![PackageModuleSource {
            id: "record-notes".to_owned(),
            path: module_path.to_owned(),
            bytes: module.as_bytes().to_vec(),
            assets: Vec::new(),
        }],
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    };
    let mut archived = prepare_package(request.clone()).expect("the committed lock still compiles");
    let historical = module.replace(
        "        type: string\n",
        "        type: string\n        display: {}\n",
    );
    assert_ne!(module, historical);
    let bytes = historical.into_bytes();
    let entry = archived
        .manifest
        .files
        .iter_mut()
        .find(|entry| entry.path == module_path)
        .unwrap();
    *entry = file_entry(module_path, PackageFileRole::SourceModule, &bytes).unwrap();
    archived.files.insert(module_path.to_owned(), bytes);

    let root = tempfile::tempdir().unwrap();
    let predecessor = root.path().join("predecessor");
    archived.publish_to_directory(&predecessor).unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let (baseline, rehearsed) = load_predecessor_rehearsal_baseline(&predecessor, &context)
        .expect("the archived seal and module lock verify together");
    let successor = prepare_package(PackageBuildRequest {
        from_package_digest: Some(baseline.package_digest().to_owned()),
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(baseline.migration_baseline().clone()),
        },
        ..request
    })
    .unwrap();
    let successor_root = root.path().join("successor");
    successor.publish_to_directory(&successor_root).unwrap();
    let verified =
        load_package(&successor_root, &context).expect("the module-bearing successor verifies");
    assert_eq!(
        verified.registry().module_closure(),
        rehearsed.module_closure()
    );
    assert_eq!(rehearsed.module_closure().len(), 1);
    assert_eq!(verified.registry().ddl(), rehearsed.ddl());
    assert!(verified.manifest().migration_plan.changes.is_empty());
    assert!(verified.manifest().migration_plan.statements.is_empty());
}

#[cfg(feature = "runtime")]
#[test]
fn same_release_successor_allows_only_the_v055_legacy_display_conversion() {
    use crate::migration::{successor_plan_is_empty, successor_plan_is_empty_with_predecessor};

    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/examples/minimal/registry.yaml"
    ));
    let request = PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "local-directory-0.1.0".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: source.to_vec(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    };
    let root = tempfile::tempdir().unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let current_release = env!("CARGO_PKG_VERSION");
    let v055 = matches!(parse_compiler_release(current_release), Some([0, 55, _]));

    for (name, legacy_display) in [("modern", false), ("legacy", true)] {
        let mut prepared = prepare_package(request.clone()).unwrap();
        if legacy_display {
            let mut historical = registry_platform_yaml::Reader::new("registry.yaml")
                .scan(source)
                .unwrap()
                .unwrap()
                .to_json_value();
            let project = historical["project"].as_object_mut().unwrap();
            let label = project.remove("label").unwrap();
            let description = project.remove("description").unwrap();
            project.insert(
                "display".to_owned(),
                json!({ "label": label, "description": description }),
            );

            let bytes = serde_json::to_vec(&historical).unwrap();
            let path = prepared.manifest.sources.project.clone();
            let entry = prepared
                .manifest
                .files
                .iter_mut()
                .find(|entry| entry.path == path)
                .unwrap();
            *entry = file_entry(&path, PackageFileRole::SourceProject, &bytes).unwrap();
            prepared.files.insert(path, bytes);
        }

        let predecessor_dir = root.path().join(name);
        prepared.publish_to_directory(&predecessor_dir).unwrap();
        let predecessor = load_predecessor_package(&predecessor_dir, &context).unwrap();
        let successor = prepare_package(PackageBuildRequest {
            from_package_digest: Some(predecessor.package_digest().to_owned()),
            migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
                prior_baseline: Box::new(predecessor.migration_baseline().clone()),
            },
            ..request.clone()
        })
        .unwrap();
        let successor_dir = root.path().join(format!("{name}-successor"));
        successor.publish_to_directory(&successor_dir).unwrap();
        let verified = load_package(&successor_dir, &context).unwrap();
        let manifest = verified.manifest();
        assert_eq!(manifest.compiler.release.as_deref(), Some(current_release));
        assert!(!predecessor.crosses_compiler_release(&verified));
        assert!(predecessor.matches_engine_only_successor(&verified));
        assert_eq!(
            predecessor.schema_fingerprint(),
            manifest.schema_fingerprint
        );
        assert!(manifest.migration_plan.changes.is_empty());
        assert!(manifest.migration_plan.statements.is_empty());
        assert!(successor_plan_is_empty(&verified));
        assert_eq!(
            successor_plan_is_empty_with_predecessor(&verified, &predecessor),
            !(legacy_display && v055),
            "{name}"
        );
    }
}

#[test]
fn archived_v052_notification_projects_an_undeclared_hook_profile() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/v0.52.0-notification-predecessor/package");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let archived_source = fs::read(root.join("source/registry.yaml")).unwrap();
    let (project, translated) =
        parse_sealed_project_yaml(&archived_source).expect("archived source parses");
    assert!(
        !translated,
        "the archived envelope preserves compiler input"
    );
    for profile in [CompileProfile::Authoring, CompileProfile::Production] {
        let failure = crate::compiler::compile_project(&project, &[], profile)
            .expect_err("current compilation requires a declared hook profile");
        let errors = failure
            .diagnostics()
            .iter()
            .filter(|diagnostic| diagnostic.severity == DiagnosticSeverity::Error)
            .map(|diagnostic| diagnostic.code.as_str())
            .collect::<Vec<_>>();
        assert_eq!(errors, ["breg.event.hook-authority-unknown"]);
    }
    assert_eq!(
        load_package(&root, &context).err(),
        Some(PackageError::Derivation)
    );

    assert_eq!(
        load_predecessor_rehearsal_baseline(&root, &context).err(),
        Some(PackageError::PredecessorAlphaFormat)
    );
    let shared = verify_shared_package(&root).expect("the historical package seal verifies");
    let (manifest, loaded) = load_verified_closure(&root, &shared, true).unwrap();
    let governed = package_predecessor_governed_model(&manifest, &loaded).unwrap();
    let baseline =
        governed.migration_baseline(shared.digest(), manifest.engine_features.clone(), None);
    let reconstructed = project_rehearsal_baseline(&manifest, &loaded, &baseline).unwrap();

    let events: CompiledEventDeliveryInventory =
        parse_canonical(&fs::read(root.join("inventories/events.json")).unwrap()).unwrap();
    assert_eq!(events.deliveries.len(), 1);
    assert_eq!(
        events.deliveries[0].principal.as_deref(),
        Some("retired-observer")
    );
    assert_eq!(reconstructed.event_deliveries(), &events);
    let access: CompiledAccessInventory =
        parse_canonical(&fs::read(root.join("inventories/access.json")).unwrap()).unwrap();
    assert_eq!(reconstructed.access(), &access);
    assert!(reconstructed.actions().actions.is_empty());
}

#[test]
fn predecessor_sources_refuse_current_membership_elsewhere_in_a_historical_file() {
    let mut previous = membership_source();
    historical_member_grant(&mut previous);
    let mut different_declaration =
        membership_source()["recordTypes"]["membership"]["membership"].clone();
    different_declaration["principal"] = json!("private-note");
    for (pointer, key, value) in [
        (
            "/recordTypes/membership",
            "membership",
            membership_source()["recordTypes"]["membership"]["membership"].clone(),
        ),
        (
            "/recordTypes/membership",
            "membership",
            different_declaration,
        ),
        (
            "/accessProfiles/steward/permissions/records/2",
            "rowBoundaries",
            json!([{"field":"organization","membership":"membership"}]),
        ),
        (
            "/accessProfiles/steward/permissions",
            "actions",
            json!([{"action":"review","operations":["invoke"],"targets":[{
                "recordType":"facility",
                "rowBoundaries":[{"field":"organization","membership":"membership"}]
            }]}]),
        ),
        (
            "/accessProfiles/steward/permissions",
            "proposals",
            json!([{"action":"review","operations":["apply"],"targets":[{
                "recordType":"facility",
                "rowBoundaries":[{"field":"organization","membership":"membership"}]
            }]}]),
        ),
        (
            "",
            "rowBoundarySets",
            json!({"unused":[{"field":"organization","membership":"membership"}]}),
        ),
    ] {
        let mut mixed = previous.clone();
        mixed.pointer_mut(pointer).unwrap()[key] = value;
        let bytes = serde_json::to_vec(&mixed).unwrap();
        let error = parse_predecessor_project_yaml(&bytes).unwrap_err();
        assert_eq!(
            error.diagnostics()[0].code,
            "breg.membership.mixed-spelling"
        );
        assert_eq!(
            PackageSourceMode::Predecessor.project(&bytes).err(),
            Some(PackageError::Integrity)
        );
        assert!(PackageSourceMode::Strict.project(&bytes).is_err());
    }

    previous["rowBoundarySets"] = json!({
        "same-organization":[{"field":"organization","membership":"membership"}]
    });
    previous["accessProfiles"]["steward"]["permissions"]["records"][2]["rowBoundaries"] =
        json!({"rowBoundarySet":"same-organization"});
    let error =
        parse_predecessor_project_yaml(&serde_json::to_vec(&previous).unwrap()).unwrap_err();
    assert_eq!(
        error.diagnostics()[0].code,
        "breg.membership.mixed-spelling"
    );
}

#[test]
fn predecessor_sources_refuse_mixed_membership_across_project_and_module() {
    let mut project = membership_source();
    historical_member_grant(&mut project);
    let historical_grant = project.pointer(MEMBER_GRANT).unwrap()["membershipBoundaries"].clone();
    let mut module = json!({
        "apiVersion": crate::contract::MODULE_API_VERSION,
        "kind": crate::contract::MODULE_KIND,
        "id": "member-grants",
        "version": "1",
        "extendRecordTypes": {"facility":{"accessProfiles":{"observer":{
            "principalClaim":"principal", "requiredScopes":["membership:use"],
            "operations":["get"], "readableFields":["label"],
            "rowBoundaries":"unrestricted"
        }}}}
    });
    let prepared = prepare_membership_candidate(&membership_source());
    let mut manifest = prepared.manifest;
    let mut files = prepared.files;
    let module_path = "source/modules/member-grants/module.yaml".to_owned();
    manifest.sources.modules.push(CapturedModule {
        id: "member-grants".to_owned(),
        path: module_path.clone(),
        assets: Vec::new(),
    });
    files.insert(
        manifest.sources.project.clone(),
        serde_json::to_vec(&project).unwrap(),
    );
    for (key, declaration) in [
        (
            "recordTypes",
            json!({"membership": membership_source()["recordTypes"]["membership"].clone()}),
        ),
        (
            "rowBoundarySets",
            json!({"unused":[{"field":"organization","membership":"membership"}]}),
        ),
    ] {
        module[key] = declaration;
        files.insert(module_path.clone(), serde_json::to_vec(&module).unwrap());
        assert_eq!(
            parse_package_sources(&manifest, &files, PackageSourceMode::Predecessor).err(),
            Some(PackageError::Integrity),
            "{key}"
        );
        module.as_object_mut().unwrap().remove(key);
    }

    module["extendRecordTypes"]["facility"]["accessProfiles"]["observer"]["membershipBoundaries"] =
        historical_grant;
    files.insert(
        manifest.sources.project.clone(),
        serde_json::to_vec(&membership_source()).unwrap(),
    );
    files.insert(module_path, serde_json::to_vec(&module).unwrap());
    assert_eq!(
        parse_package_sources(&manifest, &files, PackageSourceMode::Predecessor).err(),
        Some(PackageError::Integrity)
    );
}

#[test]
fn predecessor_sources_rehearse_a_historically_maintained_membership_source() {
    let mut current = membership_source();
    current.pointer_mut(MEMBER_GRANT).unwrap()["rowBoundaries"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            json!({"field":"label","claim":"label","operator":"equals"}),
        );
    let mut prepared = prepare_membership_candidate(&current);
    let source_path = prepared.manifest.sources.project.clone();
    let mut historical: Value = serde_json::from_slice(&prepared.files[&source_path]).unwrap();
    let writer_path = "/accessProfiles/steward/permissions/records/1";
    let maintenance_boundary =
        json!([{"field":"principal","claim":"principal","operator":"equals"}]);
    current.pointer_mut(writer_path).unwrap()["rowBoundaries"] = maintenance_boundary.clone();
    let edited = parse_project_yaml(&serde_json::to_vec(&current).unwrap()).unwrap();
    for profile in [CompileProfile::Authoring, CompileProfile::Production] {
        let error = compile_project_with_assets(&edited, &[], &[], profile).unwrap_err();
        assert!(error
            .diagnostics()
            .iter()
            .any(|diagnostic| { diagnostic.code == "breg.access.membership-source-key-write" }));
    }

    historical_member_grant(&mut historical);
    historical.pointer_mut(writer_path).unwrap()["rowBoundaries"] = maintenance_boundary.clone();
    let entry = unique_manifest_file(&prepared.manifest, PackageFileRole::GovernedModel).unwrap();
    let mut model: Value = serde_json::from_slice(&prepared.files[&entry.path]).unwrap();
    let source = &mut model["recordTypes"]["membership"];
    source.as_object_mut().unwrap().remove("membership");
    source["accessProfiles"]["steward"]["rowBoundaries"] = maintenance_boundary;
    prepared
        .files
        .insert(entry.path.clone(), canonicalize_json(&model).unwrap());
    let bytes = serde_json::to_vec(&historical).unwrap();
    assert_eq!(
        parse_project_yaml(&bytes).unwrap_err().diagnostics()[0].code,
        "config.removed-key"
    );
    prepared.files.insert(source_path, bytes);
    assert!(matches!(
        rederive(&prepared.manifest, &prepared.files),
        Err(PackageError::PreviousReleaseSources(_))
    ));

    let governed = package_predecessor_governed_model(&prepared.manifest, &prepared.files).unwrap();
    let baseline = governed.migration_baseline(
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        current_engine_features(),
        None,
    );
    let registry = project_rehearsal_baseline(&prepared.manifest, &prepared.files, &baseline)
        .expect("the historical baseline preserves the archived read and maintenance grants");
    assert_eq!(registry.entities(), &baseline.entities);
    assert_eq!(registry.physical_names(), &baseline.physical_names);
    assert_eq!(registry.access(), &baseline.access);
    assert_eq!(
        registry.ddl(),
        prepared
            .registry
            .with_migration_baseline_schema(&baseline)
            .ddl()
    );
    let previous_writer = edited
        .access_profiles
        .iter()
        .find(|profile| profile.id == "steward")
        .unwrap()
        .permissions
        .entities
        .iter()
        .find(|grant| grant.entity == "membership")
        .unwrap();
    assert_eq!(
        registry.entities()["membership"].access_profiles["steward"].row_boundaries,
        previous_writer.row_boundaries
    );
    assert!(registry.ddl().functions.iter().any(|function| {
        function.name == crate::membership::function_name("facility", "member", 0)
    }));
    assert!(!registry
        .ddl()
        .statements
        .iter()
        .any(|statement| { statement.id == "entity.membership.membership.key-index" }));
    let maintenance = current.pointer_mut(writer_path).unwrap();
    maintenance["operations"] = json!(["get", "patch"]);
    maintenance["writableFields"] = json!(["private-note"]);
    let successor = prepare_membership_candidate(&current);
    assert!(successor
        .registry
        .ddl()
        .statements
        .iter()
        .any(|statement| { statement.id == "entity.membership.membership.key-index" }));
    let changes = compiled_registry_change_set_from_baseline(
        &baseline,
        &successor.registry,
        &baseline.package_digest,
    );
    assert_eq!(changes.from_package_digest, baseline.package_digest);
    assert!(changes.changes.iter().any(|change| {
        change.code == CompiledRegistryChangeCode::AccessProfileChanged
            && change.target.record_type_id.as_deref() == Some("membership")
    }));
}

fn prepare_membership_candidate(source: &Value) -> PreparedPackage {
    prepare_package(membership_request(source))
        .expect("the maintained membership source compiles for a candidate")
}

fn membership_request(source: &Value) -> PackageBuildRequest {
    let mut source = source.clone();
    source["package"] = json!({
        "sourceRevision":"0123456789abcdef0123456789abcdef01234567"
    });
    PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "0123456789abcdef0123456789abcdef01234567".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: serde_json::to_vec(&source).unwrap(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    }
}

#[test]
fn predecessor_sources_preserve_a_historical_membership_and_claim_conjunction() {
    let mut previous = membership_source();
    historical_member_grant(&mut previous);
    let mut current = membership_source();
    current.pointer_mut(MEMBER_GRANT).unwrap()["rowBoundaries"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            previous.pointer(MEMBER_GRANT).unwrap()["rowBoundaries"][0].clone(),
        );

    let bytes = serde_json::to_vec(&previous).unwrap();
    assert_eq!(
        parse_project_yaml(&bytes).unwrap_err().diagnostics()[0].code,
        "config.removed-key"
    );
    assert!(PackageSourceMode::Strict.project(&bytes).is_err());
    let (project, legacy) = PackageSourceMode::Predecessor.project(&bytes).unwrap();
    assert_eq!(legacy.historical.len(), 1);
    let prepared = prepare_membership_candidate(&current);
    let archive_profile = &prepared.registry.entities()["facility"].access_profiles["member"];
    let historical_permission = &project
        .access_profiles
        .iter()
        .find(|profile| profile.id == "member")
        .unwrap()
        .permissions
        .entities[0];
    assert_eq!(
        historical_permission.row_boundaries,
        archive_profile.row_boundaries
    );
    assert_eq!(
        archive_profile.membership_boundaries,
        vec![MembershipBoundarySource::Expanded(
            legacy.historical.values().next().unwrap()[0].clone()
        )]
    );
}

#[test]
fn predecessor_sources_refuse_malformed_or_mixed_historical_membership() {
    let mut previous = membership_source();
    historical_member_grant(&mut previous);
    let cases: [(&str, Value, &str); 8] = [
        ("membershipBoundaries", Value::Null, "config.null-value"),
        (
            "membershipBoundaries/0/principalField",
            json!(false),
            "config.expected-string",
        ),
        (
            "membershipBoundaries/0/unknownField",
            json!("extra"),
            "config.unknown-key",
        ),
        (
            "membershipBoundaries/0/field",
            json!("id"),
            "breg.access.membership-key-type",
        ),
        ("membershipBoundaries/1", json!(null), "config.null-value"),
        (
            "rowBoundaries/0",
            json!({"field":"organization","membership":"membership"}),
            "breg.membership.mixed-spelling",
        ),
        (
            "operations",
            json!(["patch"]),
            "breg.access.membership-read-only",
        ),
        (
            "writableFields",
            json!(["label"]),
            "breg.access.membership-read-only",
        ),
    ];
    for (path, value, code) in cases {
        let mut source = previous.clone();
        let grant = source.pointer_mut(MEMBER_GRANT).unwrap();
        if path == "membershipBoundaries/1" {
            grant["membershipBoundaries"]
                .as_array_mut()
                .unwrap()
                .push(value);
        } else {
            let pointer = format!("/{path}");
            if let Some(target) = grant.pointer_mut(&pointer) {
                *target = value;
            } else if let Some((parent, key)) = pointer.rsplit_once('/') {
                grant.pointer_mut(parent).unwrap()[key] = value;
            }
        }
        let bytes = serde_json::to_vec(&source).unwrap();
        let error = parse_predecessor_project_yaml(&bytes).unwrap_err();
        assert_eq!(error.diagnostics()[0].code, code, "{path}: {error:?}");
        assert!(PackageSourceMode::Strict.project(&bytes).is_err());
    }

    let bytes = serde_json::to_string(&previous).unwrap().replace(
        "\"membershipBoundaries\":",
        "\"membershipBoundaries\":[],\"membershipBoundaries\":",
    );
    for mode in [PackageSourceMode::Strict, PackageSourceMode::Predecessor] {
        assert_eq!(
            mode.project(bytes.as_bytes()).err(),
            Some(PackageError::Integrity)
        );
    }

    let grant = previous.pointer_mut(MEMBER_GRANT).unwrap();
    let duplicate = grant["membershipBoundaries"][0].clone();
    grant["membershipBoundaries"]
        .as_array_mut()
        .unwrap()
        .push(duplicate);
    let error =
        parse_predecessor_project_yaml(&serde_json::to_vec(&previous).unwrap()).unwrap_err();
    assert_eq!(
        error.diagnostics()[0].code,
        "breg.access.membership-duplicate"
    );
}

#[test]
fn predecessor_sources_still_refuse_an_unrelated_retired_key() {
    let mut previous = membership_source();
    historical_member_grant(&mut previous);
    previous["recordTypes"]["facility"]["changeControl"] = json!({});
    let error =
        parse_predecessor_project_yaml(&serde_json::to_vec(&previous).unwrap()).unwrap_err();
    assert_eq!(error.diagnostics()[0].code, "config.removed-key");
    assert!(error.diagnostics()[0].path.ends_with(".changeControl"));
}

/// Only v0.60.0 reads a v0.58.x seal directly. On any other release, reading
/// a committed v0.58 package must end in the reader's release refusal, and
/// the caller gets `None` so the test stops there.
pub(crate) fn read_v058_seal<T>(read: Result<T>) -> Option<T> {
    if env!("CARGO_PKG_VERSION") == "0.60.0" {
        return Some(read.unwrap_or_else(|error| {
            panic!("v0.60.0 reads a v0.58.x seal directly, got {error:?}")
        }));
    }
    match read {
        Err(PackageError::PredecessorReleaseUnsupported {
            major: 0,
            minor: 58,
            ..
        }) => None,
        Err(error) => panic!("expected the v0.58.x release refusal, got {error:?}"),
        Ok(_) => panic!("only v0.60.0 reads a v0.58.x seal directly"),
    }
}

fn load_v058_membership_predecessor(fixture: &str) -> Option<(VerifiedPredecessorPackage, Value)> {
    let archive = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures")
        .join(fixture)
        .join("package");
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let seal = read_v058_seal(load_predecessor_package(&archive, &context))?;
    let mut project = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(&fs::read(archive.join("source/registry.yaml")).unwrap())
        .unwrap()
        .unwrap()
        .to_json_value();
    project["recordTypes"]["membership"]["membership"]["profiles"] = json!(["clerk"]);
    Some((seal, project))
}

fn v058_membership_successor(
    fixture: &str,
) -> Option<(VerifiedPredecessorPackage, PreparedPackage)> {
    let (seal, project) = load_v058_membership_predecessor(fixture)?;
    let successor = prepare_package(PackageBuildRequest {
        from_package_digest: Some(seal.package_digest().to_owned()),
        migration_plan: PackageMigrationPlanInput::SuccessorFromBaseline {
            prior_baseline: Box::new(seal.migration_baseline().clone()),
        },
        ..membership_request(&project)
    })
    .unwrap();
    Some((seal, successor))
}

fn membership_lock_statements(statements: &[DdlStatement]) -> Vec<&DdlStatement> {
    statements
        .iter()
        .filter(|s| s.id.starts_with("registry_context.membership_lock_"))
        .collect()
}

fn is_top_level_drop(sql: &str) -> bool {
    sql.split_ascii_whitespace()
        .next()
        .is_some_and(|token| token.eq_ignore_ascii_case("DROP"))
}

fn top_level_drop_has_if_exists(sql: &str) -> bool {
    let tokens = sql.split_ascii_whitespace().collect::<Vec<_>>();
    let target = match tokens.as_slice() {
        [drop, first, second, if_kw, exists_kw, target, ..]
            if drop.eq_ignore_ascii_case("DROP")
                && ((first.eq_ignore_ascii_case("INDEX")
                    && second.eq_ignore_ascii_case("CONCURRENTLY"))
                    || (first.eq_ignore_ascii_case("MATERIALIZED")
                        && second.eq_ignore_ascii_case("VIEW")))
                && if_kw.eq_ignore_ascii_case("IF")
                && exists_kw.eq_ignore_ascii_case("EXISTS") =>
        {
            target
        }
        [drop, kind, if_kw, exists_kw, target, ..]
            if drop.eq_ignore_ascii_case("DROP")
                && kind.bytes().all(|b| b.is_ascii_alphabetic())
                && !kind.eq_ignore_ascii_case("IF")
                && if_kw.eq_ignore_ascii_case("IF")
                && exists_kw.eq_ignore_ascii_case("EXISTS") =>
        {
            target
        }
        _ => return false,
    };
    !target.starts_with("--") && !target.starts_with("/*") && *target != ";"
}

fn assert_top_level_drops_guarded_and_plan_rebuilt(successor: &PreparedPackage) {
    let plan = &successor.manifest().migration_plan;
    for statement in &plan.statements {
        if is_top_level_drop(&statement.sql) {
            assert!(
                top_level_drop_has_if_exists(&statement.sql),
                "unguarded top-level drop: {} ({})",
                statement.id,
                statement.sql
            );
        }
    }

    let rebuilt = expected_migration_plan(successor.manifest(), successor.registry()).unwrap();
    assert_eq!(
        canonicalize_json(&json!(rebuilt)).unwrap(),
        successor.file_bytes()["database/migration-plan.json"]
    );
}

fn assert_v058_membership_refresh(successor: &PreparedPackage) -> &DdlStatement {
    assert_top_level_drops_guarded_and_plan_rebuilt(successor);

    let plan = &successor.manifest().migration_plan;
    let lock = crate::membership::lock_function_name("clerk", "membership");
    let generated = membership_lock_statements(&successor.registry().ddl().statements);
    assert_eq!(generated.len(), 1);
    let generated = generated[0];
    assert_eq!(generated.id, format!("registry_context.{lock}"));
    assert!(generated
        .sql
        .contains("RETURNS TABLE(record_id uuid, record_revision bigint)"));

    let planned = membership_lock_statements(&plan.statements);
    assert_eq!(planned.len(), 2);
    assert_eq!(planned[0].id, format!("{}.drop", generated.id));
    assert_eq!(planned[0].kind, DdlStatementKind::Function);
    assert_eq!(
        planned[0].sql,
        format!(
            "DROP FUNCTION IF EXISTS registry_context.{}(uuid)",
            quote_identifier(&lock)
        )
    );
    assert_eq!(planned[1], generated);
    generated
}

#[test]
fn v058_without_apply_drops_if_exists_before_creating_the_missing_membership_lock() {
    let Some((seal, successor)) = v058_membership_successor("v0.58.0-membership-predecessor")
    else {
        return;
    };
    assert!(membership_lock_statements(&seal.manifest.migration_plan.statements).is_empty());
    assert_v058_membership_refresh(&successor);
}

#[test]
fn v058_with_apply_drops_the_boolean_membership_lock_before_creating_its_replacement() {
    let Some((seal, successor)) = v058_membership_successor("v0.58.0-membership-apply-predecessor")
    else {
        return;
    };
    let archived = membership_lock_statements(&seal.manifest.migration_plan.statements);
    assert_eq!(archived.len(), 1);
    assert!(archived[0].sql.contains("(uuid) RETURNS boolean"));
    let generated = assert_v058_membership_refresh(&successor);
    assert_eq!(generated.id, archived[0].id);
}

#[test]
fn v058_without_apply_guards_retiring_the_absent_membership_lock() {
    use crate::migration_plan::{
        ArtifactDigestBinding, MigrationRehearsalReceipt, RehearsalFixture, ReviewedChangeCover,
        ReviewedMigrationAssertionDescriptor, ReviewedMigrationDescriptor, ReviewedMigrationFile,
        ReviewedMigrationObject, ReviewedMigrationObjectKind, ReviewedMigrationRecovery,
        ReviewedMigrationSource, ReviewedMigrationStepDescriptor,
    };

    let Some((seal, mut project)) =
        load_v058_membership_predecessor("v0.58.0-membership-predecessor")
    else {
        return;
    };
    assert!(membership_lock_statements(&seal.manifest.migration_plan.statements).is_empty());

    // Retire the membership source and drop clerk's membership boundaries so
    // the successor no longer needs the membership lock v0.58.0 never installed.
    project["recordTypes"]
        .as_object_mut()
        .unwrap()
        .remove("membership");
    let unrestricted_targets = json!([
        {"recordType": "target", "rowBoundaries": "unrestricted"},
        {"recordType": "organization", "rowBoundaries": "unrestricted"}
    ]);
    project["accessProfiles"]["clerk"]["permissions"]["actions"][0]["targets"] =
        unrestricted_targets.clone();
    project["accessProfiles"]["clerk"]["permissions"]["proposals"][0]["targets"] =
        unrestricted_targets;

    let request = membership_request(&project);
    let candidate = prepare_package(request.clone()).unwrap();
    let change_set = compiled_registry_change_set_from_baseline(
        seal.migration_baseline(),
        candidate.registry(),
        seal.package_digest(),
    );

    let mut access_covers = change_set
        .changes
        .iter()
        .filter(|change| change.class == CompiledRegistryChangeClass::AccessOrDisclosureChange)
        .map(ReviewedChangeCover::from)
        .collect::<Vec<_>>();
    access_covers.sort();
    assert!(!access_covers.is_empty());

    let access_base = "modules/core/migrations/a-action-policy";
    let access_descriptor = ReviewedMigrationDescriptor {
        id: "a-action-policy".to_owned(),
        change_class: CompiledRegistryChangeClass::AccessOrDisclosureChange,
        covers: access_covers,
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        history: None,
        lock_timeout_ms: 10_000,
        statement_timeout_ms: 60_000,
        steps: Vec::new(),
        pre_assertions: Vec::new(),
        post_assertions: Vec::new(),
        rehearsal_receipt_path: format!("{access_base}/rehearsal.json"),
        backup_binding_path: None,
    };
    let access_descriptor_bytes = canonicalize_json(&json!(access_descriptor)).unwrap();
    let access_receipt = MigrationRehearsalReceipt {
        prior_package_digest: seal.package_digest().to_owned(),
        prior_schema_fingerprint: seal.schema_fingerprint().to_owned(),
        plan_sha256: digest(&access_descriptor_bytes),
        sql_sha256: Vec::new(),
        assertion_sha256: Vec::new(),
        fixture_inventory: Vec::new(),
        postgres_major: 17,
        row_assertions: Vec::new(),
        final_schema_fingerprint: request.schema_fingerprint.clone(),
    };
    let access_review = ReviewedMigrationSource {
        module_id: "core".to_owned(),
        descriptor: ReviewedMigrationFile {
            path: format!("{access_base}/descriptor.json"),
            bytes: access_descriptor_bytes,
        },
        files: vec![ReviewedMigrationFile {
            path: access_descriptor.rehearsal_receipt_path,
            bytes: canonicalize_json(&json!(access_receipt)).unwrap(),
        }],
    };

    let mut destructive_covers = change_set
        .changes
        .iter()
        .filter(|change| change.class == CompiledRegistryChangeClass::DestructiveOrIrreversible)
        .map(ReviewedChangeCover::from)
        .collect::<Vec<_>>();
    destructive_covers.sort();
    assert_eq!(destructive_covers.len(), 1);
    assert_eq!(
        destructive_covers[0].code,
        CompiledRegistryChangeCode::EntityRemoved
    );

    let membership_table = seal.migration_baseline().entities["membership"]
        .physical_table
        .clone();
    let target_table = seal.migration_baseline().entities["target"]
        .physical_table
        .clone();
    let retire_base = "modules/core/migrations/b-retire-membership";
    let step_path = format!("{retire_base}/steps/drop-membership.sql");
    let pre_path = format!("{retire_base}/assertions/pre.sql");
    let post_path = format!("{retire_base}/assertions/post.sql");
    let fixture_path = format!("{retire_base}/fixtures/representative.jsonl");
    let step_sql = format!("DROP TABLE registry_data.{membership_table}").into_bytes();
    let pre_sql = format!("SELECT pg_catalog.count(*) >= 0 FROM registry_data.{membership_table}")
        .into_bytes();
    let post_sql =
        format!("SELECT pg_catalog.count(*) >= 0 FROM registry_data.{target_table}").into_bytes();
    let fixture_bytes = b"{\"fixture\":\"representative\"}\n".to_vec();

    let retire_descriptor = ReviewedMigrationDescriptor {
        id: "b-retire-membership".to_owned(),
        change_class: CompiledRegistryChangeClass::DestructiveOrIrreversible,
        covers: destructive_covers,
        recovery: ReviewedMigrationRecovery::ExactTargetResume,
        history: None,
        lock_timeout_ms: 10_000,
        statement_timeout_ms: 60_000,
        steps: vec![ReviewedMigrationStepDescriptor::TransactionalSql {
            id: "drop-membership".to_owned(),
            sql_path: step_path.clone(),
            objects: vec![ReviewedMigrationObject {
                schema: "registry_data".to_owned(),
                table: membership_table.clone(),
                entity_id: "membership".to_owned(),
                kind: ReviewedMigrationObjectKind::RecordType,
                member_id: None,
                physical_name: membership_table,
            }],
            affected_rows: None,
        }],
        pre_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "pre".to_owned(),
            sql_path: pre_path.clone(),
        }],
        post_assertions: vec![ReviewedMigrationAssertionDescriptor {
            id: "post".to_owned(),
            sql_path: post_path.clone(),
        }],
        rehearsal_receipt_path: format!("{retire_base}/rehearsal.json"),
        backup_binding_path: Some(format!("{retire_base}/backup.json")),
    };
    let retire_descriptor_bytes = canonicalize_json(&json!(retire_descriptor)).unwrap();
    let retire_receipt = MigrationRehearsalReceipt {
        prior_package_digest: seal.package_digest().to_owned(),
        prior_schema_fingerprint: seal.schema_fingerprint().to_owned(),
        plan_sha256: digest(&retire_descriptor_bytes),
        sql_sha256: vec![ArtifactDigestBinding {
            path: step_path.clone(),
            sha256: digest(&step_sql),
        }],
        assertion_sha256: vec![
            ArtifactDigestBinding {
                path: pre_path.clone(),
                sha256: digest(&pre_sql),
            },
            ArtifactDigestBinding {
                path: post_path.clone(),
                sha256: digest(&post_sql),
            },
        ],
        fixture_inventory: vec![RehearsalFixture {
            id: "representative".to_owned(),
            path: fixture_path.clone(),
            sha256: digest(&fixture_bytes),
            row_count: 1,
        }],
        postgres_major: 17,
        row_assertions: Vec::new(),
        final_schema_fingerprint: request.schema_fingerprint.clone(),
    };
    let retire_review = ReviewedMigrationSource {
        module_id: "core".to_owned(),
        descriptor: ReviewedMigrationFile {
            path: format!("{retire_base}/descriptor.json"),
            bytes: retire_descriptor_bytes,
        },
        files: vec![
            ReviewedMigrationFile {
                path: step_path,
                bytes: step_sql,
            },
            ReviewedMigrationFile {
                path: pre_path,
                bytes: pre_sql,
            },
            ReviewedMigrationFile {
                path: post_path,
                bytes: post_sql,
            },
            ReviewedMigrationFile {
                path: fixture_path,
                bytes: fixture_bytes,
            },
            ReviewedMigrationFile {
                path: retire_descriptor.rehearsal_receipt_path,
                bytes: canonicalize_json(&json!(retire_receipt)).unwrap(),
            },
        ],
    };

    let successor = prepare_package(PackageBuildRequest {
        from_package_digest: Some(seal.package_digest().to_owned()),
        migration_plan: PackageMigrationPlanInput::ReviewedSuccessorFromBaseline {
            prior_baseline: Box::new(seal.migration_baseline().clone()),
            prior_schema_fingerprint: seal.schema_fingerprint().to_owned(),
            migrations: vec![access_review, retire_review],
        },
        ..request
    })
    .unwrap();

    let directory = tempfile::tempdir().unwrap();
    let root = directory.path().join("successor");
    successor.publish_to_directory(&root).unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let verified = load_package(&root, &context).unwrap();
    assert!(membership_lock_statements(&verified.registry().ddl().statements).is_empty());

    let lock = crate::membership::lock_function_name("clerk", "membership");
    let planned = membership_lock_statements(&successor.manifest().migration_plan.statements);
    assert_eq!(planned.len(), 1);
    assert_eq!(planned[0].id, format!("registry_context.{lock}.drop"));
    assert_eq!(planned[0].kind, DdlStatementKind::Function);
    assert_eq!(
        planned[0].sql,
        format!(
            "DROP FUNCTION IF EXISTS registry_context.{}(uuid)",
            quote_identifier(&lock)
        )
    );
    assert_top_level_drops_guarded_and_plan_rebuilt(&successor);
}

#[test]
fn v058_with_top_level_drop_guard_requires_syntactic_if_exists() {
    for guarded in [
        r#"DROP FUNCTION IF EXISTS registry_context."membership_lock_a"(uuid)"#,
        r#"DROP VIEW IF EXISTS registry_source."asset", registry_source."site" RESTRICT"#,
        r#"DROP POLICY IF EXISTS "registry_rls_select_a" ON registry_data."breg_e_a""#,
        r#"DROP INDEX IF EXISTS registry_data."breg_i_a""#,
        r#"DROP INDEX CONCURRENTLY IF EXISTS registry_data."breg_i_a""#,
        r#"DROP MATERIALIZED VIEW IF EXISTS registry_derived."v""#,
        r#"DROP TABLE IF EXISTS registry_data."breg_e_a""#,
    ] {
        assert!(is_top_level_drop(guarded), "{guarded}");
        assert!(top_level_drop_has_if_exists(guarded), "{guarded}");
    }
    for unguarded in [
        r#"DROP FUNCTION registry_context."membership_lock_a"(uuid)"#,
        r#"DROP VIEW registry_source."asset" RESTRICT"#,
        r#"DROP VIEW registry_source."asset" RESTRICT -- IF EXISTS"#,
        r#"DROP FUNCTION registry_context."IF EXISTS"(uuid)"#,
        r#"DROP INDEX registry_data."if_exists_idx""#,
        r#"DROP POLICY "p" ON registry_data."t" /* IF EXISTS */"#,
        r#"DROP TABLE foo IF EXISTS"#,
        r#"DROP IF EXISTS registry_data."t""#,
        r#"DROP FUNCTION IF EXISTS"#,
        r#"DROP FUNCTION IF EXISTS -- comment"#,
    ] {
        assert!(is_top_level_drop(unguarded), "{unguarded}");
        assert!(!top_level_drop_has_if_exists(unguarded), "{unguarded}");
    }
    for non_top_level in [
        r#"ALTER TABLE registry_data."breg_e_a" DROP CONSTRAINT "breg_ar_site""#,
        r#"ALTER TABLE registry_data."breg_e_a" DROP COLUMN "breg_ref_lifecycle""#,
        r#"DO $breg_length$ BEGIN EXECUTE 'ALTER TABLE registry_data."t" DROP CONSTRAINT "c"'; END $breg_length$"#,
    ] {
        assert!(!is_top_level_drop(non_top_level), "{non_top_level}");
    }
}

#[test]
fn v058_locked_membership_declaration_rehearses_only_with_its_original_digest() {
    let mut project = membership_source();
    let record = project["recordTypes"]
        .as_object_mut()
        .unwrap()
        .remove("membership")
        .unwrap();
    let mut module = json!({
        "apiVersion": crate::contract::MODULE_API_VERSION,
        "kind": crate::contract::MODULE_KIND,
        "id": "members",
        "version": "1",
        "recordTypes": {"membership": record}
    });
    let bytes = serde_json::to_vec(&module).unwrap();
    let parsed = parse_module_yaml(&bytes).unwrap();
    project["modules"] =
        json!({"members": {"version":"1", "digest":crate::compiler::module_digest(&parsed)}});
    let mut request = membership_request(&project);
    let module_path = "source/modules/members/module.yaml";
    request.modules.push(PackageModuleSource {
        id: "members".to_owned(),
        path: module_path.to_owned(),
        bytes,
        assets: Vec::new(),
    });
    let mut package = prepare_package(request).unwrap();

    // v0.58 hashed the normalized module with just key, principal and active.
    let original = "sha256:71b3a7044aaec3a5347cbf54e24f842fcc72947981f6c9ae6057e3f9da79937a";
    let declaration = "/recordTypes/membership/membership";
    let omit_profiles = |value: &mut Value| {
        value
            .pointer_mut(declaration)
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("profiles")
            .unwrap();
    };
    omit_profiles(&mut module);
    let historical = serde_json::to_vec(&module).unwrap();
    let defaulted = parse_module_yaml(&historical).unwrap();
    let changed = crate::compiler::module_digest(&defaulted);
    assert_ne!(original, changed);
    let mut normalized = serde_json::to_value(&defaulted).unwrap();
    assert_eq!(
        normalized.pointer(declaration).unwrap()["profiles"],
        json!([])
    );
    omit_profiles(&mut normalized);
    assert_eq!(module_source_digest(&parsed.id, normalized, &[]), original);
    package.manifest.compiler.release = Some("0.58.0".to_owned());
    edit_governed_model(&mut package, omit_profiles);
    let project_path = package.manifest.sources.project.clone();
    let mut source: Value = serde_json::from_slice(&package.files[&project_path]).unwrap();
    let parent = tempfile::tempdir().unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    module.pointer_mut(declaration).unwrap()["profiles"] = json!([]);
    let explicit_empty = serde_json::to_vec(&module).unwrap();
    for (name, lock, bytes) in [
        ("original", original, &historical),
        ("tampered", changed.as_str(), &historical),
        ("explicit-empty", original, &explicit_empty),
    ] {
        package.files.insert(module_path.to_owned(), bytes.clone());
        source["modules"]["members"]["digest"] = json!(lock);
        package
            .files
            .insert(project_path.clone(), serde_json::to_vec(&source).unwrap());
        // Keep both copies of the lock consistent, even for the wrong digest.
        edit_governed_model(&mut package, |model| {
            model["moduleClosure"][0]["digest"] = json!(lock);
        });
        // Seal each variant independently so a bad lock reaches the digest check.
        for entry in &mut package.manifest.files {
            *entry = file_entry(&entry.path, entry.role, &package.files[&entry.path]).unwrap();
        }
        let root = parent.path().join(name);
        let seal = package.publish_to_directory(&root).unwrap();
        assert!(load_package(&root, &context).is_err());
        let result = load_predecessor_rehearsal_baseline(&root, &context);
        // Both v0.59.0 and v0.60.0 read the original v0.58 module lock.
        if !matches!(env!("CARGO_PKG_VERSION"), "0.59.0" | "0.60.0") {
            assert!(matches!(
                result,
                Err(PackageError::PredecessorReleaseUnsupported { .. })
            ));
            continue;
        }
        let predecessor = load_predecessor_package(&root, &context).unwrap();
        assert_eq!(predecessor.package_digest(), seal.digest());
        if name == "original" {
            let (baseline, registry) = result.expect("the sealed v0.58 module lock verifies");
            assert_eq!(baseline.package_digest(), seal.digest());
            assert_eq!(
                registry.entities(),
                &predecessor.migration_baseline().entities
            );
        } else {
            assert_eq!(result.err(), Some(PackageError::PredecessorUnreadable));
        }
    }
}

#[test]
fn predecessor_sources_keep_the_module_lock_bound_to_the_exact_membership_fields() {
    let mut previous = membership_source();
    historical_member_grant(&mut previous);
    let boundaries = previous.pointer(MEMBER_GRANT).unwrap()["membershipBoundaries"].clone();
    previous["accessProfiles"]
        .as_object_mut()
        .unwrap()
        .remove("member");
    let mut module = json!({
        "apiVersion": crate::contract::MODULE_API_VERSION,
        "kind": crate::contract::MODULE_KIND,
        "id": "member-grants",
        "version": "1",
        "extendRecordTypes": {
            "facility": {"accessProfiles": {
                "member": {
                    "principalClaim": "principal",
                    "requiredScopes": ["records:read", "membership:use"],
                    "operations": ["get"],
                    "readableFields": ["label"],
                    "rowBoundaries": "unrestricted",
                    "membershipBoundaries": boundaries
                }
            }}
        }
    });
    let bytes = serde_json::to_vec(&module).unwrap();
    assert!(parse_module_yaml(&bytes).is_err());
    assert!(PackageSourceMode::Strict.module(&bytes).is_err());
    let (original, original_memberships) = PackageSourceMode::Predecessor.module(&bytes).unwrap();
    let assets = [ModuleAssetSource {
        module: Some("member-grants".to_owned()),
        path: "plans/check.rhai".to_owned(),
        bytes: b"fn plan(ctx) { #{effects: []} }".to_vec(),
    }];
    let original_digest =
        predecessor_module_digest(&original, &original_memberships, &assets, None).unwrap();
    assert_ne!(
        original_digest,
        crate::compiler::module_digest_with_assets(&original, &assets)
    );

    let other = parse_module_yaml(
        &serde_json::to_vec(&json!({
            "apiVersion": crate::contract::MODULE_API_VERSION,
            "kind": crate::contract::MODULE_KIND,
            "id": "other",
            "version": "2"
        }))
        .unwrap(),
    )
    .unwrap();
    let other_digest = crate::compiler::module_digest_with_assets(&other, &assets);

    previous["modules"] = json!({
        "member-grants": {"version":"1", "digest": original_digest},
        "other": {"version":"2", "digest":other_digest}
    });
    let project = parse_project_yaml(&serde_json::to_vec(&previous).unwrap()).unwrap();
    module["extendRecordTypes"]["facility"]["accessProfiles"]["member"]["membershipBoundaries"]
        [0]["principalField"] = json!("private-note");
    let (changed, changed_memberships) = PackageSourceMode::Predecessor
        .module(&serde_json::to_vec(&module).unwrap())
        .unwrap();
    assert_eq!(changed, original);
    let changed_sources = ParsedPackageSources {
        project: project.clone(),
        modules: vec![other.clone(), changed],
        project_memberships: PredecessorMemberships::default(),
        module_memberships: vec![PredecessorMemberships::default(), changed_memberships],
    };
    assert_eq!(
        validate_predecessor_module_locks(&changed_sources, &assets, None),
        Err(PackageError::Derivation)
    );

    let original_sources = ParsedPackageSources {
        project,
        modules: vec![other, original],
        project_memberships: PredecessorMemberships::default(),
        module_memberships: vec![PredecessorMemberships::default(), original_memberships],
    };
    validate_predecessor_module_locks(&original_sources, &assets, None).unwrap();
    assert_eq!(
        validate_predecessor_module_locks(&original_sources, &[], None),
        Err(PackageError::Derivation)
    );
    assert_eq!(
        original_sources.project.modules[0].digest.as_deref(),
        Some(original_digest.as_str())
    );
}

fn historical_membership_package() -> PreparedPackage {
    let mut current = membership_source();
    current.pointer_mut(MEMBER_GRANT).unwrap()["rowBoundaries"]
        .as_array_mut()
        .unwrap()
        .insert(
            0,
            json!({"field":"label","claim":"label","operator":"equals"}),
        );
    let mut package = prepare_membership_candidate(&current);
    let path = package.manifest.sources.project.clone();
    let mut source: Value = serde_json::from_slice(&package.files[&path]).unwrap();
    historical_member_grant(&mut source);
    package
        .files
        .insert(path, serde_json::to_vec(&source).unwrap());
    edit_governed_model(&mut package, |model| {
        model["recordTypes"]["membership"]
            .as_object_mut()
            .unwrap()
            .remove("membership");
    });
    package
}

fn edit_governed_model(package: &mut PreparedPackage, edit: impl FnOnce(&mut Value)) {
    let entry = unique_manifest_file(&package.manifest, PackageFileRole::GovernedModel).unwrap();
    let mut model = serde_json::from_slice(&package.files[&entry.path]).unwrap();
    edit(&mut model);
    package
        .files
        .insert(entry.path.clone(), canonicalize_json(&model).unwrap());
}

fn historical_membership_baseline(package: &PreparedPackage) -> CompiledRegistryMigrationBaseline {
    let governed = package_predecessor_governed_model(&package.manifest, &package.files).unwrap();
    governed.migration_baseline(
        "sha256:1111111111111111111111111111111111111111111111111111111111111111",
        current_engine_features(),
        None,
    )
}

#[test]
fn predecessor_sources_rehearse_distinct_membership_tuples_on_one_source() {
    let mut package = historical_membership_package();
    let path = package.manifest.sources.project.clone();
    let mut source: Value = serde_json::from_slice(&package.files[&path]).unwrap();
    let stored_bounds = source.pointer_mut(MEMBER_GRANT).unwrap()["membershipBoundaries"]
        .as_array_mut()
        .unwrap();
    let mut alternate = stored_bounds[0].clone();
    alternate["principalField"] = json!("private-note");
    stored_bounds.push(alternate.clone());
    package
        .files
        .insert(path, serde_json::to_vec(&source).unwrap());

    let alternate_column = package.registry.entities()["membership"].fields["private-note"]
        .physical_name
        .clone();
    edit_governed_model(&mut package, |model| {
        let entity = &mut model["recordTypes"]["facility"];
        entity["accessProfiles"]["member"]["membershipBoundaries"]
            .as_array_mut()
            .unwrap()
            .push(alternate);
        let compiled = entity["membershipBoundaries"]["member"]
            .as_array_mut()
            .unwrap();
        let mut alternate = compiled[0].clone();
        alternate["principalColumn"] = json!(alternate_column);
        compiled.push(alternate);
    });
    let baseline = historical_membership_baseline(&package);
    let sources = parse_package_sources(
        &package.manifest,
        &package.files,
        PackageSourceMode::Predecessor,
    )
    .unwrap();
    validate_predecessor_membership_inventory(&sources, &baseline).unwrap();
    let registry = project_rehearsal_baseline(&package.manifest, &package.files, &baseline)
        .expect("rehearsal preserves each archived tuple");
    let boundaries = &registry.entities()["facility"].membership_boundaries["member"];
    assert_eq!(boundaries.len(), 2);
    assert_ne!(
        boundaries[0].principal_column,
        boundaries[1].principal_column
    );
    for (ordinal, boundary) in boundaries.iter().enumerate() {
        let probe = crate::membership::function_name("facility", "member", ordinal);
        let statement = registry
            .ddl()
            .statements
            .iter()
            .find(|statement| statement.id == format!("registry_context.{probe}"))
            .expect("one read probe per historical tuple");
        assert!(statement
            .sql
            .contains(&format!("membership.\"{}\"", boundary.principal_column)));
    }
}

#[test]
fn predecessor_membership_inventory_refuses_unmatched_members() {
    let package = historical_membership_package();
    let sources = parse_package_sources(
        &package.manifest,
        &package.files,
        PackageSourceMode::Predecessor,
    )
    .unwrap();
    let baseline = historical_membership_baseline(&package);
    validate_predecessor_membership_inventory(&sources, &baseline).unwrap();
    let mut logical_only = baseline.clone();
    let facility = logical_only.entities.get_mut("facility").unwrap();
    facility
        .access_profiles
        .get_mut("steward")
        .unwrap()
        .membership_boundaries = baseline.entities["facility"].access_profiles["member"]
        .membership_boundaries
        .clone();
    assert_eq!(
        validate_predecessor_membership_inventory(&sources, &logical_only),
        Err(PackageError::Derivation)
    );

    let mut mismatched = baseline.clone();
    mismatched
        .entities
        .get_mut("facility")
        .unwrap()
        .membership_boundaries
        .get_mut("member")
        .unwrap()[0]
        .principal_column = baseline.entities["membership"].fields["private-note"]
        .physical_name
        .clone();
    assert_eq!(
        validate_predecessor_membership_inventory(&sources, &mismatched),
        Err(PackageError::Derivation)
    );
}

#[test]
fn predecessor_membership_inventory_refuses_granted_read_paths_to_protected_records() {
    let package = historical_membership_package();
    let sources = parse_package_sources(
        &package.manifest,
        &package.files,
        PackageSourceMode::Predecessor,
    )
    .unwrap();
    let baseline = historical_membership_baseline(&package);
    for (through, to) in [("facility", "organization"), ("organization", "facility")] {
        let mut archive = baseline.clone();
        let entity = archive.entities.get_mut("organization").unwrap();
        let path = crate::model::CompiledReadPath {
            id: "related".to_owned(),
            route: "related".to_owned(),
            through: through.to_owned(),
            to: to.to_owned(),
            source_ref: "organization".to_owned(),
            target_ref: "organization".to_owned(),
        };
        entity.read_paths.insert(path.id.clone(), path);
        validate_predecessor_membership_inventory(&sources, &archive).unwrap();

        archive
            .entities
            .get_mut("organization")
            .unwrap()
            .access_profiles
            .get_mut("steward")
            .unwrap()
            .read_paths
            .push(serde_json::from_value(json!({"path":"related"})).unwrap());
        assert_eq!(
            validate_predecessor_membership_inventory(&sources, &archive),
            Err(PackageError::Derivation)
        );
    }
}

#[test]
fn predecessor_membership_inventory_refuses_current_action_and_proposal_targets() {
    let package = historical_membership_package();
    let sources = parse_package_sources(
        &package.manifest,
        &package.files,
        PackageSourceMode::Predecessor,
    )
    .unwrap();
    let mut baseline = historical_membership_baseline(&package);
    baseline.actions = serde_json::from_slice(include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/generated/facility/compiled/actions.json"
    )))
    .unwrap();
    validate_predecessor_membership_inventory(&sources, &baseline).unwrap();
    let boundary = &baseline.entities["facility"].membership_boundaries["member"][0];
    let mut immediate = baseline.clone();
    let action = immediate
        .actions
        .actions
        .iter_mut()
        .find(|action| !action.execution.is_proposal())
        .unwrap();
    action.permissions[0].targets[0]
        .membership_boundaries
        .push(boundary.clone());
    assert_eq!(
        validate_predecessor_membership_inventory(&sources, &immediate),
        Err(PackageError::Derivation)
    );

    let mut proposal = baseline.clone();
    let policy = proposal
        .actions
        .actions
        .iter_mut()
        .find_map(|action| match &mut action.execution {
            crate::model::CompiledActionExecution::Proposal { proposal } => Some(proposal),
            crate::model::CompiledActionExecution::Immediate => None,
        })
        .unwrap();
    let target = policy
        .permissions
        .iter_mut()
        .flat_map(|grant| &mut grant.targets)
        .next()
        .unwrap();
    target.membership_boundaries.push(boundary.clone());
    assert_eq!(
        validate_predecessor_membership_inventory(&sources, &proposal),
        Err(PackageError::Derivation)
    );
}

/// An exact historical package built before access profiles were keyed by id,
/// so its stored sources list them.
fn list_form_package() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/pre-record-timer-store-package/package")
}

/// Reseal a copy of the historical package with the given manifest changes.
fn list_form_package_with_manifest(parent: &Path, edit: impl FnOnce(&mut Value)) -> PathBuf {
    fn copy(from: &Path, to: &Path) {
        fs::create_dir_all(to).expect("copy directory creates");
        for entry in fs::read_dir(from).expect("fixture directory reads") {
            let entry = entry.expect("fixture entry reads");
            let target = to.join(entry.file_name());
            if entry.file_type().expect("entry type reads").is_dir() {
                copy(&entry.path(), &target);
            } else {
                fs::copy(entry.path(), target).expect("fixture file copies");
            }
        }
    }
    let root = parent.join("package");
    copy(&list_form_package(), &root);
    let manifest_path = root.join(MANIFEST_PATH);
    let mut envelope: Value =
        serde_json::from_slice(&fs::read(&manifest_path).expect("manifest reads"))
            .expect("manifest parses");
    edit(&mut envelope["manifest"]);
    fs::write(
        &manifest_path,
        canonicalize_json(&envelope).expect("manifest canonicalizes"),
    )
    .expect("manifest writes");
    fs::remove_file(root.join(SUM_FILE)).expect("sum file removes");
    write_sum_file(&root, None, &shared_package_limits(), "test package")
        .expect("the rewritten package closes");
    root
}

#[test]
fn predecessor_with_list_form_sources_is_refused_even_as_a_plain_predecessor() {
    let parent = tempfile::tempdir().expect("temporary directory creates");
    let root = list_form_package_with_manifest(parent.path(), |manifest| {
        manifest["engineFeatures"] = serde_json::to_value(current_engine_features()).unwrap();
    });
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let refusal = load_predecessor_package(&root, &context)
        .err()
        .expect("stored list-form sources are not read from a predecessor");
    assert_eq!(
        load_predecessor_rehearsal_baseline(&root, &context).err(),
        Some(refusal.clone())
    );
    let message = refusal.to_string();
    assert!(message.contains("release line that sealed it"), "{message}");
    assert!(message.contains("v0.45.x or v0.46.x"), "{message}");
    assert!(message.contains("v0.47.0"), "{message}");
    assert!(message.contains(FRESH_DATABASE_PATH), "{message}");
    assert!(!message.contains("v0.52"), "{message}");
}

#[test]
fn predecessor_checks_its_closed_seal_before_loading_a_later_releases_features() {
    let parent = tempfile::tempdir().unwrap();
    let producer = format!(
        "{}.{}.0",
        env!("CARGO_PKG_VERSION_MAJOR"),
        env!("CARGO_PKG_VERSION_MINOR").parse::<u64>().unwrap() + 1
    );
    let root = list_form_package_with_manifest(parent.path(), |manifest| {
        manifest["compiler"]["release"] = serde_json::json!(producer);
        manifest["engineFeatures"] = serde_json::json!(["future_engine_feature"]);
        manifest["files"][0]["role"] = json!("future_file_role");
    });
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let refusal = load_predecessor_package(&root, &context)
        .err()
        .unwrap()
        .to_string();
    assert!(refusal.contains(&format!("v{producer}")), "{refusal}");

    fs::write(root.join("source/registry.yaml"), b"changed").unwrap();
    assert_eq!(
        load_predecessor_package(&root, &context).err(),
        Some(PackageError::Envelope)
    );
    fs::remove_file(root.join(SUM_FILE)).unwrap();
    write_sum_file(&root, None, &shared_package_limits(), "test package").unwrap();
    assert_eq!(
        load_predecessor_package(&root, &context).err(),
        Some(PackageError::Integrity)
    );
}

#[test]
fn predecessor_within_the_release_window_still_refuses_an_unknown_file_role() {
    let parent = tempfile::tempdir().unwrap();
    let root = list_form_package_with_manifest(parent.path(), |manifest| {
        manifest["compiler"]["release"] = json!(env!("CARGO_PKG_VERSION"));
        manifest["files"][0]["role"] = json!("future_file_role");
    });
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    assert_eq!(
        load_predecessor_package(&root, &context).err(),
        Some(PackageError::CanonicalJson)
    );
}

/// A package with legacy engine features predates every release that reads
/// id-keyed maps, so it is refused as a predecessor and as a rehearsal
/// baseline alike, with the fresh-database path.
#[test]
fn predecessor_with_legacy_engine_features_is_refused() {
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let root = list_form_package();
    let refusal = load_predecessor_package(&root, &context).err().unwrap();
    assert_eq!(
        load_predecessor_rehearsal_baseline(&root, &context).err(),
        Some(refusal.clone())
    );
    let message = refusal.to_string();
    assert!(message.contains("v0.44.x"), "{message}");
    assert!(message.contains("v0.45.0"), "{message}");
    assert!(message.contains(FRESH_DATABASE_PATH), "{message}");
}

/// An engine feature this release has never heard of is not read as a
/// legacy set either.
#[test]
fn unknown_engine_features_are_not_read() {
    let manifest = fs::read(list_form_package().join(MANIFEST_PATH)).expect("manifest reads");
    let unknown = String::from_utf8(manifest)
        .expect("manifest is UTF-8")
        .replace("caller_scoped_idempotency", "future_engine_feature");
    assert_eq!(
        parse_package_manifest(parse_canonical(unknown.as_bytes()).unwrap()).err(),
        Some(PackageError::CanonicalJson)
    );
}

/// A package written by v0.41.0 or earlier, whose generated files name the
/// Record type `entityId`.
fn entity_id_package() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/entity-id-package/package")
}

#[test]
fn predecessor_naming_entity_id_is_refused_with_the_fresh_database_path() {
    let Err(refusal) = load_predecessor_package(
        &entity_id_package(),
        &PackageLoadContext {
            posture: registry_platform_config::Posture::Development,
        },
    ) else {
        panic!("a package that names entityId is not read as a predecessor");
    };

    let message = refusal.to_string();
    assert!(message.contains(FRESH_DATABASE_PATH), "{message}");
}

/// A package built before this release, read as a current package, is refused
/// with the reader's diagnostics and the one path forward: a fresh database.
#[test]
fn list_form_sources_read_as_a_current_package_name_the_fresh_database_path() {
    let root = list_form_package();
    let shared = verify_shared_package(&root).expect("the historical envelope verifies");
    let (manifest, loaded) =
        load_verified_closure(&root, &shared, false).expect("the historical closure verifies");

    let Err(refusal) = compile_package_sources(&manifest, &loaded, PackageSourceMode::Strict)
    else {
        panic!("list-form access profiles are not read from a current package");
    };

    let PackageError::PreviousReleaseSources(detail) = &refusal else {
        panic!("expected the previous-release refusal, got {refusal:?}");
    };
    assert!(
        detail.contains("Write accessProfiles as a mapping"),
        "{detail}"
    );
    let message = refusal.to_string();
    assert!(message.contains(FRESH_DATABASE_PATH), "{message}");
    assert!(!message.contains("--baseline-package"), "{message}");
}

/// A package that predates the Record timer store gets the same path forward.
#[test]
fn legacy_engine_feature_refusal_names_the_fresh_database_path() {
    let message = PackageError::EngineFeatureUpgradeRequired.to_string();
    assert!(message.contains(FRESH_DATABASE_PATH), "{message}");
    assert!(!message.contains("successor"), "{message}");
}

/// A package that names `entityId` gets the same path forward.
#[test]
fn entity_id_refusal_names_the_fresh_database_path() {
    let message = PackageError::EntityIdMember.to_string();
    assert!(message.ends_with(FRESH_DATABASE_PATH), "{message}");
}

/// Seal the minimal example as this release would, with its project written
/// in the authored `display` shape the previous release sealed, after
/// `edit` changes the historical project.
fn authored_display_package(
    parent: &Path,
    release: Option<&str>,
    edit: impl FnOnce(&mut Value),
) -> PathBuf {
    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/examples/minimal/registry.yaml"
    ));
    let mut prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "local-directory-0.1.0".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: source.to_vec(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap();
    let mut historical = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(source)
        .unwrap()
        .unwrap()
        .to_json_value();
    let project = historical["project"].as_object_mut().unwrap();
    let label = project.remove("label").unwrap();
    let description = project.remove("description").unwrap();
    project.insert(
        "display".to_owned(),
        json!({ "label": label, "description": description }),
    );
    edit(&mut historical);
    let bytes = serde_json::to_vec(&historical).unwrap();
    let path = prepared.manifest.sources.project.clone();
    let entry = prepared
        .manifest
        .files
        .iter_mut()
        .find(|entry| entry.path == path)
        .unwrap();
    *entry = file_entry(&path, PackageFileRole::SourceProject, &bytes).unwrap();
    prepared.files.insert(path, bytes);
    if let Some(release) = release {
        prepared.manifest.compiler.release = Some(release.to_owned());
    }
    let root = parent.join("package");
    prepared.publish_to_directory(&root).unwrap();
    root
}

/// The refusals a current read of `root` returns at startup and in
/// `bregctl verify` and `bregctl doctor`.
fn current_read_refusals(root: &Path) -> [PackageError; 2] {
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let Err(startup) = load_package(root, &context) else {
        panic!("a package in the authored display format is not served");
    };
    let Err(inspection) = inspect_package_integrity(root) else {
        panic!("a package in the authored display format is not verified");
    };
    [startup, inspection]
}

/// An operator who installs this release over a retained predecessor keeps
/// the database: the refusal names the successor path, never a fresh one.
#[test]
fn an_eligible_predecessor_with_authored_display_names_the_successor_path() {
    let parent = tempfile::tempdir().unwrap();
    let root = authored_display_package(parent.path(), None, |_| {});
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    let predecessor = load_predecessor_package(&root, &context)
        .expect("the predecessor reader accepts the authored display format");
    assert!(predecessor.legacy_display);

    for refusal in current_read_refusals(&root) {
        assert_eq!(refusal, PackageError::PredecessorAuthoredDisplay);
        let message = refusal.to_string();
        for step in [
            "Keep the database",
            "convert-display.py",
            "--baseline-package",
            "bregctl verify",
            "bregctl plan",
            "bregctl apply",
        ] {
            assert!(message.contains(step), "{step}: {message}");
        }
        assert!(!message.contains(FRESH_DATABASE_PATH), "{message}");
        assert!(
            !message.to_lowercase().contains("fresh database"),
            "{message}"
        );
        assert!(!message.contains("--initial"), "{message}");
    }
}

/// An authored display block beside another source the predecessor reader
/// also refuses is not a supported predecessor.
#[test]
fn authored_display_mixed_with_an_unreadable_source_keeps_the_fresh_database_path() {
    let parent = tempfile::tempdir().unwrap();
    let root = authored_display_package(parent.path(), None, |project| {
        let record_types = project["recordTypes"].as_object_mut().unwrap();
        let (_, record_type) = record_types.iter_mut().next().unwrap();
        record_type["changeControl"] = json!({});
    });
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    assert!(load_predecessor_package(&root, &context).is_err());

    for refusal in current_read_refusals(&root) {
        let PackageError::PreviousReleaseSources(detail) = &refusal else {
            panic!("expected the previous-release refusal, got {refusal:?}");
        };
        assert!(detail.contains("display"), "{detail}");
        assert!(refusal.to_string().contains(FRESH_DATABASE_PATH));
    }
}

/// A package in the authored display format sealed outside the supported
/// upgrade path keeps its guarded refusal.
#[test]
fn authored_display_from_an_unsupported_release_keeps_the_fresh_database_path() {
    let parent = tempfile::tempdir().unwrap();
    let root = authored_display_package(parent.path(), Some("0.53.0"), |_| {});
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    assert!(matches!(
        load_predecessor_package(&root, &context),
        Err(PackageError::PredecessorReleaseUnsupported { .. })
    ));

    for refusal in current_read_refusals(&root) {
        assert!(
            matches!(refusal, PackageError::PreviousReleaseSources(_)),
            "{refusal:?}"
        );
        assert!(refusal.to_string().contains(FRESH_DATABASE_PATH));
    }
}

/// Seal the minimal example without a recorded compiler release, matching a
/// v0.53.0 or v0.54.0 v1 package. When `with_display` is true, the stored
/// project uses the authored `display` shape; otherwise its generated OpenAPI
/// artifact differs from the current compiler output.
fn unmarked_v1_seal(
    parent: &Path,
    name: &str,
    with_display: bool,
    edit: impl FnOnce(&mut Value),
) -> PathBuf {
    let source = include_bytes!(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../products/breg/examples/minimal/registry.yaml"
    ));
    let mut prepared = prepare_package(PackageBuildRequest {
        from_package_digest: None,
        compiler_source_revision: "local-directory-0.1.0".to_owned(),
        schema_fingerprint:
            "sha256:1111111111111111111111111111111111111111111111111111111111111111".to_owned(),
        project: PackageSourceFile {
            path: "source/project.yaml".to_owned(),
            bytes: source.to_vec(),
        },
        modules: Vec::new(),
        fixture_journeys: PackageSourceFile {
            path: FIXTURE_JOURNEYS_PATH.to_owned(),
            bytes: b"journeys: []".to_vec(),
        },
        migration_plan: PackageMigrationPlanInput::InitialCompiledDdl,
    })
    .unwrap();
    let mut historical = registry_platform_yaml::Reader::new("registry.yaml")
        .scan(source)
        .unwrap()
        .unwrap()
        .to_json_value();
    if with_display {
        let project = historical["project"].as_object_mut().unwrap();
        let label = project.remove("label").unwrap();
        let description = project.remove("description").unwrap();
        project.insert(
            "display".to_owned(),
            json!({ "label": label, "description": description }),
        );
    }
    edit(&mut historical);
    let bytes = serde_json::to_vec(&historical).unwrap();
    let path = prepared.manifest.sources.project.clone();
    let entry = prepared
        .manifest
        .files
        .iter_mut()
        .find(|entry| entry.path == path)
        .unwrap();
    *entry = file_entry(&path, PackageFileRole::SourceProject, &bytes).unwrap();
    prepared.files.insert(path, bytes);
    if !with_display {
        let openapi = prepared
            .manifest
            .files
            .iter_mut()
            .find(|entry| entry.role == PackageFileRole::GeneratedOpenapi)
            .unwrap();
        let mut drifted = prepared.files[&openapi.path].clone();
        drifted.push(b'\n');
        let path = openapi.path.clone();
        *openapi = file_entry(&path, PackageFileRole::GeneratedOpenapi, &drifted).unwrap();
        prepared.files.insert(path, drifted);
    }
    prepared.manifest.compiler.release = None;
    let root = parent.join(name);
    prepared.publish_to_directory(&root).unwrap();
    root
}

/// An unmarked v1 seal from v0.53.0 or v0.54.0 directs the operator to retain
/// the database and move through the supported v0.55.1 bridge, never to take
/// a fresh baseline.
#[test]
fn an_unmarked_v1_seal_directs_the_operator_to_retain_the_database_and_use_the_v0551_bridge() {
    let parent = tempfile::tempdir().unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };
    for (name, with_display) in [("display-sources", true), ("artifact-drift", false)] {
        let root = unmarked_v1_seal(parent.path(), name, with_display, |_| {});
        let predecessor_refusal = load_predecessor_package(&root, &context)
            .err()
            .expect("unmarked v1 seals are refused directly by v0.56");
        assert_eq!(
            predecessor_refusal,
            PackageError::PredecessorReleaseUnmarked,
            "{name}"
        );
        assert_eq!(
            load_predecessor_rehearsal_baseline(&root, &context).err(),
            Some(PackageError::PredecessorReleaseUnmarked),
            "{name}"
        );
        for refusal in current_read_refusals(&root) {
            assert_eq!(refusal, PackageError::PredecessorReleaseUnmarked, "{name}");
            let message = refusal.to_string();
            assert_eq!(message, PREDECESSOR_UNMARKED_V1_BRIDGE_PATH);
            for required in ["v0.53.0 or v0.54.0", "Retain the database", "v0.55.1"] {
                assert!(
                    message.contains(required),
                    "{name} missing {required}: {message}"
                );
            }
            assert!(!message.contains(FRESH_DATABASE_PATH), "{name}: {message}");
            assert!(
                !message.to_lowercase().contains("fresh database"),
                "{name}: {message}"
            );
            assert!(!message.contains("--initial"), "{name}: {message}");
        }
    }
}

/// An unmarked v1 seal mixed with an unreadable source key does not claim the
/// v0.55.1 bridge path on strict reads.
#[test]
fn an_unmarked_v1_seal_with_an_unreadable_source_keeps_the_fresh_database_path() {
    let parent = tempfile::tempdir().unwrap();
    let root = unmarked_v1_seal(parent.path(), "mixed-unreadable", true, |project| {
        let record_types = project["recordTypes"].as_object_mut().unwrap();
        let (_, record_type) = record_types.iter_mut().next().unwrap();
        record_type["changeControl"] = json!({});
    });
    for refusal in current_read_refusals(&root) {
        assert!(
            matches!(refusal, PackageError::PreviousReleaseSources(_)),
            "{refusal:?}"
        );
        let message = refusal.to_string();
        assert!(message.contains(FRESH_DATABASE_PATH), "{message}");
        assert!(!message.contains("v0.55.1"), "{message}");
    }
}

/// Historical package formats that genuinely require a fresh baseline stay
/// separate from unmarked v1 seals and never name the v0.55.1 bridge.
#[test]
fn historical_formats_requiring_a_fresh_baseline_stay_separate_from_unmarked_v1_seals() {
    let parent = tempfile::tempdir().unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Development,
    };
    let list_form_with_timers = list_form_package_with_manifest(parent.path(), |manifest| {
        manifest["engineFeatures"] = serde_json::to_value(current_engine_features()).unwrap();
    });
    for (name, root) in [
        ("pre-record-timers", list_form_package()),
        ("list-form-v1alpha1", list_form_with_timers),
        ("entity-id", entity_id_package()),
    ] {
        let predecessor = load_predecessor_package(&root, &context)
            .err()
            .expect("historical format is refused as a predecessor");
        let strict = load_package(&root, &context)
            .err()
            .expect("historical format is refused at startup");
        for refusal in [predecessor, strict] {
            assert_ne!(
                refusal,
                PackageError::PredecessorReleaseUnmarked,
                "{name}: {refusal:?}"
            );
            let message = refusal.to_string();
            assert!(message.contains(FRESH_DATABASE_PATH), "{name}: {message}");
            assert!(!message.contains("v0.55.1"), "{name}: {message}");
        }
    }
}

#[test]
fn predates_hook_retention_function_stops_at_v0600() {
    use crate::membership::MembershipLocks;

    let parent = tempfile::tempdir().unwrap();
    let context = PackageLoadContext {
        posture: registry_platform_config::Posture::Production,
    };

    for (release, locks) in [
        ("0.58.0", MembershipLocks::V058),
        ("0.58.7", MembershipLocks::V058),
        ("0.59.0", MembershipLocks::Current),
        ("0.59.1", MembershipLocks::Current),
    ] {
        let root = package_sealed_by(parent.path(), release, |_| {});
        let predecessor = load_predecessor_package(&root, &context)
            .expect("pre-v0.60.0 predecessor package loads");
        assert_eq!(predecessor.compiler_release(), Some(release));
        assert_eq!(predecessor.membership_locks(), locks);
        assert!(
            predecessor.predates_hook_retention_function(),
            "v{release} must select the pre-retention hook inventory"
        );
    }

    let root = package_sealed_by(parent.path(), "0.60.0", |_| {});
    let mut v060 =
        load_predecessor_package(&root, &context).expect("v0.60.0 package loads as a predecessor");
    assert_eq!(v060.compiler_release(), Some("0.60.0"));
    assert_eq!(v060.membership_locks(), MembershipLocks::Current);
    assert_eq!(
        validate_predecessor_compiler_release(&v060.manifest.compiler, "0.60.1"),
        Ok(()),
        "a v0.60.0 seal is a valid predecessor for a later patch release"
    );
    assert!(
        sealed_by_an_earlier_release(&v060.manifest.compiler, "0.60.1"),
        "a later patch release crosses compiler releases relative to v0.60.0"
    );
    assert!(
        !v060.predates_hook_retention_function(),
        "a v0.60.0 seal must keep the strict catalog even when read by a later patch"
    );

    v060.manifest.compiler.release = None;
    assert!(
        v060.predates_hook_retention_function(),
        "an unmarked historical seal predates v0.60.0"
    );

    for release in ["0.60.1", "0.61.0", "1.0.0", "0.60"] {
        v060.manifest.compiler.release = Some(release.to_owned());
        assert!(
            !v060.predates_hook_retention_function(),
            "v{release} must not select the v0.59 predecessor catalog"
        );
    }
}
