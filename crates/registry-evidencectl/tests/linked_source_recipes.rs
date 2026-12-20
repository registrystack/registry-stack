// SPDX-License-Identifier: Apache-2.0
//! Exercise the shipped closures directly so a replay failure cannot pass
//! as an expected provider protocol error.
#![allow(
    clippy::disallowed_methods,
    reason = "read and copy synthetic recipe assets"
)]

use registry_adapter_core::{AdapterPack, ReplayMismatch};
use registry_adapter_engine::{
    artifacts::PackArtifactBytes,
    evidence::{
        compile_evidence_pack, EvidenceAcquisitionIntent, EvidenceHookFuture, EvidenceHostHooks,
        EvidenceLimits, EvidenceLookup,
    },
    replay::{ReplayFailure, ReplayTranscript},
};
use registry_evidence::fixture::EVIDENCE_FIXTURE_FORMAT;
use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
use serde_json::{json, Value};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

const TRACKER: &str = "dhis2-tracker-linked";
const EVENTS: &str = "opencrvs-event-repeat";

fn export(name: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/source-recipes")
        .join(name)
}

fn fixture(root: &Path, name: &str) -> Value {
    let path = root.join("fixtures").join(format!("{name}.yaml"));
    Reader::new(path.display().to_string())
        .read(
            &fs::read(path).expect("shipped fixture"),
            &Expect::one(&EVIDENCE_FIXTURE_FORMAT),
        )
        .unwrap()
        .to_json_value()
}

struct Hooks;
impl EvidenceHostHooks for Hooks {
    fn before_acquisition<'a>(&'a self, _: EvidenceAcquisitionIntent) -> EvidenceHookFuture<'a> {
        Box::pin(async { Ok(()) })
    }
}

#[test]
fn caller_input_is_one_complete_identifier_before_any_read() {
    use registry_adapter_engine::evidence::{check_schema, EvidenceSchemaKind};
    for (recipe, key, valid) in [
        (TRACKER, "recordReference", "TeiSynthetic01"),
        (EVENTS, "trackingId", "TrackingSynthetic01"),
    ] {
        let path = export(recipe)
            .join("adapter-packs")
            .join(recipe)
            .join("schemas/inputs.json");
        let checked = check_schema(
            EvidenceSchemaKind::Inputs,
            serde_json::from_slice(&fs::read(path).unwrap()).unwrap(),
        )
        .unwrap();
        assert!(checked.validate(&json!({(key): valid})));
        for invalid in [
            format!("{valid};{valid}"),
            format!("{valid} "),
            "PersonSyntheticA".into(),
        ] {
            assert!(!checked.validate(&json!({(key): invalid})));
        }
    }
}

async fn replay(
    recipe: &str,
    recording: &Value,
) -> (Option<EvidenceLookup>, Result<(), ReplayFailure>) {
    let root = export(recipe).join("adapter-packs").join(recipe);
    let format = FormatSpec {
        kind: registry_adapter_core::ADAPTER_PACK_KIND,
        envelope: EnvelopeRule::ApiVersionKind {
            api_versions: &[ApiVersion::current(
                registry_adapter_core::ADAPTER_PACK_API_VERSION,
            )],
            retired_api_versions: &[],
        },
        removed_keys: &[],
    };
    let pack = Reader::new("pack.yaml")
        .decode::<AdapterPack>(
            &fs::read(root.join("pack.yaml")).unwrap(),
            &Expect::one(&format),
        )
        .unwrap()
        .value;
    let artifacts = PackArtifactBytes::new(pack.pinned_files().into_iter().map(|pin| {
        let path = pin.path.as_str();
        (path.to_owned(), fs::read(root.join(path)).unwrap())
    }));
    let (route, inputs) = if recipe == TRACKER {
        (
            "linked-entity-status",
            json!({"recordReference":"TeiSynthetic01"}),
        )
    } else {
        (
            "repeat-registered-parent",
            json!({"trackingId":"TrackingSynthetic01"}),
        )
    };
    let transcript = Arc::new(ReplayTranscript::from_exchanges(
        serde_json::from_value(recording["intercepts"].clone()).unwrap(),
        serde_json::from_value(recording["exchanges"].clone()).unwrap(),
    ));
    let program = compile_evidence_pack(&pack, route, &artifacts, EvidenceLimits::default())
        .unwrap()
        .bind_replay(Arc::clone(&transcript))
        .unwrap();
    let acquisition = program.begin_acquisition(Arc::new(Hooks)).await.unwrap();
    let outcome = program.execute(&acquisition, inputs).await;
    (outcome.ok(), transcript.finish())
}

#[tokio::test]
async fn linked_recipes_use_only_the_recorded_calls_and_release_only_second_read_facts() {
    for (recipe, name, facts) in [
        (
            TRACKER,
            "linked-active-status",
            json!({"record_reference":"TeiSynthetic02","status_code":"INACTIVE"}),
        ),
        (
            EVENTS,
            "repeated-registered-parent",
            json!({
                "record_tracking_id":"TrackingSynthetic01",
                "parent_references":["PersonSyntheticB"],
                "reference_namespace":"urn:gov:example:opencrvs:person",
                "relationship_set_contract":"urn:gov:example:opencrvs:registered-parent-set:v1",
                "relationship_set_complete":true
            }),
        ),
    ] {
        let suite = fixture(&export(recipe).join("fixture-validation"), name);
        let cases = suite["cases"].as_array().unwrap();
        assert_eq!(cases[0]["expected"]["facts"], facts);
        assert_eq!(cases[0]["expected"]["value"], recipe == EVENTS);
        for case in cases {
            let (outcome, finish) = replay(recipe, &case["acquisition"]).await;
            assert_eq!(finish, Ok(()), "{recipe} {}", case["id"]);
            let expected = &case["expected"];
            let lookup = match expected["lookup"].as_str() {
                Some("match") => Some(EvidenceLookup::Matched {
                    facts: expected["facts"].clone(),
                }),
                Some("no_match") => Some(EvidenceLookup::NoMatch),
                Some("ambiguous") => Some(EvidenceLookup::Ambiguous),
                _ => {
                    assert_eq!(expected["error"], "source_protocol_error");
                    None
                }
            };
            assert_eq!(outcome, lookup, "{recipe} {}", case["id"]);
        }
        let mut recording = cases[0]["acquisition"].clone();
        let last = recording["exchanges"]
            .as_array_mut()
            .unwrap()
            .pop()
            .unwrap();
        assert_eq!(
            replay(recipe, &recording).await.1,
            Err(ReplayFailure::Send(ReplayMismatch::Exhausted))
        );
        recording["exchanges"]
            .as_array_mut()
            .unwrap()
            .extend([last.clone(), last]);
        assert_eq!(
            replay(recipe, &recording).await.1,
            Err(ReplayFailure::Leftover)
        );
        let exchanges = recording["exchanges"].as_array_mut().unwrap();
        exchanges.pop();
        let second = &mut exchanges.last_mut().unwrap()["request"];
        let mismatch = if recipe == TRACKER {
            second["query"] = json!(second["query"]
                .as_str()
                .unwrap()
                .replace("TeiSynthetic02", "TeiSynthetic01"));
            ReplayMismatch::Query
        } else {
            second["body"]["query"]["clauses"][0]["trackingId"]["term"] =
                json!("TrackingSynthetic02");
            ReplayMismatch::BodyDigest
        };
        assert_eq!(
            replay(recipe, &recording).await.1,
            Err(ReplayFailure::Send(mismatch))
        );
    }
}

fn copy_tree(source: &Path, destination: &Path) {
    fs::create_dir_all(destination).unwrap();
    for entry in fs::read_dir(source).unwrap() {
        let entry = entry.unwrap();
        let target = destination.join(entry.file_name());
        if entry.file_type().unwrap().is_dir() {
            copy_tree(&entry.path(), &target);
        } else {
            assert!(entry.file_type().unwrap().is_file());
            fs::copy(entry.path(), target).unwrap();
        }
    }
}

fn cli(
    project: &Path,
    args: &[&str],
    source: Option<&Path>,
    target: bool,
    success: bool,
) -> String {
    let mut command = std::process::Command::new(env!("CARGO_BIN_EXE_evidencectl"));
    command
        .args(args)
        .env("REGISTRY_STACK_POSTURE", "development");
    if let Some(path) = source {
        command.arg("--export").arg(path);
    }
    if target {
        command
            .arg("--target")
            .arg(project.join("local-target.yaml"));
    }
    let output = command.arg(project).output().unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    let stderr = String::from_utf8(output.stderr).unwrap();
    for private in [
        "TeiSynthetic01",
        "TeiSynthetic02",
        "TrackingSynthetic01",
        "PersonSyntheticA",
        "PersonSyntheticB",
    ] {
        assert!(!stdout.contains(private) && !stderr.contains(private));
    }
    assert_eq!(
        output.status.success(),
        success,
        "{args:?}: {stdout} {stderr}"
    );
    if success {
        stdout
    } else {
        format!("{stdout}{stderr}")
    }
}

fn imported(project: &Path, recipe: &str) {
    let source = export(recipe);
    copy_tree(&source.join("fixture-validation"), project);
    cli(project, &["source", "import"], Some(&source), false, true);
    let file = project.join("evidence.yaml");
    let fragment = fs::read_to_string(project.join("assertion-definitions.yaml")).unwrap();
    fs::write(
        &file,
        fs::read_to_string(&file).unwrap().replacen(
            "assertionDefinitions:\n",
            &format!("assertionDefinitions:\n{fragment}"),
            1,
        ),
    )
    .unwrap();
}

#[test]
fn repairing_a_pack_marks_every_question_whose_prior_inputs_cannot_be_compared() {
    for (recipe, definition) in [
        (TRACKER, "linked-active-status"),
        ("dhis2-tracker", "active-status"),
    ] {
        let workspace = tempfile::tempdir().unwrap();
        let project = workspace.path().join("project");
        imported(&project, recipe);
        let pack = format!("adapter-packs/{recipe}/pack.yaml");
        let file = project.join(&pack);
        let original = fs::read(&file).unwrap();
        fs::write(&file, "kind: [").unwrap();
        let baseline = project.join(".evidence/source-imports/state.json");
        let prior = fs::read(&baseline).unwrap();
        let resolve =
            |choice: &str, success| {
                let resolutions = workspace.path().join("choice.json");
                fs::write(&resolutions, serde_json::to_vec(&json!({
                "apiVersion":"id.registrystack.org/formats/evidence/source-resolution/v1alpha1",
                "kind":"EvidenceSourceResolution",
                "artifacts":{(pack.as_str()):{"type":choice}}
            })).unwrap()).unwrap();
                cli(
                    &project,
                    &[
                        "source",
                        "update",
                        "--resolutions",
                        resolutions.to_str().unwrap(),
                    ],
                    Some(&export(recipe)),
                    false,
                    success,
                )
            };
        assert!(resolve("keep", false).contains("yaml.unexpected-end"));
        assert_eq!(fs::read(&baseline).unwrap(), prior);
        assert_eq!(fs::read_to_string(&file).unwrap(), "kind: [");
        let report: Value = serde_json::from_str(&resolve("adopt", true)).unwrap();
        assert_eq!(report["affectedDefinitions"], json!([definition]));
        if recipe == TRACKER {
            assert_eq!(report["lookupReview"][0]["comparison"], "prior-unavailable");
        }
        assert_eq!(fs::read(&file).unwrap(), original);
    }
}

#[test]
#[ignore = "needs the real Evidence binary in EVIDENCE_BIN"]
fn replay_rejects_wrong_private_facts_even_when_the_boolean_is_unchanged() {
    for (recipe, name) in [
        (TRACKER, "linked-active-status"),
        (EVENTS, "repeated-registered-parent"),
    ] {
        let workspace = tempfile::tempdir().unwrap();
        let project = workspace.path();
        imported(project, recipe);
        cli(project, &["test"], None, true, true);
        let mut suite = fixture(project, name);
        let facts = &mut suite["cases"][0]["expected"]["facts"];
        if recipe == TRACKER {
            facts["record_reference"] = json!("TeiSynthetic01");
        } else {
            facts["parent_references"] = json!(["PersonSyntheticA"]);
        }
        fs::write(
            project.join(format!("fixtures/{name}.yaml")),
            serde_norway::to_string(&suite).unwrap(),
        )
        .unwrap();
        let message = cli(project, &["test"], None, true, false);
        assert!(
            message.contains("reference exact facts did not match"),
            "{message}"
        );
    }
}

#[test]
#[ignore = "needs the real Evidence binary in EVIDENCE_BIN"]
fn reviewed_status_code_update_preserves_the_request_and_outcomes() {
    use registry_platform_config::sha256_uri;
    let workspace = tempfile::tempdir().unwrap();
    let project = workspace.path().join("project");
    imported(&project, TRACKER);
    let local = project.join("functions/derive-linked-active-status.rhai");
    let edit = format!("{}// Local review\n", fs::read_to_string(&local).unwrap());
    fs::write(&local, &edit).unwrap();
    cli(&project, &["test"], None, true, true);

    let next = workspace.path().join("next");
    copy_tree(&export(TRACKER), &next);
    let pack_path = format!("adapter-packs/{TRACKER}/pack.yaml");
    let script_path = format!("adapter-packs/{TRACKER}/scripts/source-recipe.rhai");
    let script = fs::read_to_string(next.join(&script_path)).unwrap();
    let revised = script.replace("if status == \"ACTIVE\"", "if status == \"A\"");
    assert_ne!(script, revised);
    fs::write(next.join(&script_path), &revised).unwrap();

    let baseline = project.join(".evidence/source-imports/state.json");
    let state = fs::read(&baseline).unwrap();
    let refused = cli(&project, &["source", "update"], Some(&next), true, false);
    assert!(refused.contains("checksum"), "{refused}");
    assert_eq!(fs::read(&baseline).unwrap(), state);
    assert_eq!(
        fs::read_to_string(project.join(&script_path)).unwrap(),
        script
    );
    assert_eq!(fs::read_to_string(&local).unwrap(), edit);

    let pack = fs::read_to_string(next.join(&pack_path)).unwrap();
    let pinned = pack.replace(
        &sha256_uri(script.as_bytes()),
        &sha256_uri(revised.as_bytes()),
    );
    fs::write(next.join(&pack_path), &pinned).unwrap();
    let manifest = next.join("source-export.json");
    let inventory = fs::read_to_string(&manifest)
        .unwrap()
        .replace(
            &sha256_uri(script.as_bytes()),
            &sha256_uri(revised.as_bytes()),
        )
        .replace(&sha256_uri(pack.as_bytes()), &sha256_uri(pinned.as_bytes()));
    fs::write(manifest, inventory).unwrap();

    // The candidate is pinned correctly, but the examples still model
    // the old wire code. Target validation must reject it transactionally.
    let refused = cli(&project, &["source", "update"], Some(&next), true, false);
    assert!(
        refused.contains("Evidence rejected a deployment fixture"),
        "{refused}"
    );
    assert_eq!(fs::read(&baseline).unwrap(), state);
    assert_eq!(
        fs::read_to_string(project.join(&script_path)).unwrap(),
        script
    );
    assert_eq!(fs::read_to_string(&local).unwrap(), edit);

    // Change one recorded provider response. All requests, exact private
    // facts, Boolean results and unavailable cases retain their previous pins.
    let fixture_path = project.join("fixtures/linked-active-status.yaml");
    let recorded = fs::read_to_string(&fixture_path).unwrap();
    assert_eq!(recorded.matches("value: ACTIVE").count(), 1);
    let changed = recorded.replace("value: ACTIVE", "value: A");
    fs::write(fixture_path, changed).unwrap();
    let diff = cli(
        &project,
        &["--format", "json", "source", "diff"],
        Some(&next),
        true,
        true,
    );
    let report: Value = serde_json::from_str(&diff).unwrap();
    let review = &report["lookupReview"][0];
    assert_eq!(
        review["project"]["reads"][1]["query"]["program"],
        "constant Prg00000002"
    );
    assert_eq!(review["selectedEnvironment"]["recipient"], "unverified");
    assert_eq!(fs::read(&baseline).unwrap(), state);
    cli(&project, &["source", "update"], Some(&next), true, true);
    assert_ne!(fs::read(&baseline).unwrap(), state);
    assert_eq!(
        fs::read_to_string(project.join(&script_path)).unwrap(),
        revised
    );
    assert_eq!(fs::read_to_string(local).unwrap(), edit);

    cli(&project, &["test"], None, true, true);
}
