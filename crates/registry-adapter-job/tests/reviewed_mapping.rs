// SPDX-License-Identifier: Apache-2.0

#[path = "support/job_fixture.rs"]
mod job_fixture;
#[path = "support/reviewed.rs"]
mod reviewed;

use registry_adapter_core::JobDestination;
use registry_adapter_engine::job::{compile_job, run_job_page};
use registry_adapter_job::projection;
use serde_json::{json, Value};

#[tokio::test]
async fn reviewed_job_refuses_an_in_memory_table_substitution_under_the_same_pack_pin() {
    use registry_adapter_core::{
        AdapterPack, ADAPTER_PACK_API_VERSION, ADAPTER_PACK_KIND, ADAPTER_PROFILE_API_VERSION,
        ADAPTER_PROFILE_KIND, ADAPTER_PROJECT_API_VERSION, ADAPTER_PROJECT_KIND,
    };
    use registry_adapter_engine::{
        artifacts::PackArtifactBytes, compile, job_sources::JobRuntimeConfig, load::read_artifact,
        CompileInputs, EngineProfileKind,
    };
    let fixture = reviewed::fixture("immediate").await;
    let dir = fixture.job.parent().unwrap();
    let runtime = JobRuntimeConfig::load(&fixture.runtime).unwrap();
    let (pack, pack_bytes) =
        read_artifact::<AdapterPack>(&fixture.pack, ADAPTER_PACK_KIND, ADAPTER_PACK_API_VERSION)
            .unwrap();
    let (profile, profile_bytes) = read_artifact(
        &dir.join("profile.yaml"),
        ADAPTER_PROFILE_KIND,
        ADAPTER_PROFILE_API_VERSION,
    )
    .unwrap();
    let (project, project_bytes) = read_artifact(
        &dir.join("project.yaml"),
        ADAPTER_PROJECT_KIND,
        ADAPTER_PROJECT_API_VERSION,
    )
    .unwrap();
    let job = compile_job(&fixture.pack, &fixture.job, &fixture.runtime)
        .unwrap()
        .job;
    let capture = |files: &[&str]| {
        PackArtifactBytes::new(
            files
                .iter()
                .map(|path| (path.to_string(), std::fs::read(dir.join(path)).unwrap())),
        )
    };
    let inputs = CompileInputs {
        pack: &pack,
        project: &project,
        profile: &profile,
        job: Some(&job),
        bindings: &runtime.core,
        sources: None,
        pack_bytes: &pack_bytes,
        project_bytes: &project_bytes,
        profile_bytes: &profile_bytes,
        pack_artifacts: &capture(&["scripts/page.rhai"]),
        job_artifacts: &capture(&[
            "mappings/direct-breg.rhai",
            "mappings/contacts.mapping.yaml",
            "mappings/target.json",
        ]),
    };
    compile(&inputs, EngineProfileKind::Job).expect("the reviewed closure compiles");
    let mut substituted = pack.clone();
    substituted.code_maps = serde_json::from_value(
        json!([{"id":"roles","entries":{"home":"CHANGED-CODE","work":"W"}}]),
    )
    .unwrap();
    let error = compile(
        &CompileInputs {
            pack: &substituted,
            ..inputs
        },
        EngineProfileKind::Job,
    )
    .expect_err("the pinned bytes still map home to H");
    assert!(error.diagnostics.iter().any(
        |d| d.code == "adapter.project.pin-digest-mismatch" && d.path == "/source/pack/digest"
    ));
    assert!(!error.to_string().contains("CHANGED-CODE"));
    assert!(fixture.double.requests().is_empty());
}

#[tokio::test]
async fn reviewed_mapping_runs_both_modes_on_a_real_page_and_refuses_bad_relationships_and_codes() {
    for mode in ["immediate", "proposal"] {
        let fixture = reviewed::fixture(mode).await;
        let program = compile_job(&fixture.pack, &fixture.job, &fixture.runtime).unwrap();
        let page = run_job_page(&program, None).await.unwrap().page;
        let source = &page.items[0].value;
        let projected = projection::reviewed(&program.job.projection, source).unwrap();
        assert_eq!(
            projected,
            json!({"contacts":[{"id":"2","role":"home","zone":"A"},
            {"id":"1","role":"home","zone":"A"}],"zones":[{"id":"A","label":"North"}]})
        );
        let JobDestination::DirectBreg { mapping, .. } = &program.job.destination else {
            unreachable!()
        };
        let map = |body: &Value| {
            program.map_destination(mapping, &json!({"body":body,"headers":{},"properties":{}}))
        };
        let expected = json!({"contacts":[{"id":"2","category":"H","area":"North"},{"id":"1","category":"H","area":"North"}]});
        let expected = if mode == "proposal" {
            json!({"startInput":{"input":expected},"submitBody":{}})
        } else {
            expected
        };
        assert_eq!(map(&projected).unwrap(), expected);
        for (field, value) in [("role", "unknown"), ("zone", "missing"), ("id", "2")] {
            let mut invalid = projected.clone();
            invalid["contacts"][1][field] = json!(value);
            let refusal = map(&invalid).unwrap_err();
            assert_eq!(refusal.to_string(), "the script raised an error");
        }
        reviewed::replace_pack(&fixture, |p| p.replace("work: W", "work: Workplace"));
        let changed = compile_job(&fixture.pack, &fixture.job, &fixture.runtime).unwrap();
        assert_ne!(
            program.mapping_identity().unwrap(),
            changed.mapping_identity().unwrap()
        );
        assert_eq!(
            changed
                .map_destination(mapping, &json!({"body":projected}))
                .unwrap(),
            expected
        );
        assert_eq!(map(&projected).unwrap(), expected);
    }
}

#[tokio::test]
async fn reviewed_mapping_cannot_omit_pins_change_modes_or_select_whole_arrays() {
    let fixture = reviewed::fixture("immediate").await;
    let original: Value = serde_json::from_slice(&std::fs::read(&fixture.job).unwrap()).unwrap();
    for failure in [
        "model",
        "schema",
        "unbound",
        "mode",
        "projection",
        "path",
        "script",
        "missing-child",
        "missing-key",
        "missing-alias-field",
    ] {
        let mut edited = original.clone();
        let binding = &mut edited["destination"]["mapping"];
        match failure {
            "model" | "schema" => {
                binding[failure]["digest"] = json!(registry_platform_config::sha256_uri(b"stale"))
            }
            "script" => binding["digest"] = json!(registry_platform_config::sha256_uri(b"stale")),
            "unbound" => {
                binding.as_object_mut().unwrap().remove("model");
                binding.as_object_mut().unwrap().remove("schema");
            }
            "mode" => edited["destination"]["mode"] = json!("proposal"),
            "path" => binding["schema"]["file"] = json!("mappings/../target.json"),
            "missing-child" | "missing-key" | "missing-alias-field" => {
                let index = match failure {
                    "missing-child" => 2,
                    "missing-key" => 3,
                    _ => 4,
                };
                edited["projection"]["fields"]
                    .as_array_mut()
                    .unwrap()
                    .remove(index);
            }
            _ => {
                edited["projection"]["fields"] = json!(["contacts", "zones[].id", "zones[].label"])
            }
        }
        std::fs::write(&fixture.job, serde_json::to_vec(&edited).unwrap()).unwrap();
        assert!(
            compile_job(&fixture.pack, &fixture.job, &fixture.runtime).is_err(),
            "{failure}"
        );
        assert!(fixture.double.requests().is_empty());
    }
}
