// SPDX-License-Identifier: Apache-2.0
use std::cell::Cell;

use anyhow::bail;

use super::*;

const JOURNEY: &str = "sha256:journey";

struct Project {
    scratch: tempfile::TempDir,
}

impl Project {
    fn new() -> Self {
        let scratch = tempfile::tempdir().unwrap();
        for (path, text) in [
            ("project/registry.yaml", "kind: RegistryProject\n"),
            ("project/tests/journeys.yaml", "journeys: []\n"),
            ("project/dev-journeys.yaml", "journeys: []\n"),
            ("project/README.md", "Facility registry\n"),
            ("project/casework/casework.yaml", "excludeInitiator: true\n"),
            ("project/casework/README.md", "Reviews\n"),
        ] {
            let path = scratch.path().join(path);
            fs::create_dir_all(path.parent().unwrap()).unwrap();
            fs::write(path, text).unwrap();
        }
        fs::create_dir(scratch.path().join("state")).unwrap();
        Self { scratch }
    }

    fn state(&self) -> PathBuf {
        self.scratch.path().join("state")
    }

    fn write(&self, path: &str, text: &str) {
        fs::write(self.scratch.path().join("project").join(path), text).unwrap();
    }

    fn input(&self, dev: &str) -> RunInput {
        serde_json::from_value(json!({
            "run_id": "0123456789abcdef0123456789abcdef",
            "project": self.scratch.path().join("project"),
            "ttl_seconds": 300,
            "authored_digests": {"dev": dev, "service": "sha256:service"},
            "plan": {
                "issuer": "https://issuer.example.invalid",
                "products": [
                    {"product": "breg", "project": ".", "audience": "registry"},
                    {"product": "casework", "project": "casework", "audience": "casework"}
                ],
                "people": {},
                "journeyFile": "dev-journeys.yaml"
            },
            "schema_people": [], "casework_principals": {}, "binaries": {}
        }))
        .unwrap()
    }

    /// The passes a start reads for this project as it is now authored.
    fn passes(&self, dev: &str, revision: &str) -> JourneyPasses {
        let input = self.input(dev);
        let run = self.scratch.path().join("runs/current");
        let sources = authored_sources(&input, &run, None).unwrap();
        let revisions = BTreeMap::from([("breg".to_owned(), revision.to_owned())]);
        JourneyPasses::load(&self.state(), &input, &revisions, &sources).unwrap()
    }

    /// Start once: run the tests unless reuse stands, and say whether they ran.
    fn start(&self, revision: &str, passes: bool) -> (bool, Result<()>) {
        let project = self.scratch.path().join("project");
        let inputs = breg_test_inputs(&self.input("sha256:dev"), &project, revision).unwrap();
        let ran = Cell::new(false);
        let result = breg_tests(Some(&self.state()), "breg", Some(&inputs), true, || {
            ran.set(true);
            if !passes {
                bail!("bregctl test refused the declared project");
            }
            Ok(())
        });
        (ran.get(), result)
    }
}

#[test]
fn breg_tests_run_again_only_when_something_they_read_changed() {
    let project = Project::new();
    // A first start, or state an older version left, holds no record.
    assert!(matches!(project.start("one", true), (true, Ok(()))));
    assert!(matches!(project.start("one", true), (false, Ok(()))));

    project.write("README.md", "Edited\n");
    assert!(
        !project.start("one", true).0,
        "README.md is not a test input"
    );

    project.write("tests/journeys.yaml", "journeys: [changed]\n");
    assert!(project.start("one", true).0, "the tests changed");
    assert!(
        project.start("two", true).0,
        "the compiled registry changed"
    );
    assert!(!project.start("two", true).0);
}

#[test]
fn a_failed_breg_test_is_never_recorded_as_a_pass() {
    let project = Project::new();
    project.start("one", true).1.unwrap();

    project.write("tests/journeys.yaml", "journeys: [wrong]\n");
    for _ in 0..2 {
        let (ran, result) = project.start("one", false);
        assert!(ran, "a failure is not reused");
        assert!(result.unwrap_err().to_string().contains("bregctl test"));
    }

    project.write("tests/journeys.yaml", "journeys: [fixed]\n");
    assert!(matches!(project.start("one", true), (true, Ok(()))));
    assert!(matches!(project.start("one", true), (false, Ok(()))));
}

#[test]
fn a_changed_project_or_a_supplied_database_always_runs_the_breg_tests() {
    let project = Project::new();
    let ran = Cell::new(0);
    let test = || {
        ran.set(ran.get() + 1);
        Ok(())
    };
    breg_tests(Some(&project.state()), "breg", Some("same"), false, test).unwrap();
    breg_tests(Some(&project.state()), "breg", Some("same"), false, test).unwrap();
    breg_tests(None, "breg", None, false, test).unwrap();
    assert_eq!(ran.get(), 3);
}

#[test]
fn a_kept_journey_is_covered_until_the_configuration_changes() {
    let project = Project::new();
    let mut passes = project.passes("sha256:dev", "one");
    assert!(!passes.covers("smoke", JOURNEY), "nothing passed yet");
    passes.record("smoke", JOURNEY).unwrap();
    assert!(project.passes("sha256:dev", "one").covers("smoke", JOURNEY));

    for unrelated in [
        "README.md",
        "casework/README.md",
        "dev-journeys.yaml",
        "tests/journeys.yaml",
    ] {
        project.write(unrelated, "edited\n");
        assert!(
            project.passes("sha256:dev", "one").covers("smoke", JOURNEY),
            "{unrelated}"
        );
    }

    assert!(!project
        .passes("sha256:other", "one")
        .covers("smoke", JOURNEY));
    assert!(!project.passes("sha256:dev", "two").covers("smoke", JOURNEY));
    project.write("casework/casework.yaml", "excludeInitiator: false\n");
    let mut changed = project.passes("sha256:dev", "one");
    assert!(!changed.covers("smoke", JOURNEY));
    // Both changed: the edited journey runs again and proves the new
    // configuration for itself alone.
    changed.record("edited", "sha256:edited").unwrap();
    let next = project.passes("sha256:dev", "one");
    assert!(next.covers("edited", "sha256:edited"));
    assert!(!next.covers("smoke", JOURNEY));

    project.write("casework/casework.yaml", "excludeInitiator: true\n");
    assert!(
        project.passes("sha256:dev", "one").covers("smoke", JOURNEY),
        "the original configuration still has its pass"
    );
}

#[test]
fn another_tool_version_is_another_configuration() {
    let project = Project::new();
    let input = project.input("sha256:dev");
    let of = |version| configuration(version, &input, &BTreeMap::new(), "sources").unwrap();
    assert_eq!(of("1.0.0"), of("1.0.0"));
    assert_ne!(of("1.0.0"), of("1.0.1"));
}

#[test]
fn state_from_an_older_version_or_a_damaged_record_counts_as_changed() {
    let project = Project::new();
    write_private(
        &project.state().join("scenarios.json"),
        br#"{"smoke":"sha256:journey"}"#,
    )
    .unwrap();
    assert!(!project.passes("sha256:dev", "one").covers("smoke", JOURNEY));
    write_private(&project.state().join(JOURNEY_PASSES), b"not json").unwrap();
    assert!(!project.passes("sha256:dev", "one").covers("smoke", JOURNEY));
}

#[test]
fn a_run_directory_inside_a_product_is_not_configuration() {
    let project = Project::new();
    let input = project.input("sha256:dev");
    let run = input.project.join("casework/runs/current");
    let before = authored_sources(&input, &run, None).unwrap();
    fs::create_dir_all(&run).unwrap();
    fs::write(run.join("report.json"), "{}").unwrap();
    assert_eq!(authored_sources(&input, &run, None).unwrap(), before);
}

#[test]
fn an_untested_journey_qualifies_ready_with_its_count_and_a_next_step() {
    let run = "0123456789abcdef0123456789abcdef";
    let covered = skipped_journey("read", run, true);
    assert_eq!(
        covered,
        json!({"id": "read", "result": "skipped", "steps": []})
    );
    let mut report = json!({"run_id": run, "status": "ready", "scenarios": [covered]});
    assert_eq!(untested_journeys(&report), None);

    let untested = skipped_journey("approve", run, false);
    assert_eq!(untested["result"], "skipped");
    assert_eq!(untested["skipReason"], "configuration-changed");
    report["scenarios"].as_array_mut().unwrap().push(untested);
    let mut human = Vec::new();
    crate::emit(&mut human, &report, false).unwrap();
    assert_eq!(
        String::from_utf8(human).unwrap(),
        format!(
            "Run {run} ready
  Not tested with the current configuration: 1 of 2 journeys. Each passed earlier with a different or unrecorded configuration, and was skipped because it already ran on the kept development data. To test again, run rstack dev stop {run} --clean, then in the project directory run rstack dev start . with the options you used for this run. --clean permanently deletes this project's development data.
  Journey read skipped
  Journey approve skipped
"
        )
    );
}
