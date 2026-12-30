// SPDX-License-Identifier: Apache-2.0
//! `caseworkctl check` asks the author to say whether the person who asked
//! for a review may decide it, at every stage that leaves the key out.

use std::path::Path;

use serde_json::Value;

#[path = "support/cli.rs"]
#[allow(dead_code)]
mod cli;

const CODE: &str = "casework.review-policy.undeclared-initiator-exclusion";
const KEY: &str = "excludeInitiator: true\n";

struct Project(tempfile::TempDir);

impl Project {
    /// A maintained starter whose stages all exclude the initiator, with each
    /// `excludeInitiator` line replaced in order.
    fn with_stages(template: &str, stages: &[Option<bool>]) -> Self {
        let root = tempfile::tempdir().expect("temporary directory");
        let project = Self(root);
        let path = project.path();
        run(&["init", path.to_str().unwrap(), "--template", template], 0);
        project.edit(|authored| {
            let mut parts = authored.split(KEY);
            let mut edited = parts.next().unwrap().to_owned();
            let mut declared = stages.iter();
            for part in parts {
                match declared.next().expect("one entry per stage") {
                    Some(value) => edited.push_str(&format!("excludeInitiator: {value}\n")),
                    None => {
                        // Drop the line, including its indentation or list dash.
                        let indentation = edited.rfind('\n').unwrap() + 1;
                        assert!(edited[indentation..].trim().is_empty());
                        edited.truncate(indentation);
                    }
                }
                edited.push_str(part);
            }
            assert!(declared.next().is_none(), "one entry per stage");
            edited
        });
        project
    }

    fn path(&self) -> std::path::PathBuf {
        self.0.path().canonicalize().unwrap().join("project")
    }

    fn edit(&self, change: impl FnOnce(String) -> String) {
        let file = self.path().join("casework.yaml");
        let authored = std::fs::read_to_string(&file).unwrap();
        std::fs::write(file, change(authored)).unwrap();
    }

    fn check(&self, arguments: &[&str], exit: i32) -> Value {
        let path = self.path();
        let mut all = vec!["check", path.to_str().unwrap()];
        all.extend_from_slice(arguments);
        run(&all, exit)
    }
}

fn run(arguments: &[&str], exit: i32) -> Value {
    let mut all = vec!["--format", "json"];
    all.extend_from_slice(arguments);
    let output = cli::caseworkctl(&all);
    let report: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{arguments:?}: {}", String::from_utf8_lossy(&output.stderr)));
    assert_eq!(output.status.code(), Some(exit), "{arguments:?}: {report}");
    report
}

fn findings(report: &Value) -> Vec<&Value> {
    report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|item| item["code"] == CODE)
        .collect()
}

const SINGLE: &str = "single-reviewer-approval";
const STAGED: &str = "technical-check-then-authorization";

#[test]
fn an_omitted_key_is_a_warning_that_names_the_stage() {
    let project = Project::with_stages(SINGLE, &[None]);
    let report = project.check(&[], 0);
    let [finding] = findings(&report)[..] else {
        panic!("one stage, one warning: {report}");
    };
    assert_eq!(finding["severity"], "warning");
    assert_eq!(
        finding["path"],
        "/reviewPolicies/single-reviewer-approval/stages/0/excludeInitiator"
    );
    assert_eq!(
        finding["message"],
        "stage \"review\" does not set excludeInitiator, so a person who asked for the review and holds a deciding profile can decide it at this stage"
    );
    assert_eq!(
        finding["suggestedAction"],
        "Write excludeInitiator: true to stop that person from deciding, or excludeInitiator: false when that is intended."
    );
    let line = finding["source"]["line"].as_u64().unwrap() as usize;
    let authored = std::fs::read_to_string(project.path().join("casework.yaml")).unwrap();
    assert!(
        authored.lines().nth(line - 1).unwrap().contains("- "),
        "the position is the stage itself"
    );
}

#[test]
fn a_declared_choice_is_not_a_warning_and_false_keeps_the_policy_digest() {
    let digest = |report: &Value| report["policyBindings"][0]["digest"].clone();
    let omitted = Project::with_stages(SINGLE, &[None]).check(&[], 0);
    let allowed = Project::with_stages(SINGLE, &[Some(false)]).check(&["--deny-warnings"], 0);
    let excluded = Project::with_stages(SINGLE, &[Some(true)]).check(&["--deny-warnings"], 0);
    assert!(findings(&allowed).is_empty());
    assert!(findings(&excluded).is_empty());
    assert_eq!(digest(&omitted), digest(&allowed));
    assert_ne!(digest(&omitted), digest(&excluded));
}

#[test]
fn each_undeclared_stage_has_its_own_warning() {
    let stages = |declared: &[Option<bool>]| {
        let report = Project::with_stages(STAGED, declared).check(&[], 0);
        findings(&report)
            .iter()
            .map(|finding| finding["message"].as_str().unwrap().to_owned())
            .map(|message| message.split('"').nth(1).unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    assert_eq!(stages(&[None, None]), ["technical-check", "authorization"]);
    assert_eq!(stages(&[Some(true), None]), ["authorization"]);
    assert_eq!(stages(&[None, Some(false)]), ["technical-check"]);
}

#[test]
fn a_producer_without_a_trusted_initiator_gets_the_whole_fix() {
    let project = Project::with_stages(SINGLE, &[None]);
    let mut removed = String::new();
    project.edit(|authored| {
        authored
            .split_inclusive('\n')
            .filter(|line| {
                let initiator = line.trim_start().starts_with("trustedInitiator");
                if initiator {
                    removed.push_str(line);
                }
                !initiator
            })
            .collect()
    });
    assert_eq!(removed.lines().count(), 2);
    let report = project.check(&[], 0);
    assert_eq!(
        findings(&report)[0]["suggestedAction"],
        "Write excludeInitiator: false when that is intended. To stop that person from deciding, write excludeInitiator: true and set trustedInitiatorIssuer and trustedInitiatorPrincipalClaim on every trusted producer that submits this policy."
    );

    // Both parts of the second choice are needed, and together they pass.
    project.edit(|authored| {
        authored.replacen(
            "requiredApprovals: 1\n",
            "requiredApprovals: 1\n      excludeInitiator: true\n",
            1,
        )
    });
    let refused = project.check(&[], 1);
    assert_eq!(
        refused["diagnostics"][0]["code"],
        "casework.review-producer.missing-trusted-initiator-issuer"
    );
    project.edit(|authored| {
        authored.replacen(
            "    profile: requester\n",
            &format!("    profile: requester\n{removed}"),
            1,
        )
    });
    let report = project.check(&["--deny-warnings"], 0);
    assert!(findings(&report).is_empty());
}

#[test]
fn the_warning_can_be_denied_or_accepted_and_never_blocks_a_package() {
    let project = Project::with_stages(SINGLE, &[None]);
    let refused = project.check(&["--deny-warnings"], 1);
    let scope = &findings(&refused)[0]["scope"];
    assert_eq!(scope["file"], "casework.yaml");
    std::fs::write(
        project.path().join("check-acceptances.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: {CODE}\n    scope:\n      file: casework.yaml\n      path: {}\n    reason: Synthetic acceptance.\n",
            scope["path"].as_str().unwrap()
        ),
    )
    .unwrap();
    let accepted = project.check(&["--deny-warnings"], 0);
    assert_eq!(
        findings(&accepted)[0]["acceptedReason"],
        "Synthetic acceptance."
    );
    std::fs::remove_file(project.path().join("check-acceptances.yaml")).unwrap();

    let path = project.path();
    let path = path.to_str().unwrap();
    let runtime = project.path().join("runtime.example.yaml");
    let with_runtime = project.check(&["--runtime-config", runtime.to_str().unwrap()], 0);
    assert_eq!(findings(&with_runtime).len(), 1);
    run(&["package", path, "--dry-run"], 0);
    run(&["test", path, "--deny-warnings"], 0);
    let explained = run(&["explain", path], 0);
    assert_eq!(
        explained["reviewPolicies"][0]["stages"][0]["excludeInitiator"],
        false
    );
}

#[test]
fn every_maintained_project_declares_its_choice() {
    let repository = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    for project in [
        "products/casework/examples/applicant-asks",
        "products/casework/examples/canonical-review",
        "products/casework/examples/laboratory-report",
        "products/casework/examples/laboratory-results",
        "products/casework/examples/multi-stage-routing-clocks",
        "products/casework/examples/office-question",
        "products/casework/examples/stage-outcomes",
        "products/casework/examples/standalone-decision",
        "products/breg/acceptance/reviewed-evidence-journey/casework",
        "products/platform/examples/licensing/casework",
        "products/platform/examples/service-previews/permit-review/casework",
        "products/platform/examples/service-previews/task-notices/casework",
    ] {
        let path = repository.join(project);
        let output = cli::caseworkctl(&["--format", "json", "check", path.to_str().unwrap()]);
        let report: Value = serde_json::from_slice(&output.stdout).unwrap();
        assert!(findings(&report).is_empty(), "{project}: {report}");
    }
    for template in [
        "standalone-decision",
        "canonical-review",
        SINGLE,
        "two-peer-approval",
        STAGED,
    ] {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap().join("project");
        let path = path.to_str().unwrap();
        run(&["init", path, "--template", template], 0);
        run(&["check", path, "--deny-warnings"], 0);
    }
}

/// Two sign-in services can be intended. The project then says so with a
/// reason, and no policy digest changes.
#[test]
fn an_intended_second_sign_in_address_is_accepted_with_a_reason() {
    let root = tempfile::tempdir().expect("temporary directory");
    let project = root.path().canonicalize().unwrap().join("project");
    let directory = project.to_str().unwrap();
    run(&["init", directory, "--template", "canonical-review"], 0);
    let runtime = project.join("runtime.example.yaml");
    let check = [
        "check",
        directory,
        "--runtime-config",
        runtime.to_str().unwrap(),
    ];
    let strict = [&check[..], &["--deny-warnings"]].concat();
    run(&strict, 0);

    let authored = std::fs::read_to_string(&runtime).unwrap();
    let address = "        issuer: https://identity.example.test\n";
    assert!(authored.contains(address));
    std::fs::write(
        &runtime,
        authored.replace(address, "        issuer: https://staff.example.test\n"),
    )
    .unwrap();
    let code = "casework.runtime.initiator-issuer-differs";
    let warning = |report: &Value| {
        let found: Vec<_> = report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|item| item["code"] == code)
            .cloned()
            .collect();
        assert_eq!(found.len(), 1, "{report}");
        found[0].clone()
    };
    let report = run(&check, 0);
    let scope = warning(&report)["scope"].clone();
    assert_eq!(scope["file"], "runtime.example.yaml", "{report}");
    warning(&run(&strict, 1));

    std::fs::write(
        project.join("check-acceptances.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/platform/check-acceptances/v1alpha1\nkind: PlatformCheckAcceptances\nacceptances:\n  - code: {code}\n    scope:\n      file: {}\n      path: {}\n    reason: Applicants use the national service, and two officers approve.\n",
            scope["file"].as_str().unwrap(),
            scope["path"].as_str().unwrap()
        ),
    )
    .unwrap();
    let accepted = run(&strict, 0);
    assert!(
        warning(&accepted)["acceptedReason"]
            .as_str()
            .unwrap()
            .contains("two officers"),
        "{accepted}"
    );
    assert_eq!(accepted["policyBindings"], report["policyBindings"]);
}
