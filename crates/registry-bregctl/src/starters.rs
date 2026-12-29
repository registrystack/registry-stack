// SPDX-License-Identifier: Apache-2.0
//! `init --template <ID>`: one of the shipped starter registry projects.
//!
//! Each starter under `products/breg/examples/` is an ordinary authored BReg
//! project checked in to the repository. This module embeds those files at
//! compile time. A starter may remove an explicitly optional advanced grant
//! while retaining the owning example as its documented source.

use std::collections::BTreeMap;
use std::path::Path;

use clap::builder::PossibleValuesParser;

use crate::{
    artifact_report, compile, compiler_findings, diagnostic, init_media_type, source_failure,
    tool_diagnostic, DiagnosticArtifact, FailureReport, ProfileArg, SuccessReport, SuggestedAction,
};

/// One starter's embedded files: the path it is written at, relative to the
/// project root, paired with its contents exactly as checked in under
/// `products/breg/examples/`.
struct Starter {
    id: &'static str,
    files: &'static [(&'static str, &'static [u8])],
    replacements: &'static [Replacement],
}

struct Replacement {
    path: &'static str,
    from: &'static [u8],
    to: &'static [u8],
}

pub(crate) const DEFAULT_TEMPLATE: &str = "minimal-directory";

const STARTERS: &[Starter] = &[
    Starter {
        id: DEFAULT_TEMPLATE,
        replacements: &[],
        files: &[
            ("service.yaml", include_bytes!("../../../products/breg/examples/minimal/service.yaml")),
            ("dev.yaml", include_bytes!("../../../products/breg/examples/minimal/dev.yaml")),
            ("dev-journeys.yaml", include_bytes!("../../../products/breg/examples/minimal/dev-journeys.yaml")),
            (
                "README.md",
                include_bytes!("../../../products/breg/examples/minimal/README.md"),
            ),
            (
                "registry.yaml",
                include_bytes!("../../../products/breg/examples/minimal/registry.yaml"),
            ),
            (
                "runtime.example.yaml",
                include_bytes!("../../../products/breg/examples/minimal/runtime.example.yaml"),
            ),
            (
                "tests/journeys.yaml",
                include_bytes!("../../../products/breg/examples/minimal/tests/journeys.yaml"),
            ),
            (
                "examples/scenarios.json",
                include_bytes!("../../../products/breg/examples/minimal/examples/scenarios.json"),
            ),
            (
                "examples/inputs/contact.json",
                include_bytes!(
                    "../../../products/breg/examples/minimal/examples/inputs/contact.json"
                ),
            ),
            (
                "examples/inputs/email-update.json",
                include_bytes!(
                    "../../../products/breg/examples/minimal/examples/inputs/email-update.json"
                ),
            ),
            (
                "examples/inputs/registration.json",
                include_bytes!(
                    "../../../products/breg/examples/minimal/examples/inputs/registration.json"
                ),
            ),
        ],
    },
    Starter {
        id: "facility-registry",
        replacements: &[
            Replacement {
                path: "registry.yaml",
                from: b"          readPaths:\n            - path: operators\n              readableFields: [operator-code, status, jurisdiction]\n",
                to: b"",
            },
            Replacement {
                path: "README.md",
                from: b"`bregctl check` reports an intentional related-disclosure advisory. The\n`operators` related read uses the selected facility root profile, so review that\ngrant alongside direct operator access. This project gives both reads the same\njurisdiction claim and readable field set. Sharing a claim name does not prove\nthat linked operator rows meet the direct grant's boundary. The related read\napplies the facility boundary; the direct operator grant does not restrict it.\n",
                to: b"The starter keeps operator access on its direct jurisdiction-bound routes. The\nadvanced source example also demonstrates an optional `operators` related read;\nreview that grant before adding it because a related read uses the facility root\nprofile instead of the operator profile's row boundaries.\n",
            },
        ],
        files: &[
            ("service.yaml", include_bytes!("../../../products/breg/examples/facility/service.yaml")),
            (
                "check-acceptances.yaml",
                include_bytes!("../../../products/breg/examples/facility/check-acceptances.yaml"),
            ),
            ("dev.yaml", include_bytes!("../../../products/breg/examples/facility/dev.yaml")),
            ("dev-journeys.yaml", include_bytes!("../../../products/breg/examples/facility/dev-journeys.yaml")),
            (
                "README.md",
                include_bytes!("../../../products/breg/examples/facility/README.md"),
            ),
            (
                "tests/journeys.yaml",
                include_bytes!("../../../products/breg/examples/facility/tests/journeys.yaml"),
            ),
            (
                "examples/scenarios.json",
                include_bytes!("../../../products/breg/examples/facility/examples/scenarios.json"),
            ),
            (
                "examples/inputs/facility.json",
                include_bytes!(
                    "../../../products/breg/examples/facility/examples/inputs/facility.json"
                ),
            ),
            (
                "examples/inputs/deactivation.json",
                include_bytes!(
                    "../../../products/breg/examples/facility/examples/inputs/deactivation.json"
                ),
            ),
            (
                "examples/inputs/correction.json",
                include_bytes!(
                    "../../../products/breg/examples/facility/examples/inputs/correction.json"
                ),
            ),
            (
                "examples/inputs/empty.json",
                include_bytes!(
                    "../../../products/breg/examples/facility/examples/inputs/empty.json"
                ),
            ),
            (
                "registry.yaml",
                include_bytes!("../../../products/breg/examples/facility/registry.yaml"),
            ),
            (
                "plans/correct-address.rhai",
                include_bytes!(
                    "../../../products/breg/examples/facility/plans/correct-address.rhai"
                ),
            ),
        ],
    },
];

/// The starter ids this binary ships, in the order they are declared.
pub(crate) fn ids() -> Vec<&'static str> {
    STARTERS.iter().map(|starter| starter.id).collect()
}

/// A Clap parser exposing the shipped starter ids from the catalog itself.
pub(crate) fn value_parser() -> PossibleValuesParser {
    PossibleValuesParser::new(ids())
}

fn lookup(id: &str) -> Option<&'static Starter> {
    STARTERS.iter().find(|starter| starter.id == id)
}

/// The starter ids, quoted and comma-joined, for a refusal message.
fn names() -> String {
    ids()
        .iter()
        .map(|id| format!("`{id}`"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Writes the shipped starter project named `id` into `destination`.
pub(crate) fn run(destination: &Path, id: &str) -> Result<SuccessReport, FailureReport> {
    let Some(starter) = lookup(id) else {
        return Err(source_failure(
            "init",
            diagnostic(
                "init.template.unknown",
                "arguments",
                &format!(
                    "`{id}` is not a shipped starter template; the templates are {}",
                    names()
                ),
            ),
            DiagnosticArtifact::CommandArguments,
            SuggestedAction::CorrectCommandUsage,
        ));
    };
    let mut files: BTreeMap<String, Vec<u8>> = starter
        .files
        .iter()
        .map(|(path, bytes)| ((*path).to_owned(), materialize(starter, path, bytes)))
        .collect();
    crate::agent_rules::add(&mut files);
    crate::write_source_files(destination, &files).map_err(|diagnostic| FailureReport {
        ok: false,
        command: "init",
        diagnostics: vec![tool_diagnostic(
            crate::agent_rules::explain_refusal(destination, diagnostic),
            DiagnosticArtifact::ProjectInitialization,
            SuggestedAction::ChooseSafeOutputDirectory,
        )],
    })?;
    let compiled = compile(destination, ProfileArg::Authoring, "init")?;
    Ok(SuccessReport {
        ok: true,
        command: "init",
        profile: ProfileArg::Authoring,
        revision: Some(compiled.revision().to_owned()),
        registry_revision: None,
        package_digest: None,
        findings: compiler_findings(&compiled),
        artifacts: files
            .iter()
            .map(|(path, bytes)| artifact_report(path, init_media_type(path), bytes))
            .collect(),
        explanation: None,
        next_steps: next_steps(destination, starter.id)
            .into_iter()
            .chain(crate::agent_rules::PRODUCT.join_parent_service(destination))
            .collect(),
    })
}

fn materialize(starter: &Starter, path: &str, bytes: &[u8]) -> Vec<u8> {
    let mut result = bytes.to_vec();
    for replacement in starter
        .replacements
        .iter()
        .filter(|replacement| replacement.path == path)
    {
        let matches = result
            .windows(replacement.from.len())
            .enumerate()
            .filter_map(|(offset, window)| (window == replacement.from).then_some(offset))
            .collect::<Vec<_>>();
        assert_eq!(
            matches.len(),
            1,
            "starter source replacement must match exactly once: {path}"
        );
        let offset = matches[0];
        result.splice(
            offset..offset + replacement.from.len(),
            replacement.to.iter().copied(),
        );
    }
    result
}

/// What a reader does after writing the `id` starter, named against the
/// directory just written.
fn next_steps(destination: &Path, id: &str) -> Vec<String> {
    let command = if std::env::var_os("RSTACK_GENERATION_DIR").is_some() {
        "rstack breg"
    } else {
        "bregctl"
    };
    vec![
        format!(
            "wrote the `{id}` template; run '{command} check {}'",
            destination.display()
        ),
        format!(
            "inspect the compiled contract with '{command} explain model {}'",
            destination.display()
        ),
        format!("start the local registry with 'rstack dev start {}'", destination.display()),
        "replace the example registry identity and source revision before preparing a production package".to_owned(),
    ]
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    #[test]
    fn an_unknown_template_is_refused_and_lists_every_shipped_id() {
        let directory = tempfile::tempdir().expect("a temporary directory");
        let destination = directory
            .path()
            .canonicalize()
            .expect("a canonical path")
            .join("project");
        let error = match run(&destination, "not-a-real-starter") {
            Ok(_) => panic!("an unknown template must be refused"),
            Err(failure) => failure,
        };
        assert_eq!(error.command, "init");
        assert_eq!(error.diagnostics.len(), 1);
        let diagnostic = &error.diagnostics[0];
        assert_eq!(diagnostic.code, "init.template.unknown");
        for id in ids() {
            assert!(
                diagnostic.message.contains(&format!("`{id}`")),
                "{}",
                diagnostic.message
            );
        }
        assert!(!destination.exists());
    }

    #[test]
    fn every_shipped_starter_writes_its_expected_files_and_passes_check() {
        for id in ids() {
            let directory = tempfile::tempdir().expect("a temporary directory");
            let destination = directory
                .path()
                .canonicalize()
                .expect("a canonical path")
                .join("project");
            let report = run(&destination, id).unwrap_or_else(|failure| {
                panic!("{id}: {}", serde_json::to_string_pretty(&failure).unwrap())
            });
            assert_eq!(report.command, "init");

            let mut expected = read_core_directory(id);
            crate::agent_rules::add(&mut expected);
            let written = read_written_directory(&destination);
            assert_eq!(
                written.keys().collect::<Vec<_>>(),
                expected.keys().collect::<Vec<_>>(),
                "{id}: the written files must be the checked-in project and AGENTS.md"
            );
            for (path, contents) in &expected {
                assert_eq!(
                    &written[path], contents,
                    "{id}: {path} must match its embedded source and declared replacements"
                );
            }

            let request = crate::check::Request {
                project: Some(&destination),
                package: None,
                production: false,
                deny_warnings: true,
                runtime_config: None,
                environment: false,
            };
            let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
            let exit = crate::check::run(
                crate::DEFAULT_POSTURE,
                &request,
                crate::OutputFormat::Json,
                &mut stdout,
                &mut stderr,
            );
            assert_eq!(
                exit,
                std::process::ExitCode::SUCCESS,
                "{id}: {}",
                String::from_utf8_lossy(&stdout)
            );
        }
    }

    /// Read the canonical authored inputs independently of their embedded bytes.
    fn read_core_directory(id: &str) -> BTreeMap<String, Vec<u8>> {
        let root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples")
            .join(match id {
                "minimal-directory" => "minimal",
                "facility-registry" => "facility",
                _ => panic!("unregistered template"),
            });
        // The optional console is a separate application, not project input.
        let starter = lookup(id).expect("registered template");
        walk_files(&root)
            .into_iter()
            .filter(|(path, _)| !path.starts_with("console/"))
            .map(|(path, bytes)| {
                let contents = materialize(starter, &path, &bytes);
                (path, contents)
            })
            .collect()
    }

    /// The files `run` wrote into `destination`, keyed by path relative to
    /// `destination`.
    fn read_written_directory(destination: &Path) -> BTreeMap<String, Vec<u8>> {
        walk_files(destination)
    }

    fn walk_files(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut files = BTreeMap::new();
        walk_files_into(root, root, &mut files);
        files
    }

    fn walk_files_into(root: &Path, directory: &Path, files: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(directory).expect("a readable directory") {
            let entry = entry.expect("a readable directory entry");
            let path = entry.path();
            if path.is_dir() {
                walk_files_into(root, &path, files);
            } else {
                let relative = path
                    .strip_prefix(root)
                    .expect("a path under root")
                    .to_str()
                    .expect("a UTF-8 relative path")
                    .to_owned();
                files.insert(relative, fs::read(&path).expect("a readable file"));
            }
        }
    }

    #[test]
    fn the_shipped_ids_are_the_canonical_projects() {
        assert_eq!(ids(), vec!["minimal-directory", "facility-registry",]);
    }
}
