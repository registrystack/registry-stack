// SPDX-License-Identifier: Apache-2.0
//! Deterministic reference data derived from Registry Stack Clap command trees.

pub use registry_cli_reference::{
    command_reference, ArgumentReference, Catalog, CommandReference, ConstraintKind,
    ConstraintReference, PATH_VALUE_NAMES, SCHEMA_VERSION, SYMBOLIC_LINK_REFUSAL,
};
use serde::Serialize;
use std::path::{Path, PathBuf};

/// Build reference data for the supported Registry Stack command lines.
pub fn catalog() -> Catalog {
    let mut binaries = vec![
        command_reference(registry_adapter::cli::command(), None, None),
        command_reference(registry_adapterctl::command(), None, None),
        command_reference(registry_adapter_job::cli::command(), None, None),
        command_reference(registry_transform::command(), None, None),
        command_reference(registry_flowctl::command(), None, None),
        command_reference(registry_coordinator::service::command(), None, None),
        command_reference(registry_coordinator::cli::command(), None, None),
        command_reference(registry_evidence::command(), None, None),
        command_reference(registry_evidence_oid4vci::command(), None, None),
        command_reference(registry_evidence_oid4vp::cli::command(), None, None),
        command_reference(registry_evidencectl::command(), None, None),
        command_reference(registry_caseworkctl::command(), None, None),
        command_reference(registry_casework::command(), None, None),
        command_reference(registry_scheduling::runtime::command(), None, None),
        command_reference(registry_schedulingctl::command(), None, None),
        command_reference(registry_messaging::runtime::command(), None, None),
        command_reference(registry_messagingctl::command(), None, None),
        mcp_reference(registry_mcp::command()),
        command_reference(registry_discovery::cli::command(), None, None),
        command_reference(registry_discoveryctl::command(), None, None),
        command_reference(registry_documents::runtime::command(), None, None),
        command_reference(registry_documentsctl::command(), None, None),
        command_reference(registry_manifest_cli::command(), None, None),
        rstack_reference(),
        command_reference(registry_breg::command(), None, None),
        mcp_reference(registry_breg_mcp::command()),
        command_reference(registry_breg_review::command(), None, None),
        breg_reference(),
        command_reference(registry_render::command(), None, None),
        command_reference(registry_session::command(), None, None),
    ];
    binaries.sort_by(|left, right| left.name.cmp(&right.name));
    Catalog {
        schema_version: SCHEMA_VERSION,
        source_version: env!("CARGO_PKG_VERSION"),
        binaries,
    }
}

/// The two gateways require the runtime file at their entrypoint. Clap
/// requires a global argument to be optional in its parser so it can take
/// the value from a nested command.
fn mcp_reference(command: clap::Command) -> CommandReference {
    let mut reference = command_reference(command, None, None);
    require_gateway_config(&mut reference);
    reference
}

fn require_gateway_config(reference: &mut CommandReference) {
    reference
        .options
        .iter_mut()
        .find(|option| option.display == "--runtime-config <FILE>")
        .expect("the gateway requires a runtime file")
        .always_required = true;
    for subcommand in &mut reference.subcommands {
        require_gateway_config(subcommand);
    }
}

/// BReg authoring paths use descriptor-relative resolution; shared API and
/// connection commands retain the same file semantics as the other products.
fn breg_reference() -> CommandReference {
    let command = registry_bregctl::command();
    let mut reference = command_reference(command.clone(), None, Some(SYMBOLIC_LINK_REFUSAL));
    for subcommand in &mut reference.subcommands {
        if matches!(subcommand.name.as_str(), "api" | "connection") {
            let source = command
                .find_subcommand(&subcommand.name)
                .expect("the reference came from this command tree");
            *subcommand = command_reference(source.clone(), Some(&reference.invocation), None);
        }
    }
    reference
}

/// Build the launcher reference with its product-owned offline help command.
/// The shared walker omits commands named `help` because Clap normally adds
/// one synthetically, while `rstack` disables that command and defines its own.
fn rstack_reference() -> CommandReference {
    let mut command = registry_rstack::command();
    command.build();
    let (help_index, help) = command
        .get_subcommands()
        .filter(|subcommand| !subcommand.is_hide_set())
        .enumerate()
        .find(|(_, subcommand)| subcommand.get_name() == "help")
        .expect("rstack command tree publishes offline help");
    let help = help.clone();
    let mut reference = command_reference(command, None, None);
    reference.subcommands.insert(
        help_index,
        command_reference(help, Some(&reference.invocation), None),
    );
    limit_launcher_format_to_one(&mut reference);
    reference
}

fn limit_launcher_format_to_one(command: &mut CommandReference) {
    // The launcher rejects duplicate --format options before Clap parses them.
    if let Some(format) = command
        .options
        .iter_mut()
        .find(|option| option.display == "--format <FORMAT>")
    {
        format.repeatable = false;
    }
    for subcommand in &mut command.subcommands {
        limit_launcher_format_to_one(subcommand);
    }
}

/// The committed catalog snapshot the docs site renders, beside this crate's
/// manifest.
pub fn snapshot_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("catalog.json")
}

#[derive(Serialize)]
struct Snapshot<'a> {
    schema_version: &'a str,
    binaries: &'a [CommandReference],
}

/// Serialize [`catalog`] in its committed, reviewed form. It omits the
/// workspace version, so a release version bump leaves the snapshot unchanged;
/// the docs generator reads that version from the workspace manifest.
pub fn catalog_snapshot() -> serde_json::Result<String> {
    let catalog = catalog();
    let mut snapshot = serde_json::to_string_pretty(&Snapshot {
        schema_version: catalog.schema_version,
        binaries: &catalog.binaries,
    })?;
    snapshot.push('\n');
    Ok(snapshot)
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::{Arg, ArgAction, ArgGroup, Command};
    use std::collections::BTreeSet;

    fn find_command<'a>(
        commands: &'a [CommandReference],
        invocation: &str,
    ) -> &'a CommandReference {
        for command in commands {
            if command.invocation == invocation {
                return command;
            }
            if let Some(found) = command
                .subcommands
                .iter()
                .find(|command| command.invocation == invocation)
            {
                return found;
            }
            if invocation.starts_with(&format!("{} ", command.invocation)) {
                return find_command(&command.subcommands, invocation);
            }
        }
        panic!("missing command {invocation}");
    }

    fn has_conflict(command: &CommandReference, left: &str, right: &str) -> bool {
        let mut arguments = [left, right];
        arguments.sort();
        command.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::MutuallyExclusive
                && constraint.when.is_none()
                && constraint.arguments == arguments
        })
    }

    #[test]
    fn catalog_contains_every_supported_public_binary() {
        let catalog = catalog();
        assert_eq!(catalog.source_version, env!("CARGO_PKG_VERSION"));
        assert_eq!(
            catalog
                .binaries
                .iter()
                .map(|command| command.name.as_str())
                .collect::<Vec<_>>(),
            [
                "adapter",
                "adapter-job",
                "adapterctl",
                "breg",
                "breg-mcp",
                "breg-review",
                "bregctl",
                "casework",
                "caseworkctl",
                "coordinator",
                "coordinatorctl",
                "discovery",
                "discoveryctl",
                "documents",
                "documentsctl",
                "evidence",
                "evidence-oid4vci",
                "evidence-oid4vp",
                "evidencectl",
                "flow",
                "manifest",
                "messaging",
                "messagingctl",
                "registry-mcp",
                "registry-render",
                "registry-session",
                "registry-transform",
                "rstack",
                "scheduling",
                "schedulingctl",
            ]
        );
    }

    #[test]
    fn flow_publishes_the_offline_commands_and_starter_choices() {
        let catalog = catalog();
        let flow = find_command(&catalog.binaries, "flow");
        for verb in [
            "init", "check", "inspect", "test", "review", "build", "verify", "export",
        ] {
            let command = find_command(&flow.subcommands, &format!("flow {verb}"));
            assert!(!command.usage.is_empty());
        }
        let init = find_command(&flow.subcommands, "flow init");
        let template = init
            .options
            .iter()
            .find(|arg| arg.display.starts_with("--template "))
            .unwrap();
        assert_eq!(template.default_values, ["blank"]);
        assert!(template.possible_values.iter().any(|name| name == "permit"));
    }

    #[test]
    fn identity_facts_reference_matches_the_gateway_config_and_offer_issuer_requirements() {
        let catalog = catalog();
        for binary in ["breg-mcp", "registry-mcp"] {
            for suffix in [
                "",
                " check",
                " generate",
                " generate identity-facts",
                " serve",
            ] {
                let invocation = format!("{binary}{suffix}");
                let command = find_command(&catalog.binaries, &invocation);
                assert!(
                    command.usage.contains("--runtime-config <FILE>"),
                    "{invocation}"
                );
                assert!(
                    command.options.iter().any(|option| {
                        option.display == "--runtime-config <FILE>" && option.always_required
                    }),
                    "{invocation}"
                );
            }
        }
        let command = find_command(
            &catalog.binaries,
            "evidence-oid4vci generate identity-facts",
        );
        assert!(command.options.iter().any(|option| {
            option.display == "--issuer <ID>"
                && option.description.contains("offers.issuers")
                && !option.description.contains("selected role")
        }));
    }

    #[test]
    fn configurable_mcp_gateway_publishes_its_offline_check_and_runtime_commands() {
        let catalog = catalog();
        for invocation in ["registry-mcp check", "registry-mcp serve"] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
        let gateway = find_command(&catalog.binaries, "registry-mcp");
        assert!(gateway.options.iter().any(|option| {
            option.display == "--runtime-config <FILE>"
                && option.always_required
                && option.description.starts_with("Runtime configuration file")
        }));
        let check = find_command(&catalog.binaries, "registry-mcp check");
        assert!(check.options.iter().any(|option| {
            option.display == "--format <FORMAT>"
                && option.default_values == ["human"]
                && option.possible_values == ["human", "json"]
        }));
        for option in ["--environment", "--deny-warnings"] {
            assert!(check
                .options
                .iter()
                .any(|argument| argument.display == option));
        }
    }

    #[test]
    fn launcher_publishes_the_managed_installation_commands() {
        let catalog = catalog();
        for invocation in [
            "rstack components list",
            "rstack install",
            "rstack update",
            "rstack uninstall",
            "rstack cleanup",
            "rstack doctor",
            "rstack help",
            "rstack completions",
        ] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
        for invocation in ["rstack", "rstack help", "rstack dev check"] {
            let command = find_command(&catalog.binaries, invocation);
            assert!(
                command.options.iter().any(|option| {
                    option.display == "--format <FORMAT>"
                        && !option.repeatable
                        && option.default_values == ["human"]
                        && option.possible_values == ["human", "json"]
                }),
                "{invocation}"
            );
        }
        let help = find_command(&catalog.binaries, "rstack help");
        assert_eq!(help.usage, "rstack help [OPTIONS] [PRODUCT]");
        for option in [
            "--install-root <INSTALL_ROOT>",
            "--bin-dir <BIN_DIR>",
            "--asset-dir <ASSET_DIR>",
            "-h, --help",
        ] {
            assert!(
                help.options
                    .iter()
                    .any(|argument| argument.display == option),
                "{option}"
            );
        }
        let completions = find_command(&catalog.binaries, "rstack completions");
        assert!(!completions
            .options
            .iter()
            .any(|option| option.display.starts_with("--format ")));
        assert!(completions
            .long_about
            .as_deref()
            .is_some_and(|about| about.contains("rstack completions zsh")));
        for invocation in ["rstack install", "rstack uninstall"] {
            let command = find_command(&catalog.binaries, invocation);
            assert!(
                command.long_about.as_deref().is_some_and(|about| {
                    about.contains("one or more component names or `--all`")
                }),
                "{invocation}"
            );
        }
    }

    #[test]
    fn provision_references_document_the_shared_mode_requirement() {
        let catalog = catalog();
        for invocation in [
            "adapterctl provision",
            "adapterctl job provision",
            "coordinatorctl provision",
            "documentsctl provision",
        ] {
            let command = find_command(&catalog.binaries, invocation);
            assert!(command.options.iter().any(|option| {
                option.display == "--print-sql"
                    && option.description.contains("Choose exactly one of `--admin-url-file`, `--admin-url-env`, or `--print-sql`.")
            }), "{invocation}");
        }
    }

    #[test]
    fn coordinator_reference_describes_execution_requirements() {
        let catalog = catalog();
        for (verb, requirements) in [
            (
                "serve",
                ["Supply `--runtime-config <FILE>`", "Omit `--format`"],
            ),
            (
                "check",
                [
                    "`PROJECT`, `--runtime-config`, or both",
                    "`--explain` requires `PROJECT`",
                ],
            ),
            (
                "provision",
                [
                    "Supply `--runtime-config <FILE>`",
                    "before or after `provision`",
                ],
            ),
        ] {
            let invocation = format!("coordinatorctl {verb}");
            let command = find_command(&catalog.binaries, &invocation);
            let description = command.long_about.as_deref().expect("command description");
            for requirement in requirements {
                assert!(
                    description.contains(requirement),
                    "{invocation}: {description}"
                );
            }
        }
    }

    #[test]
    fn manifest_publishes_report_and_artifact_modes_from_its_canonical_tree() {
        let catalog = catalog();
        let render = find_command(&catalog.binaries, "manifest render");
        let artifact_format = render
            .options
            .iter()
            .find(|option| option.display.starts_with("--artifact-format "))
            .expect("render artifact selector");
        assert!(artifact_format.always_required);
        assert_eq!(
            artifact_format.possible_values,
            [
                "catalog",
                "evidence-offerings",
                "evidence-offering",
                "policies",
                "policy",
                "dcat",
                "bregdcat-ap",
                "cpsv-ap",
                "shacl",
                "json-schema",
                "form-json-schema",
                "ogc-records",
            ]
        );
        assert!(!render
            .options
            .iter()
            .any(|option| option.display.starts_with("--format ")));
        assert!(render.long_about.as_deref().is_some_and(|about| {
            about.contains("exact artifact JSON bytes") && about.contains("does not apply")
        }));

        let publish = find_command(&catalog.binaries, "manifest publish");
        assert!(publish.options.iter().any(|option| {
            option.display == "--output <DIRECTORY>" && option.default_values == ["public/metadata"]
        }));
        assert!(publish.options.iter().any(|option| {
            option.display == "--format <FORMAT>"
                && option.default_values == ["human"]
                && option.possible_values == ["human", "json"]
        }));
    }

    #[test]
    fn production_check_closure_is_separate_from_posture_in_help() {
        let catalog = catalog();
        for (command, closure) in [
            ("bregctl check", "--require-package-closure"),
            ("caseworkctl check", "--require-package-closure"),
            ("evidencectl check", "--require-deployment-closure"),
        ] {
            let check = find_command(&catalog.binaries, command);
            assert!(
                check
                    .options
                    .iter()
                    .any(|arg| arg.display == "--posture <POSTURE>"),
                "{command}"
            );
            assert!(
                check.options.iter().any(|arg| arg.display == closure),
                "{command}"
            );
            assert!(
                !check
                    .options
                    .iter()
                    .any(|arg| arg.display == "--production"),
                "{command}"
            );
        }
    }

    #[test]
    fn coordinator_publishes_authoring_and_authenticated_recovery_commands() {
        let catalog = catalog();
        for invocation in [
            "coordinatorctl check",
            "coordinatorctl test",
            "coordinatorctl package",
            "coordinatorctl apply",
            "coordinatorctl start",
            "coordinatorctl reconcile",
            "coordinatorctl complete-execution-recovery",
            "coordinatorctl release-admission-hold",
        ] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
        let service = find_command(&catalog.binaries, "coordinator");
        assert!(service
            .options
            .iter()
            .any(|option| option.display.starts_with("--runtime-config ")));
        assert!(service
            .options
            .iter()
            .any(|option| option.display == "--recovery-only"));
    }

    #[test]
    fn messaging_publishes_its_runtime_and_package_commands() {
        let catalog = catalog();
        for invocation in [
            "messaging serve",
            "messagingctl init",
            "messagingctl check",
            "messagingctl preview",
            "messagingctl plan",
            "messagingctl apply",
            "messagingctl status",
            "messagingctl messages list",
            "messagingctl messages show",
            "messagingctl messages retry",
            "messagingctl messages settle",
            "messagingctl messages cancel",
            "messagingctl messages park-restored",
        ] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
        let messaging = find_command(&catalog.binaries, "messaging");
        assert!(messaging
            .options
            .iter()
            .any(|option| option.display.starts_with("--runtime-config ")));
    }

    #[test]
    fn documents_publishes_its_runtime_package_and_operator_commands() {
        let catalog = catalog();
        for invocation in [
            "documents serve",
            "documentsctl init",
            "documentsctl check",
            "documentsctl package",
            "documentsctl plan",
            "documentsctl apply",
            "documentsctl status",
            "documentsctl verification list",
            "documentsctl verification replay",
        ] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
        let replay = find_command(&catalog.binaries, "documentsctl verification replay");
        for required in [
            "--runtime-config ",
            "--version-id ",
            "--expected-generation ",
        ] {
            assert!(replay
                .options
                .iter()
                .any(|option| option.display.starts_with(required)));
        }
    }

    #[test]
    fn registry_render_publishes_its_bundle_and_serve_commands() {
        let catalog = catalog();
        for invocation in [
            "registry-render init",
            "registry-render check",
            "registry-render validate",
            "registry-render package",
            "registry-render compile",
            "registry-render serve",
            "registry-render healthcheck",
        ] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
        let check = find_command(&catalog.binaries, "registry-render check");
        let requirements = check
            .constraints
            .iter()
            .filter(|constraint| constraint.kind == ConstraintKind::RequiresAll)
            .map(|constraint| (constraint.when.as_deref(), constraint.arguments.as_slice()))
            .collect::<Vec<_>>();
        assert_eq!(
            requirements,
            [
                (
                    Some("--environment"),
                    ["--runtime-config <FILE>".to_owned()].as_slice()
                ),
                (
                    Some("--require-audit-under <ABSOLUTE_DIRECTORY>"),
                    ["--runtime-config <FILE>".to_owned()].as_slice()
                ),
            ]
        );
    }

    /// The requirement probe supplies a value each argument's parser
    /// accepts, so a requirement on an absolute-path argument is published.
    #[test]
    fn a_requirement_on_an_absolute_path_argument_is_published() {
        let reference = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("root")
                        .long("root")
                        .value_name("ABSOLUTE_DIRECTORY")
                        .help("Absolute root")
                        .value_parser(|value: &str| {
                            if std::path::Path::new(value).is_absolute() {
                                Ok(value.to_owned())
                            } else {
                                Err("absolute paths only".to_owned())
                            }
                        })
                        .requires("config"),
                )
                .arg(
                    Arg::new("config")
                        .long("config")
                        .value_name("FILE")
                        .help("Configuration file"),
                ),
            None,
            None,
        );

        assert!(reference.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiresAll
                && constraint.when.as_deref() == Some("--root <ABSOLUTE_DIRECTORY>")
                && constraint.arguments == ["--config <FILE>"]
        }));
    }

    #[test]
    fn breg_configuration_and_webhook_commands_are_published() {
        let catalog = catalog();
        let breg = find_command(&catalog.binaries, "breg");
        assert!(breg.options.iter().any(|option| {
            option.display == "--runtime-config <ABSOLUTE_FILE>" && option.always_required
        }));
        let generate = find_command(&catalog.binaries, "bregctl generate");
        assert!(generate.arguments.iter().any(|argument| {
            argument.possible_values
                == [
                    "openapi",
                    "schemas",
                    "actions",
                    "manifest",
                    "odrl",
                    "metadata",
                    "sql",
                    "evidence-source",
                    "sdk",
                    "identity-facts",
                    "external-source-facts",
                ]
        }));
        for invocation in [
            "bregctl explain",
            "bregctl hook sample",
            "bregctl hook list",
            "bregctl hook replay",
            "bregctl hook discard",
            "bregctl review-recovery retry-application",
            "bregctl external-projection inspect",
            "bregctl external-projection purge",
        ] {
            assert!(!find_command(&catalog.binaries, invocation).usage.is_empty());
        }
    }

    #[test]
    fn every_bregctl_path_argument_states_the_symbolic_link_refusal() {
        // `argument_display` writes a required positional as `<NAME>` and an
        // optional one as `[NAME]`, so both bracket forms name a path value.
        fn is_path_display(display: &str) -> bool {
            PATH_VALUE_NAMES.iter().any(|name| {
                display.contains(&format!("<{name}>")) || display.contains(&format!("[{name}]"))
            })
        }

        fn check(command: &CommandReference, counted: &mut usize) {
            if matches!(
                command.invocation.as_str(),
                "bregctl api" | "bregctl connection"
            ) {
                let rendered = serde_json::to_string(command).expect("render shared command");
                assert!(!rendered.contains(SYMBOLIC_LINK_REFUSAL));
                return;
            }
            for argument in command.arguments.iter().chain(&command.options) {
                let stated = argument.description.matches(SYMBOLIC_LINK_REFUSAL).count();
                if is_path_display(&argument.display) {
                    assert_eq!(
                        stated, 1,
                        "{} {} states the symbolic link refusal {stated} times: {}",
                        command.invocation, argument.display, argument.description
                    );
                    *counted += 1;
                } else {
                    assert_eq!(
                        stated, 0,
                        "{} {} states the symbolic link refusal for a value that is not a path",
                        command.invocation, argument.display
                    );
                }
            }
            for subcommand in &command.subcommands {
                check(subcommand, counted);
            }
        }

        let catalog = catalog();
        let mut counted = 0;
        check(find_command(&catalog.binaries, "bregctl"), &mut counted);
        assert!(
            counted > 20,
            "the bregctl reference publishes {counted} path arguments"
        );
    }

    #[test]
    fn a_command_line_that_does_not_apply_the_rule_never_states_it() {
        let catalog = catalog();
        for name in ["breg", "evidencectl"] {
            let rendered = serde_json::to_string(find_command(&catalog.binaries, name))
                .expect("render command");
            assert!(
                !rendered.contains(SYMBOLIC_LINK_REFUSAL),
                "{name} states a refusal its own paths were not checked against"
            );
        }
    }

    #[test]
    fn hidden_implementation_commands_never_enter_the_catalog() {
        let rendered = serde_json::to_string(&catalog()).expect("render catalog");
        for hidden in [
            "__dev-supervisor",
            "__worker",
            "bundle-check",
            "bundle-evaluate",
            "prepare-local-relying-procedure",
            "local-audit-last-operation",
        ] {
            assert!(
                !rendered.contains(hidden),
                "published hidden command {hidden}"
            );
        }
    }

    #[test]
    fn every_published_command_has_usage_and_a_description() {
        fn check(command: &CommandReference) {
            assert!(
                !command.about.is_empty(),
                "{} lacks about text",
                command.invocation
            );
            assert!(
                !command.usage.is_empty(),
                "{} lacks usage",
                command.invocation
            );
            for argument in command.arguments.iter().chain(&command.options) {
                assert!(
                    !argument.description.is_empty(),
                    "{} {} lacks help text",
                    command.invocation,
                    argument.display
                );
            }
            for subcommand in &command.subcommands {
                check(subcommand);
            }
        }
        for command in &catalog().binaries {
            check(command);
        }
    }

    #[test]
    fn parser_constraints_cover_groups_and_argument_requirements() {
        let reference = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("left")
                        .long("left")
                        .help("Select the left mode")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("right")
                        .long("right")
                        .help("Select the right mode")
                        .action(ArgAction::SetTrue)
                        .requires("detail"),
                )
                .arg(
                    Arg::new("detail")
                        .long("detail")
                        .help("Supply mode details")
                        .action(ArgAction::SetTrue),
                )
                .group(
                    ArgGroup::new("choice")
                        .required(true)
                        .args(["left", "right"]),
                ),
            None,
            None,
        );

        assert!(reference.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiredExactlyOne
                && constraint.when.is_none()
                && constraint.arguments == ["--left", "--right"]
        }));
        assert!(reference.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiresAll
                && constraint.when.as_deref() == Some("--right")
                && constraint.arguments == ["--detail"]
        }));

        let multiple = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("first")
                        .long("first")
                        .help("Select the first mode")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("second")
                        .long("second")
                        .help("Select the second mode")
                        .action(ArgAction::SetTrue),
                )
                .group(
                    ArgGroup::new("choices")
                        .required(true)
                        .multiple(true)
                        .args(["first", "second"]),
                ),
            None,
            None,
        );
        assert!(multiple.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiredOneOrMore
                && constraint.arguments == ["--first", "--second"]
        }));
    }

    #[test]
    fn action_test_requirements_match_the_native_action_input_contract() {
        let parser = registry_bregctl::command();
        for with_expect in [false, true] {
            let mut arguments = vec![
                "bregctl",
                "project",
                "action-test",
                "example-project",
                "--action",
                "register-person",
                "--input",
                "input.json",
                "--format",
                "json",
            ];
            if with_expect {
                arguments.extend(["--expect", "expected.json"]);
            }
            parser
                .clone()
                .try_get_matches_from(arguments)
                .expect("a native Action test accepts its bounded input and optional expectation");
        }
        for arguments in [
            vec![
                "bregctl",
                "project",
                "action-test",
                "example-project",
                "--action",
                "register-person",
            ],
            vec![
                "bregctl",
                "project",
                "action-test",
                "example-project",
                "--input",
                "input.json",
            ],
            vec![
                "bregctl",
                "project",
                "action-test",
                "example-project",
                "--entity",
                "change-request",
                "--request",
                "request.json",
            ],
            vec![
                "bregctl",
                "project",
                "planner-test",
                "example-project",
                "--action",
                "register-person",
                "--input",
                "input.json",
            ],
        ] {
            assert!(
                parser.clone().try_get_matches_from(arguments).is_err(),
                "incomplete or removed planner inputs are refused"
            );
        }
        let reference = command_reference(parser, None, None);
        let action_test = find_command(&[reference], "bregctl project action-test")
            .constraints
            .iter()
            .filter(|constraint| constraint.kind == ConstraintKind::RequiresAll)
            .map(|constraint| {
                let mut arguments = constraint.arguments.clone();
                arguments.sort();
                (
                    constraint.when.clone().expect("requirement trigger"),
                    arguments,
                )
            })
            .collect::<BTreeSet<_>>();
        let expected = [
            ("--action <ACTION>", vec!["--input <JSON_FILE>"]),
            ("--input <JSON_FILE>", vec!["--action <ACTION>"]),
            (
                "--expect <JSON_FILE>",
                vec!["--action <ACTION>", "--input <JSON_FILE>"],
            ),
            (
                "--evaluation-date <YYYY-MM-DD>",
                vec!["--action <ACTION>", "--input <JSON_FILE>"],
            ),
        ]
        .into_iter()
        .map(|(when, arguments)| {
            (
                when.to_owned(),
                arguments.into_iter().map(str::to_owned).collect(),
            )
        })
        .collect::<BTreeSet<_>>();
        assert_eq!(action_test, expected);
    }

    #[test]
    fn positional_requirements_are_not_attributed_to_other_arguments() {
        let reference = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("source")
                        .help("Source document")
                        .required(true)
                        .requires("schema"),
                )
                .arg(
                    Arg::new("destination")
                        .help("Destination document")
                        .required(true)
                        .requires("format"),
                )
                .arg(
                    Arg::new("schema")
                        .long("schema")
                        .value_name("SCHEMA")
                        .help("Source schema"),
                )
                .arg(
                    Arg::new("format")
                        .long("format")
                        .value_name("FORMAT")
                        .help("Destination format"),
                )
                .arg(
                    Arg::new("verbose")
                        .long("verbose")
                        .help("Show details")
                        .action(ArgAction::SetTrue),
                ),
            None,
            None,
        );

        let requirements = reference
            .constraints
            .iter()
            .filter(|constraint| constraint.kind == ConstraintKind::RequiresAll)
            .map(|constraint| (constraint.when.as_deref(), constraint.arguments.as_slice()))
            .collect::<Vec<_>>();
        assert_eq!(
            requirements,
            [
                (
                    Some("<SOURCE>"),
                    ["--schema <SCHEMA>".to_owned()].as_slice()
                ),
                (
                    Some("<DESTINATION>"),
                    ["--format <FORMAT>".to_owned()].as_slice(),
                ),
            ]
        );
    }

    #[test]
    fn an_environment_binding_is_an_alternative_to_a_required_option() {
        let reference = command_reference(
            Command::new("tool").arg(
                Arg::new("config")
                    .long("config")
                    .help("Configuration file")
                    .env("TOOL_CONFIG")
                    .required(true),
            ),
            None,
            None,
        );

        let config = reference
            .options
            .iter()
            .find(|argument| argument.display == "--config <CONFIG>")
            .expect("config option");
        assert!(!config.always_required);
        assert_eq!(config.environment.as_deref(), Some("TOOL_CONFIG"));
    }

    #[test]
    fn conflicts_are_deduplicated_and_sorted() {
        let reference = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("gamma")
                        .long("gamma")
                        .help("Select gamma")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("beta")
                        .long("beta")
                        .help("Select beta")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("alpha"),
                )
                .arg(
                    Arg::new("alpha")
                        .long("alpha")
                        .help("Select alpha")
                        .action(ArgAction::SetTrue)
                        .conflicts_with_all(["gamma", "beta"]),
                ),
            None,
            None,
        );

        let conflicts = reference
            .constraints
            .iter()
            .filter(|constraint| constraint.kind == ConstraintKind::MutuallyExclusive)
            .map(|constraint| constraint.arguments.as_slice())
            .collect::<Vec<_>>();
        assert_eq!(
            conflicts,
            [
                ["--alpha", "--beta"].as_slice(),
                ["--alpha", "--gamma"].as_slice(),
            ]
        );
    }

    #[test]
    fn optional_groups_and_exclusive_arguments_publish_all_conflicts() {
        let reference = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("left")
                        .long("left")
                        .help("Select left")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("right")
                        .long("right")
                        .help("Select right")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("alone")
                        .long("alone")
                        .help("Run alone")
                        .exclusive(true)
                        .action(ArgAction::SetTrue),
                )
                .group(ArgGroup::new("side").args(["left", "right"])),
            None,
            None,
        );

        assert!(has_conflict(&reference, "--left", "--right"));
        assert!(has_conflict(&reference, "--alone", "--left"));
        assert!(has_conflict(&reference, "--alone", "--right"));
    }

    #[test]
    fn hidden_conflicts_do_not_enter_the_catalog() {
        let reference = command_reference(
            Command::new("tool")
                .arg(
                    Arg::new("public")
                        .long("public")
                        .help("Public mode")
                        .action(ArgAction::SetTrue)
                        .conflicts_with("internal"),
                )
                .arg(
                    Arg::new("internal")
                        .long("internal")
                        .hide(true)
                        .action(ArgAction::SetTrue),
                ),
            None,
            None,
        );

        assert!(reference.constraints.is_empty());
        assert!(reference
            .options
            .iter()
            .all(|argument| argument.display != "--internal"));
    }

    #[test]
    #[should_panic(expected = "tool argument --undocumented lacks public help")]
    fn a_public_argument_without_help_is_rejected() {
        command_reference(
            Command::new("tool").arg(
                Arg::new("undocumented")
                    .long("undocumented")
                    .action(ArgAction::SetTrue),
            ),
            None,
            None,
        );
    }

    #[test]
    fn runtime_file_options_have_uniform_names_and_help() {
        fn check(command: &CommandReference) {
            for option in &command.options {
                if option.display.starts_with("--runtime-config ") {
                    assert!(
                        matches!(
                            option.display.as_str(),
                            "--runtime-config <FILE>" | "--runtime-config <ABSOLUTE_FILE>"
                        ),
                        "{}: {}",
                        command.invocation,
                        option.display
                    );
                    assert!(
                        option.description.starts_with("Runtime configuration file"),
                        "{}: {}",
                        command.invocation,
                        option.description
                    );
                    if command.invocation == "bregctl" || command.invocation.starts_with("bregctl ")
                    {
                        assert_eq!(
                            option.description.matches(SYMBOLIC_LINK_REFUSAL).count(),
                            1,
                            "{}: {}",
                            command.invocation,
                            option.description
                        );
                    }
                }
            }
            assert!(!command
                .arguments
                .iter()
                .any(|argument| argument.display.contains("RUNTIME_CONFIG")));
            for subcommand in &command.subcommands {
                check(subcommand);
            }
        }
        for command in &catalog().binaries {
            check(command);
        }
    }

    #[test]
    fn package_output_choices_publish_exactly_one_constraints() {
        let catalog = catalog();
        for name in ["caseworkctl package", "schedulingctl package"] {
            let command = find_command(&catalog.binaries, name);
            assert!(
                command.constraints.iter().any(|constraint| {
                    constraint.kind == ConstraintKind::RequiredExactlyOne
                        && constraint.arguments == ["--output <DIRECTORY>", "--dry-run"]
                }),
                "{name} must publish its output choice"
            );
        }
    }

    #[test]
    fn supported_cli_constraints_are_published() {
        let catalog = catalog();
        let evidencectl_init = find_command(&catalog.binaries, "evidencectl init");
        let profile = "--profile <PROFILE>";
        let sources = [
            "--openapi <OPENAPI>",
            "--transport <TRANSPORT>",
            "--template-dir <DIR>",
        ];
        assert!(!evidencectl_init.constraints.iter().any(|constraint| {
            matches!(
                constraint.kind,
                ConstraintKind::RequiredExactlyOne | ConstraintKind::RequiredOneOrMore
            )
        }));
        assert!(evidencectl_init.options.iter().any(|argument| {
            argument.display == profile
                && !argument.always_required
                && argument.possible_values == ["local"]
        }));
        for (index, &source) in sources.iter().enumerate() {
            assert!(evidencectl_init.constraints.iter().any(|constraint| {
                constraint.kind == ConstraintKind::RequiresAll
                    && constraint.when.as_deref() == Some(source)
                    && constraint.arguments == [profile]
            }));
            for other in &sources[index + 1..] {
                assert!(has_conflict(evidencectl_init, source, other));
            }
        }
        let source_choice = format!("<{}>", sources.join("|"));
        assert!(evidencectl_init.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiresAll
                && constraint.when.as_deref() == Some(profile)
                && constraint.arguments == [source_choice.as_str()]
        }));

        let source_suggest = find_command(&catalog.binaries, "evidencectl source suggest");
        assert!(source_suggest.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiredExactlyOne
                && constraint.arguments == ["--openapi <OPENAPI>", "[PROJECT]"]
        }));

        let evidencectl_check = find_command(&catalog.binaries, "evidencectl check");
        assert!(evidencectl_check.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiredExactlyOne
                && constraint.arguments
                    == [
                        "[PROJECT]",
                        "--file <FILE>",
                        "--store-provision-config <FILE>",
                    ]
        }));

        let mock_serve = find_command(&catalog.binaries, "evidencectl source mock serve");
        for option in [
            "--operation <OPERATION>",
            "--seed <SEED>",
            "--as-of <AS_OF>",
            "--explain",
        ] {
            assert!(
                has_conflict(mock_serve, "--config <CONFIG>", option),
                "materialized mock serving did not conflict with {option}"
            );
        }

        let mock_generate = find_command(&catalog.binaries, "evidencectl source mock generate");
        for option in ["--seed <SEED>", "--as-of <AS_OF>"] {
            assert!(
                has_conflict(mock_generate, "--config <CONFIG>", option),
                "stored mock generation did not conflict with {option}"
            );
        }
        for option in [
            "--operation <OPERATION>",
            "--case <CASE>",
            "--path-parameter <PATH_PARAMETERS>",
        ] {
            assert!(
                !has_conflict(mock_generate, "--config <CONFIG>", option),
                "stored mock generation unexpectedly conflicted with {option}"
            );
        }

        let request_prepare = find_command(&catalog.binaries, "evidencectl request prepare");
        assert!(has_conflict(
            request_prepare,
            "--subject <SUBJECT>",
            "--subjects-file <PATH>"
        ));
        assert!(!request_prepare.constraints.iter().any(|constraint| {
            constraint.kind == ConstraintKind::RequiredExactlyOne
                && constraint.arguments == ["--subject <SUBJECT>", "--subjects-file <PATH>"]
        }));

        assert!(find_command(&catalog.binaries, "evidence-oid4vci check")
            .options
            .iter()
            .any(|argument| argument.display == "--runtime-config <FILE>"
                && argument.environment.is_some()
                && !argument.always_required));
    }
}
