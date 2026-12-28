// SPDX-License-Identifier: Apache-2.0
//! Command-line grammar assertions for Registry Stack CLIs
//! (`products/platform/CONFIG-CONVENTIONS.md`, section 14).
//!
//! Walks Clap command trees directly, including hidden commands, hidden
//! arguments, and visible or hidden aliases, because the public CLI catalog
//! omits hidden items.

use clap::{error::ErrorKind, Arg, ArgAction, ArgGroup, Command};
use std::collections::BTreeSet;

fn command<'a>(root: &'a Command, path: &str) -> &'a Command {
    path.split_whitespace().fold(root, |parent, name| {
        parent
            .get_subcommands()
            .find(|sub| sub.get_name() == name && !sub.is_hide_set())
            .unwrap_or_else(|| panic!("missing public command: {path}"))
    })
}

fn option<'a>(cmd: &'a Command, name: &str) -> &'a Arg {
    cmd.get_arguments()
        .find(|arg| arg.get_long() == Some(name) && !arg.is_hide_set())
        .unwrap_or_else(|| panic!("{} lacks --{name}", cmd.get_name()))
}

fn long_names(cmd: &Command) -> impl Iterator<Item = &str> {
    cmd.get_arguments().flat_map(|arg| {
        arg.get_long()
            .into_iter()
            .chain(arg.get_all_aliases().into_iter().flatten())
    })
}

#[test]
fn junit_is_a_format_value_only_of_bregctl_caseworkctl_and_evidencectl() {
    let products = [
        registry_bregctl::command(),
        registry_caseworkctl::command(),
        registry_evidencectl::command(),
    ];
    for root in &products {
        assert!(
            option(root, "format")
                .get_possible_values()
                .iter()
                .any(|value| value.get_name() == "junit"),
            "{} lacks --format junit",
            root.get_name()
        );
    }

    // Some binaries declare --format only on subcommands.
    fn offers_junit(cmd: &registry_cli_docs::CommandReference) -> bool {
        cmd.options.iter().any(|option| {
            option.display.starts_with("--format ")
                && option.possible_values.iter().any(|value| value == "junit")
        }) || cmd.subcommands.iter().any(offers_junit)
    }

    // Include rstack here. It forwards JUnit without offering it as its own format.
    for binary in registry_cli_docs::catalog().binaries {
        if !products.iter().any(|root| root.get_name() == binary.name) {
            assert!(
                !offers_junit(&binary),
                "{} offers --format junit",
                binary.name
            );
        }
    }
}

#[test]
fn bregctl_rejects_retired_spellings_even_as_hidden_aliases() {
    let root = registry_bregctl::command();
    for (path, retired) in [
        ("init", "starter"),
        ("migration reconcile", "execute"),
        ("history erase", "acknowledge-irreversible"),
    ] {
        assert!(
            !long_names(command(&root, path)).any(|name| name == retired),
            "{path} --{retired}"
        );
    }
    // find_subcommand also matches hidden aliases.
    let retention = command(&root, "proposal-retention");
    assert!(
        retention.find_subcommand("dry-run").is_none(),
        "proposal-retention dry-run"
    );
}

#[test]
fn bregctl_apply_is_an_optional_flag_that_defaults_to_false() {
    let root = registry_bregctl::command();
    for path in [
        "prepare-source",
        "migration reconcile",
        "evidence-retention erase-expired",
        "idempotency-retention erase-expired",
        "proposal-retention erase",
        "history erase",
        "external-projection purge",
    ] {
        let apply = option(command(&root, path), "apply");
        assert!(!apply.is_required_set(), "{path}");
        assert!(matches!(apply.get_action(), ArgAction::SetTrue), "{path}");
        assert_eq!(apply.get_default_values(), ["false"], "{path}");
    }
}

#[test]
fn bregctl_immediate_and_held_commands_have_no_apply_switch() {
    // Scheduled cleanup only completes deletions already recorded by the registry.
    const CLEANUP: &str = "proposal-retention cleanup-attachments";
    // Discard targets one exact delivery and refuses a changed generation.
    const DISCARD: &str = "hook discard";
    // Committed phases and a mandatory rebaseline prevent an exact preview.
    const HELD: &str = "field-encryption erase-history";

    let root = registry_bregctl::command();
    for path in [CLEANUP, DISCARD, HELD] {
        assert!(
            !long_names(command(&root, path)).any(|name| name == "apply"),
            "{path}"
        );
    }
    for name in ["event-id", "delivery-id", "expected-generation"] {
        assert!(
            option(command(&root, DISCARD), name).is_required_set(),
            "{name}"
        );
    }
    assert!(option(command(&root, HELD), "request-file").is_required_set());
}

#[test]
fn bregctl_init_takes_a_destination_and_distinguishes_templates_from_selections() {
    let root = registry_bregctl::command();
    let init = command(&root, "init");
    let destination = init.get_positionals().next().expect("init destination");
    assert!(destination.is_required_set());
    assert_eq!(destination.get_value_names().unwrap(), ["DESTINATION"]);
    for (name, value) in [
        ("template", "ID"),
        ("from", "MODEL"),
        ("selection", "FILE"),
        ("selection-preset", "NAME"),
    ] {
        assert_eq!(
            option(init, name).get_value_names().unwrap(),
            [value],
            "--{name}"
        );
    }
}

#[test]
fn bregctl_status_requires_a_runtime_config_file() {
    let root = registry_bregctl::command();
    let config = option(command(&root, "status"), "runtime-config");
    assert!(config.is_required_set());
    assert!(config.get_action().takes_values());
}

/// Commands whose `--write` flag writes a kept generated file and conflicts
/// with `--check`, rather than choosing preview versus commit (CFG-CLI-2).
/// Tuple fields: `(invocation, conflict_probe_args, reason)`.
const KEPT_GENERATOR_WRITE_EXCEPTIONS: &[(&str, &[&str], &str)] = &[(
    "rstack service access-report",
    &["service.yaml", "--write", "--check"],
    "writes the kept human access-report.txt beside service.yaml and conflicts with --check",
)];

/// Commands whose required `--write` flag records explicit author consent to
/// capture private values, rather than choosing preview versus commit
/// (CFG-CLI-2). Kept separate from kept-generator `--write` exceptions so
/// neither grants a general `--write` exemption.
/// Tuple fields: `(invocation, reason)`.
const CONSENT_WRITE_EXCEPTIONS: &[(&str, &str)] = &[(
    "evidencectl fixtures record-facts",
    "required --write records explicit author consent to capture private values; a preview would read private values before consent",
)];

/// Commands that act immediately without `--apply` by named CFG-CLI-2
/// exception.
/// Tuple fields: `(invocation, required_guard_option, reason)`.
const IMMEDIATE_ERASE_EXCEPTIONS: &[(&str, Option<&str>, &str)] = &[
    (
        "bregctl proposal-retention cleanup-attachments",
        None,
        "selects nothing and only completes external-attachment deletions already recorded by the registry; a scheduled preview would leave already-erased external files behind with no signal",
    ),
    (
        "bregctl hook discard",
        Some("expected-generation"),
        "permanently discards one named retained delivery guarded by --expected-generation, which already fails when the delivery changed",
    ),
];

/// Erase commands held out of the preview-by-default `--apply` requirement
/// because a single preview cannot reproduce their multi-phase erasure
/// (CFG-CLI-2).
/// Tuple fields: `(invocation, reason)`.
const HELD_ERASE_COMMANDS: &[(&str, &str)] = &[(
    "bregctl field-encryption erase-history",
    "held because its erase runs as several bounded, committed phases with a mandatory rebaseline, so neither pending-boundary counts nor one rolled-back transaction reproduces what it would do",
)];

fn is_clap_synthetic_help(parent: &Command, subcommand: &Command) -> bool {
    !parent.is_disable_help_subcommand_set()
        && subcommand.get_name() == "help"
        && subcommand.is_disable_help_flag_set()
        && subcommand.is_disable_version_flag_set()
        && subcommand.get_about().map(ToString::to_string).as_deref()
            == Some("Print this message or the help of the given subcommand(s)")
}

fn walk_commands(
    command: &Command,
    parent: Option<&str>,
    visit: &mut impl FnMut(Option<&str>, &str, &Command),
) {
    let invocation = parent.map_or_else(
        || command.get_name().to_owned(),
        |prefix| format!("{prefix} {}", command.get_name()),
    );
    visit(parent, &invocation, command);
    for subcommand in command.get_subcommands() {
        if is_clap_synthetic_help(command, subcommand) {
            continue;
        }
        walk_commands(subcommand, Some(&invocation), visit);
    }
}

fn argument_long_names(argument: &Arg) -> impl Iterator<Item = &str> {
    argument
        .get_long()
        .into_iter()
        .chain(argument.get_all_aliases().into_iter().flatten())
}

fn is_erase_verb(name: &str) -> bool {
    matches!(name, "erase" | "purge" | "retain")
        || name.starts_with("erase-")
        || name.starts_with("purge-")
        || name.starts_with("retain-")
}

/// Check CFG-CLI-2 preview-and-commit rules across one built Clap command tree,
/// including hidden commands, hidden arguments, and visible or hidden aliases.
fn check_item_6_preview_and_commit(
    mut command: Command,
    expected_dry_run_commands: &[&str],
) -> Vec<String> {
    command.build();
    let root_name = command.get_name().to_owned();
    let mut violations = Vec::new();
    let mut seen_dry_run = BTreeSet::new();
    let mut seen_exceptions = BTreeSet::new();

    walk_commands(&command, None, &mut |parent, invocation, current| {
        if parent.is_some() {
            if current.get_name() == "dry-run" {
                violations.push(format!("{invocation}: forbidden `dry-run` subcommand"));
            }
            for alias in current.get_all_aliases() {
                if alias == "dry-run" {
                    violations.push(format!(
                        "{invocation}: forbidden `dry-run` subcommand alias"
                    ));
                }
            }
        }

        let kept_generator_write = KEPT_GENERATOR_WRITE_EXCEPTIONS
            .iter()
            .find(|(allowed, _, _)| *allowed == invocation);
        let is_consent_write = CONSENT_WRITE_EXCEPTIONS
            .iter()
            .any(|(allowed, _)| *allowed == invocation);
        let immediate_erase = IMMEDIATE_ERASE_EXCEPTIONS
            .iter()
            .find(|(allowed, _, _)| *allowed == invocation);
        let is_held_erase = HELD_ERASE_COMMANDS
            .iter()
            .any(|(held, _)| *held == invocation);

        if let Some((_, probe_args, _)) = kept_generator_write {
            seen_exceptions.insert(invocation.to_owned());
            check_exact_long_arg(current, invocation, "write", false, true, &mut violations);
            let probe = std::iter::once(current.get_name()).chain(probe_args.iter().copied());
            if !matches!(
                current.clone().try_get_matches_from(probe),
                Err(error) if error.kind() == ErrorKind::ArgumentConflict
            ) {
                violations.push(format!("{invocation}: --write must conflict with --check"));
            }
        } else if is_consent_write {
            seen_exceptions.insert(invocation.to_owned());
            check_exact_long_arg(current, invocation, "write", true, true, &mut violations);
        }

        if let Some((_, required_guard, _)) = immediate_erase {
            seen_exceptions.insert(invocation.to_owned());
            if let Some(guard_long) = required_guard {
                check_exact_long_arg(
                    current,
                    invocation,
                    guard_long,
                    true,
                    false,
                    &mut violations,
                );
            }
        }

        if parent.is_some()
            && current.get_subcommands().next().is_none()
            && (is_erase_verb(current.get_name()) || current.get_all_aliases().any(is_erase_verb))
        {
            if is_held_erase {
                seen_exceptions.insert(invocation.to_owned());
                if current
                    .get_arguments()
                    .any(|argument| argument_long_names(argument).any(|name| name == "apply"))
                {
                    check_exact_long_arg(
                        current,
                        invocation,
                        "apply",
                        false,
                        true,
                        &mut violations,
                    );
                }
            } else {
                check_exact_long_arg(current, invocation, "apply", false, true, &mut violations);
            }
        }

        for argument in current.get_arguments() {
            for long_name in argument_long_names(argument) {
                match long_name {
                    "preview" | "execute" => violations.push(format!(
                        "{invocation}: forbidden --{long_name} argument (id `{}`)",
                        argument.get_id()
                    )),
                    "apply" => {
                        if immediate_erase.is_some() {
                            violations.push(format!(
                                "{invocation}: immediate CFG-CLI-2 exception must not accept --apply (id `{}`)",
                                argument.get_id()
                            ));
                        } else if is_consent_write {
                            violations.push(format!(
                                "{invocation}: consent --write exception must not accept --apply (id `{}`)",
                                argument.get_id()
                            ));
                        } else if argument.get_long() != Some("apply") {
                            violations.push(format!(
                                "{invocation}: forbidden --apply alias on argument (id `{}`)",
                                argument.get_id()
                            ));
                        }
                    }
                    "dry-run" => {
                        seen_dry_run.insert(invocation.to_owned());
                        if !expected_dry_run_commands.contains(&invocation) {
                            violations.push(format!(
                                "{invocation}: unexpected --dry-run argument (id `{}`)",
                                argument.get_id()
                            ));
                        } else if argument.get_long() != Some("dry-run")
                            || argument.is_hide_set()
                            || argument.is_required_set()
                            || !matches!(argument.get_action(), ArgAction::SetTrue)
                        {
                            violations.push(format!(
                                "{invocation}: --dry-run must be a visible optional SetTrue flag"
                            ));
                        }
                    }
                    "write" => {
                        if kept_generator_write.is_some() || is_consent_write {
                            if argument.get_long() != Some("write") {
                                violations.push(format!(
                                    "{invocation}: forbidden --write alias on argument (id `{}`)",
                                    argument.get_id()
                                ));
                            }
                        } else {
                            violations.push(format!(
                                "{invocation}: forbidden --write argument (id `{}`)",
                                argument.get_id()
                            ));
                        }
                    }
                    _ => {}
                }
            }
        }
    });

    for expected in expected_dry_run_commands {
        if !seen_dry_run.contains(*expected) {
            violations.push(format!("{expected}: missing expected --dry-run flag"));
        }
    }

    let root_prefix = format!("{root_name} ");
    for (expected, label) in KEPT_GENERATOR_WRITE_EXCEPTIONS
        .iter()
        .map(|(invocation, _, _)| (*invocation, "kept-generator --write exception"))
        .chain(
            CONSENT_WRITE_EXCEPTIONS
                .iter()
                .map(|(invocation, _)| (*invocation, "consent --write exception")),
        )
        .chain(
            IMMEDIATE_ERASE_EXCEPTIONS
                .iter()
                .map(|(invocation, _, _)| (*invocation, "immediate CFG-CLI-2 exception")),
        )
        .chain(
            HELD_ERASE_COMMANDS
                .iter()
                .map(|(invocation, _)| (*invocation, "held erase command")),
        )
    {
        if (expected == root_name || expected.starts_with(&root_prefix))
            && !seen_exceptions.contains(expected)
        {
            violations.push(format!("{expected}: {label} is no longer present"));
        }
    }

    violations
}

fn flag(name: &'static str) -> Arg {
    Arg::new(name).long(name).action(ArgAction::SetTrue)
}

fn synthetic_rstack(update_arg: Arg, write_conflicts_with_check: bool) -> Command {
    let mut write_arg = flag("write");
    if write_conflicts_with_check {
        write_arg = write_arg.conflicts_with("check");
    }
    Command::new("rstack")
        .subcommand(Command::new("update").arg(update_arg))
        .subcommand(
            Command::new("service").subcommand(
                Command::new("access-report")
                    .arg(Arg::new("file").required(true))
                    .arg(write_arg)
                    .arg(flag("check")),
            ),
        )
}

fn assert_item_6_violations(
    command: Command,
    expected_dry_run_commands: &[&str],
    expected: &[&str],
) {
    let violations = check_item_6_preview_and_commit(command, expected_dry_run_commands);
    for needle in expected {
        assert!(
            violations.iter().any(|line| line.contains(needle)),
            "expected violation containing `{needle}`, got: {violations:?}"
        );
    }
}

fn assert_violations(command: Command, expected: &[&str]) {
    assert_item_6_violations(command, &["rstack update"], expected);
}

fn synthetic_bregctl(field_encryption_arg: Option<Arg>) -> Command {
    let mut erase_history = Command::new("erase-history");
    if let Some(arg) = field_encryption_arg {
        erase_history = erase_history.arg(arg);
    }
    let mut command = Command::new("bregctl")
        .subcommand(
            Command::new("proposal-retention")
                .subcommand(Command::new("erase").arg(flag("apply")))
                .subcommand(Command::new("cleanup-attachments")),
        )
        .subcommand(Command::new("field-encryption").subcommand(erase_history))
        .subcommand(
            Command::new("hook").subcommand(
                Command::new("discard").arg(
                    Arg::new("expected_generation")
                        .long("expected-generation")
                        .required(true),
                ),
            ),
        );
    for (group, leaf) in [
        ("history", "erase"),
        ("evidence-retention", "erase-expired"),
        ("idempotency-retention", "erase-expired"),
        ("external-projection", "purge"),
    ] {
        command = command
            .subcommand(Command::new(group).subcommand(Command::new(leaf).arg(flag("apply"))));
    }
    command
}

fn synthetic_evidencectl(record_facts: Command) -> Command {
    Command::new("evidencectl").subcommand(Command::new("fixtures").subcommand(record_facts))
}

#[test]
fn rstack_follows_item_6_preview_and_commit_grammar() {
    for (invocation, reason) in KEPT_GENERATOR_WRITE_EXCEPTIONS
        .iter()
        .map(|(invocation, _, reason)| (*invocation, *reason))
        .chain(CONSENT_WRITE_EXCEPTIONS.iter().copied())
        .chain(
            IMMEDIATE_ERASE_EXCEPTIONS
                .iter()
                .map(|(invocation, _, reason)| (*invocation, *reason)),
        )
        .chain(HELD_ERASE_COMMANDS.iter().copied())
    {
        assert!(!invocation.is_empty() && !reason.is_empty());
    }

    let violations =
        check_item_6_preview_and_commit(registry_rstack::command(), &["rstack update"]);
    assert!(
        violations.is_empty(),
        "rstack item 6 grammar violations:\n{}",
        violations.join("\n")
    );
    assert!(check_item_6_preview_and_commit(
        synthetic_rstack(flag("dry-run"), true),
        &["rstack update"]
    )
    .is_empty());
}

#[test]
fn item_6_check_catches_retired_preview_and_execute_spellings_including_hidden_and_aliases() {
    let cases = [
        (
            synthetic_rstack(flag("preview"), true),
            vec![
                "rstack update: forbidden --preview",
                "rstack update: missing expected --dry-run flag",
            ],
        ),
        (
            synthetic_rstack(flag("dry-run").alias("preview"), true).subcommand(
                Command::new("internal-task")
                    .hide(true)
                    .arg(flag("execute").hide(true)),
            ),
            vec![
                "rstack update: forbidden --preview",
                "rstack internal-task: forbidden --execute",
            ],
        ),
    ];
    for (command, expected) in cases {
        assert_violations(command, &expected);
    }
}

#[test]
fn item_6_check_catches_non_set_true_dry_run_actions() {
    for arg in [
        Arg::new("dry_run").long("dry-run").action(ArgAction::Count),
        Arg::new("dry_run")
            .long("dry-run")
            .action(ArgAction::SetFalse),
        Arg::new("dry_run").long("dry-run").action(ArgAction::Set),
        flag("dry-run").required(true),
        flag("dry-run").hide(true),
        flag("check-only").alias("dry-run"),
    ] {
        assert_violations(
            synthetic_rstack(arg, true),
            &["rstack update: --dry-run must be a visible optional SetTrue flag"],
        );
    }
}

#[test]
fn item_6_check_catches_dry_run_verb_unexpected_dry_run_and_write_violations() {
    let cases = [
        (
            synthetic_rstack(flag("dry-run"), true)
                .subcommand(Command::new("dev").subcommand(Command::new("dry-run").hide(true)))
                .subcommand(
                    Command::new("cleanup")
                        .alias("dry-run")
                        .arg(flag("dry-run"))
                        .arg(flag("write")),
                ),
            vec![
                "rstack dev dry-run: forbidden `dry-run` subcommand",
                "rstack cleanup: forbidden `dry-run` subcommand alias",
                "rstack cleanup: unexpected --dry-run",
                "rstack cleanup: forbidden --write",
            ],
        ),
        (
            synthetic_rstack(flag("dry-run"), false),
            vec!["rstack service access-report: --write must conflict with --check"],
        ),
    ];
    for (command, expected) in cases {
        assert_violations(command, &expected);
    }
}

#[test]
fn item_6_check_forbids_dry_run_verb_and_aliases_including_on_bregctl() {
    let violations = check_item_6_preview_and_commit(synthetic_bregctl(None), &[]);
    assert!(
        violations.is_empty(),
        "valid synthetic bregctl should pass, got: {violations:?}"
    );

    let cases: [(Command, &[&str]); 3] = [
        (
            Command::new("bregctl")
                .subcommand(Command::new("proposal-retention").subcommand(Command::new("dry-run"))),
            &["bregctl proposal-retention dry-run: forbidden `dry-run` subcommand"],
        ),
        (
            Command::new("bregctl").subcommand(
                Command::new("proposal-retention").subcommand(Command::new("dry-run").hide(true)),
            ),
            &["bregctl proposal-retention dry-run: forbidden `dry-run` subcommand"],
        ),
        (
            Command::new("bregctl")
                .subcommand(
                    Command::new("proposal-retention")
                        .subcommand(Command::new("erase").alias("dry-run").arg(flag("apply"))),
                )
                .subcommand(
                    Command::new("field-encryption")
                        .subcommand(Command::new("erase-history").visible_alias("dry-run")),
                ),
            &[
                "bregctl proposal-retention erase: forbidden `dry-run` subcommand alias",
                "bregctl field-encryption erase-history: forbidden `dry-run` subcommand alias",
            ],
        ),
    ];
    for (command, expected) in cases {
        assert_item_6_violations(command, &[], expected);
    }
}

#[test]
fn item_6_check_enforces_narrow_consent_write_exception_separate_from_generator_write() {
    let valid_record_facts = || Command::new("record-facts").arg(flag("write").required(true));
    assert!(
        check_item_6_preview_and_commit(synthetic_evidencectl(valid_record_facts()), &[])
            .is_empty(),
        "evidencectl fixtures record-facts with required --write should pass"
    );

    for bad_write in [
        flag("write"),
        flag("write").required(true).hide(true),
        Arg::new("write").long("write").required(true),
        flag("write").required(true).alias("confirm"),
    ] {
        assert_item_6_violations(
            synthetic_evidencectl(Command::new("record-facts").arg(bad_write)),
            &[],
            &["evidencectl fixtures record-facts: --write must be a visible required SetTrue flag with no aliases"],
        );
    }

    let evidence_cases: [(Command, &[&str]); 6] = [
        (
            synthetic_evidencectl(
                Command::new("record-facts").arg(flag("confirm").required(true).alias("write")),
            ),
            &[
                "evidencectl fixtures record-facts: missing expected --write option",
                "evidencectl fixtures record-facts: forbidden --write alias on argument",
            ],
        ),
        (
            synthetic_evidencectl(valid_record_facts().arg(flag("apply"))),
            &["evidencectl fixtures record-facts: consent --write exception must not accept --apply"],
        ),
        (
            synthetic_evidencectl(valid_record_facts().arg(flag("go").alias("apply"))),
            &["evidencectl fixtures record-facts: consent --write exception must not accept --apply"],
        ),
        (
            synthetic_evidencectl(Command::new("record-facts")),
            &["evidencectl fixtures record-facts: missing expected --write option"],
        ),
        (
            Command::new("evidencectl").subcommand(
                Command::new("fixtures")
                    .subcommand(valid_record_facts())
                    .subcommand(Command::new("run").arg(flag("write").required(true))),
            ),
            &["evidencectl fixtures run: forbidden --write argument"],
        ),
        (
            synthetic_evidencectl(
                Command::new("capture")
                    .alias("record-facts")
                    .arg(flag("write").required(true)),
            ),
            &[
                "evidencectl fixtures capture: forbidden --write argument",
                "evidencectl fixtures record-facts: consent --write exception is no longer present",
            ],
        ),
    ];
    for (command, expected) in evidence_cases {
        assert_item_6_violations(command, &[], expected);
    }

    let rstack_service = |service_cmd: Command| {
        Command::new("rstack")
            .subcommand(Command::new("update").arg(flag("dry-run")))
            .subcommand(Command::new("service").subcommand(service_cmd))
    };
    let rstack_cases: [(Command, &[&str]); 3] = [
        (
            rstack_service(
                Command::new("access-report")
                    .arg(Arg::new("file").required(true))
                    .arg(flag("write").required(true))
                    .arg(flag("check")),
            ),
            &[
                "rstack service access-report: --write must be a visible optional SetTrue flag with no aliases",
                "rstack service access-report: --write must conflict with --check",
            ],
        ),
        (
            rstack_service(
                Command::new("access-report")
                    .arg(Arg::new("file").required(true))
                    .arg(flag("save").alias("write").conflicts_with("check"))
                    .arg(flag("check")),
            ),
            &[
                "rstack service access-report: missing expected --write option",
                "rstack service access-report: forbidden --write alias on argument",
            ],
        ),
        (
            rstack_service(
                Command::new("other")
                    .alias("access-report")
                    .arg(Arg::new("file").required(true))
                    .arg(flag("write").conflicts_with("check"))
                    .arg(flag("check")),
            ),
            &[
                "rstack service other: forbidden --write argument",
                "rstack service access-report: kept-generator --write exception is no longer present",
            ],
        ),
    ];
    for (command, expected) in rstack_cases {
        assert_violations(command, expected);
    }
}

#[test]
fn item_6_check_enforces_erase_apply_and_narrow_immediate_and_held_exceptions() {
    let held_invocations: Vec<&str> = HELD_ERASE_COMMANDS
        .iter()
        .map(|(invocation, _)| *invocation)
        .collect();
    assert_eq!(
        held_invocations,
        vec!["bregctl field-encryption erase-history"],
        "held erase exception set must stay exact"
    );
    let (_, held_reason) = HELD_ERASE_COMMANDS[0];
    assert!(
        !held_reason.trim().is_empty(),
        "held erase exception must document a reason"
    );

    for field_encryption_arg in [None, Some(flag("apply"))] {
        let violations =
            check_item_6_preview_and_commit(synthetic_bregctl(field_encryption_arg), &[]);
        assert!(
            violations.is_empty(),
            "valid synthetic bregctl with named exceptions should pass, got: {violations:?}"
        );
    }

    let unexempt_erases = Command::new("bregctl")
        .subcommand(Command::new("history").subcommand(Command::new("erase")))
        .subcommand(
            Command::new("proposal-retention")
                .subcommand(Command::new("erase"))
                .subcommand(Command::new("erase-stale").alias("cleanup-attachments")),
        )
        .subcommand(
            Command::new("evidence-retention")
                .subcommand(Command::new("erase-expired").arg(flag("apply").required(true))),
        )
        .subcommand(
            Command::new("idempotency-retention")
                .subcommand(Command::new("erase-expired").arg(flag("apply").hide(true))),
        )
        .subcommand(Command::new("external-projection").subcommand(Command::new("purge")))
        .subcommand(Command::new("other").subcommand(Command::new("erase-history")))
        .subcommand(
            Command::new("field-encryption")
                .subcommand(Command::new("purge").alias("erase-history")),
        )
        .subcommand(Command::new("hook").subcommand(Command::new("purge").alias("discard")));

    let breg_immediate = |cleanup_arg: Arg, discard: Command| {
        Command::new("bregctl")
            .subcommand(
                Command::new("proposal-retention")
                    .subcommand(Command::new("cleanup-attachments").arg(cleanup_arg)),
            )
            .subcommand(Command::new("hook").subcommand(discard))
    };

    let cases: [(Command, &[&str]); 6] = [
        (
            synthetic_bregctl(Some(flag("apply").required(true))),
            &["bregctl field-encryption erase-history: --apply must be a visible optional SetTrue flag with no aliases"],
        ),
        (
            unexempt_erases,
            &[
                "bregctl history erase: missing expected --apply option",
                "bregctl proposal-retention erase: missing expected --apply option",
                "bregctl proposal-retention erase-stale: missing expected --apply option",
                "bregctl evidence-retention erase-expired: --apply must be a visible optional SetTrue flag with no aliases",
                "bregctl idempotency-retention erase-expired: --apply must be a visible optional SetTrue flag with no aliases",
                "bregctl external-projection purge: missing expected --apply option",
                "bregctl other erase-history: missing expected --apply option",
                "bregctl field-encryption purge: missing expected --apply option",
                "bregctl hook purge: missing expected --apply option",
                "bregctl proposal-retention cleanup-attachments: immediate CFG-CLI-2 exception is no longer present",
                "bregctl hook discard: immediate CFG-CLI-2 exception is no longer present",
                "bregctl field-encryption erase-history: held erase command is no longer present",
            ],
        ),
        (
            Command::new("coordinatorctl")
                .subcommand(Command::new("retain"))
                .subcommand(Command::new("wipe").alias("erase")),
            &[
                "coordinatorctl retain: missing expected --apply option",
                "coordinatorctl wipe: missing expected --apply option",
            ],
        ),
        (
            Command::new("samplectl")
                .subcommand(Command::new("erase").arg(flag("yes").alias("apply"))),
            &[
                "samplectl erase: missing expected --apply option",
                "samplectl erase: forbidden --apply alias on argument",
            ],
        ),
        (
            breg_immediate(
                flag("apply"),
                Command::new("discard")
                    .arg(Arg::new("expected_generation").long("expected-generation"))
                    .arg(flag("go").alias("apply")),
            ),
            &[
                "bregctl proposal-retention cleanup-attachments: immediate CFG-CLI-2 exception must not accept --apply",
                "bregctl hook discard: immediate CFG-CLI-2 exception must not accept --apply",
                "bregctl hook discard: --expected-generation must be a visible required value option with no aliases",
            ],
        ),
        (
            breg_immediate(
                flag("go").alias("apply"),
                Command::new("discard").arg(flag("apply").hide(true)),
            ),
            &[
                "bregctl proposal-retention cleanup-attachments: immediate CFG-CLI-2 exception must not accept --apply",
                "bregctl hook discard: immediate CFG-CLI-2 exception must not accept --apply",
                "bregctl hook discard: missing expected --expected-generation option",
            ],
        ),
    ];
    for (command, expected) in cases {
        assert_item_6_violations(command, &[], expected);
    }
}

#[test]
fn item_6_check_skips_clap_synthetic_help_but_walks_authored_help() {
    let mut prebuilt = synthetic_bregctl(None);
    prebuilt.build();
    let violations = check_item_6_preview_and_commit(prebuilt, &[]);
    assert!(
        violations.is_empty(),
        "pre-built command tree with Clap synthetic help subcommands should pass, got: {violations:?}"
    );

    let authored_help = synthetic_rstack(flag("dry-run"), true)
        .disable_help_subcommand(true)
        .subcommand(Command::new("help").arg(flag("preview")));
    assert_violations(authored_help, &["rstack help: forbidden --preview"]);
}

/// Check CFG-CLI-2 package output single-choice group rules on one built Clap
/// command tree: `--output` and `--dry-run` must be visible and form one
/// required single-choice group so callers pass exactly one of them.
/// `--dry-run` action and optionality are verified by
/// `check_item_6_preview_and_commit`.
fn check_package_output_group(mut command: Command, package_invocation: &str) -> Vec<String> {
    command.build();
    let mut violations = Vec::new();
    let mut found = false;

    walk_commands(&command, None, &mut |_, invocation, current| {
        if invocation != package_invocation {
            return;
        }
        found = true;

        let output_arg = current
            .get_arguments()
            .find(|argument| argument.get_long() == Some("output"));
        let dry_run_arg = current
            .get_arguments()
            .find(|argument| argument.get_long() == Some("dry-run"));

        if !output_arg.is_some_and(|argument| {
            !argument.is_hide_set()
                && !argument.is_required_set()
                && matches!(argument.get_action(), ArgAction::Set)
        }) {
            violations.push(format!(
                "{invocation}: --output must be a visible optional value option in the output choice group"
            ));
        }

        if dry_run_arg.is_none_or(Arg::is_hide_set) {
            violations.push(format!(
                "{invocation}: --dry-run must be visible in the output choice group"
            ));
        }

        if let (Some(output_arg), Some(dry_run_arg)) = (output_arg, dry_run_arg) {
            let expected_ids = BTreeSet::from([output_arg.get_id(), dry_run_arg.get_id()]);
            let has_group = current.get_groups().any(|group| {
                let members: BTreeSet<_> = group.get_args().collect();
                let mut cloned = group.clone();
                cloned.is_required_set() && !cloned.is_multiple() && members == expected_ids
            });
            if !has_group {
                violations.push(format!(
                    "{invocation}: --output and --dry-run must form one required single-choice group"
                ));
            }
        }

        let name = current.get_name();
        let probes: [(&[&str], Option<ErrorKind>, &str); 4] = [
            (
                &[name, "project"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting both --output and --dry-run must fail with MissingRequiredArgument",
            ),
            (
                &[name, "project", "--output", "out", "--dry-run"],
                Some(ErrorKind::ArgumentConflict),
                "combining --output and --dry-run must fail with ArgumentConflict",
            ),
            (
                &[name, "project", "--dry-run"],
                None,
                "--dry-run without --output must be accepted",
            ),
            (
                &[name, "project", "--output", "out"],
                None,
                "--output without --dry-run must be accepted",
            ),
        ];
        for (argv, expected_error, message) in probes {
            let outcome = current.clone().try_get_matches_from(argv.iter().copied());
            let ok = match expected_error {
                Some(kind) => matches!(outcome, Err(error) if error.kind() == kind),
                None => outcome.is_ok(),
            };
            if !ok {
                violations.push(format!("{invocation}: {message}"));
            }
        }
    });

    if !found {
        violations.push(format!("{package_invocation}: missing package subcommand"));
    }

    violations
}

fn synthetic_package_cli(
    output_required: bool,
    output_hidden: bool,
    dry_run_hidden: bool,
    group: Option<(bool, bool)>,
) -> Command {
    let mut package = Command::new("package")
        .arg(Arg::new("project").required(true))
        .arg(
            Arg::new("output")
                .long("output")
                .required(output_required)
                .hide(output_hidden),
        )
        .arg(flag("dry-run").hide(dry_run_hidden));
    if let Some((required, multiple)) = group {
        package = package.group(
            ArgGroup::new("package_output")
                .required(required)
                .multiple(multiple)
                .args(["output", "dry-run"]),
        );
    }
    Command::new("samplectl").subcommand(package)
}

#[test]
fn messagingctl_follows_item_6_preview_and_commit_grammar() {
    let violations = check_item_6_preview_and_commit(
        registry_messagingctl::command(),
        &["messagingctl package"],
    );
    assert!(
        violations.is_empty(),
        "messagingctl item 6 grammar violations:\n{}",
        violations.join("\n")
    );
    let group_violations =
        check_package_output_group(registry_messagingctl::command(), "messagingctl package");
    assert!(
        group_violations.is_empty(),
        "messagingctl package output group violations:\n{}",
        group_violations.join("\n")
    );
}

#[test]
fn item_6_package_output_group_check_catches_invalid_group_shapes() {
    let cases: [(Command, &[&str]); 6] = [
        (
            synthetic_package_cli(false, false, false, Some((true, false))),
            &[],
        ),
        (
            synthetic_package_cli(true, false, false, None),
            &[
                "--output must be a visible optional value option",
                "must form one required single-choice group",
                "combining --output and --dry-run must fail with ArgumentConflict",
                "--dry-run without --output must be accepted",
            ],
        ),
        (
            synthetic_package_cli(false, false, false, Some((true, true))),
            &[
                "must form one required single-choice group",
                "combining --output and --dry-run must fail with ArgumentConflict",
            ],
        ),
        (
            synthetic_package_cli(false, false, false, Some((false, false))),
            &[
                "must form one required single-choice group",
                "omitting both --output and --dry-run must fail with MissingRequiredArgument",
            ],
        ),
        (
            synthetic_package_cli(false, true, false, Some((true, false))),
            &["--output must be a visible optional value option"],
        ),
        (
            synthetic_package_cli(false, false, true, Some((true, false))),
            &["--dry-run must be visible in the output choice group"],
        ),
    ];
    for (command, expected) in cases {
        let violations = check_package_output_group(command, "samplectl package");
        if expected.is_empty() {
            assert!(
                violations.is_empty(),
                "expected no violations, got {violations:?}"
            );
        } else {
            for needle in expected {
                assert!(
                    violations.iter().any(|line| line.contains(needle)),
                    "expected `{needle}`, got {violations:?}"
                );
            }
        }
    }
}

fn positional_value_names(command: &Command) -> Vec<String> {
    command
        .get_positionals()
        .map(|arg| {
            arg.get_value_names()
                .and_then(|names| names.first())
                .map_or_else(|| arg.get_id().as_str().to_owned(), ToString::to_string)
        })
        .collect()
}

/// Check CFG-CLI-1 positional-project rules across one built Clap command tree,
/// including hidden commands, hidden arguments, and visible or hidden aliases.
fn check_item_5_positional_project(mut command: Command) -> Vec<String> {
    command.build();
    let root_name = command.get_name().to_owned();
    let mut violations = Vec::new();

    walk_commands(&command, None, &mut |parent, invocation, current| {
        for argument in current.get_arguments() {
            for long_name in argument_long_names(argument) {
                if long_name == "project" {
                    violations.push(format!(
                        "{invocation}: forbidden --project argument (id `{}`)",
                        argument.get_id()
                    ));
                }
            }
        }

        if parent == Some(root_name.as_str()) && current.get_name() == "init" {
            let has_init_positional = current.get_positionals().any(|argument| {
                !argument.is_hide_set()
                    && argument.is_required_set()
                    && argument
                        .get_value_names()
                        .and_then(|names| names.first())
                        .is_some_and(|name| {
                            matches!(name.as_str(), "DIRECTORY" | "DESTINATION" | "PROJECT")
                        })
            });
            if !has_init_positional {
                violations.push(format!(
                    "{invocation}: init must take a visible required positional DIRECTORY, DESTINATION, or PROJECT"
                ));
            }
        }
    });

    violations
}

fn probe_command(
    current: &Command,
    invocation: &str,
    probes: &[(&[&str], Option<ErrorKind>, &str)],
    violations: &mut Vec<String>,
) {
    let name = current.get_name();
    for (argv, expected_error, message) in probes {
        let full = std::iter::once(name).chain(argv.iter().copied());
        let outcome = current.clone().try_get_matches_from(full);
        let ok = match expected_error {
            Some(kind) => matches!(outcome, Err(error) if error.kind() == *kind),
            None => outcome.is_ok(),
        };
        if !ok {
            violations.push(format!("{invocation}: {message}"));
        }
    }
}

/// Check CFG-CLI-1 positional `PROJECT` order and preserved input groups on the
/// three Messaging commands migrated from `--project`.
fn check_messaging_item_5_commands(mut command: Command) -> Vec<String> {
    command.build();
    let mut violations = Vec::new();
    let mut seen = BTreeSet::new();

    walk_commands(
        &command,
        None,
        &mut |_, invocation, current| match invocation {
            "messagingctl check" => {
                seen.insert(invocation.to_owned());
                if positional_value_names(current) != ["PROJECT"] {
                    violations.push(format!(
                        "{invocation}: positionals must be [PROJECT], got {:?}",
                        positional_value_names(current)
                    ));
                }
                let usage = current.clone().render_usage().to_string();
                if usage != "Usage: check [OPTIONS] <--runtime-config <FILE>|--package <DIRECTORY>|PROJECT>"
                && usage != "Usage: messagingctl check [OPTIONS] <--runtime-config <FILE>|--package <DIRECTORY>|PROJECT>"
            {
                violations.push(format!("{invocation}: unexpected usage `{usage}`"));
            }
                probe_command(
                    current,
                    invocation,
                    &[
                        (
                            &[],
                            Some(ErrorKind::MissingRequiredArgument),
                            "omitting PROJECT, --package, and --runtime-config must fail",
                        ),
                        (
                            &["--project", "project"],
                            Some(ErrorKind::UnknownArgument),
                            "retired --project flag must be refused",
                        ),
                        (&["project"], None, "positional PROJECT must be accepted"),
                        (&["--package", "pkg"], None, "--package must be accepted"),
                        (
                            &["--runtime-config", "runtime.yaml"],
                            None,
                            "--runtime-config must be accepted",
                        ),
                        (
                            &["project", "--runtime-config", "runtime.yaml"],
                            None,
                            "PROJECT with --runtime-config must be accepted",
                        ),
                        (
                            &["--runtime-config", "runtime.yaml", "project"],
                            None,
                            "--runtime-config with trailing PROJECT must be accepted",
                        ),
                        (
                            &["--package", "pkg", "--runtime-config", "runtime.yaml"],
                            None,
                            "--package with --runtime-config must be accepted",
                        ),
                        (
                            &["project", "--package", "pkg"],
                            Some(ErrorKind::ArgumentConflict),
                            "combining PROJECT and --package must conflict",
                        ),
                        (
                            &["project", "--environment"],
                            Some(ErrorKind::MissingRequiredArgument),
                            "--environment without --runtime-config must fail",
                        ),
                    ],
                    &mut violations,
                );
            }
            "messagingctl preview" => {
                seen.insert(invocation.to_owned());
                if positional_value_names(current) != ["TEMPLATE", "VERSION", "PROJECT"] {
                    violations.push(format!(
                        "{invocation}: positionals must be [TEMPLATE, VERSION, PROJECT], got {:?}",
                        positional_value_names(current)
                    ));
                }
                let usage = current.clone().render_usage().to_string();
                if usage
                != "Usage: messagingctl preview [OPTIONS] --locale <LOCALE> --data <FILE> <TEMPLATE> <VERSION> <--runtime-config <ABSOLUTE_FILE>|--package <DIRECTORY>|PROJECT>"
            {
                violations.push(format!("{invocation}: unexpected usage `{usage}`"));
            }
                probe_command(
                    current,
                    invocation,
                    &[
                        (
                            &["tpl", "1", "--locale", "en", "--data", "d.json"],
                            Some(ErrorKind::MissingRequiredArgument),
                            "omitting PROJECT, --package, and --runtime-config must fail",
                        ),
                        (
                            &[
                                "--project",
                                "project",
                                "tpl",
                                "1",
                                "--locale",
                                "en",
                                "--data",
                                "d.json",
                            ],
                            Some(ErrorKind::UnknownArgument),
                            "retired --project flag must be refused",
                        ),
                        (
                            &["tpl", "1", "project", "--locale", "en", "--data", "d.json"],
                            None,
                            "<TEMPLATE> <VERSION> <PROJECT> must be accepted",
                        ),
                        (
                            &["--locale", "en", "--data", "d.json", "tpl", "1", "project"],
                            None,
                            "options before <TEMPLATE> <VERSION> <PROJECT> must be accepted",
                        ),
                        (
                            &[
                                "--package",
                                "pkg",
                                "tpl",
                                "1",
                                "--locale",
                                "en",
                                "--data",
                                "d.json",
                            ],
                            None,
                            "--package with <TEMPLATE> <VERSION> must be accepted",
                        ),
                        (
                            &[
                                "--runtime-config",
                                "runtime.yaml",
                                "tpl",
                                "1",
                                "--locale",
                                "en",
                                "--data",
                                "d.json",
                            ],
                            None,
                            "--runtime-config with <TEMPLATE> <VERSION> must be accepted",
                        ),
                        (
                            &[
                                "--package",
                                "pkg",
                                "tpl",
                                "1",
                                "project",
                                "--locale",
                                "en",
                                "--data",
                                "d.json",
                            ],
                            Some(ErrorKind::ArgumentConflict),
                            "combining --package and PROJECT must conflict",
                        ),
                        (
                            &[
                                "--runtime-config",
                                "runtime.yaml",
                                "tpl",
                                "1",
                                "project",
                                "--locale",
                                "en",
                                "--data",
                                "d.json",
                            ],
                            Some(ErrorKind::ArgumentConflict),
                            "combining --runtime-config and PROJECT must conflict",
                        ),
                        (
                            &[
                                "--package",
                                "pkg",
                                "--runtime-config",
                                "runtime.yaml",
                                "tpl",
                                "1",
                                "--locale",
                                "en",
                                "--data",
                                "d.json",
                            ],
                            Some(ErrorKind::ArgumentConflict),
                            "combining --package and --runtime-config must conflict",
                        ),
                    ],
                    &mut violations,
                );
            }
            "messagingctl generate templates" => {
                seen.insert(invocation.to_owned());
                if positional_value_names(current) != ["PROJECT"] {
                    violations.push(format!(
                        "{invocation}: positionals must be [PROJECT], got {:?}",
                        positional_value_names(current)
                    ));
                }
                let usage = current.clone().render_usage().to_string();
                if usage != "Usage: templates [OPTIONS] --output <FILE> <PROJECT>"
                && usage != "Usage: messagingctl generate templates [OPTIONS] --output <FILE> <PROJECT>"
            {
                violations.push(format!("{invocation}: unexpected usage `{usage}`"));
            }
                probe_command(
                    current,
                    invocation,
                    &[
                        (
                            &["--output", "out.json"],
                            Some(ErrorKind::MissingRequiredArgument),
                            "omitting PROJECT must fail",
                        ),
                        (
                            &["project"],
                            Some(ErrorKind::MissingRequiredArgument),
                            "omitting --output must fail",
                        ),
                        (
                            &["--project", "project", "--output", "out.json"],
                            Some(ErrorKind::UnknownArgument),
                            "retired --project flag must be refused",
                        ),
                        (
                            &["project", "--output", "out.json"],
                            None,
                            "<PROJECT> --output <FILE> must be accepted",
                        ),
                        (
                            &["--output", "out.json", "project"],
                            None,
                            "--output <FILE> <PROJECT> must be accepted",
                        ),
                    ],
                    &mut violations,
                );
            }
            _ => {}
        },
    );

    for expected in [
        "messagingctl check",
        "messagingctl preview",
        "messagingctl generate templates",
    ] {
        if !seen.contains(expected) {
            violations.push(format!("{expected}: missing expected subcommand"));
        }
    }

    violations
}

#[test]
fn messagingctl_follows_item_5_positional_project_grammar() {
    let command = registry_messagingctl::command();
    let tree_violations = check_item_5_positional_project(command.clone());
    assert!(
        tree_violations.is_empty(),
        "messagingctl item 5 tree violations:\n{}",
        tree_violations.join("\n")
    );
    let mut command_violations = check_messaging_item_5_commands(command.clone());
    command_violations.extend(check_shared_cli_api_item_5_commands(command));
    assert!(
        command_violations.is_empty(),
        "messagingctl item 5 command violations:\n{}",
        command_violations.join("\n")
    );
}

#[test]
fn item_5_check_catches_project_flag_including_hidden_aliases_and_bad_init() {
    let synthetic = Command::new("samplectl")
        .subcommand(Command::new("init").arg(Arg::new("directory").long("directory")))
        .subcommand(Command::new("check").arg(Arg::new("project").long("project")))
        .subcommand(
            Command::new("internal")
                .hide(true)
                .arg(Arg::new("root").long("root").alias("project").hide(true)),
        );
    let violations = check_item_5_positional_project(synthetic);
    for needle in [
        "samplectl init: init must take a visible required positional",
        "samplectl check: forbidden --project argument",
        "samplectl internal: forbidden --project argument",
    ] {
        assert!(
            violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {violations:?}"
        );
    }
}

#[test]
fn item_5_messaging_command_check_catches_wrong_preview_positional_order() {
    let wrong_preview = Command::new("messagingctl").subcommand(
        Command::new("preview")
            .arg(Arg::new("project").value_name("PROJECT").required(true))
            .arg(Arg::new("template").value_name("TEMPLATE").required(true))
            .arg(Arg::new("version").value_name("VERSION").required(true))
            .arg(Arg::new("locale").long("locale").required(true))
            .arg(Arg::new("data").long("data").required(true)),
    );
    let violations = check_messaging_item_5_commands(wrong_preview);
    assert!(
        violations
            .iter()
            .any(|line| line.contains("positionals must be [TEMPLATE, VERSION, PROJECT]")),
        "expected positional order violation, got {violations:?}"
    );
}

struct PositionalCommandSpec<'a> {
    invocation: &'a str,
    positionals: &'a [&'a str],
    required_group: Option<(bool, &'a [&'a str])>,
    probes: &'a [(&'a [&'a str], Option<ErrorKind>, &'a str)],
}

fn check_positional_commands(
    mut command: Command,
    specs: &[PositionalCommandSpec<'_>],
) -> Vec<String> {
    command.build();
    let mut violations = Vec::new();
    let mut seen = BTreeSet::new();

    walk_commands(&command, None, &mut |_, invocation, current| {
        let Some(spec) = specs.iter().find(|spec| spec.invocation == invocation) else {
            return;
        };
        seen.insert(invocation.to_owned());
        let actual_positionals = positional_value_names(current);
        if actual_positionals != spec.positionals {
            violations.push(format!(
                "{invocation}: positionals must be {:?}, got {actual_positionals:?}",
                spec.positionals
            ));
        }
        if let Some((multiple, expected_ids)) = spec.required_group {
            let expected: BTreeSet<&str> = expected_ids.iter().copied().collect();
            let has_group = current.get_groups().any(|group| {
                let members: BTreeSet<&str> = group.get_args().map(clap::Id::as_str).collect();
                let mut cloned = group.clone();
                cloned.is_required_set() && cloned.is_multiple() == multiple && members == expected
            });
            if !has_group {
                violations.push(format!(
                    "{invocation}: missing required ArgGroup (multiple={multiple}) over {expected_ids:?}"
                ));
            }
        }
        probe_command(current, invocation, spec.probes, &mut violations);
    });

    for spec in specs {
        if !seen.contains(spec.invocation) {
            violations.push(format!("{}: missing expected subcommand", spec.invocation));
        }
    }

    violations
}

/// Check CFG-CLI-1 positional `PROJECT` grammar on the shared `registry-cli-api`
/// `api` and `connection use` subcommands of one Clap command tree.
fn check_shared_cli_api_item_5_commands(command: Command) -> Vec<String> {
    let root = command.get_name().to_owned();
    let api_invocation = format!("{root} api");
    let connection_use_invocation = format!("{root} connection use");
    check_positional_commands(
        command,
        &[
            PositionalCommandSpec {
                invocation: &api_invocation,
                positionals: &["PATH", "PROJECT"],
                required_group: None,
                probes: &[
                    (
                        &[],
                        Some(ErrorKind::MissingRequiredArgument),
                        "omitting PATH must fail",
                    ),
                    (&["/ready"], None, "PATH without PROJECT must be accepted"),
                    (
                        &["/ready", "project"],
                        None,
                        "PATH with trailing PROJECT must be accepted",
                    ),
                    (
                        &["/ready", "--project", "project"],
                        Some(ErrorKind::UnknownArgument),
                        "retired --project flag must be refused",
                    ),
                    (
                        &["/ready", "project", "extra"],
                        Some(ErrorKind::UnknownArgument),
                        "a third positional argument must be refused",
                    ),
                ],
            },
            PositionalCommandSpec {
                invocation: &connection_use_invocation,
                positionals: &["NAME", "PROJECT"],
                required_group: None,
                probes: &[
                    (
                        &[],
                        Some(ErrorKind::MissingRequiredArgument),
                        "omitting NAME must fail",
                    ),
                    (&["pilot"], None, "NAME without PROJECT must be accepted"),
                    (
                        &["pilot", "project"],
                        None,
                        "NAME with trailing PROJECT must be accepted",
                    ),
                    (
                        &["pilot", "--project", "project"],
                        Some(ErrorKind::UnknownArgument),
                        "retired --project flag must be refused",
                    ),
                    (
                        &["pilot", "project", "extra"],
                        Some(ErrorKind::UnknownArgument),
                        "a third positional argument must be refused",
                    ),
                ],
            },
        ],
    )
}

const DISCOVERY_ITEM_5_SPECS: &[PositionalCommandSpec<'_>] = &[
    PositionalCommandSpec {
        invocation: "discoveryctl check",
        positionals: &["PROJECT"],
        required_group: Some((true, &["project", "runtime_config", "index"])),
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT, --runtime-config, and --index must fail",
            ),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["--runtime-config", "runtime.yaml"],
                None,
                "--runtime-config alone must be accepted",
            ),
            (
                &["--index", "discovery-index.json"],
                None,
                "--index alone must be accepted",
            ),
            (
                &["project", "--runtime-config", "runtime.yaml"],
                None,
                "PROJECT with --runtime-config must be accepted",
            ),
            (
                &["--runtime-config", "runtime.yaml", "project"],
                None,
                "--runtime-config with trailing PROJECT must be accepted",
            ),
            (
                &["project", "--index", "discovery-index.json"],
                None,
                "PROJECT with --index must be accepted",
            ),
            (
                &[
                    "--runtime-config",
                    "runtime.yaml",
                    "--index",
                    "discovery-index.json",
                ],
                None,
                "--runtime-config with --index must be accepted",
            ),
            (
                &[
                    "project",
                    "--runtime-config",
                    "runtime.yaml",
                    "--index",
                    "discovery-index.json",
                ],
                None,
                "all three check inputs together must be accepted",
            ),
            (
                &["project", "--environment"],
                None,
                "PROJECT with --environment must remain accepted",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "discoveryctl package",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &["--output", "pkg"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (
                &["project"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting --output must fail",
            ),
            (
                &["--project", "project", "--output", "pkg"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
            (
                &["project", "--output", "pkg"],
                None,
                "<PROJECT> --output <DIRECTORY> must be accepted",
            ),
            (
                &["--output", "pkg", "project"],
                None,
                "--output <DIRECTORY> <PROJECT> must be accepted",
            ),
        ],
    },
];

#[test]
fn discoveryctl_follows_item_5_positional_project_grammar() {
    let command = registry_discoveryctl::command();
    let tree_violations = check_item_5_positional_project(command.clone());
    assert!(
        tree_violations.is_empty(),
        "discoveryctl item 5 tree violations:\n{}",
        tree_violations.join("\n")
    );
    let mut command_violations = check_positional_commands(command.clone(), DISCOVERY_ITEM_5_SPECS);
    command_violations.extend(check_shared_cli_api_item_5_commands(command));
    assert!(
        command_violations.is_empty(),
        "discoveryctl item 5 command violations:\n{}",
        command_violations.join("\n")
    );
}

#[test]
fn item_5_positional_spec_check_catches_missing_group_and_wrong_positionals() {
    let broken = Command::new("discoveryctl").subcommand(
        Command::new("check")
            .arg(Arg::new("project").long("project"))
            .arg(Arg::new("runtime_config").long("runtime-config"))
            .arg(Arg::new("index").long("index")),
    );
    let violations = check_positional_commands(broken, DISCOVERY_ITEM_5_SPECS);
    for needle in [
        "discoveryctl check: positionals must be [\"PROJECT\"]",
        "discoveryctl check: missing required ArgGroup",
        "discoveryctl package: missing expected subcommand",
    ] {
        assert!(
            violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {violations:?}"
        );
    }
}

fn check_exact_long_arg(
    current: &Command,
    invocation: &str,
    long_name: &str,
    required: bool,
    is_flag: bool,
    violations: &mut Vec<String>,
) {
    let Some(argument) = current
        .get_arguments()
        .find(|argument| argument.get_long() == Some(long_name))
    else {
        violations.push(format!(
            "{invocation}: missing expected --{long_name} option"
        ));
        return;
    };
    let action_matches = if is_flag {
        matches!(argument.get_action(), ArgAction::SetTrue)
    } else {
        matches!(argument.get_action(), ArgAction::Set)
    };
    let has_alias = argument
        .get_all_aliases()
        .into_iter()
        .flatten()
        .next()
        .is_some();
    if argument.is_hide_set()
        || argument.is_required_set() != required
        || !action_matches
        || has_alias
    {
        let requirement = if required { "required" } else { "optional" };
        let kind = if is_flag {
            "SetTrue flag"
        } else {
            "value option"
        };
        violations.push(format!(
            "{invocation}: --{long_name} must be a visible {requirement} {kind} with no aliases"
        ));
    }
}

/// Check Adapter CLI `--runtime-config`, paired `job check` `--project-file`
/// and `--profile`, and required `verify --live` rules across one built Clap
/// command tree, including hidden commands, hidden arguments, and visible or
/// hidden aliases.
fn check_adapter_runtime_and_job_grammar(mut command: Command) -> Vec<String> {
    command.build();
    let mut violations = Vec::new();
    let mut seen = BTreeSet::new();

    walk_commands(&command, None, &mut |_, invocation, current| {
        for argument in current.get_arguments() {
            for long_name in argument_long_names(argument) {
                if long_name == "runtime" {
                    violations.push(format!(
                        "{invocation}: forbidden --runtime argument (id `{}`)",
                        argument.get_id()
                    ));
                }
            }
        }

        match invocation {
            "adapterctl check" => {
                seen.insert(invocation.to_owned());
                check_exact_long_arg(
                    current,
                    invocation,
                    "runtime-config",
                    false,
                    false,
                    &mut violations,
                );
            }
            "adapterctl job check" => {
                seen.insert(invocation.to_owned());
                check_exact_long_arg(
                    current,
                    invocation,
                    "runtime-config",
                    false,
                    false,
                    &mut violations,
                );
                check_exact_long_arg(
                    current,
                    invocation,
                    "project-file",
                    false,
                    false,
                    &mut violations,
                );
                check_exact_long_arg(
                    current,
                    invocation,
                    "profile",
                    false,
                    false,
                    &mut violations,
                );
            }
            "adapterctl verify" => {
                seen.insert(invocation.to_owned());
                check_exact_long_arg(
                    current,
                    invocation,
                    "runtime-config",
                    true,
                    false,
                    &mut violations,
                );
                check_exact_long_arg(current, invocation, "live", true, true, &mut violations);
            }
            _ => {}
        }
    });

    for expected in [
        "adapterctl check",
        "adapterctl job check",
        "adapterctl verify",
    ] {
        if !seen.contains(expected) {
            violations.push(format!("{expected}: missing expected subcommand"));
        }
    }

    violations
}

const ADAPTER_GRAMMAR_SPECS: &[PositionalCommandSpec<'_>] = &[
    PositionalCommandSpec {
        invocation: "adapterctl check",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (
                &["project.yaml"],
                None,
                "positional PROJECT must be accepted",
            ),
            (
                &["project.yaml", "--runtime-config", "runtime.yaml"],
                None,
                "PROJECT with --runtime-config must be accepted",
            ),
            (
                &[
                    "project.yaml",
                    "--runtime-config",
                    "runtime.yaml",
                    "--environment",
                ],
                None,
                "--environment with --runtime-config must be accepted",
            ),
            (
                &["project.yaml", "--environment"],
                Some(ErrorKind::MissingRequiredArgument),
                "--environment without --runtime-config must fail",
            ),
            (
                &["project.yaml", "--runtime", "runtime.yaml"],
                Some(ErrorKind::UnknownArgument),
                "retired --runtime flag must be refused",
            ),
            (
                &["--project", "project.yaml"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "adapterctl job check",
        positionals: &["PACK", "JOB"],
        required_group: None,
        probes: &[
            (
                &["pack.yaml"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting JOB must fail",
            ),
            (
                &["pack.yaml", "job.yaml"],
                None,
                "positional PACK JOB must be accepted",
            ),
            (
                &[
                    "pack.yaml",
                    "job.yaml",
                    "--runtime-config",
                    "job-runtime.yaml",
                ],
                None,
                "PACK JOB with --runtime-config must be accepted",
            ),
            (
                &[
                    "pack.yaml",
                    "job.yaml",
                    "--runtime-config",
                    "job-runtime.yaml",
                    "--profile",
                    "profile.yaml",
                    "--project-file",
                    "project.yaml",
                ],
                None,
                "paired --profile and --project-file with --runtime-config must be accepted",
            ),
            (
                &["pack.yaml", "job.yaml", "--project-file", "project.yaml"],
                Some(ErrorKind::MissingRequiredArgument),
                "--project-file without --profile must fail",
            ),
            (
                &["pack.yaml", "job.yaml", "--profile", "profile.yaml"],
                Some(ErrorKind::MissingRequiredArgument),
                "--profile without --project-file must fail",
            ),
            (
                &["pack.yaml", "job.yaml", "--runtime", "job-runtime.yaml"],
                Some(ErrorKind::UnknownArgument),
                "retired --runtime flag must be refused",
            ),
            (
                &[
                    "pack.yaml",
                    "job.yaml",
                    "--profile",
                    "profile.yaml",
                    "--project",
                    "project.yaml",
                ],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "adapterctl verify",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &["--live", "project.yaml", "--runtime-config", "runtime.yaml"],
                None,
                "--live with PROJECT and --runtime-config must be accepted",
            ),
            (
                &["project.yaml", "--live", "--runtime-config", "runtime.yaml"],
                None,
                "PROJECT before --live and --runtime-config must be accepted",
            ),
            (
                &["project.yaml", "--runtime-config", "runtime.yaml"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting required --live must fail",
            ),
            (
                &["--live", "project.yaml"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting required --runtime-config must fail",
            ),
            (
                &["--live", "--runtime-config", "runtime.yaml"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting required PROJECT must fail",
            ),
            (
                &["--live", "project.yaml", "--runtime", "runtime.yaml"],
                Some(ErrorKind::UnknownArgument),
                "retired --runtime flag must be refused",
            ),
            (
                &[
                    "--live",
                    "--project",
                    "project.yaml",
                    "--runtime-config",
                    "runtime.yaml",
                ],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "adapterctl provision",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &["--runtime-config", "runtime.yaml", "--print-sql"],
                None,
                "omitting the optional PROJECT must be accepted",
            ),
            (
                &["project", "--runtime-config", "runtime.yaml", "--print-sql"],
                None,
                "PROJECT before --runtime-config must be accepted",
            ),
            (
                &[
                    "--runtime-config",
                    "runtime.yaml",
                    "--print-sql",
                    "--payments-config",
                    "payments.yaml",
                    "project",
                ],
                None,
                "trailing PROJECT with --payments-config must be accepted",
            ),
            (
                &["project", "--print-sql"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting required --runtime-config must fail",
            ),
            (
                &[
                    "--runtime-config",
                    "runtime.yaml",
                    "--print-sql",
                    "--project",
                    "project",
                ],
                Some(ErrorKind::UnknownArgument),
                "--project flag must be refused",
            ),
        ],
    },
];

#[test]
fn adapterctl_follows_item_5_and_runtime_config_grammar() {
    let project_violations = check_item_5_positional_project(registry_adapterctl::command());
    assert!(
        project_violations.is_empty(),
        "adapterctl item 5 tree violations:\n{}",
        project_violations.join("\n")
    );
    let runtime_violations = check_adapter_runtime_and_job_grammar(registry_adapterctl::command());
    assert!(
        runtime_violations.is_empty(),
        "adapterctl runtime-config grammar violations:\n{}",
        runtime_violations.join("\n")
    );
    let command_violations =
        check_positional_commands(registry_adapterctl::command(), ADAPTER_GRAMMAR_SPECS);
    assert!(
        command_violations.is_empty(),
        "adapterctl command grammar violations:\n{}",
        command_violations.join("\n")
    );
}

#[test]
fn adapter_grammar_check_catches_retired_flags_aliases_and_broken_shapes() {
    let broken = Command::new("adapterctl")
        .subcommand(
            Command::new("check")
                .arg(Arg::new("project").value_name("PROJECT").required(true))
                .arg(
                    Arg::new("runtime")
                        .long("runtime-config")
                        .alias("runtime")
                        .value_name("FILE"),
                ),
        )
        .subcommand(
            Command::new("job").subcommand(
                Command::new("check")
                    .arg(Arg::new("job").value_name("JOB").required(true))
                    .arg(Arg::new("pack").value_name("PACK").required(true))
                    .arg(
                        Arg::new("runtime")
                            .long("runtime-config")
                            .value_name("FILE"),
                    )
                    .arg(Arg::new("profile").long("profile").value_name("FILE"))
                    .arg(Arg::new("project").long("project-file").value_name("FILE")),
            ),
        )
        .subcommand(
            Command::new("verify")
                .arg(Arg::new("project").value_name("PROJECT").required(true))
                .arg(
                    Arg::new("runtime")
                        .long("runtime-config")
                        .value_name("FILE"),
                )
                .arg(flag("live")),
        )
        .subcommand(
            Command::new("internal")
                .hide(true)
                .arg(Arg::new("rt").long("runtime").hide(true))
                .arg(Arg::new("proj").long("project").hide(true)),
        );

    let project_violations = check_item_5_positional_project(broken.clone());
    assert!(
        project_violations
            .iter()
            .any(|line| line.contains("adapterctl internal: forbidden --project argument")),
        "expected hidden --project violation, got {project_violations:?}"
    );

    let runtime_violations = check_adapter_runtime_and_job_grammar(broken.clone());
    for needle in [
        "adapterctl check: forbidden --runtime argument",
        "adapterctl check: --runtime-config must be a visible optional value option with no aliases",
        "adapterctl verify: --runtime-config must be a visible required value option with no aliases",
        "adapterctl verify: --live must be a visible required SetTrue flag with no aliases",
        "adapterctl internal: forbidden --runtime argument",
    ] {
        assert!(
            runtime_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {runtime_violations:?}"
        );
    }

    let command_violations = check_positional_commands(broken, ADAPTER_GRAMMAR_SPECS);
    for needle in [
        "adapterctl check: retired --runtime flag must be refused",
        "adapterctl job check: positionals must be [\"PACK\", \"JOB\"]",
        "adapterctl job check: --project-file without --profile must fail",
        "adapterctl job check: --profile without --project-file must fail",
        "adapterctl verify: omitting required --live must fail",
        "adapterctl verify: omitting required --runtime-config must fail",
    ] {
        assert!(
            command_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {command_violations:?}"
        );
    }
}

/// Expected Clap value name for deployment `status --runtime-config`.
///
/// Products that canonicalize relative paths declare `FILE`; products whose
/// runtime loader requires an absolute lexical path (such as `messagingctl` via
/// `RuntimeConfig::load`) declare `ABSOLUTE_FILE`.
#[derive(Clone, Copy)]
enum RuntimeConfigValueName {
    File,
    AbsoluteFile,
}

impl RuntimeConfigValueName {
    const fn as_str(self) -> &'static str {
        match self {
            Self::File => "FILE",
            Self::AbsoluteFile => "ABSOLUTE_FILE",
        }
    }

    const fn sample_path(self) -> &'static str {
        match self {
            Self::File => "runtime.yaml",
            Self::AbsoluteFile => "/etc/registry-stack/runtime.yaml",
        }
    }
}

/// Where a product `*ctl` binary answers its CFG-CLI-4 deployment status query.
#[derive(Clone, Copy)]
enum StatusQuery {
    /// `status`, beside the `plan` and `apply` that record activations.
    Status,
    /// `status` over Evidence's target-authority activation ledger, which has
    /// no `plan` and `apply`.
    StatusWithoutPlanApply,
    /// `deployment-status`, beside `plan` and `apply`, because Coordinator
    /// reserves `status` for workflow run progress. Its `--runtime-config` is
    /// the root's global option, accepted before or after the command, and
    /// the command refuses its omission when it runs (`runtime-config-required`).
    DeploymentStatus,
}

impl StatusQuery {
    const fn subcommand(self) -> &'static str {
        match self {
            Self::Status | Self::StatusWithoutPlanApply => "status",
            Self::DeploymentStatus => "deployment-status",
        }
    }

    const fn requires_plan_apply(self) -> bool {
        !matches!(self, Self::StatusWithoutPlanApply)
    }

    const fn global_runtime_config(self) -> bool {
        matches!(self, Self::DeploymentStatus)
    }
}

/// Check CFG-CLI-4 deployment `status --runtime-config` grammar on a product
/// CLI that records package activations (`plan` and `apply`), pinning the exact
/// declared value name (`FILE` or `ABSOLUTE_FILE`).
fn check_item_4_deployment_status(
    command: Command,
    expected_runtime_config: RuntimeConfigValueName,
) -> Vec<String> {
    check_item_4_deployment_status_at(command, expected_runtime_config, StatusQuery::Status)
}

/// Check CFG-CLI-4 deployment status grammar at the subcommand `location`
/// names, with its value name pinned as in [`check_item_4_deployment_status`].
fn check_item_4_deployment_status_at(
    mut command: Command,
    expected_runtime_config: RuntimeConfigValueName,
    location: StatusQuery,
) -> Vec<String> {
    command.build();
    let root_name = command.get_name().to_owned();
    let subcommand = location.subcommand();
    let expected_value_name = expected_runtime_config.as_str();
    let sample_path = expected_runtime_config.sample_path();
    let mut violations = Vec::new();
    let mut has_plan = false;
    let mut has_apply = false;
    let mut seen_status = false;

    walk_commands(&command, None, &mut |parent, invocation, current| {
        if parent != Some(root_name.as_str()) {
            return;
        }
        match current.get_name() {
            "plan" => has_plan = true,
            "apply" => has_apply = true,
            name if name == subcommand => {
                seen_status = true;
                if current.is_hide_set() {
                    violations.push(format!(
                        "{invocation}: {subcommand} subcommand must be visible"
                    ));
                }
                let actual_positionals = positional_value_names(current);
                if !actual_positionals.is_empty() {
                    violations.push(format!(
                        "{invocation}: {subcommand} must take no positionals, got {actual_positionals:?}"
                    ));
                }
                let global = location.global_runtime_config();
                check_exact_long_arg(
                    current,
                    invocation,
                    "runtime-config",
                    !global,
                    false,
                    &mut violations,
                );
                let is_global = current.get_arguments().any(|argument| {
                    argument.get_long() == Some("runtime-config") && argument.is_global_set()
                });
                if global && !is_global {
                    violations.push(format!(
                        "{invocation}: --runtime-config must be the root's global option"
                    ));
                }
                let has_expected_value_name = current
                    .get_arguments()
                    .find(|argument| argument.get_long() == Some("runtime-config"))
                    .and_then(|argument| argument.get_value_names())
                    .and_then(|names| names.first())
                    .is_some_and(|name| name.as_str() == expected_value_name);
                if !has_expected_value_name {
                    violations.push(format!(
                        "{invocation}: --runtime-config must use value name {expected_value_name}"
                    ));
                }
                let accept_message =
                    format!("--runtime-config {expected_value_name} must be accepted");
                let mut probes: Vec<(&[&str], Option<ErrorKind>, &str)> = Vec::new();
                // A global option cannot be required of one command, which
                // refuses the omission when it runs instead.
                if !global {
                    probes.push((
                        &[],
                        Some(ErrorKind::MissingRequiredArgument),
                        "omitting --runtime-config must fail",
                    ));
                }
                let accepted = ["--runtime-config", sample_path];
                let positional = [sample_path];
                let retired = ["--runtime", sample_path];
                probes.extend([
                    (&accepted[..], None, accept_message.as_str()),
                    (
                        &positional[..],
                        Some(ErrorKind::UnknownArgument),
                        "positional runtime file must be refused",
                    ),
                    (
                        &retired[..],
                        Some(ErrorKind::UnknownArgument),
                        "retired --runtime flag must be refused",
                    ),
                ]);
                probe_command(current, invocation, &probes, &mut violations);
                if global {
                    let before = format!(
                        "--runtime-config {expected_value_name} must be accepted before {subcommand}"
                    );
                    let after = format!(
                        "--runtime-config {expected_value_name} must be accepted after {subcommand}"
                    );
                    probe_command(
                        &command,
                        invocation,
                        &[
                            (
                                &["--runtime-config", sample_path, subcommand],
                                None,
                                &before,
                            ),
                            (&[subcommand, "--runtime-config", sample_path], None, &after),
                        ],
                        &mut violations,
                    );
                }
            }
            _ => {}
        }
    });

    if location.requires_plan_apply() && (!has_plan || !has_apply) {
        violations.push(format!(
            "{root_name}: expected plan and apply subcommands alongside {subcommand}"
        ));
    }
    if !seen_status {
        violations.push(format!(
            "{root_name} {subcommand}: missing expected subcommand"
        ));
    }

    violations
}

fn is_deployment_status_name(name: &str) -> bool {
    matches!(name, "status" | "deployment-status")
}

/// Check CFG-CLI-4 on a CLI that has no activation ledger and must not expose
/// a deployment `status` or `deployment-status` command, while allowing
/// unrelated nested status verbs (such as `rstack dev status`) that do not
/// accept `--runtime-config`.
fn check_item_4_no_deployment_status(mut command: Command) -> Vec<String> {
    command.build();
    let root_name = command.get_name().to_owned();
    let mut violations = Vec::new();
    let mut has_plan = false;
    let mut has_apply = false;

    walk_commands(&command, None, &mut |parent, invocation, current| {
        let matches_status_name = is_deployment_status_name(current.get_name())
            || current.get_all_aliases().any(is_deployment_status_name);

        if parent == Some(root_name.as_str()) {
            match current.get_name() {
                "plan" => has_plan = true,
                "apply" => has_apply = true,
                _ => {}
            }
            if matches_status_name {
                violations.push(format!(
                    "{invocation}: forbidden top-level deployment status subcommand or alias"
                ));
            }
        } else if parent.is_some() && matches_status_name {
            let accepts_runtime_config = current.get_arguments().any(|argument| {
                argument_long_names(argument)
                    .any(|name| matches!(name, "runtime-config" | "runtime"))
            });
            if accepts_runtime_config {
                violations.push(format!(
                    "{invocation}: nested status subcommand must not accept --runtime-config or --runtime"
                ));
            }
            probe_command(
                current,
                invocation,
                &[(
                    &["--runtime-config", "runtime.yaml"],
                    Some(ErrorKind::UnknownArgument),
                    "unrelated status subcommand must refuse --runtime-config",
                )],
                &mut violations,
            );
        }
    });

    if has_plan && has_apply {
        violations.push(format!(
            "{root_name}: top-level plan and apply require deployment status under CFG-CLI-4"
        ));
    }

    if !command.is_allow_external_subcommands_set() {
        probe_command(
            &command,
            &root_name,
            &[
                (
                    &["status"],
                    Some(ErrorKind::InvalidSubcommand),
                    "top-level status must be refused",
                ),
                (
                    &["status", "--runtime-config", "runtime.yaml"],
                    Some(ErrorKind::InvalidSubcommand),
                    "top-level status --runtime-config must be refused",
                ),
                (
                    &["deployment-status"],
                    Some(ErrorKind::InvalidSubcommand),
                    "top-level deployment-status must be refused",
                ),
                (
                    &["deployment-status", "--runtime-config", "runtime.yaml"],
                    Some(ErrorKind::InvalidSubcommand),
                    "top-level deployment-status --runtime-config must be refused",
                ),
            ],
            &mut violations,
        );
    }

    violations
}

/// Check CFG-CLI-3 across one built Clap command tree: no command or argument
/// (visible, hidden, or aliased) spells `--starter`, and any top-level `init`
/// subcommand refuses `--starter`.
fn check_item_9_no_starter(mut command: Command) -> Vec<String> {
    command.build();
    let root_name = command.get_name().to_owned();
    let mut violations = Vec::new();

    walk_commands(&command, None, &mut |parent, invocation, current| {
        for argument in current.get_arguments() {
            for long_name in argument_long_names(argument) {
                if long_name == "starter" {
                    violations.push(format!(
                        "{invocation}: forbidden --starter argument (id `{}`)",
                        argument.get_id()
                    ));
                }
            }
        }

        if parent == Some(root_name.as_str()) && current.get_name() == "init" {
            probe_command(
                current,
                invocation,
                &[(
                    &["project", "--starter", "example"],
                    Some(ErrorKind::UnknownArgument),
                    "retired --starter flag must be refused",
                )],
                &mut violations,
            );
        }
    });

    violations
}

/// Check CFG-CLI-3 template rules on one built Clap command tree: no command or
/// argument (visible, hidden, or aliased) spells `--starter`, and `init` takes
/// positional `PROJECT` with a required shipped `--template` option.
fn check_item_9_shipped_template_init(
    mut command: Command,
    expected_template_value_name: &str,
    sample_template: &str,
) -> Vec<String> {
    command.build();
    let root_name = command.get_name().to_owned();
    let mut violations = check_item_9_no_starter(command.clone());
    let mut seen_init = false;

    walk_commands(&command, None, &mut |parent, invocation, current| {
        if parent == Some(root_name.as_str()) && current.get_name() == "init" {
            seen_init = true;
            let actual_positionals = positional_value_names(current);
            if actual_positionals != ["PROJECT"] {
                violations.push(format!(
                    "{invocation}: positionals must be [\"PROJECT\"], got {actual_positionals:?}"
                ));
            }
            check_exact_long_arg(
                current,
                invocation,
                "template",
                true,
                false,
                &mut violations,
            );
            let has_value_name = current
                .get_arguments()
                .find(|argument| argument.get_long() == Some("template"))
                .and_then(|argument| argument.get_value_names())
                .and_then(|names| names.first())
                .is_some_and(|name| name.as_str() == expected_template_value_name);
            if !has_value_name {
                violations.push(format!(
                    "{invocation}: --template must use value name {expected_template_value_name}"
                ));
            }
            probe_command(
                current,
                invocation,
                &[
                    (
                        &["project", "--template", sample_template],
                        None,
                        "PROJECT --template NAME must be accepted",
                    ),
                    (
                        &["--template", sample_template, "project"],
                        None,
                        "--template NAME PROJECT must be accepted",
                    ),
                    (
                        &["--template", sample_template],
                        Some(ErrorKind::MissingRequiredArgument),
                        "omitting PROJECT must fail",
                    ),
                    (
                        &["project"],
                        Some(ErrorKind::MissingRequiredArgument),
                        "omitting required --template must fail",
                    ),
                    (
                        &["--project", "project", "--template", sample_template],
                        Some(ErrorKind::UnknownArgument),
                        "retired --project flag must be refused",
                    ),
                ],
                &mut violations,
            );
        }
    });

    if !seen_init {
        violations.push(format!("{root_name} init: missing expected subcommand"));
    }

    violations
}

const SCHEDULING_ITEM_5_SPECS: &[PositionalCommandSpec<'_>] = &[
    PositionalCommandSpec {
        invocation: "schedulingctl check",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["project", "--runtime-config", "runtime.yaml"],
                None,
                "PROJECT with --runtime-config must be accepted",
            ),
            (
                &["--runtime-config", "runtime.yaml", "project"],
                None,
                "--runtime-config with trailing PROJECT must be accepted",
            ),
            (
                &["project", "--environment"],
                Some(ErrorKind::MissingRequiredArgument),
                "--environment without --runtime-config must fail",
            ),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "schedulingctl test",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "schedulingctl explain",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "schedulingctl package",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &["--dry-run"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (
                &["--project", "project", "--dry-run"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
            (
                &["--dry-run", "project"],
                None,
                "--dry-run with trailing PROJECT must be accepted",
            ),
            (
                &["--output", "out", "project"],
                None,
                "--output with trailing PROJECT must be accepted",
            ),
        ],
    },
];

const RSTACK_ITEM_5_SPECS: &[PositionalCommandSpec<'_>] = &[
    PositionalCommandSpec {
        invocation: "rstack dev check",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT and --owner-report must fail",
            ),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
            (
                &[
                    "--owner-report",
                    "report.json",
                    "--owner-report-format",
                    "casework-report",
                ],
                None,
                "--owner-report with --owner-report-format must be accepted",
            ),
            (
                &[
                    "project",
                    "--owner-report",
                    "report.json",
                    "--owner-report-format",
                    "casework-report",
                ],
                Some(ErrorKind::ArgumentConflict),
                "combining PROJECT and --owner-report must conflict",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "rstack dev start",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            // CFG-CLI-1: an optional PROJECT defaults to the current directory.
            (&[], None, "omitting PROJECT must start the current project"),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "rstack dev issuer",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (&["project"], None, "positional PROJECT must be accepted"),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "rstack dev export-preview",
        positionals: &["PROJECT"],
        required_group: None,
        probes: &[
            (
                &["--output", "bundle"],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting PROJECT must fail",
            ),
            (
                &["project", "--output", "bundle"],
                None,
                "PROJECT with --output must be accepted",
            ),
            (
                &["--output", "bundle", "project"],
                None,
                "--output with trailing PROJECT must be accepted",
            ),
            (
                &["--project", "project", "--output", "bundle"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "rstack dev status",
        positionals: &["RUN_ID_OR_PROJECT"],
        required_group: None,
        probes: &[
            (
                &[],
                Some(ErrorKind::MissingRequiredArgument),
                "omitting RUN_ID_OR_PROJECT must fail",
            ),
            (
                &["project"],
                None,
                "positional RUN_ID_OR_PROJECT must be accepted",
            ),
            (
                &["--project", "project"],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
    PositionalCommandSpec {
        invocation: "rstack identity generate thunderid",
        positionals: &[],
        required_group: None,
        probes: &[
            (
                &[
                    "--deployment",
                    "deployment.yaml",
                    "--output",
                    "out",
                    "--breg-project",
                    "project",
                    "--breg-runtime-config",
                    "runtime.yaml",
                ],
                None,
                "product-scoped --breg-project with --breg-runtime-config must be accepted",
            ),
            (
                &[
                    "--deployment",
                    "deployment.yaml",
                    "--output",
                    "out",
                    "--project",
                    "project",
                ],
                Some(ErrorKind::UnknownArgument),
                "retired --project flag must be refused",
            ),
        ],
    },
];

#[test]
fn schedulingctl_follows_item_4_deployment_status_grammar() {
    let violations = check_item_4_deployment_status(
        registry_schedulingctl::command(),
        RuntimeConfigValueName::File,
    );
    assert!(
        violations.is_empty(),
        "schedulingctl item 4 status grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn messagingctl_follows_item_4_deployment_status_grammar() {
    let violations = check_item_4_deployment_status(
        registry_messagingctl::command(),
        RuntimeConfigValueName::AbsoluteFile,
    );
    assert!(
        violations.is_empty(),
        "messagingctl item 4 status grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn messagingctl_follows_item_9_no_starter_grammar() {
    let violations = check_item_9_no_starter(registry_messagingctl::command());
    assert!(
        violations.is_empty(),
        "messagingctl item 9 starter grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn discoveryctl_follows_item_4_no_deployment_status_grammar() {
    let violations = check_item_4_no_deployment_status(registry_discoveryctl::command());
    assert!(
        violations.is_empty(),
        "discoveryctl item 4 no-status grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn discoveryctl_follows_item_6_preview_and_commit_grammar() {
    let violations = check_item_6_preview_and_commit(registry_discoveryctl::command(), &[]);
    assert!(
        violations.is_empty(),
        "discoveryctl item 6 grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn discoveryctl_follows_item_9_no_starter_grammar() {
    let violations = check_item_9_no_starter(registry_discoveryctl::command());
    assert!(
        violations.is_empty(),
        "discoveryctl item 9 starter grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn adapterctl_follows_item_4_no_deployment_status_grammar() {
    let violations = check_item_4_no_deployment_status(registry_adapterctl::command());
    assert!(
        violations.is_empty(),
        "adapterctl item 4 no-status grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn adapterctl_follows_item_6_preview_and_commit_grammar() {
    let violations = check_item_6_preview_and_commit(registry_adapterctl::command(), &[]);
    assert!(
        violations.is_empty(),
        "adapterctl item 6 grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn adapterctl_follows_item_9_no_starter_grammar() {
    let violations = check_item_9_no_starter(registry_adapterctl::command());
    assert!(
        violations.is_empty(),
        "adapterctl item 9 starter grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn rstack_follows_item_4_no_deployment_status_grammar() {
    let violations = check_item_4_no_deployment_status(registry_rstack::command());
    assert!(
        violations.is_empty(),
        "rstack item 4 no-status grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn rstack_follows_item_5_positional_project_grammar() {
    let command = registry_rstack::command();
    let tree_violations = check_item_5_positional_project(command.clone());
    assert!(
        tree_violations.is_empty(),
        "rstack item 5 tree violations:\n{}",
        tree_violations.join("\n")
    );
    let command_violations = check_positional_commands(command, RSTACK_ITEM_5_SPECS);
    assert!(
        command_violations.is_empty(),
        "rstack item 5 command violations:\n{}",
        command_violations.join("\n")
    );
}

#[test]
fn rstack_follows_item_9_no_starter_grammar() {
    let violations = check_item_9_no_starter(registry_rstack::command());
    assert!(
        violations.is_empty(),
        "rstack item 9 starter grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn schedulingctl_follows_item_5_positional_project_grammar() {
    let command = registry_schedulingctl::command();
    let tree_violations = check_item_5_positional_project(command.clone());
    assert!(
        tree_violations.is_empty(),
        "schedulingctl item 5 tree violations:\n{}",
        tree_violations.join("\n")
    );
    let mut command_violations =
        check_positional_commands(command.clone(), SCHEDULING_ITEM_5_SPECS);
    command_violations.extend(check_shared_cli_api_item_5_commands(command));
    assert!(
        command_violations.is_empty(),
        "schedulingctl item 5 command violations:\n{}",
        command_violations.join("\n")
    );
}

#[test]
fn schedulingctl_follows_item_6_preview_and_commit_grammar() {
    let command = registry_schedulingctl::command();
    let violations = check_item_6_preview_and_commit(command.clone(), &["schedulingctl package"]);
    assert!(
        violations.is_empty(),
        "schedulingctl item 6 grammar violations:\n{}",
        violations.join("\n")
    );
    let group_violations = check_package_output_group(command, "schedulingctl package");
    assert!(
        group_violations.is_empty(),
        "schedulingctl package output group violations:\n{}",
        group_violations.join("\n")
    );
}

#[test]
fn schedulingctl_follows_item_9_shipped_template_grammar() {
    let violations = check_item_9_shipped_template_init(
        registry_schedulingctl::command(),
        "NAME",
        "standalone-exact-time",
    );
    assert!(
        violations.is_empty(),
        "schedulingctl item 9 template grammar violations:\n{}",
        violations.join("\n")
    );
}

#[test]
fn item_4_and_item_9_checks_catch_hidden_starter_aliases_and_broken_status() {
    let broken_status = Command::new("samplectl")
        .subcommand(Command::new("plan"))
        .subcommand(Command::new("apply"))
        .subcommand(
            Command::new("status")
                .arg(Arg::new("target").value_name("TARGET"))
                .arg(
                    Arg::new("runtime_config")
                        .long("runtime-config")
                        .alias("runtime")
                        .value_name("PATH"),
                ),
        );
    let status_violations =
        check_item_4_deployment_status(broken_status, RuntimeConfigValueName::File);
    for needle in [
        "samplectl status: status must take no positionals",
        "samplectl status: --runtime-config must be a visible required value option with no aliases",
        "samplectl status: --runtime-config must use value name FILE",
        "samplectl status: omitting --runtime-config must fail",
        "samplectl status: positional runtime file must be refused",
        "samplectl status: retired --runtime flag must be refused",
    ] {
        assert!(
            status_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {status_violations:?}"
        );
    }

    let valid_file_status = Command::new("samplectl")
        .subcommand(Command::new("plan"))
        .subcommand(Command::new("apply"))
        .subcommand(
            Command::new("status").arg(
                Arg::new("runtime_config")
                    .long("runtime-config")
                    .required(true)
                    .value_name("FILE"),
            ),
        );
    assert!(
        check_item_4_deployment_status(valid_file_status.clone(), RuntimeConfigValueName::File)
            .is_empty(),
        "FILE status should pass FILE check"
    );
    let file_as_absolute =
        check_item_4_deployment_status(valid_file_status, RuntimeConfigValueName::AbsoluteFile);
    assert!(
        file_as_absolute
            .iter()
            .any(|line| line.contains("--runtime-config must use value name ABSOLUTE_FILE")),
        "expected ABSOLUTE_FILE mismatch for FILE status, got {file_as_absolute:?}"
    );

    let valid_absolute_status = Command::new("samplectl")
        .subcommand(Command::new("plan"))
        .subcommand(Command::new("apply"))
        .subcommand(
            Command::new("status").arg(
                Arg::new("runtime_config")
                    .long("runtime-config")
                    .required(true)
                    .value_name("ABSOLUTE_FILE"),
            ),
        );
    assert!(
        check_item_4_deployment_status(
            valid_absolute_status.clone(),
            RuntimeConfigValueName::AbsoluteFile,
        )
        .is_empty(),
        "ABSOLUTE_FILE status should pass ABSOLUTE_FILE check"
    );
    let absolute_as_file =
        check_item_4_deployment_status(valid_absolute_status, RuntimeConfigValueName::File);
    assert!(
        absolute_as_file
            .iter()
            .any(|line| line.contains("--runtime-config must use value name FILE")),
        "expected FILE mismatch for ABSOLUTE_FILE status, got {absolute_as_file:?}"
    );

    let hidden_and_orphan_status = Command::new("samplectl").subcommand(
        Command::new("status").hide(true).arg(
            Arg::new("runtime_config")
                .long("runtime-config")
                .required(true)
                .value_name("FILE"),
        ),
    );
    let hidden_violations =
        check_item_4_deployment_status(hidden_and_orphan_status, RuntimeConfigValueName::File);
    for needle in [
        "samplectl status: status subcommand must be visible",
        "samplectl: expected plan and apply subcommands alongside status",
    ] {
        assert!(
            hidden_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {hidden_violations:?}"
        );
    }

    let missing_status = Command::new("samplectl")
        .subcommand(Command::new("plan"))
        .subcommand(Command::new("apply"));
    let missing_violations =
        check_item_4_deployment_status(missing_status, RuntimeConfigValueName::File);
    assert!(
        missing_violations
            .iter()
            .any(|line| line.contains("samplectl status: missing expected subcommand")),
        "expected missing status violation, got {missing_violations:?}"
    );

    let valid_plain_init = Command::new("samplectl").subcommand(
        Command::new("init").arg(Arg::new("directory").value_name("DIRECTORY").required(true)),
    );
    assert!(
        check_item_9_no_starter(valid_plain_init).is_empty(),
        "plain init without --starter should pass"
    );

    let broken_templates = Command::new("samplectl")
        .subcommand(
            Command::new("init")
                .arg(Arg::new("project").value_name("PROJECT").required(true))
                .arg(
                    Arg::new("template")
                        .long("template")
                        .alias("starter")
                        .value_name("ID"),
                ),
        )
        .subcommand(
            Command::new("internal")
                .hide(true)
                .arg(Arg::new("starter").long("starter").hide(true)),
        );
    let no_starter_violations = check_item_9_no_starter(broken_templates.clone());
    for needle in [
        "samplectl init: forbidden --starter argument",
        "samplectl init: retired --starter flag must be refused",
        "samplectl internal: forbidden --starter argument",
    ] {
        assert!(
            no_starter_violations
                .iter()
                .any(|line| line.contains(needle)),
            "expected `{needle}`, got {no_starter_violations:?}"
        );
    }
    let template_violations =
        check_item_9_shipped_template_init(broken_templates, "NAME", "standalone-exact-time");
    for needle in [
        "samplectl init: forbidden --starter argument",
        "samplectl init: --template must be a visible required value option with no aliases",
        "samplectl init: --template must use value name NAME",
        "samplectl init: omitting required --template must fail",
        "samplectl init: retired --starter flag must be refused",
        "samplectl internal: forbidden --starter argument",
    ] {
        assert!(
            template_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {template_violations:?}"
        );
    }
}

#[test]
fn item_4_no_deployment_status_check_allows_unrelated_status_and_catches_deployment_status() {
    let valid_with_unrelated_status = Command::new("sample")
        .subcommand(
            Command::new("dev").subcommand(
                Command::new("status").arg(
                    Arg::new("target")
                        .value_name("RUN_ID_OR_PROJECT")
                        .required(true),
                ),
            ),
        )
        .subcommand(Command::new("service").subcommand(Command::new("plan")));
    assert!(
        check_item_4_no_deployment_status(valid_with_unrelated_status).is_empty(),
        "unrelated nested status verb and nested plan should pass"
    );

    let cases: [(Command, &[&str]); 5] = [
        (
            Command::new("samplectl").subcommand(Command::new("status")),
            &[
                "samplectl status: forbidden top-level deployment status subcommand or alias",
                "samplectl: top-level status must be refused",
            ],
        ),
        (
            Command::new("samplectl")
                .subcommand(Command::new("deployment-status").hide(true))
                .subcommand(Command::new("inspect").alias("status")),
            &[
                "samplectl deployment-status: forbidden top-level deployment status subcommand or alias",
                "samplectl inspect: forbidden top-level deployment status subcommand or alias",
            ],
        ),
        (
            Command::new("samplectl")
                .subcommand(Command::new("plan"))
                .subcommand(Command::new("apply")),
            &["samplectl: top-level plan and apply require deployment status under CFG-CLI-4"],
        ),
        (
            Command::new("samplectl")
                .subcommand(
                    Command::new("ops").subcommand(
                        Command::new("status")
                            .arg(Arg::new("runtime_config").long("runtime-config")),
                    ),
                )
                .subcommand(
                    Command::new("runs").subcommand(
                        Command::new("check-run")
                            .alias("status")
                            .arg(Arg::new("runtime").long("runtime").hide(true)),
                    ),
                ),
            &[
                "samplectl ops status: nested status subcommand must not accept --runtime-config or --runtime",
                "samplectl ops status: unrelated status subcommand must refuse --runtime-config",
                "samplectl runs check-run: nested status subcommand must not accept --runtime-config or --runtime",
            ],
        ),
        (
            Command::new("launcher")
                .allow_external_subcommands(true)
                .subcommand(Command::new("status").hide(true))
                .subcommand(
                    Command::new("ops").subcommand(
                        Command::new("deployment-status")
                            .arg(Arg::new("runtime_config").long("runtime-config")),
                    ),
                ),
            &[
                "launcher status: forbidden top-level deployment status subcommand or alias",
                "launcher ops deployment-status: nested status subcommand must not accept --runtime-config or --runtime",
                "launcher ops deployment-status: unrelated status subcommand must refuse --runtime-config",
            ],
        ),
    ];

    for (command, expected) in cases {
        let violations = check_item_4_no_deployment_status(command);
        for needle in expected {
            assert!(
                violations.iter().any(|line| line.contains(needle)),
                "expected `{needle}`, got {violations:?}"
            );
        }
    }
}

#[test]
fn item_5_rstack_positional_check_catches_project_flag_and_broken_dev_shapes() {
    let broken_rstack = Command::new("rstack")
        .subcommand(
            Command::new("dev")
                .subcommand(
                    Command::new("check")
                        .arg(Arg::new("project").long("project"))
                        .arg(Arg::new("owner_report").long("owner-report"))
                        .arg(Arg::new("owner_report_format").long("owner-report-format")),
                )
                .subcommand(Command::new("start").arg(Arg::new("project").long("project")))
                .subcommand(Command::new("issuer"))
                .subcommand(Command::new("export-preview").arg(Arg::new("output").long("output")))
                .subcommand(Command::new("status")),
        )
        .subcommand(
            Command::new("identity").subcommand(
                Command::new("generate").subcommand(
                    Command::new("thunderid")
                        .arg(Arg::new("deployment").long("deployment"))
                        .arg(Arg::new("output").long("output"))
                        .arg(Arg::new("project").long("project")),
                ),
            ),
        );

    let tree_violations = check_item_5_positional_project(broken_rstack.clone());
    for needle in [
        "rstack dev check: forbidden --project argument",
        "rstack dev start: forbidden --project argument",
        "rstack identity generate thunderid: forbidden --project argument",
    ] {
        assert!(
            tree_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {tree_violations:?}"
        );
    }

    let command_violations = check_positional_commands(broken_rstack, RSTACK_ITEM_5_SPECS);
    for needle in [
        "rstack dev check: positionals must be [\"PROJECT\"]",
        "rstack dev check: retired --project flag must be refused",
        "rstack dev check: combining PROJECT and --owner-report must conflict",
        "rstack dev start: positionals must be [\"PROJECT\"]",
        "rstack dev issuer: positionals must be [\"PROJECT\"]",
        "rstack dev export-preview: positionals must be [\"PROJECT\"]",
        "rstack dev status: positionals must be [\"RUN_ID_OR_PROJECT\"]",
        "rstack identity generate thunderid: retired --project flag must be refused",
    ] {
        assert!(
            command_violations.iter().any(|line| line.contains(needle)),
            "expected `{needle}`, got {command_violations:?}"
        );
    }
}

/// Every published `*ctl` binary, the offline `flow` checker and `rstack`.
fn ctl_and_rstack_roots() -> [Command; 11] {
    [
        registry_adapterctl::command(),
        registry_bregctl::command(),
        registry_caseworkctl::command(),
        registry_coordinator::cli::command(),
        registry_flowctl::command(),
        registry_discoveryctl::command(),
        registry_documentsctl::command(),
        registry_evidencectl::command(),
        registry_messagingctl::command(),
        registry_rstack::command(),
        registry_schedulingctl::command(),
    ]
}

/// CFG-CLI-1 and CFG-CLI-3 together: no command of any product `*ctl` binary or
/// `rstack` accepts `--project` or `--starter`, including hidden commands,
/// hidden arguments, and aliases.
#[test]
fn no_ctl_or_rstack_command_accepts_a_project_or_starter_flag() {
    let roots = ctl_and_rstack_roots();
    let covered = roots
        .iter()
        .map(|root| root.get_name().to_owned())
        .collect::<BTreeSet<_>>();
    let published = registry_cli_docs::catalog()
        .binaries
        .into_iter()
        .map(|binary| binary.name)
        .filter(|name| name.ends_with("ctl") || matches!(name.as_str(), "flow" | "rstack"))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        covered, published,
        "cover every *ctl binary, flow and rstack in the catalog"
    );

    let violations = roots
        .into_iter()
        .flat_map(|root| {
            let mut violations = check_item_5_positional_project(root.clone());
            violations.extend(check_item_9_no_starter(root));
            violations
        })
        .collect::<Vec<_>>();
    assert!(
        violations.is_empty(),
        "project and starter grammar violations:\n{}",
        violations.join("\n")
    );
}

/// CFG-CLI-2 and CFG-CLI-4 over the real tree of every product `*ctl` binary
/// and `rstack`, so each named exception is matched against the binary it names.
#[test]
fn every_ctl_and_rstack_follows_the_preview_and_status_grammar() {
    let mut violations = Vec::new();
    for root in ctl_and_rstack_roots() {
        let name = root.get_name().to_owned();
        // CFG-CLI-2: `package` may preview with `--dry-run`, as may `rstack update`.
        let dry_run: &[&str] = match name.as_str() {
            "rstack" => &["rstack update"],
            "caseworkctl" => &["caseworkctl package"],
            "documentsctl" => &["documentsctl package"],
            "messagingctl" => &["messagingctl package"],
            "schedulingctl" => &["schedulingctl package"],
            _ => &[],
        };
        violations.extend(check_item_6_preview_and_commit(root.clone(), dry_run));
        violations.extend(item_4_violations(root));
    }
    assert!(
        violations.is_empty(),
        "preview and status grammar violations:\n{}",
        violations.join("\n")
    );
}

/// CFG-CLI-4 for one product `*ctl` binary or `rstack`, by root name.
fn item_4_violations(root: Command) -> Vec<String> {
    use RuntimeConfigValueName::{AbsoluteFile, File};

    match root.get_name() {
        "bregctl" | "messagingctl" => check_item_4_deployment_status(root, AbsoluteFile),
        "caseworkctl" | "documentsctl" | "schedulingctl" => {
            check_item_4_deployment_status(root, File)
        }
        "evidencectl" => {
            check_item_4_deployment_status_at(root, File, StatusQuery::StatusWithoutPlanApply)
        }
        "coordinatorctl" => {
            check_item_4_deployment_status_at(root, File, StatusQuery::DeploymentStatus)
        }
        _ => check_item_4_no_deployment_status(root),
    }
}

/// The CFG-CLI-4 Coordinator and Evidence exceptions change where deployment
/// status lives, not whether it is checked.
#[test]
fn item_4_holds_the_coordinator_and_evidence_exceptions_to_the_status_grammar() {
    let runtime_config = || {
        Arg::new("runtime_config")
            .long("runtime-config")
            .required(true)
            .value_name("FILE")
    };
    // Coordinator takes `--runtime-config` once, as the root's global option.
    let global_runtime_config = || {
        Arg::new("runtime_config")
            .long("runtime-config")
            .global(true)
            .value_name("FILE")
    };
    // `coordinatorctl status` reports workflow run progress, never deployment.
    let run_progress = || Command::new("status").arg(Arg::new("run").long("run").required(true));
    let coordinatorctl = |runtime_config: Option<Arg>, deployment_status: Command| {
        let root = Command::new("coordinatorctl")
            .subcommand(Command::new("plan"))
            .subcommand(Command::new("apply"))
            .subcommand(run_progress())
            .subcommand(deployment_status);
        match runtime_config {
            Some(runtime_config) => root.arg(runtime_config),
            None => root,
        }
    };
    let assert_caught = |violations: Vec<String>, needles: &[&str]| {
        for needle in needles {
            assert!(
                violations.iter().any(|line| line.contains(needle)),
                "expected `{needle}`, got {violations:?}"
            );
        }
    };

    assert!(
        item_4_violations(coordinatorctl(
            Some(global_runtime_config()),
            Command::new("deployment-status")
        ))
        .is_empty(),
        "deployment-status under a global --runtime-config FILE beside status --run should pass"
    );
    assert_caught(
        item_4_violations(coordinatorctl(
            None,
            Command::new("deployment-status").arg(Arg::new("target").value_name("TARGET")),
        )),
        &[
            "coordinatorctl deployment-status: deployment-status must take no positionals",
            "coordinatorctl deployment-status: missing expected --runtime-config option",
            "coordinatorctl deployment-status: --runtime-config FILE must be accepted before deployment-status",
            "coordinatorctl deployment-status: --runtime-config FILE must be accepted after deployment-status",
        ],
    );
    assert_caught(
        item_4_violations(coordinatorctl(
            None,
            Command::new("deployment-status").arg(runtime_config()),
        )),
        &[
            "coordinatorctl deployment-status: --runtime-config must be the root's global option",
            "coordinatorctl deployment-status: --runtime-config must be a visible optional value option with no aliases",
            "coordinatorctl deployment-status: --runtime-config FILE must be accepted before deployment-status",
        ],
    );
    assert_caught(
        item_4_violations(coordinatorctl(
            Some(global_runtime_config().alias("runtime")),
            Command::new("deployment-status"),
        )),
        &[
            "coordinatorctl deployment-status: --runtime-config must be a visible optional value option with no aliases",
            "coordinatorctl deployment-status: retired --runtime flag must be refused",
        ],
    );
    let missing = item_4_violations(
        Command::new("coordinatorctl")
            .subcommand(Command::new("plan"))
            .subcommand(Command::new("apply"))
            .subcommand(Command::new("status").arg(runtime_config())),
    );
    assert!(
        missing
            .iter()
            .any(|line| line
                .contains("coordinatorctl deployment-status: missing expected subcommand")),
        "expected missing deployment-status, got {missing:?}"
    );

    let evidencectl = |status: Command| Command::new("evidencectl").subcommand(status);
    assert!(
        item_4_violations(evidencectl(Command::new("status").arg(runtime_config()))).is_empty(),
        "Evidence status --runtime-config FILE without plan and apply should pass"
    );
    let hidden = item_4_violations(evidencectl(
        Command::new("status").hide(true).arg(runtime_config()),
    ));
    assert!(
        hidden
            .iter()
            .any(|line| line.contains("evidencectl status: status subcommand must be visible")),
        "expected hidden Evidence status, got {hidden:?}"
    );
}
