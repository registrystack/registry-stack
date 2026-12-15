// SPDX-License-Identifier: Apache-2.0
//! Check the Clap tree directly so hidden commands, arguments and aliases count.

use clap::{Arg, ArgAction, Command};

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
fn bregctl_rejects_retired_spellings_even_as_hidden_aliases() {
    fn check(cmd: &Command) {
        let path = cmd.get_bin_name().unwrap_or(cmd.get_name());
        // find_subcommand also matches hidden aliases.
        assert!(cmd.find_subcommand("dry-run").is_none(), "{path} dry-run");
        for name in long_names(cmd) {
            assert!(
                !matches!(
                    name,
                    "execute" | "preview" | "write" | "acknowledge-irreversible" | "starter"
                ),
                "{path} --{name}"
            );
            assert!(
                name != "dry-run" || cmd.get_name() == "package",
                "{path} --{name}"
            );
        }
        for sub in cmd.get_subcommands() {
            check(sub);
        }
    }
    check(&registry_bregctl::command());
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
