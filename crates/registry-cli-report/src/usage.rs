// SPDX-License-Identifier: Apache-2.0
//! The usage-error text shared by the operator CLIs.

use std::{collections::BTreeSet, ffi::OsString};

use clap::error::{ContextKind, ContextValue, ErrorKind};

/// Describe a command line clap refused by the error kind and the argument
/// name only, followed by the usage when clap gives one, which it renders from
/// the declared arguments. Clap gives none for a refused value.
/// Clap's own message is never repeated because it quotes the rejected token,
/// which may carry an operator value such as a change reference that is
/// otherwise recorded only as a keyed hash. A value one of our own parsers
/// refused is described by that parser's reason instead, as long as the reason
/// does not repeat any of it; a reason that does not name the argument follows
/// it. The text is plain, without terminal styling. `command` is the CLI's whole
/// command tree and `arguments` is the command line it refused.
pub fn usage_message(
    error: &clap::Error,
    command: &clap::Command,
    arguments: &[OsString],
) -> String {
    let argument = refused_argument(error, command, arguments);
    let named = |text: &str| match &argument {
        Some(argument) => format!("{text} {argument}"),
        None => text.to_owned(),
    };
    let mut message = match error.kind() {
        ErrorKind::ValueValidation => {
            let general = named("invalid value for");
            let flag = argument
                .as_deref()
                .and_then(|name| name.split_whitespace().next());
            match validator_reason(error) {
                Some(reason) if flag.is_none_or(|flag| reason.contains(flag)) => reason,
                Some(reason) => format!("{general}: {reason}"),
                None => general,
            }
        }
        ErrorKind::InvalidValue => {
            // The possible values are the declared ones, never the operator's.
            let general = named("invalid value for");
            match error.get(ContextKind::ValidValue) {
                Some(ContextValue::Strings(values)) if !values.is_empty() => {
                    format!("{general}\n  [possible values: {}]", values.join(", "))
                }
                _ => general,
            }
        }
        ErrorKind::UnknownArgument => named("unexpected argument"),
        ErrorKind::InvalidSubcommand => "unrecognized subcommand".to_owned(),
        ErrorKind::NoEquals => named("an equals sign is required for"),
        ErrorKind::TooManyValues | ErrorKind::TooFewValues | ErrorKind::WrongNumberOfValues => {
            named("wrong number of values for")
        }
        ErrorKind::ArgumentConflict => named("conflicting use of"),
        ErrorKind::MissingRequiredArgument => named("missing required argument"),
        ErrorKind::MissingSubcommand | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => {
            "missing subcommand".to_owned()
        }
        ErrorKind::InvalidUtf8 => "invalid UTF-8 in the command arguments".to_owned(),
        _ => "invalid command arguments".to_owned(),
    };
    // Clap renders the usage from the declared arguments, never their values.
    if let Some(ContextValue::StyledStr(usage)) = error.get(ContextKind::Usage) {
        message.push_str(&format!("\n\n{usage}"));
    }
    message.push_str("\n\nFor more information, try '--help'.");
    message
}

/// The reason a value parser gave, kept only while it repeats nothing of the
/// rejected value. For a number out of range, clap's reason opens with the
/// parsed number, which can differ from the text that was typed (`0070` is
/// `70`), so only the declared range is kept. Other parsers quote a refused
/// part in backticks, such as one character of a UUID.
fn validator_reason(error: &clap::Error) -> Option<String> {
    let reason = std::error::Error::source(error)?.to_string();
    let rejected = match error.get(ContextKind::InvalidValue) {
        Some(ContextValue::String(value)) => value.as_str(),
        _ => return None,
    };
    if let Some((number, range)) = reason.split_once(" is not in ") {
        if number.parse::<i128>().is_ok() {
            return Some(format!("must be in {range}"));
        }
    }
    let repeats = !rejected.is_empty() && reason.contains(rejected);
    let quotes_a_part = reason
        .split('`')
        .skip(1)
        .step_by(2)
        .any(|part| rejected.contains(part));
    (!reason.is_empty() && !repeats && !quotes_a_part).then_some(reason)
}

/// Options whose values the CLIs record only as a keyed hash.
const HASHED_VALUE_OPTIONS: [&str; 2] = ["--operator-reference", "--reason"];

/// The name of the argument clap refused, without any value. A declared
/// argument is named as clap renders its definition. An unknown argument is
/// the operator's own token, so it is named only when it has the shape of a
/// long option, only up to any `=`, and never when it sits where an option
/// expects its value, since `--operator-reference --change-42` refuses the
/// value itself as an unknown argument. Nor is it named on a command line
/// that passes an option recorded only as a keyed hash, since an unquoted
/// `--operator-reference change --private-42` refuses a continuation of that
/// value. The name of such an option itself is a fixed word, so it is named.
/// After `--` every token is a value, so none is named.
fn refused_argument(
    error: &clap::Error,
    command: &clap::Command,
    arguments: &[OsString],
) -> Option<String> {
    let names = match error.get(ContextKind::InvalidArg)? {
        ContextValue::String(name) => vec![name.as_str()],
        ContextValue::Strings(names) => names.iter().map(String::as_str).collect(),
        _ => return None,
    };
    let names = names
        .into_iter()
        .filter_map(|name| {
            if error.kind() == ErrorKind::UnknownArgument {
                let option = name.split('=').next()?;
                let flag = option.strip_prefix("--")?;
                let shaped = !flag.is_empty()
                    && flag.chars().all(|character| {
                        character.is_ascii_lowercase()
                            || character.is_ascii_digit()
                            || character == '-'
                    });
                (shaped
                    && !follows_a_value_option(option, command, arguments)
                    && (HASHED_VALUE_OPTIONS.contains(&option)
                        || !passes_a_hashed_value(arguments))
                    && !follows_the_terminator(option, arguments))
                .then(|| option.to_owned())
            } else {
                Some(name.to_owned())
            }
        })
        .collect::<Vec<_>>();
    (!names.is_empty()).then(|| names.join(", "))
}

/// Whether a token starting with `option` stands after `--`.
fn follows_the_terminator(option: &str, arguments: &[OsString]) -> bool {
    arguments
        .iter()
        .skip_while(|token| *token != "--")
        .skip(1)
        .filter_map(|token| token.to_str())
        .any(|token| token.split('=').next() == Some(option))
}

/// Whether the command line passes an option whose value is recorded only as a
/// keyed hash, in either the separate or the attached form.
fn passes_a_hashed_value(arguments: &[OsString]) -> bool {
    arguments
        .iter()
        .filter_map(|argument| argument.to_str())
        .any(|token| {
            HASHED_VALUE_OPTIONS
                .iter()
                .any(|option| token.split('=').next() == Some(option))
        })
}

/// Whether a token starting with `option` directly follows an option that
/// takes a value anywhere in the command tree, which makes it that value.
fn follows_a_value_option(option: &str, command: &clap::Command, arguments: &[OsString]) -> bool {
    fn value_options(command: &clap::Command, names: &mut BTreeSet<String>) {
        for argument in command.get_arguments() {
            if argument.get_action().takes_values() {
                if let Some(long) = argument.get_long() {
                    names.insert(format!("--{long}"));
                }
                if let Some(short) = argument.get_short() {
                    names.insert(format!("-{short}"));
                }
            }
        }
        for subcommand in command.get_subcommands() {
            value_options(subcommand, names);
        }
    }
    let mut names = BTreeSet::new();
    value_options(command, &mut names);
    arguments.windows(2).any(|pair| {
        pair[1]
            .to_str()
            .is_some_and(|token| token.split('=').next() == Some(option))
            && pair[0].to_str().is_some_and(|flag| names.contains(flag))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn command() -> clap::Command {
        clap::Command::new("ctl")
            .arg(
                clap::Arg::new("reference")
                    .long("operator-reference")
                    .value_parser(|value: &str| match value {
                        "" => Err::<String, _>("--operator-reference must not be empty".to_owned()),
                        _ => Err(format!("--operator-reference refused {value}")),
                    }),
            )
            .arg(
                clap::Arg::new("port")
                    .long("port")
                    .value_parser(clap::value_parser!(u16)),
            )
            .arg(
                clap::Arg::new("id")
                    .long("id")
                    .value_parser(|_: &str| Err::<String, _>("found `s` at 1".to_owned())),
            )
            .arg(
                clap::Arg::new("mode")
                    .long("mode")
                    .value_parser(["fast", "slow"]),
            )
    }

    /// The first paragraph of the message, before the usage and the help hint.
    fn refused(arguments: &[&str]) -> String {
        let arguments = std::iter::once("ctl")
            .chain(arguments.iter().copied())
            .map(OsString::from)
            .collect::<Vec<_>>();
        let error = command().try_get_matches_from(&arguments).unwrap_err();
        let message = usage_message(&error, &command(), &arguments);
        let (reason, rest) = message.split_once("\n\n").unwrap();
        assert!(
            rest.ends_with("For more information, try '--help'."),
            "{message}"
        );
        reason.to_owned()
    }

    #[test]
    fn a_reason_that_does_not_name_the_argument_is_prefixed_with_it() {
        assert_eq!(
            refused(&["--port", "x1"]),
            "invalid value for --port <port>: invalid digit found in string"
        );
        assert_eq!(
            refused(&["--port", "70000"]),
            "invalid value for --port <port>: must be in 0..=65535"
        );
    }

    #[test]
    fn a_number_out_of_range_names_the_range_and_not_the_number() {
        for typed in ["70000", "0070000", "+70000"] {
            let reason = refused(&["--port", typed]);
            assert_eq!(
                reason, "invalid value for --port <port>: must be in 0..=65535",
                "{typed}"
            );
        }
    }

    #[test]
    fn an_undeclared_hashed_option_is_named_without_its_value() {
        assert_eq!(
            refused(&["--reason=sentinel-7f3a9c"]),
            "unexpected argument --reason"
        );
        assert_eq!(
            refused(&["--reason=change", "--private-42"]),
            "unexpected argument --reason"
        );
        assert_eq!(
            refused(&["--private-42", "--reason=change"]),
            "unexpected argument"
        );
    }

    #[test]
    fn a_reason_that_quotes_a_part_of_the_value_is_dropped() {
        assert_eq!(
            refused(&["--id", "sentinel"]),
            "invalid value for --id <id>"
        );
    }

    #[test]
    fn a_refused_value_carries_no_usage_and_an_unknown_option_does() {
        for (arguments, usage) in [
            (["ctl", "--port", "x1"], false),
            (["ctl", "--unknown", "x1"], true),
        ] {
            let arguments = arguments.map(OsString::from);
            let error = command().try_get_matches_from(&arguments).unwrap_err();
            let message = usage_message(&error, &command(), &arguments);
            assert_eq!(message.contains("\n\nUsage: ctl"), usage, "{message}");
        }
    }

    #[test]
    fn a_validator_reason_is_the_message_unless_it_repeats_the_value() {
        assert_eq!(
            refused(&["--operator-reference", ""]),
            "--operator-reference must not be empty"
        );
        assert_eq!(
            refused(&["--operator-reference", "sentinel-7f3a9c"]),
            "invalid value for --operator-reference <reference>"
        );
    }

    #[test]
    fn a_closed_choice_names_the_declared_values_only() {
        assert_eq!(
            refused(&["--mode", "sentinel-7f3a9c"]),
            "invalid value for --mode <mode>\n  [possible values: fast, slow]"
        );
    }

    #[test]
    fn an_unknown_argument_is_named_only_when_it_cannot_be_a_value() {
        assert_eq!(
            refused(&["--unknown=sentinel-7f3a9c"]),
            "unexpected argument --unknown"
        );
        for arguments in [
            &["sentinel-7f3a9c"][..],
            &["--port", "--sentinel-7f3a9c"],
            &["--", "--sentinel-7f3a9c"],
            &["--", "--sentinel-7f3a9c=x"],
        ] {
            assert_eq!(refused(arguments), "unexpected argument", "{arguments:?}");
        }
    }
}
