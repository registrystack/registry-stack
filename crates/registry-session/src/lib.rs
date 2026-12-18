// SPDX-License-Identifier: Apache-2.0

//! A small session service beside a gateway.
//!
//! A person signs in once through the service. It keeps their tokens on the
//! server and gives the browser one opaque cookie. The gateway asks the service,
//! on every call to a signed-in route, which bearer token to attach: the service
//! checks, it never proxies.

pub mod call_ends;
pub mod check;
pub mod clock;
pub mod config;
mod cookies;
pub mod gateway;
pub mod grants;
pub mod issuer;
pub mod journal;
pub mod offline;
pub mod pages;
pub mod pass;
mod public;
mod public_calls;
pub mod revoker;
pub mod route_value;
pub mod runtime;
#[cfg(feature = "schema")]
pub mod schema;
mod service_tokens;
mod signin;
pub mod store;
mod store_payload;
mod store_postgres;
mod store_seal;
pub mod wire;

use std::{net::SocketAddr, path::PathBuf};

use clap::{value_parser, Arg, ArgAction, ArgGroup, Command};
use registry_platform_posture::POSTURE_FLAG;

use crate::offline::OutputFormat;

/// The complete clap command tree, built so help and the CLI reference can
/// render it.
#[must_use]
pub fn command() -> Command {
    Command::new("registry-session")
        .version(registry_platform_buildinfo::DISPLAY_VERSION)
        .about("Serve the session service beside a gateway, or check its runtime file")
        .arg(
            Arg::new("runtime-config")
                .long("runtime-config")
                .value_name("FILE")
                .help("Runtime configuration file")
                .value_parser(value_parser!(PathBuf)),
        )
        .arg(
            Arg::new(POSTURE_FLAG)
                .long(POSTURE_FLAG)
                .global(true)
                .value_name("POSTURE")
                .help("Declared posture: development or production. Unset means production."),
        )
        .subcommand(
            Command::new("check")
                .about("Check the runtime file offline, reading no secret and opening no socket")
                .long_about(
                    "Check the runtime file offline, reading no secret and opening no socket.\n\n\
                     The check reads the runtime file as the service does, with no secret \
                     material, network call, audit file, or listener. It does not prove that a \
                     secret the file names resolves or that the audit directory can be opened: \
                     the service proves both when it starts.",
                )
                .arg(
                    Arg::new("format")
                        .long("format")
                        .help("Emit the report in this format")
                        .value_parser(value_parser!(OutputFormat))
                        .default_value("human"),
                )
                .arg(
                    Arg::new("deny-warnings")
                        .long("deny-warnings")
                        .help("Exit 1 when a warning is reported")
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("environment")
                        .long("environment")
                        .help(
                            "Fill `${NAME}` expressions in the runtime file from the process \
                             environment and check the values they produce. Without it, each \
                             expression is checked by syntax and position only",
                        )
                        .action(ArgAction::SetTrue),
                )
                .arg(
                    Arg::new("identity-receipt")
                        .long("identity-receipt")
                        .value_name("FILE")
                        .help(
                            "Also check the runtime file against the identity generator's \
                             receipt: the person audience and each kind of sign-in's audiences \
                             must match, and a module on the person audience must carry a member \
                             product's name as its id. `${NAME}` expressions are not resolved \
                             unless --environment is given",
                        )
                        .value_parser(value_parser!(PathBuf)),
                ),
        )
        .subcommand(
            Command::new("gateway")
                .about("Generate gateway configuration from the runtime file")
                .subcommand_required(true)
                .subcommand(
                    Command::new("envoy")
                        .about("Generate or verify the Envoy configuration")
                        .group(
                            ArgGroup::new("mode")
                                .args(["out", "check", "verify-assembled", "standalone-out"])
                                .required(true)
                                                .multiple(false),
                        )
                        .arg(
                            Arg::new("out")
                                .long("out")
                                .value_name("DIR")
                                .help("Write the fragments into this directory")
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("check")
                                .long("check")
                                .value_name("DIR")
                                .help("Compare the fragments with the ones in this directory")
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("verify-assembled")
                                .long("verify-assembled")
                                .value_name("FILE")
                                .help(
                                    "Verify an assembled Envoy configuration file against the fragments the \
                                     runtime file generates",
                                )
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("functions-door-port")
                                .long("functions-door-port")
                                .hide(true)
                                .requires("verify-assembled")
                                .conflicts_with("route-inventory-out")
                                .value_parser(value_parser!(u16)),
                        )
                        .arg(
                            Arg::new("review-door-port")
                                .long("review-door-port")
                                .hide(true)
                                .requires("verify-assembled")
                                .conflicts_with("route-inventory-out")
                                .value_parser(value_parser!(u16)),
                        )
                        .arg(
                            Arg::new("route-inventory-out")
                                .long("route-inventory-out")
                                .value_name("FILE")
                                .help("Write browser paths for the selected Base Registry Engine route from a verified loopback HTTPS assembly")
                                .requires_all(["verify-assembled", "checked-route"])
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("checked-route")
                                .long("checked-route")
                                .value_name("ID")
                                .help("Select the Base Registry Engine module for the browser route inventory")
                                .requires("route-inventory-out"),
                        )
                        .arg(
                            Arg::new("standalone-out")
                                .long("standalone-out")
                                .value_name("FILE")
                                .help("Write one complete Envoy JSON configuration using loopback listeners and upstreams")
                                .requires("listen")
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("listen")
                                .long("listen")
                                .value_name("ADDRESS")
                                .help("Numeric loopback socket address for Envoy")
                                .requires("standalone-out")
                                .conflicts_with_all(["out", "check", "verify-assembled"])
                                .value_parser(value_parser!(SocketAddr)),
                        )
                        .arg(
                            Arg::new("upstream")
                                .long("upstream")
                                .value_name("CLUSTER=ADDRESS")
                                .help("Numeric loopback socket for one configured module or page cluster. Repeat for each cluster")
                                .requires("standalone-out")
                                .conflicts_with_all(["out", "check", "verify-assembled"])
                                .action(ArgAction::Append),
                        )
                        .arg(
                            Arg::new("tls-certificate")
                                .long("tls-certificate")
                                .value_name("FILE")
                                .help("Absolute filename of the certificate chain for dedicated loopback HTTPS")
                                .requires_all(["standalone-out", "tls-key"])
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("tls-key")
                                .long("tls-key")
                                .value_name("FILE")
                                .help("Absolute filename of the Envoy TLS private key")
                                .requires("tls-certificate")
                                .value_parser(value_parser!(PathBuf)),
                        ),
                ),
        )
        .subcommand(
            Command::new("call-context")
                .about("Create or inspect call-context signing material")
                .subcommand_required(true)
                .subcommand(Command::new("public-jwks").about(
                    "Write the public JWKS for callContext.signingKeyRef to standard output",
                ))
                .subcommand(
                    Command::new("generate-key")
                        .about("Write a new private call-context signing JWK to a file")
                        .long_about(
                            "Write a new private call-context signing JWK to a file.\n\n\
                             The file is created owner-only (0600) and an existing path is \
                             refused, so a key is never replaced. The key's kid is its RFC 7638 \
                             thumbprint. Standard output names the algorithm, kid and path, never \
                             the private key. Point callContext.signingKeyRef at the file. No \
                             runtime file is needed.",
                        )
                        .arg(
                            Arg::new("output")
                                .long("output")
                                .value_name("FILE")
                                .help("New file for the private JWK, created 0600")
                                .required(true)
                                .value_parser(value_parser!(PathBuf)),
                        )
                        .arg(
                            Arg::new("algorithm")
                                .long("algorithm")
                                .value_name("ALGORITHM")
                                .help("es256 (the default), or ml-dsa-65 to opt into ML-DSA")
                                .default_value(runtime::CallContextKeyAlgorithm::NAMES[0])
                                .value_parser(runtime::CallContextKeyAlgorithm::NAMES),
                        ),
                ),
        )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parses(arguments: &[&str]) -> bool {
        let mut all = vec!["registry-session"];
        all.extend_from_slice(arguments);
        command().try_get_matches_from(all).is_ok()
    }

    #[test]
    fn the_command_is_well_formed() {
        command().debug_assert();
    }

    #[test]
    fn a_gateway_mode_is_exactly_one_of_the_four_outputs_or_checks() {
        let envoy = ["--runtime-config", "/r.yaml", "gateway", "envoy"];
        let with = |extra: &[&str]| parses(&[&envoy[..], extra].concat());
        assert!(with(&["--out", "/d"]));
        assert!(with(&["--check", "/d"]));
        assert!(with(&["--verify-assembled", "/e.yaml"]));
        assert!(with(&[
            "--standalone-out",
            "/e.json",
            "--listen",
            "127.0.0.1:8080"
        ]));
        assert!(!with(&["--standalone-out", "/e.json"]));
        assert!(!with(&["--out", "/d", "--listen", "127.0.0.1:8080"]));
        assert!(!with(&[
            "--check",
            "/d",
            "--upstream",
            "api=127.0.0.1:8100"
        ]));
        assert!(!with(&[]));
        assert!(!with(&["--out", "/d", "--check", "/d"]));
        assert!(!with(&["--out", "/d", "--verify-assembled", "/e.yaml"]));
        assert!(!with(&["--check", "/d", "--verify-assembled", "/e.yaml"]));
        assert!(!with(&[
            "--out",
            "/d",
            "--check",
            "/d",
            "--verify-assembled",
            "/e.yaml"
        ]));
    }

    #[test]
    fn call_context_public_jwks_subcommand_parses_with_posture_and_requires_leaf() {
        assert!(parses(&[
            "--runtime-config",
            "/r.yaml",
            "call-context",
            "public-jwks"
        ]));
        assert!(parses(&[
            "--runtime-config",
            "/r.yaml",
            "--posture",
            "development",
            "call-context",
            "public-jwks"
        ]));
        assert!(parses(&[
            "--runtime-config",
            "/r.yaml",
            "call-context",
            "public-jwks",
            "--posture",
            "development"
        ]));
        assert!(!parses(&["--runtime-config", "/r.yaml", "call-context"]));
        assert!(parses(&["call-context", "generate-key", "--output", "/k"]));
        assert!(parses(&[
            "call-context",
            "generate-key",
            "--output",
            "/k",
            "--algorithm",
            "ml-dsa-65"
        ]));
        assert!(!parses(&["call-context", "generate-key"]));
        assert!(!parses(&[
            "call-context",
            "generate-key",
            "--output",
            "/k",
            "--algorithm",
            "ml-dsa-87"
        ]));
        assert!(!parses(&[
            "--runtime-config",
            "/r.yaml",
            "call-context",
            "public-jwks",
            "--unexpected"
        ]));
    }
}
