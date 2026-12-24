//! Evidence runtime command-line contract.

use std::ffi::OsStr;
use std::path::PathBuf;

use clap::{ArgGroup, CommandFactory, Parser, Subcommand, ValueEnum};

/// The environment variable that used to name the runtime file. Evidence
/// refuses to start while it is set, so a deployment that still sets it learns
/// the file is now named on the command line instead of silently reading a
/// different one.
pub const REMOVED_RUNTIME_ENVIRONMENT_VARIABLE: &str = "REGISTRY_EVIDENCE_RUNTIME";

#[derive(Debug, Parser)]
#[command(
    name = "evidence",
    version = registry_platform_buildinfo::DISPLAY_VERSION,
    about = "Registry Evidence Version 1"
)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// The removed runtime-file input an invocation still uses, as the refusal to
/// report, or `None`.
///
/// `arguments` are the command-line arguments after the program name. They are
/// read before parsing, so an invocation written for the removed flag is
/// refused with its replacement named rather than with a missing-argument
/// error. `runtime_environment_set` is whether
/// [`REMOVED_RUNTIME_ENVIRONMENT_VARIABLE`] is set in the process environment.
pub fn removed_runtime_input<I, S>(
    arguments: I,
    runtime_environment_set: bool,
) -> Option<&'static str>
where
    I: IntoIterator<Item = S>,
    S: AsRef<OsStr>,
{
    let uses_removed_flag = arguments
        .into_iter()
        .map_while(|argument| {
            let argument = argument.as_ref().as_encoded_bytes().to_vec();
            (argument != b"--").then_some(argument)
        })
        .any(|argument| argument == b"--runtime" || argument.starts_with(b"--runtime="));
    if uses_removed_flag {
        return Some("--runtime is no longer accepted; pass --runtime-config FILE");
    }
    if runtime_environment_set {
        return Some(
            "REGISTRY_EVIDENCE_RUNTIME is no longer read; unset it and pass --runtime-config FILE",
        );
    }
    None
}

#[derive(Debug, Subcommand)]
pub enum AuthorityCommand {
    /// Validate package ceilings and durably commit one target authority snapshot.
    Activate {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// Target authority document to validate and activate.
        #[arg(long, value_name = "FILE")]
        document: PathBuf,
        /// Operator or change reference; only its hash is retained in activation audit.
        #[arg(long, value_name = "REFERENCE")]
        operator_reference: Option<String>,
    },
    /// Inspect revisions and digests from committed activation history, without identity values.
    History {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
    },
}

/// What a credential status command acts on: one entry, or every
/// unexpired entry of one subject for one requirement.
#[derive(Debug, clap::Args)]
#[group(id = "status-target", required = true, multiple = true)]
pub struct StatusTargetArgs {
    /// One entry, as `<list-id>/<index>`: the list identifier at the end of
    /// a credential's status list URI, and the credential's `idx`.
    #[arg(
        long,
        value_name = "LIST-ID/INDEX",
        allow_hyphen_values = true,
        conflicts_with_all = ["requirement", "selector"]
    )]
    pub entry: Option<String>,
    /// The handle of the requirement whose entries a subject target names.
    #[arg(long, value_name = "HANDLE", requires = "selector")]
    pub requirement: Option<String>,
    /// One selector field of the subject, as `name=value`; repeat it for
    /// every field of the lookup. Values are keyed at once and never
    /// written, logged or audited.
    #[arg(long, value_name = "NAME=VALUE", requires = "requirement")]
    pub selector: Vec<String>,
}

/// The inputs every credential status change takes.
#[derive(Debug, clap::Args)]
pub struct StatusChangeArgs {
    /// Runtime configuration file.
    #[arg(long = "runtime-config", value_name = "FILE")]
    pub runtime_config: PathBuf,
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    pub posture: Option<String>,
    #[command(flatten)]
    pub target: StatusTargetArgs,
    /// The operator's change or incident record identifier, such as
    /// OPS-1042. Required; only its keyed reference is stored and audited.
    #[arg(long, value_name = "REFERENCE")]
    pub operator_reference: Option<String>,
    /// The case this change belongs to, 1 to 256 bytes. Required; only its
    /// keyed reference is stored.
    #[arg(long, value_name = "REFERENCE")]
    pub case_reference: Option<String>,
    /// The closed reason category: a lower-case letter, then up to 63
    /// lower-case letters, digits or hyphens.
    #[arg(long, value_name = "CATEGORY")]
    pub reason: String,
}

/// The inputs of a person's decision on what one reconciliation run left.
#[derive(Debug, clap::Args)]
pub struct StatusRunArgs {
    /// Runtime configuration file.
    #[arg(long = "runtime-config", value_name = "FILE")]
    pub runtime_config: PathBuf,
    #[arg(
        long = "posture",
        value_name = "POSTURE",
        help = "Declared posture: development or production. Unset means production."
    )]
    pub posture: Option<String>,
    /// The run, by the extract digest its report printed, as
    /// `sha256:<64 lower-case hex>`.
    #[arg(long, value_name = "DIGEST")]
    pub run: String,
    /// The operator's change or incident record identifier, such as
    /// OPS-1042. Required; only its keyed reference is stored and audited.
    #[arg(long, value_name = "REFERENCE")]
    pub operator_reference: Option<String>,
    /// The case this decision belongs to, 1 to 256 bytes. Required; only
    /// its keyed reference is stored.
    #[arg(long, value_name = "REFERENCE")]
    pub case_reference: Option<String>,
    /// The closed reason category: a lower-case letter, then up to 63
    /// lower-case letters, digits or hyphens.
    #[arg(long, value_name = "CATEGORY")]
    pub reason: String,
}

#[derive(Debug, Subcommand)]
pub enum CredentialStatusCommand {
    /// Suspend status entries.
    Suspend(StatusChangeArgs),
    /// Revoke status entries. Revocation is final.
    Revoke(StatusChangeArgs),
    /// Move suspended status entries back to valid. This also approves a
    /// pending reinstatement.
    Reinstate(StatusChangeArgs),
    /// List suspended entries whose source now says valid, of one target's
    /// entries when one is named.
    Pending {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// One entry, as `<list-id>/<index>`.
        #[arg(
            long,
            value_name = "LIST-ID/INDEX",
            allow_hyphen_values = true,
            conflicts_with_all = ["requirement", "selector"]
        )]
        entry: Option<String>,
        /// The handle of the requirement whose entries a subject target names.
        #[arg(long, value_name = "HANDLE", requires = "selector")]
        requirement: Option<String>,
        /// One selector field of the subject, as `name=value`.
        #[arg(long, value_name = "NAME=VALUE", requires = "requirement")]
        selector: Vec<String>,
    },
    /// Reconcile one requirement's entries with a complete source extract.
    ///
    /// The extract is read and checked whole before anything changes. A
    /// record mapped to suspended or revoked suspends the subject's valid
    /// entries; an entry whose subject has no record is suspended; a record
    /// mapped to valid lifts nothing. A run never revokes and never
    /// reinstates. If the run would suspend more than the mapping's
    /// `maximumChangePercent` of live entries, or a valid entry as absent
    /// that is under a pseudonym key missing from the key ring, it changes
    /// nothing, reports how many it would suspend and exits 4. A person who accepts that
    /// count reruns with `--accept-guard <count>`, against a fresh extract
    /// if need be. The extract file is removed when the command ends,
    /// whatever the outcome. Exits 0 when applied, 1 when refused or
    /// failed, 2 on a usage error, 3 when a dependency is unavailable, 4 on
    /// a guard stop.
    Reconcile {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// The handle of the requirement whose source-change mapping the
        /// extract serves.
        #[arg(long, value_name = "HANDLE")]
        requirement: String,
        /// The extract file, JSON Lines. It is removed when the command
        /// ends.
        #[arg(long, value_name = "FILE")]
        extract: PathBuf,
        /// The most entries this one run may suspend past the guard, as a
        /// guard stop reported them. A run that would suspend more stops
        /// again. The count is not kept.
        #[arg(long = "accept-guard", value_name = "COUNT")]
        accept_guard: Option<String>,
    },
    /// Revoke the entries one reconciliation run suspended because their
    /// source says revoked, where they are still suspended by that run.
    ConfirmRevokedRun(StatusRunArgs),
    /// Reinstate the entries one reconciliation run suspended because their
    /// subject was absent, where they are still suspended by that run.
    ReinstateRun(StatusRunArgs),
}

impl CredentialStatusCommand {
    /// The declared posture flag of the command.
    #[must_use]
    pub fn posture(&self) -> &Option<String> {
        match self {
            Self::Suspend(args) | Self::Revoke(args) | Self::Reinstate(args) => &args.posture,
            Self::Pending { posture, .. } | Self::Reconcile { posture, .. } => posture,
            Self::ConfirmRevokedRun(args) | Self::ReinstateRun(args) => &args.posture,
        }
    }

    /// The extract a `reconcile` command names: removed when the command
    /// ends, whatever the outcome.
    #[must_use]
    pub fn extract(&self) -> Option<&PathBuf> {
        match self {
            Self::Reconcile { extract, .. } => Some(extract),
            _ => None,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// Atomically activate separately governed target authority for the next restart.
    Authority {
        #[command(subcommand)]
        command: AuthorityCommand,
    },
    /// Change or inspect credential status entries in the status ledger,
    /// as a named operator, with a value-free JSON report.
    CredentialStatus {
        #[command(subcommand)]
        command: CredentialStatusCommand,
    },
    /// Check a runtime file and the package it binds, offline, and report
    /// every problem found.
    ///
    /// The check reads no secret material and contacts no network service. It
    /// reads the runtime file, verifies the package `package.root` names,
    /// loads and compiles the bundle, reads each CA bundle a trust profile
    /// names, and checks every binding between the runtime file and the
    /// bundle. It does not prove freezing, secret material, extract freshness,
    /// or runtime dependencies: startup proves them, and so does this command
    /// on the target host with --require-runtime-dependencies.
    Check {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// Emit the selected command's report in this format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Exit 1 when a warning is reported.
        #[arg(long)]
        deny_warnings: bool,
        /// Fill `${NAME}` expressions in the runtime file from the process
        /// environment and check the values they produce. Without it, each
        /// expression is checked by syntax and position only.
        #[arg(long)]
        environment: bool,
        /// Also prove, on the target host, what startup proves: read-only
        /// deployment inputs, secret material, extract freshness, audit
        /// writability, signer readiness, source credentials, and access-token
        /// JWKS reachability.
        #[arg(long)]
        require_runtime_dependencies: bool,
        /// Internal Evidencectl seam for safe local checks after a posture conflict.
        #[arg(long, hide = true, requires = "require_runtime_dependencies")]
        offline_dependencies_only: bool,
        /// Also prove the configured audit sink resolves inside this absolute
        /// directory, which the deployment declares persistent.
        ///
        /// The declared root is a storage boundary, not a second audit setting.
        /// Evidence resolves its own configured destination exactly as startup
        /// resolves it and refuses when the result is not at or below the root,
        /// which is what stops a container from mounting durable storage at the
        /// conventional prefix while writing audit entries somewhere ephemeral.
        #[arg(
            long,
            value_name = "ABSOLUTE_DIRECTORY",
            requires = "require_runtime_dependencies"
        )]
        require_audit_under: Option<PathBuf>,
        /// Prove the audit destination without taking its single-writer lock,
        /// for a candidate staged beside the running instance that holds it.
        ///
        /// Modes, write access, and a complete final entry in the active file
        /// are still proved, and every other dependency is proved as without
        /// this flag. A second writer is not detected, so `serve` still
        /// refuses to start while one holds the lock.
        #[arg(long, requires = "require_runtime_dependencies")]
        without_audit_lock: bool,
    },
    /// Check one relying-procedure verification policy offline, and report
    /// every problem found with its line and column.
    ///
    /// `verify` and `verify-presentation` read the policy exactly this way but
    /// report only their closed `malformed` class; this command says where the
    /// policy is wrong. No diagnostic repeats a value written in the policy.
    #[command(group(ArgGroup::new("policy").required(true)))]
    CheckPolicy {
        /// A Version 1 policy, as `verify --policy` reads it.
        #[arg(long, value_name = "FILE", group = "policy")]
        verification_policy: Option<PathBuf>,
        /// A holder-bound policy, as `verify-presentation --policy` reads it.
        #[arg(long, value_name = "FILE", group = "policy")]
        holder_bound_policy: Option<PathBuf>,
        /// Emit the selected command's report in this format.
        #[arg(long, value_enum, default_value_t = OutputFormat::Human)]
        format: OutputFormat,
        /// Exit 1 when a warning is reported.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Evaluate one bundle-owned fixture without source or credential access.
    Evaluate {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// Bundle-relative fixture path referenced by exactly one requirement.
        #[arg(long)]
        fixture: PathBuf,
        /// Evaluate only the case with this exact identifier.
        #[arg(long)]
        case: Option<String>,
        /// Print the per-stage trace of what each case actually did.
        ///
        /// A failure names the contract that broke and nothing else, which says
        /// that a case failed but never why. The trace says how far each case
        /// got, what shape the response and facts had, and which declared
        /// concept the output gate was checking. It reports shapes, counts, and
        /// identifiers, never document values, and it never changes an outcome,
        /// an exit code, or a message.
        #[arg(long)]
        explain: bool,
        /// Render the `--explain` trace for a machine reader instead of a
        /// person. The JSON form is the whole of standard output, so the
        /// summary line's verdict and evaluated-case count move inside the
        /// document rather than trailing it.
        #[arg(long, value_enum, requires = "explain")]
        explain_format: Option<ExplainFormat>,
    },
    /// Internal Evidencectl seam for bundle-only semantic validation.
    #[command(hide = true)]
    BundleCheck {
        #[arg(long)]
        bundle: PathBuf,
        /// Validate the generated target runtime against the bundle without
        /// resolving target-host dependencies.
        #[arg(long = "runtime-config")]
        runtime_config: Option<PathBuf>,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// Validate compiled target grants offline, without activating them.
        #[arg(long)]
        authority_document: Option<PathBuf>,
        /// Return value-free bundle and requirement configuration revisions.
        #[arg(long)]
        json: bool,
    },
    /// Internal Evidencectl seam for bundle-only fixture evaluation.
    #[command(hide = true)]
    BundleEvaluate {
        #[arg(
            long,
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        #[arg(long)]
        bundle: PathBuf,
        /// Validated compiled target grants used only for offline fixtures.
        #[arg(long)]
        authority_document: Option<PathBuf>,
        #[arg(long)]
        fixture: PathBuf,
        #[arg(long)]
        case: Option<String>,
        /// Print the same value-free per-stage trace as deployment evaluation.
        #[arg(long)]
        explain: bool,
        /// Render the trace as the same single machine-readable document as
        /// deployment evaluation.
        #[arg(long, value_enum, requires = "explain")]
        explain_format: Option<ExplainFormat>,
    },
    /// Internal Evidencectl seam for recording final offline Adapter facts.
    #[command(hide = true)]
    BundleRecordFixtureFacts {
        #[arg(
            long,
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        #[arg(long)]
        bundle: PathBuf,
        /// Validated compiled target grants used only for offline fixtures.
        #[arg(long)]
        authority_document: Option<PathBuf>,
        #[arg(long)]
        fixture: PathBuf,
    },
    /// Internal Evidencectl seam for deterministic provider-publication compilation.
    #[command(hide = true)]
    RenderDiscoveryDescription {
        #[arg(long)]
        config: PathBuf,
    },
    /// Start the native Registry Evidence HTTP service.
    Serve {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
    },
    /// Re-verify one stored signed response offline against a pinned key set.
    ///
    /// Exactly one stored response is named, and its format is named with it.
    /// The command never infers a format from the file's contents, so a
    /// credential can never be re-verified under the other format's rules.
    #[command(group(ArgGroup::new("stored").required(true)))]
    Verify {
        /// Stored flattened JWS JSON response file.
        #[arg(long, group = "stored")]
        jws: Option<PathBuf>,
        /// Stored compact SD-JWT VC response file.
        #[arg(long = "sd-jwt-vc", group = "stored")]
        sd_jwt_vc: Option<PathBuf>,
        /// Pinned trusted JWKS document. This file is the complete trust set.
        #[arg(long)]
        jwks: PathBuf,
        /// Relying-procedure verification policy document.
        #[arg(long)]
        policy: PathBuf,
        /// Stored status list token for the list the credential names, as the
        /// relying party fetched it. Never fetched here; without it a
        /// credential that carries status has an unavailable status. Read only
        /// under a version 2 policy.
        #[arg(long = "status-list", value_name = "FILE")]
        status_list: Option<PathBuf>,
        /// Verification instant as strict RFC 3339 UTC; system time by default.
        #[arg(long)]
        at: Option<String>,
    },
    /// Re-verify one stored holder-bound presentation offline against a pinned
    /// key set.
    ///
    /// The named file is one compact SD-JWT VC serialization carrying the
    /// holder's key-binding JWT after its last tilde, so the proof is never a
    /// separate input. Naming the input states its shape: a stored credential
    /// that ends in a trailing tilde offers no proof of possession and is
    /// refused here rather than verified without one.
    ///
    /// Success proves the presenter held the confirmation key's private key
    /// when the key-binding JWT was signed. It does not prove that the
    /// presentation is fresh, single-use, or unreplayed: the expected challenge
    /// is compared, never consumed, and this command retains no state between
    /// runs, so the same file verifies again under the same policy. Retiring a
    /// challenge belongs to the relying party's own challenge lifecycle.
    VerifyPresentation {
        /// Stored compact SD-JWT VC presentation file.
        #[arg(long = "sd-jwt-vc-presentation")]
        sd_jwt_vc_presentation: PathBuf,
        /// Pinned trusted JWKS document. This file is the complete trust set.
        #[arg(long)]
        jwks: PathBuf,
        /// Holder-bound relying-procedure verification policy document.
        #[arg(long)]
        policy: PathBuf,
        /// Stored status list token for the list the credential names, as the
        /// relying party fetched it. Never fetched here; without it a
        /// credential that carries status has an unavailable status. Read only
        /// under a version 2 policy.
        #[arg(long = "status-list", value_name = "FILE")]
        status_list: Option<PathBuf>,
        /// Verification instant as strict RFC 3339 UTC; system time by default.
        #[arg(long)]
        at: Option<String>,
    },
    /// Internal local-adopter seam for bearer-free relying-procedure closure.
    #[command(hide = true)]
    PrepareLocalRelyingProcedure {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
        /// Owner-only JSON draft containing the request shape and audience.
        #[arg(long)]
        input: PathBuf,
    },
    /// Internal stopped-service audit inspection seam.
    #[command(hide = true)]
    LocalAuditLastOperation {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
    },
    /// Internal Evidencectl seam for read-only package and target-authority status.
    #[command(hide = true)]
    RuntimeStatus {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime_config: PathBuf,
        #[arg(
            long = "posture",
            value_name = "POSTURE",
            help = "Declared posture: development or production. Unset means production."
        )]
        posture: Option<String>,
    },
}

/// Who a check report is rendered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum OutputFormat {
    /// Position-first diagnostic lines and a summary for a person.
    #[default]
    Human,
    /// One JSON document for a machine reader.
    Json,
}

/// Who the `--explain` trace is rendered for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, ValueEnum)]
pub enum ExplainFormat {
    /// Aligned per-stage blocks for a person.
    #[default]
    Text,
    /// One JSON document for a machine reader.
    Json,
}

/// Return the complete command tree without running Evidence.
pub fn command() -> clap::Command {
    let mut command = Cli::command();
    command.build();
    command
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requiring_an_audit_root_also_requires_the_runtime_dependency_proof() {
        let parsed = Cli::try_parse_from([
            "evidence",
            "check",
            "--runtime-config",
            "/etc/registry-evidence/runtime.yaml",
            "--require-runtime-dependencies",
            "--require-audit-under",
            "/var/lib/registry-evidence",
        ])
        .expect("the audit root pairs with the dependency proof");
        let Command::Check {
            runtime_config: _,
            format: _,
            deny_warnings: _,
            environment: _,
            require_runtime_dependencies,
            require_audit_under,
            without_audit_lock,
            ..
        } = parsed.command
        else {
            panic!("check parsed as another command");
        };
        assert!(require_runtime_dependencies);
        assert!(!without_audit_lock);
        assert_eq!(
            Some(PathBuf::from("/var/lib/registry-evidence")),
            require_audit_under
        );

        // Containment is a claim about the sink the dependency proof opens, so
        // it cannot be requested on its own.
        assert!(Cli::try_parse_from([
            "evidence",
            "check",
            "--runtime-config",
            "/etc/registry-evidence/runtime.yaml",
            "--require-audit-under",
            "/var/lib/registry-evidence",
        ])
        .is_err());
    }

    #[test]
    fn public_reference_excludes_internal_evidencectl_seams() {
        let command = command();
        for hidden in [
            "bundle-check",
            "bundle-evaluate",
            "render-discovery-description",
            "prepare-local-relying-procedure",
            "local-audit-last-operation",
            "runtime-status",
        ] {
            assert!(
                command
                    .find_subcommand(hidden)
                    .is_some_and(clap::Command::is_hide_set),
                "{hidden} must remain hidden"
            );
        }
    }

    const RUNTIME_COMMANDS: [&str; 6] = [
        "check",
        "evaluate",
        "serve",
        "prepare-local-relying-procedure",
        "local-audit-last-operation",
        "runtime-status",
    ];

    #[test]
    fn every_runtime_command_names_its_runtime_configuration_explicitly() {
        let command = command();
        for subcommand in RUNTIME_COMMANDS {
            let found = command
                .find_subcommand(subcommand)
                .expect("subcommand exists");
            let runtime = found
                .get_arguments()
                .find(|argument| argument.get_id() == "runtime_config")
                .expect("runtime configuration argument exists");
            assert_eq!(runtime.get_long(), Some("runtime-config"), "{subcommand}");
            assert_eq!(runtime.get_env(), None, "{subcommand}");
            assert!(runtime.get_default_values().is_empty(), "{subcommand}");
            assert!(runtime.is_required_set(), "{subcommand}");
        }
        assert!(Cli::try_parse_from(["evidence", "serve"]).is_err());
    }

    #[test]
    fn offline_fixture_commands_accept_a_posture() {
        let cli = command();
        for name in ["bundle-evaluate", "bundle-record-fixture-facts"] {
            let subcommand = cli.find_subcommand(name).unwrap();
            assert!(
                subcommand
                    .get_arguments()
                    .any(|arg| arg.get_id() == "posture"),
                "{name}"
            );
        }
    }

    #[test]
    fn every_runtime_command_accepts_a_posture() {
        fn verify(command: &clap::Command) {
            if command
                .get_arguments()
                .any(|arg| arg.get_id() == "runtime_config")
            {
                assert!(
                    command.get_arguments().any(|arg| arg.get_id() == "posture"),
                    "{}",
                    command.get_name()
                );
            }
            for subcommand in command.get_subcommands() {
                verify(subcommand);
            }
        }
        verify(&command());
    }

    #[test]
    fn the_removed_runtime_flag_is_refused_with_its_replacement_named() {
        const REFUSAL: Option<&str> =
            Some("--runtime is no longer accepted; pass --runtime-config FILE");
        for arguments in [
            &["--runtime", "/etc/registry-evidence/runtime.yaml", "serve"][..],
            &["serve", "--runtime", "/etc/registry-evidence/runtime.yaml"],
            &["check", "--runtime=/etc/registry-evidence/runtime.yaml"],
        ] {
            assert_eq!(
                removed_runtime_input(arguments, false),
                REFUSAL,
                "{arguments:?}"
            );
        }
        assert_eq!(
            removed_runtime_input(
                [
                    "serve",
                    "--runtime-config",
                    "/etc/registry-evidence/runtime.yaml"
                ],
                false
            ),
            None
        );
        // After the terminator an argument is a value, never a flag.
        assert_eq!(removed_runtime_input(["--", "--runtime"], false), None);
        assert!(
            Cli::try_parse_from(["evidence", "--runtime", "/etc/runtime.yaml", "serve"]).is_err(),
            "the removed flag is not an alias"
        );
    }

    #[test]
    fn the_removed_runtime_environment_variable_is_refused_with_its_replacement_named() {
        let arguments = [
            "serve",
            "--runtime-config",
            "/etc/registry-evidence/runtime.yaml",
        ];
        assert_eq!(removed_runtime_input(arguments, false), None);
        assert_eq!(
            removed_runtime_input(arguments, true),
            Some(
                "REGISTRY_EVIDENCE_RUNTIME is no longer read; unset it and pass --runtime-config FILE"
            )
        );
    }
}
