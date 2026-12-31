//! The `registry-document-generation` CLI: init, check, validate, package, keygen,
//! compile, serve, healthcheck. Exit codes come from the problem model.

use std::collections::BTreeMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use base64::Engine as _;
use clap::{Parser, Subcommand};

/// The release version plus the Typst pin, computed once. Leaked on
/// purpose: a CLI version string lives for the process lifetime.
static CLI_VERSION: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

fn version_string() -> &'static str {
    CLI_VERSION.get_or_init(|| Box::leak(crate::display_version().into_boxed_str()))
}

use crate::bundle::Bundle;
use crate::problem::DocumentGenerationProblem;
use crate::render::RenderRequest;
use crate::validate_data;

/// Governed, byte-stable PDF documents from registry data.
#[derive(Debug, Parser)]
#[command(name = "registry-document-generation", version = version_string(), about)]
pub struct Cli {
    #[command(subcommand)]
    pub command: Command,
}

/// Return the public command tree for documentation and completion.
pub fn command() -> clap::Command {
    <Cli as clap::CommandFactory>::command()
}

#[derive(Debug, Subcommand)]
pub enum Command {
    #[command(name = registry_rstack_dev::COMMAND, hide = true)]
    RstackDev(registry_rstack_dev::Args),
    /// Scaffold a working starter bundle.
    Init {
        /// Target directory (created if absent).
        dir: PathBuf,
        /// Label locales for the starter document. Comma-separated or
        /// repeated: `--labels en,fr` and `--labels en --labels fr` match.
        #[arg(long = "labels", value_delimiter = ',')]
        labels: Vec<String>,
    },
    /// Check a bundle or package and a runtime file offline, reporting every
    /// finding.
    ///
    /// Exits 0 when nothing is refused, 1 when something is refused or, under
    /// --deny-warnings, a warning is reported, 2 when the command line is
    /// invalid, and 3 when an input cannot be read.
    Check {
        /// Authored bundle or package directory (default: the current
        /// directory, unless only --runtime-config is given).
        #[arg(long)]
        bundle: Option<PathBuf>,
        /// Retired. Use `registry-document-generation package` after check succeeds.
        #[arg(long, hide = true)]
        seal: bool,
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "FILE")]
        runtime: Option<PathBuf>,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Check under the production posture.
        #[arg(long)]
        production: bool,
        /// Fill `${NAME}` expressions in the runtime file from the process
        /// environment and check the values they produce, reading each seal's
        /// certificate chain file too (never its key). Without it, each
        /// expression is checked by syntax and position only, and no chain
        /// file is read.
        #[arg(long, requires = "runtime")]
        environment: bool,
        /// Prove that the runtime file's audit file resolves under this
        /// absolute directory, the one the deployment mounts as persistent
        /// storage. A stdout audit destination is refused. Requires
        /// --runtime-config.
        #[arg(
            long,
            value_name = "ABSOLUTE_DIRECTORY",
            requires = "runtime",
            value_parser = parse_absolute_directory
        )]
        require_audit_under: Option<PathBuf>,
        /// Emit the selected command's report in this format.
        #[arg(long, value_enum, default_value_t = crate::check::OutputFormat::Human)]
        format: crate::check::OutputFormat,
        /// Exit 1 when a warning is reported.
        /// Development posture listings do not count.
        #[arg(long)]
        deny_warnings: bool,
    },
    /// Dry-run request data against a document's schema, without rendering.
    Validate {
        /// Authored bundle or package directory.
        #[arg(long)]
        bundle: PathBuf,
        /// Document type id, as declared in the manifest.
        #[arg(long = "type")]
        document: String,
        /// JSON file holding the bare `data` object.
        #[arg(long)]
        data: PathBuf,
        /// Primary locale, recorded in the envelope; must be one the
        /// document declares. The template receives every label table
        /// either way.
        #[arg(long)]
        locale: Option<String>,
        /// Emit the selected command's finite report in this format.
        #[arg(long, value_enum, default_value_t = crate::check::OutputFormat::Human)]
        format: crate::check::OutputFormat,
    },
    /// Build a new deployment package with the shared checksum envelope.
    Package {
        /// Authored bundle directory.
        #[arg(long)]
        bundle: PathBuf,
        /// New package directory; it must not exist yet.
        #[arg(long)]
        output: PathBuf,
        /// One printable line recorded in REVISION and covered by the digest.
        #[arg(long, value_name = "TEXT")]
        revision: Option<String>,
    },
    /// Generate a seal key and the certificate request for its seal
    /// certificate.
    ///
    /// Writes the private JWK owner-only to --key, the file a `local-jwk`
    /// signer's `privateKeyRef` names, and a PKCS #10 request to --csr for
    /// the certificate authority. With --from-pem, converts an existing
    /// unencrypted PKCS #8 key instead of generating one. With
    /// --transit-unix-socket-path, the key is a Transit key a `transit`
    /// signer names: it signs the request through the signing proxy, and only
    /// --csr is written. No output file may exist, and no key material is
    /// printed.
    Keygen {
        /// New private JWK file, created with mode 0600.
        #[arg(
            long,
            value_name = "FILE",
            required_unless_present = "transit_unix_socket_path"
        )]
        key: Option<PathBuf>,
        /// New PEM certificate request file.
        #[arg(long, value_name = "FILE")]
        csr: PathBuf,
        /// The seal's name, the request's commonName.
        #[arg(long, value_name = "TEXT")]
        common_name: String,
        /// The institution, the request's organizationName.
        #[arg(long, value_name = "TEXT")]
        organization: Option<String>,
        /// The ISO 3166 two-letter country code, the request's countryName.
        #[arg(long, value_name = "CODE")]
        country: Option<String>,
        /// Seal algorithm. Default: es256 for a generated key; for --from-pem,
        /// the one the key's curve fixes, or rs256 for an RSA key.
        #[arg(long, value_enum)]
        algorithm: Option<SealKeyAlgorithm>,
        /// Unencrypted PKCS #8 PEM private key to convert. Encrypted PKCS #8,
        /// SEC 1, PKCS #1 and PKCS #12 files are refused with the `openssl`
        /// command that converts them.
        #[arg(long, value_name = "FILE")]
        from_pem: Option<PathBuf>,
        /// The Transit signing proxy's Unix socket, as `signer.unixSocketPath`
        /// names it: the seal key is a Transit key, which signs the request,
        /// and no key file is written. A production seal's key is one.
        #[arg(
            long,
            value_name = "PATH",
            conflicts_with_all = ["key", "algorithm", "from_pem"],
            requires_all = ["transit_mount", "transit_key_name", "transit_key_version"]
        )]
        transit_unix_socket_path: Option<PathBuf>,
        /// The Transit mount, as `signer.mount` names it.
        #[arg(
            long,
            value_name = "ID",
            requires = "transit_unix_socket_path",
            value_parser = parse_transit_id
        )]
        transit_mount: Option<String>,
        /// The Transit key, an ecdsa-p256 key, as `signer.keyName` names it.
        #[arg(
            long,
            value_name = "ID",
            requires = "transit_unix_socket_path",
            value_parser = parse_transit_id
        )]
        transit_key_name: Option<String>,
        /// The Transit key version the certificate is for, as
        /// `signer.keyVersion` pins it.
        #[arg(
            long,
            value_name = "VERSION",
            requires = "transit_unix_socket_path",
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        transit_key_version: Option<u32>,
    },
    /// Retired spelling. Use `registry-document-generation package`.
    #[command(hide = true)]
    Seal {
        /// Authored bundle directory.
        #[arg(long, default_value = ".", hide = true)]
        bundle: PathBuf,
    },
    /// Create a locally test-signed PDF and its public test CA certificate.
    TestSeal {
        /// Declared posture: development or production. Unset means production,
        /// which refuses test signing.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
        /// Authored bundle or verified package containing a document with a declared seal.
        #[arg(long)]
        bundle: PathBuf,
        /// Document type id, as declared in the manifest.
        #[arg(long = "type")]
        document: String,
        /// JSON file holding the example record's data object.
        #[arg(long)]
        data: PathBuf,
        /// New directory for document.pdf and test-root.pem. An existing path is refused.
        #[arg(long, value_name = "DIRECTORY")]
        output: PathBuf,
        /// Primary locale of the example document.
        #[arg(long)]
        locale: Option<String>,
        /// Document issuance time (RFC 3339). Defaults to the current time for this specimen.
        #[arg(long)]
        issued_at: Option<String>,
        /// Asset `name=path`, where the file holds base64 text.
        #[arg(long = "asset", value_parser = parse_asset_arg)]
        assets: Vec<(String, PathBuf)>,
        /// Emit the test signing report in this format.
        #[arg(long, value_enum, default_value_t = crate::check::OutputFormat::Human)]
        format: crate::check::OutputFormat,
    },
    /// Render one document offline.
    Compile {
        /// Authored bundle or package directory.
        #[arg(long)]
        bundle: PathBuf,
        /// Document type id, as declared in the manifest.
        #[arg(long = "type")]
        document: String,
        /// JSON file holding the bare `data` object.
        #[arg(long)]
        data: PathBuf,
        /// Primary locale, recorded in the envelope; must be one the
        /// document declares. The template receives every label table
        /// either way.
        #[arg(long)]
        locale: Option<String>,
        /// Issuance time; the document's claim, and the world clock.
        #[arg(long, conflicts_with = "now")]
        issued_at: Option<String>,
        /// Use the current wall clock as issuance time (nondeterministic;
        /// loud opt-in for throwaway previews).
        #[arg(long)]
        now: bool,
        /// Asset `name=path`, path holding base64 text.
        #[arg(long = "asset", value_parser = parse_asset_arg)]
        assets: Vec<(String, PathBuf)>,
        /// Refuse warnings (missing glyphs and friends).
        #[arg(long)]
        strict: bool,
        /// Wall-clock budget for the render in seconds; the render is
        /// killed at this bound (the same supervised-worker wall serve
        /// uses).
        #[arg(long = "timeout")]
        timeout: Option<u64>,
        /// Keep rendering on bundle changes (authoring loop; raw source
        /// directories are fine, poll-based). Never returns, so it refuses
        /// `--emit-envelope` rather than ignoring it.
        #[arg(long, conflicts_with = "emit_envelope")]
        watch: bool,
        /// Output PDF path.
        #[arg(long)]
        output: PathBuf,
        /// Emit the selected command's finite report in this format.
        #[arg(long, value_enum, default_value_t = crate::check::OutputFormat::Human)]
        format: crate::check::OutputFormat,
        /// Write the exact canonical envelope bytes injected into the
        /// template to this path (merge-gate and debugging aid).
        #[arg(long)]
        emit_envelope: Option<PathBuf>,
        /// Render the template's sealed variant: add the `signing` member
        /// the seal route adds, as a seal of this kind would. Nothing is
        /// signed; the output is the first revision a seal would sign.
        #[arg(long, value_name = "KIND", value_enum)]
        preview_seal: Option<crate::runtime::SealTrust>,
        /// The `signing.signerName` a seal certificate's organization (else
        /// common name) would give. Without it, the member names no signer.
        #[arg(
            long,
            value_name = "TEXT",
            requires = "preview_seal",
            value_parser = parse_signer_name
        )]
        signer_name: Option<String>,
    },
    /// Generate files from a deployment's own configuration.
    #[command(subcommand)]
    Generate(GenerateCommand),
    /// Serve the HTTP rendering API (see the runtime YAML).
    ///
    /// Configure OIDC authentication with authentication.oidc, or shared API
    /// key authentication with authentication.apiKeyRef for unsigned rendering
    /// in explicit development posture on a loopback listener.
    /// Sealing requires OIDC.
    Serve {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "ABSOLUTE_FILE")]
        runtime: PathBuf,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
    },
    /// Probe a running server's /health.
    Healthcheck {
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "ABSOLUTE_FILE")]
        runtime: PathBuf,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
    },
    /// Hidden: one supervised render (used by `registry-document-generation serve`).
    #[command(hide = true, name = "__worker")]
    Worker,
}

#[derive(Debug, Subcommand)]
pub enum GenerateCommand {
    /// Write the version, the locales and the data schema of each document
    /// type, so that another tool can compare them with what it sends.
    ///
    /// Reads an authored bundle or a package. The output file must not exist.
    Templates {
        /// Authored bundle or package directory.
        bundle: PathBuf,
        /// New JSON file.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
        /// Emit the selected command's report in this format.
        #[arg(long, value_enum, default_value_t = crate::check::OutputFormat::Human)]
        format: crate::check::OutputFormat,
    },
    /// Write the identity facts the deployment states about its issuer: the
    /// issuer, the audience, the admitted clients, and the scope each route
    /// requires, with the requester clients of its seals.
    ///
    /// Reads the runtime file as `serve` does and the package it serves. The
    /// output file must not exist, and the facts are read back through the
    /// facts reader before they are written.
    IdentityFacts {
        /// The package directory the runtime serves.
        package: PathBuf,
        /// Runtime configuration file.
        #[arg(long = "runtime-config", value_name = "ABSOLUTE_FILE")]
        runtime: PathBuf,
        /// New facts file.
        #[arg(long, value_name = "FILE")]
        output: PathBuf,
        /// The id under `authentication.oidc.issuers` to describe. Required
        /// when the runtime declares more than one issuer.
        #[arg(long, value_name = "ISSUER_ID")]
        issuer: Option<String>,
        /// Declared posture: development or production. Unset means production.
        #[arg(long = "posture", value_name = "POSTURE")]
        posture: Option<String>,
    },
}

/// The `--require-audit-under` directory: the proof compares resolved
/// absolute paths, so a relative one is a usage error.
fn parse_absolute_directory(value: &str) -> Result<PathBuf, String> {
    let path = PathBuf::from(value);
    if path.is_absolute() {
        Ok(path)
    } else {
        Err("--require-audit-under needs an absolute directory path".to_owned())
    }
}

/// The algorithm a `keygen` seal key signs with, one of the four a seal
/// accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum SealKeyAlgorithm {
    /// ECDSA over P-256 with SHA-256.
    Es256,
    /// ECDSA over P-384 with SHA-384.
    Es384,
    /// RSASSA-PKCS1-v1_5 with SHA-256, over a 2048-bit modulus when generated.
    Rs256,
    /// RSASSA-PKCS1-v1_5 with SHA-384, over a 2048-bit modulus when generated.
    Rs384,
}

impl SealKeyAlgorithm {
    fn signing_algorithm(self) -> registry_platform_crypto::SigningAlgorithm {
        use registry_platform_crypto::SigningAlgorithm;
        match self {
            Self::Es256 => SigningAlgorithm::Es256,
            Self::Es384 => SigningAlgorithm::Es384,
            Self::Rs256 => SigningAlgorithm::Rs256,
            Self::Rs384 => SigningAlgorithm::Rs384,
        }
    }
}

/// A `--transit-mount` or `--transit-key-name` is a local id, as the runtime
/// file's `signer.mount` and `signer.keyName` are.
fn parse_transit_id(value: &str) -> Result<String, String> {
    registry_platform_yaml::LocalId::new(value)
        .map(|_| value.to_owned())
        .map_err(|_| {
            "needs a local id: a lowercase letter, then up to 63 lowercase letters, digits, `_` or `-`".to_owned()
        })
}

/// A `--signer-name` holds what a seal certificate's display name could:
/// text that is not blank and has no control character.
fn parse_signer_name(value: &str) -> Result<String, String> {
    if value.trim().is_empty() || value.chars().any(char::is_control) {
        Err("--signer-name needs text without control characters, as a seal certificate's organization or common name".to_owned())
    } else {
        Ok(value.to_owned())
    }
}

fn parse_asset_arg(spec: &str) -> Result<(String, PathBuf), String> {
    let (name, path) = spec
        .split_once('=')
        .ok_or_else(|| format!("asset must be name=path, got {spec:?}"))?;
    Ok((name.to_owned(), PathBuf::from(path)))
}

/// Run the CLI. Returns the process exit code.
pub fn run(cli: Cli, format_supplied: bool) -> i32 {
    let json = wants_json(&cli);
    let invocation_error =
        if format_supplied && matches!(&cli.command, Command::Compile { watch: true, .. }) {
            Some("`--format` does not apply to `compile --watch`; remove it and retry")
        } else {
            None
        };
    let result = match invocation_error {
        Some(message) => Err(DocumentGenerationProblem::new(
            crate::problem::ProblemKind::InvalidArgument,
            message,
        )),
        None => run_inner(cli),
    };
    match result {
        Ok(code) => code,
        Err(problem) => report_problem(problem, json),
    }
}

/// Emit a refusal in the caller's selected report format and return its typed
/// process exit code.
pub fn report_problem(problem: DocumentGenerationProblem, json: bool) -> i32 {
    if json {
        // The same RFC 9457 document HTTP callers get. Finite JSON reports use
        // stdout for both success and refusal, with no progress text on stderr.
        let document = serde_json::json!({
            "type": format!("{}/{}", crate::problem::PROBLEM_TYPE_BASE, problem.kind.slug()),
            "title": problem.kind.slug(),
            "detail": problem.detail,
            "pointers": problem.pointers,
            "locations": problem.locations,
            "diagnostics": problem.diagnostics,
        });
        println!(
            "{}",
            serde_json::to_string(&document).expect("problem json")
        );
    } else {
        eprint!("{}", problem.render_human());
    }
    problem.exit_code()
}

/// Whether the invoked command asked for JSON output (its failures then
/// print as problem documents instead of prose).
fn wants_json(cli: &Cli) -> bool {
    match &cli.command {
        Command::Compile { format, .. }
        | Command::Validate { format, .. }
        | Command::TestSeal { format, .. }
        | Command::Generate(GenerateCommand::Templates { format, .. }) => {
            matches!(format, crate::check::OutputFormat::Json)
        }
        _ => false,
    }
}

fn run_inner(cli: Cli) -> Result<i32, DocumentGenerationProblem> {
    match cli.command {
        Command::RstackDev(_) => unreachable!("development runner handles its own output"),
        Command::Init { dir, labels } => crate::init::scaffold(&dir, &labels),
        Command::Check {
            bundle,
            seal,
            runtime,
            posture,
            production,
            environment,
            require_audit_under,
            format,
            deny_warnings,
        } => {
            if seal {
                return Err(DocumentGenerationProblem::new(
                    crate::problem::ProblemKind::InvalidArgument,
                    "`check --seal` was the old way to build a package: run `registry-document-generation check`, then build a deployment package with `registry-document-generation package --bundle <source> --output <directory>`. To seal documents with a PAdES signature, declare `signing.seals` in the runtime file and call `POST /v1/seal/{documentType}`.",
                ));
            }
            let declaration = if production && posture.as_deref() == Some("development") {
                Err(registry_platform_yaml::Diagnostic::error(
                    "platform.posture.conflict", "", "--production and --posture development contradict each other", "Use one of them."
                ))
            } else {
                registry_platform_config::declared_with_production_alias(posture.as_deref(), production)
                    .map_err(posture_diagnostic)
            };
            let declared = match declaration {
                Ok(declared) => declared,
                Err(diagnostic) => return Ok(crate::check::usage_error(
                    diagnostic, format,
                    &mut std::io::stdout().lock(),
                    &mut std::io::stderr().lock(),
                )),
            };
            let request = crate::check::CheckRequest {
                declared,
                bundle: bundle.as_deref(),
                runtime: runtime.as_deref(),
                require_audit_under: require_audit_under.as_deref(),
                environment,
                format,
                deny_warnings,
            };
            Ok(crate::check::run(
                &request,
                &mut std::io::stdout().lock(),
                &mut std::io::stderr().lock(),
            ))
        }
        Command::Package {
            bundle,
            output,
            revision,
        } => {
            let loaded = Bundle::load(&bundle)?;
            crate::check::check_package_source(&loaded, &bundle)?;
            let written = registry_platform_config::package::write_package(
                &output,
                &loaded.package_inputs(),
                revision.as_deref(),
                &crate::runtime::package_limits(),
                "registry-document-generation package",
            )
            .map_err(|error| {
                DocumentGenerationProblem::new(
                    crate::problem::ProblemKind::InvalidArgument,
                    error.to_string(),
                )
            })?;
            println!(
                "packaged {} as {}",
                output.display(),
                written.digest()
            );
            Ok(0)
        }
        Command::Keygen {
            key,
            csr,
            common_name,
            organization,
            country,
            algorithm,
            from_pem,
            transit_unix_socket_path,
            transit_mount,
            transit_key_name,
            transit_key_version,
        } => {
            let key = match (
                &transit_unix_socket_path,
                &transit_mount,
                &transit_key_name,
                transit_key_version,
                &key,
            ) {
                (Some(unix_socket_path), Some(mount), Some(key_name), Some(key_version), None) => {
                    crate::keygen::SealKey::Transit {
                        unix_socket_path,
                        mount,
                        key_name,
                        key_version,
                    }
                }
                (None, None, None, None, Some(path)) => crate::keygen::SealKey::File {
                    path,
                    algorithm: algorithm.map(SealKeyAlgorithm::signing_algorithm),
                    from_pem: from_pem.as_deref(),
                },
                _ => {
                    return Err(DocumentGenerationProblem::new(
                        crate::problem::ProblemKind::InvalidArgument,
                        "keygen needs --key, or --transit-unix-socket-path with --transit-mount, \
                         --transit-key-name and --transit-key-version",
                    ))
                }
            };
            crate::keygen::run(
                &crate::keygen::KeygenRequest {
                    key,
                    csr: &csr,
                    subject: registry_platform_crypto::CertificateRequestSubject {
                        common_name,
                        organization,
                        country,
                    },
                },
                &mut std::io::stdout().lock(),
            )
        }
        Command::Seal { bundle } => Err(DocumentGenerationProblem::new(
            crate::problem::ProblemKind::InvalidArgument,
            format!(
                "`seal` was the old name for `package`: build a deployment package with `registry-document-generation package --bundle {} --output <directory>`. To seal documents with a PAdES signature, declare `signing.seals` in the runtime file and call `POST /v1/seal/{{documentType}}`.",
                bundle.display()
            ),
        )),
        Command::Validate {
            bundle,
            document,
            data,
            locale,
            format,
        } => {
            let bundle = Bundle::load_for_preview(&bundle)?;
            let document = bundle.document(&document)?;
            // Validate is a schema dry-run; it needs no issuance time and
            // renders nothing.
            let request = read_request_without_time(&data, &locale)?;
            validate_data(document, &request)?;
            if matches!(format, crate::check::OutputFormat::Json) {
                println!("{}", serde_json::json!({"valid": true}));
            } else {
                println!("ok");
            }
            Ok(0)
        }
        Command::TestSeal {
            bundle, document, data, output, locale, issued_at, assets, format, posture,
        } => {
            let declared = registry_platform_config::declared(posture.as_deref()).map_err(|error| {
                DocumentGenerationProblem::new(crate::problem::ProblemKind::InvalidArgument, error.message())
                    .with_diagnostics(vec![posture_diagnostic(error)])
            })?;
            if declared.posture != registry_platform_config::Posture::Development {
                return Err(DocumentGenerationProblem::new(
                    crate::problem::ProblemKind::RuntimeInvalid,
                    "test-seal requires development",
                )
                .with_diagnostics(vec![registry_platform_yaml::Diagnostic::error(
                    "document-generation.posture.test-signing",
                    "",
                    "Test signing is refused unless development is declared.",
                    "Set REGISTRY_STACK_POSTURE=development or pass --posture development.",
                )]));
            }
            let now = issued_at.is_none();
            let issued = parse_issued_at(issued_at, now)?;
            let limit = crate::runtime::LimitsRuntime::default().request_bytes();
            let request = read_request_files(&data, &locale, &assets, Some(issued), Some(limit))?;
            let report = crate::test_seal::run(&bundle, &document, &request, &output, declared)?;
            if matches!(format, crate::check::OutputFormat::Json) {
                println!("{report}");
            } else {
                println!("Wrote a test-signed PDF to {} and its public test CA certificate to {}.",
                    output.join("document.pdf").display(), output.join("test-root.pem").display());
            }
            Ok(0)
        }
        Command::Compile {
            bundle,
            document,
            data,
            locale,
            issued_at,
            now,
            assets,
            strict,
            timeout,
            watch,
            output,
            format,
            emit_envelope,
            preview_seal,
            signer_name,
        } => {
            let out = output;
            let issued = parse_issued_at(issued_at, now)?;
            if now && !matches!(format, crate::check::OutputFormat::Json) {
                // The loud opt-in the flag's help promises (suppressed under
                // --format json, where one finite report is the only output).
                eprintln!(
                    "note: --now resolves issuedAt to {} (wall clock; output is NOT byte-stable)",
                    issued.to_rfc3339()
                );
            }
            let signing = preview_seal.map(|trust| crate::envelope::SigningPayload {
                signer_name,
                test_only: trust == crate::runtime::SealTrust::TestOnly,
            });
            if signing.is_some() && !matches!(format, crate::check::OutputFormat::Json) {
                eprintln!(
                    "note: --preview-seal renders the sealed variant; the file is not sealed and carries no signature"
                );
            }
            let request = read_request(&data, &locale, &assets, Some(issued))?;
            let timeout = std::time::Duration::from_secs(
                timeout.unwrap_or_else(crate::runtime::default_render_timeout_seconds),
            );
            if watch {
                return watch_loop(
                    &bundle,
                    &document,
                    &request,
                    signing.as_ref(),
                    strict,
                    timeout,
                    &out,
                );
            }
            let loaded = Bundle::load_for_preview(&bundle)?;
            let document_spec = loaded.document(&document)?.clone();
            let rendered = compile_once(
                &bundle,
                &document,
                &request,
                signing.as_ref(),
                strict,
                timeout,
            )?;
            let pdf = base64::Engine::decode(
                &base64::engine::general_purpose::STANDARD,
                &rendered.pdf_base64,
            )
            .map_err(|_| {
                DocumentGenerationProblem::new(
                    crate::problem::ProblemKind::Internal,
                    "worker returned an undecodable PDF",
                )
            })?;
            if let Some(path) = emit_envelope {
                // Recompute the envelope beside the worker's authoritative
                // hash; a mismatch would mean the two processes disagree
                // about the injected bytes, which is an internal error.
                let envelope = crate::envelope::build_envelope(&crate::envelope::EnvelopeInput {
                    document_id: &document_spec.spec.id,
                    document_version: document_spec.spec.version,
                    labels: &document_spec.labels,
                    locale: request.locale.as_deref(),
                    issued_at: request.issued_at,
                    data: &request.data,
                    assets: &request.assets,
                    signing: signing.as_ref(),
                });
                let bytes = crate::envelope::canonical_bytes(&envelope)?;
                if crate::hash::sha256_hex(&bytes) != rendered.data_sha256 {
                    return Err(DocumentGenerationProblem::new(
                        crate::problem::ProblemKind::Internal,
                        "recomputed envelope does not match the worker's data digest",
                    ));
                }
                std::fs::write(&path, &bytes).map_err(|err| {
                    DocumentGenerationProblem::new(
                        crate::problem::ProblemKind::InvalidArgument,
                        format!("cannot write {}: {err}", path.display()),
                    )
                })?;
            }
            std::fs::write(&out, &pdf).map_err(|err| {
                DocumentGenerationProblem::new(
                    crate::problem::ProblemKind::InvalidArgument,
                    format!("cannot write {}: {err}", out.display()),
                )
            })?;
            if matches!(format, crate::check::OutputFormat::Json) {
                let summary = serde_json::json!({
                    "pdfPath": out.display().to_string(),
                    "pdfDigest": crate::hash::sha256_digest(&pdf),
                    "dataDigest": crate::hash::sha256_label(&rendered.data_sha256),
                    "packageDigest": crate::hash::sha256_label(&rendered.bundle_hash),
                    "documentVersion": format!("{} v{}", rendered.document_id, rendered.document_version),
                    "projectVersion": rendered.project_version,
                    "bundleHash": rendered.bundle_hash,
                    "warnings": rendered.warnings,
                    "deps": rendered.deps,
                });
                println!(
                    "{}",
                    serde_json::to_string_pretty(&summary).expect("summary json")
                );
            } else {
                println!(
                    "wrote {} ({} bytes, pdf sha256 {}, data sha256 {})",
                    out.display(),
                    pdf.len(),
                    rendered.pdf_sha256,
                    rendered.data_sha256
                );
                for warning in &rendered.warnings {
                    eprintln!("warning: {warning}");
                }
            }
            Ok(0)
        }
        Command::Serve { runtime, posture } => {
            let declared = registry_platform_config::declared(posture.as_deref()).map_err(|error| {
                crate::problem::DocumentGenerationProblem::new(crate::problem::ProblemKind::InvalidArgument, error.message())
                    .with_diagnostics(vec![posture_diagnostic(error)])
            })?;
            let code = crate::server::serve(&runtime, declared)?;
            Ok(code)
        }
        Command::Generate(GenerateCommand::Templates {
            bundle,
            output,
            format,
        }) => {
            let bundle = Bundle::load_for_preview(&bundle)?;
            let count = crate::template_contracts::write(&bundle, &output)?;
            match format {
                crate::check::OutputFormat::Human => {
                    println!("wrote {count} template contract(s) to {}", output.display());
                }
                crate::check::OutputFormat::Json => println!(
                    "{}",
                    serde_json::json!({
                        "ok": true,
                        "command": "generate templates",
                        "status": "complete",
                        "apiVersion": crate::check::CTL_REPORT_API_VERSION,
                        "kind": crate::check::CTL_REPORT_KIND,
                        "output": output,
                        "templates": count,
                    })
                ),
            }
            Ok(0)
        }
        Command::Generate(GenerateCommand::IdentityFacts {
            package,
            runtime,
            output,
            issuer,
            posture,
        }) => {
            let declared = registry_platform_config::declared(posture.as_deref()).map_err(|error| {
                crate::problem::DocumentGenerationProblem::new(crate::problem::ProblemKind::InvalidArgument, error.message())
                    .with_diagnostics(vec![posture_diagnostic(error)])
            })?;
            let (loaded, _) = crate::runtime::load_with_positions(&runtime, declared)?;
            let bundle = Bundle::load_for_preview(&package)?;
            let facts = crate::identity_facts::facts(
                &loaded.config,
                loaded.development.as_ref(),
                &bundle,
                issuer.as_deref(),
            )?;
            crate::identity_facts::write(&facts, &output)?;
            println!("wrote {}", output.display());
            Ok(0)
        }
        Command::Healthcheck { runtime, posture } => {
            let declared = registry_platform_config::declared(posture.as_deref()).map_err(|error| {
                crate::problem::DocumentGenerationProblem::new(crate::problem::ProblemKind::InvalidArgument, error.message())
                    .with_diagnostics(vec![posture_diagnostic(error)])
            })?;
            let code = crate::server::healthcheck(&runtime, declared)?;
            Ok(code)
        }
        Command::Worker => Ok(crate::worker::worker_main()),
    }
}

fn posture_diagnostic(
    error: registry_platform_config::PostureError,
) -> registry_platform_yaml::Diagnostic {
    registry_platform_yaml::Diagnostic::error(
        error.code(),
        "",
        error.message(),
        error.suggested_action(),
    )
}

pub(crate) fn parse_issued_at(
    issued_at: Option<String>,
    now: bool,
) -> Result<chrono::DateTime<chrono::Utc>, DocumentGenerationProblem> {
    use crate::problem::ProblemKind;
    if now {
        return Ok(chrono::Utc::now());
    }
    let raw = issued_at.ok_or_else(|| {
        DocumentGenerationProblem::new(
            ProblemKind::IssuedAtMissing,
            "--issued-at is required (or pass --now explicitly for a nondeterministic preview)",
        )
    })?;
    chrono::DateTime::parse_from_rfc3339(&raw)
        .map(|dt| dt.with_timezone(&chrono::Utc))
        .map_err(|err| {
            DocumentGenerationProblem::new(
                ProblemKind::InvalidArgument,
                format!("--issued-at must be RFC 3339: {err}"),
            )
        })
}

/// The validate dry-run: data and locale only, no clock. The issuance
/// field is a fixed epoch sentinel the schema check never reads — nothing
/// in the dry-run path may touch the wall clock.
pub(crate) fn read_request_without_time(
    data_path: &Path,
    locale: &Option<String>,
) -> Result<RenderRequest, DocumentGenerationProblem> {
    read_request(
        data_path,
        locale,
        &[],
        Some(chrono::DateTime::<chrono::Utc>::UNIX_EPOCH),
    )
}

pub(crate) fn read_request(
    data_path: &Path,
    locale: &Option<String>,
    assets: &[(String, PathBuf)],
    issued_at: Option<chrono::DateTime<chrono::Utc>>,
) -> Result<RenderRequest, DocumentGenerationProblem> {
    read_request_files(data_path, locale, assets, issued_at, None)
}

fn read_request_files(
    data_path: &Path,
    locale: &Option<String>,
    assets: &[(String, PathBuf)],
    issued_at: Option<chrono::DateTime<chrono::Utc>>,
    mut bytes_left: Option<usize>,
) -> Result<RenderRequest, DocumentGenerationProblem> {
    use crate::problem::ProblemKind;
    let bytes = read_input(
        data_path,
        &mut bytes_left,
        ProblemKind::InvalidArgument,
        &data_path.display().to_string(),
    )?;
    let data: serde_json::Value = serde_json::from_slice(&bytes).map_err(|err| {
        DocumentGenerationProblem::new(
            ProblemKind::DataInvalid,
            format!("{} is not valid JSON: {err}", data_path.display()),
        )
    })?;
    if !data.is_object() {
        return Err(DocumentGenerationProblem::new(
            ProblemKind::DataInvalid,
            "data must be a JSON object",
        ));
    }
    let mut asset_map = BTreeMap::new();
    for (name, path) in assets {
        let label = format!("asset {name:?}");
        let bytes = read_input(path, &mut bytes_left, ProblemKind::AssetInvalid, &label)?;
        let b64 = std::str::from_utf8(&bytes).map_err(|err| {
            DocumentGenerationProblem::new(
                ProblemKind::AssetInvalid,
                format!("cannot read {label}: {err}"),
            )
        })?;
        asset_map.insert(name.clone(), b64.trim().to_owned());
    }
    let issued_at = issued_at.map(Ok).unwrap_or_else(|| {
        Err(DocumentGenerationProblem::new(
            ProblemKind::IssuedAtMissing,
            "issuedAt is required",
        ))
    })?;
    Ok(RenderRequest {
        locale: locale.clone(),
        data,
        assets: asset_map,
        issued_at,
    })
}

/// The local seal route has an aggregate request ceiling. Apply it while reading, including
/// for streams whose length is not known in advance. Other authoring commands keep their limits.
fn read_input(
    path: &Path,
    bytes_left: &mut Option<usize>,
    kind: crate::ProblemKind,
    label: &str,
) -> Result<Vec<u8>, DocumentGenerationProblem> {
    use std::io::Read as _;
    let io_error =
        |err| DocumentGenerationProblem::new(kind, format!("cannot read {label}: {err}"));
    let Some(remaining) = bytes_left else {
        return std::fs::read(path).map_err(io_error);
    };
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(*remaining as u64 + 1).read_to_end(&mut bytes))
        .map_err(io_error)?;
    if bytes.len() > *remaining {
        return Err(DocumentGenerationProblem::new(
            crate::ProblemKind::BodyTooLarge,
            "the example data and assets exceed the local seal request limit",
        ));
    }
    *remaining -= bytes.len();
    Ok(bytes)
}

/// One offline render through the same supervised worker serve uses, so the
/// CLI shares serve's timeout semantics: `typst::compile` has no
/// cancellation parameter, and the killable child process is the only true
/// wall. This is also what keeps a pathological template from hanging an
/// authoring loop or a CI job. With `signing`, the worker renders the
/// sealed variant as it does for the seal route, and nothing is signed.
fn compile_once(
    bundle_dir: &Path,
    document_id: &str,
    request: &RenderRequest,
    signing: Option<&crate::envelope::SigningPayload>,
    strict: bool,
    timeout: std::time::Duration,
) -> Result<crate::worker::WorkerRendered, DocumentGenerationProblem> {
    let worker_request = crate::worker::WorkerRequest {
        bundle: bundle_dir.to_path_buf(),
        document: document_id.to_owned(),
        locale: request.locale.clone(),
        data: request.data.clone(),
        assets: request.assets.clone(),
        issued_at: request.issued_at.to_rfc3339(),
        strict,
        require_package: false,
        max_output_bytes: crate::render::DEFAULT_MAX_OUTPUT_BYTES,
        memory_limit_bytes: 512 * 1024 * 1024,
        seal: signing.map(|signing| crate::worker::WorkerSeal {
            signing: signing.clone(),
        }),
    };
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|err| {
            DocumentGenerationProblem::new(
                crate::problem::ProblemKind::Internal,
                format!("cannot start the runtime for the rendering worker: {err}"),
            )
        })?;
    runtime.block_on(crate::worker::supervise(worker_request, timeout))
}

/// Flush stdout before exiting so summaries never interleave with stderr.
pub fn flush() {
    let _ = std::io::stdout().flush();
}

/// The authoring loop: render now, then re-render whenever the bundle's
/// files change. Poll-based on purpose — no filesystem-event dependency,
/// works everywhere the CLI works, and the loop is for humans, not CI.
/// Every iteration runs through the supervised worker, so one pathological
/// edit costs its timeout, not the session.
fn watch_loop(
    bundle_dir: &Path,
    document_id: &str,
    request: &RenderRequest,
    signing: Option<&crate::envelope::SigningPayload>,
    strict: bool,
    timeout: std::time::Duration,
    out: &Path,
) -> Result<i32, DocumentGenerationProblem> {
    eprintln!(
        "watching {} (ctrl-c to stop); package after authoring is complete",
        bundle_dir.display()
    );
    let mut last_fingerprint: Option<Vec<(String, std::time::SystemTime, u64)>> = None;
    loop {
        let fingerprint = fingerprint_bundle(bundle_dir, out);
        if Some(&fingerprint) != last_fingerprint.as_ref() {
            match compile_once(bundle_dir, document_id, request, signing, strict, timeout) {
                Ok(rendered) => {
                    let pdf = base64::engine::general_purpose::STANDARD
                        .decode(&rendered.pdf_base64)
                        .map_err(|_| {
                            DocumentGenerationProblem::new(
                                crate::problem::ProblemKind::Internal,
                                "worker returned an undecodable PDF",
                            )
                        })?;
                    std::fs::write(out, &pdf).map_err(|err| {
                        DocumentGenerationProblem::new(
                            crate::problem::ProblemKind::InvalidArgument,
                            format!("cannot write {}: {err}", out.display()),
                        )
                    })?;
                    eprintln!(
                        "wrote {} ({} bytes, pdf sha256 {}, {} warning(s))",
                        out.display(),
                        pdf.len(),
                        rendered.pdf_sha256,
                        rendered.warnings.len()
                    );
                    for warning in &rendered.warnings {
                        eprintln!("warning: {warning}");
                    }
                }
                Err(problem) => {
                    eprint!("{}", problem.render_human());
                }
            }
            last_fingerprint = Some(fingerprint);
        }
        std::thread::sleep(std::time::Duration::from_millis(400));
    }
}

/// Path/mtime/size fingerprint of every file under the bundle, except the
/// output file: writing it must not trigger the next render.
fn fingerprint_bundle(dir: &Path, skip: &Path) -> Vec<(String, std::time::SystemTime, u64)> {
    fn walk(dir: &Path, skip: &Path, out: &mut Vec<(String, std::time::SystemTime, u64)>) {
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            if path == skip {
                continue;
            }
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            if name == ".DS_Store" {
                continue;
            }
            if path.is_dir() {
                walk(&path, skip, out);
            } else if let Ok(meta) = entry.metadata() {
                out.push((
                    name,
                    meta.modified().unwrap_or(std::time::SystemTime::UNIX_EPOCH),
                    meta.len(),
                ));
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, skip, &mut out);
    out.sort();
    out
}
