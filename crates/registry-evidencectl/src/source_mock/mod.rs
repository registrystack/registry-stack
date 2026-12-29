//! Local synthetic HTTP sources for Evidence authoring and tutorials.
//!
//! Ephemeral serving generates from one retained OpenAPI document without
//! writing project files. Materialization is an explicit create-only step;
//! once a body exists, offline checking and serving treat its exact bytes as
//! author-owned and never invoke the generator.

mod files;
mod generator;
mod infer;
mod openapi;
mod plan;
mod server;

/// The derived JSON Schema of one mock plan document.
#[cfg(feature = "schema")]
pub(crate) fn plan_schema() -> serde_json::Value {
    plan::plan_schema()
}

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{BufReader, Read as _},
    net::{IpAddr, SocketAddr},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    sync::Arc,
};

use anyhow::{anyhow, bail, Context as _, Result};
use chrono::NaiveDate;
use clap::{Args, Subcommand};
use registry_evidence_authoring::{openapi::types::OperationKey, project, target};
use registry_platform_crypto::parse_json_strict;
use registry_platform_yaml::{Diagnostic, Report, Severity};
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{authored, report, OutputFormat};

use self::{
    files::PublicationFile,
    plan::{
        Digest, GenerationSettings, MockPlan, PlanCase, PlanOperation, PlanRequest, PlanResponse,
    },
};

const DEFAULT_HTTP_ADDR: &str = "127.0.0.1:4010";
const DEFAULT_CONFIG: &str = "mocks/source.yaml";

#[derive(Debug, Subcommand)]
pub enum MockCommand {
    /// Serve schema-valid synthetic responses from OpenAPI or exact edited cases.
    Serve(ServeArgs),
    /// Materialize or extend editable mock cases from OpenAPI.
    Generate(GenerateArgs),
    /// Check edited configuration and response bodies without writing or binding.
    Check(CheckArgs),
}

#[derive(Debug, Args)]
pub struct ServeArgs {
    /// OpenAPI 3.0 or 3.1 document for an ephemeral, write-free preview.
    #[arg(long, conflicts_with = "config")]
    openapi: Option<PathBuf>,

    /// Materialized mock configuration whose checked body bytes are authoritative.
    #[arg(
        long,
        conflicts_with_all = ["openapi", "project", "operation", "seed", "as_of", "explain"]
    )]
    config: Option<PathBuf>,

    /// Evidence project directory; defaults to the current directory.
    ///
    /// This command needs an editable project containing evidence.yaml and its
    /// named Derivation assets.
    #[arg(value_name = "PROJECT", conflicts_with_all = ["openapi", "config"])]
    project: Option<PathBuf>,

    /// Narrow ephemeral discovery to one `METHOD /path/template` operation.
    #[arg(long)]
    operation: Option<String>,

    /// Numeric loopback listener address. Standalone mode defaults to 127.0.0.1:4010.
    #[arg(long)]
    http_addr: Option<SocketAddr>,

    /// Require a bearer token on every request. Read the token once at startup.
    #[arg(long, value_name = "FILE")]
    bearer_token_file: Option<PathBuf>,

    /// Deterministic unsigned generation seed. Ephemeral mode defaults to zero.
    #[arg(long)]
    seed: Option<u64>,

    /// Calendar date used only by explicit or inferred age generation.
    #[arg(long)]
    as_of: Option<NaiveDate>,

    /// Explain generator choices without printing generated or authored values.
    #[arg(long)]
    explain: bool,
}

#[derive(Debug, Args)]
pub struct GenerateArgs {
    /// OpenAPI document for initial standalone materialization.
    #[arg(long, conflicts_with = "config")]
    openapi: Option<PathBuf>,

    /// Existing editable configuration to complete or extend.
    #[arg(
        long,
        conflicts_with_all = [
            "openapi",
            "output",
            "project",
            "seed",
            "as_of"
        ]
    )]
    config: Option<PathBuf>,

    /// Initial configuration path. Defaults to mocks/source.yaml.
    #[arg(long, requires = "openapi", conflicts_with = "config")]
    output: Option<PathBuf>,

    /// Evidence project directory; defaults to the current directory.
    ///
    /// This command needs an editable project containing evidence.yaml and its
    /// named Derivation assets.
    #[arg(value_name = "PROJECT", conflicts_with_all = ["openapi", "config"])]
    project: Option<PathBuf>,

    /// Select one `METHOD /path/template` operation.
    #[arg(long)]
    operation: Option<String>,

    /// Starter or appended case name for the selected operation.
    #[arg(long, requires = "operation")]
    case: Option<String>,

    /// Concrete selected-operation path parameter as NAME=VALUE; repeat as needed.
    #[arg(long = "path-parameter", requires = "operation")]
    path_parameters: Vec<String>,

    /// Deterministic unsigned generation seed for a new plan. Defaults to zero.
    #[arg(long)]
    seed: Option<u64>,

    /// Calendar date used only by explicit or inferred age generation.
    #[arg(long)]
    as_of: Option<NaiveDate>,

    /// Explain generator choices without printing generated or authored values.
    #[arg(long)]
    explain: bool,
}

#[derive(Debug, Args)]
pub struct CheckArgs {
    /// Editable mock configuration. Project mode defaults to mocks/source.yaml.
    #[arg(long)]
    config: Option<PathBuf>,

    /// Evidence project directory; defaults to the current directory.
    ///
    /// This command needs an editable project containing evidence.yaml and its
    /// named Derivation assets.
    #[arg(value_name = "PROJECT", conflicts_with = "config")]
    project: Option<PathBuf>,
    /// Exit 1 when a warning is reported.
    #[arg(long)]
    deny_warnings: bool,
}

pub fn run(command: MockCommand, format: OutputFormat) -> Result<ExitCode> {
    match command {
        MockCommand::Serve(args) => serve(args),
        MockCommand::Generate(args) => generate(args),
        MockCommand::Check(args) => check(args, format),
    }
}

fn serve(args: ServeArgs) -> Result<ExitCode> {
    let authorization = args
        .bearer_token_file
        .as_deref()
        .map(read_authorization)
        .transpose()?;
    match (&args.openapi, &args.config) {
        (_, Some(_))
            if args.operation.is_some()
                || args.seed.is_some()
                || args.as_of.is_some()
                || args.explain =>
        {
            Err(argument_refusal(
                "evidence.mock.serve-config-flags",
                "serve --config rejects generation and operation-selection flags",
                "Remove --operation, --seed, --as-of, and --explain, or serve with --openapi to use them.",
            ))
        }
        (Some(openapi_path), None) => {
            let root = current_root()?;
            let openapi_relative = normal_relative(openapi_path, "--openapi")?;
            let bytes = files::read_confined(
                &root,
                &openapi_relative,
                registry_evidence_authoring::layout::MAX_OPENAPI_BYTES,
                "OpenAPI document",
            )?;
            let selected = args
                .operation
                .as_deref()
                .map(openapi::parse_operation)
                .transpose()?;
            let prepared = prepare_with_datasets(
                &root,
                &openapi_relative,
                &bytes,
                "OpenAPI document",
                selected.as_ref(),
            )?;
            let address = args
                .http_addr
                .unwrap_or(DEFAULT_HTTP_ADDR.parse().expect("valid default address"));
            serve_ephemeral(prepared, address, None, &args, authorization)
        }
        (None, Some(config_path)) => {
            let root = current_root()?;
            let config = normal_relative(config_path, "--config")?;
            let checked = load_checked_plan(&root, &config, false)?;
            let address = args
                .http_addr
                .unwrap_or(DEFAULT_HTTP_ADDR.parse().expect("valid default address"));
            serve_materialized(checked, address, authorization)
        }
        (None, None) => {
            let root = project_root(args.project.as_deref())?;
            let (openapi_relative, bytes) = project_openapi(&root)?;
            let selected = args
                .operation
                .as_deref()
                .map(openapi::parse_operation)
                .transpose()?;
            let prepared = prepare_with_datasets(
                &root,
                &openapi_relative,
                &bytes,
                "project OpenAPI document",
                selected.as_ref(),
            )?;
            let configured = project_source_binding(&root, &prepared)?;
            if args
                .http_addr
                .is_some_and(|requested| requested != configured.address)
            {
                return Err(argument_refusal(
                    "evidence.mock.http-addr-mismatch",
                    "--http-addr must exactly match the applicable project source origin",
                    "Omit --http-addr to serve the project source origin, or change the source's base URL to the address you want.",
                ));
            }
            serve_ephemeral(
                prepared,
                configured.address,
                Some(configured.routes),
                &args,
                authorization,
            )
        }
        (Some(_), Some(_)) => unreachable!("clap rejects both explicit modes"),
    }
}

fn read_authorization(path: &Path) -> Result<Zeroizing<String>> {
    const REFUSAL: &str =
        "--bearer-token-file must hold one token of 1 to 4096 visible ASCII characters";
    const PREFIX: &str = "Bearer ";
    const MAX_HEADER_BYTES: usize = PREFIX.len() + 4096;
    let file = fs::File::open(path)
        .map_err(|_| anyhow!("cannot read --bearer-token-file {}", path.display()))?;
    let mut header = Zeroizing::new(String::with_capacity(MAX_HEADER_BYTES));
    header.push_str(PREFIX);
    let mut trailing_whitespace = false;
    for byte in BufReader::new(file).bytes() {
        let byte = byte.map_err(|_| anyhow!(REFUSAL))?;
        if byte.is_ascii_whitespace() {
            trailing_whitespace = true;
        } else if trailing_whitespace
            || !byte.is_ascii_graphic()
            || header.len() == MAX_HEADER_BYTES
        {
            bail!(REFUSAL);
        } else {
            header.push(char::from(byte));
        }
    }
    if header.len() == PREFIX.len() {
        bail!(REFUSAL);
    }
    Ok(header)
}

fn serve_ephemeral(
    prepared: openapi::PreparedOpenApi,
    address: SocketAddr,
    route_overrides: Option<BTreeMap<(String, String), String>>,
    args: &ServeArgs,
    authorization: Option<Zeroizing<String>>,
) -> Result<ExitCode> {
    server::validate_numeric_loopback_addr(address)?;
    let seed = args.seed.unwrap_or(openapi::DEFAULT_SEED);
    let as_of = args.as_of.unwrap_or_else(default_as_of);
    let explain = args.explain;
    let mut explanations = Vec::new();
    for operation in &prepared.operations {
        let parameters = operation.witness_parameters().with_context(|| {
            format!(
                "preflighting {} {} needs a safe path-parameter witness",
                operation.key.method, operation.key.path
            )
        })?;
        let (document, _) = prepared.generate(operation, &parameters, seed, as_of)?;
        explanations.extend(document.inference);
    }
    let prepared = Arc::new(prepared);
    let mut routes = Vec::new();
    for index in 0..prepared.operations.len() {
        let state = Arc::clone(&prepared);
        let key = &state.operations[index].key;
        let path = route_overrides
            .as_ref()
            .and_then(|routes| routes.get(&(key.method.clone(), key.path.clone())))
            .cloned()
            .unwrap_or_else(|| key.path.clone());
        routes.push(server::RouteSpec::generated(path, move |parameters| {
            if !state.operations[index].accepts_parameters(parameters) {
                return Ok(None);
            }
            state
                .generate(&state.operations[index], parameters, seed, as_of)
                .map(|(_, bytes)| Some(bytes))
        }));
    }
    for skipped in &prepared.skipped {
        if server::can_compile_route_template(&skipped.key.path) {
            routes.push(server::RouteSpec::unsupported_get(skipped.key.path.clone()));
        }
    }
    let snapshot = server::RouteSnapshot::new(routes, authorization)?;
    let skipped_count = prepared.skipped.len();
    let digest = hex::encode(prepared.normalized_digest);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting source mock runtime")?;
    runtime.block_on(server::serve_foreground(snapshot, address, move |ready| {
        println!(
            "Source mock ready: mode=ephemeral origin=http://{} contract={} seed={} asOf={} digest=sha256:{} served={} skipped={}",
            ready.local_addr,
            generator::GENERATOR_CONTRACT,
            seed,
            as_of,
            digest,
            ready.route_count.saturating_sub(ready.unsupported_route_count),
            skipped_count,
        );
        if explain {
            println!(
                "Generation registries: faker={} format={} inference={}",
                generator::FAKER_REGISTRY_ID,
                generator::FORMAT_REGISTRY_ID,
                infer::INFERENCE_REGISTRY_ID,
            );
            print_explanations(&explanations);
        }
        for skipped in &prepared.skipped {
            println!(
                "Skipped {} {}: {}",
                skipped.key.method, skipped.key.path, skipped.reason
            );
        }
        println!("Next: evidencectl source mock generate --openapi <file>");
    }))?;
    Ok(ExitCode::SUCCESS)
}

fn serve_materialized(
    checked: CheckedPlan,
    address: SocketAddr,
    authorization: Option<Zeroizing<String>>,
) -> Result<ExitCode> {
    server::validate_numeric_loopback_addr(address)?;
    let snapshot = server::RouteSnapshot::new(checked.routes, authorization)?;
    let route_count = snapshot.route_count();
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("starting source mock runtime")?;
    runtime.block_on(server::serve_foreground(snapshot, address, move |ready| {
        println!(
            "Source mock ready: mode=materialized origin=http://{} served={} skipped=0",
            ready.local_addr, route_count
        );
    }))?;
    Ok(ExitCode::SUCCESS)
}

fn generate(args: GenerateArgs) -> Result<ExitCode> {
    if args.config.is_some() {
        if args.seed.is_some() || args.as_of.is_some() {
            return Err(argument_refusal(
                "evidence.mock.generate-config-flags",
                "generate --config uses the stored generation settings",
                "Remove --seed and --as-of; the plan's generation settings apply.",
            ));
        }
        if args.operation.is_some() {
            return append_generated_case(args);
        }
        return generate_missing(args);
    }
    generate_initial(args)
}

fn generate_initial(args: GenerateArgs) -> Result<ExitCode> {
    let root = project_root(args.project.as_deref())?;
    let selected = args
        .operation
        .as_deref()
        .map(openapi::parse_operation)
        .transpose()?;
    let project_openapi = if args.openapi.is_none() {
        Some(project_openapi(&root)?)
    } else {
        None
    };
    let openapi_relative = match args.openapi.as_deref() {
        Some(path) => normal_relative(path, "--openapi")?,
        None => project_openapi
            .as_ref()
            .expect("project OpenAPI was loaded")
            .0
            .clone(),
    };
    let output = args
        .output
        .as_deref()
        .map(|path| normal_relative(path, "--output"))
        .transpose()?
        .unwrap_or_else(|| PathBuf::from(DEFAULT_CONFIG));
    let bytes = match project_openapi {
        Some((_, bytes)) => bytes,
        None => files::read_confined(
            &root,
            &openapi_relative,
            registry_evidence_authoring::layout::MAX_OPENAPI_BYTES,
            "OpenAPI document",
        )?,
    };
    let prepared = prepare_with_datasets(
        &root,
        &openapi_relative,
        &bytes,
        "OpenAPI document",
        selected.as_ref(),
    )?;
    let overrides = parse_path_parameters(&args.path_parameters)?;
    let seed = args.seed.unwrap_or(openapi::DEFAULT_SEED);
    let as_of = args.as_of.unwrap_or_else(default_as_of);
    let mut plan_operations = Vec::new();
    let mut publications = Vec::new();
    let mut total_counts = generator::GenerationCounts::default();

    for operation in prepared.operations.iter().filter(|operation| {
        selected.as_ref().is_none_or(|selected| {
            selected.method == operation.key.method && selected.path == operation.key.path
        })
    }) {
        let parameters = if selected.is_some() && !overrides.is_empty() {
            overrides.clone()
        } else {
            operation.witness_parameters().with_context(|| {
                format!(
                    "cannot scaffold {} {}; pass --operation and the required --path-parameter flags",
                    operation.key.method, operation.key.path
                )
            })?
        };
        let request_parameters = operation.plan_parameters(&parameters)?;
        let (generated, body) = prepared.generate(operation, &parameters, seed, as_of)?;
        if args.explain {
            print_explanations(&generated.inference);
        }
        total_counts.explicit += generated.counts.explicit;
        total_counts.inferred += generated.counts.inferred;
        total_counts.format += generated.counts.format;
        total_counts.generic += generated.counts.generic;
        let case_name = args.case.clone().unwrap_or_else(|| {
            if parameters.is_empty() {
                "default".to_owned()
            } else {
                "sample".to_owned()
            }
        });
        let body_path = case_body_path(&operation.key, &case_name);
        publications.push(PublicationFile::new(&body_path, body));
        plan_operations.push(PlanOperation {
            method: operation.key.method.clone(),
            path: operation.key.path.clone(),
            operation_id: operation.operation_id.clone(),
            response: PlanResponse {
                status: plan::ResponseStatus::new(200).context("the mock response status")?,
                media_type: "application/json".to_owned(),
            },
            cases: vec![PlanCase {
                name: case_name,
                request: PlanRequest {
                    path_parameters: request_parameters,
                },
                body: body_path.to_string_lossy().into_owned(),
            }],
        });
    }

    let config_name = output
        .file_name()
        .context("--output must name a config inside a mock directory")?;
    let config_reference = relative_reference(
        output.parent().unwrap_or_else(|| Path::new(".")),
        &openapi_relative,
    )?;
    let plan = MockPlan {
        openapi: config_reference,
        openapi_digest: Some(Digest::from_bytes(prepared.normalized_digest)),
        generation: Some(GenerationSettings {
            contract: generator::GENERATOR_CONTRACT.to_owned(),
            seed: plan::Seed::new(seed).context("--seed must be at most 9007199254740991")?,
            as_of: as_of.to_string(),
            datasets: prepared
                .datasets
                .iter()
                .map(|(identifier, dataset)| {
                    (identifier.clone(), Digest::from_bytes(dataset.digest))
                })
                .collect(),
        }),
        operations: plan_operations,
    };
    publications.push(PublicationFile::new(config_name, plan::render_plan(&plan)?));
    let published = files::publish_initial_tree(&root.join(&output), &publications)?;
    for path in published {
        println!(
            "Created {}",
            output
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
                .display()
        );
    }
    println!(
        "Generated synthetic values: explicit={} inferred={} format={} generic={}",
        total_counts.explicit, total_counts.inferred, total_counts.format, total_counts.generic
    );
    if args.explain {
        println!(
            "Generator contract={} faker={} format={} inference={}",
            generator::GENERATOR_CONTRACT,
            generator::FAKER_REGISTRY_ID,
            generator::FORMAT_REGISTRY_ID,
            infer::INFERENCE_REGISTRY_ID
        );
    }
    Ok(ExitCode::SUCCESS)
}

fn generate_missing(args: GenerateArgs) -> Result<ExitCode> {
    let root = project_root(args.project.as_deref())?;
    let config = normal_relative(
        args.config
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_CONFIG)),
        "--config",
    )?;
    let mut checked = load_checked_plan(&root, &config, true)?;
    if checked.missing.is_empty() {
        println!("Mock plan is complete; no body was created.");
        return Ok(ExitCode::SUCCESS);
    }
    let generation = restore_generation_inputs(&root, &config, &mut checked)?;
    let as_of = generation.as_of_date()?;
    let config_dir = root.join(config.parent().unwrap_or_else(|| Path::new(".")));
    let mut publications = Vec::new();
    let mut explanations = Vec::new();
    for (operation_index, case_index) in checked.missing {
        let plan_operation = &checked.plan.operations[operation_index];
        let case = &plan_operation.cases[case_index];
        let key = OperationKey {
            method: plan_operation.method.clone(),
            path: plan_operation.path.clone(),
        };
        let operation = checked
            .prepared
            .operation(&key)
            .context("configured operation is no longer compatible")?;
        let raw = operation.authored_parameters(&case.request.path_parameters)?;
        let (generated, body) =
            checked
                .prepared
                .generate(operation, &raw, generation.seed.get(), as_of)?;
        explanations.extend(generated.inference);
        publications.push(PublicationFile::new(&case.body, body));
    }
    let published = files::publish_missing(&config_dir, &publications)?;
    for path in published {
        println!(
            "Created {}",
            config
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
                .display()
        );
    }
    if args.explain {
        println!(
            "Generator contract={} faker={} format={} inference={}",
            generator::GENERATOR_CONTRACT,
            generator::FAKER_REGISTRY_ID,
            generator::FORMAT_REGISTRY_ID,
            infer::INFERENCE_REGISTRY_ID
        );
        print_explanations(&explanations);
    }
    Ok(ExitCode::SUCCESS)
}

fn append_generated_case(args: GenerateArgs) -> Result<ExitCode> {
    let root = current_root()?;
    let config = normal_relative(
        args.config
            .as_deref()
            .expect("append mode requires --config"),
        "--config",
    )?;
    let case_name = args
        .case
        .as_deref()
        .context("generate --config with --operation also needs --case")?;
    let selected = openapi::parse_operation(
        args.operation
            .as_deref()
            .expect("append mode requires --operation"),
    )?;
    let original = files::read_confined(&root, &config, plan::MAX_PLAN_BYTES as u64, "mock plan")?;
    let mut checked = load_checked_plan(&root, &config, false)?;
    let generation = restore_generation_inputs(&root, &config, &mut checked)?;
    let parameters = parse_path_parameters(&args.path_parameters)?;
    let operation = checked
        .prepared
        .operation(&selected)
        .context("selected operation is not present in the materialized plan")?;
    let request_parameters = operation.plan_parameters(&parameters)?;
    let (generated, body) = checked.prepared.generate(
        operation,
        &parameters,
        generation.seed.get(),
        generation.as_of_date()?,
    )?;
    let body_path = case_body_path(&selected, case_name);

    let plan_operation = checked
        .plan
        .operations
        .iter_mut()
        .find(|operation| operation.method == selected.method && operation.path == selected.path)
        .context("selected operation is not present in the materialized plan")?;
    plan_operation.cases.push(PlanCase {
        name: case_name.to_owned(),
        request: PlanRequest {
            path_parameters: request_parameters,
        },
        body: body_path.to_string_lossy().into_owned(),
    });
    let replacement = plan::render_plan(&checked.plan)?;
    let config_directory = root.join(config.parent().unwrap_or_else(|| Path::new(".")));
    files::ensure_confined_absent(&config_directory, &body_path)?;
    let recovery = files::replace_confined(&root, &config, &original, &replacement)?;
    let publication = PublicationFile::new(&body_path, body);
    let published = files::publish_missing(&config_directory, &[publication]).with_context(|| {
        format!(
            "the case was added to the config but its body was not created; the previous config is preserved at {}; rerun generate --config to complete it",
            recovery.display()
        )
    })?;

    println!("Updated {}", config.display());
    println!("Preserved previous config at {}", recovery.display());
    for path in published {
        println!(
            "Created {}",
            config
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(path)
                .display()
        );
    }
    println!(
        "Generated synthetic values: explicit={} inferred={} format={} generic={}",
        generated.counts.explicit,
        generated.counts.inferred,
        generated.counts.format,
        generated.counts.generic
    );
    if args.explain {
        println!(
            "Generator contract={} faker={} format={} inference={}",
            generator::GENERATOR_CONTRACT,
            generator::FAKER_REGISTRY_ID,
            generator::FORMAT_REGISTRY_ID,
            infer::INFERENCE_REGISTRY_ID
        );
        print_explanations(&generated.inference);
    }
    Ok(ExitCode::SUCCESS)
}

fn restore_generation_inputs(
    root: &Path,
    config: &Path,
    checked: &mut CheckedPlan,
) -> Result<GenerationSettings> {
    let generation = checked
        .plan
        .generation
        .clone()
        .context("generate --config needs retained generation metadata")?;
    if checked.plan.openapi_digest.is_none() {
        bail!("generate --config needs a retained openapiDigest");
    }
    let openapi_relative = files::resolve_openapi_reference(root, config, &checked.plan.openapi)?;
    let openapi_bytes = files::read_confined(
        root,
        &openapi_relative,
        registry_evidence_authoring::layout::MAX_OPENAPI_BYTES,
        "configured OpenAPI document",
    )?;
    let (loaded, undeclared) =
        load_referenced_datasets(root, &openapi_relative, &openapi_bytes, &checked.prepared)?;
    if !undeclared.is_empty() {
        bail!("a configured response recipe references an undeclared dataset");
    }
    let actual_digests = loaded
        .iter()
        .map(|(identifier, dataset)| (identifier.clone(), Digest::from_bytes(dataset.digest)))
        .collect::<BTreeMap<_, _>>();
    if actual_digests != generation.datasets {
        bail!("generation.datasets does not match the current referenced dataset bytes");
    }
    checked.prepared.datasets = loaded;
    Ok(generation)
}

/// What corrects a mock plan that is refused.
const PLAN_ACTION: &str = "Correct the mock plan, the OpenAPI description it names, or its response bodies as the message says, then rerun evidencectl source mock check.";

fn check(args: CheckArgs, format: OutputFormat) -> Result<ExitCode> {
    let root = project_root(args.project.as_deref())?;
    let config = normal_relative(
        args.config
            .as_deref()
            .unwrap_or_else(|| Path::new(DEFAULT_CONFIG)),
        "--config",
    )?;
    let base = args.project.as_deref().unwrap_or_else(|| Path::new(""));
    let checked = load_checked_plan(&root, &config, false)
        .map_err(|error| plan_refusal(error, &config, base))?;
    let mut warnings = checked.warnings;
    warnings.set_files_checked(1);
    let warnings = authored::rebase(warnings, base);
    if args.deny_warnings && warnings.warning_count() > 0 {
        return Err(warnings.into());
    }
    match format {
        OutputFormat::Human => {
            println!(
                "Mock plan valid: operations={} cases={}",
                checked.plan.operations.len(),
                checked.routes.len()
            );
            if !warnings.is_empty() {
                print!("{}", warnings.render_human());
            }
        }
        OutputFormat::Json => report::print(&report::success(
            "source mock check",
            "valid",
            json!({
                "config": base.join(&config),
                "operations": checked.plan.operations.len(),
                "cases": checked.routes.len(),
                "diagnostics": warnings.to_json_value(),
            }),
        ))?,
    }
    Ok(ExitCode::SUCCESS)
}

/// A refusal located at one member of the mock plan. Its message is a fixed
/// sentence plus schema-derived pointers, never a value or path the plan
/// holds.
#[derive(Debug)]
struct PlanMemberFault {
    pointer: String,
    message: String,
}

impl std::fmt::Display for PlanMemberFault {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{}: {}", self.pointer, self.message)
    }
}

impl std::error::Error for PlanMemberFault {}

/// The refusal a mock plan check raised, as the report of every problem it
/// found, each file named from `base`, the project path as given. The
/// reader's own report is kept; any other refusal is one diagnostic naming
/// the plan. An operational failure is returned unchanged.
fn plan_refusal(error: anyhow::Error, config: &Path, base: &Path) -> anyhow::Error {
    let found = if let Some(found) = authored::report_in(&error) {
        found.clone()
    } else if let Some(fault) = error.downcast_ref::<PlanMemberFault>() {
        let mut found = Report::new(vec![authored::file_diagnostic(
            Severity::Error,
            "evidence.mock-plan.invalid",
            None,
            &config.to_string_lossy(),
            &fault.pointer,
            &fault.message,
            PLAN_ACTION,
        )]);
        found.set_files_checked(1);
        found
    } else if error
        .chain()
        .any(|cause| cause.downcast_ref::<std::io::Error>().is_some())
    {
        return error;
    } else {
        let mut found = Report::new(vec![authored::file_diagnostic(
            Severity::Error,
            "evidence.mock-plan.invalid",
            None,
            &config.to_string_lossy(),
            "",
            &error.to_string(),
            PLAN_ACTION,
        )]);
        found.set_files_checked(1);
        found
    };
    authored::rebase(found, base).into()
}

struct CheckedPlan {
    plan: MockPlan,
    /// The warnings the reader reported on the plan.
    warnings: Report,
    prepared: openapi::PreparedOpenApi,
    routes: Vec<server::RouteSpec>,
    missing: Vec<(usize, usize)>,
}

fn load_checked_plan(root: &Path, config: &Path, allow_missing: bool) -> Result<CheckedPlan> {
    // One byte past the reader's limit, so an oversized plan is refused by
    // the reader the way every other configuration file is.
    let bytes = files::read_confined(root, config, plan::MAX_PLAN_BYTES as u64 + 1, "mock plan")?;
    let (plan, warnings) = plan::parse_plan_reporting(&config.to_string_lossy(), &bytes)?;
    let openapi_bytes = files::read_openapi_reference(root, config, &plan.openapi)?;
    let mut prepared = openapi::discover(&openapi_bytes, "configured OpenAPI document", None)?;
    let configured_operations = plan
        .operations
        .iter()
        .map(|operation| (operation.method.clone(), operation.path.clone()))
        .collect::<BTreeSet<_>>();
    if let Some(digest) = plan.openapi_digest {
        let actual = prepared.normalized_digest_for(&configured_operations)?;
        if digest.as_bytes() != &actual {
            bail!("openapiDigest does not match the configured operation surface");
        }
    }
    prepared.operations.retain(|operation| {
        configured_operations.contains(&(operation.key.method.clone(), operation.key.path.clone()))
    });
    let config_dir = root.join(config.parent().unwrap_or_else(|| Path::new(".")));
    let mut routes = Vec::new();
    let mut missing = Vec::new();
    for (operation_index, plan_operation) in plan.operations.iter().enumerate() {
        let key = OperationKey {
            method: plan_operation.method.clone(),
            path: plan_operation.path.clone(),
        };
        let operation = prepared.operation(&key).context(
            "configured operation is not a compatible GET 200 application/json operation",
        )?;
        for (case_index, case) in plan_operation.cases.iter().enumerate() {
            operation.authored_parameters(&case.request.path_parameters)?;
            match files::read_confined(
                &config_dir,
                Path::new(&case.body),
                files::MAX_MOCK_BODY_BYTES,
                "mock response body",
            ) {
                Ok(body) => {
                    let value = parse_json_strict(&body)
                        .map_err(|_| anyhow!("mock response body is not strict JSON"))?;
                    if let Err(failure) = generator::validate_value(&operation.schema, &value) {
                        let instance =
                            serde_json::to_string(if failure.instance_pointer.is_empty() {
                                "/"
                            } else {
                                &failure.instance_pointer
                            })
                            .expect("string serialization cannot fail");
                        let schema = serde_json::to_string(if failure.schema_pointer.is_empty() {
                            "/"
                        } else {
                            &failure.schema_pointer
                        })
                        .expect("string serialization cannot fail");
                        return Err(PlanMemberFault {
                            pointer: format!(
                                "/operations/{operation_index}/cases/{case_index}/body"
                            ),
                            message: format!(
                                "the response body failed the operation's response schema \
                                 (rule {} at instance {instance}, schema {schema})",
                                failure.rule,
                            ),
                        }
                        .into());
                    }
                    let expanded =
                        plan::expand_path(&plan_operation.path, &case.request.path_parameters)
                            .context("configured case path parameters are invalid")?;
                    routes.push(server::RouteSpec::json(expanded, body));
                }
                Err(_error) if allow_missing && path_is_absent(&config_dir.join(&case.body))? => {
                    missing.push((operation_index, case_index));
                }
                Err(error) => return Err(error),
            }
        }
    }
    if !allow_missing && !missing.is_empty() {
        bail!("mock plan has missing response bodies");
    }
    Ok(CheckedPlan {
        plan,
        warnings,
        prepared,
        routes,
        missing,
    })
}

fn path_is_absent(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(true),
        Err(error) => Err(error).context("inspecting missing mock response body"),
    }
}

/// A refusal of an argument combination clap cannot express, reported as a
/// diagnostic with a code and the next step.
fn argument_refusal(code: &str, message: &str, fix: &str) -> anyhow::Error {
    Report::new(vec![Diagnostic::error(code, "", message, fix)]).into()
}

fn parse_path_parameters(arguments: &[String]) -> Result<BTreeMap<String, String>> {
    let mut parameters = BTreeMap::new();
    for argument in arguments {
        let (name, value) = argument.split_once('=').ok_or_else(|| {
            argument_refusal(
                "evidence.mock.path-parameter-form",
                "--path-parameter must use NAME=VALUE",
                "Write each --path-parameter as NAME=VALUE, such as person_id=person-123.",
            )
        })?;
        if name.is_empty()
            || value.is_empty()
            || parameters
                .insert(name.to_owned(), value.to_owned())
                .is_some()
        {
            return Err(argument_refusal(
                "evidence.mock.path-parameter-names",
                "--path-parameter names and values must be non-empty, and each name unique",
                "Give each path template parameter one non-empty NAME=VALUE.",
            ));
        }
    }
    Ok(parameters)
}

fn case_body_path(key: &OperationKey, case_name: &str) -> PathBuf {
    use sha2::{Digest as _, Sha256};

    let label = key
        .path
        .split('/')
        .filter(|segment| !segment.is_empty() && !segment.starts_with('{'))
        .map(|segment| {
            segment
                .chars()
                .map(|character| {
                    let lowered = character.to_ascii_lowercase();
                    if lowered.is_ascii_lowercase() || lowered.is_ascii_digit() {
                        lowered
                    } else {
                        '-'
                    }
                })
                .collect::<String>()
        })
        .collect::<Vec<_>>()
        .join("-");
    let identity = Sha256::digest(format!("{}\0{}", key.method, key.path));
    let operation = format!(
        "{}-{}-{}",
        key.method.to_ascii_lowercase(),
        if label.is_empty() { "root" } else { &label },
        &hex::encode(identity)[..8]
    );
    let case_digest = Sha256::digest(case_name.as_bytes());
    PathBuf::from("cases").join(operation).join(format!(
        "{}-{}.json",
        case_name,
        &hex::encode(case_digest)[..8]
    ))
}

fn relative_reference(from_directory: &Path, target: &Path) -> Result<String> {
    let from = normal_components(from_directory)?;
    let target = normal_components(target)?;
    let common = from
        .iter()
        .zip(&target)
        .take_while(|(left, right)| left == right)
        .count();
    let mut output = PathBuf::new();
    for _ in common..from.len() {
        output.push("..");
    }
    for component in &target[common..] {
        output.push(component);
    }
    output
        .to_str()
        .filter(|value| !value.is_empty())
        .map(str::to_owned)
        .context("OpenAPI path cannot be represented relative to the config")
}

fn normal_components(path: &Path) -> Result<Vec<String>> {
    let mut components = Vec::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::Normal(component) => components.push(
                component
                    .to_str()
                    .context("mock paths must be UTF-8")?
                    .to_owned(),
            ),
            _ => bail!("mock paths must stay beneath the selected project root"),
        }
    }
    Ok(components)
}

fn normal_relative(path: &Path, label: &str) -> Result<PathBuf> {
    let components = normal_components(path).with_context(|| format!("validating {label}"))?;
    if components.is_empty() {
        bail!("{label} must name a project-relative file");
    }
    Ok(components.iter().collect())
}

fn current_root() -> Result<PathBuf> {
    std::env::current_dir().context("reading the current directory")
}

fn project_root(project: Option<&Path>) -> Result<PathBuf> {
    match project {
        Some(project) => {
            let metadata =
                fs::symlink_metadata(project).context("inspecting the project directory")?;
            if metadata.file_type().is_symlink() || !metadata.is_dir() {
                bail!("the project directory must be a plain directory");
            }
            Ok(project.to_path_buf())
        }
        None => current_root(),
    }
}

fn default_as_of() -> NaiveDate {
    NaiveDate::parse_from_str(openapi::DEFAULT_AS_OF, "%Y-%m-%d").expect("valid default date")
}

fn prepare_with_datasets(
    root: &Path,
    openapi_relative: &Path,
    bytes: &[u8],
    origin: &str,
    selected: Option<&OperationKey>,
) -> Result<openapi::PreparedOpenApi> {
    let mut prepared = openapi::discover(bytes, origin, selected)?;
    let (datasets, undeclared) =
        load_referenced_datasets(root, openapi_relative, bytes, &prepared)?;
    prepared.isolate_undeclared_datasets(&undeclared, selected)?;
    prepared.datasets = datasets;
    Ok(prepared)
}

fn load_referenced_datasets(
    root: &Path,
    openapi_relative: &Path,
    bytes: &[u8],
    prepared: &openapi::PreparedOpenApi,
) -> Result<(
    BTreeMap<String, generator::ReferenceDataset>,
    BTreeSet<String>,
)> {
    use registry_evidence_authoring::openapi::openapi::Spec;
    use sha2::{Digest as _, Sha256};

    const MAX_DATASET_BYTES: u64 = 4 * 1024 * 1024;
    const MAX_DATASET_ROWS: usize = 10_000;
    const MAX_DATASET_FIELDS: usize = 256;

    let text = std::str::from_utf8(bytes).context("OpenAPI document must be UTF-8")?;
    let spec = Spec::parse(text, "OpenAPI document")?;
    let mut declarations = BTreeMap::new();
    if let Some(hint) = spec.mock_hint() {
        let root_hint = hint
            .as_object()
            .context("root x-evidencectl-mock must be an object")?;
        if root_hint.keys().any(|key| key != "datasets") {
            bail!("root x-evidencectl-mock contains an unknown field");
        }
        let datasets = root_hint
            .get("datasets")
            .map(|datasets| {
                datasets
                    .as_object()
                    .context("x-evidencectl-mock.datasets must be an object")
            })
            .transpose()?
            .cloned()
            .unwrap_or_default();
        if datasets.len() > plan::MAX_DATASETS {
            bail!("x-evidencectl-mock.datasets exceeds its entry limit");
        }
        for (identifier, declaration) in datasets {
            if registry_platform_yaml::LocalId::new(identifier.as_str()).is_err() {
                bail!("a mock dataset has an invalid local identifier");
            }
            let declaration = declaration
                .as_object()
                .context("each mock dataset declaration must be an object")?;
            if declaration.len() != 1 || !declaration.contains_key("path") {
                bail!("each mock dataset declaration must contain only path");
            }
            let path = declaration
                .get("path")
                .and_then(Value::as_str)
                .context("mock dataset path must be a string")?;
            declarations.insert(
                identifier,
                normal_relative(Path::new(path), "dataset path")?,
            );
        }
    }

    let referenced = prepared.referenced_dataset_ids()?;
    let openapi_parent = openapi_relative.parent().unwrap_or_else(|| Path::new("."));
    let mut loaded = BTreeMap::new();
    let mut undeclared = BTreeSet::new();
    for identifier in referenced {
        let Some(declared) = declarations.get(&identifier) else {
            undeclared.insert(identifier);
            continue;
        };
        let relative = openapi_parent.join(declared);
        let raw = files::read_confined(root, &relative, MAX_DATASET_BYTES, "mock dataset")?;
        let value =
            parse_json_strict(&raw).map_err(|_| anyhow!("mock dataset is not strict JSON"))?;
        let rows = value
            .as_array()
            .filter(|rows| !rows.is_empty() && rows.len() <= MAX_DATASET_ROWS)
            .context("mock dataset must be a bounded non-empty array")?
            .iter()
            .map(|row| {
                let row = row
                    .as_object()
                    .filter(|row| row.len() <= MAX_DATASET_FIELDS)
                    .context("every mock dataset row must be a bounded object")?;
                Ok(row.clone())
            })
            .collect::<Result<Vec<_>>>()?;
        loaded.insert(
            identifier,
            generator::ReferenceDataset {
                digest: Sha256::digest(&raw).into(),
                rows,
            },
        );
    }
    Ok((loaded, undeclared))
}

struct ProjectSourceBinding {
    address: SocketAddr,
    routes: BTreeMap<(String, String), String>,
}

/// Refuse a pack OpenAPI document whose bytes are not the ones the pack pins,
/// naming both digests so the author can copy the new pin after review.
fn check_openapi_digest(path: &str, bytes: &[u8], pinned: &str) -> Result<()> {
    let actual = registry_platform_config::sha256_uri(bytes);
    if actual != pinned {
        bail!(
            "pack OpenAPI document {path} does not match its pinned digest: the pack pins {pinned} but the file has {actual}; after reviewing the change, update the pin in the pack document to {actual}"
        );
    }
    Ok(())
}

fn project_openapi(root: &Path) -> Result<(PathBuf, Vec<u8>)> {
    let project_bytes = files::read_confined(
        root,
        Path::new(project::PROJECT_FILE),
        registry_evidence_authoring::layout::MAX_SOURCE_ARTIFACT_BYTES,
        "Evidence project",
    )?;
    let project = project::read_project(project::PROJECT_FILE, &project_bytes)?.value;
    let mut documents = BTreeMap::new();
    for source in project.sources.values() {
        let pack_relative = PathBuf::from(format!("adapter-packs/{}/pack.yaml", source.pack.id));
        let pack_bytes = files::read_confined(
            root,
            &pack_relative,
            registry_evidence_authoring::layout::MAX_SOURCE_ARTIFACT_BYTES,
            "reviewed Adapter pack",
        )?;
        let document = registry_platform_yaml::Reader::new(pack_relative.to_string_lossy())
            .scan(&pack_bytes)
            .map_err(|_| anyhow!("Adapter pack must be one bounded YAML or JSON document"))?
            .context("Adapter pack must not be empty")?
            .to_json_value();
        // A pack drafted from no OpenAPI document, such as the synthetic
        // starter, has no contract for a mock to serve.
        let Some(reference) = document.get("openApi") else {
            continue;
        };
        let path = reference
            .get("path")
            .and_then(Value::as_str)
            .context("pack openApi path must be text")?;
        let digest = reference
            .get("digest")
            .and_then(Value::as_str)
            .context("pack openApi digest must be text")?;
        let relative = pack_relative
            .parent()
            .expect("pack path has a parent")
            .join(normal_relative(Path::new(path), "pack openApi")?);
        let bytes = files::read_confined(
            root,
            &relative,
            registry_evidence_authoring::layout::MAX_OPENAPI_BYTES,
            "pack OpenAPI document",
        )?;
        check_openapi_digest(path, &bytes, digest)?;
        documents.insert(relative, bytes);
    }
    if documents.is_empty() {
        bail!(
            "no Source pack pins an OpenAPI document to mock; draft one with `evidencectl source suggest`, or pass --openapi FILE"
        );
    }
    if documents.len() != 1 {
        bail!("project source mock requires exactly one pack-owned OpenAPI document");
    }
    Ok(documents.into_iter().next().expect("one document"))
}

fn project_source_binding(
    root: &Path,
    prepared: &openapi::PreparedOpenApi,
) -> Result<ProjectSourceBinding> {
    let project_bytes = files::read_confined(
        root,
        Path::new(project::PROJECT_FILE),
        registry_evidence_authoring::layout::MAX_SOURCE_ARTIFACT_BYTES,
        "Evidence project",
    )?;
    let project = project::read_project(project::PROJECT_FILE, &project_bytes)?.value;
    let target_path = Path::new("local-target.yaml");
    let target_bytes = files::read_confined(
        root,
        target_path,
        registry_evidence_authoring::layout::MAX_SOURCE_ARTIFACT_BYTES,
        "local Evidence target",
    )
    .context(
        "project mock serve needs local-target.yaml with the Source's numeric-loopback connection",
    )?;
    let target = target::read_target("local-target.yaml", &target_bytes)?.value;
    if target.project != project.project.id {
        bail!("local-target.yaml must name the EvidenceProject being served");
    }

    let operation_keys = prepared
        .operations
        .iter()
        .map(|operation| (operation.key.method.as_str(), operation.key.path.as_str()))
        .collect::<BTreeSet<_>>();
    let mut addresses = BTreeSet::new();
    let mut routes = BTreeMap::new();
    for source in project.sources.values() {
        let connection = target
            .connections
            .get(&source.connection)
            .with_context(|| {
                format!(
                    "local-target.yaml needs connection `{}` for an applicable HTTP Source",
                    source.connection
                )
            })?;
        for send in crate::normalized::source_route_operations(root, source)? {
            if send.component != "http" {
                continue;
            }
            let method = send
                .http_method
                .as_deref()
                .context("applicable HTTP pack send requires httpMethod")?;
            // A pack send writes its path parameters as `{{name}}`; the
            // OpenAPI operation and the served route write them as `{name}`.
            let source_path = send
                .path
                .as_deref()
                .context("applicable HTTP pack send requires a static path")?
                .replace("{{", "{")
                .replace("}}", "}");
            let source_path = source_path.as_str();
            let Some(operation) = select_project_operation(&operation_keys, method, source_path)
            else {
                continue;
            };
            let endpoint = connection
                .endpoints
                .iter()
                .find(|(id, _)| id.as_str() == send.endpoint)
                .map(|(_, binding)| binding)
                .with_context(|| {
                    format!(
                        "connection `{}` needs endpoint `{}` for its selected pack route",
                        source.connection, send.endpoint
                    )
                })?;
            addresses.insert(loopback_origin_address(endpoint.origin.as_str())?);
            let key = (operation.0.to_owned(), operation.1.to_owned());
            if routes
                .insert(key, source_path.to_owned())
                .is_some_and(|existing| existing != source_path)
            {
                bail!("applicable project Sources disagree on the served request path");
            }
        }
    }
    if addresses.len() != 1 {
        bail!("applicable project Sources must use one numeric-loopback target connection origin")
    }
    let address = addresses
        .into_iter()
        .next()
        .context("project has no applicable HTTP Source and target connection")?;
    Ok(ProjectSourceBinding { address, routes })
}

fn select_project_operation<'a>(
    operation_keys: &BTreeSet<(&'a str, &'a str)>,
    method: &str,
    source_path: &str,
) -> Option<(&'a str, &'a str)> {
    if let Some(exact) = operation_keys
        .iter()
        .copied()
        .find(|candidate| candidate.0 == method && candidate.1 == source_path)
    {
        return Some(exact);
    }
    operation_keys
        .iter()
        .copied()
        .filter(|candidate| {
            candidate.0 == method
                && source_path
                    .strip_suffix(candidate.1)
                    .is_some_and(|prefix| prefix.starts_with('/') && prefix.len() > 1)
        })
        .max_by_key(|candidate| candidate.1.len())
}

fn loopback_origin_address(origin: &str) -> Result<SocketAddr> {
    let url = url::Url::parse(origin).context("parsing project source baseUrl")?;
    if url.scheme() != "http"
        || url.username() != ""
        || url.password().is_some()
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
    {
        bail!("project mock sources must use a plain numeric-loopback HTTP origin");
    }
    let ip = match url.host() {
        Some(url::Host::Ipv4(ip)) => IpAddr::V4(ip),
        Some(url::Host::Ipv6(ip)) => IpAddr::V6(ip),
        _ => bail!("project mock sources must use a numeric-loopback host"),
    };
    let port = url
        .port()
        .context("project mock source origin needs a non-zero port")?;
    let address = SocketAddr::new(ip, port);
    server::validate_numeric_loopback_addr(address)
}

fn print_explanations(explanations: &[generator::ExplainedInference]) {
    for explanation in explanations {
        let pointer = if explanation.schema_pointer.is_empty() {
            "/"
        } else {
            &explanation.schema_pointer
        };
        let decision = &explanation.decision;
        let pointer = serde_json::to_string(pointer).expect("string serialization cannot fail");
        let property = serde_json::to_string(&decision.property_key)
            .expect("string serialization cannot fail");
        if decision.selected() {
            println!(
                "Inference pointer={} property={} rule={} score={} generator={}",
                pointer,
                property,
                decision.rule_id.unwrap_or("none"),
                decision.score.unwrap_or(0),
                decision
                    .recipe
                    .map(infer::InferredRecipe::id)
                    .unwrap_or_else(|| "generic".to_owned())
            );
        } else if let Some(fallback) = decision.fallback {
            println!(
                "Inference pointer={} property={} fallback={}",
                pointer,
                property,
                fallback.label()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_changed_openapi_document_names_the_digest_to_pin_after_review() {
        let pinned = registry_platform_config::sha256_uri(b"openapi: 3.1.0\n");
        let actual = registry_platform_config::sha256_uri(b"openapi: 3.1.1\n");

        check_openapi_digest("openapi/provider.yaml", b"openapi: 3.1.0\n", &pinned)
            .expect("the pinned bytes pass");
        let error = check_openapi_digest("openapi/provider.yaml", b"openapi: 3.1.1\n", &pinned)
            .expect_err("changed bytes are refused");
        assert_eq!(
            error.to_string(),
            format!(
                "pack OpenAPI document openapi/provider.yaml does not match its pinned digest: the pack pins {pinned} but the file has {actual}; after reviewing the change, update the pin in the pack document to {actual}"
            )
        );
    }

    #[test]
    fn path_parameter_refusals_are_diagnostics_with_a_code_and_a_fix() {
        for (arguments, code) in [
            (
                vec!["person_id".to_owned()],
                "evidence.mock.path-parameter-form",
            ),
            (vec!["a=".to_owned()], "evidence.mock.path-parameter-names"),
            (
                vec!["a=1".to_owned(), "a=2".to_owned()],
                "evidence.mock.path-parameter-names",
            ),
        ] {
            let error = parse_path_parameters(&arguments).expect_err("refused");
            let report = authored::report_in(&error).expect("a diagnostic report");
            let diagnostic = &report.diagnostics()[0];
            assert_eq!(diagnostic.code, code);
            assert!(!diagnostic.suggested_action.is_empty());
        }
    }

    #[test]
    fn project_sources_prefer_exact_then_longest_operation_suffix() {
        let operations = BTreeSet::from([
            ("GET", "/people/{id}"),
            ("GET", "/v1/people/{id}"),
            ("POST", "/v1/people/{id}"),
        ]);

        assert_eq!(
            select_project_operation(&operations, "GET", "/v1/people/{id}"),
            Some(("GET", "/v1/people/{id}"))
        );
        assert_eq!(
            select_project_operation(&operations, "GET", "/v1/v1/people/{id}"),
            Some(("GET", "/v1/people/{id}"))
        );
    }
}
