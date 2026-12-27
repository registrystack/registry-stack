// SPDX-License-Identifier: Apache-2.0
mod display;

use clap::{error::ErrorKind, Parser};
use registry_cli_report::{install_panic_hook, json_requested, Identity, Report};
use registry_flow_core::{load, load_sources, verify, Diagnostic, Project};
use registry_flowctl::{command, Action, Cli, Format, Procedure, STARTERS};
use registry_platform_buildinfo::DISPLAY_VERSION;
use registry_platform_yaml::Diagnostic as Finding;
use serde_json::{json, Value};
use std::{
    io::{self, Write},
    path::Path,
    process::ExitCode,
};

const ID: Identity = Identity {
    binary: "flow",
    api_version: "id.registrystack.org/formats/flow/report/v1alpha1",
    kind: "FlowReport",
    version: DISPLAY_VERSION,
};
const ID_V2: &str = "id.registrystack.org/formats/flow/report/v1alpha2";

fn select_report(body: &mut Value, project: &Project) {
    if project.plan.composition.is_some() {
        body["apiVersion"] = json!(ID_V2);
    }
}

fn parent_or_here(path: &Path) -> &Path {
    path.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."))
}

// Keep the original plan serializer byte-compatible with approved packages.
// Only the v1alpha2 report publishes camelCase names for these two limits.
fn report_limits(body: &mut Value) {
    fn normalize(step: &mut Value) {
        if let Some(fields) = step
            .pointer_mut("/local/each")
            .and_then(Value::as_object_mut)
        {
            for (legacy, published) in [
                ("maximum_items", "maximumItems"),
                ("maximum_bytes", "maximumBytes"),
            ] {
                if let Some(value) = fields.remove(legacy) {
                    fields.insert(published.into(), value);
                }
            }
        }
    }
    if let Some(processes) = body
        .pointer_mut("/plan/processes")
        .and_then(Value::as_object_mut)
    {
        for process in processes.values_mut() {
            if let Some(steps) = process["steps"].as_object_mut() {
                steps.values_mut().for_each(normalize);
            }
        }
    }
    if let Some(objects) = body["objects"].as_object_mut() {
        objects.values_mut().for_each(normalize);
    }
}

fn procedure(action: Procedure, body: &mut Value) -> Result<Vec<Diagnostic>, Vec<Diagnostic>> {
    body["apiVersion"] = json!(ID_V2);
    match action {
        Procedure::Export { project, output } => {
            body["digest"] = json!(load(project)?.export_callable(&output)?);
        }
        Procedure::Import {
            project,
            source,
            process,
            alias,
            output,
        } => {
            let root = if project.file_name().is_some_and(|s| s == "flow.yaml") {
                parent_or_here(&project)
            } else {
                project.as_path()
            };
            let draft = Project::import_callable(root, &source, &process, &alias)?;
            let errors = draft.test().diagnostics;
            if !errors.is_empty() {
                return Ok(errors);
            }
            let digest = draft.digest()?;
            let destination = |_: io::Error| {
                vec![Finding::error(
                    "flow.procedure.destination",
                    "",
                    "The proposed project could not be saved.",
                    "Choose a new directory outside the original with a writable parent.",
                )
                .into()]
            };
            let parent = parent_or_here(&output)
                .canonicalize()
                .map_err(destination)?;
            if parent.starts_with(root.canonicalize().map_err(destination)?) {
                return Err(destination(io::ErrorKind::InvalidInput.into()));
            }
            // Atomically reserve a new name. Even an empty existing directory
            // might belong to another project or to a concurrent importer.
            std::fs::create_dir(&output).map_err(destination)?;
            draft.save_sources(&output).map_err(destination)?;
            body["digest"] = json!(digest);
        }
    }
    Ok(Vec::new())
}

fn run(action: Action, body: &mut Value) -> Result<Vec<Diagnostic>, Vec<Diagnostic>> {
    let require_examples = matches!(action, Action::Test { .. });
    let trace = matches!(action, Action::Test { trace: true, .. });
    match action {
        Action::Procedure { action } => procedure(action, body),
        Action::Summary { project, against } => {
            body["apiVersion"] = json!(ID_V2);
            let p = load(project)?;
            let prior = against.map(load).transpose()?;
            body["summary"] = json!(p.plan.owner_summary(prior.as_ref().map(|p| &p.plan)));
            Ok(Vec::new())
        }
        Action::Init {
            directory,
            template,
        } => {
            let prefix = format!("{template}/");
            let files = STARTERS
                .iter()
                .filter_map(|(name, data)| {
                    name.strip_prefix(&prefix)
                        .map(|name| (name.to_string(), data.to_vec()))
                })
                .collect();
            let p = load_sources(files)?;
            select_report(body, &p);
            let errors = p.test().diagnostics;
            if errors.is_empty() {
                p.save_sources(&directory).map_err(|error| {
                    vec![Finding::error(
                        "flow.init.destination",
                        "",
                        format!("The destination could not be created ({}).", error.kind()),
                        "Choose a new or empty writable directory.",
                    )
                    .into()]
                })?;
                body["digest"] = json!(p.digest()?);
            }
            Ok(errors)
        }
        Action::Check { project } | Action::Inspect { project } | Action::Test { project, .. } => {
            body["simulated"] = json!(false);
            let p = load(project)?;
            select_report(body, &p);
            let r = p.test();
            if trace {
                if p.plan.composition.is_none() {
                    return Err(vec![Finding::error(
                        "flow.trace.version",
                        "",
                        "Ordered step traces require v1alpha2 examples.",
                        "Run flow test without --trace for this project.",
                    )
                    .into()]);
                }
                body["trace"] = json!(r.trace);
            }
            body["digest"] = json!(p.digest()?);
            body["plan"] = json!(p.plan);
            body["objects"] = json!(p.objects());
            if p.plan.composition.is_some() {
                report_limits(body);
            }
            body["examples"] = json!(r.examples);
            // Every loaded example is attempted, even if it fails before returning a trace.
            body["simulated"] = json!(!p.examples.is_empty());
            if require_examples && p.examples.is_empty() {
                return Err(vec![Finding::error(
                    "flow.test.no-examples",
                    "",
                    "This project has no examples to simulate.",
                    "Save a FlowExample with invented input and an expected ending in examples/request.json. Run flow test again.",
                )
                .into()]);
            }
            Ok(r.diagnostics)
        }
        Action::Export {
            mapping,
            owner_report,
            output,
            against,
        } => {
            let (digest, comparison) = registry_flow_core::export::export(
                &mapping,
                &owner_report,
                &output,
                against.as_deref(),
            )?;
            body["digest"] = json!(digest);
            body["export"] = json!(comparison);
            Ok(Vec::new())
        }
        Action::Build { project, output } => {
            let p = load(project)?;
            select_report(body, &p);
            body["digest"] = json!(p.build(output)?);
            Ok(Vec::new())
        }
        Action::Verify { directory, digest } => {
            let p = verify(directory, &digest)?;
            select_report(body, &p);
            body["digest"] = json!(p.digest()?);
            Ok(Vec::new())
        }
        Action::Review { project, against } => {
            let p = load(project)?;
            select_report(body, &p);
            body["review"] = json!(p.review(&load(against)?));
            Ok(p.test().diagnostics)
        }
    }
}

fn output(
    json_output: bool,
    command: &str,
    mut body: Value,
    diagnostics: Vec<Diagnostic>,
    exit: u8,
) -> ExitCode {
    if json_output {
        body["command"] = json!(command);
        body["ok"] = json!(exit == 0);
        body["status"] = json!(match exit {
            0 => "complete",
            1 => "domain-refusal",
            2 => "usage-error",
            _ => "operational-failure",
        });
        if body.get("apiVersion").is_none() {
            body["apiVersion"] = json!(ID.api_version);
        }
        body["kind"] = json!(ID.kind);
        // Only Flow's own findings carry process, mapping and simulation context.
        body["diagnostics"] = Value::Array(
            diagnostics
                .iter()
                .map(|d| {
                    if d.code.starts_with("flow.") {
                        json!(d)
                    } else {
                        json!(d.finding)
                    }
                })
                .collect(),
        );
        let report = Report::new(&body, DISPLAY_VERSION).expect("flow report");
        let mut writer = io::stdout().lock();
        if serde_json::to_writer(&mut writer, &report).is_err() || writeln!(writer).is_err() {
            return ExitCode::from(3);
        }
    } else if let Err(e) = render(command, &body, &diagnostics) {
        if e.kind() != io::ErrorKind::BrokenPipe {
            return ExitCode::from(3);
        }
    }
    ExitCode::from(exit)
}
fn render(command: &str, body: &Value, diagnostics: &[Diagnostic]) -> io::Result<()> {
    let mut out = io::stdout().lock();
    if command == "inspect" {
        display::inspect(&mut out, body)?;
    }
    if let Some(summary) = body.get("summary") {
        return display::summary(&mut out, summary);
    }
    if let Some(review) = body.get("review") {
        display::review(&mut out, review)?;
    }
    if let Some(examples) = body["examples"].as_object() {
        for (file, p) in examples {
            writeln!(
                out,
                "{file} (simulated) → {}",
                p["end"].as_str().unwrap_or("waiting")
            )?;
            if let Some(lines) = body["trace"][file].as_array() {
                for line in lines.iter().filter_map(Value::as_str) {
                    writeln!(out, "  {line}")?;
                }
            }
        }
    }
    if let Some(changed) = body["export"]["changed"].as_bool() {
        writeln!(out, "Provider export changed {changed}")?;
        if let Some(keys) = body["export"]["changedOperations"].as_array() {
            for op in keys {
                writeln!(out, "Review operation {op}")?;
            }
        }
    }
    if let Some(digest) = body["digest"].as_str() {
        writeln!(out, "{digest}")?;
    }
    if command == "init" && diagnostics.is_empty() {
        writeln!(
            out,
            "Run flow test in the new project directory to simulate its examples."
        )?;
    }
    for d in diagnostics {
        display::diagnostic(&mut io::stderr().lock(), d)?;
    }
    let report = registry_platform_yaml::Report::new(
        diagnostics
            .iter()
            .map(|d| d.finding.as_ref().clone())
            .collect(),
    );
    writeln!(out, "{}", report.summary())
}

fn main() -> ExitCode {
    let json_output = json_requested(std::env::args_os());
    install_panic_hook(ID, json_output);
    let args = match Cli::try_parse() {
        Ok(args) => args,
        // Clap's built-in help subcommand treats trailing global flags as command names.
        Err(e)
            if json_output
                && (e.kind() == ErrorKind::DisplayHelp
                    || std::env::args_os().skip(1).eq(["help", "--format", "json"])
                    || std::env::args_os().skip(1).eq(["help", "--format=json"])) =>
        {
            let catalog = registry_cli_reference::binary_catalog(command(), DISPLAY_VERSION, None);
            println!("{}", serde_json::to_string(&catalog).unwrap());
            return ExitCode::SUCCESS;
        }
        Err(e) if !json_output || e.kind() == ErrorKind::DisplayVersion => e.exit(),
        Err(_may_quote_argument) => {
            return output(
                true,
                "flow",
                json!({}),
                vec![Finding::error(
                    "flow.cli.usage",
                    "",
                    "The command is incomplete or invalid.",
                    "Run flow help and check the arguments.",
                )
                .into()],
                2,
            )
        }
    };
    let name = match args.action {
        Action::Init { .. } => "init",
        Action::Export { .. } => "export",
        Action::Check { .. } => "check",
        Action::Inspect { .. } => "inspect",
        Action::Test { .. } => "test",
        Action::Summary { .. } => "summary",
        Action::Procedure {
            action: Procedure::Export { .. },
        } => "procedure export",
        Action::Procedure {
            action: Procedure::Import { .. },
        } => "procedure import",
        Action::Build { .. } => "build",
        Action::Verify { .. } => "verify",
        Action::Review { .. } => "review",
    };
    let mut body = json!({});
    let diagnostics = run(args.action, &mut body).unwrap_or_else(|d| d);
    let exit = u8::from(!diagnostics.is_empty());
    output(args.format == Format::Json, name, body, diagnostics, exit)
}
