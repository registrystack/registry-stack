//! Native source lifecycle commands. The importer owns artifact comparison
//! and transactions; this module validates complete candidates and reports
//! target revisions returned by the ordinary compiler and runtime.

use std::{
    collections::{BTreeMap, BTreeSet},
    io::Write,
    path::{Path, PathBuf},
    process::ExitCode,
};

use anyhow::{bail, Context as _, Result};
use clap::{Args, Subcommand};
use registry_platform_config::DeclaredPosture;
use serde_json::{json, Value};

use crate::{authoring, build, source_import, source_mock, suggest, OutputFormat};

#[derive(Debug, Subcommand)]
pub(crate) enum SourceCommand {
    /// Suggest source configuration from an OpenAPI document.
    Suggest(suggest::SuggestArgs),
    /// Generate, inspect, and serve a local synthetic source API.
    #[command(subcommand)]
    Mock(source_mock::MockCommand),
    /// Compare complete local source exports with the editable project.
    Diff(SourceImportArgs),
    /// Import complete local source exports after compiler validation.
    Import(SourceImportArgs),
    /// Update previously imported source exports after compiler validation.
    Update(SourceImportArgs),
    /// Fork one installed source into ordinary maintained authored files.
    Detach(SourceDetachArgs),
}

#[derive(Debug, Args)]
pub(crate) struct SourceImportArgs {
    /// Complete local export directory; repeat once per directory to pass shared owners together.
    #[arg(long = "export", value_name = "DIR", required = true)]
    pub(crate) exports: Vec<PathBuf>,
    /// Evidence project directory; defaults to the current directory.
    ///
    /// This command needs an editable project containing evidence.yaml and its
    /// named Derivation assets.
    #[arg(value_name = "PROJECT", default_value = ".")]
    pub(crate) project: PathBuf,
    /// Closed versioned file choosing keep, adopt, or an explicitly resolved file.
    #[arg(long)]
    pub(crate) resolutions: Option<PathBuf>,
    /// Complete target used by the compiler to compare actual definition revisions.
    #[arg(long)]
    pub(crate) target: Option<PathBuf>,
    /// Compare linked lookup destinations with this earlier local target. Requires --target.
    #[arg(long, requires = "target", value_name = "FILE")]
    pub(crate) previous_target: Option<PathBuf>,
    /// Declared posture: development or production. Unset means production.
    #[arg(long, value_name = "POSTURE")]
    pub(crate) posture: Option<String>,
}

#[derive(Debug, Args)]
pub(crate) struct SourceDetachArgs {
    /// Installed source to fork into ordinary maintained authored files.
    pub(crate) source_id: String,
    /// Evidence project directory; defaults to the current directory.
    ///
    /// This command needs an editable project containing evidence.yaml and its
    /// named Derivation assets.
    #[arg(value_name = "PROJECT", default_value = ".")]
    pub(crate) project: PathBuf,
}

pub(crate) fn run(
    command: SourceCommand,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
) -> Result<ExitCode> {
    match command {
        SourceCommand::Suggest(args) => suggest::run(suggest::SourceCommand::Suggest(args), format),
        SourceCommand::Mock(command) => source_mock::run(command, format),
        SourceCommand::Diff(args) => diff(args, format, declared),
        SourceCommand::Import(args) => apply(args, "source import", format, declared),
        SourceCommand::Update(args) => apply(args, "source update", format, declared),
        SourceCommand::Detach(args) => detach(args),
    }
}

fn diff(
    args: SourceImportArgs,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
) -> Result<ExitCode> {
    review(
        args.into_import_args(),
        false,
        &mut std::io::stdout().lock(),
        Emit {
            command: "source diff",
            format,
            declared,
        },
    )
}

fn apply(
    args: SourceImportArgs,
    command: &'static str,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
) -> Result<ExitCode> {
    review(
        args.into_import_args(),
        true,
        &mut std::io::stdout().lock(),
        Emit {
            command,
            format,
            declared,
        },
    )
}

/// How one review reports: the command path its JSON report names, and the
/// output format.
#[derive(Clone, Copy)]
struct Emit {
    command: &'static str,
    format: OutputFormat,
    declared: Option<DeclaredPosture>,
}

fn review(
    args: source_import::ImportArgs,
    apply: bool,
    output: &mut impl Write,
    emit: Emit,
) -> Result<ExitCode> {
    review_with_revisions_in_format(args, apply, output, emit, |project, target| {
        let declared = emit
            .declared
            .context("source target validation requires a declared posture")?;
        build::validated_question_revisions(project, target, declared)
    })
}

fn review_with_revisions_in_format(
    args: source_import::ImportArgs,
    apply: bool,
    output: &mut impl Write,
    emit: Emit,
    mut target_revisions: impl FnMut(&Path, &Path) -> Result<BTreeMap<String, String>>,
) -> Result<ExitCode> {
    let format = emit.format;
    let lock = source_import::ProjectLock::acquire(&args.project)
        .with_context(|| format!("locking editable project {}", args.project.display()))?;
    let resolutions = source_import::read_resolutions(args.resolutions.as_deref())?;
    let mut candidate = source_import::prepare(&lock, &args.exports, &resolutions)?;
    let mut report =
        serde_json::to_value(candidate.report()).context("encoding source comparison")?;
    let validation_kind = if args.target.is_some() {
        "target"
    } else {
        "structural"
    };
    if !candidate.report().conflicts.is_empty() {
        report["validation"] = json!({"kind": validation_kind, "status": "conflict"});
        if apply {
            print_report_before_error(output, &report, format)?;
            bail!("source candidate has unresolved conflicts; choose keep, adopt, or an explicit resolved file");
        }
        print_report(output, &report, emit, "conflict")?;
        return Ok(ExitCode::SUCCESS);
    }

    let mut next_revisions = None;
    let validation = candidate.validate(|project| {
        authoring::validate_source_artifact_graph(project)?;
        if let Some(target) = args.target.as_deref() {
            next_revisions = Some(target_revisions(project, target)?);
        }
        Ok(())
    });
    // Keep the validator's field-specific error if the same defect also
    // prevents a preview. Failure to read the candidate or a requested
    // target must never permit an update.
    let validation =
        match candidate.lookup_reviews(args.target.as_deref(), args.previous_target.as_deref()) {
            Ok(reviews) => {
                if !reviews.is_empty() {
                    report["lookupReview"] = Value::Array(reviews);
                }
                validation
            }
            Err(error) => validation.and(Err(error)),
        };
    if let Err(error) = validation {
        report["validation"] = json!({"kind": validation_kind, "status": "failed"});
        if format == OutputFormat::Json
            && report.get("lookupReview").is_some()
            && !crate::operational_cause(&error)
        {
            // Keep the refusal and the outbound fields together in one envelope.
            report["diagnostics"] = if let Some(found) = crate::authored::report_in(&error) {
                found.to_json_value()
            } else if let Some(refusal) = error.downcast_ref::<authoring::AuthoredDiagnostic>() {
                registry_platform_yaml::Report::new(vec![crate::authored::compiler_diagnostic(
                    refusal,
                )])
                .to_json_value()
            } else {
                json!([{"severity":"error","code":"evidencectl.domain-refusal","artifact":"evidencectl",
                    "path":"$","message":"The linked lookup failed candidate validation.",
                    "suggestedAction":"Review the reported fields and bindings, then run evidencectl check for the selected project and target."}])
            };
            let refused = crate::report::refused(emit.command, "domain-refusal", report);
            writeln!(
                output,
                "{}",
                crate::report::render_with_posture(&refused, emit.declared)
            )?;
            output.flush()?;
            return Ok(ExitCode::from(crate::report::DOMAIN_REFUSAL_EXIT));
        }
        print_report_before_error(output, &report, format)?;
        return Err(error);
    }
    report["validation"] = json!({"kind": validation_kind, "status": "passed"});
    if let (Some(target), Some(next)) = (args.target.as_deref(), next_revisions) {
        if let Some(reviews) = report.get_mut("lookupReview").and_then(Value::as_array_mut) {
            for review in reviews {
                review["examples"] = if review["project"]["uses"]
                    .as_array()
                    .is_some_and(|uses| uses.iter().any(|entry| entry["hasFixture"] == true))
                {
                    json!("target-check-passed")
                } else {
                    json!("no-linked-fixtures")
                };
            }
        }
        let previous = target_revisions(&args.project, target);
        report["target"] = json!(target);
        report["previousValidation"] = if previous.is_ok() {
            json!({"status": "passed"})
        } else {
            // Initial import may complete a question whose source did not yet
            // exist. Failed old compilation is not an invented old revision.
            json!({"status": "unavailable", "reason": "current-project-not-buildable-with-target"})
        };
        report["definitionRevisions"] = revision_changes(previous.ok().as_ref(), &next);
    }
    if apply {
        if let Err(error) = candidate.apply(&lock) {
            report["application"] = json!("failed");
            print_report_before_error(output, &report, format)?;
            return Err(error);
        }
        report["application"] = json!("accepted");
    }
    let status = if apply { "applied" } else { "complete" };
    print_report(output, &report, emit, status)?;
    Ok(ExitCode::SUCCESS)
}

#[cfg(test)]
fn review_with_revisions(
    args: source_import::ImportArgs,
    apply: bool,
    output: &mut impl Write,
    target_revisions: impl FnMut(&Path, &Path) -> Result<BTreeMap<String, String>>,
) -> Result<ExitCode> {
    review_with_revisions_in_format(
        args,
        apply,
        output,
        Emit {
            command: "source diff",
            format: OutputFormat::Human,
            declared: None,
        },
        target_revisions,
    )
}

fn print_report_before_error(
    output: &mut impl Write,
    report: &Value,
    format: OutputFormat,
) -> Result<()> {
    if format == OutputFormat::Human {
        write_pretty(output, report)?;
    }
    Ok(())
}

/// Write the comparison report: indented JSON for a human run, or the shared
/// one-line envelope under `--format json`.
fn print_report(output: &mut impl Write, report: &Value, emit: Emit, status: &str) -> Result<()> {
    match emit.format {
        OutputFormat::Human => write_pretty(output, report),
        OutputFormat::Json => {
            let report = crate::report::success(emit.command, status, report.clone());
            writeln!(
                output,
                "{}",
                crate::report::render_with_posture(&report, emit.declared)
            )
            .context("writing source comparison report")?;
            output.flush().context("flushing source comparison report")
        }
    }
}

fn write_pretty(output: &mut impl Write, report: &Value) -> Result<()> {
    use serde::ser::{SerializeMap as _, Serializer as _};
    // A JSON Value sorts keys. Put the owner review before the file inventory.
    let members = report
        .as_object()
        .context("source comparison report must be an object")?;
    let mut serializer = serde_json::Serializer::pretty(&mut *output);
    let mut object = serializer.serialize_map(Some(members.len()))?;
    if let Some(review) = members.get("lookupReview") {
        object.serialize_entry("lookupReview", review)?;
    }
    for (key, value) in members {
        if key != "lookupReview" {
            object.serialize_entry(key, value)?;
        }
    }
    object.end().context("writing source comparison report")?;
    writeln!(output).context("finishing source comparison report")?;
    output.flush().context("flushing source comparison report")
}

fn revision_changes(
    previous: Option<&BTreeMap<String, String>>,
    next: &BTreeMap<String, String>,
) -> Value {
    let ids: BTreeSet<_> = previous
        .into_iter()
        .flat_map(BTreeMap::keys)
        .chain(next.keys())
        .collect();
    Value::Array(
        ids.into_iter()
            .map(|id| {
                let before = previous.and_then(|revisions| revisions.get(id));
                let after = next.get(id);
                let change = if previous.is_none() {
                    "previous-unavailable"
                } else if before == after {
                    "unchanged"
                } else if before.is_none() {
                    "added"
                } else if after.is_none() {
                    "removed"
                } else {
                    "changed"
                };
                json!({"requirement": id, "previous": before, "next": after, "change": change})
            })
            .collect(),
    )
}

fn detach(args: SourceDetachArgs) -> Result<ExitCode> {
    let args = args.into_detach_args();
    let lock = source_import::ProjectLock::acquire(&args.project)
        .with_context(|| format!("locking editable project {}", args.project.display()))?;
    source_import::detach(&lock, &args.source_id)?;
    println!(
        "Detached source `{}` into ordinary authored files in {}",
        args.source_id,
        args.project.display()
    );
    Ok(ExitCode::SUCCESS)
}

impl SourceImportArgs {
    fn into_import_args(self) -> source_import::ImportArgs {
        source_import::ImportArgs {
            exports: self.exports,
            project: self.project,
            resolutions: self.resolutions,
            target: self.target,
            previous_target: self.previous_target,
        }
    }
}

impl SourceDetachArgs {
    fn into_detach_args(self) -> source_import::DetachArgs {
        source_import::DetachArgs {
            source_id: self.source_id,
            project: self.project,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_platform_yaml::Reader;
    use sha2::{Digest as _, Sha256};
    use std::fs;

    const EXTRACT_ONE: &str = r#"fn lookup(exchange) {
    let response = exchange.body;
    if response.type_of() != "map" || !response.contains("matched") { throw "source_protocol_error"; }
    if response["matched"] == false { return #{lookup: "no-match"}; }
    #{lookup: "matched", facts: #{matched: response["matched"]}}
} // one
"#;
    const EXTRACT_TWO: &str = r#"fn lookup(exchange) {
    let response = exchange.body;
    if response.type_of() != "map" || !response.contains("matched") { throw "source_protocol_error"; }
    if response["matched"] == false { return #{lookup: "no-match"}; }
    #{lookup: "matched", facts: #{matched: response["matched"]}}
} // two
"#;

    fn digest_uri(bytes: &[u8]) -> String {
        format!("sha256:{}", hex::encode(Sha256::digest(bytes)))
    }

    fn lookup_script(fact: &str, marker: &str) -> String {
        format!(
            "fn lookup(exchange) {{\n    let response = exchange.body;\n    if response.type_of() != \"map\" || !response.contains({fact:?}) {{ throw \"source_protocol_error\"; }}\n    #{{lookup: \"matched\", facts: #{{{fact}: response[{fact:?}]}}}}\n}} // {marker}\n"
        )
    }

    fn pack_artifacts(
        id: &str,
        version: &str,
        script: &str,
        facts: &str,
    ) -> BTreeMap<String, String> {
        let inputs = serde_json::to_string_pretty(&json!({
            "type":"object","additionalProperties":false,"required":["value"],
            "properties":{"value":{"type":"string","minLength":1,"maxLength":128}}
        }))
        .unwrap();
        let facts = Reader::new("facts-schema.yaml")
            .scan(facts.as_bytes())
            .expect("scan the facts schema fixture")
            .expect("facts schema document")
            .to_json_value();
        let facts = serde_json::to_string_pretty(&facts).unwrap();
        let pack = serde_json::to_string_pretty(&json!({
            "apiVersion":"id.registrystack.org/formats/adapter/pack/v1alpha1",
            "kind":"AdapterPack","id":id,"version":version,"testedVersions":["test"],
            "endpoints":[{
                "id":"remote","component":"http","authentication":{"type":"none"},
                "attemptTimeoutMilliseconds":1000,"maximumResponseBytes":1024,
                "requestHeaders":["accept"],"responseHeaders":[],
                "operations":[{"id":"lookup","safeUpstream":true}],"testedVersions":["test"]
            }],
            "sourceRoutes":[{
                "id":"lookup","scan":"finite","nextRecovery":"exact-replay","edits":"ordered",
                "evidence":{
                    "inputsSchema":{"path":"schemas/inputs.json","digest":digest_uri(inputs.as_bytes())},
                    "factsSchema":{"path":"schemas/facts.json","digest":digest_uri(facts.as_bytes())},
                    "acquisitionPosture":"record-transformed"
                },
                "steps":[
                    {"setHeader":{"name":"Accept","value":{"constant":"application/json"}}},
                    {"to":{"uri":"http:remote","parameters":{
                        "httpMethod":"GET","path":"/lookup","operation":"lookup",
                        "query":{"code":{"jsonpath":"$.value"}}
                    }}},
                    {"setBody":{"rhai":{"file":"scripts/lookup.rhai","entrypoint":"lookup"}}}
                ]
            }],
            "scripts":[{"path":"scripts/lookup.rhai","digest":digest_uri(script.as_bytes())}],
            "capabilities":{
                "components":["http"],"languages":["constant","jsonpath","rhai"],
                "eips":["setBody","setHeader","to"]
            }
        }))
        .unwrap();
        BTreeMap::from([
            (format!("adapter-packs/{id}/schemas/inputs.json"), inputs),
            (format!("adapter-packs/{id}/schemas/facts.json"), facts),
            (
                format!("adapter-packs/{id}/scripts/lookup.rhai"),
                script.to_owned(),
            ),
            (format!("adapter-packs/{id}/pack.yaml"), pack),
        ])
    }

    fn write_artifacts(root: &Path, artifacts: &BTreeMap<String, String>) {
        for (path, text) in artifacts {
            fs::create_dir_all(root.join(path).parent().unwrap()).unwrap();
            fs::write(root.join(path), text).unwrap();
        }
    }

    fn update_script_pin(pack_path: &Path, script: &[u8]) {
        let mut pack = Reader::new(pack_path.display().to_string())
            .scan(&fs::read(pack_path).unwrap())
            .expect("scan the Adapter pack fixture")
            .expect("Adapter pack document")
            .to_json_value();
        pack["scripts"][0]["digest"] = json!(digest_uri(script));
        fs::write(pack_path, serde_json::to_vec_pretty(&pack).unwrap()).unwrap();
    }

    struct Fixture {
        root: tempfile::TempDir,
        project: PathBuf,
    }
    impl Fixture {
        fn new() -> Self {
            let root = tempfile::tempdir().unwrap();
            let project = root.path().join("project");
            fs::create_dir(&project).unwrap();
            fs::write(
                project.join(registry_evidence_authoring::project::PROJECT_FILE),
                r#"apiVersion: id.registrystack.org/formats/evidence/project/v1alpha1
kind: EvidenceProject
project:
  id: source-command-test
  version: "1"
lookups:
  baseline-reference:
    maximumAggregateBytes: 64
    fields: {value: {type: string, minimumBytes: 1, maximumBytes: 64}}
derivations:
  baseline-derive: {interface: assertion-derive/v1, source: functions/baseline-derive.rhai}
sources:
  baseline:
    pack: {id: baseline-pack, version: '1'}
    route: lookup
    connection: baseline
    acquisitionPosture: record-transformed
    inputs:
      value: {selector: {role: subject, profile: baseline-reference, field: value}}
assertionDefinitions:
  baseline:
    question: Is the synthetic baseline matched?
    semantics: {requirement: "urn:test:requirement:baseline", kind: criterion, evidenceType: "urn:test:evidence:baseline", referenceFrameworks: ["urn:test:framework"]}
    purpose: source-command-test
    grantCeiling: {authorities: [organizational], actorKinds: [service], valueOrigins: [request], audiences: ["urn:test:audience"]}
    subjects: [{role: subject, selectors: [baseline-reference]}]
    acquisition: {source: baseline}
    derive: {derivation: baseline-derive}
    outputs: {matched: {concept: "urn:test:concept:matched", type: boolean}}
    validitySeconds: 60
    subjectBinding: audience-scoped
    representations: [signed-jws]
"#,
            )
            .unwrap();
            write_artifacts(
                &project,
                &pack_artifacts(
                    "baseline-pack",
                    "1",
                    EXTRACT_ONE,
                    "type: object\nrequired: [matched]\nproperties: {matched: {type: boolean}}\nadditionalProperties: false\n",
                ),
            );
            fs::create_dir(project.join("functions")).unwrap();
            fs::write(
                project.join("functions/baseline-derive.rhai"),
                "fn derive(facts, selectors, context) { [#{output: \"matched\", value: facts[\"matched\"]}] }\n",
            )
            .unwrap();
            Self { root, project }
        }

        fn export(&self, name: &str, extract: &str) -> PathBuf {
            self.export_with_facts(
                name,
                extract,
                "type: object\nrequired: [matched]\nproperties: {matched: {type: boolean}}\nadditionalProperties: false\n",
            )
        }

        fn export_with_facts(&self, name: &str, extract: &str, facts: &str) -> PathBuf {
            let root = self.root.path().join(name);
            let version = digest_uri(name.as_bytes());
            let mut artifacts = pack_artifacts("lookup", &version, extract, facts);
            artifacts.insert(
                "sources/lookup.yaml".to_owned(),
                format!("apiVersion: id.registrystack.org/formats/evidence/source/v1alpha1\nkind: EvidenceSource\npack: {{id: lookup, version: {version:?}}}\nroute: lookup\nconnection: remote\ninputs:\n  value: {{selector: {{role: subject, profile: record-code, field: code}}}}\nacquisitionPosture: record-transformed\n"),
            );
            artifacts.insert(
                "selectors/record-code.yaml".to_owned(),
                "apiVersion: id.registrystack.org/formats/evidence/selector/v1alpha1\nkind: EvidenceSelector\nmaximumAggregateBytes: 128\nfields: {code: {type: string, minimumBytes: 1, maximumBytes: 128}}\n".to_owned(),
            );
            write_artifacts(&root, &artifacts);
            fs::write(root.join("source-export.json"), serde_json::to_vec(&json!({
                "apiVersion": source_import::EXPORT_API_VERSION, "kind": source_import::EXPORT_KIND,
                "sourceId": "lookup", "provenance": {"producer": "source-command-test", "revision": name},
                "artifacts": artifacts.iter().map(|(path, text)| json!({"path": path, "digest": digest_uri(text.as_bytes())})).collect::<Vec<_>>()
            })).unwrap()).unwrap();
            root
        }

        fn args(&self, export: PathBuf) -> source_import::ImportArgs {
            source_import::ImportArgs {
                exports: vec![export],
                project: self.project.clone(),
                resolutions: None,
                target: None,
                previous_target: None,
            }
        }
    }

    fn no_target(_: &Path, _: &Path) -> Result<BTreeMap<String, String>> {
        panic!("structural source import must not manufacture a target or invoke its runtime");
    }

    fn parsed(output: &[u8]) -> Value {
        serde_json::from_slice(output).unwrap()
    }

    const HELPER: &str = "fn next_inputs(exchange) {\n    let transfer = exchange.properties.transfer;\n    let input = #{};\n    input[transfer.to] = exchange.body.facts[transfer.from];\n    input\n}\n";

    fn linked_export(fixture: &Fixture, changed: bool) -> PathBuf {
        linked_export_with_query(fixture, changed, None)
    }

    fn linked_export_with_query(fixture: &Fixture, changed: bool, extra: Option<Value>) -> PathBuf {
        let export = fixture.export(if changed { "changed" } else { "linked" }, EXTRACT_ONE);
        let manifest_path = export.join("source-export.json");
        let mut manifest = parsed(&fs::read(&manifest_path).unwrap());
        let pack_path = "adapter-packs/lookup/pack.yaml";
        let mut pack = parsed(&fs::read(export.join(pack_path)).unwrap());
        let helper = if changed {
            format!("{HELPER}// new review required\n")
        } else {
            HELPER.to_owned()
        };
        let pin = digest_uri(helper.as_bytes());
        let helper_path = "adapter-packs/lookup/scripts/follow.rhai";
        fs::write(export.join(helper_path), helper).unwrap();
        pack["scripts"]
            .as_array_mut()
            .unwrap()
            .push(json!({"path":"scripts/follow.rhai","digest":pin}));
        pack["capabilities"]["eips"]
            .as_array_mut()
            .unwrap()
            .extend([json!("handoff"), json!("validate")]);
        let schema = json!({"validateSchema":pack["sourceRoutes"][0]["evidence"]["factsSchema"]});
        let steps = pack["sourceRoutes"][0]["steps"].as_array_mut().unwrap();
        let mut second = steps[1].clone();
        let query = &mut second["to"]["parameters"]["query"];
        query["scope"] = json!({"constant": if changed {"PRIVATE-SCOPE-CANARY"} else {"local"}});
        if let Some(extra) = extra {
            query["originalId"] = extra;
        } else if changed {
            query["originalId"] = json!({"constant":"PRIVATE-SCOPE-CANARY"});
        }
        steps.insert(2, schema.clone());
        steps.push(
            json!({"handoff":{"from":"linked","to":"value","slot":{"query":"code"},
            "helper":{"file":"scripts/follow.rhai","entrypoint":"next_inputs"}}}),
        );
        steps.push(second);
        steps.push(schema);
        steps.push(steps[3].clone());
        let bytes = serde_json::to_vec(&pack).unwrap();
        fs::write(export.join(pack_path), &bytes).unwrap();
        let artifacts = manifest["artifacts"].as_array_mut().unwrap();
        artifacts
            .iter_mut()
            .find(|entry| entry["path"] == pack_path)
            .unwrap()["digest"] = json!(digest_uri(&bytes));
        artifacts.push(json!({"path":helper_path,"digest":pin}));
        fs::write(manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
        export
    }

    #[test]
    fn linked_lookup_review_refuses_an_extra_outgoing_identifier_before_installation() {
        let fixture = Fixture::new();
        let first = linked_export(&fixture, false);
        review_with_revisions(fixture.args(first), true, &mut Vec::new(), no_target).unwrap();
        let next = linked_export_with_query(
            &fixture,
            true,
            Some(json!({"exchangeProperty":"initialId"})),
        );
        let mut output = Vec::new();
        let error = review_with_revisions(fixture.args(next.clone()), true, &mut output, no_target)
            .expect_err("the follow-up has a second dynamic field");
        assert!(error.to_string().contains("handoff"));
        let report = parsed(&output);
        assert_eq!(report["validation"]["status"], "failed");
        let review = &report["lookupReview"][0];
        assert!(review["differences"]
            .to_string()
            .contains("Added read 2 query.originalId"));
        assert!(review["blockers"].to_string().contains("repair"));
        let mut json = Vec::new();
        let status = review_with_revisions_in_format(
            fixture.args(next),
            false,
            &mut json,
            Emit {
                command: "source diff",
                format: OutputFormat::Json,
                declared: None,
            },
            no_target,
        )
        .unwrap();
        assert_eq!(status, ExitCode::from(crate::report::DOMAIN_REFUSAL_EXIT));
        let refused = parsed(&json);
        assert_eq!(refused["ok"], false);
        assert_eq!(refused["lookupReview"][0], *review);
        assert_eq!(refused["diagnostics"][0]["code"], "evidence.pack.handoff");
        assert_eq!(
            fs::read_to_string(
                fixture
                    .project
                    .join("adapter-packs/lookup/scripts/follow.rhai")
            )
            .unwrap(),
            HELPER
        );
    }

    #[test]
    fn an_explicit_previous_target_must_be_read_even_without_a_linked_source() {
        let fixture = Fixture::new();
        let mut args = fixture.args(fixture.export("initial", EXTRACT_ONE));
        let target = fixture.root.path().join("current.yaml");
        let example =
            include_str!("../../../products/evidence/examples/standalone/local-target.yaml");
        fs::write(
            &target,
            example.replace(
                "project: standalone-evidence",
                "project: source-command-test",
            ),
        )
        .unwrap();
        args.target = Some(target);
        args.previous_target = Some(fixture.root.path().join("missing.yaml"));
        let mut output = Vec::new();
        review_with_revisions(args, true, &mut output, |_, _| Ok(BTreeMap::new()))
            .expect_err("an explicitly requested comparison must not be silently ignored");
        assert_eq!(parsed(&output)["validation"]["status"], "failed");
        assert!(!fixture
            .project
            .join(".evidence/source-imports/state.json")
            .exists());
    }

    #[test]
    fn linked_review_preserves_target_validation_errors_and_cannot_skip_a_requested_comparison() {
        for valid in [false, true] {
            let fixture = Fixture::new();
            let mut args = fixture.args(linked_export(&fixture, false));
            args.target = Some(fixture.root.path().join("missing.yaml"));
            let mut output = Vec::new();
            let error = review_with_revisions(args, true, &mut output, |_, _| {
                if valid {
                    Ok(BTreeMap::new())
                } else {
                    bail!("diagnostic from the target validator")
                }
            })
            .expect_err("an unreadable target must never allow an import");
            if !valid {
                assert_eq!(error.to_string(), "diagnostic from the target validator");
            }
            let report = parsed(&output);
            assert_eq!(report["validation"]["status"], "failed");
            assert!(report["changes"].as_array().is_some_and(|c| !c.is_empty()));
            assert!(!fixture
                .project
                .join(".evidence/source-imports/state.json")
                .exists());
        }
    }

    #[test]
    fn linked_lookup_review_compares_only_explicit_target_bindings_without_disclosing_origins() {
        use clap::Parser as _;
        let arguments = [
            "evidencectl",
            "source",
            "diff",
            "--export",
            "export",
            "--previous-target",
            "old.yaml",
        ];
        assert_eq!(
            crate::Cli::try_parse_from(arguments).unwrap_err().kind(),
            clap::error::ErrorKind::MissingRequiredArgument
        );
        let fixture = Fixture::new();
        let export = linked_export(&fixture, false);
        review_with_revisions(
            fixture.args(export.clone()),
            true,
            &mut Vec::new(),
            no_target,
        )
        .unwrap();
        let previous =
            include_str!("../../../products/evidence/examples/standalone/local-target.yaml")
                .replace(
                    "project: standalone-evidence",
                    "project: source-command-test",
                )
                .replace("synthetic-register:", "remote:")
                .replace("register:", "remote:");
        let old = fixture.root.path().join("old.yaml");
        let new = fixture.root.path().join("new.yaml");
        fs::write(&old, &previous).unwrap();
        for (candidate, expected) in [
            (
                previous.replace("127.0.0.1:8081", "127.0.0.1:8050"),
                "address-changed",
            ),
            (
                previous.replace("synthetic-source-token", "replacement-token"),
                "binding-changed",
            ),
            (previous.replace("remote:", "unrelated:"), "missing"),
            (previous, "address-unchanged"),
        ] {
            fs::write(&new, candidate).unwrap();
            let cli = crate::Cli::try_parse_from([
                "evidencectl",
                "source",
                "diff",
                "--export",
                export.to_str().unwrap(),
                "--target",
                new.to_str().unwrap(),
                "--previous-target",
                old.to_str().unwrap(),
                fixture.project.to_str().unwrap(),
            ])
            .unwrap();
            let crate::Command::Source(SourceCommand::Diff(args)) = cli.command else {
                panic!("source diff")
            };
            let mut output = Vec::new();
            review_with_revisions(args.into_import_args(), false, &mut output, |_, _| {
                Ok(BTreeMap::new())
            })
            .unwrap();
            let report = parsed(&output);
            let review = &report["lookupReview"][0];
            assert_eq!(
                review["selectedEnvironment"]["bindings"]["remote"],
                expected
            );
            assert_eq!(review["selectedEnvironment"]["recipient"], "unverified");
            assert_eq!(review["comparison"], "unchanged");
            assert!(!review.to_string().contains("127.0.0.1"));
            assert!(!review.to_string().contains("secret:"));
        }
    }

    #[test]
    fn linked_lookup_review_separates_offline_checks_from_approval_and_compares_exact_assets() {
        let fixture = Fixture::new();
        let first = linked_export(&fixture, false);
        let mut output = Vec::new();
        review_with_revisions(fixture.args(first.clone()), true, &mut output, no_target).unwrap();
        assert!(output.starts_with(b"{\n  \"lookupReview\""));
        let initial = &parsed(&output)["lookupReview"][0];
        assert_eq!(initial["comparison"], "initial");
        assert_eq!(initial["examples"], "not-run");
        assert_eq!(initial["selectedEnvironment"]["recipient"], "unverified");
        assert_eq!(
            initial["project"]["reads"][0]["query"]["code"],
            "input value"
        );
        assert_eq!(
            initial["project"]["handoffs"][0]["helperReview"],
            "exact-copy"
        );
        assert_eq!(initial["project"]["uses"], json!([]));
        assert_eq!(initial["project"]["definitionCoverage"], "no-definition");
        assert_eq!(initial["selectedEnvironment"]["status"], "no-target");
        let mut unchanged = Vec::new();
        review_with_revisions(fixture.args(first), false, &mut unchanged, no_target).unwrap();
        assert_eq!(
            parsed(&unchanged)["lookupReview"][0]["comparison"],
            "unchanged"
        );

        let next = linked_export(&fixture, true);
        let mut output = Vec::new();
        review_with_revisions(fixture.args(next), false, &mut output, no_target).unwrap();
        let report = parsed(&output);
        assert!(!report.to_string().contains("PRIVATE-SCOPE-CANARY"));
        let review = &report["lookupReview"][0];
        assert_eq!(review["comparison"], "changed");
        assert_eq!(review["project"]["handoffs"][0]["helperReview"], "manual");
        let changed = review["differences"].to_string();
        for expected in ["query.scope", "query.originalId", "scripts/follow.rhai"] {
            assert!(changed.contains(expected), "{changed}");
        }
        assert!(review["blockers"].to_string().contains("pack owner"));
        assert!(review["blockers"].to_string().contains("operator"));
        assert!(report["definitionRevisions"].is_null());
    }

    #[test]
    fn connected_source_import_and_diff_work_before_questions_targets_or_credentials_exist() {
        let fixture = Fixture::new();
        let export = fixture.export("first", EXTRACT_ONE);
        let mut output = Vec::new();
        review_with_revisions(fixture.args(export), true, &mut output, no_target).unwrap();
        assert_eq!(
            parsed(&output)["validation"],
            json!({"kind": "structural", "status": "passed"})
        );
        assert_eq!(parsed(&output)["application"], "accepted");
        assert!(!fixture.project.join("secrets").exists());
        assert!(!fixture.project.join("targets").exists());
        assert!(!fixture.project.join("questions").exists());

        let before = fs::read(fixture.project.join(".evidence/source-imports/state.json")).unwrap();
        let next = fixture.export("next", EXTRACT_TWO);
        output.clear();
        review_with_revisions(fixture.args(next), false, &mut output, no_target).unwrap();
        assert_eq!(parsed(&output)["validation"]["status"], "passed");
        assert!(parsed(&output).get("definitionRevisions").is_none());
        assert_eq!(
            fs::read(fixture.project.join(".evidence/source-imports/state.json")).unwrap(),
            before
        );
        assert_eq!(
            fs::read_to_string(
                fixture
                    .project
                    .join("adapter-packs/lookup/scripts/lookup.rhai")
            )
            .unwrap(),
            EXTRACT_ONE
        );
    }

    #[test]
    fn diff_and_apply_refuse_a_next_fact_schema_that_drops_a_fact_a_derivation_reads() {
        let facts = |name: &str| {
            format!(
                "type: object\nrequired: [{name}]\nproperties:\n  {name}: {{type: string, minLength: 1, maxLength: 64}}\nadditionalProperties: false\n"
            )
        };
        let fixture = Fixture::new();
        let first_script = lookup_script("status", "one");
        let first = fixture.export_with_facts("first", &first_script, &facts("status"));
        review_with_revisions(fixture.args(first), true, &mut Vec::new(), no_target).unwrap();
        let project_file = fixture
            .project
            .join(registry_evidence_authoring::project::PROJECT_FILE);
        let project_bytes = fs::read(&project_file).unwrap();
        let mut project: Value = Reader::new(project_file.to_string_lossy().into_owned())
            .scan(&project_bytes)
            .expect("scan EvidenceProject")
            .expect("EvidenceProject document")
            .to_json_value();
        project["derivations"]["record-active-derive"] = json!({"interface":"assertion-derive/v1","source":"functions/record-active-derive.rhai"});
        project["assertionDefinitions"]["record-active"] = json!({
            "question":"Is the record active?",
            "semantics":{"requirement":"urn:test:record-active","kind":"criterion","evidenceType":"urn:test:evidence:record-active","referenceFrameworks":["urn:test:framework"]},
            "purpose":"record-verification",
            "grantCeiling":{"authorities":["organizational"],"actorKinds":["service"],"valueOrigins":["request"],"audiences":["urn:test:audience"]},
            "subjects":[{"role":"subject","selectors":["record-code"]}],
            "acquisition":{"source":"lookup"},
            "derive":{"derivation":"record-active-derive"},
            "outputs":{"active":{"concept":"urn:test:concept:active","type":"boolean"}},
            "validitySeconds":60,
            "subjectBinding":"audience-scoped",
            "representations":["signed-jws"]
        });
        fs::write(
            &project_file,
            serde_json::to_string_pretty(&project).unwrap(),
        )
        .unwrap();
        fs::write(
            fixture.project.join("functions/record-active-derive.rhai"),
            "fn derive(facts, selectors, context) {\n    let status = required(facts[\"status\"], \"status_missing\");\n    [#{output: \"active\", value: status == \"active\"}]\n}\n",
        )
        .unwrap();
        let installed = fs::read(&project_file).unwrap();

        for apply in [false, true] {
            let renamed_script = lookup_script("lifecycle_status", "renamed");
            let renamed =
                fixture.export_with_facts("renamed", &renamed_script, &facts("lifecycle_status"));
            let mut output = Vec::new();
            let error = review_with_revisions(fixture.args(renamed), apply, &mut output, no_target)
                .expect_err("a renamed fact the derivation still reads");
            assert!(
                format!("{error:#}").contains("reads fact `status`"),
                "error was: {error:#}"
            );
            let report = parsed(&output);
            assert_eq!(report["validation"]["status"], "failed");
            assert_eq!(fs::read(&project_file).unwrap(), installed);
            fs::remove_dir_all(fixture.root.path().join("renamed")).unwrap();
        }
    }

    #[test]
    fn diff_and_apply_validate_the_complete_graph_and_report_failure_without_installing_files() {
        for apply in [false, true] {
            let fixture = Fixture::new();
            let malformed = fixture.export("invalid", EXTRACT_ONE);
            let source_path = malformed.join("sources/lookup.yaml");
            let source = fs::read_to_string(&source_path)
                .unwrap()
                .replace("  value:", "  unreviewedValue:");
            fs::write(&source_path, &source).unwrap();
            let manifest_path = malformed.join("source-export.json");
            let mut manifest: Value =
                serde_json::from_slice(&fs::read(&manifest_path).unwrap()).unwrap();
            let artifact = manifest["artifacts"]
                .as_array_mut()
                .unwrap()
                .iter_mut()
                .find(|artifact| artifact["path"] == "sources/lookup.yaml")
                .unwrap();
            artifact["digest"] = json!(digest_uri(source.as_bytes()));
            fs::write(&manifest_path, serde_json::to_vec(&manifest).unwrap()).unwrap();
            let mut output = Vec::new();
            let error =
                review_with_revisions(fixture.args(malformed), apply, &mut output, no_target)
                    .expect_err("the Source input names do not match its checked pack route");
            assert!(
                !output.is_empty(),
                "validation failed before reporting the candidate: {error:#}"
            );
            let report = parsed(&output);
            assert_eq!(report["validation"]["status"], "failed");
            assert!(report["changes"]
                .as_array()
                .unwrap()
                .iter()
                .any(|change| change["path"] == "source-fragments/lookup.json"));
            assert!(!fixture.project.join("sources/lookup.yaml").exists());
            assert!(!fixture
                .project
                .join(".evidence/source-imports/state.json")
                .exists());
        }
    }

    #[test]
    fn repairing_an_unreadable_pack_still_requires_a_valid_candidate() {
        for linked in [false, true] {
            let fixture = Fixture::new();
            let (initial, next) = if linked {
                (
                    linked_export(&fixture, false),
                    linked_export(&fixture, true),
                )
            } else {
                (
                    fixture.export("first", EXTRACT_ONE),
                    fixture.export("next", EXTRACT_TWO),
                )
            };
            review_with_revisions(fixture.args(initial), true, &mut Vec::new(), no_target).unwrap();
            let path = "adapter-packs/lookup/pack.yaml";
            fs::write(fixture.project.join(path), "kind: [").unwrap();
            let baseline = fixture.project.join(".evidence/source-imports/state.json");
            let installed = fs::read(&baseline).unwrap();
            let attempt = |choice: &str, output: &mut Vec<u8>| {
                let resolutions = fixture.root.path().join("resolutions.json");
                fs::write(&resolutions, serde_json::to_vec(&json!({
                    "apiVersion": "id.registrystack.org/formats/evidence/source-resolution/v1alpha1",
                    "kind": "EvidenceSourceResolution",
                    "artifacts": {(path): {"type": choice}}
                })).unwrap()).unwrap();
                let mut args = fixture.args(next.clone());
                args.resolutions = Some(resolutions);
                review_with_revisions(args, true, output, no_target)
            };
            let mut refused = Vec::new();
            attempt("keep", &mut refused).expect_err("the proposed pack is still unreadable");
            assert_eq!(parsed(&refused)["validation"]["status"], "failed");
            assert_eq!(fs::read(&baseline).unwrap(), installed);
            assert_eq!(
                fs::read_to_string(fixture.project.join(path)).unwrap(),
                "kind: ["
            );

            let mut output = Vec::new();
            attempt("adopt", &mut output).unwrap();
            let report = parsed(&output);
            if linked {
                assert_eq!(report["lookupReview"][0]["comparison"], "prior-unavailable");
                assert!(report["lookupReview"][0]["blockers"]
                    .to_string()
                    .contains("review both reads"));
            } else {
                assert!(report.get("lookupReview").is_none());
            }
            assert_eq!(report["application"], "accepted");
            assert_eq!(
                fs::read(fixture.project.join(path)).unwrap(),
                fs::read(next.join(path)).unwrap()
            );
        }
    }

    #[test]
    fn conflicts_print_the_full_report_before_failure_and_explicit_keep_finishes_update() {
        let fixture = Fixture::new();
        let export = fixture.export("first", EXTRACT_ONE);
        review_with_revisions(fixture.args(export), true, &mut Vec::new(), no_target).unwrap();
        let custom = lookup_script("matched", "institution-owned");
        let script_path = fixture
            .project
            .join("adapter-packs/lookup/scripts/lookup.rhai");
        fs::write(&script_path, &custom).unwrap();
        let pack_path = fixture.project.join("adapter-packs/lookup/pack.yaml");
        update_script_pin(&pack_path, custom.as_bytes());
        let next = fixture.export("next", EXTRACT_TWO);
        let resolved_pack = fixture.root.path().join("resolved-pack.json");
        fs::copy(next.join("adapter-packs/lookup/pack.yaml"), &resolved_pack).unwrap();
        update_script_pin(&resolved_pack, custom.as_bytes());
        let mut output = Vec::new();
        assert!(
            review_with_revisions(fixture.args(next.clone()), true, &mut output, no_target)
                .is_err()
        );
        assert_eq!(parsed(&output)["validation"]["status"], "conflict");
        assert_eq!(
            parsed(&output)["conflicts"],
            json!([
                "adapter-packs/lookup/pack.yaml",
                "adapter-packs/lookup/scripts/lookup.rhai"
            ])
        );
        assert_eq!(fs::read_to_string(&script_path).unwrap(), custom);

        let resolutions = fixture.root.path().join("resolutions.json");
        fs::write(&resolutions, serde_json::to_vec(&json!({"apiVersion": "id.registrystack.org/formats/evidence/source-resolution/v1alpha1", "kind": "EvidenceSourceResolution", "artifacts": {
            "adapter-packs/lookup/pack.yaml": {"type": "file", "path": "resolved-pack.json"},
            "adapter-packs/lookup/scripts/lookup.rhai": {"type": "keep"}
        }})).unwrap()).unwrap();
        let mut args = fixture.args(next);
        args.resolutions = Some(resolutions);
        output.clear();
        review_with_revisions(args, true, &mut output, no_target).unwrap();
        assert_eq!(parsed(&output)["application"], "accepted");
        assert_eq!(fs::read_to_string(&script_path).unwrap(), custom);
    }

    #[test]
    fn target_reports_exact_revisions_from_both_compiler_results_under_the_same_named_target() {
        let fixture = Fixture::new();
        let export = fixture.export("first", EXTRACT_ONE);
        review_with_revisions(fixture.args(export), true, &mut Vec::new(), no_target).unwrap();
        let target = fixture.root.path().join("institution-target");
        let mut args = fixture.args(fixture.export("next", EXTRACT_TWO));
        args.target = Some(target.clone());
        let mut output = Vec::new();
        let mut calls = Vec::new();
        // This test pins command-to-compiler routing. The package helper's
        // tests pin configuration revisions; this layer never hashes them.
        review_with_revisions(args, false, &mut output, |project, selected| {
            assert_eq!(selected, target);
            calls.push(project.to_path_buf());
            let revision =
                if fs::read_to_string(project.join("adapter-packs/lookup/scripts/lookup.rhai"))?
                    == EXTRACT_ONE
                {
                    "sha256:before"
                } else {
                    "sha256:after"
                };
            Ok(BTreeMap::from([
                ("urn:test:changed".to_owned(), revision.to_owned()),
                (
                    "urn:test:unrelated".to_owned(),
                    "sha256:unchanged".to_owned(),
                ),
            ]))
        })
        .unwrap();
        assert_eq!(calls.len(), 2);
        assert_ne!(calls[0], fixture.project);
        assert_eq!(calls[1], fixture.project);
        let report = parsed(&output);
        assert_eq!(report["previousValidation"]["status"], "passed");
        assert_eq!(
            report["definitionRevisions"][0],
            json!({"requirement": "urn:test:changed", "previous": "sha256:before", "next": "sha256:after", "change": "changed"})
        );
        assert_eq!(report["definitionRevisions"][1]["change"], "unchanged");
        assert_eq!(
            fs::read_to_string(
                fixture
                    .project
                    .join("adapter-packs/lookup/scripts/lookup.rhai")
            )
            .unwrap(),
            EXTRACT_ONE
        );
    }

    #[test]
    fn unbuildable_prior_target_has_no_fabricated_revision_and_invalid_next_never_applies() {
        for candidate_valid in [false, true] {
            let fixture = Fixture::new();
            let mut args = fixture.args(fixture.export("initial", EXTRACT_ONE));
            args.target = Some(fixture.root.path().join("target"));
            let mut output = Vec::new();
            let result = review_with_revisions(args, true, &mut output, |project, _| {
                if candidate_valid && project != fixture.project {
                    Ok(BTreeMap::from([(
                        "urn:test:question".to_owned(),
                        "sha256:from-runtime".to_owned(),
                    )]))
                } else {
                    bail!("sensitive-diagnostic-canary");
                }
            });
            let report = parsed(&output);
            assert!(!String::from_utf8(output)
                .unwrap()
                .contains("sensitive-diagnostic-canary"));
            if candidate_valid {
                result.unwrap();
                assert_eq!(report["previousValidation"]["status"], "unavailable");
                assert!(report["definitionRevisions"][0]["previous"].is_null());
                assert_eq!(
                    report["definitionRevisions"][0]["change"],
                    "previous-unavailable"
                );
                assert_eq!(
                    report["definitionRevisions"][0]["next"],
                    "sha256:from-runtime"
                );
            } else {
                assert!(result.is_err());
                assert_eq!(report["validation"]["status"], "failed");
                assert!(!fixture.project.join("sources/lookup.yaml").exists());
                assert!(!fixture
                    .project
                    .join(".evidence/source-imports/state.json")
                    .exists());
            }
        }
    }
}
