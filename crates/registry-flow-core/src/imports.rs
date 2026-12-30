// SPDX-License-Identifier: Apache-2.0
//! A portable, offline snapshot of reviewed Flow sources. Rebuild and compare
//! the supplier first. Only the selected procedure's closure enters the plan.
use crate::{
    native::{decode, load_nested, read_files},
    problem, Diagnostic, Errors, Index, Kind, Plan, Project, ProjectV2, PROJECT_V2_FORMAT,
};
use registry_platform_canonical_json::{canonicalize_json, parse_json_strict_within, ParseLimits};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{LocalId, MAXIMUM_DOCUMENT_BYTES};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    collections::BTreeSet,
    fs,
    io::{Read, Write},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Supplier {
    format: String,
    project_digest: String,
    /// Present when the supplier project has a schedule.
    #[serde(default)]
    schedule_rules_revision: Option<String>,
    sources: Index<String>,
}

const FORMAT: &str = "id.registrystack.org/formats/flow/procedure/v1alpha2";
const ROOT: &str = "flow.yaml";
fn invalid(file: &str) -> Diagnostic {
    problem("import.package","imports","The local package, target, alias or provider selection is invalid.",
        "Export a reviewed callable, use an unused local alias and bind its exact provider contracts.").at(file)
}
fn package_io(action: &str, error: std::io::Error) -> Errors {
    vec![problem(
        "import.package",
        "imports",
        &format!("Cannot {action} the procedure package ({}).", error.kind()),
        "Check the source file and choose a new destination in a writable directory.",
    )
    .at(ROOT)]
}
fn encode(v: &Value) -> Result<Vec<u8>, Errors> {
    canonicalize_json(v).map_err(|_may_quote_supplier_sources| vec![invalid(ROOT)])
}

impl Project {
    pub fn export_callable(&self, output: &Path) -> Result<String, Errors> {
        let fail = || vec![invalid(ROOT)];
        if self
            .plan
            .composition
            .as_ref()
            .is_none_or(|c| c.interfaces.is_empty())
        {
            return Err(fail());
        }
        let diagnostics = self.test().diagnostics;
        if !diagnostics.is_empty() {
            return Err(diagnostics);
        }
        if let Some(root) = &self.source_root {
            crate::package::check_output(root, output)?
        }
        let sources = self
            .sources
            .iter()
            .map(|(name, data)| {
                Ok((
                    name.clone(),
                    std::str::from_utf8(data).map_err(|_source_not_utf8| fail())?,
                ))
            })
            .collect::<Result<Index<_>, Errors>>()?;
        let mut package = json!({"format":FORMAT,"projectDigest":self.digest()?,"sources":sources});
        if let Some(rules) = self.plan.schedule_rules() {
            package["scheduleRulesRevision"] = json!(rules);
        }
        let bytes = encode(&package)?;
        if bytes.len() > MAXIMUM_DOCUMENT_BYTES {
            return Err(fail());
        }
        fs::File::create_new(output)
            .and_then(|mut file| file.write_all(&bytes))
            .map_err(|error| package_io("write", error))?;
        Ok(sha256_uri(&bytes))
    }

    /// Construct a new project for review. The caller must choose a new,
    /// empty output directory. Neither source nor an installed pin is changed.
    pub fn import_callable(
        root: &Path,
        source: &Path,
        process: &str,
        alias: &str,
    ) -> Result<Self, Errors> {
        let fail = || vec![invalid(ROOT)];
        LocalId::new(process)
            .and_then(|_| LocalId::new(alias))
            .map_err(|_invalid_process_or_alias| fail())?;
        if !fs::symlink_metadata(source).is_ok_and(|s| s.is_file()) {
            return Err(fail());
        }
        let mut bytes = Vec::new();
        fs::File::open(source)
            .and_then(|f| {
                f.take(MAXIMUM_DOCUMENT_BYTES as u64 + 1)
                    .read_to_end(&mut bytes)
            })
            .map_err(|error| package_io("read", error))?;
        if bytes.len() > MAXIMUM_DOCUMENT_BYTES {
            return Err(fail());
        }
        let mut files = read_files(root, false)?;
        let document =
            decode::<ProjectV2>(ROOT, files.get(ROOT).ok_or_else(fail)?, &PROJECT_V2_FORMAT)?;
        let mut manifest = document.document.to_json_value();
        let file = format!("vendor/{alias}.flowpkg");
        if let Some(previous) = manifest.get("imports").and_then(|v| v.get(alias)) {
            if previous.get("file").and_then(Value::as_str) != Some(&file) {
                return Err(fail());
            }
        } else if files.contains_key(&file) {
            return Err(fail());
        }
        manifest["imports"][alias] =
            json!({"file":file,"digest":sha256_uri(&bytes),"process":process});
        files.insert(file, bytes);
        files.insert(
            ROOT.into(),
            serde_json::to_vec_pretty(&manifest).map_err(|_may_quote_manifest| fail())?,
        );
        crate::load_sources(files)
    }
}

pub(crate) struct Budget {
    bytes: usize,
    packages: usize,
}
impl Default for Budget {
    fn default() -> Self {
        Self {
            bytes: 24 * MAXIMUM_DOCUMENT_BYTES,
            packages: 64,
        }
    }
}

pub(crate) fn resolve(
    plan: &mut Plan,
    files: &Index<Vec<u8>>,
    consumed: &mut BTreeSet<String>,
    used: &mut BTreeSet<String>,
    depth: usize,
    budget: &mut Budget,
) -> Result<(), Errors> {
    let imports = plan.composition.as_ref().unwrap().imports.clone();
    for (alias, import) in imports {
        let file = import.file;
        let fail = || vec![invalid(&file)];
        if depth >= 16
            || !file
                .strip_prefix("vendor/")
                .and_then(|s| s.strip_suffix(".flowpkg"))
                .is_some_and(crate::fields::local)
        {
            return Err(fail());
        }
        let data = files.get(&file).ok_or_else(fail)?;
        consumed.insert(file.clone());
        if sha256_uri(data) != import.digest.as_str() {
            return Err(vec![problem("import.digest",&alias,"The supplier package differs from the reviewed bytes.",
                "Restore the pinned file or review the changed procedure, recipients and outputs before updating its digest.").at(&file)]);
        }
        budget.bytes = budget.bytes.checked_sub(data.len()).ok_or_else(fail)?;
        budget.packages = budget.packages.checked_sub(1).ok_or_else(fail)?;
        let value = parse_json_strict_within(
            data,
            ParseLimits {
                memory: 16 * MAXIMUM_DOCUMENT_BYTES,
                depth: 8,
            },
        )
        .map_err(|_may_quote_supplier_json| fail())?;
        if encode(&value)? != *data {
            return Err(fail());
        }
        let supplier: Supplier =
            serde_json::from_value(value).map_err(|_may_quote_supplier_fields| fail())?;
        if supplier.format != FORMAT {
            return Err(fail());
        }
        let sources = supplier
            .sources
            .into_iter()
            .map(|(k, v)| (k, v.into_bytes()))
            .collect();
        let project = load_nested(sources, depth + 1, budget)?
            .with_schedule_rules(supplier.schedule_rules_revision)
            .and_then(|project| project.match_digest(&supplier.project_digest))
            .map_err(|errors| {
                errors
                    .into_iter()
                    .map(|cause| {
                        problem(
                            "import.package",
                            "imports",
                            &cause.message,
                            "Restore the reviewed file or run flow procedure export on the approved supplier project and review the new digest.",
                        )
                        .at(&file)
                    })
                    .collect::<Errors>()
            })?;
        let from = &project.plan;
        let selected = import.process.as_str();
        let c = from.composition.as_ref().ok_or_else(fail)?;
        let products = c.products.get(selected).ok_or_else(fail)?;
        if products
            .iter()
            .any(|key| from.provider_digests.get(key) != plan.provider_digests.get(key))
        {
            return Err(fail());
        }
        let mut open = vec![selected.to_owned()];
        let mut included = BTreeSet::new();
        let mut scripts = BTreeSet::new();
        let rename = |id: &str| {
            if id == selected {
                alias.clone()
            } else {
                format!("{alias}__{id}")
            }
        };
        while let Some(id) = open.pop() {
            if !included.insert(id.clone()) {
                continue;
            }
            let interface = c.interfaces.get(&id).ok_or_else(fail)?;
            let mut process = from.processes[&id].clone();
            let key = rename(&id);
            if plan.processes.len() >= 64
                || plan.processes.contains_key(&key)
                || LocalId::new(&key).is_err()
            {
                return Err(fail());
            }
            process.id = key.clone();
            process.definition.file = format!("{}#{}", file, process.definition.file);
            for s in process.steps.values_mut() {
                if s.kind == Kind::Call {
                    open.push(s.reference.clone());
                    s.reference = rename(&s.reference);
                } else if let Some(crate::local::Local::Script(id)) = &mut s.local {
                    let name = format!("{alias}__{id}");
                    if scripts.insert(id.clone()) {
                        let target = plan.composition.as_mut().unwrap();
                        if LocalId::new(&name).is_err() || target.scripts.contains_key(&name) {
                            return Err(fail());
                        }
                        let mut script = c.scripts[id.as_str()].clone();
                        script.file = format!("{file}#{}", script.file);
                        let compiled = c.compiled_scripts[id.as_str()].imported(&script.file);
                        target.scripts.insert(name.clone(), script);
                        target
                            .script_pins
                            .insert(name.clone(), c.script_pins[id.as_str()].clone());
                        target.compiled_scripts.insert(name.clone(), compiled);
                    }
                    *id = name;
                } else if s.kind == Kind::Decide || s.kind == Kind::Local && !s.reference.is_empty()
                {
                    let mut d = from.decisions[&s.reference].clone();
                    let name = format!("{alias}__{}", d.id);
                    LocalId::new(&name).map_err(|_invalid_qualified_decision_id| fail())?;
                    d.id = name.clone();
                    d.file = format!("{}#{}", file, d.file);
                    if let Some(prior) = plan.decisions.insert(name.clone(), d.clone()) {
                        if json!(prior) != json!(d) {
                            return Err(fail());
                        }
                    }
                    used.insert(name.clone());
                    s.reference = name;
                }
            }
            let target = plan.composition.as_mut().unwrap();
            target.interfaces.insert(key.clone(), interface.clone());
            target
                .definitions
                .insert(key.clone(), import.digest.to_string());
            plan.processes.insert(key, process);
        }
    }
    Ok(())
}
