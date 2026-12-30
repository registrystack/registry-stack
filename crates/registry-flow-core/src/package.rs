// SPDX-License-Identifier: Apache-2.0
use crate::{load_sources, native::read_files, problem, Diagnostic, Errors, Index, Project};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::package::{
    plan_package, verify_package, write_package, PackageErrorKind, PackageLimits,
};
use serde_json::Value;
use std::{io::ErrorKind, path::Path};

const OUTPUT_FIX: &str =
    "Choose a new directory outside the project. From the project directory, try --output ../reviewed.";
const FIX:&str="Rebuild the approved Flow project with flow build and verify its independently approved digest.";
fn error() -> Diagnostic {
    problem(
        "package.invalid",
        "",
        "Package inventory, compiled plan or approved digest mismatch.",
        FIX,
    )
}
fn limits() -> PackageLimits {
    PackageLimits {
        max_files: 515,
        max_file_bytes: 8 * 1_048_576,
        max_total_bytes: 32 * 1_048_576,
        max_depth: 3,
        max_path_bytes: 256,
    }
}

// The package writer can create missing parents. Resolve the nearest existing
// ancestor before it runs. A missing component before `..` makes this ambiguous.
pub(crate) fn check_output(root: &Path, output: &Path) -> Result<(), Errors> {
    let invalid = |error: std::io::Error| {
        vec![problem(
            "package.output",
            "",
            &format!("Cannot resolve the package destination ({}).", error.kind()),
            OUTPUT_FIX,
        )]
    };
    let mut path = std::path::absolute(output).map_err(invalid)?;
    loop {
        match path.canonicalize() {
            Ok(existing) if existing.starts_with(root) => {
                return Err(vec![problem(
                    "package.inside-project",
                    "",
                    "The package would be inside the source project.",
                    OUTPUT_FIX,
                )]);
            }
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == ErrorKind::NotFound && path.file_name().is_some() => {
                path.pop();
            }
            Err(error) => return Err(invalid(error)),
        }
    }
}

impl Project {
    fn files(&self) -> Result<Index<Vec<u8>>, Errors> {
        let mut files = self.sources.clone();
        let plan = serde_json::to_value(&self.plan).map_err(|_may_quote_plan| vec![error()])?;
        files.insert(
            "plan.json".into(),
            canonicalize_json(&plan).map_err(|_may_quote_plan| vec![error()])?,
        );
        Ok(files)
    }
    pub fn digest(&self) -> Result<String, Errors> {
        plan_package(
            Path::new("."),
            &self.files()?,
            Some(&self.plan.project.version),
            &limits(),
            FIX,
        )
        .map_err(|_may_quote_package_paths| vec![error()])
    }
    /// Restore the timezone rules named by an approved package before matching
    /// its digest. A later release brings later rules and keeps the approval.
    /// The digest covers the name, so an altered one matches no approval. Only
    /// the form of the name is checked: no release can list the later ones.
    pub fn with_schedule_rules(mut self, approved: Option<String>) -> Result<Self, Errors> {
        let named = |rules: &String| {
            matches!(rules.as_bytes(), [year @ .., b'a'..=b'z']
                if year.len() == 4 && year.iter().all(u8::is_ascii_digit))
        };
        if approved.is_some() != self.plan.schedule_rules().is_some() || !approved.iter().all(named)
        {
            return Err(vec![error()]);
        }
        if let Some(c) = &mut self.plan.composition {
            c.schedule_rules_revision = approved;
        }
        Ok(self)
    }
    /// Match recompiled sources against an independent approval. Older
    /// packages charged each absolute wait the full execution ceiling. Only
    /// accept that calculation when the entire canonical digest matches.
    pub fn match_digest(mut self, approved: &str) -> Result<Self, Errors> {
        if self.digest()? != approved
            && (self.plan.restore_date_costs().is_none() || self.digest()? != approved)
        {
            return Err(vec![error()]);
        }
        Ok(self)
    }
    pub fn build(&self, directory: impl AsRef<Path>) -> Result<String, Errors> {
        let failures = self.test().diagnostics;
        if !failures.is_empty() {
            return Err(failures);
        }
        let directory = directory.as_ref();
        if let Some(root) = &self.source_root {
            check_output(root, directory)?;
        }
        let result = write_package(
            directory,
            &self.files()?,
            Some(&self.plan.project.version),
            &limits(),
            FIX,
        )
        .map_err(|e| match e.kind() {
            PackageErrorKind::OutputExists => vec![problem(
                "package.output-exists",
                "",
                "The package destination already exists.",
                OUTPUT_FIX,
            )],
            _ => vec![error()],
        })?;
        Ok(result.digest().into())
    }
}

/// Check the disk inventory, then separately compare the plan and all bytes
/// consumed by the reader. A caller must supply the approval independently.
pub fn verify(directory: impl AsRef<Path>, approved_digest: &str) -> Result<Project, Errors> {
    let dir = directory.as_ref();
    let fail = || vec![error()];
    let verified =
        verify_package(dir, &limits(), FIX).map_err(|_may_quote_package_paths| fail())?;
    if verified.digest() != approved_digest {
        return Err(fail());
    }
    let mut files = read_files(dir, true)?;
    let plan = files.remove("plan.json").ok_or_else(fail)?;
    let compiled: Value = serde_json::from_slice(&plan).map_err(|_may_quote_plan| fail())?;
    let rules = compiled["composition"]["scheduleRulesRevision"]
        .as_str()
        .map(String::from);
    let project = load_sources(files)?
        .with_schedule_rules(rules)?
        .match_digest(approved_digest)?;
    if project.files()?.get("plan.json") != Some(&plan) {
        return Err(fail());
    }
    let findings = project.test().diagnostics;
    if !findings.is_empty() {
        return Err(findings);
    }
    Ok(project)
}
