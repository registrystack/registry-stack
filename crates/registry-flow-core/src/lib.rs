// SPDX-License-Identifier: Apache-2.0
//! Native Registry Flow sources and deterministic execution.
//!
//! The only input to an execution is a checked plan, an admitted start projection,
//! and authoritative replies for this run. Neither timers nor an empty response
//! imply an outcome. The caller owns identity, persistence and dispatch.
pub mod authoring;
mod callers;
mod check;
mod composition;
mod limits;
pub use composition::{
    Callable, CallersV2, Composition, ExampleEvent, ExampleV2, Import, PrivateSource, ProcessV2,
    ProjectV2, Return, ReturnField,
};
pub use limits::Bounds;
mod decision;
pub mod evidence;
mod execute;
pub mod export;
pub mod external;
mod fields;
mod imports;
mod inspect;
pub mod local;
mod model;
mod native;
pub mod nested;
mod occurrence;
pub mod owner_review;
pub mod proposal;
pub mod recovery;
pub use occurrence::{Change, Completion, Execution, Frame, Intent, Occurrence, Resend, Stimulus};
mod package;
mod requirements;
pub use requirements::Requirements;
mod review;
pub mod scaffold;
pub mod schedule;
#[cfg(feature = "schema")]
pub mod schema;
pub mod script;
pub mod simulation;
mod summary;
pub mod target;
pub mod templates;
pub use summary::{OwnerSummary, ProcessSummary};
mod work;
mod xml;
pub use work::Work;

pub use decision::{Decision, Rule};
pub use execute::{Progress, TestReport};
pub use model::*;
pub use native::{
    load, load_sources, verify_provider, Project, EXAMPLE_FORMAT, EXAMPLE_V2_FORMAT,
    PROJECT_FORMAT, PROJECT_V2_FORMAT, PROVIDER_FORMAT, PROVIDER_V2_FORMAT,
};
pub use package::verify;
pub use review::{Review, BASELINE_NOTE};

use registry_platform_yaml::{Diagnostic as Finding, Source};
use serde::Serialize;

/// Keep detailed authoring failures off the success path of every checked operation.
pub type Diagnostic = Box<DiagnosticData>;

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "Diagnostic")
)]
#[serde(rename_all = "camelCase")]
pub struct DiagnosticData {
    #[serde(flatten)]
    pub finding: Box<Finding>,
    pub object_id: String,
    pub field: String,
    pub file: String,
    pub examples: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub mapping: Option<Box<authoring::MappingAdvice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub affected: Option<Box<std::collections::BTreeSet<String>>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<Box<serde_json::Value>>,
}

impl std::ops::Deref for DiagnosticData {
    type Target = Finding;
    fn deref(&self) -> &Finding {
        &self.finding
    }
}

impl From<Finding> for Diagnostic {
    fn from(finding: Finding) -> Self {
        Box::new(DiagnosticData {
            object_id: finding.artifact.clone().unwrap_or_default(),
            file: finding
                .source
                .as_ref()
                .map(|s| s.file.clone())
                .unwrap_or_default(),
            field: finding.path.clone(),
            finding: Box::new(finding),
            examples: Vec::new(),
            mapping: None,
            affected: None,
            counterexample: None,
        })
    }
}

impl DiagnosticData {
    fn position(mut self: Box<Self>, pos: roxmltree::TextPos) -> Diagnostic {
        self.finding.source = Some(Source {
            file: self.file.clone(),
            line: Some(pos.row as usize),
            column: Some(pos.col as usize),
        });
        self
    }

    fn at(mut self: Box<Self>, file: &str) -> Diagnostic {
        self.file = file.into();
        self.finding
            .source
            .get_or_insert(Source {
                file: String::new(),
                line: None,
                column: None,
            })
            .file = file.into();
        self.finding.artifact = match file.rsplit('.').next() {
            Some("bpmn") => Some("BPMN"),
            Some("dmn") => Some("DMN"),
            Some("json") if file.starts_with("examples/") => Some(EXAMPLE_FORMAT.kind),
            Some("json") if file.starts_with("contracts/requests/") => {
                Some(native::JSON_SCHEMA.kind)
            }
            Some("json") if file.starts_with("contracts/providers/") => Some(PROVIDER_FORMAT.kind),
            _ if file == "flow.yaml" => Some(PROJECT_FORMAT.kind),
            _ => None,
        }
        .map(String::from);
        self
    }
}

fn problem(code: &str, field: &str, message: &str, fix: &str) -> Diagnostic {
    let path = if field.is_empty() {
        String::new()
    } else {
        format!("/{}", field.replace('.', "/"))
    };
    let mut d = Diagnostic::from(Finding::error(format!("flow.{code}"), path, message, fix));
    d.object_id = field.split('.').next().unwrap_or_default().into();
    d.field = field.into();
    d
}
type Checked<T> = Result<T, Diagnostic>;
pub type Errors = Vec<Diagnostic>;
