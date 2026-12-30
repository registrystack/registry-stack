// SPDX-License-Identifier: Apache-2.0
//! One request over a closed, checked set of files. Only the disk adapter sees the file system.

mod flow;
mod host;
mod index;
mod providers;
#[cfg(test)]
mod query_tests;
mod rhai;
mod schemas;
mod service;
mod types;
mod validation;

use crate::workspace::MAX_INDEXED_PROJECT_BYTES as MAX_BYTES;
use serde_json::{json, Value};
use std::{io::Read, time::Duration};
pub use types::*;

/// Entries in one selection. A service has a source file for each function,
/// beside the files of its projects. `service.yaml` holds at most 1 MiB, so this
/// leaves 128 bytes to declare each function. A caller, a role and a product take
/// about that much. Each project keeps its own smaller document budget.
const MAX_FILES: usize = 8_192;
const MAX_FILE_BYTES: usize = 1024 * 1024;
const MAX_RESULTS: usize = 2_000;
const MAX_INPUT: u64 = 32 * 1024 * 1024;
const MAX_OUTPUT: usize = 4 * 1024 * 1024;
const QUERY_TIMEOUT: Duration = Duration::from_secs(5);

// Discovery and requiredCapabilities describe only the operations linked into this
// build. The protocol schema also defines questions a build can decline.
const OPERATIONS: &[&str] = &[
    "definition",
    "references",
    "completion",
    "hover",
    "symbols",
    "diagnostics",
    "impact",
    "access",
    "schema",
];

fn enabled(product: &str) -> Vec<String> {
    OPERATIONS
        .iter()
        .copied()
        .filter(|operation| match product {
            "flow" => matches!(
                *operation,
                "definition" | "references" | "hover" | "symbols" | "diagnostics" | "schema"
            ),
            "service" | "breg" => true,
            _ => *operation != "access",
        })
        .map(str::to_owned)
        .collect()
}

fn capabilities() -> Vec<&'static str> {
    OPERATIONS
        .iter()
        .copied()
        .chain([
            "disk",
            "snapshot",
            "utf-16",
            "native",
            "service",
            "breg-rhai",
            "flow",
        ])
        .collect()
}

impl Failure {
    fn code(self) -> &'static str {
        match self {
            Self::Invalid => "invalid",
            Self::Incompatible => "incompatible",
            Self::Unavailable => "unavailable",
            Self::Limit => "limit",
            Self::Stale => "stale",
        }
    }

    fn error(self) -> Value {
        let recovery = match self {
            Self::Incompatible => "Select a registry-authoring/v1 build with the required capabilities. Check --authoring-capabilities.",
            Self::Invalid => "Check the request against the registry-authoring/v1 schema and supply the exact admitted bytes and versions.",
            Self::Limit => "Reduce the selection or narrow the question and retry.",
            Self::Unavailable => "Refresh the authorized selection or check the installed tool.",
            Self::Stale => "Refresh the capture and retry with the current source revision.",
        };
        json!({"protocol":PROTOCOL,"build":BUILD,"error":{"code":self.code(),"recovery":recovery}})
    }
}

impl Response {
    fn withhold(&mut self, failure: Failure) {
        self.target = None;
        self.locations.clear();
        self.completions.clear();
        self.diagnostics.clear();
        self.facts.clear();
        self.coverage = Coverage {
            status: if failure == Failure::Stale {
                Status::Stale
            } else {
                Status::Unavailable
            },
            relationships: vec![],
            reasons: vec![failure.code().into()],
        };
    }

    fn finish(&mut self, snapshot: &Snapshot) -> Result<(), Failure> {
        // An ambiguous question may still have safe common completions. None is
        // authoritative enough to carry a destination.
        match self.coverage.status {
            Status::Ambiguous => {
                self.locations.clear();
                self.target = None;
                for item in &mut self.completions {
                    item.target = None;
                }
            }
            Status::Stale | Status::Unavailable => {
                self.locations.clear();
                self.target = None;
                self.completions.clear();
                self.facts.clear();
                self.diagnostics.clear();
            }
            Status::Complete | Status::Partial => {}
        }
        let mut remaining = MAX_RESULTS;
        let mut truncated = false;
        macro_rules! bound {
            ($items:expr) => {{
                if $items.len() > remaining {
                    $items.truncate(remaining);
                    truncated = true;
                }
                remaining -= $items.len();
            }};
        }
        bound!(self.locations);
        bound!(self.completions);
        bound!(self.diagnostics);
        if self.facts.len() > remaining {
            self.facts.truncate(remaining);
            truncated = true;
        }
        if truncated {
            if self.coverage.status == Status::Complete {
                self.coverage.status = Status::Partial;
            }
            self.coverage.reasons.push("truncated".into());
        }
        self.validate_destinations(snapshot)?;
        self.coverage.relationships.sort();
        self.coverage.relationships.dedup();
        self.coverage.reasons.sort();
        self.coverage.reasons.dedup();
        Ok(())
    }
}

fn answer(request: &Request, snapshot: &Snapshot, response: &mut Response) -> Result<(), Failure> {
    snapshot.source(&snapshot.selection)?;
    let product = schemas::product(&snapshot.selection).ok_or(Failure::Unavailable)?;
    let standalone_module = index::is_module(&snapshot.selection);
    response.enabled = if standalone_module {
        vec!["schema".into()]
    } else {
        enabled(product)
    };
    if request
        .expected_revision
        .as_deref()
        .is_some_and(|v| v != response.revision)
    {
        return Err(Failure::Stale);
    }
    request.check_target(snapshot)?;
    if let Some(position) = &request.position {
        position.check(snapshot)?;
    }
    let cursor = request.position.as_ref().map(|point| point.file.as_str());
    let selected_service = product == "service"
        && (cursor == Some(snapshot.selection.as_str())
            || request
                .target
                .as_ref()
                .is_some_and(|t| t.product == "service"));
    if request.operation == Operation::Schema {
        schemas::query(request, snapshot, response)?;
    } else if standalone_module {
        return Err(Failure::Unavailable);
    } else if product == "flow" {
        flow::query(request, snapshot, response)?;
    } else if selected_service {
        service::query(request, snapshot, response)?;
    } else if matches!(product, "breg" | "service")
        && cursor.is_some_and(|path| path.ends_with(".rhai"))
    {
        rhai::query(request, snapshot, response)?;
    } else {
        if product == "service" && request.operation == Operation::Symbols && cursor.is_none() {
            service::query(request, snapshot, response)?;
        }
        index::query(request, snapshot, response)?;
        if matches!(response.coverage.status, Status::Complete | Status::Partial) {
            providers::annotate(snapshot, response)?;
            let register = response
                .target
                .as_ref()
                .is_some_and(|target| target.product == "breg");
            let module_impact = request.operation == Operation::Impact
                && response
                    .target
                    .as_ref()
                    .is_some_and(|target| target.kind == "module");
            if register
                && !module_impact
                && matches!(request.operation, Operation::Impact | Operation::Access)
            {
                service::query(request, snapshot, response)?;
            } else if request.operation == Operation::References
                && (register
                    || product == "breg"
                    || (product == "service"
                        && cursor.is_some_and(|file| schemas::product(file) == Some("breg"))))
            {
                // Some script-only declarations have no native lookup. A complete
                // empty lookup still permits the plan provider to resolve them.
                rhai::query(request, snapshot, response)?;
            }
        }
    }
    if product == "service"
        && request.operation == Operation::References
        && matches!(response.coverage.status, Status::Complete | Status::Partial)
        && response
            .target
            .as_ref()
            .is_some_and(|t| t.product != "service")
    {
        service::references(snapshot, response)?;
    }
    response.finish(snapshot)
}

fn query(request: &Request, mut snapshot: Snapshot) -> Result<Response, Failure> {
    let mut response = Response::new(request, snapshot.basis, String::new());
    let outcome = snapshot.revision().and_then(|revision| {
        response.revision = revision;
        answer(request, &snapshot, &mut response)
    });
    match outcome {
        Err(failure @ (Failure::Invalid | Failure::Incompatible)) => return Err(failure),
        Err(failure) => response.withhold(failure),
        Ok(()) => {}
    }
    Ok(response)
}

fn disk(
    request: &Request,
    selection: &str,
    mut capture: impl FnMut(&str) -> Result<Snapshot, Failure>,
) -> Result<Response, Failure> {
    if !validation::path_is_safe(selection) {
        return Err(Failure::Invalid);
    }
    let mut snapshot = match capture(selection) {
        Ok(snapshot) if snapshot.selection == selection => snapshot,
        result => {
            let mut response = Response::new(request, Basis::Saved, String::new());
            response.withhold(result.err().unwrap_or(Failure::Unavailable));
            return Ok(response);
        }
    };
    snapshot.basis = Basis::Saved;
    let mut result = query(request, snapshot)?;
    if !result.revision.is_empty()
        && capture(selection)
            .and_then(|mut next| next.revision())
            .as_ref()
            != Ok(&result.revision)
    {
        result.withhold(Failure::Stale);
    }
    Ok(result)
}

/// Disk callers cannot select an arbitrary path or pass draft data through the request.
#[derive(Clone, Debug)]
pub enum Mode {
    Capabilities,
    Schemas,
    Disk(String),
    Snapshot,
    Prepare,
    Review,
}

impl Mode {
    pub fn disk(entry: String) -> Option<Self> {
        (!entry.starts_with('-') && validation::path_is_safe(&entry)).then_some(Self::Disk(entry))
    }
}

fn exchange(mode: Mode) -> Result<Value, Failure> {
    match mode {
        Mode::Capabilities => return schemas::inventory(false),
        Mode::Schemas => return schemas::inventory(true),
        _ => {}
    }
    let mut data = Vec::new();
    let limit = if matches!(mode, Mode::Disk(_)) {
        65536
    } else {
        MAX_INPUT
    };
    std::io::stdin()
        .lock()
        .take(limit + 1)
        .read_to_end(&mut data)
        .map_err(|_stdin_read_error| Failure::Invalid)?;
    if data.len() as u64 > limit {
        return Err(Failure::Limit);
    }
    match mode {
        Mode::Prepare => return host::prepare(&data),
        Mode::Review => return host::review(&data),
        _ => {}
    }
    let response = if let Mode::Disk(selection) = mode {
        let request: Request =
            serde_json::from_slice(&data).map_err(|_may_quote_request| Failure::Invalid)?;
        request.validate()?;
        let mut known = crate::workspace::ParsedSources::new();
        let mut withheld = false;
        let mut response = disk(&request, &selection, |entry| {
            let (snapshot, incomplete) = index::capture(entry, &mut known)?;
            withheld |= incomplete;
            Ok(snapshot)
        })?;
        if withheld {
            index::partial(&mut response, index::FILE_NAME_WITHHELD);
        }
        response
    } else {
        let envelope: SnapshotQuery =
            serde_json::from_slice(&data).map_err(|_may_quote_request| Failure::Invalid)?;
        envelope.request.validate()?;
        query(&envelope.request, envelope.snapshot)?
    };
    serde_json::to_value(response).map_err(|_may_quote_response| Failure::Unavailable)
}

/// Run only in a one-shot process. The timeout covers the read and analysis. The process
/// terminates on timeout so a stalled reader cannot retain the previous selection.
pub fn run(mode: Mode) -> std::process::ExitCode {
    // A parser panic must never forward project text to a caller or an application log.
    std::panic::set_hook(Box::new(|_| {}));
    let (send, receive) = std::sync::mpsc::sync_channel(1);
    std::thread::spawn(move || {
        let result = exchange(mode)
            .map(|value| value.to_string())
            .and_then(|text| {
                if text.len() > MAX_OUTPUT {
                    Err(Failure::Limit)
                } else {
                    Ok(text)
                }
            });
        let _ = send.send(result);
    });
    match receive
        .recv_timeout(QUERY_TIMEOUT)
        .unwrap_or(Err(Failure::Unavailable))
    {
        Ok(result) => {
            println!("{result}");
            std::process::ExitCode::SUCCESS
        }
        Err(error) => {
            println!("{}", error.error());
            std::process::ExitCode::FAILURE
        }
    }
}
