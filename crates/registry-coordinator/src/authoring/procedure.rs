// SPDX-License-Identifier: Apache-2.0
//! Compile the Coordinator BPMN profile to the same checked step model as
//! inline workflows. The runtime and package loader never interpret XML.
mod diagram;
mod graph;
pub(super) mod packs;
mod reminder;
mod xml;

use super::{
    AuthoredCompletionReference, AuthoredMapping, AuthoredStep, AuthoredWorkflow, CallAs,
    CandidateBpmn, FieldName,
};
use crate::{
    definition::{
        conventional_submitted, Confirmation, CorrectionWindow, FollowUp, Meaning,
        RevisionStatuses, WaitLimit, WorkResolution,
    },
    CoordinatorError, Result,
};
pub(super) use diagram::{check as check_drawing, DIAGRAM};
use graph::Scope;
use registry_platform_yaml::{BoundedU32, DisplayText, ExternalId, LocalId};
pub(super) use reminder::{resolve_notices, resolve_reminders, PendingReminder};
use roxmltree::{Node, ParsingOptions};
use serde::Deserialize;
use serde_json::{json, Value};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
    io::Read,
    path::Path,
};
pub(super) use xml::schema_default;
pub(in crate::authoring) use xml::RS;
use xml::*;

const FILE: &str = "procedure.bpmn";
const MAX_BYTES: u64 = 1024 * 1024;

/// An operator work list within the current workflow.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct WorkList {
    /// Office name shown to the workflow's operators.
    pub(super) label: DisplayText,
    /// The default keeps work open for confirmation by the owning service.
    #[serde(default)]
    resolution: WorkResolution,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct Handover {
    /// Local identifier of a prepared operator work list.
    office: LocalId,
    /// Outstanding work for that office.
    work: DisplayText,
    /// Optional disposition of the original request after this review expires.
    #[serde(default)]
    late_decision: Option<LateDecisionBinding>,
    /// Optional check with the service that issued a receipt.
    #[serde(default)]
    confirmation: Option<Confirmation>,
    /// What closes the work of this ending, in place of the rule of its office.
    #[serde(default)]
    resolution: Option<WorkResolution>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
struct LateDecisionBinding {
    /// The review wait whose direct timeout ends here.
    from: LocalId,
    /// A local policy mapped to an independent office profile at deployment.
    policy: LocalId,
    /// Time to finish after authorization, for example P2D.
    limit: DisplayText,
    /// Member of data.domainData that holds the reviewed record's status. The default is status.
    #[serde(default)]
    status_field: Option<FieldName>,
    /// The register's code for a submitted revision. No other value is accepted.
    #[serde(default = "conventional_submitted")]
    submitted_status: ExternalId,
}

impl Handover {
    fn resolve<'a>(
        self,
        lists: &'a BTreeMap<LocalId, WorkList>,
        site: &str,
    ) -> Result<(&'a str, FollowUp)> {
        let list = lists.get(&self.office).ok_or_else(|| {
            CoordinatorError::new(
                "procedure.work-list",
                format!(
                    "The work list {} referenced by {site} is not prepared.",
                    self.office
                ),
            )
            .at("workflow.yaml", format!("/workflow/{site}/office"))
            .suggest("Name a list declared in workflow.workLists.")
        })?;
        if list.label.trim().is_empty() || list.label.len() > 4096 {
            return Err(CoordinatorError::new(
                "procedure.work-list",
                "Give the work list a non-empty office label up to 4096 bytes.",
            )
            .at(
                "workflow.yaml",
                format!("/workflow/workLists/{}/label", self.office),
            ));
        }
        let late_decision = self
            .late_decision
            .map(|late| {
                let limit = seconds(late.limit.as_str()).ok_or_else(|| {
                    CoordinatorError::new(
                        "procedure.work-list",
                        "Use a positive whole duration up to one year, such as P2D.",
                    )
                    .at(
                        "workflow.yaml",
                        format!("/workflow/{site}/lateDecision/limit"),
                    )
                })?;
                Ok(crate::definition::LateDecision {
                    from: late.from.into_string(),
                    policy: late.policy.into_string(),
                    limit_seconds: limit.get(),
                    status_field: late
                        .status_field
                        .map_or_else(|| "status".into(), |field| field.0),
                    submitted_status: late.submitted_status,
                })
            })
            .transpose()?;
        Ok((
            list.label.as_str(),
            FollowUp {
                late_decision,
                office: self.office.into_string(),
                work: self.work.into_string(),
                resolution: self.resolution.unwrap_or(list.resolution),
                closed_by_person: self.resolution == Some(WorkResolution::RecordedReference),
                confirmation: self.confirmation,
            },
        ))
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(extend("x-registry-member-names" = true)))]
pub(super) enum Cutoff {
    CompletedAt,
}

/// Typed bindings supply operation inputs, completion rules and handovers.
/// The diagram supplies routes, local durations and executable node names.
#[derive(Debug, Deserialize)]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(!remote, tag = "type"))]
pub(super) enum Binding {
    /// Bind a service task to a reviewed operation.
    Call {
        /// Local Operation alias.
        operation: LocalId,
        /// Use service authority unless party authority is explicitly requested.
        #[serde(default, rename = "as")]
        call_as: CallAs,
        /// Typed input for this call.
        input: AuthoredMapping,
        /// Require this earlier BReg read's record and revision for an immediate Action.
        if_unchanged: Option<LocalId>,
        /// On a review withdrawal, the wait that takes the office's answer when it came first.
        #[serde(default)]
        result_of: Option<LocalId>,
    },
    /// Observe a named completion inside a timer-bounded message subprocess.
    WaitFor {
        /// Accepted call and completion. The caught message has the ID `step.name`.
        completion: AuthoredCompletionReference,
        /// Inclusive completion time for a Casework decision.
        #[serde(default)]
        cutoff: Option<Cutoff>,
        /// Calendar days, months or years for this decision, to the end of the last day. It needs a cutoff, and `limit` as the timeDate of the timer.
        #[serde(default)]
        limit: Option<WaitLimit>,
        /// The earlier wait for the same review request that stores this answer.
        #[serde(default)]
        result_of: Option<LocalId>,
    },
    /// Wait for a higher submitted revision of the reviewed BReg record.
    WaitForRevision {
        /// The BReg read repeated after a changes request.
        read: LocalId,
        /// The Casework request that identifies the previous subject and revision.
        request: LocalId,
        /// Member of data.domainData that holds the revision's status code.
        status_field: FieldName,
        /// Member of data.domainData recording the submitted revision's RFC 3339 time.
        submitted_at_field: FieldName,
        /// The register's codes. Without them, submitted, draft and withdrawn apply.
        #[serde(default)]
        statuses: RevisionStatuses,
        /// Tell the applicant that a correction is asked. The message belongs to this wait and changes neither its route nor its time limit.
        #[serde(default)]
        notice: Option<AuthoredNotice>,
    },
    /// Resolve the timer catch event's waitUntil date.
    WaitUntil {
        /// Mapping producing an RFC 3339 instant with an offset.
        wait_until: AuthoredMapping,
    },
    /// Evaluate an exclusive gateway's case label.
    Choose {
        /// Mapping producing one of the outgoing flow conditions.
        choose: AuthoredMapping,
        /// Highlight this case for readers without changing execution.
        #[serde(default)]
        expected: Option<LocalId>,
    },
    /// Bind an end event to a declared outcome.
    Finish {
        /// Declared terminal outcome name.
        outcome: LocalId,
        /// Optional result mapping for the declared outcome schema.
        #[serde(default)]
        output: Option<AuthoredMapping>,
        /// What this ending means for the person whose case it is. It never
        /// changes what a run does and is no proof of a decision.
        #[serde(default)]
        meaning: Option<Meaning>,
        /// Work that survives this ending in the designated operator list.
        #[serde(default)]
        follow_up: Option<Handover>,
    },
}
registry_platform_yaml::tagged_union!(Binding);

/// The message sent once for each request for a correction.
#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct AuthoredNotice {
    /// An alias for messaging.submit-message/v1. The service sends the message.
    operation: LocalId,
    /// Mapping producing the message. It may read the decision and what came before it.
    input: AuthoredMapping,
    /// The text the message reads as publicReason when the decision gives none. Required when the message can read the public reason, unless reasonRequired is true.
    #[serde(default)]
    without_reason: Option<String>,
    /// Set to true when the review policy requires a public reason. Coordinator cannot check that policy here.
    #[serde(default)]
    reason_required: bool,
}

pub(super) struct Graph {
    pub start: LocalId,
    pub steps: BTreeMap<LocalId, AuthoredStep>,
    pub metadata: BTreeMap<String, Value>,
    pub corrections: BTreeMap<String, String>,
    pub correction_windows: BTreeMap<String, CorrectionWindow>,
    /// The message of a correction window, by the read that it repeats.
    pub notices: BTreeMap<String, AuthoredNotice>,
    pub unchanged_records: BTreeMap<String, String>,
    pub completion_cutoffs: BTreeSet<String>,
    pub reminders: BTreeMap<String, PendingReminder>,
    pub follow_up: BTreeMap<String, FollowUp>,
    pub deadline_follow_up: Option<FollowUp>,
}

pub(super) fn graph(
    workflow: &mut AuthoredWorkflow,
    path: &Path,
    candidate: Option<CandidateBpmn<'_>>,
) -> Result<Graph> {
    let asset = path.with_file_name(FILE);
    let inputs = (
        workflow.start.take(),
        workflow.steps.take(),
        workflow.procedure.as_deref(),
        workflow.bindings.take(),
    );
    match inputs {
        (Some(start), Some(steps), None, None)
            if candidate.is_none() && workflow.process_id.is_none() && workflow.work_lists.is_empty()
                && workflow.deadline_follow_up.is_none() => {
            // A reviewer opening procedure.bpmn must never see a route
            // different from the one that will be packaged.
            match asset.symlink_metadata() {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(unavailable()),
                Ok(_) => return Err(CoordinatorError::new(
                    "procedure.source",
                    "The inline workflow also has a procedure.bpmn file.",
                ).at("workflow.yaml", "/workflow/steps").suggest(
                    "Rename a draft to *.draft.bpmn or replace start and steps with procedure and bindings.",
                )),
            }
            Ok(Graph {
                start,
                steps,
                metadata: BTreeMap::new(),
                corrections: BTreeMap::new(),
                correction_windows: BTreeMap::new(),
                notices: BTreeMap::new(),
                unchanged_records: BTreeMap::new(),
                completion_cutoffs: BTreeSet::new(),
                reminders: BTreeMap::new(),
                follow_up: BTreeMap::new(),
                deadline_follow_up: None,
            })
        }
        (None, None, Some(FILE), Some(bindings))
            if workflow.service_deadline_seconds.is_none() && workflow.on_deadline.is_none() =>
        {
            let text = if let Some(CandidateBpmn::Draft(bpmn) | CandidateBpmn::Executable(bpmn)) = candidate {
                if bindings.values().any(|binding| !matches!(binding,
                    Binding::Call { .. } | Binding::Choose { .. } | Binding::Finish { .. }
                    | Binding::WaitFor { .. } | Binding::WaitForRevision { .. }
                )) {
                    return Err(CoordinatorError::new(
                        "procedure.source", "The procedure can wait only for a report, an office's answer or a revised record.",
                    ).at(path, "/workflow/bindings")
                    .suggest("Use only reads, questions, their waits, revision waits, results and endings."));
                }
                check_size(bpmn.len())?;
                Cow::Borrowed(bpmn)
            } else {
                Cow::Owned(read(&asset)?)
            };
            let rehearsal = matches!(candidate, Some(CandidateBpmn::Draft(_)));
            parse(&text, bindings, workflow, rehearsal).map_err(|mut error| {
                for finding in &mut error.diagnostics {
                    if let Some(source) = &mut finding.source {
                        source.file = asset.display().to_string();
                    }
                }
                if !error.diagnostics.is_empty() {
                    error.file = Some(Box::new(asset));
                }
                error
            })
        }
        _ => Err(CoordinatorError::new(
            "procedure.source", "A workflow needs exactly one routing source.",
        ).at("workflow.yaml", "/workflow").suggest(
            "Use start and steps or procedure: procedure.bpmn with bindings. Keep all routes in one source.",
        )),
    }
}

fn unavailable() -> CoordinatorError {
    CoordinatorError::new(
        "procedure.read",
        "The BPMN procedure must be a regular project file.",
    )
    .at("workflow.yaml", "/workflow/procedure")
    .suggest("Place a readable UTF-8 procedure.bpmn beside workflow.yaml.")
    .with_exit(3)
}

fn read(path: &Path) -> Result<String> {
    #[cfg(unix)]
    let file = {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NOFOLLOW | OFlags::NONBLOCK;
        std::fs::File::from(
            rustix::fs::open(path, flags, Mode::empty()).map_err(|_| unavailable())?,
        )
    };
    #[cfg(not(unix))]
    let file = {
        if !path
            .symlink_metadata()
            .map_err(|_| unavailable())?
            .is_file()
        {
            return Err(unavailable());
        }
        std::fs::File::open(path).map_err(|_| unavailable())?
    };
    if !file.metadata().map_err(|_| unavailable())?.is_file() {
        return Err(unavailable());
    }
    let mut bytes = Vec::new();
    file.take(MAX_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable())?;
    check_size(bytes.len())?;
    String::from_utf8(bytes).map_err(|_| unavailable())
}

fn check_size(size: usize) -> Result<()> {
    if size as u64 > MAX_BYTES {
        return Err(
            CoordinatorError::new("procedure.size", "The BPMN procedure exceeds 1 MiB.")
                .at("workflow.yaml", "/workflow/procedure")
                .suggest("Reduce the procedure to at most 1 MiB."),
        );
    }
    Ok(())
}

fn parse(
    source: &str,
    mut bindings: BTreeMap<LocalId, Binding>,
    workflow: &mut AuthoredWorkflow,
    rehearsal: bool,
) -> Result<Graph> {
    let doc = roxmltree::Document::parse_with_options(
        source,
        ParsingOptions {
            nodes_limit: 32768,
            ..Default::default()
        },
    )
    .map_err(|error| {
        finding(
            error.pos(),
            "Provide well-formed, bounded BPMN XML without a document type declaration.",
        )
    })?;
    let root = doc.root_element();
    if !root.has_tag_name((MODEL, "definitions")) || source.contains("<!DOCTYPE") {
        return Err(bad(
            root,
            "Use a BPMN 2.0 definitions document without a document type declaration.",
        ));
    }
    attributes(
        root,
        &["targetNamespace", "name", "exporter", "exporterVersion"],
        &[],
    )?;
    required(root, "targetNamespace")?;
    validate_document(&doc)?;
    let process = one(root, "process")?;
    attributes(
        process,
        &["name", "isExecutable"],
        &["serviceDeadlineSeconds", "onDeadline"],
    )?;
    let process_id = required(process, "id")?;
    if workflow
        .process_id
        .as_deref()
        .is_some_and(|expected| expected != process_id)
    {
        return Err(bad(
            process,
            "Match the BPMN process ID to workflow.processId.",
        ));
    }
    // The fixture runner consumes the exact saved draft. It never changes
    // the executable flag, even on a temporary copy of the diagram.
    if rehearsal && process.attribute("isExecutable") != Some("false") {
        return Err(bad(process, "Rehearse only a non-executable draft."));
    }
    if !rehearsal && process.attribute("isExecutable") != Some("true") {
        return Err(bad(
            process,
            "Set isExecutable to true after completing the procedure.",
        ));
    }
    let mut messages = BTreeSet::new();
    let mut errors = BTreeMap::new();
    let mut diagrams = Vec::new();
    for child in elements(root) {
        if child == process {
            continue;
        }
        if child.has_tag_name((diagram::DIAGRAM, "BPMNDiagram")) {
            diagrams.push(child);
        } else if child.has_tag_name((MODEL, "message")) {
            attributes(child, &["name"], &[])?;
            children(child, &[])?;
            messages.insert(required(child, "id")?);
        } else if child.has_tag_name((MODEL, "error")) {
            attributes(child, &["name", "errorCode"], &[])?;
            children(child, &[])?;
            errors.insert(required(child, "id")?, required(child, "errorCode")?);
        } else {
            return Err(bad(
                child,
                "Use one process with only local messages, errors and optional diagrams.",
            ));
        }
    }
    let scope = Scope::read(process, false)?;
    let first = graph::start(process)?;
    let mut graph = Graph {
        start: local_id(first, scope.next(first)?)?,
        steps: BTreeMap::new(),
        metadata: BTreeMap::new(),
        corrections: BTreeMap::new(),
        correction_windows: BTreeMap::new(),
        notices: BTreeMap::new(),
        unchanged_records: BTreeMap::new(),
        completion_cutoffs: BTreeSet::new(),
        reminders: BTreeMap::new(),
        follow_up: BTreeMap::new(),
        deadline_follow_up: workflow
            .deadline_follow_up
            .take()
            .map(|work| {
                work.resolve(&workflow.work_lists, "deadlineFollowUp")
                    .map(|(_, work)| work)
            })
            .transpose()?,
    };
    let mut exceptions = BTreeMap::new();
    let mut reminder_nodes = BTreeSet::new();
    let mut notices = BTreeMap::new();
    for &node in scope.nodes.values() {
        if node.has_tag_name((MODEL, "boundaryEvent")) {
            let attached = required(node, "attachedToRef")?;
            if node.attribute("cancelActivity") == Some("false") {
                if notices.insert(attached, node).is_some() {
                    return Err(bad(
                        node,
                        "Attach at most one reminder to each review wait.",
                    ));
                }
            } else {
                let routes = exceptions
                    .entry(attached)
                    .or_insert_with(Exceptions::default);
                routes.add(node, &scope, &messages, &errors)?;
            }
        } else if node.has_tag_name((MODEL, "endEvent")) {
            scope.timeout_terminal(node)?;
        }
        if let Some(name) = node.attribute("name") {
            display(node, name)?;
        }
    }
    // Read the two timers together, independently of the order of their XML IDs.
    for (wait, node) in notices {
        let (timeout, _) = exceptions
            .get(wait)
            .and_then(|e| e.timeout.as_ref())
            .ok_or_else(|| {
                bad(
                    node,
                    "Attach the reminder to a wait with an interrupting stop timer.",
                )
            })?;
        let notice = reminder::read(node, &scope, *timeout, &mut bindings, &mut reminder_nodes)?;
        if exceptions.contains_key(notice.task.as_str()) {
            return Err(bad(
                node,
                "A reminder cannot have its own workflow error route.",
            ));
        }
        graph.reminders.insert(wait.into(), notice);
    }
    for (&id, &node) in &scope.nodes {
        if node == first
            || reminder_nodes.contains(id)
            || node.has_tag_name((MODEL, "boundaryEvent"))
            || node.has_attribute((RS, "terminal")) && node.has_tag_name((MODEL, "endEvent"))
        {
            continue;
        }
        let step_id = local_id(node, id)?;
        let Some(binding) = bindings.remove(&step_id) else {
            return Err(bad(
                node,
                &format!("Add a matching workflow.bindings entry for {id}."),
            ));
        };
        let routes = exceptions.remove(id).unwrap_or_default();
        graph.bind(node, binding, routes, &scope, &messages, workflow)?;
    }
    if let Some((id, _)) = bindings.first_key_value() {
        return Err(CoordinatorError::new(
            "procedure.binding",
            "This binding has no matching BPMN activity.",
        )
        .at(
            "workflow.yaml",
            format!("/workflow/bindings/{}", id.as_str()),
        )
        .suggest("Remove the unused binding or restore its activity in procedure.bpmn."));
    }
    match (
        process.attribute((RS, "serviceDeadlineSeconds")),
        process.attribute((RS, "onDeadline")),
    ) {
        (None, None) => {}
        (Some(seconds), Some(target)) => {
            let id = local_id(process, target)?;
            if !graph.steps.contains_key(&id) {
                return Err(bad(process, "Point onDeadline to a bound procedure step."));
            }
            workflow.on_deadline = Some(id);
            workflow.service_deadline_seconds = Some(
                seconds
                    .parse::<u32>()
                    .ok()
                    .and_then(|n| BoundedU32::new(n).ok())
                    .ok_or_else(|| {
                        bad(
                            process,
                            "Use a positive service deadline below 31536000 seconds.",
                        )
                    })?,
            );
        }
        _ => {
            return Err(bad(
                process,
                "Set serviceDeadlineSeconds and onDeadline together.",
            ))
        }
    }
    if workflow.process_id.is_some() {
        graph.check_decision_handovers(workflow.on_deadline.as_ref())?;
        graph.bind_corrections(&scope, process)?;
    }
    diagram::check(&diagrams, process)?;
    Ok(graph)
}

fn validate_document(doc: &roxmltree::Document<'_>) -> Result<()> {
    let mut ids = BTreeSet::new();
    for n in doc.descendants() {
        if n.is_pi()
            || (n.is_text()
                && !n.text().unwrap_or_default().trim().is_empty()
                && !n.parent_element().is_some_and(|p| {
                    matches!(
                        p.tag_name().name(),
                        "incoming"
                            | "outgoing"
                            | "documentation"
                            | "timeDuration"
                            | "timeDate"
                            | "conditionExpression"
                    )
                }))
        {
            return Err(bad(
                n,
                "Remove processing instructions and unexpected text.",
            ));
        }
        if let Some(id) = n.attribute("id") {
            if !matches!(
                id.as_bytes().first(),
                Some(b'a'..=b'z' | b'A'..=b'Z' | b'_')
            ) || !id
                .bytes()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-' | b'.'))
                || !ids.insert(id)
            {
                return Err(bad(
                    n,
                    "Give every BPMN element a unique ASCII XML identifier.",
                ));
            }
        }
    }
    Ok(())
}

fn outstanding_review(
    end: impl std::fmt::Display,
    wait: impl std::fmt::Display,
) -> CoordinatorError {
    CoordinatorError::new(
        "procedure.handover",
        format!("Ending {end} can leave the review at {wait} outstanding."),
    )
    .at(
        "workflow.yaml",
        format!("/workflow/bindings/{end}/followUp"),
    )
    .suggest("Set followUp (the office and its work for the open review).")
}

impl Graph {
    // The observation and the read share a durable job. Only collapse
    // this pair once the single entrance and both exits have been checked.
    fn bind_corrections(&mut self, scope: &Scope<'_, '_>, process: Node<'_, '_>) -> Result<()> {
        let mut bound = BTreeSet::new();
        for (gateway, target) in &mut self.corrections {
            let node = scope.nodes[gateway.as_str()];
            let Some((read, _)) = self
                .correction_windows
                .iter()
                .find(|(_, window)| window.step == *target)
            else {
                return Err(bad(node, "Route changes-requested to a wait-for-revision subprocess with an expiry timer."));
            };
            let Some(AuthoredStep::Choose { cases, .. }) =
                self.steps.get_mut(&local_id(node, gateway)?)
            else {
                return Err(bad(node, "Return only from the decision gateway."));
            };
            let Some(case) = cases.values_mut().find(|case| case.as_str() == target) else {
                return Err(bad(
                    node,
                    "Name the correction wait on the changes-requested route.",
                ));
            };
            *case = local_id(node, read)?;
            *target = read.clone();
            bound.insert(read.clone());
        }
        if bound.len() != self.correction_windows.len() {
            return Err(bad(process, "Mark the single changes-requested route to each revision wait with rs:correction=\"true\"."));
        }
        Ok(())
    }

    /// A stopped wait does not close the external review. An explicit
    /// cancellation or reconciliation path can handle it before finishing.
    fn check_decision_handovers(&self, on_deadline: Option<&LocalId>) -> Result<()> {
        for (id, step) in &self.steps {
            let AuthoredStep::WaitFor {
                on_timeout,
                on_cancel,
                ..
            } = step
            else {
                continue;
            };
            if !self.completion_cutoffs.contains(id.as_str()) {
                continue;
            }
            if self.deadline_follow_up.is_none() {
                return Err(CoordinatorError::new(
                    "procedure.handover",
                    format!("The run deadline can leave the review at {id} outstanding."),
                )
                .at("workflow.yaml", "/workflow/deadlineFollowUp")
                .suggest(
                    "Set deadlineFollowUp (the office and its work for an unfinished review).",
                ));
            }
            let Some(end) = on_timeout else {
                return Err(CoordinatorError::new(
                    "procedure.handover",
                    format!("The timer at {id} stops without handing over the open review."),
                )
                .at("workflow.yaml", format!("/workflow/bindings/{id}"))
                .suggest(
                    "Route the timer to a finish with followUp (an office that takes over) or an explicit reconciliation path.",
                ));
            };
            // The service deadline and an operator cancel can leave the same
            // wait.
            for end in std::iter::once(end).chain(on_deadline).chain(on_cancel) {
                if matches!(self.steps.get(end), Some(AuthoredStep::Finish { .. }))
                    && !self.follow_up.contains_key(end.as_str())
                {
                    return Err(outstanding_review(end, id));
                }
            }
        }
        self.check_other_cancel_routes()
    }

    /// A direct cancel ending at one wait must not drop another review that is
    /// already requested and not yet awaited.
    fn check_other_cancel_routes(&self) -> Result<()> {
        for (id, step) in &self.steps {
            let AuthoredStep::WaitFor { completion, .. } = step else {
                continue;
            };
            if !self.completion_cutoffs.contains(id.as_str()) {
                continue;
            }
            let Some(AuthoredStep::Call { next, .. }) = self.steps.get(&completion.step) else {
                continue;
            };
            let mut open = vec![next];
            let mut seen = BTreeSet::new();
            while let Some(at) = open.pop() {
                if at == id || !seen.insert(at) {
                    continue;
                }
                match self.steps.get(at) {
                    Some(AuthoredStep::Call {
                        next,
                        on_failure,
                        on_declared_refusal,
                        result_of,
                        ..
                    }) => {
                        open.extend(
                            std::iter::once(next)
                                .chain(on_failure)
                                .chain(on_declared_refusal),
                        );
                        // A withdrawal that comes too late continues where
                        // the wait it names would.
                        if let Some(AuthoredStep::WaitFor { next, .. }) =
                            result_of.as_ref().and_then(|wait| self.steps.get(wait))
                        {
                            open.push(next);
                        }
                    }
                    Some(AuthoredStep::WaitFor {
                        next,
                        on_timeout,
                        on_cancel,
                        ..
                    }) => {
                        if let Some(end) = on_cancel.as_ref().filter(|end| {
                            matches!(self.steps.get(*end), Some(AuthoredStep::Finish { .. }))
                                && !self.follow_up.contains_key(end.as_str())
                        }) {
                            return Err(outstanding_review(end, id));
                        }
                        open.extend(std::iter::once(next).chain(on_timeout).chain(on_cancel));
                    }
                    Some(AuthoredStep::WaitUntil { next, .. }) => open.push(next),
                    Some(AuthoredStep::Choose { cases, .. }) => open.extend(cases.values()),
                    Some(AuthoredStep::Finish { .. }) | None => {}
                }
            }
        }
        Ok(())
    }

    fn bind(
        &mut self,
        node: Node<'_, '_>,
        binding: Binding,
        routes: Exceptions,
        scope: &Scope<'_, '_>,
        messages: &BTreeSet<&str>,
        workflow: &AuthoredWorkflow,
    ) -> Result<()> {
        let id = required(node, "id")?;
        let label = node.attribute("name").map(str::to_owned);
        let description = optional(node, "documentation")?
            .map(|n| display(n, text(n)?))
            .transpose()?;
        let mut metadata = annotations(node)?;
        let next = || local_id(node, scope.next(node)?);
        let step = match (node.tag_name().name(), binding) {
            (
                "serviceTask",
                Binding::Call {
                    operation,
                    call_as,
                    input,
                    if_unchanged,
                    result_of,
                },
            ) => {
                children(node, &["incoming", "outgoing", "documentation"])?;
                if let Some(read) = if_unchanged {
                    self.unchanged_records.insert(id.into(), read.into_string());
                }
                AuthoredStep::Call {
                    operation,
                    call_as,
                    input,
                    next: next()?,
                    on_failure: routes.failure,
                    on_declared_refusal: routes.refusal,
                    result_of,
                    label,
                    description,
                }
            }
            (
                "subProcess",
                Binding::WaitFor {
                    completion,
                    cutoff,
                    limit,
                    result_of,
                },
            ) => {
                if cutoff.is_some() && workflow.process_id.is_none() {
                    return Err(CoordinatorError::new(
                        "procedure.cutoff",
                        "A cutoff binding needs a named BPMN process.",
                    )
                    .at("workflow.yaml", format!("/workflow/bindings/{id}/cutoff"))
                    .suggest("Set workflow.processId to the BPMN process ID."));
                }
                if let Some(cutoff) = node.attribute((RS, "cutoff")) {
                    if workflow.process_id.is_some() {
                        return Err(bad(
                            node,
                            "Move the decision cutoff to workflow.bindings and remove rs:cutoff.",
                        ));
                    }
                    if cutoff != "completedAt" {
                        return Err(bad(
                            node,
                            "Use cutoff=\"completedAt\" for a Casework result or omit the cutoff.",
                        ));
                    }
                    self.completion_cutoffs.insert(id.to_owned());
                } else if cutoff.is_some() {
                    metadata["cutoff"] = json!("completedAt");
                    self.completion_cutoffs.insert(id.to_owned());
                }
                graph::wait(
                    node,
                    messages,
                    &format!("{}.{}", completion.step.as_str(), completion.name.as_str()),
                )?;
                let Some((timer, on_timeout)) = routes.timeout else {
                    return Err(bad(
                        node,
                        "Attach an interrupting timer boundary to this completion wait.",
                    ));
                };
                let time = wait_time(node, timer, limit)?;
                if let Some(reminder) = self.reminders.get(id) {
                    if cutoff.is_none() {
                        return Err(bad(node, "Set cutoff to completedAt in the review binding before adding a reminder."));
                    }
                    metadata["reminder"] = reminder.metadata.clone();
                }
                AuthoredStep::WaitFor {
                    completion,
                    time,
                    on_timeout,
                    on_cancel: routes.cancel,
                    result_of,
                    next: next()?,
                    label,
                    description,
                }
            }
            (
                "subProcess",
                Binding::WaitForRevision {
                    read,
                    request,
                    status_field,
                    submitted_at_field,
                    statuses,
                    notice,
                },
            ) => {
                if !statuses.distinct() {
                    return Err(CoordinatorError::new(
                        "procedure.binding",
                        "Each revision state needs its own register code.",
                    )
                    .at(
                        "workflow.yaml",
                        format!("/workflow/bindings/{id}/statuses"),
                    )
                    .suggest("Give submitted, draft and withdrawn different codes, or omit a state the register does not have."));
                }
                if status_field == submitted_at_field {
                    return Err(CoordinatorError::new(
                        "procedure.binding",
                        "The submission time and status must come from different register fields.",
                    )
                    .at(
                        "workflow.yaml",
                        format!("/workflow/bindings/{id}/submittedAtField"),
                    )
                    .suggest("Choose the field that records when this revision was submitted."));
                }
                graph::wait(node, messages, &format!("{}.revision", read.as_str()))?;
                let Some((timer, Some(expired))) = routes.timeout else {
                    return Err(bad(
                        node,
                        "Attach an interrupting timer that leads to a finish with followUp (an office that takes over) or to steps that end without returning to the checks.",
                    ));
                };
                let StopTimer::Length(timeout) = timer else {
                    return Err(bad(
                        node,
                        "Use a timeDuration such as P14D. A wait for a corrected record cannot end on a calendar date.",
                    ));
                };
                if workflow.process_id.is_none()
                    || scope.incoming[id].len() != 1
                    || next()? != read
                    || node.has_attribute((RS, "cutoff"))
                    || routes.cancel.is_some()
                    || self.reminders.contains_key(id)
                    || self.correction_windows.contains_key(read.as_str())
                {
                    return Err(bad(node, "Use a named process, one changes-requested entrance and one return to the bound read, without a cancel, cutoff or reminder."));
                }
                if let Some(notice) = notice {
                    self.notices.insert(read.as_str().to_owned(), notice);
                }
                self.correction_windows.insert(
                    read.into_string(),
                    CorrectionWindow {
                        step: id.into(),
                        request: request.into_string(),
                        status_field: status_field.0,
                        submitted_at_field: submitted_at_field.0,
                        statuses,
                        timeout_seconds: timeout.get(),
                        expired: expired.into_string(),
                        notice: None,
                    },
                );
                return Ok(());
            }
            ("intermediateCatchEvent", Binding::WaitUntil { wait_until }) => {
                children(
                    node,
                    &[
                        "incoming",
                        "outgoing",
                        "documentation",
                        "timerEventDefinition",
                    ],
                )?;
                if timer(node, "timeDate")? != "waitUntil" {
                    return Err(bad(
                        node,
                        "Set timeDate to waitUntil and supply the instant in the binding.",
                    ));
                }
                AuthoredStep::WaitUntil {
                    wait_until,
                    next: next()?,
                    label,
                    description,
                }
            }
            ("exclusiveGateway", Binding::Choose { choose, expected }) => {
                children(node, &["incoming", "outgoing", "documentation"])?;
                let cases = gateway(
                    node,
                    &scope.outgoing[id],
                    &mut metadata,
                    &mut self.corrections,
                )?;
                AuthoredStep::Choose {
                    choose,
                    cases,
                    expected,
                    label,
                    description,
                }
            }
            (
                "endEvent",
                Binding::Finish {
                    outcome,
                    output,
                    meaning,
                    follow_up,
                },
            ) => {
                children(node, &["incoming", "documentation"])?;
                if node.has_attribute((RS, "outstanding"))
                    && (follow_up.is_some() || workflow.process_id.is_some())
                {
                    return Err(bad(node, "Replace the handover annotations with followUp (the office that takes over), bound to a prepared work list."));
                }
                if let Some(work) = follow_up {
                    let (label, work) =
                        work.resolve(&workflow.work_lists, &format!("bindings/{id}/followUp"))?;
                    metadata["handoverOwner"] = json!(label);
                    metadata["outstanding"] = json!(work.work);
                    self.follow_up.insert(id.into(), work);
                }
                AuthoredStep::Finish {
                    outcome,
                    output,
                    meaning,
                    label,
                    description,
                }
            }
            _ => {
                return Err(bad(
                    node,
                    "Match this BPMN element to the corresponding binding type.",
                ))
            }
        };
        self.metadata.insert(id.into(), metadata);
        self.steps.insert(local_id(node, id)?, step);
        Ok(())
    }
}

fn gateway(
    node: Node<'_, '_>,
    flows: &[Node<'_, '_>],
    metadata: &mut Value,
    corrections: &mut BTreeMap<String, String>,
) -> Result<BTreeMap<LocalId, LocalId>> {
    let id = required(node, "id")?;
    let mut cases = BTreeMap::new();
    for &flow in flows {
        let case = local_id(flow, text(one(flow, "conditionExpression")?)?)?;
        if flow
            .attribute("name")
            .is_some_and(|name| name != case.as_str())
        {
            return Err(bad(
                flow,
                "Remove the gateway flow name or match its conditionExpression exactly.",
            ));
        }
        let target = local_id(flow, required(flow, "targetRef")?)?;
        if flow.has_attribute((RS, "correction"))
            && (flow.attribute((RS, "correction")) != Some("true")
                || corrections
                    .insert(id.into(), target.as_str().into())
                    .is_some())
        {
            return Err(bad(
                flow,
                "Set correction to true on at most one route per gateway.",
            ));
        }
        if cases.insert(case, target).is_some() {
            return Err(bad(
                flow,
                "Use each case label on exactly one outgoing flow.",
            ));
        }
    }
    if let Some(choices) = node.attribute((RS, "choices")) {
        let declared = choices.split_whitespace().collect::<Vec<_>>();
        let unique = declared.iter().copied().collect::<BTreeSet<_>>();
        if unique.is_empty()
            || unique.len() != declared.len()
            || !unique.is_subset(&cases.keys().map(LocalId::as_str).collect())
        {
            return Err(bad(
                node,
                "List one or more distinct outgoing cases offered by this policy.",
            ));
        }
        metadata["choices"] = json!(declared);
    }
    Ok(cases)
}

fn annotations(node: Node<'_, '_>) -> Result<Value> {
    let mut names = vec![
        "responsible",
        "confirms",
        "requires",
        "guidance",
        "disclosure",
        "subject",
    ];
    match node.tag_name().name() {
        "subProcess" => names.push("cutoff"),
        "exclusiveGateway" => names.extend(["policy", "choices"]),
        "endEvent" => names.extend(["outstanding", "handoverOwner"]),
        _ => {}
    }
    attributes(node, &["name"], &names)?;
    if node.has_attribute((RS, "outstanding")) != node.has_attribute((RS, "handoverOwner")) {
        return Err(bad(
            node,
            "Name both the outstanding work and its handoverOwner.",
        ));
    }
    if node.has_attribute((RS, "choices")) != node.has_attribute((RS, "policy")) {
        return Err(bad(node, "Declare the policy and its choices together."));
    }
    let mut result = json!({"element":node.tag_name().name()});
    for name in names {
        if let Some(value) = node.attribute((RS, name)) {
            result[name] = json!(display(node, value)?);
        }
    }
    Ok(result)
}

pub(super) type Timeout = BoundedU32<1, 31_536_000>;

/// What an interrupting timer says: a length of its own, or that the binding
/// of the wait holds a calendar limit.
#[derive(Clone, Copy)]
enum StopTimer {
    Length(Timeout),
    Limit,
}

/// How long a wait may take. An inline step always writes seconds.
#[derive(Clone, Copy, Debug, Deserialize)]
#[serde(from = "Timeout")]
pub(super) enum WaitTime {
    Seconds(Timeout),
    Calendar(WaitLimit),
}

impl From<Timeout> for WaitTime {
    fn from(seconds: Timeout) -> Self {
        Self::Seconds(seconds)
    }
}

/// The timer and the binding must agree on who holds the time, so the drawing
/// never shows a length that the case does not follow.
fn wait_time(node: Node<'_, '_>, timer: StopTimer, limit: Option<WaitLimit>) -> Result<WaitTime> {
    match (timer, limit) {
        (StopTimer::Length(seconds), None) => Ok(WaitTime::Seconds(seconds)),
        (StopTimer::Limit, Some(limit)) => Ok(WaitTime::Calendar(limit)),
        (StopTimer::Length(_), Some(_)) => Err(bad(
            node,
            "Write <timeDate>limit</timeDate> in the timer to use the limit of the binding, or remove limit from the binding.",
        )),
        (StopTimer::Limit, None) => Err(bad(
            node,
            "Add a limit to the binding of this wait, such as limit: {after: {months: 1}, anchor: {type: wait-opened}}.",
        )),
    }
}

fn stop_timer(node: Node<'_, '_>) -> Result<StopTimer> {
    let event = one(node, "timerEventDefinition")?;
    if elements(event).any(|child| child.has_tag_name((MODEL, "timeDate"))) {
        return if timer(node, "timeDate")? == "limit" {
            Ok(StopTimer::Limit)
        } else {
            Err(bad(
                node,
                "Set timeDate to limit and write the calendar limit in the binding, or use a timeDuration such as P14D.",
            ))
        };
    }
    seconds(timer(node, "timeDuration")?)
        .map(StopTimer::Length)
        .ok_or_else(|| {
            bad(
                node,
                "Use whole days, hours, minutes or seconds up to one year, such as P14D. For a calendar limit set timeDate to limit and write the limit in the binding.",
            )
        })
}

fn timer<'a>(node: Node<'a, '_>, kind: &str) -> Result<&'a str> {
    let event = one(node, "timerEventDefinition")?;
    attributes(event, &[], &[])?;
    children(event, &[kind])?;
    text(one(event, kind)?)
}

pub(super) fn seconds(iso: &str) -> Option<Timeout> {
    let (count, unit) = if let Some(days) = iso.strip_prefix('P').and_then(|d| d.strip_suffix('D'))
    {
        (days, 86400)
    } else {
        let time = iso.strip_prefix("PT")?;
        let unit = match time.as_bytes().last()? {
            b'S' => 1,
            b'M' => 60,
            b'H' => 3600,
            _ => return None,
        };
        (&time[..time.len() - 1], unit)
    };
    if !count.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    Timeout::new(count.parse::<u32>().ok()?.checked_mul(unit)?).ok()
}

#[derive(Default)]
struct Exceptions {
    timeout: Option<(StopTimer, Option<LocalId>)>,
    cancel: Option<LocalId>,
    failure: Option<LocalId>,
    refusal: Option<LocalId>,
}

impl Exceptions {
    fn add(
        &mut self,
        node: Node<'_, '_>,
        scope: &Scope<'_, '_>,
        messages: &BTreeSet<&str>,
        errors: &BTreeMap<&str, &str>,
    ) -> Result<()> {
        attributes(node, &["name", "attachedToRef", "cancelActivity"], &[])?;
        children(
            node,
            &[
                "outgoing",
                "errorEventDefinition",
                "messageEventDefinition",
                "timerEventDefinition",
            ],
        )?;
        if node
            .attribute("cancelActivity")
            .is_some_and(|v| v != "true")
        {
            return Err(bad(node, "A boundary event must interrupt its activity."));
        }
        let activity = scope.nodes[required(node, "attachedToRef")?];
        let target = scope.next(node)?;
        let events = elements(node)
            .filter(|e| !e.has_tag_name((MODEL, "outgoing")))
            .collect::<Vec<_>>();
        let [event] = events.as_slice() else {
            return Err(bad(
                node,
                "Provide one event definition for each boundary event.",
            ));
        };
        match (activity.tag_name().name(), event.tag_name().name()) {
            ("subProcess", "timerEventDefinition") if self.timeout.is_none() => {
                let timeout = stop_timer(node)?;
                let terminal = scope.nodes[target].has_attribute((RS, "terminal"));
                self.timeout = Some((
                    timeout,
                    if terminal {
                        None
                    } else {
                        Some(local_id(node, target)?)
                    },
                ));
            }
            ("subProcess", "messageEventDefinition") if self.cancel.is_none() => {
                graph::message(node, messages, graph::CANCEL)?;
                self.cancel = Some(local_id(node, target)?);
            }
            ("serviceTask", "errorEventDefinition") => {
                attributes(*event, &["errorRef"], &[])?;
                children(*event, &[])?;
                let slot = match errors.get(required(*event, "errorRef")?).copied() {
                    Some("failure") if self.failure.is_none() => &mut self.failure,
                    Some("declared-refusal") if self.refusal.is_none() => &mut self.refusal,
                    _ => {
                        return Err(bad(
                            *event,
                            "Reference failure or declared-refusal once per service task.",
                        ))
                    }
                };
                *slot = Some(local_id(node, target)?);
            }
            _ => {
                return Err(bad(
                    node,
                    "Use a timer and optional cancel message on waits, or error events on calls.",
                ));
            }
        }
        Ok(())
    }
}
