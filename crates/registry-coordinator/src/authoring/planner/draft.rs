// SPDX-License-Identifier: Apache-2.0
//! A non-executable working copy. The temporary edit list is never stored.
//! Edges live only in BPMN. Reopen joins them to the typed YAML bindings.
mod answers;
mod approvals;
mod candidate;
mod cautions;
mod checked;
mod corrections;
pub(in crate::authoring) use checked::Authoring;
mod diagram;
mod examples;
pub(crate) use examples::owner_pointer;
mod exchange;
mod joins;
mod located;
mod own;
mod rehearsal;
pub(super) mod share;
pub(super) mod titles;
use super::super::procedure::{seconds, Timeout};
use super::{
    lines,
    packs::{Installation, Release},
    question::{Own, OwnQuestion, Purpose, WhenLate, CHANGES_REQUESTED_EXIT},
    record_read::NEXT_EXIT,
    suppliers::Facts,
    valid_line, Fact, InstalledOffer, Mode, Start, PENDING_EXIT,
};
use crate::{
    case_reference::CaseReferenceField,
    definition::{
        CalendarAmount, Confirmation, Meaning, Reference, RunAnchorType, RunLimit, TimeLimit,
        WaitAnchorType, WaitLimit, WorkResolution,
    },
    CoordinatorError, Result,
};
use cautions::Suggestion;
use corrections::Correction;
use located::{listed, misplaced, named};
use registry_platform_yaml::{
    ApiVersion, Diagnostic, DisplayText, Document, EnvelopeRule, Expect, FormatSpec, LocalId,
    Reader,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::Path,
};
pub(crate) use titles::Identifiers;
use titles::Titles;

/// Exit opened when a changes-requested correction wait expires without a
/// timely submitted revision.
pub(super) const CORRECTION_OVERDUE_EXIT: &str = "correction-overdue";

pub(super) type Starts<'a> = BTreeMap<String, (&'a String, &'a Start)>;
pub(super) type Offers<'a> = BTreeMap<String, InstalledOffer<'a>>;
type Files = BTreeMap<String, String>;

const DRAFT_VERSION: &str = "id.registrystack.org/formats/coordinator/draft/v1";
pub(in crate::authoring) const DRAFT_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "CoordinatorDraft",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(DRAFT_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Choices {
    start: Option<String>,
    placements: Vec<Placement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    examples: Vec<examples::Example>,
    #[serde(rename = "limitSeconds", skip_serializing_if = "Option::is_none")]
    limit_seconds: Option<Timeout>,
    /// The time for the whole procedure in calendar dates, instead of seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<RunLimit>,
    /// Where a calendar limit ends its last day. The owner never sets it: it
    /// is the one of the installation, or of the version that was saved.
    #[serde(skip)]
    timezone: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    endings: Vec<Ending>,
    #[serde(rename = "deadlineFollowUp", skip_serializing_if = "Option::is_none")]
    deadline_follow_up: Option<Duty>,
    #[serde(rename = "caseReference", skip_serializing_if = "Option::is_none")]
    case_reference: Option<CaseReferenceField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    joins: Vec<joins::Join>,
}

impl Choices {
    /// The time for the whole procedure, once it is set in one form.
    fn time_limit(&self) -> Option<TimeLimit> {
        one_form(
            self.limit_seconds.as_ref(),
            self.limit.map(|limit| limit.after),
        )
    }

    /// The time zone that the limits of this procedure need. Every limit is
    /// in one form, and one in calendar dates has a time zone to end in.
    fn check_limits(&self) -> Result<Option<&str>> {
        if self.limit.is_some() && self.limit_seconds.is_some() {
            return Err(misplaced(
                "/limit",
                "The whole procedure has two time limits.",
                "Remove limitSeconds (the one in hours or in days of 24 hours), or limit (the one in days, months or years).",
            ));
        }
        let mut dated = self.limit.map(|_| "/limit".to_owned());
        for (index, placement) in self.placements.iter().enumerate() {
            if placement.limit.is_none() {
                continue;
            }
            let path = format!("/placements/{index}/limit");
            if placement.wait_seconds.is_some() {
                return Err(misplaced(
                    path,
                    format!("The wait of {} has two time limits.", placement.id),
                    "Remove waitSeconds (the one in hours or in days of 24 hours), or limit (the one in days, months or years).",
                ));
            }
            dated.get_or_insert(path);
        }
        match (dated, self.timezone.as_deref()) {
            (None, _) => Ok(None),
            (Some(_), Some(timezone)) => Ok(Some(timezone)),
            (Some(path), None) => Err(misplaced(
                path,
                "A limit in days, months or years ends at midnight, and this project names no time zone.",
                "Ask IT to add the time zone of the institution to dependencies.yaml, such as timezone: Africa/Dakar. Until then, give the limit in hours or in days of 24 hours.",
            )),
        }
    }
}

fn one_form(seconds: Option<&Timeout>, amount: Option<CalendarAmount>) -> Option<TimeLimit> {
    match (seconds, amount) {
        (Some(seconds), None) => Some(TimeLimit::Seconds(seconds.get())),
        (None, Some(amount)) => Some(TimeLimit::Calendar(amount)),
        _ => None,
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct Ending {
    id: String,
    from: String,
    exit: String,
    label: DisplayText,
    /// What the owner confirmed. A proposal is only ever part of the report.
    #[serde(skip_serializing_if = "Option::is_none")]
    meaning: Option<Meaning>,
    #[serde(skip_serializing_if = "Option::is_none")]
    follow_up: Option<Duty>,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Duty {
    office: LocalId,
    work: DisplayText,
    /// Close the work only on the answer of the service that issued a receipt.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    confirmation: Option<Confirmation>,
    /// What closes the work of an ending. Without it, the office decides.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    resolution: Option<WorkResolution>,
}

impl Duty {
    fn closed_by_person(&self) -> bool {
        self.resolution == Some(WorkResolution::RecordedReference)
    }

    // The service answers for one accepted receipt. Every route into the ending
    // must have passed the call that returned it, or the work could never close.
    fn check_receipt(
        &self,
        path: &str,
        passed: &BTreeMap<&str, &str>,
        choices: &Choices,
        offers: &Offers,
    ) -> Result<()> {
        let Some(confirmation) = &self.confirmation else {
            return Ok(());
        };
        let step = confirmation.receipt.as_str();
        let issued = passed.get(step).copied() == Some(NEXT_EXIT)
            && choices
                .placements
                .iter()
                .any(|p| p.id == step && offers[p.selected()].after().is_some());
        if !issued {
            return Err(misplaced(
                format!("{path}/confirmation/receipt"),
                "No accepted receipt is certain to exist when this ending is reached.",
                "Set confirmation.receipt (the receipt to confirm) to a service function that follows a disposition and was accepted on every route to this ending.",
            ));
        }
        Ok(())
    }

    fn declare(
        &self,
        (path, owner): (&str, &str),
        workflow: &mut Value,
        installation: &Installation,
    ) -> Result<()> {
        let prepared = &installation.work_lists;
        let list = prepared.get(&self.office).ok_or_else(|| {
            misplaced(
                format!("{path}/office"),
                format!("The office of {owner} is not prepared for this project."),
                format!(
                    "Choose one of {}, or add the office to workLists in dependencies.yaml.",
                    listed(prepared.keys().map(|id| located::office(id, prepared)))
                ),
            )
        })?;
        if !valid_line(&self.work) {
            return Err(misplaced(
                format!("{path}/work"),
                format!("The outstanding work of {owner} is not one nonblank line of at most 512 bytes."),
                "Describe the work in one short line.",
            ));
        }
        workflow["workLists"][self.office.as_str()] = json!({"label":list.label});
        Ok(())
    }
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Placement {
    id: String,
    /// The installed activity. An owner's question uses the identifier of its
    /// step here, and leaves it out of every saved copy.
    #[serde(default, skip_serializing_if = "own::has_no_service")]
    offer: String,
    /// A question in the owner's own words, in place of an installed activity.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    ask: Option<OwnQuestion>,
    /// The owner's own name. Its only saved copy is the task in the diagram.
    #[serde(skip_serializing_if = "Option::is_none")]
    label: Option<DisplayText>,
    #[serde(rename = "copiedFrom", skip_serializing_if = "Option::is_none")]
    copied_from: Option<Origin>,
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    from: String,
    exit: String,
    /// The office chosen for a question or a decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    office: Option<LocalId>,
    /// What happens when an owner's question gets no answer in time.
    #[serde(rename = "whenLate", skip_serializing_if = "Option::is_none")]
    when_late: Option<WhenLate>,
    #[serde(rename = "waitSeconds", skip_serializing_if = "Option::is_none")]
    wait_seconds: Option<Timeout>,
    /// The time for an answer or a decision in calendar dates, instead of seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    limit: Option<WaitLimit>,
    /// Elapsed time from entering this wait. The notice of a decision goes to
    /// its own office, and that of an owner's question to the office in tell.
    #[serde(
        rename = "reminderAfterSeconds",
        skip_serializing_if = "Option::is_none"
    )]
    reminder_after_seconds: Option<Timeout>,
    /// Elapsed time after changes-requested to wait for a later submitted
    /// revision of the reviewed BReg record before routing to correction-overdue.
    #[serde(
        rename = "correctionWaitSeconds",
        skip_serializing_if = "Option::is_none"
    )]
    correction_wait_seconds: Option<Timeout>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sources: Option<Vec<SourceChoice>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<Vec<super::classification::Row>>,
}

/// The original release step. The local procedure owns its current routes and policy.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct Origin {
    /// Local alias of the reviewed activity release.
    activity: LocalId,
    /// Step identifier within that release, independent of this procedure's identifiers.
    step: LocalId,
}

impl Placement {
    // Input roles stay scoped to the original service. Only the interpretation
    // of the provider's reply can change for an individual placement.
    fn selected(&self) -> &str {
        self.provider.as_deref().unwrap_or(&self.offer)
    }

    /// How long this activity waits, once it is set in one form.
    fn wait(&self) -> Option<TimeLimit> {
        one_form(
            self.wait_seconds.as_ref(),
            self.limit.map(|limit| limit.after),
        )
    }

    /// Whether the owner keeps the step open until the limit of the case.
    fn keeps_waiting(&self) -> bool {
        self.when_late.as_ref().is_some_and(WhenLate::keeps_waiting)
    }

    /// Whether the drawing has a wait of its own for this step.
    fn waits(&self) -> bool {
        self.wait().is_some() || self.keeps_waiting()
    }

    /// The timer of the wait. The engine needs one that is shorter than the
    /// limit of the case. A step that keeps waiting gets the longest possible.
    /// That exists only for a limit in seconds: the shortest and the longest
    /// time until a calendar date differ by days, and an answer on the last of
    /// them would be lost. `check_late` refuses such a step.
    fn timer(&self, limit: Option<TimeLimit>) -> Option<TimeLimit> {
        if !self.keeps_waiting() {
            return self.wait();
        }
        match limit? {
            TimeLimit::Seconds(limit) => Some(TimeLimit::Seconds(limit.saturating_sub(1).max(1))),
            TimeLimit::Calendar(_) => None,
        }
    }

    /// The office that gets the notice of this step.
    fn told(&self) -> Option<&LocalId> {
        match &self.when_late {
            Some(late) => late.tell(),
            None => self.office.as_ref(),
        }
    }

    /// The time after which the office is late, once the owner chose what
    /// happens then.
    fn late_after(&self) -> Option<TimeLimit> {
        match self.when_late.as_ref()? {
            WhenLate::KeepWaiting { .. } => {
                let after = self.reminder_after_seconds.as_ref()?;
                Some(TimeLimit::Seconds(after.get()))
            }
            WhenLate::CloseCase {} => self.wait(),
        }
    }

    /// Refuse a time or an office that does not go with the owner's choice.
    fn check_late(
        &self,
        place: &str,
        who: &str,
        case: Option<TimeLimit>,
        installation: &Installation,
    ) -> Result<()> {
        let refused = |member: &str, message: String, action: &str| {
            Err(misplaced(format!("{place}/{member}"), message, action))
        };
        if self.ask.is_none() {
            return match &self.when_late {
                None => Ok(()),
                Some(_) => refused(
                    "whenLate",
                    format!("{who} is not a question of your own."),
                    "Remove whenLate (what happens when this step is late). The work of a service has waitSeconds (a time limit).",
                ),
            };
        }
        if self.keeps_waiting() {
            let own = [
                ("waitSeconds", self.wait_seconds.is_some()),
                ("limit", self.limit.is_some()),
            ];
            if let Some((member, _)) = own.into_iter().find(|(_, set)| *set) {
                return refused(
                    member,
                    format!("{who} keeps waiting until the case ends, so it has no time limit of its own."),
                    &format!("Remove {member} (the time limit of this step), or choose close-case (close the case) in whenLate (what happens when this step is late)."),
                );
            }
            if case.is_some_and(TimeLimit::is_calendar) {
                return refused(
                    "whenLate",
                    format!("{who} cannot keep waiting in a procedure whose limit is in days, months or years."),
                    "Set limitSeconds (a time in hours or in days of 24 hours) for the whole procedure in place of its calendar limit. Or choose close-case (close the case) and set limit (a time in days, months or years) for this step.",
                );
            }
        }
        match (&self.reminder_after_seconds, self.when_late.as_ref().and_then(WhenLate::tell)) {
            (Some(_), None) => refused(
                "reminderAfterSeconds",
                format!("The notice about {who} goes to no office."),
                "Choose keep-waiting (keep the case open) in whenLate (what happens when this step is late) and name an office in tell (the office that gets the notice), or remove reminderAfterSeconds (the time until the notice).",
            ),
            (None, Some(_)) => refused(
                "whenLate/tell",
                format!("Nothing says when this office is told that {who} is late."),
                "Set reminderAfterSeconds (the time until the notice), or remove tell (the office that gets the notice).",
            ),
            (Some(_), Some(office))
                if installation
                    .work_lists
                    .get(office)
                    .is_none_or(|list| list.reminder.is_none()) =>
            {
                let prepared = installation.work_lists.iter();
                let prepared = prepared.filter(|(_, list)| list.reminder.is_some());
                let prepared =
                    listed(prepared.map(|(id, _)| located::office(id, &installation.work_lists)));
                let action = if prepared.is_empty() {
                    "Ask the person who runs the installation to prepare a reminder for an office in dependencies.yaml.".to_owned()
                } else {
                    format!("Choose one of {prepared}.")
                };
                refused(
                    "whenLate/tell",
                    format!("The office that should be told about {who} has no prepared notice."),
                    &action,
                )
            }
            _ => Ok(()),
        }
    }
}

fn alternative(
    id: &str,
    installed: &InstalledOffer,
    other: &str,
    proposed: &InstalledOffer,
) -> bool {
    id != other
        && id.split_once('.').map(|(_, name)| name) == other.split_once('.').map(|(_, name)| name)
        && installed.compatible(proposed)
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct SourceChoice {
    /// The pack that supplies the information, when it is not the activity's
    /// own. A question of the owner has no pack and always names it. The answer
    /// of an office has the identifier of that office after an at sign.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pack: Option<String>,
    /// Required information supplied as one record to this activity.
    role: LocalId,
    /// Identifier of the selected earlier activity or the start.
    from: String,
}

impl SourceChoice {
    fn fact<'s>(&'s self, own: &'s str) -> Fact<'s> {
        (self.pack.as_deref().unwrap_or(own), &self.role)
    }
}

fn refusal(message: &'static str) -> CoordinatorError {
    CoordinatorError::new("procedure.draft", message).suggest(
        "Check the selected installation and repair the unfinished procedure before continuing.",
    )
}

fn stored(project: &Release, root: &Path, checked: bool) -> Result<Option<Files>> {
    match root.join("draft").symlink_metadata() {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Ok(metadata) if metadata.is_dir() => (),
        _ => return Err(refusal("The draft must be a local directory.")),
    }
    let draft = project.child("draft")?;
    if checked && draft.exact_files([]).is_ok() {
        return Ok(None);
    }
    let names = ["workflow.yaml", "procedure.bpmn"];
    draft
        .exact_files(names)
        .map_err(|_| refusal("A draft requires exactly its workflow and its diagram."))?;
    names
        .into_iter()
        .map(|name| {
            Ok((
                name.to_owned(),
                String::from_utf8(draft.read_bytes(name)?)
                    .map_err(|_| refusal("The draft files must contain UTF-8 text."))?,
            ))
        })
        .collect::<Result<_>>()
        .map(Some)
}

fn reopen(files: &Files) -> Result<Choices> {
    let doc = draft_document("draft/workflow.yaml", &files["workflow.yaml"])?;
    decode_choices(&doc, &files["procedure.bpmn"])
}

fn foreign() -> CoordinatorError {
    refusal("The draft files do not match the files this checker generates. Keep both copies and review the workflow and diagram with the original checker.")
}

/// The choices in the saved draft, and whether the installation changed since.
/// Check the two saved references before trying to resolve any offers.
/// Otherwise a changed installation can look like a mistake in the route.
fn resume(
    files: &Files,
    base: Option<&checked::Base>,
    installation: &Installation,
    mode: Mode,
) -> Result<(Choices, bool)> {
    let path = "draft/workflow.yaml";
    let doc = draft_document(path, &files["workflow.yaml"])?;
    let previous: String = doc
        .decode_at("/draft/base")
        .map_err(CoordinatorError::from_report)?;
    if previous != base.map_or("empty", |b| b.digest.as_str()) {
        return Err(CoordinatorError::new("procedure.draft",
            "The saved draft and the current checked procedure refer to different versions.")
            .at(path, "/draft/base")
            .suggest("Keep both versions. Reopen a copy of the draft with the checked files it was based on, then compare your changes with the current procedure."));
    }
    let dependencies: String = doc
        .decode_at("/draft/dependencies")
        .map_err(CoordinatorError::from_report)?;
    let changed = dependencies != installation.digest;
    if changed {
        // Only its owner can look at the draft again. Nothing is tried, saved
        // as a version or shared on the word of another installation.
        if !matches!(mode, Mode::Draft | Mode::Plan) {
            return Err(CoordinatorError::new(
                "procedure.draft",
                "The installation changed since this draft was saved.",
            )
            .at(path, "/draft/dependencies")
            .suggest("Open the draft, check it and save it again. Then play every case again."));
        }
        // The lines that follow from the installation cannot be compared. A
        // comment or another layout is still work of a person.
        let written = serde_norway::to_string(&doc.to_json_value()).map_err(|_| foreign())?;
        if written != files["workflow.yaml"] {
            return Err(foreign());
        }
    }
    let diagram = &files["procedure.bpmn"];
    let mut choices = decode_choices(&doc, diagram)?;
    diagram::name(&mut choices, diagram)?;
    Ok((choices, changed))
}

/// An editor keeps this in sight until the owner saves the draft.
fn installation_changed() -> Diagnostic {
    let mut warning = Diagnostic::warning(
        "procedure.draft.installation-changed",
        "/draft/dependencies",
        "The installation changed since this draft was saved. The draft was worked out again from your choices. Changes that somebody made by hand in the generated files are not kept.",
        "Check the procedure and save the draft. Saving a version runs every case again with the services and offices of now.",
    );
    warning.source = Some(registry_platform_yaml::Source {
        file: "draft/workflow.yaml".into(),
        line: None,
        column: None,
    });
    warning
}

fn draft_document(path: &str, source: &str) -> Result<Document> {
    Reader::new(path)
        .with_hook(&mut registry_platform_config::AuthoredExpressions)
        .read(source.as_bytes(), &Expect::one(&DRAFT_FORMAT))
        .map_err(CoordinatorError::from_report)
}

fn decode_choices(doc: &Document, diagram: &str) -> Result<Choices> {
    #[derive(Deserialize)]
    #[serde(remote = "Self", rename_all = "kebab-case", deny_unknown_fields)]
    enum Binding {
        Call {
            offer: Option<String>,
            ask: Option<Box<OwnQuestion>>,
            #[serde(rename = "copiedFrom")]
            copied_from: Option<Origin>,
            provider: Option<String>,
            office: Option<LocalId>,
            #[serde(rename = "whenLate")]
            when_late: Option<WhenLate>,
            #[serde(rename = "ifUnchanged")]
            _if_unchanged: Option<LocalId>,
            #[serde(rename = "input")]
            _input: Option<super::AuthoredMapping>,
            sources: Option<Vec<SourceChoice>>,
            rule: Option<Vec<super::classification::Row>>,
            limit: Option<WaitLimit>,
        },
        Finish {
            #[serde(rename = "outcome")]
            _outcome: LocalId,
            meaning: Option<Meaning>,
            #[serde(rename = "followUp")]
            follow_up: Option<Duty>,
        },
    }
    registry_platform_yaml::tagged_union!(Binding);
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Workflow {
        start: Option<String>,
        bindings: BTreeMap<String, Binding>,
        #[serde(default, rename = "workLists")]
        _work_lists: BTreeMap<LocalId, super::super::procedure::WorkList>,
        #[serde(default, rename = "outcomes")]
        _outcomes: BTreeMap<LocalId, super::super::Schema>,
        #[serde(rename = "deadlineSeconds")]
        limit_seconds: Option<Timeout>,
        limit: Option<RunLimit>,
        timezone: Option<String>,
        #[serde(rename = "deadlineFollowUp")]
        deadline_follow_up: Option<Duty>,
        #[serde(rename = "caseReference")]
        case_reference: Option<CaseReferenceField>,
        #[serde(rename = "processId")]
        _process_id: String,
        #[serde(rename = "procedure")]
        _procedure: String,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Draft {
        #[serde(rename = "base")]
        _base: String,
        #[serde(rename = "dependencies")]
        _dependencies: String,
        #[serde(default)]
        examples: Vec<examples::Example>,
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct WorkingCopy {
        draft: Draft,
        workflow: Workflow,
    }
    let WorkingCopy {
        draft,
        mut workflow,
    } = doc.decode().map_err(CoordinatorError::from_report)?;
    let invalid = || refusal("The draft diagram no longer matches its bindings.");
    let xml = roxmltree::Document::parse_with_options(
        diagram,
        roxmltree::ParsingOptions {
            nodes_limit: 8192,
            ..Default::default()
        },
    )
    .map_err(|_| invalid())?;
    let mut waits = BTreeMap::new();
    let mut dated = BTreeSet::new();
    let mut reminders = BTreeMap::new();
    let mut corrections = BTreeMap::new();
    for timer in xml
        .descendants()
        .filter(|node| node.has_tag_name("boundaryEvent"))
    {
        if timer
            .children()
            .any(|node| node.has_tag_name("errorEventDefinition"))
        {
            let attached = timer
                .attribute("attachedToRef")
                .filter(|id| valid_id(id, "work-"))
                .ok_or_else(invalid)?;
            if timer
                .attribute("id")
                .and_then(|id| id.strip_prefix("refusal-"))
                != Some(attached)
                || timer
                    .attribute("cancelActivity")
                    .is_some_and(|cancel| cancel != "true")
            {
                return Err(invalid());
            }
            continue;
        }
        // The binding holds the length of a limit in calendar dates.
        if timer
            .descendants()
            .any(|node| node.has_tag_name("timeDate") && node.text() == Some("limit"))
        {
            let id = timer
                .attribute("attachedToRef")
                .and_then(|id| id.strip_prefix("wait-"))
                .ok_or_else(invalid)?;
            if matches!(timer.attribute("cancelActivity"), Some("true") | None) && dated.insert(id)
            {
                continue;
            }
            return Err(invalid());
        }
        let duration = timer
            .descendants()
            .find(|node| node.has_tag_name("timeDuration"))
            .and_then(|node| node.text())
            .and_then(seconds)
            .ok_or_else(|| {
                refusal("Give each timer whole days, hours, minutes or seconds up to one year, such as P14D. Keep the word limit in the timer of a wait in calendar days, months or years.")
            })?;
        if let Some(id) = timer
            .attribute("attachedToRef")
            .and_then(|id| id.strip_prefix("revision-"))
        {
            if timer
                .attribute("cancelActivity")
                .is_some_and(|cancel| cancel != "true")
                || corrections.insert(id, duration).is_some()
            {
                return Err(invalid());
            }
            continue;
        }
        let id = timer
            .attribute("attachedToRef")
            .and_then(|id| id.strip_prefix("wait-"))
            .ok_or_else(invalid)?;
        let timers = match timer.attribute("cancelActivity") {
            Some("false") => &mut reminders,
            Some("true") | None => &mut waits,
            _ => return Err(invalid()),
        };
        if timers.insert(id, duration).is_some() {
            return Err(invalid());
        }
    }
    let mut placements = Vec::new();
    let mut endings = Vec::new();
    let mut joins = Vec::new();
    let mut reached = BTreeSet::new();
    let labels = xml
        .descendants()
        .filter(|n| n.has_tag_name("endEvent"))
        .filter_map(|n| Some((n.attribute("id")?, n.attribute("name")?)))
        .collect::<BTreeMap<_, _>>();
    for edge in xml
        .descendants()
        .filter(|node| node.has_tag_name("sequenceFlow"))
    {
        let id = edge.attribute("targetRef").ok_or_else(invalid)?;
        if id.starts_with("result-")
            || id.starts_with("wait-")
            || id.starts_with("revision-")
            || id.starts_with("pending-")
            || id.starts_with("notify-")
            || id.starts_with("notified-")
            || id.starts_with("late-")
            || edge.parent().is_some_and(|n| n.has_tag_name("subProcess"))
        {
            // Internal edges of one activity are verified by the canonical
            // file comparison along with the layout and timer attachments.
            continue;
        }
        let source = edge.attribute("sourceRef").ok_or_else(invalid)?;
        if source.starts_with("revision-") {
            // Checked correction return edge back to its BReg record read.
            continue;
        }
        let (from, exit) = if source == "start" {
            ("start", "next")
        } else if let Some(parent) = source.strip_prefix("limit-") {
            (parent, PENDING_EXIT)
        } else if let Some(parent) = source.strip_prefix("correction-limit-") {
            (parent, CORRECTION_OVERDUE_EXIT)
        } else if let Some(parent) = source.strip_prefix("refusal-") {
            (parent, super::service_function::REFUSED_EXIT)
        } else if valid_id(source, "work-") {
            // Only a record read, disposition or service function leaves its task without a choice.
            (source, NEXT_EXIT)
        } else {
            let condition = edge
                .children()
                .find(|n| n.tag_name().name() == "conditionExpression")
                .and_then(|n| n.text())
                .ok_or_else(invalid)?;
            (
                source.strip_prefix("result-").ok_or_else(invalid)?,
                condition,
            )
        };
        // The first edge places a destination. Any later one joins it.
        if !reached.insert(id) {
            joins.push(joins::Join {
                from: from.to_owned(),
                exit: exit.to_owned(),
                to: id.to_owned(),
            });
            continue;
        }
        match workflow.bindings.remove(id).ok_or_else(invalid)? {
            Binding::Call {
                offer,
                ask,
                copied_from,
                provider,
                office,
                when_late,
                sources,
                rule,
                limit,
                ..
            } => placements.push(Placement {
                limit: if limit.is_some() == dated.remove(id) {
                    limit
                } else {
                    return Err(refusal("The timer of a wait and its limit in the bindings do not match. Restore the diagram, and change the limit in choices.json."));
                },
                // The timer of a step that keeps waiting follows from the limit
                // of the case and is not a choice.
                wait_seconds: waits
                    .remove(id)
                    .filter(|_| !when_late.as_ref().is_some_and(WhenLate::keeps_waiting)),
                when_late,
                label: None,
                copied_from,
                provider,
                office,
                rule,
                sources,
                id: id.to_owned(),
                offer: offer.unwrap_or_default(),
                ask: ask.map(|question| *question),
                from: from.to_owned(),
                exit: exit.to_owned(),
                reminder_after_seconds: reminders.remove(id),
                correction_wait_seconds: corrections.remove(id),
            }),
            Binding::Finish {
                meaning, follow_up, ..
            } => endings.push(Ending {
                id: id.to_owned(),
                from: from.to_owned(),
                exit: exit.to_owned(),
                label: DisplayText::new(*labels.get(id).ok_or_else(invalid)?)
                    .map_err(|_| invalid())?,
                meaning,
                follow_up,
            }),
        }
    }
    if !workflow.bindings.is_empty()
        || !waits.is_empty()
        || !dated.is_empty()
        || !reminders.is_empty()
        || !corrections.is_empty()
    {
        return Err(invalid());
    }
    Ok(Choices {
        start: workflow.start,
        examples: draft.examples,
        limit_seconds: workflow.limit_seconds,
        limit: workflow.limit,
        timezone: workflow.timezone,
        placements,
        endings,
        joins,
        deadline_follow_up: workflow.deadline_follow_up,
        case_reference: workflow.case_reference,
    })
}

fn valid_id(id: &str, prefix: &str) -> bool {
    id.strip_prefix(prefix).is_some_and(|n| {
        !n.is_empty()
            && n.len() <= 9
            && !n.starts_with('0')
            && n.bytes().all(|b| b.is_ascii_digit())
    })
}

fn escaped(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

struct Preview {
    files: Files,
    labels: BTreeMap<String, String>,
    workflow: Value,
    points: Vec<Value>,
    /// Each reason that a point gives, in words.
    reasons: BTreeMap<joins::Unavailable, &'static str>,
    suppliers: Vec<Value>,
    resolved: BTreeMap<String, Vec<SourceChoice>>,
    disposition_links: BTreeMap<String, (String, String)>,
    function_links: BTreeMap<String, (String, String)>,
    /// The decision before each order that needs one.
    order_links: BTreeMap<String, String>,
    corrections: BTreeMap<String, Correction>,
    distinct_record_guards: BTreeMap<String, Vec<(String, String)>>,
    entry_inputs: BTreeMap<String, String>,
    /// Warnings about the reading of a record that a decision uses.
    readings: Vec<Diagnostic>,
    /// Requests that no office would see, because it has them already.
    repeated: Vec<corrections::Repeated>,
    /// Orders that a way reaches without the decision that they need.
    undecided: Vec<approvals::Undecided>,
    max_points: usize,
    layout_redrawn: bool,
}

enum Picker<'a> {
    Verify,
    /// The place for a shared activity and the diagram a modeller returned.
    Edit(Option<&'a share::Destination>, Option<&'a str>),
}

fn read_target<'a>(
    installed: &InstalledOffer<'a>,
    read: &'a super::record_read::RecordRead,
    inputs: &BTreeMap<&str, &'a str>,
    outputs: &super::Outputs<'a>,
    read_targets: &BTreeMap<&str, joins::ReadTarget<'a>>,
) -> Option<joins::ReadTarget<'a>> {
    let connection = installed.service.operations[&installed.work.operation]
        .connection
        .as_str();
    let collection = read.collection.as_str();
    let source = *inputs.get(read.id_from.slot.as_str())?;
    let field = read.id_from.field.0.as_str();
    if source == "start" {
        return Some(joins::ReadTarget {
            connection,
            collection,
            source: "start",
            field: ("", field),
        });
    }
    let (_, producer) = outputs.get(source)?;
    if let Some(prior_read) = &producer.record {
        let path = prior_read.path(field);
        if path == super::record_read::RECORD_ID {
            if let Some(&target) = read_targets.get(source) {
                if target.connection == connection && target.collection == collection {
                    return Some(target);
                }
            }
        }
        return Some(joins::ReadTarget {
            connection,
            collection,
            source,
            field: (path, ""),
        });
    }
    let expose = producer.expose.as_ref()?;
    Some(joins::ReadTarget {
        connection,
        collection,
        source,
        field: (expose.path.0.as_str(), field),
    })
}

/// Guard steps whose runtime subject could alias an earlier reviewed or
/// pre-write read on the same BReg `(connection, collection)`.
fn collect_distinct_guards(
    disposition_links: &BTreeMap<String, (String, String)>,
    decision_sources: &BTreeMap<&str, (&str, joins::ReadTarget<'_>, &str)>,
    read_targets: &BTreeMap<&str, joins::ReadTarget<'_>>,
    routes: &joins::Routes<'_>,
    ancestors: &BTreeMap<&str, BTreeMap<&str, &str>>,
    choices: &Choices,
) -> Result<BTreeMap<String, Vec<(String, String)>>> {
    let dominates = |earlier: &str, later: &str| {
        ancestors
            .get(later)
            .is_some_and(|prior| prior.contains_key(earlier))
    };
    let same_collection = |a: joins::ReadTarget<'_>, b: joins::ReadTarget<'_>| {
        a.connection == b.connection && a.collection == b.collection && a != b
    };
    // Whether a correction that never comes leads from this decision to that step.
    let overdue = |decision: &str, step: &str| {
        let placed = choices.placements.iter().map(|p| (&p.from, &p.exit, &p.id));
        let joined = choices.joins.iter().map(|j| (&j.from, &j.exit, &j.to));
        placed.chain(joined).any(|(from, exit, to)| {
            from == decision
                && exit == CORRECTION_OVERDUE_EXIT
                && (to == step || routes.is_before(to, step))
        })
    };
    let mut guards: BTreeMap<String, BTreeSet<(String, String)>> = BTreeMap::new();
    for (disp_id, (read_a, dec_a)) in disposition_links {
        let Some(&(offer_a, target_a, _)) = decision_sources.get(dec_a.as_str()) else {
            continue;
        };
        // A later review under the same decision over a different input on the
        // same collection cannot silently supersede dec_a at runtime. Nor can
        // an office doubt the approved record unseen, under any decision.
        for (&dec_id, &(dec_offer, target_cur, read_cur)) in decision_sources {
            if dec_id != dec_a.as_str()
                && (dec_offer == offer_a || overdue(dec_id, disp_id))
                && same_collection(target_cur, target_a)
                && routes.is_before(dec_a.as_str(), dec_id)
                && routes.is_before(dec_id, disp_id.as_str())
            {
                if !dominates(read_a.as_str(), dec_id) {
                    return Err(refusal(
                        "Place a later review of the same collection only where the earlier reviewed read is in scope so distinct records can be verified.",
                    ));
                }
                guards
                    .entry(dec_id.to_owned())
                    .or_default()
                    .insert((read_cur.to_owned(), read_a.clone()));
            }
        }
        // If another guarded write on the same collection runs after read_a and
        // can reach disp_id, attach the guard to that write's branch-local
        // approval first so no-write branches stay usable even when read_b
        // precedes the fork.
        for (prev_disp_id, (read_b, dec_b)) in disposition_links {
            let Some(&target_b) = read_targets.get(read_b.as_str()) else {
                continue;
            };
            if prev_disp_id == disp_id
                || !same_collection(target_b, target_a)
                || !routes.is_before(read_a.as_str(), prev_disp_id.as_str())
                || !routes.is_before(prev_disp_id.as_str(), disp_id.as_str())
            {
                continue;
            }
            let write_dominates = dominates(prev_disp_id.as_str(), disp_id.as_str());
            let branch_local_dec_b = dominates(read_a.as_str(), dec_b.as_str())
                && (!dominates(dec_b.as_str(), disp_id.as_str()) || write_dominates);
            if branch_local_dec_b {
                guards
                    .entry(dec_b.clone())
                    .or_default()
                    .insert((read_b.clone(), read_a.clone()));
            } else if write_dominates && dominates(read_b.as_str(), dec_a.as_str()) {
                guards
                    .entry(dec_a.clone())
                    .or_default()
                    .insert((read_a.clone(), read_b.clone()));
            } else if dominates(read_a.as_str(), dec_b.as_str()) {
                guards
                    .entry(dec_b.clone())
                    .or_default()
                    .insert((read_b.clone(), read_a.clone()));
            } else if dominates(read_b.as_str(), dec_a.as_str()) {
                guards
                    .entry(dec_a.clone())
                    .or_default()
                    .insert((read_a.clone(), read_b.clone()));
            } else {
                return Err(refusal(
                    "Read a fresh record after a conditional write on the same collection before recording another disposition.",
                ));
            }
        }
    }
    Ok(guards
        .into_iter()
        .map(|(step, pairs)| (step, pairs.into_iter().collect()))
        .collect())
}

/// Name the input without one certain source, and the steps that offer it.
fn unsupplied(
    place: &str,
    id: &str,
    role: &str,
    sources: Vec<&str>,
    approved: Option<&str>,
    choices: &Choices,
    offers: &Offers,
) -> CoordinatorError {
    let who = named(id, choices, offers);
    if sources.is_empty() {
        return misplaced(
            place,
            format!("{who} needs {role}, which no earlier step on this route supplies."),
            format!("Place {id} after an activity that supplies {role}."),
        );
    }
    let offered = sources
        .iter()
        .map(|visit| named(visit, choices, offers))
        .collect::<Vec<_>>()
        .join(" or ");
    misplaced(
        place,
        format!("{who} has no single source for {role}. It can come from {offered}."),
        match approved.filter(|read| sources.contains(read)) {
            Some(read) => format!("Set sources (the source of the information) for {id}: {role} from {read}, the read that was approved."),
            None => format!("Set sources (the source of the information) for {id}: {role} from the one of these activities that it should rely on."),
        },
    )
}

/// Say what stands between a disposition and the approval it needs.
fn unapproved(
    place: &str,
    id: &str,
    (decision, approved): (&str, &str),
    (read_id, target): (&str, joins::ReadTarget<'_>),
    guard: &joins::GuardState,
    choices: &Choices,
    offers: &Offers,
) -> CoordinatorError {
    let who = named(id, choices, offers);
    if guard.changed(read_id) {
        return misplaced(
            place,
            format!("{who} relies on the record read at {read_id}, which an earlier action has already changed."),
            format!("Read the record again, ask for a decision on that read, and place {id} after its approval."),
        );
    }
    match guard.approved(decision, target, approved) {
        Some((read, visit)) => misplaced(
            place,
            format!("{} decided on the record read at {read}, but {who} would act on the one read at {read_id}.", named(visit, choices, offers)),
            format!("Choose {read} as the source of {id}, or ask for a decision on the record read at {read_id}."),
        ),
        None => misplaced(
            place,
            format!(
                "{who} needs the result {} of the activity {decision} ({}) on the record read at {read_id}.",
                located::worded(approved, offers.get(decision)),
                offers.get(decision).map_or(decision, |offer| offer.work.label.as_str()),
            ),
            format!("Ask for that decision and place {id} on the route for its result, before any other decision on the record."),
        ),
    }
}

// A new branch starts with only its parent's evidence. Never infer a supplier
// from an identical field name, from a sibling branch or from a failed step.
fn calculate(
    choices: &Choices,
    installation: &Installation,
    starts: &Starts,
    offers: &Offers,
    base: Option<&checked::Base>,
    picker: Picker<'_>,
) -> Result<Preview> {
    if let Some(base) = base {
        base.require_examples(choices)?;
    }
    for (index, example) in choices.examples.iter().enumerate() {
        example.check_events(starts).map_err(|error| {
            let field = error.field.clone().unwrap_or_default();
            error.at(located::CHOICES, format!("/examples/{index}{field}"))
        })?;
    }
    if choices.placements.len() > 64 || (choices.start.is_none() && !choices.placements.is_empty())
    {
        return Err(refusal("Choose a start before adding up to 64 activities."));
    }
    if choices.endings.len() > 64 || (choices.start.is_none() && !choices.endings.is_empty()) {
        return Err(refusal("Choose a start before adding up to 64 endings."));
    }
    let mut facts = Facts::default();
    let mut repeated = Vec::new();
    let mut undecided = Vec::new();
    let mut workflow = json!({"procedure":"procedure.bpmn","processId":"procedure","bindings":{}});
    if let Some(limit) = &choices.limit_seconds {
        workflow["deadlineSeconds"] = json!(limit);
    }
    if let Some(timezone) = choices.check_limits()? {
        workflow["timezone"] = json!(timezone);
    }
    if let Some(limit) = &choices.limit {
        workflow["limit"] = json!(limit);
    }
    if let Some(reference) = &choices.case_reference {
        workflow["caseReference"] = json!(reference);
    }
    if let Some(duty) = &choices.deadline_follow_up {
        if choices.start.is_none() || choices.time_limit().is_none() {
            return Err(misplaced(
                "/deadlineFollowUp",
                "Work after the deadline needs a start and an overall limit.",
                "Choose a start and set limitSeconds (the longest time for the whole procedure), or remove deadlineFollowUp (the office for the work after the deadline).",
            ));
        }
        if duty.confirmation.is_some() {
            return Err(misplaced(
                "/deadlineFollowUp/confirmation",
                "The procedure can reach its limit before a service issues a receipt.",
                "Set confirmation on an ending instead.",
            ));
        }
        if duty.resolution.is_some() {
            return Err(misplaced(
                "/deadlineFollowUp/resolution",
                "A person may always close the work of a case that stopped at its limit.",
                "Remove resolution here. Set it on an ending instead.",
            ));
        }
        duty.declare(
            ("/deadlineFollowUp", "the deadline"),
            &mut workflow,
            installation,
        )?;
        workflow["deadlineFollowUp"] = json!(duty);
    }
    if let Some(id) = &choices.start {
        let (alias, start) = starts.get(id).ok_or_else(|| {
            misplaced(
                "/start",
                "This start is not installed.",
                format!(
                    "Choose one of {}.",
                    listed(starts.keys().map(String::as_str))
                ),
            )
        })?;
        facts.start(alias, start);
        workflow["start"] = json!(id);
    }
    let mut points = BTreeMap::from([(("start".to_owned(), "next".to_owned()), facts)]);
    let mut guards = BTreeMap::from([(
        ("start".to_owned(), "next".to_owned()),
        joins::GuardState::default(),
    )]);
    let mut outputs = BTreeMap::new();
    let mut suppliers = Vec::new();
    let mut resolved = BTreeMap::new();
    share::check_origins(choices, installation, offers)?;
    let mut ancestors = BTreeMap::from([("start", BTreeMap::new())]);
    let mut producers = BTreeMap::new();
    let mut read_targets: BTreeMap<&str, joins::ReadTarget<'_>> = BTreeMap::new();
    let mut decision_sources: BTreeMap<&str, (&str, joins::ReadTarget<'_>, &str)> = BTreeMap::new();
    let mut disposition_reads: BTreeMap<&str, (&str, joins::ReadTarget<'_>)> = BTreeMap::new();
    let mut disposition_offers: BTreeMap<&str, (&str, &str, &str)> = BTreeMap::new();
    let mut disposition_links: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut function_links: BTreeMap<String, (String, String)> = BTreeMap::new();
    let mut order_links: BTreeMap<String, String> = BTreeMap::new();
    let mut corrections: BTreeMap<String, Correction> = BTreeMap::new();
    let mut used = BTreeSet::new();
    let mut timers = BTreeSet::new();
    let mut routes = joins::Routes::new(choices, offers);
    for (index, placement) in choices.placements.iter().enumerate() {
        let Placement {
            label: _,
            id,
            from,
            exit,
            offer,
            ask: question,
            copied_from,
            provider,
            office,
            when_late,
            wait_seconds,
            limit,
            reminder_after_seconds,
            correction_wait_seconds,
            sources,
            rule,
        } = placement;
        let wait = placement.wait();
        let place = format!("/placements/{index}");
        if !valid_id(id, "work-") || workflow["bindings"].get(id).is_some() {
            return Err(misplaced(
                format!("{place}/id"),
                "Each activity needs an identifier of its own.",
                "Use work- and a number that no other activity has.",
            ));
        }
        let installed = offers.get(offer).ok_or_else(|| {
            misplaced(
                format!("{place}/offer"),
                format!("{id} uses an activity that is not installed."),
                format!(
                    "Choose one of {}.",
                    listed(offers.keys().map(String::as_str))
                ),
            )
        })?;
        let who = named(id, choices, offers);
        let InstalledOffer {
            alias, work, exits, ..
        } = installed;
        if let Some(limit) = wait_seconds {
            if let Some(observation) = installed.observation() {
                if limit.get() < observation.interval_seconds.get() {
                    return Err(misplaced(
                        format!("{place}/waitSeconds"),
                        format!(
                            "The wait of {who} is shorter than the interval between two checks."
                        ),
                        "Allow at least one interval of the service.",
                    ));
                }
            } else if installed.ask().is_none() {
                return Err(misplaced(
                    format!("{place}/waitSeconds"),
                    format!("{who} answers at once and has no wait."),
                    "Remove waitSeconds (the time limit of this step). Only report checks and requests to an office can wait.",
                ));
            }
        }
        if limit.is_some() && installed.ask().is_none() {
            return Err(misplaced(
                format!("{place}/limit"),
                format!("{who} cannot wait until a calendar date."),
                "Remove limit (the time in days, months or years). Set it for the whole procedure, or on a question or a decision for an office. A report check takes waitSeconds (a time in hours or in days of 24 hours).",
            ));
        }
        placement.check_late(&place, &who, choices.time_limit(), installation)?;
        if let (Some(after), None) = (reminder_after_seconds, question) {
            if !installed
                .ask()
                .is_some_and(|ask| ask.purpose == Purpose::Approval)
                || office
                    .as_ref()
                    .and_then(|id| installation.work_lists.get(id))
                    .and_then(|list| list.reminder.as_ref())
                    .is_none()
            {
                return Err(misplaced(
                    format!("{place}/reminderAfterSeconds"),
                    format!("{who} has no office with a prepared reminder."),
                    "Choose a decision office with a prepared reminder or remove the reminder.",
                ));
            }
            if wait.is_none_or(|wait| !TimeLimit::Seconds(after.get()).fits_in(wait)) {
                return Err(CoordinatorError::new(
                    "procedure.draft",
                    "The reminder must come before the decision wait ends.",
                )
                .at(
                    "choices.json",
                    format!("/placements/{index}/reminderAfterSeconds"),
                )
                .suggest("Choose an earlier reminder, remove it, or keep a longer wait."));
            }
        }
        if wait.is_some() {
            timers.insert(id.as_str());
        }
        let route = joins::Route {
            path: place.clone(),
            to: id,
            from,
            exit,
        };
        let first = joins::open(&route, choices, offers, &points, &mut used, &timers)?;
        let mut prior = ancestors[from.as_str()].clone();
        prior.insert(from.as_str(), exit.as_str());
        let mut guard = guards[&(from.clone(), exit.clone())].clone();
        let mut incoming = vec![(place.clone(), (from, exit), first)];
        for (index, join) in routes.take(id) {
            let route = join.route(index);
            let facts = joins::open(&route, choices, offers, &points, &mut used, &timers)?;
            let mut other = ancestors[join.from.as_str()].clone();
            other.insert(join.from.as_str(), join.exit.as_str());
            prior.retain(|visit, exit| other.get(visit) == Some(exit));
            guard.join(&guards[&(join.from.clone(), join.exit.clone())]);
            incoming.push((format!("/joins/{index}"), (&join.from, &join.exit), facts));
        }
        if let Some((path, (from, _), _)) = incoming.iter().find(|(_, (from, exit), _)| {
            exit.as_str() == PENDING_EXIT && routes.ask(from).is_some()
        }) {
            return Err(joins::unanswered(path, from, choices, offers));
        }
        routes.check_inputs(placement, installed, &incoming)?;
        let mut available = first.clone();
        for (_, _, facts) in &incoming[1..] {
            available.join(facts);
        }
        routes.enter(id, incoming.iter().map(|(_, route, _)| *route).collect());
        if !work.supplies().is_empty() {
            producers.insert(id.as_str(), (alias, *work));
        }
        let roles = installed.facts();
        let shown = answers::shown(id, choices, offers);
        let mut chosen = BTreeMap::new();
        workflow["bindings"][id] = match question {
            Some(question) => json!({"type":"call", "ask":question}),
            None => json!({"type":"call", "offer":offer}),
        };
        if let Some(limit) = limit {
            workflow["bindings"][id]["limit"] = json!(limit);
        }
        if let Some(origin) = copied_from {
            workflow["bindings"][id]["copiedFrom"] = json!(origin);
        }
        if let Some(office) = office {
            let ask = installed.ask();
            if !ask
                .as_ref()
                .is_some_and(|ask| ask.offices.contains_key(office))
            {
                let (message, action) = match ask {
                    Some(ask) => (
                        format!(
                            "This office cannot {} at {who}.",
                            match ask.purpose {
                                Purpose::Approval => "make the decision",
                                Purpose::Answer => "answer the question",
                            }
                        ),
                        format!(
                            "Choose one of {}.",
                            listed(
                                ask.offices
                                    .keys()
                                    .map(|id| located::office(id, &installation.work_lists))
                            )
                        ),
                    ),
                    None => (
                        format!("{who} does not go to an office."),
                        "Remove office. Only a question or a decision goes to one.".into(),
                    ),
                };
                return Err(misplaced(format!("{place}/office"), message, action));
            }
            workflow["bindings"][id]["office"] = json!(office);
        }
        if let Some(late) = when_late {
            workflow["bindings"][id]["whenLate"] = json!(late);
        }
        let selected = if let Some(other) = provider {
            let proposed = offers.get(other)
                .filter(|candidate| alternative(offer, installed, other, candidate))
                .ok_or_else(|| misplaced(
                    format!("{place}/provider"),
                    format!("This service cannot take the place of the one chosen for {who}."),
                    "Choose another installed version of this activity with the same inputs, request, timing and findings.",
                ))?;
            workflow["bindings"][id]["provider"] = json!(other);
            proposed
        } else {
            installed
        };
        if let Some(rows) = rule {
            selected
                .work
                .classification
                .as_ref()
                .ok_or_else(|| {
                    misplaced(
                        format!("{place}/rule"),
                        format!("{who} has no table of findings."),
                        "Remove rule, or choose an activity with observations.",
                    )
                })?
                .effective(Some(rows))
                .map_err(|error| error.at(located::CHOICES, format!("{place}/rule")))?;
            workflow["bindings"][id]["rule"] = json!(rows);
        }
        if let Some(sources) = sources {
            let names = roles
                .iter()
                .copied()
                .chain(shown.iter().map(answers::Shown::fact))
                .map(|fact| installed.fact_name(fact))
                .collect::<Vec<_>>();
            if sources.is_empty() || sources.len() > names.len() {
                return Err(misplaced(
                    format!("{place}/sources"),
                    format!("{who} needs one source for each input."),
                    format!(
                        "Name each of these inputs at most once, or remove sources: {}.",
                        listed(names.iter().map(String::as_str))
                    ),
                ));
            }
            for (number, source) in sources.iter().enumerate() {
                let fact = source.fact(alias);
                // An activity's own pack has one spelling in a saved copy.
                if source.pack.as_ref() == Some(*alias) {
                    return Err(misplaced(
                        format!("{place}/sources/{number}/pack"),
                        format!("{alias} is already the pack of {who}."),
                        "Remove pack. Name it only for information from another pack.",
                    ));
                }
                let answer = shown.iter().find(|answer| answer.fact() == fact);
                let capable = if let Some(answer) = answer {
                    answer.from.contains(&source.from.as_str())
                } else if source.from == "start" {
                    starts
                        .values()
                        .any(|(owner, start)| (owner.as_str(), &start.produces) == fact)
                } else {
                    let from = source.from.as_str();
                    producers.get(from).is_some_and(|(owner, work)| {
                        let outputs = work.supplies().into_iter();
                        let mut outputs =
                            outputs.filter(|output| (owner.as_str(), output.produces) == fact);
                        if work.own.is_some() {
                            // Several results of a question supply the same, so
                            // the routes into this step need not share one.
                            return outputs.next().is_some()
                                && available.candidates(fact.0, fact.1).contains(&from);
                        }
                        outputs.any(|output| prior.get(from).is_some_and(|exit| output.on(exit)))
                    })
                };
                if !(roles.contains(&fact) || answer.is_some())
                    || !capable
                    || chosen.insert(fact, source.from.as_str()).is_some()
                {
                    return Err(misplaced(
                        format!("{place}/sources/{number}"),
                        format!("This source does not supply the named input to {who} on every route."),
                        format!(
                            "Choose an earlier activity that supplies it. The inputs are {}, each named once.",
                            listed(names.iter().map(String::as_str))
                        ),
                    ));
                }
            }
            let mut asked = BTreeMap::new();
            for answer in &shown {
                let Some(&visit) = chosen.get(&answer.fact()) else {
                    continue;
                };
                if *asked.entry(answer.office).or_insert(visit) != visit {
                    return Err(misplaced(
                        format!("{place}/sources"),
                        format!("{who} would show the answer to one question and the public reason of another one."),
                        "Choose the same question for both parts of an office's answer.",
                    ));
                }
            }
            // Keep the owner's choice through a change of start. If it stops
            // supplying the role there will be no mapping until it is repaired.
            workflow["bindings"][id]["sources"] = json!(sources);
        }
        ancestors.insert(id.as_str(), prior);
        let mut found = BTreeMap::new();
        let mut selected = available.clone();
        for &fact in &roles {
            let (pack, role) = fact;
            suppliers.push(installed.in_pack(
                fact,
                json!({"id":id,"role":role,"from":available.candidates(pack,role)}),
            ));
            if let Some(producer) = selected.resolve(pack, role, chosen.get(&fact).copied()) {
                resolved
                    .entry(id.clone())
                    .or_insert_with(Vec::new)
                    .push(SourceChoice {
                        pack: (pack != *alias).then(|| pack.to_owned()),
                        role: role.clone(),
                        from: producer.to_owned(),
                    });
                routes.resolves(id, fact);
                found.insert(fact, producer);
            }
        }
        // An answer that a decision only shows is no input of it. It has a
        // source where every way asked the office, and a fixed text elsewhere.
        let mut shows = Vec::new();
        for answer in &shown {
            if let Some(text) = answer.absent() {
                shows.push((answer.name, Reference::Literal { value: json!(text) }));
                continue;
            }
            let (pack, role) = answer.fact();
            suppliers.push(json!({"id":id,"pack":pack,"role":role,"from":answer.from}));
            let only = (answer.from.len() == 1).then(|| answer.from[0]);
            let Some(visit) = chosen.get(&answer.fact()).copied().or(only) else {
                continue;
            };
            resolved
                .entry(id.clone())
                .or_insert_with(Vec::new)
                .push(SourceChoice {
                    pack: Some(pack.to_owned()),
                    role: role.clone(),
                    from: visit.to_owned(),
                });
            let step = Reference::Step {
                step: format!("wait-{visit}"),
                path: Some(Own::supplied_path(answer.field)),
            };
            shows.push((answer.name, step));
        }
        let complete = found.len() == roles.len();
        let open = roles.iter().find(|fact| !found.contains_key(*fact));
        let open = open.map_or("", |(_, role)| role.as_str());
        let inputs = installed
            .inputs
            .iter()
            .filter_map(|(slot, fact)| Some((slot.as_str(), *found.get(fact)?)))
            .collect::<BTreeMap<_, _>>();
        // A decision without one certain source approved nothing yet.
        let unsourced = |decision: &str| {
            suppliers.iter().find_map(|row| {
                let visit = row["id"].as_str()?;
                let role = row["role"].as_str()?;
                // An open choice between shown answers does not undo a decision.
                if row["pack"].is_string() {
                    return None;
                }
                let mut chosen = resolved.get(visit).into_iter().flatten();
                let mut placed = choices.placements.iter();
                let number = placed.position(|p| p.id == visit && p.offer == decision)?;
                if !ancestors[id.as_str()].contains_key(visit)
                    || chosen.any(|source| source.role.as_str() == role)
                {
                    return None;
                }
                let from = row["from"].as_array().into_iter().flatten();
                Some(unsupplied(
                    &format!("/placements/{number}"),
                    visit,
                    role,
                    from.filter_map(Value::as_str).collect(),
                    None,
                    choices,
                    offers,
                ))
            })
        };
        if let (Some(disp), false) = (installed.disposition(), complete) {
            let decision = format!("{}.{}", installed.alias, disp.decision);
            let on = disp.on_decision.as_str();
            let reads = available.candidates(alias, open).into_iter();
            let reads = reads.filter_map(|read| Some((read, *read_targets.get(read)?)));
            let reads = reads.collect::<Vec<_>>();
            let mut current = reads.iter().filter(|(read, target)| {
                guard
                    .current_approval(&decision, *target, read, on)
                    .is_some()
            });
            let first = current.next();
            // No choice of a source helps before the record has an approval.
            if let (None, Some(&read), None) = (first, reads.last(), unsourced(&decision)) {
                let needed = (decision.as_str(), on);
                return Err(unapproved(
                    &place, id, needed, read, &guard, choices, offers,
                ));
            }
            let approved = first.map(|(read, _)| *read);
            let approved = approved.filter(|_| current.next().is_none());
            return Err(unsupplied(
                &place,
                id,
                open,
                available.candidates(alias, open),
                approved,
                choices,
                offers,
            ));
        }
        if installed.after().is_some() && !complete {
            return Err(unsupplied(
                &place,
                id,
                open,
                available.candidates(alias, open),
                None,
                choices,
                offers,
            ));
        }
        if complete {
            match (
                installed.ask(),
                installed.disposition(),
                installed.service_function(),
                office,
            ) {
                (None, None, None, _) => {
                    workflow["bindings"][id]["input"] =
                        json!(installed.mapping(&inputs, &outputs)?);
                    if let Some(read) = installed.record() {
                        if let Some(target) =
                            read_target(installed, read, &inputs, &outputs, &read_targets)
                        {
                            read_targets.insert(id.as_str(), target);
                        }
                    }
                }
                (None, Some(disp), None, _) => {
                    let read_id = *inputs.get(disp.record.as_str()).ok_or_else(|| {
                        refusal("Choose the reviewed record read before recording its disposition.")
                    })?;
                    let Some(&target) = read_targets.get(read_id) else {
                        return Err(misplaced(
                            place,
                            format!("{who} would act on a record that this procedure has not read."),
                            "Read the record from its register first, ask for the decision on that read, and choose the read as the source.",
                        ));
                    };
                    let expected_decision = format!("{}.{}", installed.alias, disp.decision);
                    let Some(decision_id) = guard.current_approval(
                        &expected_decision,
                        target,
                        read_id,
                        disp.on_decision.as_str(),
                    ) else {
                        if let Some(error) = unsourced(&expected_decision) {
                            return Err(error);
                        }
                        return Err(unapproved(
                            &place,
                            id,
                            (&expected_decision, disp.on_decision.as_str()),
                            (read_id, target),
                            &guard,
                            choices,
                            offers,
                        ));
                    };
                    workflow["bindings"][id]["ifUnchanged"] = json!(read_id);
                    workflow["bindings"][id]["input"] =
                        json!(installed.disposition_mapping(disp, &inputs, &outputs)?);
                    disposition_reads.insert(id.as_str(), (read_id, target));
                    disposition_offers.insert(id.as_str(), (offer.as_str(), read_id, decision_id));
                    disposition_links
                        .insert(id.clone(), (read_id.to_owned(), decision_id.to_owned()));
                }
                (None, None, Some(func), _) if func.after().is_none() => {
                    workflow["bindings"][id]["input"] =
                        json!(installed.mapping(&inputs, &outputs)?);
                }
                (None, None, Some(func), _) => {
                    let read_id = *inputs.values().next().ok_or_else(|| {
                        refusal(
                            "Choose the reviewed record read before calling its post-disposition service function.",
                        )
                    })?;
                    let expected_disp = installed
                        .after()
                        .map(|after| format!("{}.{after}", installed.alias))
                        .unwrap_or_default();
                    let direct = (incoming.len() == 1 && exit == NEXT_EXIT)
                        .then(|| disposition_offers.get(from.as_str()).copied())
                        .flatten()
                        .filter(|&(disp_offer, disp_read_id, _)| {
                            disp_offer == expected_disp && disp_read_id == read_id
                        });
                    let Some((_, _, decision_id)) = direct else {
                        let before = match offers.get(&expected_disp) {
                            Some(offer) => format!("{expected_disp} ({})", offer.work.label),
                            None => expected_disp,
                        };
                        return Err(misplaced(
                            place,
                            format!("{who} must directly follow {before} for the same record read, once that has succeeded."),
                            "Place it there, with no step in between and no other route into it. Only one such service function can follow a disposition.",
                        ));
                    };
                    workflow["bindings"][id]["input"] =
                        installed.function_draft_input(func, from)?;
                    function_links.insert(id.clone(), (from.clone(), decision_id.to_owned()));
                }
                (Some(ask), _, _, Some(office)) => {
                    workflow["bindings"][id]["input"] =
                        json!(installed.ask_mapping(&ask, office, &inputs, &outputs, shows)?);
                    if ask.purpose == Purpose::Approval {
                        if let Some(slot) = ask.subject_slot() {
                            if let Some(&producer) = inputs.get(slot.as_str()) {
                                if let Some(&target) = read_targets.get(producer) {
                                    decision_sources
                                        .insert(id.as_str(), (offer.as_str(), target, producer));
                                }
                            }
                        }
                    }
                }
                // The request is fixed once an office has been chosen.
                (Some(_), _, _, None) => {}
                (None, Some(_), Some(_), _) => {
                    return Err(refusal(
                        "An activity cannot be both a disposition and a service function.",
                    ));
                }
            }
            if !work.supplies().is_empty() {
                outputs.insert(id.as_str(), (installed.output_step(id), *work));
            }
        }
        if let Some(needed) = installed.needed_decision() {
            let decisions = approvals::Decisions {
                choices,
                sources: &resolved,
                passed: &ancestors[id.as_str()],
                before: &cautions::upstream(id, choices),
            };
            // An input without a source is an open point of its own.
            let source = found.get(&(alias.as_str(), needed.role)).copied();
            let uses = |other: &str| source.is_none_or(|source| source == other);
            match decisions.approval(installed, &uses) {
                Some(visit) => {
                    order_links.insert(id.clone(), visit.to_owned());
                }
                None => undecided.extend(decisions.undecided(index, installed, source, offers)),
            }
        }
        if let Some(office) = office {
            repeated.extend(corrections::asked_before(
                id,
                (installed, office),
                &inputs,
                choices,
                offers,
                &resolved,
                &installation.work_lists,
            ));
        }
        let correction = installed
            .ask()
            .filter(|ask| {
                ask.purpose == Purpose::Approval
                    && wait.is_some()
                    && ask.results().any(|r| r == CHANGES_REQUESTED_EXIT)
            })
            .and_then(|ask| {
                // Until a source is chosen, the reading just before the decision counts.
                let slot = ask.subject_slot()?;
                let read = *inputs.get(slot.as_str()).unwrap_or(&from.as_str());
                let placed = choices.placements.iter().find(|p| p.id == read)?;
                let source = offers.get(placed.selected())?;
                let record = source.record()?;
                let evidence = record.revision.clone()?;
                let (pack, role) = installed.inputs[slot];
                // Offer a wait only after a read of the pack that supplies the
                // subject. Keep one already chosen, so that its draft still
                // opens and names the missing input.
                if *role != record.produces
                    || (pack != source.alias && correction_wait_seconds.is_none())
                    || (complete && installed.check_subject(&ask, &inputs, &outputs).is_err())
                {
                    return None;
                }
                Some(Correction {
                    repeats: corrections::between(read, id, choices),
                    read: read.to_owned(),
                    evidence,
                })
            });
        if correction_wait_seconds.is_some() && correction.is_none() {
            return Err(misplaced(
                format!("{place}/correctionWaitSeconds"),
                format!("{who} cannot wait for a correction here."),
                "A correction wait needs waitSeconds (a time limit for this step) and a decision that can ask for changes. The decision must be about a record read whose service declares revision evidence.",
            ));
        }
        if let Some(correction) = correction {
            let refused = corrections::refusal(
                id,
                (&correction.read, &correction.repeats),
                choices,
                offers,
                &resolved,
                &corrections,
            );
            match refused {
                Some((message, action)) if correction_wait_seconds.is_some() => {
                    return Err(misplaced(
                        format!("{place}/correctionWaitSeconds"),
                        message,
                        action,
                    ));
                }
                Some(_) => {}
                None => {
                    corrections.insert(id.clone(), correction);
                }
            }
        }
        for result in exits {
            let point_exit =
                if correction_wait_seconds.is_some() && result == CHANGES_REQUESTED_EXIT {
                    CORRECTION_OVERDUE_EXIT
                } else {
                    result.as_str()
                };
            let branch = available.on_exit(&selected, installed, id, result, complete);
            points.insert((id.clone(), point_exit.to_owned()), branch);
            let branch_guard = if let Some(&(decision_offer, target, read_id)) =
                decision_sources.get(id.as_str())
            {
                guard.after_decision(decision_offer, target, read_id, id.as_str(), point_exit)
            } else if let Some(&(read_id, target)) = disposition_reads.get(id.as_str()) {
                guard.after_disposition(target, read_id)
            } else if let Some(&target) = read_targets.get(id.as_str()) {
                guard.after_read(target, id.as_str())
            } else {
                guard.clone()
            };
            guards.insert((id.clone(), point_exit.to_owned()), branch_guard);
        }
    }
    for (index, ending) in choices.endings.iter().enumerate() {
        let Ending {
            id,
            from,
            exit,
            label,
            meaning,
            follow_up,
        } = ending;
        let place = format!("/endings/{index}");
        if !valid_id(id, "end-") || workflow["bindings"].get(id).is_some() {
            return Err(misplaced(
                format!("{place}/id"),
                "Each ending needs an identifier of its own.",
                "Use end- and a number that no other ending has.",
            ));
        }
        if !valid_line(label) {
            return Err(misplaced(
                format!("{place}/label"),
                format!("The name of {id} is not one nonblank line of at most 512 bytes."),
                "Give the ending a short name.",
            ));
        }
        if from == "start" {
            return Err(misplaced(
                format!("{place}/from"),
                format!("{id} would end the procedure before any activity."),
                "Add an activity before choosing an ending.",
            ));
        }
        let route = joins::Route {
            path: place.clone(),
            to: id,
            from,
            exit,
        };
        joins::open(&route, choices, offers, &points, &mut used, &timers)?;
        let mut prior = ancestors[from.as_str()].clone();
        prior.insert(from.as_str(), exit.as_str());
        for (index, join) in routes.take(id) {
            let route = join.route(index);
            joins::open(&route, choices, offers, &points, &mut used, &timers)?;
            let mut other = ancestors[join.from.as_str()].clone();
            other.insert(join.from.as_str(), join.exit.as_str());
            prior.retain(|visit, exit| other.get(visit) == Some(exit));
        }
        workflow["bindings"][id] = json!({"type":"finish","outcome":id});
        workflow["outcomes"][id] = json!({"type":"null"});
        if let Some(meaning) = meaning {
            workflow["bindings"][id]["meaning"] = json!(meaning);
        }
        if let Some(duty) = follow_up {
            let path = format!("{place}/followUp");
            duty.declare((&path, id), &mut workflow, installation)?;
            duty.check_receipt(&path, &prior, choices, offers)?;
            workflow["bindings"][id]["followUp"] = json!(duty);
        }
    }
    routes.finish()?;
    diagram::check_names(choices)?;
    let labels = diagram::labels(choices, offers);
    let generated = diagram::draw(choices, offers, &labels, &corrections);
    // The owner's latest drawing is the one in the saved draft.
    let written = match picker {
        Picker::Edit(_, Some(returned)) => Some(returned),
        _ => base.and_then(|base| base.exchanged.as_deref()),
    };
    let (xml, layout_redrawn) = match written {
        Some(original) => match exchange::revise(original, &generated) {
            Some(revised) => (revised, false),
            None => (exchange::captioned(original, generated), true),
        },
        None => (generated, false),
    };
    let yaml = working_copy(
        &workflow,
        &installation.digest,
        base.map_or("empty", |b| b.digest.as_str()),
        &choices.examples,
    )?;
    if xml.len() > registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES {
        return Err(refusal(
            "Reduce the draft to 1 MiB per file so it can be reopened.",
        ));
    }
    let files = BTreeMap::from([
        ("workflow.yaml".to_owned(), yaml),
        ("procedure.bpmn".to_owned(), xml),
    ]);
    // A checked executable needs every route but no picker. Installing a
    // larger catalogue must not make verification depend on display limits.
    let (catalogue, destination) = match picker {
        Picker::Verify => (None, None),
        Picker::Edit(destination, _) => (Some(offers), destination),
    };
    // Missing and ambiguous roles are disjoint and each role is listed once.
    let options: Vec<_> = catalogue
        .into_iter()
        .flatten()
        // An owner's question belongs to its own step and is not installed work.
        .filter(|(_, offer)| offer.work.own.is_none())
        .map(|(id, offer)| (id, offer, offer.facts()))
        .collect();
    let editing = catalogue.is_some();
    let width: usize = options
        .iter()
        .map(|(_, offer, roles)| {
            192 + (roles.len()
                + usize::from(
                    offer.disposition().is_some()
                        || offer.after().is_some()
                        || offer.needed_decision().is_some(),
                ))
                * 68
        })
        .sum::<usize>()
        // Up to 64 activities and 64 endings can continue an open point.
        + 128 * 20;
    // One initial point plus at most 64 exits on each of 64 placements.
    // Report the same ceiling to editors before they offer an impossible edit.
    let max_points = (12 * 1024 * 1024 / width.max(1)).min(1 + 64 * 64);
    if points.len() > max_points {
        return Err(refusal(
            "The proposed route has too many activity choices to display together.",
        ));
    }
    let entry_inputs = destination
        .and_then(|d| {
            points
                .get(&(d.from.clone(), d.exit.clone()))
                .map(|facts| facts.unique_inputs(d.service.as_str()))
        })
        .unwrap_or_default();
    // Listing what each destination lacks may not outgrow the same report.
    let mut room = 12 * 1024 * 1024 - points.len() * width;
    let mut continuations = BTreeMap::new();
    let mut reasons = BTreeMap::new();
    let mut offices = installation.work_lists.values();
    let questions = editing && offices.any(|office| office.questions.is_some());
    let mut records = BTreeMap::new();
    let mut before = BTreeMap::new();
    let points = points
        .iter()
        .map(|((from, exit), facts)| {
            // An open request can only be handed over, never worked past.
            let ending_only = exit == PENDING_EXIT && routes.ask(from).is_some();
            let mut passed = ancestors[from.as_str()].clone();
            passed.insert(from.as_str(), exit.as_str());
            let point_guard = &guards[&(from.clone(), exit.clone())];
            let available: Vec<_> = options
                .iter()
                .filter(|_| !ending_only)
                .map(|(id, offer, roles)| {
                    let alias = &offer.alias;
                    let mut missing: Vec<String> = roles
                        .iter()
                        .filter(|(pack, role)| facts.count(pack, role) == 0)
                        .map(|&fact| offer.fact_name(fact))
                        .collect();
                    if let Some(disp) = offer.disposition() {
                        let expected_decision = format!("{alias}.{}", disp.decision);
                        let role = offer.work.inputs[&disp.record].as_str();
                        let approved_match =
                            facts.candidates(alias, role).into_iter().any(|read_id| {
                                read_targets.get(read_id).is_some_and(|&target| {
                                    point_guard
                                        .current_approval(
                                            &expected_decision,
                                            target,
                                            read_id,
                                            disp.on_decision.as_str(),
                                        )
                                        .is_some()
                                })
                            });
                        if !approved_match {
                            missing.push(format!("{}.{}", disp.decision, disp.on_decision));
                        }
                    }
                    if let Some(needed) = offer.needed_decision() {
                        let sources = facts.candidates(alias, needed.role.as_str());
                        let decisions = approvals::Decisions {
                            choices,
                            sources: &resolved,
                            passed: &passed,
                            before: before.entry(from).or_insert_with(|| {
                                let mut before = cautions::upstream(from, choices);
                                before.insert(from);
                                before
                            }),
                        };
                        let uses = |source: &str| sources.contains(&source);
                        if decisions.approval(offer, &uses).is_none() {
                            missing.push(format!("{}.{}", needed.decision, needed.on_decision));
                        }
                    }
                    if let Some(after) = offer.after() {
                        let expected_disp = format!("{alias}.{after}");
                        let role = offer
                            .work
                            .inputs
                            .values()
                            .next()
                            .expect("checked single input slot")
                            .as_str();
                        let disp_match = exit == NEXT_EXIT
                            && disposition_offers.get(from.as_str()).is_some_and(
                                |&(disp_offer, disp_read_id, _)| {
                                    disp_offer == expected_disp
                                        && facts.candidates(alias, role).contains(&disp_read_id)
                                },
                            );
                        if !disp_match {
                            missing.push(format!("{after}.{NEXT_EXIT}"));
                        }
                    }
                    let mut available = json!({"id":id,"missing":missing});
                    if !installation.activities.is_empty() {
                        let ambiguous = roles
                            .iter()
                            .filter(|(pack, role)| facts.count(pack, role) > 1)
                            .map(|&fact| offer.fact_name(fact))
                            .collect::<Vec<_>>();
                        if !ambiguous.is_empty() {
                            available["ambiguous"] = json!(ambiguous);
                        }
                    }
                    available
                })
                .collect();
            let mut point = json!({"from":from,"exit":exit,"available":available});
            if ending_only {
                point["endingOnly"] = json!(true);
            }
            if questions {
                let why = if ending_only {
                    Some(joins::Unavailable::OpenRequest)
                } else {
                    let record = *records
                        .entry(from)
                        .or_insert_with(|| own::record_after(from, choices, starts, offers));
                    let known = record.is_some_and(|(pack, kind)| facts.count(pack, kind) > 0);
                    (!known).then_some(joins::Unavailable::NoRecord)
                };
                point["ask"] = json!({"possible":why.is_none()});
                if let Some(why) = why {
                    point["ask"]["why"] = json!(why);
                    reasons.insert(why, why.words());
                }
            }
            if let Some(found) = corrections.get(from) {
                if exit == CHANGES_REQUESTED_EXIT {
                    let mut correction = found.describe();
                    correction["minimumSeconds"] = json!(1);
                    correction["expiredExit"] = json!(CORRECTION_OVERDUE_EXIT);
                    point["correction"] = correction;
                } else if exit == CORRECTION_OVERDUE_EXIT {
                    if let Some(wait) = choices
                        .placements
                        .iter()
                        .find(|p| p.id == *from)
                        .and_then(|p| p.correction_wait_seconds.as_ref())
                    {
                        let mut correction = found.describe();
                        correction["waitSeconds"] = json!(wait.get());
                        correction["expiredExit"] = json!(CORRECTION_OVERDUE_EXIT);
                        point["correction"] = correction;
                    }
                }
            }
            if editing && !used.contains(&(from.clone(), exit.clone())) {
                // Results that supply nothing new continue in the same way.
                let supplies = producers
                    .get(from.as_str())
                    .map(|(_, work)| work.supplies())
                    .unwrap_or_default()
                    .into_iter()
                    .filter(|output| output.on(exit))
                    .map(|output| output.produces)
                    .collect::<Vec<_>>();
                let ((destinations, unavailable), size) = continuations
                    .entry((from, supplies, ending_only, point_guard))
                    .or_insert_with(|| {
                        // Another route into a corrected decision runs again with it.
                        let accepts = |to: &str| {
                            corrections.get(to).is_none_or(|correction| {
                                let read = correction.read.as_str();
                                let mut steps = corrections::between(read, from, choices);
                                steps.push(from.clone());
                                from == read
                                    || (passed.contains_key(read)
                                        && corrections::refusal(
                                            to,
                                            (read, &steps),
                                            choices,
                                            offers,
                                            &resolved,
                                            &corrections,
                                        )
                                        .is_none())
                            })
                        };
                        let found = routes.destinations(
                            (from, exit),
                            &accepts,
                            &points,
                            &passed,
                            &guards,
                            &read_targets,
                            &decision_sources,
                            &disposition_reads,
                        );
                        let size = json!(found).to_string().len();
                        (found, size.saturating_sub(128 * 20))
                    });
                room = room.checked_sub(*size).ok_or_else(|| {
                    refusal("The proposed route has too many activity choices to display together.")
                })?;
                point["destinations"] = json!(destinations);
                if !unavailable.is_empty() {
                    point["unavailable"] = json!(unavailable);
                    reasons.extend(unavailable.keys().map(|reason| (*reason, reason.words())));
                }
            }
            Ok(point)
        })
        .collect::<Result<_>>()?;
    let distinct_record_guards = collect_distinct_guards(
        &disposition_links,
        &decision_sources,
        &read_targets,
        &routes,
        &ancestors,
        choices,
    )?;
    let mut readings = cautions::readings(
        choices,
        offers,
        &resolved,
        &decision_sources,
        &read_targets,
        &installation.work_lists,
        &repeated,
    );
    readings.extend(cautions::same_record(
        choices,
        offers,
        &distinct_record_guards,
    ));
    Ok(Preview {
        labels,
        workflow,
        max_points,
        layout_redrawn,
        files,
        points,
        reasons,
        suppliers,
        resolved,
        disposition_links,
        function_links,
        order_links,
        corrections,
        distinct_record_guards,
        entry_inputs,
        readings,
        repeated,
        undecided,
    })
}

/// The last day of each calendar limit for a few starts, so that an editor can
/// show it beside the field and never has to count itself.
fn limit_examples(choices: &Choices) -> Result<Vec<Value>> {
    let whole = choices.time_limit().map(|limit| (None, limit));
    let steps = choices.placements.iter();
    let steps = steps.filter_map(|step| Some((Some(&step.id), step.wait()?)));
    let mut examples = Vec::new();
    for (step, limit) in whole.into_iter().chain(steps) {
        for (starts_on, last_day) in limit.example_days()? {
            let mut example = json!({"startsOn":starts_on,"lastDay":last_day});
            if let Some(step) = step {
                example["step"] = json!(step);
            }
            examples.push(example);
        }
    }
    Ok(examples)
}

fn working_copy(
    workflow: &Value,
    dependencies: &str,
    base: &str,
    predictions: &[examples::Example],
) -> Result<String> {
    let mut source = json!({"apiVersion":DRAFT_VERSION,"kind":DRAFT_FORMAT.kind,
        "draft":{"base":base,"dependencies":dependencies},"workflow":workflow});
    if !predictions.is_empty() {
        examples::validate_collection(predictions)?;
        source["draft"]["examples"] = json!(predictions);
    }
    let yaml =
        serde_norway::to_string(&source).map_err(|_| refusal("The draft could not be written."))?;
    if yaml.len() > registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES {
        return Err(refusal(
            "Reduce the draft to 1 MiB per file so it can be reopened.",
        ));
    }
    Ok(yaml)
}

/// The owner sees this beside the draft until the next version is saved, and
/// so does whoever reviews that version.
fn version_outdated(version: &str, outdated: &checked::Outdated) -> Diagnostic {
    use checked::Rest;
    let mut message = format!("Version {version} does not match the services and offices installed now. Either one of them changed since, or somebody changed the version by hand. ");
    match &outdated.rest {
        Rest::Same => {
            message.push_str("Everything else in the procedure is as the tool writes it today.")
        }
        Rest::Differs(file, _) => {
            message.push_str(&format!("The first other difference is in {file}."))
        }
        Rest::Unknown => message.push_str(
            "A choice of the version no longer fits, so the tool cannot compare the rest.",
        ),
    }
    message.push_str(" The tool cannot find every change by hand, and the next version keeps what it does not find.");
    if !outdated.unread.is_empty() {
        let unread = listed(outdated.unread.iter().map(LocalId::as_str));
        message.push_str(&format!(" These examples of the version cannot be read now, and the next version does not ask for them: {unread}."));
    }
    let mut warning = of_version(
        "procedure.version.installation-changed",
        "/authoring/dependencies",
        message,
        "Ask IT whether a service or an office changed. If not, compare the version with your last copy before you go on. Then check the procedure and save a new version. That runs every case again.",
    );
    if let Rest::Differs(file, path) = &outdated.rest {
        warning.related.push(registry_platform_yaml::Related {
            file: file.clone(),
            line: None,
            column: None,
            path: path.clone(),
            message: "The first other difference".into(),
        });
    }
    warning
}

/// An example that asks one question twice stops there, so nothing after that
/// place is compared with what it predicts.
fn version_unplayed(version: &str, unplayed: &[String]) -> Diagnostic {
    let unplayed = listed(unplayed);
    of_version(
        "procedure.version.examples-not-played",
        "/authoring/examples",
        format!("These examples of version {version} were not played, because they ask the same question twice under one policy: {unplayed}. The tool did not check where they end."),
        "Compare these examples with your last copy. If the procedure still asks twice, choose another office for the later question. Then check the procedure and save a new version. That runs every case again.",
    )
}

/// A version counts its calendar limits in its own time zone, and the next one
/// in the installed one.
fn version_rezoned(version: &str, own: &str, installed: Option<&str>) -> Diagnostic {
    let before =
        format!("Version {version} counts its days, months and years in the time zone {own}.");
    let (message, action) = match installed {
        Some(installed) => (
            format!("{before} The time zone installed now is {installed}. The next version uses that one, and a limit in days, months or years then ends at another midnight."),
            "Check the time zone with IT. If the procedure still has such a limit, check it too. Then save a new version.",
        ),
        None => (
            format!("{before} No time zone is installed now, so the next version cannot have such a limit. It needs no time zone for a limit in hours or in days of 24 hours."),
            "If the procedure still has such a limit, change it, or ask IT to add the time zone of the institution to dependencies.yaml again. Then save a new version.",
        ),
    };
    of_version(
        "procedure.version.timezone-changed",
        "/workflow/timezone",
        message,
        action,
    )
}

fn of_version(code: &str, path: &str, message: String, action: &str) -> Diagnostic {
    let mut warning = Diagnostic::warning(code, path, message, action);
    warning.source = Some(registry_platform_yaml::Source {
        file: "workflow.yaml".into(),
        line: None,
        column: None,
    });
    warning
}

/// A refusal, and behind it what changed since the owner saved. That can be
/// the reason why a choice is refused.
fn beside(notices: &[Diagnostic], mut error: CoordinatorError) -> CoordinatorError {
    let mut findings = error.report().into_diagnostics();
    findings.extend_from_slice(notices);
    error.diagnostics = findings.into();
    error.related_only = false;
    error
}

/// Choices that a changed installation no longer allows. The answer still has
/// them, so that an editor can open them at the place of the finding.
fn unfit(
    loose: bool,
    choices: &Choices,
    notices: &[Diagnostic],
    error: CoordinatorError,
) -> CoordinatorError {
    let mut error = beside(notices, error);
    if !loose {
        return error;
    }
    error.diagnostics[0].suggested_action.push_str(" The JSON report has all your choices. Save them as choices.json, correct this one there and run author . --plan.");
    error.with_members(json!({"choices":choices}))
}

#[expect(
    clippy::too_many_arguments,
    reason = "The installed project and how to answer are independent of the mode"
)]
pub(super) fn render(
    root: &Path,
    mode: Mode,
    installation: &Installation,
    starts: &Starts,
    installed: &Offers,
    mut diagnostics: registry_platform_yaml::Report,
    deny_warnings: bool,
    titles: &mut Titles,
) -> Result<Value> {
    let project = Release::project(root)?;
    let (base, initial) = checked::open(&project, installation, starts, installed, titles)?;
    let base = base.as_ref();
    let existing = stored(&project, root, base.is_some())?;
    let outdated = base.and_then(|base| base.outdated.as_ref().map(|outdated| (base, outdated)));
    let zone = installation.timezone.as_deref();
    let rezoned = base.and_then(|base| {
        let own = base.timezone.as_deref().filter(|own| Some(*own) != zone)?;
        Some(version_rezoned(&base.identity.version, own, zone))
    });
    // Without a draft of the owner there is only the version, which nothing may
    // try, save again or share.
    if outdated.is_some() && existing.is_none() && !matches!(mode, Mode::Draft | Mode::Plan) {
        return Err(checked::outdated());
    }
    let mut choices = initial;
    let mut opening = base;
    let mut changed = false;
    // The choices come from another installation, so one of them may not fit.
    let mut loose = (outdated.is_some() || rezoned.is_some()) && existing.is_none();
    let mut saved = None;
    if let Some(files) = &existing {
        let (found, other) = resume(files, base, installation, mode)?;
        (saved, changed, loose) = (Some(found), other, other);
    }
    // Every answer says this, also the one that a new version is reviewed with.
    let mut notices = Vec::new();
    notices.extend(changed.then(installation_changed));
    notices.extend(
        outdated.map(|(base, outdated)| version_outdated(&base.identity.version, outdated)),
    );
    let unplayed = base.filter(|base| !base.unplayed.is_empty());
    notices.extend(unplayed.map(|base| version_unplayed(&base.identity.version, &base.unplayed)));
    notices.extend(rezoned);
    for notice in &notices {
        diagnostics.push(notice.clone());
    }
    if loose && mode == Mode::Plan {
        // A plan brings its own choices. Earlier ones that no longer fit must
        // not keep the owner from repairing them.
        choices = Choices::default();
        opening = None;
    } else if let Some(saved) = saved {
        choices = saved;
        *titles = Titles::of(&choices, installed, installation);
        own::settle(&mut choices, installation, starts, installed)
            .map_err(|error| unfit(loose, &choices, &notices, error))?;
    }
    // A saved version keeps its time zone. The next one takes the installed one.
    choices.timezone.clone_from(&installation.timezone);
    // The owner's questions stand beside the installed work. Each edit of the
    // choices below can bring other ones.
    let (edited, revised);
    let asked = own::services(&mut choices, installation, starts, installed)
        .map_err(|error| unfit(loose, &choices, &notices, error))?;
    let opened = own::with(installation, installed, &asked);
    let mut offers = &opened;
    *titles = Titles::of(&choices, offers, installation);
    let destination = (mode == Mode::PlaceActivity)
        .then(|| share::destination(&project))
        .transpose()?;
    let mut preview = calculate(
        &choices,
        installation,
        starts,
        offers,
        opening,
        Picker::Edit(destination.as_ref(), None),
    )
    .map_err(|error| unfit(loose, &choices, &notices, error))?;
    // A modeller may return the saved diagram with another layout, other
    // timers, task or ending names or captions. Never overwrite anything else
    // the draft writer cannot reconstruct, including comments and bindings.
    let restored;
    let returned = if let Some(saved) = existing.as_ref().filter(|_| changed) {
        // Another installation can bring other lines, so there is nothing to
        // compare them with. Keep the layout where the drawing still fits.
        let source = saved["procedure.bpmn"].as_str();
        if !exchange::returned(source, source)? {
            return Err(foreign());
        }
        if mode == Mode::Draft {
            preview = calculate(
                &choices,
                installation,
                starts,
                offers,
                base,
                Picker::Edit(None, Some(source)),
            )?;
        }
        Some(source)
    } else if let Some(saved) = existing.as_ref().filter(|saved| **saved != preview.files) {
        let source = saved["procedure.bpmn"].as_str();
        preview = calculate(
            &choices,
            installation,
            starts,
            offers,
            base,
            Picker::Edit(destination.as_ref(), Some(source)),
        )?;
        let same = saved["workflow.yaml"] == preview.files["workflow.yaml"]
            && exchange::returned(source, &preview.files["procedure.bpmn"])?;
        if !same {
            return Err(foreign());
        }
        Some(source)
    } else if let Some(layout) = base
        .and_then(|b| b.exchanged.as_ref())
        .filter(|_| existing.is_some() && preview.layout_redrawn)
    {
        // Undo can restore the checked layout. Only the current draft can
        // supply captions, since a removed message ID might be used again.
        restored = exchange::captioned(&preview.files["procedure.bpmn"], layout.clone());
        Some(restored.as_str())
    } else {
        None
    };
    // A draft or version with this problem opens and can be changed, but it is
    // not tried, shared or saved.
    if !matches!(mode, Mode::Draft | Mode::Plan | Mode::PlaceActivity) {
        if let Some(problem) = rehearsal::repeated(&choices, &preview).into_iter().next() {
            return Err(located::in_choices(&project, &choices, problem.error));
        }
    }
    if mode == Mode::ExportActivity {
        if base.is_none() || existing.is_some() {
            return Err(refusal(
                "Finish the checked procedure and resolve any draft before sharing selected work.",
            ));
        }
        if unplayed.is_some() {
            let error = refusal("Some examples of the checked procedure ask the same question twice under one policy, so they cannot run.");
            let error = error.suggest("Open the procedure with author . --draft, choose another office for the later question and save a new version. Then share the selected work from that version.");
            return Err(beside(&notices, error));
        }
        // A shared activity carries the names of its service, not local ones.
        for placement in &mut choices.placements {
            placement.label = None;
        }
        let mut export = share::export(&project, &choices, &preview, offers)?;
        export["diagnostics"] = diagnostics.to_json_value();
        return Ok(export);
    }
    if matches!(mode, Mode::Rehearse | Mode::Example | Mode::Promote) {
        if mode == Mode::Promote {
            if let Some(problem) = rehearsal::same_endings(&choices).into_iter().next() {
                return Err(located::in_choices(&project, &choices, problem.error));
            }
        }
        if existing.is_none() {
            return Err(refusal("Save a draft before you try a case."));
        }
        if matches!(mode, Mode::Example | Mode::Promote)
            && !choices.placements.is_empty()
            && examples::guide(&choices, starts, offers)?.is_none()
        {
            return Err(rehearsal::unguided());
        }
        for caution in cautions::check(
            &choices,
            offers,
            &installation.work_lists,
            &preview.disposition_links,
            &preview.order_links,
        )
        .into_iter()
        .chain(preview.readings.iter().cloned())
        {
            diagnostics.push(caution);
        }
        if mode == Mode::Promote {
            for caution in cautions::unconfirmed(&choices, offers, &preview.disposition_links) {
                diagnostics.push(caution);
            }
        }
        let candidate = rehearsal::prepare(&choices, preview, installation, starts, offers)
            .map_err(|error| located::in_choices(&project, &choices, error))?;
        let mut response = match mode {
            Mode::Promote => examples::promote(
                &project,
                base,
                &choices,
                starts,
                offers,
                &candidate,
                &mut diagnostics,
            )?,
            Mode::Example => examples::run(
                &project,
                &choices,
                starts,
                offers,
                &candidate,
                &mut diagnostics,
            )?,
            _ => {
                let case = candidate
                    .try_fixture(&project.read_bytes("fixture.yaml")?, &mut diagnostics)?;
                json!({"capability":"procedure-rehearsal/v1","start":choices.start,"case":case})
            }
        };
        let said = diagnostics.diagnostics().to_vec();
        diagnostics = registry_platform_yaml::Report::new(
            diagnostics
                .into_diagnostics()
                .into_iter()
                .filter(|finding| !cautions::said_about_choices(finding, &said, &choices))
                .collect(),
        );
        for warning in diagnostics.diagnostics_mut() {
            let caution = match warning.code.as_str() {
                cautions::LONG_CASE => cautions::long_case(&choices),
                cautions::LONG_ROUTE => cautions::long_route(&choices, offers),
                _ => None,
            };
            if let Some(caution) = caution {
                *warning = caution;
            }
            if warning.code == "coordinator.project.duplicate-step-label" {
                warning.suggested_action = "Give the endings distinct names or review the labels in the installed service.".into();
            }
        }
        if deny_warnings && registry_platform_config::has_denied_warnings(diagnostics.diagnostics())
        {
            return Err(CoordinatorError::from_report(diagnostics));
        }
        response["diagnostics"] = diagnostics.to_json_value();
        if mode == Mode::Promote {
            // Everything that a person decides on: what is replaced, the
            // draft that is used up and what takes their place.
            let digest = base.map(|base| &base.digest);
            let seen = serde_json::to_vec(&(digest, &existing, &response["files"]));
            let seen = seen.map_err(|_| refusal("The version could not be compared."))?;
            response["review"] = json!(registry_platform_config::sha256_uri(&seen));
            // The save compares these with the files that it uses up.
            let mut read = base.map(|base| base.files.clone()).unwrap_or_default();
            for (name, text) in existing.iter().flatten() {
                let digest = registry_platform_config::sha256_uri(text.as_bytes());
                read.insert(format!("draft/{name}"), digest);
            }
            response["reviewedFiles"] = json!(read);
        }
        return Ok(response);
    }
    if let Some(destination) = destination {
        let before = choices.placements.len();
        share::place(
            destination,
            installation,
            &mut choices,
            base.map_or(&[], |b| b.placements.as_slice()),
            &preview.entry_inputs,
        )?;
        *titles = Titles::of(&choices, offers, installation);
        preview = calculate(
            &choices,
            installation,
            starts,
            offers,
            base,
            Picker::Edit(None, returned),
        )?;
        if choices.placements[before..].iter().any(|placement| {
            preview.workflow["bindings"][&placement.id]
                .get("input")
                .is_none()
        }) {
            return Err(refusal(
                "Choose a branch with one earlier source for each input to the shared activity.",
            ));
        }
    }
    if mode == Mode::Plan {
        choices = located::read(located::CHOICES, &project.read_bytes(located::CHOICES)?)?;
        choices.timezone.clone_from(&installation.timezone);
        *titles = Titles::of(&choices, installed, installation);
        edited = own::services(&mut choices, installation, starts, installed)
            .map_err(|error| beside(&notices, located::in_choices(&project, &choices, error)))?;
        revised = own::with(installation, installed, &edited);
        offers = &revised;
        *titles = Titles::of(&choices, offers, installation);
        joins::arrange(&mut choices)
            .map_err(|error| beside(&notices, located::in_choices(&project, &choices, error)))?;
        diagram::settle(&mut choices, offers);
        // Equal titles are numbered in the order of the routes.
        *titles = Titles::of(&choices, offers, installation);
        preview = calculate(
            &choices,
            installation,
            starts,
            offers,
            base,
            Picker::Edit(None, returned),
        )
        .map_err(|error| beside(&notices, located::in_choices(&project, &choices, error)))?;
    }
    if loose || matches!(mode, Mode::Plan | Mode::PlaceActivity) {
        // Do not offer a working copy the same reader would refuse to edit.
        reopen(&preview.files)?;
    }
    for caution in cautions::check(
        &choices,
        offers,
        &installation.work_lists,
        &preview.disposition_links,
        &preview.order_links,
    )
    .into_iter()
    .chain(cautions::long_case(&choices))
    .chain(cautions::long_route(&choices, offers))
    .chain(preview.readings.iter().cloned())
    {
        diagnostics.push(caution);
    }
    if deny_warnings && registry_platform_config::has_denied_warnings(diagnostics.diagnostics()) {
        return Err(CoordinatorError::from_report(diagnostics));
    }
    let fields = examples::guide(&choices, starts, offers)?;
    let starts: Vec<_> = starts
        .iter()
        .map(|(id, (_, s))| json!({"id":id,"label":s.label,"produces":s.produces}))
        .collect();
    // A small role reused by many offers can otherwise expand into a very
    // large review. Bound its repeated field names before copying them.
    let mut field_bytes = 0;
    let activities: Vec<_> = offers
        .iter()
        .map(|(id, installed)| {
            let mut inputs = Vec::new();
            // Review the required roles, not a field list inferred from
            // optional properties. Binding slots stay in the workflow.
            for fact in installed.facts() {
                let schema = installed.contract(fact)?;
                let mut fields = schema["required"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .filter_map(Value::as_str)
                    .collect::<Vec<_>>();
                fields.sort_unstable();
                if fields.len() > 64
                    || fields
                        .iter()
                        .any(|name| name.trim().is_empty() || name.len() > 256)
                {
                    return Err(refusal(
                        "Use at most 64 named input fields of up to 256 bytes per role.",
                    ));
                }
                field_bytes += fields.iter().map(|name| name.len() + 3).sum::<usize>();
                if field_bytes > 1024 * 1024 {
                    return Err(refusal(
                        "The selected services require too many fields to review together.",
                    ));
                }
                inputs.push(installed.in_pack(fact, json!({"role":fact.1,"fields":fields})));
            }
            let wait = installed
                .observation()
                .map(|o| json!({"intervalSeconds":o.interval_seconds,"pendingExit":PENDING_EXIT}))
                .or_else(|| {
                    installed
                        .ask()
                        .map(|_| {
                            let mut wait = json!({"minimumSeconds":1});
                            // Only a step that can end by itself has a limit.
                            if installed.exits.iter().any(|exit| exit == PENDING_EXIT) {
                                wait["pendingExit"] = json!(PENDING_EXIT);
                                if installation.timezone.is_some() {
                                    wait["calendar"] = json!({"anchor":WaitAnchorType::WaitOpened});
                                }
                            }
                            wait
                        })
                });
            let mut entry = json!({"id":id,"label":installed.work.label,"kind":installed.work.kind,
                "exits":installed.exits,"exitLabels":located::exit_labels(installed),
                "connection":installed.read().connection,
                "inputs":inputs,"needs":located::needs(installed, offers)?,"wait":wait});
            field_bytes += entry["needs"].to_string().len();
            match (
                installed.ask(),
                installed.disposition(),
                installed.service_function(),
            ) {
                (Some(ask), _, _) => {
                    let key = ask.purpose.key();
                    entry[key] = installed.describe_ask(&ask)?;
                    field_bytes += entry[key].to_string().len();
                    if field_bytes > 1024 * 1024 {
                        return Err(refusal(
                            "The selected services require too many fields to review together.",
                        ));
                    }
                }
                (None, Some(disp), _) => {
                    entry["disposition"] = installed.describe_disposition(disp)?;
                    field_bytes += entry["disposition"].to_string().len();
                    if field_bytes > 1024 * 1024 {
                        return Err(refusal(
                            "The selected services require too many fields to review together.",
                        ));
                    }
                }
                (None, None, Some(func)) => {
                    entry["function"] = installed.describe_function(func)?;
                    field_bytes += entry["function"].to_string().len();
                    if field_bytes > 1024 * 1024 {
                        return Err(refusal(
                            "The selected services require too many fields to review together.",
                        ));
                    }
                }
                (None, None, None) => {
                    entry["request"] = installed.request();
                    if installed.record().is_some() {
                        field_bytes += entry["request"].to_string().len();
                        if field_bytes > 1024 * 1024 {
                            return Err(refusal(
                                "The selected services require too many fields to review together.",
                            ));
                        }
                    }
                }
            }
            let closes = installed.ask().is_some()
                && installed.exits.iter().any(|exit| exit == PENDING_EXIT);
            let left = cautions::left_when_late(id, &choices, &installation.work_lists);
            let late = match &installed.work.own {
                Some(own) => own.late(left),
                // The work of a service always closes the case when it is late.
                None => closes.then(|| WhenLate::CloseCase {}.describe(left)),
            };
            if let Some(late) = late {
                entry["whenLate"] = late;
            }
            if let Some(table) = &installed.work.classification {
                entry["classification"] = json!(table);
                entry["release"] = installed.release();
                let alternatives: Vec<_> = offers.iter()
                    .filter(|(other, candidate)| alternative(id, installed, other, candidate))
                    .map(|(other, _)| other).collect();
                if !alternatives.is_empty() {
                    entry["alternatives"] = json!(alternatives);
                }
                field_bytes += entry["classification"].to_string().len() + entry["release"].to_string().len()
                    + entry.get("alternatives").map_or(0, |list| list.to_string().len());
                if field_bytes > 1024 * 1024 {
                    return Err(refusal("The selected services require too many fields and findings to review together."));
                }
            }
            Ok(entry)
        })
        .collect::<Result<_>>()?;
    let mut report = json!({"capability":"procedure-draft/v1","choices":choices,"starts":starts,
        "offices":installation.offices(),"activities":activities,"points":preview.points,
        "suppliers":preview.suppliers,"maxPoints":preview.max_points,
        "files":preview.files,"diagnostics":diagnostics.to_json_value()});
    if let Some(timezone) = &installation.timezone {
        report["calendarLimits"] = json!({"timezone":timezone,
            "anchor":RunAnchorType::CaseStarted,
            "units":CalendarAmount::ranges()});
    }
    if let Some(limit) = choices.time_limit() {
        report["caseLimit"] = match limit {
            TimeLimit::Seconds(seconds) => json!({"seconds":seconds}),
            TimeLimit::Calendar(after) => json!({"after":after}),
        };
        report["caseLimit"]["text"] = json!(lines::CASE_LIMIT_CLOSES);
    }
    let examples = limit_examples(&choices)?;
    if !examples.is_empty() {
        report["limitExamples"] = json!(examples);
    }
    if !choices.endings.is_empty() {
        let words = Meaning::ALL.map(|m| json!({"id":m,"label":m.words()}));
        report["meanings"] = json!(words);
        // The confirmed meanings are in the choices.
        report["proposedMeanings"] = json!({});
        for (id, suggestion) in cautions::suggestions(&choices, offers, &preview.disposition_links)
        {
            match suggestion {
                Suggestion::One(meaning) => report["proposedMeanings"][id] = json!(meaning),
                Suggestion::Open(why) => report["openMeanings"][id] = json!(why),
                Suggestion::Nothing => {}
            }
        }
    }
    let told = cautions::told_by(&choices, offers);
    if !told.is_empty() {
        report["applicantToldBy"] = json!(told);
    }
    if !preview.reasons.is_empty() {
        report["unavailableReasons"] = json!(preview.reasons);
    }
    if !installation.activities.is_empty() {
        report["sharedActivities"] = share::library(installation)?;
    }
    if let Some(base) = base {
        report["checkedBase"] = json!(base.identity);
        report["checkedBase"]["exampleIds"] = json!(base.examples);
    }
    if preview.layout_redrawn {
        report["layoutRedrawn"] = json!(true);
    }
    if let Some(fields) = fields {
        report["exampleFields"] = fields;
    } else if !choices.placements.is_empty() {
        report["rehearsalBlocker"] = json!("event-fields");
    }
    let guided = report.get("exampleFields").is_some();
    let mut problems = rehearsal::problems(&choices, offers, &preview, guided);
    let saved = examples::predicted(&project);
    // The draft holds its own examples. Name the others, which only the file has.
    let mut tried = choices.examples.iter().collect::<Vec<_>>();
    let collected = saved.as_ref().ok().and_then(Option::as_deref);
    let others = collected.unwrap_or_default().iter();
    let others = others.filter(|other| choices.examples.iter().all(|own| own.id != other.id));
    let others = others.collect::<Vec<_>>();
    if !others.is_empty() {
        let ids = others.iter().map(|example| &example.id).collect::<Vec<_>>();
        report["otherExamples"] = json!({"file":"examples.json","ids":ids});
        tried.extend(others);
    }
    report["requiredCases"] = examples::required_cases(&choices, offers)?
        .iter()
        .map(|case| case.describe(&tried))
        .collect();
    if let Err(error) = saved {
        problems.push(rehearsal::Problem::new("examples", None, error));
    }
    report["problems"] = problems.iter().map(|problem| problem.describe()).collect();
    let blockers = rehearsal::blockers(&choices, offers, &preview);
    if let Some((reason, step)) = blockers.into_iter().next() {
        report["rehearsalBlocker"] = json!(reason);
        match reason {
            rehearsal::Blocker::DeadlineConflict(_) => report["deadlineConflict"] = json!(step),
            rehearsal::Blocker::MissingInput(missing) => report["missingInputs"] = json!(missing),
            _ => {}
        }
    } else if !rehearsal::same_endings(&choices).is_empty() {
        report["rehearsalBlocker"] = json!("duplicate-ending");
    } else if !preview.repeated.is_empty() {
        report["rehearsalBlocker"] = json!(rehearsal::REPEATED);
    } else if !preview.undecided.is_empty() {
        report["rehearsalBlocker"] = json!(rehearsal::UNDECIDED);
    }
    Ok(report)
}

// The installed project claims this exact selection produced the checked
// files. Verify that claim without touching a separate in-progress draft.
pub(super) fn verify_checked(
    root: &Path,
    installation: &Installation,
    starts: &Starts,
    offers: &Offers,
    diagnostics: &mut registry_platform_yaml::Report,
) -> Result<()> {
    let project = Release::project(root)?;
    let mut titles = Titles::default();
    let (base, _) = checked::open(&project, installation, starts, offers, &mut titles)?;
    let mut base = base.ok_or_else(|| {
        refusal("Restore the checked workflow before verifying its service selection.")
    })?;
    if base.outdated.is_some() {
        return Err(checked::outdated());
    }
    titles.name(&mut base.again, Identifiers::Behind);
    for mut finding in base.again {
        if let Some(source) = &mut finding.source {
            source.file = root.join(&source.file).display().to_string();
        }
        diagnostics.push(finding);
    }
    Ok(())
}
