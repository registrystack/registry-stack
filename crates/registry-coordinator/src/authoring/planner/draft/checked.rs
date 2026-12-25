// SPDX-License-Identifier: Apache-2.0
//! A checked procedure remains executable on its own. To revise it, verify
//! its local service selection, checked sources and complete BPMN structure.
use super::{
    calculate, cautions, examples, refusal, rehearsal, reopen, Choices, Files, Installation,
    Offers, Placement, Release, SourceChoice, Starts, Titles,
};
use crate::{CoordinatorError, Result};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{
    Diagnostic, Digest, DisplayText, Expect, LocalId, Reader, Report, UniqueList,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest as _, Sha256};
use std::collections::BTreeMap;

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(in crate::authoring) struct Authoring {
    /// Digest of the exact local dependency selection.
    dependencies: Digest,
    /// Installed event selected for the start.
    start: String,
    /// Installed work selected for each call. The diagram owns all routes.
    placements: BTreeMap<LocalId, Selection>,
    /// Fixture identifiers in the order reviewed by the owner.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 64)))]
    examples: UniqueList<LocalId>,
}

#[derive(Debug, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct Selection {
    /// Local service alias and installed activity identifier, separated by a
    /// dot. Exactly one of offer and ask is present.
    #[serde(skip_serializing_if = "Option::is_none")]
    offer: Option<String>,
    /// A question that the owner wrote for an office.
    #[serde(skip_serializing_if = "Option::is_none")]
    ask: Option<super::OwnQuestion>,
    /// The installed activity and step used for the initial local copy.
    #[serde(rename = "copiedFrom", skip_serializing_if = "Option::is_none")]
    copied_from: Option<super::Origin>,
    /// Another verified release of the same activity, selected for this use.
    #[serde(skip_serializing_if = "Option::is_none")]
    provider: Option<String>,
    /// The office chosen for this question or decision.
    #[serde(skip_serializing_if = "Option::is_none")]
    office: Option<LocalId>,
    /// What happens when the office does not answer an owner's question in time.
    #[serde(rename = "whenLate", skip_serializing_if = "Option::is_none")]
    when_late: Option<super::WhenLate>,
    /// Explicit producer choices for inputs with more than one possible source.
    #[serde(skip_serializing_if = "Option::is_none")]
    sources: Option<Vec<SourceChoice>>,
    /// Office choices for each installed combination of observations, in order.
    #[serde(skip_serializing_if = "Option::is_none")]
    rule: Option<Vec<super::super::classification::Row>>,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Identity {
    id: LocalId,
    label: DisplayText,
    pub version: String,
}

pub(super) struct Base {
    pub identity: Identity,
    pub digest: String,
    pub examples: Vec<LocalId>,
    pub placements: Vec<LocalId>,
    event_sources: BTreeMap<LocalId, Vec<String>>,
    pub exchanged: Option<String>,
    /// The digest of every checked file, by its path in the project.
    pub files: BTreeMap<String, String>,
    /// The time zone of its limits in calendar units.
    pub timezone: Option<String>,
    /// Set when the version does not match the services and offices of now.
    pub outdated: Option<Outdated>,
    /// The warnings that `check` repeats, placed in the workflow. They name each
    /// office that some cases ask twice, if no saved example shows it, and each
    /// order whose service does not say whether it needs a decision.
    pub again: Vec<Diagnostic>,
    /// The examples that ask one question twice, and so cannot run.
    pub unplayed: Vec<String>,
}

/// What can still be said about a version that does not match the installed
/// services and offices. One of them changed, or a person edited the version.
pub(super) struct Outdated {
    /// The examples that cannot be read with the services of now.
    pub unread: Vec<LocalId>,
    pub rest: Rest,
}

/// The rest of the version, beside the line that names the services.
pub(super) enum Rest {
    /// A choice no longer fits, so there is nothing to compare it with.
    Unknown,
    /// This tool writes the same today.
    Same,
    /// The first place, as its file and pointer, that it writes differently.
    Differs(String, String),
}

impl Base {
    fn version(&self) -> Result<u32> {
        let number = self
            .identity
            .version
            .parse::<u32>()
            .map_err(|_| changed())?;
        if !(1..=999_999_999).contains(&number) || number.to_string() != self.identity.version {
            return Err(changed());
        }
        Ok(number)
    }

    pub fn next_version(&self, id: &LocalId) -> Result<String> {
        if id != &self.identity.id {
            return Err(refusal("Keep the identifier of the checked procedure."));
        }
        let number = self.version()?;
        if number == 999_999_999 {
            return Err(refusal(
                "This procedure has reached its last checked version.",
            ));
        }
        Ok((number + 1).to_string())
    }

    pub fn require_examples(&self, choices: &Choices) -> Result<()> {
        if self
            .examples
            .iter()
            .any(|id| !choices.examples.iter().any(|e| &e.id == id))
        {
            return Err(refusal("Keep every checked example in the draft. Repair its predictions before saving a new version."));
        }
        for example in &choices.examples {
            // A corrected sample may have been saved while its source was
            // selected. Retain the latest answer when the owner switches.
            if let Some(previous) = self.event_sources.get(&example.id) {
                if previous.iter().any(|id| !example.events.contains_key(id)) {
                    return Err(refusal(
                        "Retain the checked event samples from other starts for comparison.",
                    ));
                }
            }
        }
        Ok(())
    }
}

// Drafts guard the whole installation against concurrent edits. A promoted
// procedure pins only the releases and offices it used, so a second release
// can be installed for comparison without changing the checked source.
pub(super) fn references(
    choices: &Choices,
    installation: &Installation,
    start_alias: &str,
    offers: &Offers,
) -> Result<Value> {
    let start = installation.services.get(start_alias);
    let start = start
        .and_then(|service| service.release.as_ref())
        .ok_or_else(changed)?;
    let mut releases = BTreeMap::from([(start_alias, start)]);
    let mut placements = BTreeMap::new();
    for placement in &choices.placements {
        placements.insert(
            &placement.id,
            Selection {
                offer: placement.ask.is_none().then(|| placement.offer.clone()),
                ask: placement.ask.clone(),
                copied_from: placement.copied_from.clone(),
                provider: placement.provider.clone(),
                office: placement.office.clone(),
                when_late: placement.when_late.clone(),
                sources: placement.sources.clone(),
                rule: placement.rule.clone(),
            },
        );
        for id in std::iter::once(&placement.offer).chain(&placement.provider) {
            let offer = offers.get(id).ok_or_else(changed)?;
            if offer.work.own.is_some() {
                // The question depends on the services whose facts it shows.
                for (pack, _) in offer.facts() {
                    if let Some((alias, service)) = installation.services.get_key_value(pack) {
                        let pin = service.release.as_ref().ok_or_else(changed)?;
                        releases.insert(alias.as_str(), pin);
                    }
                }
                continue;
            }
            releases.insert(
                offer.alias.as_str(),
                offer.service.release.as_ref().ok_or_else(changed)?,
            );
        }
        if let Some(origin) = &placement.copied_from {
            let alias = origin.activity.as_str();
            let activity = installation.activities.get(alias).ok_or_else(changed)?;
            releases.insert(alias, &activity.pin);
        }
    }
    let duties = choices.deadline_follow_up.iter().chain(
        choices
            .endings
            .iter()
            .filter_map(|end| end.follow_up.as_ref()),
    );
    let asked = choices.placements.iter().filter_map(|p| p.office.as_ref());
    let told = |p: &Placement| p.reminder_after_seconds.as_ref().and(p.told()).cloned();
    let notices = choices.placements.iter().filter_map(told);
    let offices = duties
        .map(|duty| &duty.office)
        .chain(asked)
        .cloned()
        .chain(notices)
        .map(|office| {
            let list = installation.work_lists.get(&office).ok_or_else(changed)?;
            let mut sent = choices
                .placements
                .iter()
                .filter(|p| p.office.as_ref() == Some(&office));
            let mut entry = json!({"label":list.label});
            // An owner's question follows everything that the office may be
            // asked and shown. Other procedures do not depend on it.
            if sent.any(|p| p.ask.is_some()) {
                entry["connection"] = json!(list.connection);
                entry["facts"] = json!(list.facts);
                entry["questions"] = json!(list.questions);
            }
            // A local address is only part of the checked procedure if the
            // author actually chose to remind this office.
            let mut reminded = choices.placements.iter().filter_map(told);
            if let (true, Some(notice)) = (reminded.any(|id| id == office), &list.reminder) {
                entry["reminder"] = json!(notice);
            }
            Ok((office, entry))
        })
        .collect::<Result<BTreeMap<_, _>>>()?;
    // Bind each assignment as written, even when two releases generate
    // identical operations and swapping them leaves the set of pins intact.
    let bytes = serde_json::to_vec(&(&choices.start, &placements, releases, offices))
        .map_err(|_| changed())?;
    let dependencies = sha256_uri(&bytes);
    Ok(
        json!({"dependencies":dependencies,"start":choices.start,"placements":placements,"examples":[]}),
    )
}

fn changed() -> CoordinatorError {
    refusal("The checked procedure, its examples or its selected services no longer match. Keep both versions and review the original files before editing.")
}

/// Name the file and the place that the checker would write differently.
fn edited(file: &str, path: impl Into<String>, message: impl Into<String>) -> CoordinatorError {
    CoordinatorError::new("procedure.draft", message)
        .at(file, path)
        .suggest("Restore the saved file. To change the procedure, edit choices.json, review it with author . --plan and save it with author . --promote.")
}

fn differs(file: &str) -> CoordinatorError {
    edited(
        file,
        "",
        "This file differs from the one that the checked procedure was saved with.",
    )
}

fn altered(written: &[u8], expected: &str) -> CoordinatorError {
    let read = |bytes: &[u8]| {
        let node = Reader::new(WORKFLOW).scan(bytes).ok().flatten();
        node.map(|node| node.to_json_value())
    };
    let pair = read(written).zip(read(expected.as_bytes()));
    let place = pair.and_then(|(left, right)| super::located::difference(&left, &right));
    match place.as_deref() {
        None => edited(
            WORKFLOW,
            "",
            "The layout or a comment of the checked workflow was changed.",
        ),
        Some(path) => edited(
            WORKFLOW,
            path,
            "This place in the checked workflow was changed by hand.",
        ),
    }
}

/// The version stays as it is and nothing runs it. Its owner can only open it
/// and save the next one.
pub(super) fn outdated() -> CoordinatorError {
    edited(
        WORKFLOW,
        "/authoring/dependencies",
        "The checked procedure does not match the services and offices installed now. Either one of them changed since, or somebody changed the procedure by hand.",
    )
    .suggest("Ask IT whether a service or an office changed. If not, compare the files with your last copy. Then open it with author . --draft, save the draft, try every example again and save a new version. Or restore the dependencies.yaml and packs that were reviewed with this procedure. To keep both releases, install the newer one beside the reviewed one under another alias.")
}

const WORKFLOW: &str = "workflow.yaml";
const DIAGRAM: &str = "procedure.bpmn";
const FUNCTIONS: &str = "functions.rhai";

// Recover choices from the native references, finish bindings and the same
// BPMN reader that opens a working copy. Never infer an offer from its name.
fn recover(workflow: &Value, bpmn: &str, origin: &Authoring) -> Result<Choices> {
    let bindings = workflow["bindings"].as_object().ok_or_else(changed)?;
    let mut selected = json!({});
    for (id, entry) in &origin.placements {
        selected[id.as_str()] = json!(entry);
        selected[id.as_str()]["type"] = json!("call");
        if let Some(limit) = workflow["bindings"][format!("wait-{id}")].get("limit") {
            selected[id.as_str()]["limit"] = limit.clone();
        }
    }
    for (id, binding) in bindings {
        // The planner adds its own ending to a step that keeps waiting.
        if binding["type"] == "finish" && super::valid_id(id, "end-") {
            selected[id] = binding.clone();
        }
    }
    let mut draft = json!({"start":origin.start,"bindings":selected});
    for key in [
        "processId",
        "procedure",
        "deadlineSeconds",
        "limit",
        "timezone",
        "deadlineFollowUp",
        "caseReference",
        "outcomes",
        "workLists",
    ] {
        if let Some(value) = workflow.get(key) {
            draft[key] = value.clone();
        }
    }
    let files = BTreeMap::from([
        (
            "workflow.yaml".into(),
            super::working_copy(&draft, origin.dependencies.as_str(), "empty", &[])?,
        ),
        ("procedure.bpmn".into(), bpmn.to_owned()),
    ]);
    reopen(&files)
}

fn include(hash: &mut Sha256, body: &[u8]) {
    hash.update((body.len() as u64).to_be_bytes());
    hash.update(body);
}

/// The contracts that a version brings along, by the source that it names.
fn sources(workflow: &Value) -> Result<Vec<String>> {
    let contracts = workflow["contracts"].as_object().into_iter().flatten();
    let named = contracts.map(|(_, contract)| contract["source"].as_str().map(str::to_owned));
    let mut named = named.collect::<Option<Vec<_>>>().ok_or_else(changed)?;
    named.sort();
    named.dedup();
    Ok(named)
}

/// Read the version in the project with the services and offices of now. A
/// version that was saved with other ones is read too, and says so: only its
/// owner may go on from it.
pub(super) fn open(
    project: &Release,
    installation: &Installation,
    starts: &Starts,
    offers: &Offers,
    titles: &mut Titles,
) -> Result<(Option<Base>, Choices)> {
    let Some(workflow) = project.read_optional(WORKFLOW)? else {
        if project.read_optional(DIAGRAM)?.is_some() {
            return Err(edited(
                DIAGRAM,
                "",
                "A checked diagram is present without its workflow.yaml.",
            ));
        }
        return Ok((None, Choices::default()));
    };
    let text = |name: &str| String::from_utf8(project.read_bytes(name)?).map_err(|_| differs(name));
    let source = Reader::new(WORKFLOW)
        .read(&workflow, &Expect::one(&crate::authoring::FORMAT))
        .map_err(CoordinatorError::from_report)?;
    let origin: Authoring = source
        .decode_at("/authoring")
        .map_err(CoordinatorError::from_report)?;
    for (member, count) in [
        ("examples", origin.examples.len()),
        ("placements", origin.placements.len()),
    ] {
        if !(1..=64).contains(&count) {
            let message = format!("The checked procedure names between 1 and 64 {member}.");
            return Err(edited(WORKFLOW, format!("/authoring/{member}"), message));
        }
    }
    let identity: Identity = source
        .decode_at("/project")
        .map_err(CoordinatorError::from_report)?;
    if !super::valid_line(&identity.label) {
        let message = "The name of the procedure is not one nonblank line of at most 512 bytes.";
        return Err(edited(WORKFLOW, "/project/label", message));
    }
    let bpmn = text(DIAGRAM)?;
    let functions = text(FUNCTIONS)?;
    // The services and the files were reviewed together. Say why they no
    // longer fit instead of repairing either of them.
    let unfit = |error: CoordinatorError| {
        edited(
            WORKFLOW,
            "/workflow",
            format!(
                "The checked procedure does not fit its diagram and the installed services. {}",
                error.message
            ),
        )
    };
    let written = source.to_json_value();
    let mut choices = recover(&written["workflow"], &bpmn, &origin).map_err(unfit)?;
    super::diagram::name(&mut choices, &bpmn).map_err(unfit)?;
    let (asked, refused) = match super::own::services(&mut choices, installation, starts, offers) {
        Ok(asked) => (Some(asked), None),
        Err(error) => (None, Some(error)),
    };
    let own = asked
        .as_ref()
        .map(|asked| super::own::with(installation, offers, asked));
    let offers = own.as_ref().unwrap_or(offers);
    if own.is_some() {
        super::diagram::settle(&mut choices, offers);
    }
    *titles = Titles::of(&choices, offers, installation);
    // The version names the releases and offices that it was saved with. When
    // they are the ones of now, every file has to be exactly what this checker
    // writes. When they are not, one of them changed or a person edited the
    // version, and only the first difference can be named.
    let alias = starts.get(&origin.start).map(|(alias, _)| alias.as_str());
    let current = alias.is_some_and(|alias| {
        references(&choices, installation, alias, offers)
            .is_ok_and(|now| now["dependencies"] == json!(origin.dependencies))
    });
    let mut again = Vec::new();
    let candidate = match refused {
        Some(error) => Err(error),
        None => calculate(
            &choices,
            installation,
            starts,
            offers,
            None,
            super::Picker::Verify,
        )
        .and_then(|preview| {
            again.extend_from_slice(&preview.readings);
            again.retain(|finding| finding.code == cautions::ASKED_AGAIN);
            again.extend(cautions::approval_not_said(&choices, offers));
            rehearsal::prepare(&choices, preview, installation, starts, offers)
        }),
    };
    let mut candidate = if current {
        Some(candidate.map_err(unfit)?)
    } else {
        candidate.ok()
    };
    if !current {
        // A comment or another layout is work of a person, and so is a question
        // that differs from the request that repeats it.
        let expected = rehearsal::source(&written)?;
        if expected.as_bytes() != workflow {
            return Err(altered(&workflow, &expected));
        }
        for placement in &choices.placements {
            let input = &written["workflow"]["bindings"][&placement.id]["input"];
            let ask = placement.ask.as_ref();
            if let Some(member) = ask.and_then(|ask| ask.reworded(input)) {
                return Err(edited(
                    WORKFLOW,
                    format!("/authoring/placements/{}/ask/{member}", placement.id),
                    "The checked procedure has the words of this question twice, and they differ. Somebody changed one of them by hand.",
                ));
            }
        }
    }
    let mut first = None;
    let mut found = |difference: CoordinatorError| {
        if current {
            return Err(difference);
        }
        first.get_or_insert(difference);
        Ok(())
    };
    let draft = super::exchange::executable(&bpmn, false).map_err(|_| differs(DIAGRAM))?;
    if let Some(candidate) = &mut candidate {
        candidate.workflow["project"] = json!(identity);
        candidate.workflow["authoring"]["examples"] = json!(origin.examples);
        if !current {
            candidate.workflow["authoring"]["dependencies"] = json!(origin.dependencies);
        }
        let expected = rehearsal::source(&candidate.workflow)?;
        if expected.as_bytes() != workflow {
            found(altered(&workflow, &expected))?;
        }
        if candidate.functions != functions {
            found(differs(FUNCTIONS))?;
        }
        if draft != candidate.bpmn && !super::exchange::matches(&draft, &candidate.bpmn) {
            found(differs(DIAGRAM))?;
        }
    }
    let generated = candidate.as_ref().map(|candidate| candidate.bpmn.as_str());
    let exchanged = (Some(draft.as_str()) != generated).then_some(draft);

    // The canonical workflow fixes the order and identities of the files.
    // Include lengths so the base is unambiguous even for adjacent changes.
    let mut hash = Sha256::new();
    for body in [workflow.as_slice(), bpmn.as_bytes(), functions.as_bytes()] {
        include(&mut hash, body);
    }
    let mut contracts = BTreeMap::new();
    let named = sources(&written)?;
    if !named.is_empty() {
        let incomplete = || {
            let message = "This directory does not hold exactly the generated contracts of the checked procedure.";
            edited("generated", "", message)
        };
        let generated = project.child("generated").map_err(|_| incomplete())?;
        let names = named
            .iter()
            .map(|path| path.strip_prefix("generated/").ok_or_else(changed))
            .collect::<Result<Vec<_>>>()?;
        generated
            .exact_files(names.iter().copied())
            .map_err(|_| incomplete())?;
        for (path, name) in named.iter().zip(names) {
            let bytes = generated.read_bytes(name)?;
            let candidate = candidate.as_ref();
            if candidate.is_some_and(|candidate| candidate.contracts.get(path) != Some(&bytes)) {
                found(differs(path))?;
            }
            include(&mut hash, &bytes);
            contracts.insert(path.clone(), bytes);
        }
    }
    let fixtures = project.child("fixtures")?;
    let names: Vec<_> = origin
        .examples
        .iter()
        .map(|id| format!("{id}.yaml"))
        .collect();
    fixtures
        .exact_files(names.iter().map(String::as_str))
        .map_err(|_| {
            edited(
                "fixtures",
                "",
                "This directory does not hold exactly the examples listed in workflow.yaml.",
            )
        })?;
    let mut files = Files::new();
    let mut unread = Vec::new();
    for (id, name) in origin.examples.iter().zip(names) {
        let bytes = fixtures.read_bytes(&name)?;
        let name = format!("fixtures/{name}");
        let example = candidate.as_ref().map(|candidate| {
            let bindings = &candidate.draft["bindings"];
            examples::restore(&bytes, &choices, starts, offers, bindings)
        });
        match example {
            Some(Ok(example)) if &example.id != id => {
                return Err(edited(
                    &name,
                    "/id",
                    "This example has another identifier than its file name.",
                ));
            }
            Some(Ok(example)) => choices.examples.push(example),
            _ if current => return Err(differs(&name)),
            _ => unread.push(id.clone()),
        }
        include(&mut hash, &bytes);
        files.insert(
            name.clone(),
            String::from_utf8(bytes).map_err(|_| differs(&name))?,
        );
    }
    if !choices.examples.is_empty() {
        examples::validate_collection(&choices.examples)?;
    }
    if current {
        examples::require_coverage(&choices, offers, &choices.examples, true)?;
    }
    // The version runs on its own, so its files prove that they still belong
    // together, whatever is installed now. They alone say which examples ask one
    // question twice. An earlier release saved such ones, and the owner opens
    // the version for repair.
    let mut diagnostics = Report::default();
    let saved = crate::scenarios::check_saved(
        &workflow,
        &bpmn,
        &functions,
        &contracts,
        &files,
        &mut diagnostics,
    )?;
    // The files are the ones the owner saved. A warning about them, also one
    // that a later release adds, is for the reader of `check`.
    let mut endings = choices.endings.iter();
    if diagnostics.has_errors() || endings.any(|end| !saved.endings.contains(end.id.as_str())) {
        return Err(changed());
    }
    again.retain_mut(|finding| {
        let mut placed = choices.placements.iter().enumerate();
        let Some((step, member)) = placed.find_map(|(at, step)| {
            let member = finding.path.strip_prefix(&format!("/placements/{at}"))?;
            matches!(member, "" | "/office").then(|| (step, member.to_owned()))
        }) else {
            return false;
        };
        // The examples of the version already show these requests.
        if finding.code == cautions::ASKED_AGAIN && saved.again.contains(step.id.as_str()) {
            return false;
        }
        *finding = source.diagnostic_at_value(
            finding.severity,
            &finding.code,
            &format!("/authoring/placements/{}{member}", step.id),
            &finding.message,
            &finding.suggested_action,
        );
        true
    });
    let mut read = BTreeMap::from([
        (WORKFLOW.to_owned(), sha256_uri(&workflow)),
        (DIAGRAM.to_owned(), sha256_uri(bpmn.as_bytes())),
        (FUNCTIONS.to_owned(), sha256_uri(functions.as_bytes())),
    ]);
    let contracts = contracts.into_iter();
    read.extend(contracts.map(|(path, bytes)| (path, sha256_uri(&bytes))));
    let files = files.into_iter();
    read.extend(files.map(|(path, text)| (path, sha256_uri(text.as_bytes()))));
    let rest = match first {
        Some(first) => Rest::Differs(
            first
                .file
                .map(|file| file.display().to_string())
                .unwrap_or_default(),
            first.field.unwrap_or_default().into(),
        ),
        None if candidate.is_some() => Rest::Same,
        None => Rest::Unknown,
    };
    let base = Base {
        identity,
        timezone: choices.timezone.clone(),
        files: read,
        digest: format!("sha256:{}", hex::encode(hash.finalize())),
        examples: origin
            .examples
            .into_vec()
            .into_iter()
            .filter(|id| !unread.contains(id))
            .collect(),
        placements: origin.placements.into_keys().collect(),
        exchanged,
        event_sources: choices
            .examples
            .iter()
            .map(|e| (e.id.clone(), e.events.keys().cloned().collect()))
            .collect(),
        outdated: (!current).then_some(Outdated { unread, rest }),
        again,
        unplayed: saved.unplayed,
    };
    base.version()?;
    Ok((Some(base), choices))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_handover_does_not_pin_or_expose_an_unused_reminder() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/starters/journey-office");
        let mut installation =
            crate::authoring::procedure::packs::installed_services(&root, &mut Report::default())
                .unwrap();
        let choices: Choices = serde_json::from_value(json!({
            "start":"district.submitted","placements":[],
            "deadlineFollowUp":{"office":"transport","work":"Check the journey."}
        }))
        .unwrap();
        let digest = |installation: &Installation| {
            references(&choices, installation, "district", &Offers::new()).unwrap()["dependencies"]
                .clone()
        };
        let before = digest(&installation);
        let office = installation
            .work_lists
            .get_mut(&LocalId::new("transport").unwrap())
            .unwrap();
        *office = serde_json::from_value(json!({
            "label":office.label,
            "reminder":{"connection":"notifications","senderProfile":"transactional",
                "to":{"email":"notices@example.invalid"},"locale":"en",
                "template":{"id":"check-pending","version":"1"}}
        }))
        .unwrap();
        assert_eq!(digest(&installation), before);
        let mut workflow = json!({});
        choices
            .deadline_follow_up
            .unwrap()
            .declare(
                ("/deadlineFollowUp", "the deadline"),
                &mut workflow,
                &installation,
            )
            .unwrap();
        assert!(!workflow.to_string().contains("notices@example.invalid"));
        assert!(!json!(installation.offices())
            .to_string()
            .contains("notices@example.invalid"));
    }

    #[test]
    fn only_offices_used_by_an_ending_or_deadline_affect_the_selection() {
        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/coordinator/starters/journey-office");
        let mut installation =
            crate::authoring::procedure::packs::installed_services(&root, &mut Report::default())
                .unwrap();
        let choices: Choices = serde_json::from_value(json!({
            "start":"district.submitted","placements":[],
            "deadlineFollowUp":{"office":"transport","work":"Review the journey."},
            "endings":[{"id":"end-1","from":"work-1","exit":"served","label":"Seat review",
                "followUp":{"office":"placements","work":"Check the seat."}}]
        }))
        .unwrap();
        let digest = |installation: &Installation| {
            references(&choices, installation, "district", &Offers::new()).unwrap()["dependencies"]
                .clone()
        };
        let original = digest(&installation);
        for office in ["accessibility", "transport", "placements"] {
            let id = LocalId::new(office).unwrap();
            let label = serde_json::from_value(json!("Renamed office")).unwrap();
            let prior = std::mem::replace(
                &mut installation.work_lists.get_mut(&id).unwrap().label,
                label,
            );
            assert_eq!(digest(&installation) == original, office == "accessibility");
            installation.work_lists.get_mut(&id).unwrap().label = prior;
        }
    }

    #[test]
    fn checked_fixture_identifiers_are_unique_even_without_local_dependencies() {
        let mut source = json!({
            "dependencies": format!("sha256:{}", "0".repeat(64)),
            "start": "transport.application",
            "placements": {},
            "examples": ["school", "home"]
        });
        let checked: Authoring = serde_json::from_value(source.clone()).unwrap();
        assert_eq!(serde_json::to_value(checked).unwrap(), source);
        source["examples"][1] = json!("school");
        let error = serde_json::from_value::<Authoring>(source).unwrap_err();
        assert_eq!(error.to_string(), "item 1 repeats item 0");
    }
}
