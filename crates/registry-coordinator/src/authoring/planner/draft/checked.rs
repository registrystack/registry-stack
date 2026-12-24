// SPDX-License-Identifier: Apache-2.0
//! A checked procedure remains executable on its own. To revise it, verify
//! its local service selection, checked sources and complete BPMN structure.
use super::{
    calculate, examples, refusal, rehearsal, reopen, Choices, Files, Installation, Offers,
    Placement, Release, SourceChoice, Starts, Titles,
};
use crate::{CoordinatorError, Result};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{Digest, DisplayText, Expect, LocalId, Reader, Report, UniqueList};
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
    let start = installation.services[start_alias]
        .release
        .as_ref()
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
            let offer = &offers[id];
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
            releases.insert(alias, &installation.activities[alias].pin);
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
            let list = &installation.work_lists[&office];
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
            (office, entry)
        })
        .collect::<BTreeMap<_, _>>();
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
        None => edited(WORKFLOW, "", "The layout or a comment of the checked workflow was changed."),
        Some("/authoring/dependencies") => edited(
            WORKFLOW,
            "/authoring/dependencies",
            "The checked procedure was saved with other services or offices than the ones installed now.",
        )
        .suggest("Restore the dependencies.yaml and packs that were reviewed with this procedure. To use a newer release, install it beside the reviewed one under another alias. Then open the procedure with author . --draft, choose the new alias in its choices and examples, and try every example."),
        Some(path) => edited(WORKFLOW, path, "This place in the checked workflow was changed by hand."),
    }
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
    let mut choices =
        recover(&source.to_json_value()["workflow"], &bpmn, &origin).map_err(unfit)?;
    super::diagram::name(&mut choices, &bpmn).map_err(unfit)?;
    let asked = super::own::services(&mut choices, installation, starts, offers).map_err(unfit)?;
    let offers = &super::own::with(installation, offers, &asked);
    super::diagram::settle(&mut choices, offers);
    *titles = Titles::of(&choices, offers, installation);
    let preview = calculate(
        &choices,
        installation,
        starts,
        offers,
        None,
        super::Picker::Verify,
    )
    .map_err(unfit)?;
    // An earlier version saved procedures that ask one office twice about one
    // reading. Their examples cannot run, and the owner opens them for repair.
    let runs = preview.repeated.is_empty();
    let mut candidate =
        rehearsal::prepare(&choices, preview, installation, starts, offers).map_err(unfit)?;
    candidate.workflow["project"] = json!(identity);
    candidate.workflow["authoring"]["examples"] = json!(origin.examples);
    // Rebuilding the source also verifies the exact selected dependency digest.
    let rebuilt = rehearsal::source(&candidate.workflow)?;
    if rebuilt.as_bytes() != workflow {
        return Err(altered(&workflow, &rebuilt));
    }
    if candidate.functions != functions {
        return Err(differs(FUNCTIONS));
    }
    let draft = super::exchange::executable(&bpmn, false).map_err(|_| differs(DIAGRAM))?;
    let exchanged = (draft != candidate.bpmn).then_some(draft);
    if exchanged
        .as_ref()
        .is_some_and(|actual| !super::exchange::matches(actual, &candidate.bpmn))
    {
        return Err(differs(DIAGRAM));
    }

    // The canonical workflow fixes the order and identities of the files.
    // Include lengths so the base is unambiguous even for adjacent changes.
    let mut hash = Sha256::new();
    for body in [workflow.as_slice(), bpmn.as_bytes(), functions.as_bytes()] {
        include(&mut hash, body);
    }
    if !candidate.contracts.is_empty() {
        let incomplete = || {
            let message = "This directory does not hold exactly the generated contracts of the checked procedure.";
            edited("generated", "", message)
        };
        let generated = project.child("generated").map_err(|_| incomplete())?;
        let names = candidate
            .contracts
            .keys()
            .map(|path| path.strip_prefix("generated/").ok_or_else(changed))
            .collect::<Result<Vec<_>>>()?;
        generated
            .exact_files(names.iter().copied())
            .map_err(|_| incomplete())?;
        for (name, expected) in names.into_iter().zip(candidate.contracts.values()) {
            let bytes = generated.read_bytes(name)?;
            if bytes != *expected {
                return Err(differs(&format!("generated/{name}")));
            }
            include(&mut hash, &bytes);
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
    for (id, name) in origin.examples.iter().zip(names) {
        let bytes = fixtures.read_bytes(&name)?;
        let name = format!("fixtures/{name}");
        let example = examples::restore(
            &bytes,
            &choices,
            starts,
            offers,
            &candidate.draft["bindings"],
        )
        .map_err(|_| differs(&name))?;
        if &example.id != id {
            return Err(edited(
                &name,
                "/id",
                "This example has another identifier than its file name.",
            ));
        }
        include(&mut hash, &bytes);
        choices.examples.push(example);
        files.insert(
            name.clone(),
            String::from_utf8(bytes).map_err(|_| differs(&name))?,
        );
    }
    examples::validate_collection(&choices.examples)?;
    examples::require_coverage(&choices, offers, &choices.examples)?;
    if runs {
        let mut diagnostics = Report::default();
        let cases = crate::scenarios::check_promotion(
            &workflow,
            &bpmn,
            &functions,
            &candidate.contracts,
            &files,
            &mut diagnostics,
        )?;
        // The files are the ones the owner saved. A warning about them, also one
        // that a later release adds, is for the reader of `check`.
        if diagnostics.has_errors()
            || choices
                .endings
                .iter()
                .any(|end| !cases.iter().any(|case| case["outcome"] == end.id))
        {
            return Err(changed());
        }
    }
    let mut read = BTreeMap::from([
        (WORKFLOW.to_owned(), sha256_uri(&workflow)),
        (DIAGRAM.to_owned(), sha256_uri(bpmn.as_bytes())),
        (FUNCTIONS.to_owned(), sha256_uri(functions.as_bytes())),
    ]);
    let contracts = candidate.contracts.into_iter();
    read.extend(contracts.map(|(path, bytes)| (path, sha256_uri(&bytes))));
    let files = files.into_iter();
    read.extend(files.map(|(path, text)| (path, sha256_uri(text.as_bytes()))));
    let base = Base {
        identity,
        files: read,
        digest: format!("sha256:{}", hex::encode(hash.finalize())),
        examples: origin.examples.into_vec(),
        placements: origin.placements.into_keys().collect(),
        exchanged,
        event_sources: choices
            .examples
            .iter()
            .map(|e| (e.id.clone(), e.events.keys().cloned().collect()))
            .collect(),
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
