// SPDX-License-Identifier: Apache-2.0
//! A portable copy keeps the selected graph and checked synthetic reads.
//! The receiving project supplies the start, service alias and destinations.
use super::super::packs::{self, ReleasePin};
use super::{
    diagram, examples::Prediction, refusal, rehearsal, reopen, working_copy, Choices, Ending,
    Files, Installation, Offers, Origin, Placement, Preview, Release,
};
use crate::{CoordinatorError, Result};
use registry_platform_config::sha256_uri;
use registry_platform_yaml::{
    ApiVersion, Decoded, DisplayText, EnvelopeRule, Expect, FormatSpec, LocalId, Reader, Report,
};
use serde::Deserialize;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

const READS_VERSION: &str = "id.registrystack.org/formats/coordinator/activity-reads/v1";
const READS_FORMAT: FormatSpec<'static> = FormatSpec {
    kind: "CoordinatorActivityReads",
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(READS_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[],
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    publisher: LocalId,
    id: LocalId,
    version: String,
    placements: Vec<LocalId>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Destination {
    activity: LocalId,
    pub(super) service: LocalId,
    pub(super) from: String,
    pub(super) exit: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Samples {
    service: ReleasePin,
    examples: Vec<Vec<Prediction>>,
}

fn invalid() -> CoordinatorError {
    refusal("Review the activity release. Its diagram, bindings, required service and example reads must agree.")
}

fn region() -> CoordinatorError {
    refusal("Select connected activities with one entry from the same installed service. Resolve any provider changes first.")
}

// Use relative identities. The boundary of the selected work has input
// roles, never references to the publisher's earlier steps or event fields.
fn extract(
    source: &Choices,
    preview: &Preview,
    selection: &[LocalId],
) -> Result<(Vec<Placement>, Vec<Vec<Prediction>>)> {
    if source
        .placements
        .iter()
        .any(|p| p.office.is_some() && selection.iter().any(|id| id.as_str() == p.id))
    {
        return Err(refusal("A question or decision names a local office and its reviewed policy. Share the activities around it and ask the office in each procedure."));
    }
    if source
        .joins
        .iter()
        .any(|join| selection.iter().any(|id| id.as_str() == join.to))
    {
        return Err(refusal("Several routes meet in the selected work. Share activities that have one incoming route each."));
    }
    let selected = selection
        .iter()
        .map(LocalId::as_str)
        .collect::<BTreeSet<_>>();
    if selected.is_empty() || selected.len() > 64 || selected.len() != selection.len() {
        return Err(region());
    }
    let mut names = BTreeMap::<String, String>::new();
    let mut external = BTreeMap::new();
    let mut work = Vec::new();
    for p in source
        .placements
        .iter()
        .filter(|p| selected.contains(p.id.as_str()))
    {
        if p.provider.is_some() {
            return Err(region());
        }
        let mut item = p.clone();
        item.copied_from = None;
        item.id = format!("work-{}", work.len() + 1);
        if work.is_empty() {
            item.from = "start".into();
            item.exit = "next".into();
        } else {
            item.from = names.get(&p.from).cloned().ok_or_else(region)?;
        }
        item.sources = preview.resolved.get(&p.id).cloned();
        for required in item.sources.iter_mut().flatten() {
            if let Some(local) = names.get(&required.from) {
                required.from = local.clone();
            } else {
                // A boundary role represents a single outside supplier. Do
                // not merge different subjects under one input role.
                if external
                    .insert(required.role.clone(), required.from.clone())
                    .is_some_and(|prior| prior != required.from)
                {
                    return Err(refusal("Include the distinct earlier sources for this input or share a smaller selection."));
                }
                required.from = "start".into();
            }
        }
        names.insert(p.id.clone(), item.id.clone());
        work.push(item);
    }
    if work.len() != selected.len() {
        return Err(region());
    }
    let mut samples = Vec::new();
    for example in &source.examples {
        let mut reads = Vec::new();
        for read in &example.reads {
            if let Some(id) = names.get(read.id.as_str()) {
                let mut projected = read.clone();
                projected.id = LocalId::new(id.clone()).map_err(|_| invalid())?;
                reads.push(projected);
            }
        }
        if !reads.is_empty() {
            samples.push(reads);
        }
    }
    Ok((work, samples))
}

// Independently regenerate the only supported fragment from its typed
// bindings and the order read from BPMN. A boundary exit names a finding,
// not the local office, final outcome or next activity at either office.
fn members(
    placements: Vec<Placement>,
    samples: &[Vec<Prediction>],
    offers: &Offers,
) -> Result<Files> {
    let first = placements.first().ok_or_else(invalid)?;
    let service = offers.get(&first.offer).ok_or_else(invalid)?;
    let pin = service.service.release.as_ref().ok_or_else(invalid)?;
    if placements.len() > 64 || !(1..=64).contains(&samples.len()) {
        return Err(invalid());
    }
    let mut workflow = json!({"processId":"procedure","procedure":"procedure.bpmn","bindings":{}});
    // A previous result can be invalidated by an intervening read. Replay
    // the same role choices and refresh rules used in a local procedure.
    let mut entry = super::Facts::default();
    for source in placements.iter().flat_map(|p| p.sources.iter().flatten()) {
        if source.from == "start" {
            entry.input(service.alias, &source.role);
        }
    }
    let mut branches = BTreeMap::from([(("start".to_owned(), "next".to_owned()), entry)]);
    let mut routes = BTreeMap::new();
    for (index, p) in placements.iter().enumerate() {
        let installed = offers.get(&p.offer).ok_or_else(invalid)?;
        if installed.ask().is_some()
            || installed.record().is_some()
            || installed.disposition().is_some()
            || installed.service_function().is_some()
            || p.correction_wait_seconds.is_some()
        {
            return Err(invalid());
        }
        if installed.alias != service.alias || p.provider.is_some() {
            return Err(region());
        }
        if p.id != format!("work-{}", index + 1) || p.copied_from.is_some() {
            return Err(invalid());
        }
        let available = branches
            .remove(&(p.from.clone(), p.exit.clone()))
            .ok_or_else(invalid)?;
        let mut selected = available.clone();
        let activity = p.offer.split_once('.').ok_or_else(invalid)?.1;
        let mut binding = json!({"type":"call","offer":format!("service.{activity}")});
        let roles = installed.work.inputs.values().collect::<BTreeSet<_>>();
        let sources = p.sources.as_deref().unwrap_or_default();
        // The names of other packs are local, so a release cannot carry them.
        if sources.iter().any(|source| source.pack.is_some()) {
            return Err(region());
        }
        if sources.len() != roles.len() || !sources.iter().map(|s| &s.role).eq(roles) {
            return Err(invalid());
        }
        for source in sources {
            selected
                .resolve(service.alias, &source.role, Some(&source.from))
                .ok_or_else(invalid)?;
        }
        if !sources.is_empty() {
            binding["sources"] = json!(sources);
        }
        if let Some(rule) = &p.rule {
            installed
                .work
                .classification
                .as_ref()
                .ok_or_else(invalid)?
                .effective(Some(rule))?;
            binding["rule"] = json!(rule);
        }
        match (installed.observation(), &p.wait_seconds) {
            (None, None) => {}
            (Some(observation), Some(wait)) if wait.get() >= observation.interval_seconds.get() => {
            }
            _ => return Err(invalid()),
        }
        workflow["bindings"][&p.id] = binding;
        routes.insert((p.from.as_str(), p.exit.as_str()), p.id.as_str());
        for result in &installed.exits {
            let branch = available.on_exit(&selected, installed, &p.id, result, true);
            branches.insert((p.id.clone(), result.clone()), branch);
        }
    }
    let exits = branches.into_keys().collect::<BTreeSet<_>>();
    if !(1..=64).contains(&exits.len()) {
        return Err(refusal("Choose a smaller activity with at most 64 exits."));
    }
    // Publisher examples are review material only. Keep the reads within
    // the selected region. Never import them as a local prediction or pass.
    super::examples::check_shared_samples(samples, &placements, offers).map_err(|_| invalid())?;
    let mut covered = BTreeSet::new();
    for reads in samples {
        let mut edge = ("start", "next");
        for read in reads {
            if routes.get(&edge) != Some(&read.id.as_str()) {
                return Err(invalid());
            }
            edge = (read.id.as_str(), read.result.as_str());
        }
        covered.insert((edge.0.to_owned(), edge.1.to_owned()));
    }
    if covered != exits {
        return Err(invalid());
    }
    let mut choices = Choices {
        placements,
        ..Choices::default()
    };
    for (index, (from, exit)) in exits.into_iter().enumerate() {
        let id = format!("exit-{}", index + 1);
        let label = DisplayText::new(format!("{from} · {exit}")).map_err(|_| invalid())?;
        workflow["bindings"][&id] = json!({"type":"finish","outcome":id});
        workflow["outcomes"][&id] = json!({"type":"null"});
        choices.endings.push(Ending {
            id,
            from,
            exit,
            label,
            meaning: None,
            follow_up: None,
        });
    }
    let labels = diagram::labels(&choices, offers);
    let model = diagram::draw(&choices, offers, &labels, &BTreeMap::new());
    if model.len() > registry_platform_yaml::MAXIMUM_DOCUMENT_BYTES {
        return Err(invalid());
    }
    Ok(BTreeMap::from([
        ("procedure.bpmn".into(), model),
        (
            "workflow.yaml".into(),
            working_copy(&workflow, pin.digest.as_str(), "activity", &[])?,
        ),
        (
            "examples.yaml".into(),
            rehearsal::source(
                &json!({"apiVersion":READS_VERSION, "kind":READS_FORMAT.kind, "service":pin,"examples":samples}),
            )?,
        ),
    ]))
}

pub(super) fn export(
    project: &Release,
    choices: &Choices,
    preview: &Preview,
    offers: &Offers,
) -> Result<Value> {
    let request: Selection =
        super::located::read("export.json", &project.read_bytes("export.json")?)?;
    if !packs::valid_version(&request.version) {
        return Err(refusal("Choose an exact version for this activity."));
    }
    if choices.placements.iter().any(|p| {
        offers[&p.offer].record().is_some()
            && request.placements.iter().any(|id| id.as_str() == p.id)
    }) {
        return Err(refusal("A record read belongs to the register of this procedure. Share the activities after it and read the record in each procedure."));
    }
    if choices.placements.iter().any(|p| {
        offers[&p.offer].disposition().is_some()
            && request.placements.iter().any(|id| id.as_str() == p.id)
    }) {
        return Err(refusal("A disposition depends on a local office's approval decision and its reviewed record read, and cannot be shared separately."));
    }
    if choices.placements.iter().any(|p| {
        offers[&p.offer].service_function().is_some()
            && request.placements.iter().any(|id| id.as_str() == p.id)
    }) {
        return Err(refusal("A service function acts for this procedure under its own connection, and cannot be shared separately. Share the activities around it."));
    }
    let (placements, samples) = extract(choices, preview, &request.placements)?;
    let mut files = members(placements, &samples, offers)?;
    reopen(&files)?;
    self::samples(&files, Path::new("."))?;
    let hashes: BTreeMap<_, _> = files
        .iter()
        .map(|(name, body)| (name, sha256_uri(body.as_bytes())))
        .collect();
    let manifest = rehearsal::source(&json!({
        "apiVersion":"id.registrystack.org/formats/coordinator/pack/v1",
        "kind":"CoordinatorPack", "releaseKind":"activity", "entry":"workflow.yaml",
        "publisher":request.publisher,"id":request.id,"version":request.version,"members":hashes
    }))?;
    let pin = json!({"publisher":request.publisher,"id":request.id,"version":request.version,"digest":sha256_uri(manifest.as_bytes())});
    files.insert("pack.yaml".to_owned(), manifest);
    Ok(json!({"capability":"procedure-activity/v1","pin":pin,"files":files}))
}

fn samples(files: &Files, folder: &Path) -> Result<Decoded<Samples>> {
    Reader::new(folder.join("examples.yaml").to_string_lossy())
        .with_hook(&mut registry_platform_config::AuthoredExpressions)
        .decode(
            files["examples.yaml"].as_bytes(),
            &Expect::one(&READS_FORMAT),
        )
        .map_err(CoordinatorError::from_report)
}

fn bind(mut choices: Choices, alias: &str) -> Result<Vec<Placement>> {
    for item in &mut choices.placements {
        let name = item.offer.strip_prefix("service.").ok_or_else(invalid)?;
        item.offer = format!("{alias}.{name}");
    }
    Ok(choices.placements)
}

pub(in crate::authoring::planner) fn verify(
    root: &Path,
    installation: &Installation,
    offers: &Offers,
    diagnostics: &mut Report,
) -> Result<()> {
    for (alias, activity) in &installation.activities {
        let files = &activity.files;
        let folder = root.join("packs").join(alias);
        let decoded = samples(files, &folder)?;
        diagnostics.extend(decoded.document.warnings());
        let sample = decoded.value;
        let (service, _) = installation
            .services
            .iter()
            .find(|(_, s)| s.release.as_ref() == Some(&sample.service))
            .ok_or_else(|| {
                refusal("Install the service release required by the shared activity.")
            })?;
        let path = folder.join("workflow.yaml");
        let document = super::draft_document(&path.to_string_lossy(), &files["workflow.yaml"])?;
        diagnostics.extend(document.warnings());
        let choices = super::decode_choices(&document, &files["procedure.bpmn"])?;
        let checked = members(bind(choices, service)?, &sample.examples, offers)?;
        // The manifest verifies exact bytes. Once pinned, YAML whitespace
        // and comments are immaterial to agreement with the diagram.
        if checked["procedure.bpmn"] != files["procedure.bpmn"]
            || super::draft_document(&path.to_string_lossy(), &checked["workflow.yaml"])?
                .to_json_value()
                != document.to_json_value()
        {
            return Err(invalid().at(path, ""));
        }
    }
    Ok(())
}

// Show each compatible local service separately. The library needs only
// labels from existing offers, release identity and the required inputs.
// Publisher examples never cross this boundary.
pub(super) fn library(installation: &Installation) -> Result<Value> {
    let mut rows = Vec::new();
    let mut remaining = 1024_usize * 1024;
    for (alias, activity) in &installation.activities {
        let files = &activity.files;
        let required = samples(files, &Path::new("packs").join(alias))?
            .value
            .service;
        let template = reopen(files)?;
        for (service, local) in &installation.services {
            if local.release.as_ref() != Some(&required) {
                continue;
            }
            let mut steps = Vec::new();
            let mut inputs = BTreeMap::new();
            for placement in &template.placements {
                let name = placement
                    .offer
                    .strip_prefix("service.")
                    .ok_or_else(invalid)?;
                let offer = format!("{service}.{name}");
                for source in placement
                    .sources
                    .iter()
                    .flatten()
                    .filter(|s| s.from == "start")
                {
                    inputs
                        .entry(&source.role)
                        .or_insert_with(|| json!({"offer":offer, "role":source.role}));
                }
                steps.push(offer);
            }
            if inputs.len() > 64 {
                return Err(invalid());
            }
            let row = json!({"activity":alias, "service":service, "release":activity.pin, "steps":steps,
                "inputs":inputs.into_values().collect::<Vec<_>>()});
            remaining = remaining
                .checked_sub(row.to_string().len())
                .ok_or_else(|| {
                    refusal("Select fewer shared activities or service copies for this project.")
                })?;
            rows.push(row);
        }
    }
    Ok(Value::Array(rows))
}

// Origin describes a copy, not continuing equivalence. Do not load a
// template over the recipient's local choices when reopening or revising.
pub(super) fn check_origins(
    choices: &Choices,
    installation: &Installation,
    offers: &Offers,
) -> Result<()> {
    let mut checked = BTreeMap::new();
    for item in &choices.placements {
        let Some(origin) = &item.copied_from else {
            continue;
        };
        let installed = offers.get(&item.offer).ok_or_else(invalid)?;
        let key = origin.activity.as_str();
        if !checked.contains_key(key) {
            let files = &installation.activities.get(key).ok_or_else(invalid)?.files;
            let originals = reopen(files)?
                .placements
                .into_iter()
                .map(|p| (p.id, p.offer))
                .collect::<BTreeMap<_, _>>();
            checked.insert(
                key,
                (
                    samples(files, &Path::new("packs").join(key))?.value.service,
                    originals,
                ),
            );
        }
        let (pin, originals) = &checked[key];
        let source = originals.get(origin.step.as_str()).ok_or_else(invalid)?;
        if installed.service.release.as_ref() != Some(pin)
            || item.offer.split_once('.').map(|(_, name)| name) != source.strip_prefix("service.")
        {
            return Err(invalid());
        }
    }
    Ok(())
}

pub(super) fn destination(project: &Release) -> Result<Destination> {
    super::located::read("place.json", &project.read_bytes("place.json")?)
}

pub(super) fn place(
    request: Destination,
    installation: &Installation,
    choices: &mut Choices,
    checked_placements: &[LocalId],
    entry_inputs: &BTreeMap<String, String>,
) -> Result<()> {
    let files = &installation
        .activities
        .get(request.activity.as_str())
        .ok_or_else(invalid)?
        .files;
    let service = installation
        .services
        .get(request.service.as_str())
        .ok_or_else(invalid)?;
    if service.release.as_ref()
        != Some(
            &samples(files, &Path::new("packs").join(request.activity.as_str()))?
                .value
                .service,
        )
    {
        return Err(refusal(
            "Choose a local service with the exact release required by this activity.",
        ));
    }
    let work = bind(reopen(files)?, &request.service)?;
    if choices.placements.len() + work.len() > 64 {
        return Err(refusal("A procedure can contain up to 64 activities."));
    }
    let mut names = BTreeMap::<String, String>::new();
    // A removed placement may still own a caption in the checked drawing,
    // even after every prediction has been revised to omit it.
    let reserved = choices
        .examples
        .iter()
        .flat_map(|example| {
            example
                .reads
                .iter()
                .chain(example.comparison_reads.iter().flatten())
        })
        .map(|read| read.id.as_str())
        .chain(checked_placements.iter().map(LocalId::as_str))
        .collect::<BTreeSet<_>>();
    let mut number = 1;
    for mut item in work {
        let id = loop {
            let candidate = format!("work-{number}");
            number += 1;
            if !reserved.contains(candidate.as_str())
                && !choices.placements.iter().any(|p| p.id == candidate)
            {
                break candidate;
            }
        };
        let old = item.id;
        item.id = id.clone();
        item.copied_from = Some(Origin {
            activity: request.activity.clone(),
            step: LocalId::new(old.clone()).map_err(|_| invalid())?,
        });
        if item.from == "start" {
            item.from = request.from.clone();
            item.exit = request.exit.clone();
        } else {
            item.from = names.get(&item.from).ok_or_else(invalid)?.clone();
        }
        for source in item.sources.iter_mut().flatten() {
            source.from = if source.from == "start" {
                entry_inputs.get(source.role.as_str()).ok_or_else(|| {
                    refusal(
                    "Choose a branch with one earlier source for each input to the shared activity."
                )
                })?
            } else {
                names.get(&source.from).ok_or_else(invalid)?
            }
            .clone();
        }
        names.insert(old, id);
        choices.placements.push(item);
    }
    Ok(())
}
