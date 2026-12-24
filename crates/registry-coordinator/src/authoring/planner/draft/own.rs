// SPDX-License-Identifier: Apache-2.0
//! The questions that the owner wrote into this procedure, as installed work.
//! Every reader of the choices adds them to the work of the services, so that
//! the rest of the planner sees one kind of question.
use super::{
    super::{
        question::{part, supplier, About, REASON_FIELD, RESULT_FIELD},
        record_read::RECORD_ID,
        CoordinatorService, Fact, Offer,
    },
    diagram,
    located::{self, listed, misplaced},
    refusal, valid_id, Choices, Installation, InstalledOffer, Offers, Placement, SourceChoice,
    Starts,
};
use crate::{
    authoring::{
        procedure::packs::{Office, Part},
        FieldName,
    },
    Result,
};
use registry_platform_yaml::{DisplayText, LocalId};
use std::collections::BTreeMap;

/// Each office that answers an owner's question, by its name as a supplier.
pub(super) type Asked = BTreeMap<String, CoordinatorService>;

/// Whether the choices leave out this name. The step of an owner has no
/// installed activity, and every installed one has a point in its name.
pub(super) fn has_no_service(offer: &str) -> bool {
    !offer.contains('.')
}

/// Read the owner's questions in the choices. Each one takes the identifier of
/// its step as the name of its work.
pub(super) fn services(
    choices: &mut Choices,
    installation: &Installation,
    starts: &Starts,
    offers: &Offers,
) -> Result<Asked> {
    for (index, placement) in choices.placements.iter_mut().enumerate() {
        let written = !placement.offer.is_empty() && placement.offer != placement.id;
        match (&placement.ask, written) {
            (Some(_), false) => placement.offer = placement.id.clone(),
            (Some(_), true) => {
                return Err(misplaced(
                    format!("/placements/{index}/ask"),
                    "This step has a ready-made activity and a question of your own. Keep one.",
                    "Keep offer (the ready-made activity) or ask (the question of your own).",
                ));
            }
            (None, _) if placement.offer.is_empty() => {
                return Err(misplaced(
                    format!("/placements/{index}"),
                    "This step names no work.",
                    "Set offer to an installed activity, or write your own question in ask.",
                ));
            }
            (None, _) if has_no_service(&placement.offer) => {
                let step = if valid_id(&placement.id, "work-") {
                    placement.id.as_str()
                } else {
                    "This step"
                };
                return Err(misplaced(
                    format!("/placements/{index}/offer"),
                    format!("{step} uses an activity that is not installed."),
                    format!(
                        "Choose one of {}.",
                        listed(offers.keys().map(String::as_str))
                    ),
                ));
            }
            (None, _) => {}
        }
    }
    // The check of the routes says that a start is missing or not installed.
    let started = choices.start.as_ref();
    if !started.is_some_and(|start| starts.contains_key(start)) {
        return Ok(Asked::new());
    }
    // A question looks back over the steps before it, and tells them from the
    // start by their identifiers.
    let asks = choices.placements.iter().any(|p| p.ask.is_some());
    let mut steps = choices.placements.iter();
    let unnamed = steps.position(|p| !valid_id(&p.id, "work-"));
    if let Some(index) = unnamed.filter(|_| asks) {
        return Err(misplaced(
            format!("/placements/{index}/id"),
            "Each activity needs an identifier of its own.",
            "Use work- and a number that no other activity has.",
        ));
    }
    let mut asked = BTreeMap::<&LocalId, BTreeMap<LocalId, Offer>>::new();
    for (index, placement) in choices.placements.iter().enumerate() {
        if placement.ask.is_none() {
            continue;
        }
        let (office, offer, sources) =
            question(index, placement, choices, installation, starts, offers)?;
        for source in sources {
            asked.entry(source).or_default();
        }
        let id = LocalId::new(placement.id.clone())
            .map_err(|_| refusal("Give each activity an identifier of its own."))?;
        asked.entry(office).or_default().insert(id, offer);
    }
    asked
        .into_iter()
        .map(|(id, offers)| {
            let office = &installation.work_lists[id];
            let connection = office
                .connection
                .as_ref()
                .ok_or_else(|| refusal("Set the connection of this office."))?;
            let service = CoordinatorService::of_office(&office.label, connection, offers);
            Ok((supplier(id), service))
        })
        .collect()
}

/// One question with its office, and the other offices whose answers it shows.
fn question<'a>(
    index: usize,
    placement: &'a Placement,
    choices: &Choices,
    installation: &'a Installation,
    starts: &Starts,
    offers: &Offers,
) -> Result<(&'a LocalId, Offer, Vec<&'a LocalId>)> {
    let place = format!("/placements/{index}");
    let id = &placement.id;
    let question = placement
        .ask
        .as_ref()
        .ok_or_else(|| refusal("Write a question."))?;
    let label: &DisplayText = placement.label.as_ref().ok_or_else(|| {
        misplaced(
            format!("{place}/label"),
            format!("The question {id} has no name."),
            "Give the step a short name for the drawing.",
        )
    })?;
    question.check().map_err(|error| {
        let member = error.field.as_deref().unwrap_or_default();
        let field = format!("{place}/ask{member}");
        error.at(located::CHOICES, field)
    })?;
    let prepared = &installation.work_lists;
    let answering = prepared.iter().filter(|(_, o)| o.questions.is_some());
    let answering = listed(answering.map(|(id, _)| located::office(id, prepared)));
    let choose = if answering.is_empty() {
        "Ask the person who runs the installation to add questions to an office in dependencies.yaml.".to_owned()
    } else {
        format!("Choose one of {answering}.")
    };
    let wrong_office =
        |message: String| misplaced(format!("{place}/office"), message, choose.clone());
    let chosen = placement
        .office
        .as_ref()
        .ok_or_else(|| wrong_office(format!("The question {id} ({label}) has no office.")))?;
    let (office, entry) = prepared.get_key_value(chosen).ok_or_else(|| {
        wrong_office(format!(
            "The office of {id} ({label}) is not prepared for this project."
        ))
    })?;
    let questions = entry.questions.as_ref().ok_or_else(|| {
        wrong_office(format!(
            "The office of {id} ({label}) answers no questions of your own."
        ))
    })?;
    let mut shown = Vec::new();
    let mut sources = Vec::new();
    for (number, name) in question.facts().iter().enumerate() {
        let fact = entry.fact(name.as_str()).ok_or_else(|| {
            misplaced(
                format!("{place}/ask/facts/{number}"),
                format!(
                    "The office {} may not see this fact.",
                    located::office(office, prepared)
                ),
                facts_of(entry),
            )
        })?;
        let (source, field) = match (&fact.from, &fact.result_of) {
            (Some(from), _) => (
                (from.pack.to_string(), from.kind.clone()),
                from.field.clone(),
            ),
            (None, Some(result)) => {
                sources.push(&result.office);
                let field = match result.part {
                    Part::Answer => RESULT_FIELD,
                    Part::Reason => REASON_FIELD,
                };
                (
                    (supplier(&result.office), part(result.part)),
                    FieldName(field.to_owned()),
                )
            }
            (None, None) => return Err(refusal("Review the facts of this office.")),
        };
        shown.push((fact.id.clone(), fact.label.clone(), source, field));
    }
    let chosen = placement.sources.as_deref().unwrap_or_default();
    let about = about(&placement.from, chosen, choices, starts, offers).ok_or_else(|| {
        misplaced(
            format!("{place}/ask"),
            format!("{id} ({label}) cannot say which record the question is about. Neither the start nor a step before it names the record and its version."),
            "Ask the person who maintains the service to declare subject on the start. Or place the question after a step that reads a record with a subject. Then every case about the same version of that record gets the same answer.",
        )
    })?;
    let late = (placement.when_late.clone(), placement.late_after());
    let offer = question
        .offer(label.clone(), (office, questions), about, shown, late)
        .map_err(|error| {
            let member = error.field.as_deref().unwrap_or_default();
            let field = format!("{place}/ask{member}");
            error.at(located::CHOICES, field)
        })?;
    Ok((office, offer, sources))
}

fn facts_of(office: &Office) -> String {
    let facts = office.facts.iter();
    let facts = listed(facts.map(|fact| format!("{} ({})", fact.id, fact.label)));
    if facts.is_empty() {
        return "Remove it. This office sees no facts with a question.".into();
    }
    format!("Choose from the list of this office: {facts}. The person who runs the installation can add a fact to it.")
}

/// The type that names the record of a question directly after this step, before
/// its owner chose any source.
pub(super) fn record_after<'a>(
    from: &str,
    choices: &Choices,
    starts: &Starts<'a>,
    offers: &Offers<'a>,
) -> Option<Fact<'a>> {
    about(from, &[], choices, starts, offers).map(|about| about.fact)
}

/// The record a question is about: the one that the case started with. A later
/// read replaces it only when it reads that same record again, such as a newer
/// version of the application: it takes the identifier from the start, directly
/// or through an earlier read of the record. Any other record can belong to
/// many cases, also one of the same type, and all of them would get one answer.
/// Only when the start names no record is the question about the one read last
/// before it. When other routes join, the ordinary check of the inputs says
/// which of them lacks it.
fn about<'a>(
    from: &str,
    chosen: &[SourceChoice],
    choices: &Choices,
    starts: &Starts<'a>,
    offers: &Offers<'a>,
) -> Option<About<'a>> {
    let step = |id: &str| choices.placements.iter().find(|p| p.id == id);
    // The way back to the start, nearest step first. A route that returns to
    // an earlier step is refused with its own reason.
    let way = std::iter::successors(step(from), |later| step(&later.from))
        .take(choices.placements.len())
        .collect::<Vec<_>>();
    let read_by = |step: &Placement| {
        let installed = offers.get(step.selected())?;
        let read = installed.work.record.as_ref()?;
        Some((installed, read, (installed.alias.as_str(), &read.produces)))
    };
    let started = choices.start.as_ref().and_then(|start| {
        let (alias, start) = starts.get(start)?;
        Some(((alias.as_str(), &start.produces), start.identity()?))
    });
    let Some((start, first)) = started else {
        return way.iter().find_map(|step| {
            let (_, read, fact) = read_by(step)?;
            let record = read.identity()?;
            Some(About {
                fact,
                record,
                shared: true,
            })
        });
    };

    // Where the start and each read of the same record hold its identifier.
    let mut same = BTreeMap::from([("start", first.id)]);
    for (index, step) in way.iter().enumerate().rev() {
        let Some((installed, read, _)) = read_by(step) else {
            continue;
        };
        let asks_for = installed.inputs.get(&read.id_from.slot);
        let (Some(&fact), Some(id)) = (asks_for, read.field(RECORD_ID)) else {
            continue;
        };
        let from = suppliers(
            step.sources.as_deref().unwrap_or_default(),
            installed.alias,
            fact,
            &way[index + 1..],
            start,
            offers,
        );
        let field = read.id_from.field.0.as_str();
        if !from.is_empty() && from.iter().all(|from| same.get(from) == Some(&field)) {
            same.insert(step.id.as_str(), id);
        }
    }
    let read_again = way.iter().find_map(|step| {
        let (_, read, fact) = read_by(step)?;
        let record = read.identity()?;
        // The owner can choose among several steps that supply this type, so
        // each of them has to hold the same record.
        let from = suppliers(chosen, "", fact, &way, start, offers);
        let replaces = first.is_like(&record)
            && !from.is_empty()
            && from.iter().all(|from| same.get(from) == Some(&record.id));
        replaces.then_some((fact, record))
    });
    let (fact, record) = read_again.unwrap_or((start, first));
    Some(About {
        fact,
        record,
        shared: false,
    })
}

/// The steps that can supply this information to a step: the one that its owner
/// chose, or else each one on the way to it.
fn suppliers<'c>(
    chosen: &'c [SourceChoice],
    alias: &str,
    fact: Fact,
    way: &[&'c Placement],
    start: Fact,
    offers: &Offers,
) -> Vec<&'c str> {
    if let Some(source) = chosen.iter().find(|source| source.fact(alias) == fact) {
        return vec![source.from.as_str()];
    }
    let supplies = |id: &str| {
        offers.get(id).is_some_and(|installed| {
            let outputs = installed.work.supplies().into_iter();
            let mut outputs = outputs.map(|output| (installed.alias.as_str(), output.produces));
            outputs.any(|output| output == fact)
        })
    };
    let earlier = way.iter().filter(|earlier| supplies(earlier.selected()));
    let earlier = earlier.map(|earlier| earlier.id.as_str());
    earlier.chain((fact == start).then_some("start")).collect()
}

/// The installed work together with the owner's questions.
pub(super) fn with<'a>(
    installation: &'a Installation,
    offers: &Offers<'a>,
    asked: &'a Asked,
) -> Offers<'a> {
    let mut all = offers.clone();
    for (alias, service) in asked {
        for (id, work) in &service.offers {
            let Some(own) = &work.own else { continue };
            let inputs = work.inputs.iter();
            let installed = InstalledOffer {
                alias,
                id,
                work,
                exits: own.exits(),
                service,
                inputs: inputs
                    .map(|(slot, role)| (slot, (own.pack(slot), role)))
                    .collect(),
                services: &installation.services,
                asked: Some(asked),
            };
            all.insert(id.to_string(), installed);
        }
    }
    all
}

/// Keep only the names an owner chose, once the questions are known.
pub(super) fn settle(
    choices: &mut Choices,
    installation: &Installation,
    starts: &Starts,
    offers: &Offers,
) -> Result<()> {
    let asked = services(choices, installation, starts, offers)?;
    diagram::settle(choices, &with(installation, offers, &asked));
    Ok(())
}
