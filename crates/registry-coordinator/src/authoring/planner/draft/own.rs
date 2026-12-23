// SPDX-License-Identifier: Apache-2.0
//! The questions that the owner wrote into this procedure, as installed work.
//! Every reader of the choices adds them to the work of the services, so that
//! the rest of the planner sees one kind of question.
use super::{
    super::{
        identity::Record,
        question::{part, supplier, About, REASON_FIELD, RESULT_FIELD},
        CoordinatorService, Offer,
    },
    diagram,
    located::{self, listed, misplaced},
    refusal, valid_id, Choices, Installation, InstalledOffer, Offers, Placement, Starts,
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
                    "This step names installed work and a question of your own.",
                    "Keep offer for installed work, or ask for your own question.",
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
    if !valid_id(id, "work-") {
        return Err(misplaced(
            format!("{place}/id"),
            "Each activity needs an identifier of its own.",
            "Use work- and a number that no other activity has.",
        ));
    }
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
    let about = about(placement, choices, starts, offers).ok_or_else(|| {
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

/// The record a question is about: the one that the case started with. A later
/// read replaces it only with a record of the same source and type, such as a
/// newer version of the same application. Any other record can belong to many
/// cases, and all of them would get one answer. Only when the start names no
/// record is the question about the one read last before it. When other routes
/// join, the ordinary check of the inputs says which of them lacks it.
fn about<'a>(
    placement: &Placement,
    choices: &Choices,
    starts: &Starts<'a>,
    offers: &Offers<'a>,
) -> Option<About<'a>> {
    let started = choices.start.as_ref().and_then(|start| {
        let (alias, start) = starts.get(start)?;
        let fact = (alias.as_str(), &start.produces);
        Some((fact, start.identity()?))
    });
    let mut from = placement.from.as_str();
    // A route that returns to an earlier step is refused with its own reason.
    for _ in &choices.placements {
        let Some(earlier) = choices.placements.iter().find(|p| p.id == from) else {
            break;
        };
        let installed = offers.get(earlier.selected());
        let read = installed.and_then(|installed| {
            let read = installed.work.record.as_ref()?;
            let fact = (installed.alias.as_str(), &read.produces);
            Some((fact, read.identity()?))
        });
        if let Some((fact, record)) = read {
            let replaces = |(_, first): &(_, Record)| first.is_like(&record);
            if started.as_ref().is_none_or(replaces) {
                let shared = started.is_none();
                return Some(About {
                    fact,
                    record,
                    shared,
                });
            }
        }
        from = earlier.from.as_str();
    }
    started.map(|(fact, record)| About {
        fact,
        record,
        shared: false,
    })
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
