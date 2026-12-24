// SPDX-License-Identifier: Apache-2.0
//! Several results can continue at one existing activity or ending. The
//! destination may rely only on information that every incoming route supplies.
use super::{
    located::{self, listed, misplaced, named, offered, result_of, worded},
    Choices, Fact, Facts, InstalledOffer, Offers, Placement, CORRECTION_OVERDUE_EXIT, PENDING_EXIT,
};
use crate::{
    authoring::planner::question::{Ask, Purpose},
    CoordinatorError, Result,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Join {
    pub from: String,
    pub exit: String,
    /// An activity or ending placed by another route.
    pub to: String,
}

impl Join {
    pub(super) fn route(&self, index: usize) -> Route<'_> {
        Route {
            path: format!("/joins/{index}"),
            to: &self.to,
            from: &self.from,
            exit: &self.exit,
        }
    }
}

type Point = (String, String);
pub(super) type Points<'a> = BTreeMap<Point, Facts<'a>>;
pub(super) type Guards<'a> = BTreeMap<Point, GuardState<'a>>;
/// Where a route is written in the request, its result and what it supplies.
pub(super) type Incoming<'a, 'b> = (String, (&'a String, &'a String), &'b Facts<'a>);

/// Canonical identity of one BReg record read target on a branch.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct ReadTarget<'a> {
    pub connection: &'a str,
    pub collection: &'a str,
    pub source: &'a str,
    pub field: (&'a str, &'a str),
}

/// Current, unconsumed approval state carried along every incoming path.
#[derive(Clone, Default, PartialEq, Eq, PartialOrd, Ord)]
pub(super) struct GuardState<'a> {
    /// Latest (current) decision `(read_id, visit, exit)` for each
    /// `(decision_offer, read_target)` pair when every incoming path agrees.
    latest: BTreeMap<(&'a str, ReadTarget<'a>), (&'a str, &'a str, &'a str)>,
    /// Record reads observed for each target on any incoming path so far.
    seen: BTreeMap<ReadTarget<'a>, BTreeSet<&'a str>>,
    /// Record reads whose unchanged revision was already mutated by a guarded
    /// disposition on any incoming path.
    consumed: BTreeSet<&'a str>,
}

impl<'a> GuardState<'a> {
    pub(super) fn join(&mut self, other: &Self) {
        self.latest
            .retain(|key, current| other.latest.get(key) == Some(current));
        for (target, reads) in &other.seen {
            self.seen
                .entry(*target)
                .or_default()
                .extend(reads.iter().copied());
        }
        self.consumed.extend(other.consumed.iter().copied());
    }

    pub(super) fn after_read(&self, target: ReadTarget<'a>, read_id: &'a str) -> Self {
        let mut next = self.clone();
        next.seen.entry(target).or_default().insert(read_id);
        next
    }

    pub(super) fn after_decision(
        &self,
        decision_offer: &'a str,
        target: ReadTarget<'a>,
        read_id: &'a str,
        visit: &'a str,
        exit: &'a str,
    ) -> Self {
        let mut next = self.clone();
        // The office doubts this version, and another reading of the record can
        // hold the same one. No earlier approval of the record stands.
        if exit == CORRECTION_OVERDUE_EXIT {
            next.latest.retain(|(_, other), _| *other != target);
        }
        next.latest
            .insert((decision_offer, target), (read_id, visit, exit));
        next
    }

    pub(super) fn after_disposition(&self, target: ReadTarget<'a>, read_id: &'a str) -> Self {
        let mut next = self.clone();
        next.consumed.insert(read_id);
        if let Some(prior_reads) = next.seen.get(&target) {
            next.consumed.extend(prior_reads.iter().copied());
        }
        next
    }

    pub(super) fn current_approval(
        &self,
        decision_offer: &str,
        target: ReadTarget<'a>,
        read_id: &str,
        on_decision: &str,
    ) -> Option<&'a str> {
        if self.consumed.contains(read_id) {
            return None;
        }
        let &(approved_read, visit, exit) = self.latest.get(&(decision_offer, target))?;
        (approved_read == read_id && exit == on_decision).then_some(visit)
    }

    /// Whether an earlier action already changed the record behind this read.
    pub(super) fn changed(&self, read_id: &str) -> bool {
        self.consumed.contains(read_id)
    }

    /// The unused read of this record with a current approval, and its visit.
    pub(super) fn approved(
        &self,
        decision_offer: &str,
        target: ReadTarget<'a>,
        on_decision: &str,
    ) -> Option<(&'a str, &'a str)> {
        let &(read, visit, exit) = self.latest.get(&(decision_offer, target))?;
        (exit == on_decision && !self.changed(read)).then_some((read, visit))
    }
}

fn at(index: usize, message: impl Into<String>, action: &'static str) -> CoordinatorError {
    CoordinatorError::new("procedure.join", message)
        .at("choices.json", format!("/joins/{index}"))
        .suggest(action)
}

/// Put activities in route order, so that a shared one follows all its routes.
/// The order chosen by the owner stands wherever routes do not constrain it.
pub(super) fn arrange(choices: &mut Choices) -> Result<()> {
    // A request beyond the limits is refused with its own reason.
    if choices.placements.len() > 64 || choices.joins.len() > 64 * 64 {
        return Ok(());
    }
    let known = choices
        .placements
        .iter()
        .map(|p| p.id.clone())
        .collect::<BTreeSet<_>>();
    if !choices.joins.iter().any(|join| known.contains(&join.to)) {
        return Ok(());
    }
    let mut done = BTreeSet::new();
    let mut order = Vec::new();
    while order.len() < choices.placements.len() {
        // A route from an unknown activity is refused later with its own reason.
        let ready = |from: &String| !known.contains(from) || done.contains(from);
        let next = choices.placements.iter().position(|p| {
            !done.contains(&p.id)
                && ready(&p.from)
                && choices
                    .joins
                    .iter()
                    .all(|join| join.to != p.id || ready(&join.from))
        });
        let Some(next) = next else {
            let index = choices
                .joins
                .iter()
                .position(|j| known.contains(&j.to) && !done.contains(&j.to) && !ready(&j.from))
                .unwrap_or_default();
            return Err(at(
                index,
                "This route returns to an activity that comes before it.",
                "Choose a later activity or an ending. A procedure moves forward and cannot repeat an earlier step this way.",
            ));
        };
        let placement = choices.placements[next].clone();
        // Repeated identifiers are refused with the other placement rules.
        if !done.insert(placement.id.clone()) {
            break;
        }
        order.push(placement);
        if choices.placements.iter().all(|p| done.contains(&p.id)) {
            break;
        }
    }
    if order.len() == choices.placements.len() {
        choices.placements = order;
    }
    Ok(())
}

/// One route into an activity or ending, and where the owner wrote it.
pub(super) struct Route<'r> {
    pub path: String,
    pub to: &'r str,
    pub from: &'r str,
    pub exit: &'r str,
}

impl Route<'_> {
    fn refuse(
        &self,
        member: &str,
        message: impl Into<String>,
        action: impl Into<String>,
    ) -> CoordinatorError {
        if self.path.starts_with("/joins/") {
            return CoordinatorError::new("procedure.join", message)
                .at(located::CHOICES, &self.path)
                .suggest(action);
        }
        misplaced(format!("{}/{member}", self.path), message, action)
    }
}

/// Take one open result for the destination of this route.
pub(super) fn open<'a, 'b>(
    route: &Route<'_>,
    choices: &Choices,
    offers: &Offers,
    points: &'b Points<'a>,
    used: &mut BTreeSet<Point>,
    timers: &BTreeSet<&str>,
) -> Result<&'b Facts<'a>> {
    let Route { to, from, exit, .. } = *route;
    let joining = route.path.starts_with("/joins/");
    if !points.keys().any(|(visit, _)| visit == from) || (joining && from == "start") {
        let mut earlier = points
            .keys()
            .map(|(visit, _)| visit.as_str())
            .collect::<Vec<_>>();
        earlier.dedup();
        earlier.retain(|visit| !joining || *visit != "start");
        return Err(route.refuse(
            "from",
            format!("The route to {to} does not start at an open result of an earlier activity."),
            format!(
                "Choose one of {}, or place the earlier activity first.",
                listed(earlier)
            ),
        ));
    }
    let source = named(from, choices, offers);
    let key = (from.to_owned(), exit.to_owned());
    let Some(facts) = points.get(&key) else {
        let offer = offered(from, choices, offers);
        let results = located::results(from, choices, offers).into_iter();
        let results = listed(results.map(|exit| worded(exit, offer)));
        return Err(route.refuse(
            "exit",
            format!("The route to {to} does not start at an open result of {source}."),
            format!("Choose one of its results: {results}."),
        ));
    };
    if exit == PENDING_EXIT && !timers.contains(from) {
        return Err(route.refuse(
            "exit",
            format!("The route to {to} starts when the wait of {source} ends, but it has no wait."),
            format!("Set waitSeconds (a time limit) on {from}, or choose another result."),
        ));
    }
    if !used.insert(key) {
        let placed = choices.placements.iter().map(|p| (&p.id, &p.from, &p.exit));
        let ended = choices.endings.iter().map(|e| (&e.id, &e.from, &e.exit));
        let joined = choices.joins.iter().map(|j| (&j.to, &j.from, &j.exit));
        let other = placed
            .chain(ended)
            .chain(joined)
            .find(|(id, start, result)| *id != to && *start == from && *result == exit)
            .map_or(to, |(id, ..)| id.as_str());
        return Err(route.refuse(
            "exit",
            format!("The {} already leads to {other}.", result_of(exit, from, choices, offers)),
            format!("Keep one next step or ending for each result. Remove {other} or {to} from this result, or choose another result."),
        ));
    }
    Ok(facts)
}

pub(super) fn name<'a>(id: &'a str, choices: &'a Choices, offers: &'a Offers) -> &'a str {
    choices
        .placements
        .iter()
        .find(|p| p.id == id)
        .and_then(|p| offers.get(&p.offer))
        .map_or(id, |offer| offer.work.label.as_str())
}

pub(super) fn unanswered(
    path: &str,
    from: &str,
    choices: &Choices,
    offers: &Offers,
) -> CoordinatorError {
    let asked = Routes::new(choices, offers).ask(from).map(|a| a.purpose);
    misplaced(path, format!(
            "Work cannot continue while {} is still open with the office.",
            named(from, choices, offers)
        ),
    match asked {
        Some(Purpose::Approval) => "End the route for no decision in time and name the office that follows up the open request.",
        _ => "End the route for no answer in time and name the office that follows up the open question.",
    })
}

/// Why an open result cannot continue at an activity of the procedure, or at a
/// question that its owner would write there.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "kebab-case")]
pub(super) enum Unavailable {
    Same,
    Earlier,
    OpenRequest,
    RecordChange,
    Correction,
    Approval,
    /// Only for a question of the owner.
    NoRecord,
}

impl Unavailable {
    pub fn words(self) -> &'static str {
        match self {
            Self::Same => "This is the activity itself.",
            Self::Earlier => "This activity already comes before the result.",
            Self::OpenRequest => "The request is still open with the office, so only an ending can follow.",
            Self::RecordChange => "This activity can only come directly after the change of the record that it belongs to.",
            Self::Correction => "This decision can wait for a correction. The activities that then run again do not fit the route of this result.",
            Self::Approval => "A change of a record after this point needs an approval that this result does not bring.",
            Self::NoRecord => "No record and its version is known on every route to this result, so nobody could say what the question is about.",
        }
    }
}

/// Why a role cannot be used where these routes meet.
enum Gap {
    Missing(Vec<usize>),
    Differs,
}

fn gap(routes: &[Vec<&str>], choice: Option<&str>) -> Option<Gap> {
    let supplies = |route: &Vec<&str>| match choice {
        Some(visit) => route.contains(&visit),
        None => !route.is_empty(),
    };
    let missing = (0..routes.len())
        .filter(|n| !supplies(&routes[*n]))
        .collect::<Vec<_>>();
    // Information that no route supplies is an ordinary unfinished input.
    if missing.len() == routes.len() {
        return None;
    }
    if !missing.is_empty() {
        return Some(Gap::Missing(missing));
    }
    // Only the owner decides between answers, even when the routes share one.
    let same = choice.is_some()
        || routes.iter().all(|route| {
            route.len() == routes[0].len() && route.iter().all(|visit| routes[0].contains(visit))
        });
    (!same).then_some(Gap::Differs)
}

pub(super) struct Routes<'a> {
    choices: &'a Choices,
    offers: &'a Offers<'a>,
    joins: BTreeMap<&'a str, Vec<(usize, &'a Join)>>,
    before: BTreeMap<&'a str, BTreeSet<&'a str>>,
    incoming: BTreeMap<&'a str, Vec<Point>>,
    resolved: BTreeSet<(&'a str, Fact<'a>)>,
}

impl<'a> Routes<'a> {
    pub fn new(choices: &'a Choices, offers: &'a Offers<'a>) -> Self {
        let mut joins = BTreeMap::<_, Vec<_>>::new();
        for (index, join) in choices.joins.iter().enumerate() {
            joins
                .entry(join.to.as_str())
                .or_default()
                .push((index, join));
        }
        Self {
            choices,
            offers,
            joins,
            before: BTreeMap::new(),
            incoming: BTreeMap::new(),
            resolved: BTreeSet::new(),
        }
    }

    /// Take the additional routes into this destination.
    pub fn take(&mut self, id: &str) -> Vec<(usize, &'a Join)> {
        self.joins.remove(id).unwrap_or_default()
    }

    pub fn finish(&self) -> Result<()> {
        match self.joins.values().flatten().next() {
            Some((index, _)) => Err(at(
                *index,
                "This route leads to an activity or ending that is not in the procedure.",
                "Choose an activity or ending already in the procedure.",
            )),
            None => Ok(()),
        }
    }

    pub fn ask(&self, id: &str) -> Option<Ask<'a>> {
        let placement = self.choices.placements.iter().find(|p| p.id == id)?;
        self.offers.get(&placement.offer)?.ask()
    }

    // Only a route that lacks information already supplied by another route is
    // refused. An input nobody supplies yet stays open for the owner to repair.
    pub fn check_inputs(
        &self,
        placement: &'a Placement,
        installed: &InstalledOffer<'a>,
        incoming: &[Incoming<'a, '_>],
    ) -> Result<()> {
        for &fact in installed.inputs.values() {
            let (pack, role) = fact;
            let found = incoming
                .iter()
                .map(|(_, _, facts)| facts.candidates(pack, role))
                .collect::<Vec<_>>();
            let choice = chosen(placement, installed.alias, fact);
            let schema = installed.contract(fact)?;
            let info = schema["title"].as_str().unwrap_or(role.as_str());
            let step = named(&placement.id, self.choices, self.offers);
            match gap(&found, choice) {
                None => {}
                Some(Gap::Differs) => {
                    return Err(CoordinatorError::new(
                        "procedure.join",
                        format!("The routes into {step} take \"{info}\" from different activities."),
                    )
                    .at("choices.json", incoming[1].0.clone())
                    .suggest("Choose one source that every route has passed, or give each route its own step."));
                }
                Some(Gap::Missing(routes)) => {
                    let lacking = routes
                        .iter()
                        .map(|n| {
                            let (from, exit) = incoming[*n].1;
                            format!("the {}", result_of(exit, from, self.choices, self.offers))
                        })
                        .collect::<Vec<_>>()
                        .join(" and ");
                    return Err(CoordinatorError::new(
                        "procedure.join",
                        format!("{step} needs \"{info}\", which is not supplied by {lacking}."),
                    )
                    .at("choices.json", incoming[routes[0]].0.clone())
                    .suggest("Send that result to a step that works without this information, or obtain the information on that route first."));
                }
            }
        }
        Ok(())
    }

    pub fn enter(&mut self, id: &'a str, routes: Vec<(&'a String, &'a String)>) {
        let mut before = BTreeSet::new();
        for (from, _) in &routes {
            before.insert(from.as_str());
            before.extend(
                self.before
                    .get(from.as_str())
                    .into_iter()
                    .flatten()
                    .copied(),
            );
        }
        self.before.insert(id, before);
        self.incoming.insert(
            id,
            routes
                .into_iter()
                .map(|(from, exit)| (from.clone(), exit.clone()))
                .collect(),
        );
    }

    pub fn is_before(&self, earlier: &str, later: &str) -> bool {
        self.before
            .get(later)
            .is_some_and(|set| set.contains(earlier))
    }

    /// Remember that a step has one source for this input.
    pub fn resolves(&mut self, id: &'a str, fact: Fact<'a>) {
        self.resolved.insert((id, fact));
    }

    /// Existing steps that an open result could continue to, and every other
    /// activity by the reason why it could not. `missing` names each input, here or in a later
    /// step, that then needs another source. `from` lists the sources that
    /// every route into that step has visited, so one can be chosen there.
    #[allow(clippy::too_many_arguments)]
    pub fn destinations(
        &self,
        (from, exit): (&str, &str),
        accepts: &dyn Fn(&str) -> bool,
        points: &Points<'a>,
        passed: &BTreeMap<&str, &str>,
        guards: &Guards<'a>,
        read_targets: &BTreeMap<&'a str, ReadTarget<'a>>,
        decision_sources: &BTreeMap<&'a str, (&'a str, ReadTarget<'a>, &'a str)>,
        disposition_reads: &BTreeMap<&'a str, (&'a str, ReadTarget<'a>)>,
    ) -> (Vec<Value>, BTreeMap<Unavailable, Vec<&'a str>>) {
        let mut unavailable = BTreeMap::<_, Vec<_>>::new();
        if from == "start" {
            return (Vec::new(), unavailable);
        }
        let waiting = exit == PENDING_EXIT && self.ask(from).is_some();
        let before = self.before.get(from);
        let key = (from.to_owned(), exit.to_owned());
        let facts = &points[&key];
        let guard = &guards[&key];
        let reason = |p: &Placement| {
            Some(if p.id == from {
                Unavailable::Same
            } else if before.is_some_and(|b| b.contains(p.id.as_str())) {
                Unavailable::Earlier
            } else if waiting {
                Unavailable::OpenRequest
            } else if self.offers[&p.offer].after().is_some() {
                // A post-disposition service function sits only on its
                // disposition's direct next edge and never accepts joins.
                Unavailable::RecordChange
            } else if p.correction_wait_seconds.is_some() && !accepts(&p.id) {
                Unavailable::Correction
            } else if !self.guards_valid(
                p.id.as_str(),
                guard,
                guards,
                read_targets,
                decision_sources,
                disposition_reads,
            ) {
                Unavailable::Approval
            } else {
                return None;
            })
        };
        let mut open = Vec::new();
        for placement in &self.choices.placements {
            match reason(placement) {
                Some(reason) => unavailable
                    .entry(reason)
                    .or_default()
                    .push(placement.id.as_str()),
                None => open.push(placement),
            }
        }
        let steps = open.into_iter().map(|p| {
            let missing = self.losses(p.id.as_str(), facts, points, passed);
            if missing.is_empty() {
                json!({"id":p.id})
            } else {
                json!({"id":p.id,"missing":missing})
            }
        });
        let endings = self.choices.endings.iter().map(|e| json!({"id":e.id}));
        (steps.chain(endings).collect(), unavailable)
    }

    // Adding an incoming route must keep a current, unconsumed approval at
    // every disposition reached through `to`.
    fn guards_valid(
        &self,
        to: &str,
        added: &GuardState<'a>,
        guards: &Guards<'a>,
        read_targets: &BTreeMap<&'a str, ReadTarget<'a>>,
        decision_sources: &BTreeMap<&'a str, (&'a str, ReadTarget<'a>, &'a str)>,
        disposition_reads: &BTreeMap<&'a str, (&'a str, ReadTarget<'a>)>,
    ) -> bool {
        let mut changed = BTreeMap::<&'a str, GuardState<'a>>::new();
        for placement in &self.choices.placements {
            let id = placement.id.as_str();
            let incoming = &self.incoming[id];
            if id != to
                && !incoming
                    .iter()
                    .any(|(from, _)| changed.contains_key(from.as_str()))
            {
                continue;
            }
            let installed = &self.offers[&placement.offer];
            let mut routes = incoming
                .iter()
                .map(|point| match changed.get(point.0.as_str()) {
                    Some(state) => {
                        if let Some(&(decision_offer, target, read_id)) =
                            decision_sources.get(point.0.as_str())
                        {
                            state.after_decision(
                                decision_offer,
                                target,
                                read_id,
                                point.0.as_str(),
                                point.1.as_str(),
                            )
                        } else if let Some(&(read_id, target)) =
                            disposition_reads.get(point.0.as_str())
                        {
                            state.after_disposition(target, read_id)
                        } else if let Some(&target) = read_targets.get(point.0.as_str()) {
                            state.after_read(target, point.0.as_str())
                        } else {
                            state.clone()
                        }
                    }
                    None => guards[point].clone(),
                })
                .collect::<Vec<_>>();
            if id == to {
                routes.push(added.clone());
            }
            let mut joined = routes[0].clone();
            for route in &routes[1..] {
                joined.join(route);
            }
            if let Some(disp) = installed.disposition() {
                let Some(&(read_id, target)) = disposition_reads.get(id) else {
                    return false;
                };
                let expected_decision = format!("{}.{}", installed.alias, disp.decision);
                if joined
                    .current_approval(
                        &expected_decision,
                        target,
                        read_id,
                        disp.on_decision.as_str(),
                    )
                    .is_none()
                {
                    return false;
                }
            }
            changed.insert(id, joined);
        }
        true
    }

    // Carry the facts of one more route through the shared step and every step
    // after it, by the rules that placed them. An input that needs a choice
    // counts as repaired from there on, so that only its own step is named.
    fn losses(
        &self,
        to: &str,
        facts: &Facts<'a>,
        points: &Points<'a>,
        passed: &BTreeMap<&str, &str>,
    ) -> Vec<Value> {
        let mut changed =
            BTreeMap::<&'a str, (&InstalledOffer<'a>, &'a str, Facts<'a>, Facts<'a>, bool)>::new();
        let mut lost = Vec::new();
        for placement in &self.choices.placements {
            let id = placement.id.as_str();
            let incoming = &self.incoming[id];
            if id != to
                && !incoming
                    .iter()
                    .any(|(from, _)| changed.contains_key(from.as_str()))
            {
                continue;
            }
            let installed = &self.offers[&placement.offer];
            let mut routes = incoming
                .iter()
                .map(|point| match changed.get(point.0.as_str()) {
                    Some((offer, visit, available, selected, complete)) => {
                        available.on_exit(selected, offer, visit, &point.1, *complete)
                    }
                    None => points[point].clone(),
                })
                .collect::<Vec<_>>();
            if id == to {
                routes.push(facts.clone());
            }
            let mut available = routes[0].clone();
            for route in &routes[1..] {
                available.join(route);
            }
            let mut selected = available.clone();
            let mut complete = true;
            for fact in installed.facts() {
                let (pack, role) = fact;
                let choice = chosen(placement, installed.alias, fact);
                let found = routes
                    .iter()
                    .map(|route| route.candidates(pack, role))
                    .collect::<Vec<_>>();
                let resolves = selected.resolve(pack, role, choice).is_some();
                if gap(&found, choice).is_none()
                    && (resolves || !self.resolved.contains(&(id, fact)))
                    && !choice.is_some_and(|visit| self.unvisited(to, visit, passed))
                {
                    complete &= resolves;
                    continue;
                }
                let common = found[0]
                    .iter()
                    .copied()
                    .filter(|visit| found.iter().all(|route| route.contains(visit)))
                    .collect::<BTreeSet<_>>();
                lost.push(installed.in_pack(fact, json!({"id":id,"role":role,"from":common})));
                selected.settle(pack, role, &common);
            }
            changed.insert(id, (installed, id, available, selected, complete));
        }
        lost
    }

    // A chosen source has to lie on every route, even while it supplies nothing.
    fn unvisited(&self, to: &str, visit: &str, passed: &BTreeMap<&str, &str>) -> bool {
        let mut placed = self.choices.placements.iter();
        let work = placed
            .find(|p| p.id == visit)
            .map(|p| self.offers[&p.offer].work);
        // Several results of an owner's question supply the same, so there the
        // facts themselves say what a route lacks.
        self.before[to].contains(visit)
            && work.filter(|work| work.own.is_none()).is_some_and(|work| {
                let supplied = |exit: &&str| work.supplies().iter().any(|o| o.on(exit));
                !work.supplies().is_empty() && !passed.get(visit).is_some_and(supplied)
            })
    }
}

fn chosen<'a>(placement: &'a Placement, own: &str, fact: Fact) -> Option<&'a str> {
    placement
        .sources
        .iter()
        .flatten()
        .find(|source| source.fact(own) == fact)
        .map(|source| source.from.as_str())
}

#[cfg(test)]
mod tests {
    use super::super::{calculate, rehearsal, reopen, Installation, Picker, Preview, Starts};
    use super::*;
    use crate::authoring::planner::{checked_offers, CoordinatorService};
    use registry_platform_yaml::{LocalId, Reader};

    // Both packs declare every type under the same name. Only the title of a
    // type says which pack it came from.
    fn installation() -> Installation {
        let source = include_bytes!(
            "../../../../../../products/coordinator/starters/journey-office/packs/district/service.yaml"
        );
        let service = |pack: &str| -> CoordinatorService {
            let scanned = Reader::new("service.yaml").scan(source).unwrap().unwrap();
            let mut value = scanned.to_json_value();
            let members = value.as_object_mut().unwrap();
            members.remove("apiVersion");
            members.remove("kind");
            for (place, title) in [
                ("/types/application-reference", "Application"),
                ("/types/journey-selection", "Journey"),
                (
                    "/operations/read-selection/responseSchema/properties/body/properties/journey",
                    "Journey",
                ),
            ] {
                value.pointer_mut(place).unwrap()["title"] =
                    json!(format!("{title} of the {pack}"));
            }
            serde_json::from_value(value).unwrap()
        };
        Installation {
            services: ["district", "region"]
                .map(|pack| (pack.to_owned(), service(pack)))
                .into(),
            ..Installation::default()
        }
    }

    // An activity that an owner writes will name the pack of each input. Until
    // then, region.selection and region.assessment stand in for one. The
    // second journey is an input that the assessment needs without sending it.
    fn with_steps<T>(
        journeys: &[&str],
        check: impl FnOnce(&Installation, &Starts, &Offers) -> T,
    ) -> T {
        let installation = installation();
        let (starts, mut offers) = checked_offers(&installation.services).unwrap();
        let journey = LocalId::new("selection").unwrap();
        let journeys = journeys
            .iter()
            .map(|pack| offers[&format!("{pack}.assessment")].inputs[&journey])
            .collect::<Vec<_>>();
        let (&slot, &application) = offers["district.selection"].inputs.iter().next().unwrap();
        let selection = offers.get_mut("region.selection").unwrap();
        selection.inputs.insert(slot, application);
        let assessment = offers.get_mut("region.assessment").unwrap();
        *assessment.inputs.get_mut(&journey).unwrap() = journeys[0];
        if let Some(&second) = journeys.get(1) {
            assessment.inputs.insert(slot, second);
        }
        check(&installation, &starts, &offers)
    }

    fn plan(edit: &Value, journeys: &[&str]) -> Result<Preview> {
        with_steps(journeys, |installation, starts, offers| {
            draw(edit, installation, starts, offers)
        })
    }

    fn draw(
        edit: &Value,
        installation: &Installation,
        starts: &Starts,
        offers: &Offers,
    ) -> Result<Preview> {
        let choices = serde_json::from_value(edit.clone()).unwrap();
        let picker = Picker::Edit(None, None);
        calculate(&choices, installation, starts, offers, None, picker)
    }

    fn two_journeys() -> Value {
        json!({"start":"district.submitted","placements":[
            {"id":"work-1","offer":"district.selection","from":"start","exit":"next"},
            {"id":"work-2","offer":"region.selection","from":"work-1","exit":"selected"},
            {"id":"work-3","offer":"region.assessment","from":"work-2","exit":"selected"}
        ]})
    }

    fn supplier(preview: &Preview, id: &str) -> Value {
        preview.workflow["bindings"][id]["input"]["fields"]["query"]["fields"]["stop"]["step"]
            .clone()
    }

    #[test]
    fn a_step_gets_the_fact_of_the_pack_it_names_on_one_route() {
        for (pack, visit) in [("district", "work-1"), ("region", "work-2")] {
            let preview = plan(&two_journeys(), &[pack]).unwrap();
            assert_eq!(supplier(&preview, "work-3"), visit);
            let mut row = json!({"id":"work-3","role":"journey-selection","from":[visit]});
            if pack == "district" {
                row["pack"] = json!(pack);
            }
            assert_eq!(preview.suppliers[2], row);
        }
    }

    #[test]
    fn a_step_gets_the_fact_of_the_pack_it_names_after_routes_join() {
        let mut edit = two_journeys();
        edit["placements"][2]["offer"] = json!("district.assessment");
        edit["placements"].as_array_mut().unwrap().push(
            json!({"id":"work-4","offer":"region.assessment","from":"work-3","exit":"served"}),
        );
        edit["joins"] = json!([{"from":"work-3","exit":"unserved","to":"work-4"}]);
        for (pack, visit) in [("district", "work-1"), ("region", "work-2")] {
            assert_eq!(supplier(&plan(&edit, &[pack]).unwrap(), "work-4"), visit);
        }
        // Only the journey of the district is known on both of these routes.
        let mut edit = two_journeys();
        edit["joins"] = json!([{"from":"work-2","exit":"incomplete","to":"work-3"}]);
        assert_eq!(
            supplier(&plan(&edit, &["district"]).unwrap(), "work-3"),
            "work-1"
        );
        let error = plan(&edit, &["region"]).err().unwrap();
        assert!(
            error.message.contains("needs \"Journey of the region\""),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_saved_source_names_the_pack_of_a_fact_from_another_pack() {
        let mut edit = two_journeys();
        let chosen = json!([{"pack":"district","role":"journey-selection","from":"work-1"}]);
        edit["placements"][2]["sources"] = chosen.clone();
        let preview = plan(&edit, &["district"]).unwrap();
        assert_eq!(supplier(&preview, "work-3"), "work-1");
        let saved = reopen(&preview.files).unwrap();
        assert_eq!(json!(saved.placements[2].sources), chosen);
        for wrong in [
            json!([{"role":"journey-selection","from":"work-1"}]),
            json!([{"pack":"district","role":"journey-selection","from":"work-2"}]),
        ] {
            edit["placements"][2]["sources"] = wrong;
            assert!(plan(&edit, &["district"]).is_err());
        }
        // Its own pack has one spelling, so that saved copies stay the same.
        edit["placements"][2]["sources"] =
            json!([{"pack":"region","role":"journey-selection","from":"work-2"}]);
        assert!(plan(&edit, &["region"]).is_err());
    }

    #[test]
    fn a_step_can_take_two_facts_with_one_type_name() {
        let mut edit = two_journeys();
        let chosen = json!([
            {"pack":"district","role":"journey-selection","from":"work-1"},
            {"role":"journey-selection","from":"work-2"}
        ]);
        edit["placements"][2]["sources"] = chosen.clone();
        let preview = plan(&edit, &["district", "region"]).unwrap();
        assert_eq!(supplier(&preview, "work-3"), "work-1");
        assert_eq!(json!(preview.resolved["work-3"]), chosen);
        let preview = plan(&edit, &["region", "district"]).unwrap();
        assert_eq!(supplier(&preview, "work-3"), "work-2");
        // The step stays open while only one of the two has a source.
        edit["placements"][2]
            .as_object_mut()
            .unwrap()
            .remove("sources");
        edit["placements"][2]["exit"] = json!("incomplete");
        let preview = plan(&edit, &["district", "region"]).unwrap();
        assert_eq!(supplier(&preview, "work-3"), Value::Null);
        assert_eq!(json!(preview.resolved["work-3"]), json!([chosen[0]]));
    }

    #[test]
    fn a_missing_fact_has_the_label_of_the_pack_that_would_supply_it() {
        let edit = json!({"start":"district.registered","placements":[
            {"id":"work-1","offer":"region.selection","from":"start","exit":"next"}
        ]});
        let error = with_steps(&["region"], |installation, starts, offers| {
            let choices = serde_json::from_value(edit.clone()).unwrap();
            let preview = draw(&edit, installation, starts, offers).unwrap();
            rehearsal::prepare(&choices, preview, installation, starts, offers).err()
        })
        .unwrap();
        assert!(
            error
                .message
                .contains("needs \"Application of the district\""),
            "{}",
            error.message
        );
    }

    #[test]
    fn a_saved_draft_without_a_pack_opens_and_stays_the_same() {
        let mut edit = two_journeys();
        for (index, offer) in ["selection", "selection", "assessment"].iter().enumerate() {
            edit["placements"][index]["offer"] = json!(format!("district.{offer}"));
        }
        edit["placements"][2]["sources"] = json!([{"role":"journey-selection","from":"work-2"}]);
        let preview = plan(&edit, &["region"]).unwrap();
        let yaml = &preview.files["workflow.yaml"];
        assert!(yaml.contains("sources:\n      - from: work-2\n        role: journey-selection\n"));
        let saved = json!(reopen(&preview.files).unwrap());
        assert_eq!(saved["placements"], edit["placements"]);
        assert_eq!(plan(&saved, &["region"]).unwrap().files, preview.files);
    }

    #[test]
    fn an_activity_of_a_pack_cannot_take_a_fact_of_another_pack() {
        let installation = installation();
        let (starts, offers) = checked_offers(&installation.services).unwrap();
        let mut edit = two_journeys();
        edit["placements"].as_array_mut().unwrap().truncate(2);
        let preview = draw(&edit, &installation, &starts, &offers).unwrap();
        assert_eq!(preview.suppliers[1]["from"], json!([]));
        assert!(preview.workflow["bindings"]["work-2"]
            .get("input")
            .is_none());
        edit["placements"][1]["sources"] =
            json!([{"pack":"district","role":"application-reference","from":"start"}]);
        assert!(draw(&edit, &installation, &starts, &offers).is_err());
    }

    /// Two readings of one record can hold the same version. Doubt about it
    /// says nothing about another record.
    #[test]
    fn an_overdue_correction_ends_every_approval_of_its_record() {
        let target = |source| ReadTarget {
            connection: "register",
            collection: "requests",
            source,
            field: ("start", "requestId"),
        };
        let (record, other) = (target("own"), target("other"));
        let approved = GuardState::default()
            .after_decision("first", record, "work-1", "work-2", "approved")
            .after_decision("other", other, "work-3", "work-4", "approved")
            .after_decision("later", record, "work-5", "work-6", "approved");
        let current = |state: &GuardState<'_>| {
            [
                ("first", record, "work-1"),
                ("other", other, "work-3"),
                ("later", record, "work-5"),
            ]
            .map(|(offer, target, read)| {
                state
                    .current_approval(offer, target, read, "approved")
                    .is_some()
            })
        };
        let after = |exit| approved.after_decision("renewal", record, "work-1", "work-7", exit);
        assert_eq!(current(&after("rejected")), [true, true, true]);
        assert_eq!(
            current(&after(CORRECTION_OVERDUE_EXIT)),
            [false, true, false]
        );
    }
}
