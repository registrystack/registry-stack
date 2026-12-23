// SPDX-License-Identifier: Apache-2.0
//! Evidence available at one exit. The route explorer and the draft planner
//! must agree on which visits can supply a field, even after repeated reads.
use super::{InstalledOffer, Start};
use std::{
    collections::{BTreeMap, BTreeSet},
    rc::Rc,
};

type Role<'a> = (&'a str, &'a str);

#[derive(Clone)]
struct Supplier<'a> {
    visit: &'a str,
    depends_on: Rc<BTreeSet<Role<'a>>>,
    /// Another route into a shared step also had a different supplier.
    contested: bool,
    /// One of several suppliers that an earlier step still has to choose from.
    settled: bool,
}

#[derive(Clone, Default)]
pub(super) struct Facts<'a> {
    available: BTreeMap<Role<'a>, Vec<Supplier<'a>>>,
}

impl<'a> Facts<'a> {
    pub(super) fn start(&mut self, alias: &'a str, start: &'a Start) {
        self.input(alias, &start.produces);
    }

    pub(super) fn input(&mut self, alias: &'a str, role: &'a str) {
        self.available.insert(
            (alias, role),
            vec![Supplier {
                visit: "start",
                depends_on: Rc::default(),
                contested: false,
                settled: false,
            }],
        );
    }

    pub(super) fn count(&self, alias: &str, role: &str) -> usize {
        // One contested supplier still leaves the owner a choice to make.
        self.available.get(&(alias, role)).map_or(0, |sources| {
            sources.len() + usize::from(sources.iter().any(|s| s.contested))
        })
    }

    pub(super) fn candidates(&self, alias: &str, role: &str) -> Vec<&'a str> {
        self.available
            .get(&(alias, role))
            .into_iter()
            .flatten()
            .map(|source| source.visit)
            .collect()
    }

    // A shared step can rely only on a producer that every route into it
    // visited. The same field from two different visits is not one fact, and
    // dropping one of two answers must not decide in favor of the other.
    pub(super) fn join(&mut self, other: &Self) {
        self.available.retain(|role, sources| {
            let Some(present) = other.available.get(role) else {
                return false;
            };
            let before = sources.len();
            sources.retain(|source| present.iter().any(|row| row.visit == source.visit));
            let contested = sources.len() != before
                || sources.len() != present.len()
                || present.iter().any(|source| source.contested);
            for source in sources.iter_mut() {
                source.contested |= contested;
                source.settled &= present
                    .iter()
                    .any(|row| row.visit == source.visit && row.settled);
            }
            !sources.is_empty()
        });
    }

    // Continue as if the owner had settled this role with one of these. Later
    // steps then see the same choice, whichever of them it turns out to be.
    pub(super) fn settle(&mut self, alias: &'a str, role: &'a str, choices: &BTreeSet<&str>) {
        if let Some(sources) = self.available.get_mut(&(alias, role)) {
            sources.retain(|source| choices.contains(source.visit));
            for source in sources {
                source.contested = false;
                source.settled = true;
            }
        }
    }

    // A pasted activity may use an outside input only when that input
    // already has one unambiguous supplier at the attachment point.
    pub(super) fn unique_inputs(&self, alias: &str) -> BTreeMap<String, String> {
        self.available
            .iter()
            .filter_map(|(&(owner, role), sources)| match sources.as_slice() {
                [one] if alias == owner && !one.contested => {
                    Some((role.to_owned(), one.visit.to_owned()))
                }
                _ => None,
            })
            .collect()
    }

    // Resolve the whole role once, so two parameters of the same subject
    // cannot come from different observations. Never fall back from a stale
    // choice to whatever happens to be available after editing the start.
    pub(super) fn resolve(
        &mut self,
        alias: &'a str,
        role: &'a str,
        choice: Option<&str>,
    ) -> Option<&'a str> {
        let available = self.available.get_mut(&(alias, role))?;
        if let Some(id) = choice {
            let mut selected = available.iter().find(|s| s.visit == id)?.clone();
            selected.contested = false;
            *available = vec![selected];
        }
        match available.as_slice() {
            [one] if !one.contested => Some(one.visit),
            [one, ..] if available.iter().all(|s| s.settled && !s.contested) => Some(one.visit),
            _ => None,
        }
    }

    // Only a new fact freezes the subject it describes. Independent
    // consumers make their own choice, even on the same branch.
    pub(super) fn on_exit(
        &self,
        selected: &Self,
        offer: &InstalledOffer<'a>,
        visit: &'a str,
        exit: &str,
        complete: bool,
    ) -> Self {
        let derived = complete && offer.work.supplies().iter().any(|output| output.on(exit));
        let mut branch = if derived { selected } else { self }.clone();
        branch.follow(offer, visit, exit, complete);
        branch
    }

    pub(super) fn follow(
        &mut self,
        offer: &InstalledOffer<'a>,
        visit: &'a str,
        exit: &str,
        complete: bool,
    ) {
        let outputs = offer.work.supplies();
        if outputs.is_empty() {
            return;
        }
        // A new observation may itself depend on evidence it replaces.
        // Capture the entire lineage before removing the earlier facts.
        let mut depends_on = BTreeSet::new();
        for (pack, input) in offer.facts() {
            let key = (pack, input.as_str());
            depends_on.insert(key);
            if let Some(sources) = self.available.get(&key) {
                for source in sources {
                    depends_on.extend(source.depends_on.iter().copied());
                }
            }
        }
        let depends_on = Rc::new(depends_on);
        for output in outputs {
            let role = (offer.alias.as_str(), output.produces.as_str());
            // Refreshing a subject invalidates decisions based on the prior
            // observation, including evidence derived several reads later.
            // Two questions to one office observe different things, so
            // neither answer replaces the other.
            let refreshes = offer.work.own.is_none();
            if refreshes {
                self.available.retain(|_, sources| {
                    sources.retain(|s| !s.depends_on.contains(&role));
                    !sources.is_empty()
                });
            }
            if !complete || !output.on(exit) {
                if refreshes {
                    self.available.remove(&role);
                }
                continue;
            }
            self.available.entry(role).or_default().push(Supplier {
                visit,
                depends_on: Rc::clone(&depends_on),
                contested: false,
                settled: false,
            });
        }
    }
}
