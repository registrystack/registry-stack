// SPDX-License-Identifier: Apache-2.0
//! How a gateway chooses one of its paths, and what a check can promise
//! about that choice before any run.
use crate::{space::Space, Answer, Budget, Condition, Domain, Error, TooLarge, Value, World};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Choice {
    /// The path at this place in the list.
    Path(usize),
    /// Every condition is surely no.
    Otherwise,
    /// The condition at `path` depends on a missing value and no path takes
    /// that. A checked gateway never answers this.
    Unanswered { path: usize, missing: Vec<String> },
}

/// Ask the paths in their order. The first one that is not surely no decides.
/// If it cannot be answered because a value is missing, the path that asks
/// for `= null` of that value is taken. So no later path wins in silence.
pub fn choose(paths: &[&Condition], world: &impl World) -> Result<Choice, Error> {
    let mut budget = Budget::default();
    let answers = paths
        .iter()
        .map(|path| path.answer(world, &mut budget))
        .collect::<Result<Vec<_>, _>>()?;
    let Some(path) = answers.iter().position(|a| *a != Answer::No) else {
        return Ok(Choice::Otherwise);
    };
    if answers[path] == Answer::Yes {
        return Ok(Choice::Path(path));
    }
    let missing: Vec<&str> = paths[path]
        .values()
        .into_iter()
        .filter(|name| world.value(name).is_none())
        .collect();
    let named = paths.iter().zip(&answers).position(|(other, answer)| {
        *answer == Answer::Yes && missing.iter().any(|name| other.asks_missing(name))
    });
    Ok(match named {
        Some(named) => Choice::Path(named),
        None => Choice::Unanswered {
            path,
            missing: missing.into_iter().map(str::to_owned).collect(),
        },
    })
}

/// Values that lead to a finding. `None` is a missing value.
pub type Example = BTreeMap<String, Option<Value>>;

/// What is known behind one path.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Exit {
    /// The values that are surely there.
    pub present: BTreeSet<String>,
    /// The codes that each choice can still have.
    pub codes: BTreeMap<String, BTreeSet<String>>,
}

/// Two paths are both true for the example. The order decides.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Overlap {
    pub taken: usize,
    pub passed_over: usize,
    pub example: Example,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    pub exits: Vec<Exit>,
    /// Present if the gateway has an otherwise path.
    pub otherwise: Option<Exit>,
    /// One example for each pair of paths.
    pub overlaps: Vec<Overlap>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Finding {
    Condition(Error),
    TooLarge(TooLarge),
    /// No value takes this path. `None` is the otherwise path. `covered`
    /// says that its condition can be true, but only where an earlier path
    /// is taken.
    Never {
        path: Option<usize>,
        covered: bool,
    },
    /// A value may be missing and no path takes that.
    Unanswered {
        path: usize,
        missing: Vec<String>,
        example: Example,
    },
    /// No condition is true and there is no otherwise path.
    Uncovered {
        example: Example,
    },
}

impl From<Error> for Finding {
    fn from(error: Error) -> Self {
        Self::Condition(error)
    }
}

/// Check every class of values that the conditions can tell apart. The caller
/// has checked the types.
pub fn review(
    paths: &[&Condition],
    otherwise: bool,
    domain: impl Fn(&str) -> Option<Domain>,
) -> Result<Review, Finding> {
    let mut budget = Budget::default();
    for path in paths {
        budget.charge(path)?;
    }
    let space = Space::new(paths, domain)?.map_err(Finding::TooLarge)?;
    let mut exits: Vec<Option<Exit>> = vec![None; paths.len()];
    let mut rest = None;
    let mut possible = vec![false; paths.len()];
    let mut overlaps = BTreeMap::new();
    for cell in space.cells() {
        let exit = match choose(paths, &cell)? {
            Choice::Unanswered { path, missing } => {
                let example = cell.example();
                return Err(Finding::Unanswered {
                    path,
                    missing,
                    example,
                });
            }
            Choice::Otherwise if !otherwise => {
                let example = cell.example();
                return Err(Finding::Uncovered { example });
            }
            Choice::Otherwise => &mut rest,
            Choice::Path(taken) => {
                possible[taken] = true;
                let mut budget = Budget::default();
                for (other, path) in paths.iter().enumerate() {
                    if other != taken && path.answer(&cell, &mut budget)? == Answer::Yes {
                        possible[other] = true;
                        if space.exact() {
                            overlaps
                                .entry((taken, other))
                                .or_insert_with(|| cell.example());
                        }
                    }
                }
                &mut exits[taken]
            }
        };
        let present: BTreeMap<_, _> = cell.present().collect();
        let first = exit.is_none();
        let exit = exit.get_or_insert_with(Exit::default);
        if first {
            exit.present = present.keys().map(|name| (*name).to_owned()).collect();
        } else {
            exit.present
                .retain(|name| present.contains_key(name.as_str()));
        }
        for (name, codes) in present.into_iter().filter(|(_, codes)| !codes.is_empty()) {
            exit.codes
                .entry(name.to_owned())
                .or_default()
                .extend(codes.iter().cloned());
        }
    }
    if let Some(path) = exits.iter().position(Option::is_none) {
        let covered = possible[path];
        return Err(Finding::Never {
            path: Some(path),
            covered,
        });
    }
    if otherwise && rest.is_none() {
        return Err(Finding::Never {
            path: None,
            covered: true,
        });
    }
    Ok(Review {
        exits: exits.into_iter().flatten().collect(),
        otherwise: rest,
        overlaps: overlaps
            .into_iter()
            .map(|((taken, passed_over), example)| Overlap {
                taken,
                passed_over,
                example,
            })
            .collect(),
    })
}
