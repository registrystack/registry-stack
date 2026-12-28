// SPDX-License-Identifier: Apache-2.0
//! Independent ledger for one renewal fork, starting after the filing reads.
//! Use fixture ordinals for the fork instance and each versioned member.
//! Assign them before the run, independently of local step names and arrival
//! order. Times are the script's logical milliseconds. No plan, engine,
//! returned timer or observed slot count supplies an expectation here.
use std::collections::{BTreeMap, BTreeSet};

use Child::*;
use Event::*;
use Finding::*;
use Phase::*;
use Request::*;
use Verdict::*;

#[path = "oracle/cases.rs"]
pub mod cases;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Request {
    File,
    Visit(u8, u8),
    Decision,
    Write,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Finding {
    Clear,
    Blocked,
    Unavailable,
    Revisit,
    LimitReached,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Child {
    Unstarted,
    Waiting(u8),    // outstanding human request, pass numbered from one
    Delay(u8, i64), // next pass and inclusive due instant, still occupies a slot
    Done(u8, Finding),
    Stopped(u8), // passes issued before stop, zero if never started
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum Branch {
    File,
    Sites,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Collecting,
    Refer,
    Incomplete,
    ReadyDecision,
    Deciding,
    Declined,
    ReadyWrite,
    Reserved,
    Unknown,
    Denied,
    Written,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Verdict {
    Accepted,
    Duplicate,
    Rejected,
    Conflict,
}

#[derive(Clone, Debug)]
pub enum Event {
    /// Release up to this many eligible logical requests. Zero is a clock
    /// advance without dispatch. This budget comes from the test script.
    Issue(usize),
    Answer(Request, Finding),
    /// Fork ordinal, file proof then final visit proofs in filing order, approval.
    Decide(u16, Vec<Request>, bool),
    /// Current ordered membership at the guarded action, and whether its reply was lost.
    Commit(Vec<u8>, bool),
    Recover,
    Stop,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct State {
    pub file: Child,
    pub sites: Vec<(u8, Child)>,
    pub issued: Vec<Request>, // cumulative new intents, excluding transport attempts
    pub eligible: Vec<Request>, // file first, then filing order
    pub arrivals: Vec<(u16, Branch)>,
    pub joins: Vec<u16>,
    pub delays: usize,
    pub due: Option<i64>, // next future revisit, excluding the filing deadline
    pub phase: Phase,
    pub verdict: Verdict,
    pub stopped: bool,
    pub held: bool,
}

/// Cumulative observations. Include one entry per actual Casework request and
/// one per committed registry change, even for a repeated key. Normalize the
/// original write reservation and observed effect keys with the same stable
/// test ordinals. Sample after each budgeted batch reaches the owners. Never
/// derive these lists from the worker's intent count.
#[derive(Clone, Debug)]
pub struct Owners {
    pub human: Vec<Request>,
    pub reservation: Option<u64>,
    pub effects: Vec<u64>,
}

#[derive(Clone, Debug)]
pub struct Observed {
    pub state: State,
    pub owners: Owners,
}

#[derive(Clone)]
pub struct Oracle {
    fork: u16,
    slots: usize,
    now: i64,
    state: State,
    replies: BTreeMap<Request, Finding>,
    approval: Option<bool>,
    reservation: Option<u64>,
    applied: bool,
}

impl Oracle {
    pub fn new(fork: u16, members: &[u8], slots: usize) -> Self {
        assert!((1..=2).contains(&slots));
        assert_eq!(members.iter().collect::<BTreeSet<_>>().len(), members.len());
        Self {
            fork,
            slots,
            now: i64::MIN,
            state: State {
                file: Unstarted,
                sites: members.iter().map(|&id| (id, Unstarted)).collect(),
                issued: vec![],
                eligible: vec![],
                arrivals: vec![],
                joins: vec![],
                delays: 0,
                due: None,
                phase: Collecting,
                verdict: Accepted,
                stopped: false,
                held: false,
            },
            replies: BTreeMap::new(),
            approval: None,
            reservation: None,
            applied: false,
        }
    }

    fn child(&mut self, task: Request) -> Option<&mut Child> {
        match task {
            File => Some(&mut self.state.file),
            Visit(id, _) => self
                .state
                .sites
                .iter_mut()
                .find(|(k, _)| *k == id)
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn answer(&mut self, task: Request, answer: Finding) -> Verdict {
        if answer == LimitReached || (task == File && answer == Revisit) {
            return Rejected;
        }
        if let Some(old) = self.replies.get(&task) {
            return if *old == answer { Duplicate } else { Conflict };
        }
        let pass = match task {
            File => 1,
            Visit(_, p) => p,
            _ => return Rejected,
        };
        let now = self.now;
        let stopped = self.state.stopped;
        let Some(child) = self.child(task).filter(|c| **c == Waiting(pass)) else {
            return Rejected;
        };
        *child = match answer {
            Revisit if pass == 3 => Done(pass, LimitReached),
            Revisit if stopped => Stopped(pass),
            Revisit => Delay(pass + 1, now + 172_800_000),
            result => Done(pass, result),
        };
        if matches!(child, Delay(..)) {
            self.state.delays += 1;
        }
        self.replies.insert(task, answer);
        Accepted
    }

    fn decide(&mut self, fork: u16, proofs: Vec<Request>, approved: bool) -> Verdict {
        let s = &mut self.state;
        let final_proofs = std::iter::once(File).chain(s.sites.iter().filter_map(|(id, item)| {
            if let Done(pass, Clear) = item {
                Some(Visit(*id, *pass))
            } else {
                None
            }
        }));
        if fork != self.fork || !final_proofs.eq(proofs) {
            return Rejected;
        }
        if let Some(old) = self.approval {
            return if old == approved { Duplicate } else { Conflict };
        }
        if s.phase != Deciding {
            return Rejected;
        }
        self.approval = Some(approved);
        s.phase = if approved { ReadyWrite } else { Declined };
        Accepted
    }

    fn apply(&mut self, event: Event) -> Verdict {
        match event {
            Issue(budget) => {
                let ready = std::mem::take(&mut self.state.eligible);
                for task in ready.into_iter().take(budget) {
                    self.state.issued.push(task);
                    match task {
                        File => self.state.file = Waiting(1),
                        Visit(_, pass) => *self.child(task).unwrap() = Waiting(pass),
                        Decision => self.state.phase = Deciding,
                        Write => self.state.phase = Reserved,
                    }
                }
            }
            Answer(task, answer) => return self.answer(task, answer),
            Decide(fork, proofs, approved) => return self.decide(fork, proofs, approved),
            Commit(members, lost)
                if self.state.phase == Reserved && !self.state.held && !self.state.stopped =>
            {
                self.applied = self.state.sites.iter().map(|(id, _)| *id).eq(members);
                self.state.phase = Unknown;
                if !lost {
                    self.settle();
                }
            }
            Recover if self.state.phase == Unknown => self.settle(),
            Stop => {
                self.state.stopped = true;
                // Stopping cannot establish closure for an outstanding human request.
                for child in std::iter::once(&mut self.state.file)
                    .chain(self.state.sites.iter_mut().map(|(_, child)| child))
                {
                    match child {
                        Unstarted => *child = Stopped(0),
                        Delay(pass, _) => *child = Stopped(*pass - 1),
                        _ => {}
                    }
                }
            }
            _ => return Rejected,
        }
        Accepted
    }

    fn settle(&mut self) {
        self.state.phase = if self.applied { Written } else { Denied };
    }

    fn readiness(&mut self) {
        let s = &mut self.state;
        s.eligible.clear();
        s.due = None;
        if s.stopped || s.held {
            return;
        }
        if s.phase == Collecting {
            s.arrivals.clear();
            if matches!(s.file, Done(..)) {
                s.arrivals.push((self.fork, Branch::File));
            }
            if s.sites.iter().all(|(_, item)| matches!(item, Done(..))) {
                s.arrivals.push((self.fork, Branch::Sites));
            }
            if s.arrivals.len() == 2 {
                s.joins.push(self.fork);
                let mut all = std::iter::once(s.file).chain(s.sites.iter().map(|(_, item)| *item));
                s.phase = if all
                    .clone()
                    .any(|c| matches!(c, Done(_, Blocked | LimitReached)))
                {
                    Refer
                } else if s.sites.is_empty() || all.any(|c| matches!(c, Done(_, Unavailable))) {
                    Incomplete
                } else {
                    ReadyDecision
                };
            }
        }
        match s.phase {
            ReadyDecision => s.eligible.push(Decision),
            ReadyWrite => s.eligible.push(Write),
            Collecting => {
                if s.file == Unstarted {
                    s.eligible.push(File);
                }
                let active = s
                    .sites
                    .iter()
                    .filter(|(_, c)| matches!(c, Waiting(_) | Delay(..)))
                    .count();
                let mut free = self.slots - active;
                for &(id, child) in &s.sites {
                    match child {
                        Unstarted if free > 0 => {
                            free -= 1;
                            s.eligible.push(Visit(id, 1));
                        }
                        Delay(pass, due) if due <= self.now => s.eligible.push(Visit(id, pass)),
                        Delay(_, due) => s.due = Some(s.due.map_or(due, |t| t.min(due))),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }

    /// Build expectations from the input script alone.
    pub fn step(&mut self, now: i64, event: Event) -> State {
        if now < self.now {
            self.state.verdict = Rejected;
        } else {
            self.now = now;
            self.readiness();
            self.state.verdict = self.apply(event);
            self.state.held |= self.state.verdict == Conflict;
            self.readiness();
        }
        self.state.clone()
    }

    /// Compare a single captured checkpoint. Stop at the first discrepancy.
    pub fn check(&mut self, now: i64, event: Event, actual: &Observed) -> Result<(), &'static str> {
        let mut expected = self.step(now, event);
        let mut state = actual.state.clone();
        state.arrivals.sort();
        if state.arrivals != expected.arrivals {
            return Err("branch contributions");
        }
        state.issued.sort();
        expected.issued.sort();
        if state != expected {
            return Err("checkpoint");
        }
        let owners = &actual.owners;
        let mut human = owners.human.clone();
        human.sort();
        if !human
            .into_iter()
            .eq(expected.issued.iter().copied().filter(|&r| r != Write))
        {
            return Err("owner requests");
        }
        if expected.issued.contains(&Write) != owners.reservation.is_some()
            || self.reservation.is_some() && self.reservation != owners.reservation
        {
            return Err("write reservation");
        }
        self.reservation = owners.reservation;
        if owners.effects.len() != usize::from(self.applied)
            || owners
                .effects
                .iter()
                .any(|key| Some(*key) != self.reservation)
        {
            return Err("owner effects");
        }
        Ok(())
    }

    /// Return the shortest failing prefix with the last four event kinds.
    pub fn check_trace(
        mut self,
        seed: u64,
        events: &[(i64, Event)],
        trace: &[Observed],
    ) -> Result<(), String> {
        for (i, (time, event)) in events.iter().enumerate() {
            let comparison = trace
                .get(i)
                .ok_or("missing checkpoint")
                .and_then(|actual| self.check(*time, event.clone(), actual));
            if let Err(reason) = comparison {
                let tail = events[i.saturating_sub(3)..=i]
                    .iter()
                    .map(|(_, event)| match event {
                        Issue(_) => "issue",
                        Answer(..) => "answer",
                        Decide(..) => "decide",
                        Commit(..) => "commit",
                        Recover => "recover",
                        Stop => "stop",
                    })
                    .collect::<Vec<_>>()
                    .join(",");
                return Err(format!("seed={seed} prefix={} [{tail}] {reason}", i + 1));
            }
        }
        if events.is_empty() || trace.len() > events.len() {
            return Err(format!(
                "seed={seed} prefix={} unexpected checkpoint count",
                events.len() + 1
            ));
        }
        Ok(())
    }
}
