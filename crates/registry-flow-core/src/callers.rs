// SPDX-License-Identifier: Apache-2.0
//! Who or what may start a flow. flow.yaml names people, systems and dates.
//! An event is named by the diagram alone, so nothing is written twice.
use crate::{problem, Callers, Checked, Diagnostic, Errors, Kind, Page, Plan, Process};
use registry_platform_config::{
    identity_facts::ActorKind,
    service_roles::{assign_roles, connection_profiles, ServiceRoles},
};
use registry_platform_yaml::{LocalId, UniqueList};
use std::collections::BTreeMap;

fn refused(process: &str, member: &str, code: &str, message: &str, fix: &str) -> Diagnostic {
    let mut d =
        problem(code, &format!("processes.{process}.{member}"), message, fix).at("flow.yaml");
    d.object_id = process.into();
    d
}

pub(crate) fn callable(process: &str) -> Diagnostic {
    refused(
        process,
        "callers",
        "callers.callable",
        "Other flows call this flow.",
        "Remove callers or callable.",
    )
}

pub(crate) fn not_alone(process: &str) -> Diagnostic {
    refused(
        process,
        "callers",
        "callers.not-alone",
        "A schedule cannot stand with another caller, and a flow that an event starts has none.",
        "Use a second flow.",
    )
}

/// Compare the callers of a flow with the start that its diagram draws.
pub(crate) fn check(p: &Process, scheduled: bool, callable: bool) -> Checked<()> {
    if callable {
        return Ok(());
    }
    let start = &p.steps[&p.start];
    let callers = p.definition.callers.as_ref();
    if start.kind == Kind::Event {
        return if callers.is_some() || scheduled {
            Err(not_alone(&p.id))
        } else {
            Ok(())
        };
    }
    if (start.reference == "scheduled") != scheduled {
        return Err(refused(
            &p.id,
            "callers",
            "callers.start-mismatch",
            "callers and the start in the diagram do not match.",
            "Change one of them. A schedule needs a start event with one empty flow:scheduled. Page and machine need a start event with a flow:request.",
        ));
    }
    if scheduled {
        return Ok(());
    }
    let Some(callers) = callers.filter(|c| c.page.is_some() || c.machine.is_some()) else {
        let mut d = refused(
            &p.id,
            "callers",
            "callers.missing",
            "Nobody may start this flow.",
            "Add callers with page, machine or schedule, or start the diagram with an event.",
        );
        // There can be no callers line to point at.
        d.finding.path = format!("/processes/{}", p.id);
        return Err(d);
    };
    for (caller, roles, fix) in [
        (
            "page",
            callers.page.as_ref().and_then(|p| p.roles.as_ref()),
            "Name a role, or write `page: {}` for everybody who signs in.",
        ),
        (
            "machine",
            callers.machine.as_ref().map(|m| &m.roles),
            "Name a role.",
        ),
    ] {
        if roles.is_some_and(|r| r.is_empty()) {
            return Err(refused(
                &p.id,
                &format!("callers.{caller}.roles"),
                "callers.roles-empty",
                "The list of roles is empty.",
                fix,
            ));
        }
    }
    Ok(())
}

impl Callers {
    /// Every role that may start the flow, with the kind that service.yaml
    /// must give it.
    pub(crate) fn roles(&self) -> impl Iterator<Item = (&'static str, usize, &LocalId, ActorKind)> {
        let page = self.page.iter().flat_map(|page| &page.roles);
        let machine = self.machine.iter().map(|machine| &machine.roles);
        page.flat_map(|roles| roles.iter().enumerate())
            .map(|(at, role)| ("page", at, role, ActorKind::Human))
            .chain(
                machine
                    .flat_map(|roles| roles.iter().enumerate())
                    .map(|(at, role)| ("machine", at, role, ActorKind::Service)),
            )
    }

    /// The people and systems of the sentence. The first is everybody who
    /// signs in when the page names no role.
    pub(crate) fn starters(&self) -> Vec<String> {
        let named = |who: &str, roles: &UniqueList<LocalId>| {
            let names: Vec<_> = roles.iter().map(LocalId::as_str).collect();
            match names.as_slice() {
                [only] => format!("{who} with the role {only}"),
                _ => format!("{who} with one of the roles {}", names.join(", ")),
            }
        };
        let page = self.page.as_ref().map(|page| match &page.roles {
            None => "anybody who signs in".into(),
            Some(roles) => named("people", roles),
        });
        page.into_iter()
            .chain(self.machine.as_ref().map(|m| named("systems", &m.roles)))
            .collect()
    }

    /// Whether these callers let in a person or a system that `before` kept out.
    pub(crate) fn widens(&self, before: Option<&Self>) -> bool {
        let open = |c: &Self| matches!(&c.page, Some(Page { roles: None }));
        let Some(before) = before else { return true };
        open(self) && !open(before)
            || self.roles().any(|(caller, _, role, _)| {
                let known = before
                    .roles()
                    .any(|(other, _, known, _)| other == caller && known == role);
                !known && (caller == "machine" || !open(before))
            })
    }
}

impl Plan {
    /// Everything that can start a flow, in one sentence for the person who
    /// writes it and the person who approves it.
    pub fn start_sentence(&self, process: &str) -> String {
        let p = &self.processes[process];
        let start = &p.steps[&p.start];
        let who = if let Some(schedule) = self.schedule(process) {
            format!("the schedule {}, {}", schedule.id, schedule.when())
        } else {
            match (start.kind, &p.definition.callers) {
                (Kind::Event, _) => {
                    let (alias, event) = start.reference.split_once('.').expect("checked event");
                    format!("the event {event} of {}", self.contracts[alias].provider)
                }
                (_, Some(callers)) => callers.starters().join(" and by "),
                (_, None) => "other flows".into(),
            }
        };
        format!("\"{}\" can be started by {who}.", p.called())
    }

    /// Whether a comparison with service.yaml has anything to compare.
    pub fn names_roles(&self) -> bool {
        self.processes.values().any(|p| {
            p.definition.as_service.is_some()
                || p.definition
                    .callers
                    .as_ref()
                    .is_some_and(|c| c.roles().next().is_some())
        })
    }

    /// Compare every role that the flows name with service.yaml. The host
    /// uses the same comparison before it installs a package.
    pub fn role_findings(&self, roles: &ServiceRoles) -> Errors {
        let connections: BTreeMap<_, _> = self
            .contracts
            .iter()
            .filter_map(|(alias, contract)| {
                Some((
                    alias.as_str(),
                    crate::provider_role_product(&contract.provider)?,
                ))
            })
            .collect();
        let mut findings = Errors::new();
        for p in self.processes.values() {
            for (caller, at, role, kind) in p.definition.callers.iter().flat_map(Callers::roles) {
                let member = format!("callers.{caller}.roles.{at}");
                match roles.get(role.as_str()) {
                    None => findings.push(refused(
                        &p.id,
                        &member,
                        "callers.role-unknown",
                        &format!("service.yaml has no role {role}."),
                        "Add it there or correct the name.",
                    )),
                    Some(known) if known.actor_kind != kind => findings.push(refused(
                        &p.id,
                        &member,
                        "callers.role-kind",
                        &format!("The role {role} has the wrong kind."),
                        "Use a human role under page and a service role under machine.",
                    )),
                    Some(_) => {}
                }
            }
            let Some(service) = &p.definition.as_service else {
                continue;
            };
            let assigned = match assign_roles(roles, &[service.role.to_string()]) {
                Ok(assigned) if assigned.actor_kind == ActorKind::Service => assigned,
                _ => {
                    findings.push(refused(
                        &p.id,
                        "asService.role",
                        "as-service.role",
                        &format!("service.yaml has no service role {}.", service.role),
                        "Add it there with actorKind service or correct the name.",
                    ));
                    continue;
                }
            };
            for (at, product) in service.products.iter().enumerate() {
                if connection_profiles(roles, &assigned, &connections, product.as_str()).is_none() {
                    findings.push(refused(
                        &p.id,
                        &format!("asService.products.{at}"),
                        "as-service.access",
                        &format!("The role {} has no access profile for {product}.", service.role),
                        "Add one under accessProfiles of the role in service.yaml or remove the product here.",
                    ));
                }
            }
        }
        findings
    }

    /// Check the roles from the installation using the same platform resolver
    /// as machine functions. This is separate from checking a standalone draft.
    pub fn check_roles(&self, roles: &ServiceRoles) -> Checked<()> {
        self.role_findings(roles)
            .into_iter()
            .next()
            .map_or(Ok(()), Err)
    }
}

impl Process {
    /// The name on the canvas, or the identifier of a flow without one.
    pub fn called(&self) -> &str {
        if self.label.is_empty() {
            &self.id
        } else {
            &self.label
        }
    }
}
