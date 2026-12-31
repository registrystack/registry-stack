// SPDX-License-Identifier: Apache-2.0

//! The provider contracts of a Flow project against the projects they pin.

use super::{decode, shell_word, templates, ProjectFacts};
use crate::service_authoring::ReviewToolFailure;
use crate::service_compiler::Product;
use registry_platform_yaml::{Diagnostic, Digest, Document, LocalId, Severity};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

pub(super) const CONTRACT_OUTDATED: &str = "rstack.service.action-contract-outdated";
pub(super) const CONTRACTS_NOT_COMPARED: &str = "rstack.service.action-contracts-not-compared";

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Owner {
    Breg,
    Casework,
}

impl Owner {
    fn product(self) -> &'static str {
        match self {
            Self::Breg => "breg",
            Self::Casework => "casework",
        }
    }

    fn label(self) -> &'static str {
        match self {
            Self::Breg => "BReg",
            Self::Casework => "Casework",
        }
    }

    /// The product a Flow activity calls, when its contract can pin one.
    fn of(activity: &str) -> Option<Self> {
        match activity {
            "read-record" | "run-registry-action" | "proposal-operation" | "await-proposal" => {
                Some(Self::Breg)
            }
            "ask-an-office" | "request-decision" => Some(Self::Casework),
            _ => None,
        }
    }
}

/// The namespace of a contract with a system outside the service. A role can
/// use it, or the name of the connection, for the profile of its calls.
pub(super) const OUTSIDE_SYSTEM: &str = "partner";

/// The provider contracts of one checked Flow project.
pub(super) struct FlowContracts {
    providers: Vec<Provider>,
    /// The names of the connections to systems outside the service.
    pub(super) outside: BTreeSet<String>,
    /// The products whose templates receive values of this project.
    pub(super) template_owners: BTreeSet<&'static str>,
}

struct Provider {
    name: String,
    operations: Vec<(Owner, FlowOperation)>,
}

#[derive(Deserialize)]
struct FlowReport {
    plan: FlowPlan,
}

#[derive(Deserialize)]
struct FlowPlan {
    #[serde(default)]
    contracts: BTreeMap<String, FlowProvider>,
}

#[derive(Deserialize)]
struct FlowProvider {
    provider: String,
    #[serde(default)]
    operations: BTreeMap<String, Vec<FlowOperation>>,
}

#[derive(Deserialize)]
struct FlowOperation {
    activity: String,
    #[serde(default)]
    settings: FlowSettings,
    #[serde(default)]
    proposal: Option<FlowProposal>,
    #[serde(default)]
    native: Option<Native>,
}

impl FlowOperation {
    /// Whether flow export can write this operation. Proposal steps that
    /// carry a file or free text stay handwritten.
    fn exportable(&self) -> bool {
        self.proposal
            .as_ref()
            .is_none_or(|step| !matches!(step.command.as_str(), "add" | "answer" | "message"))
    }
}

#[derive(Deserialize)]
struct FlowProposal {
    command: String,
}

#[derive(Default, Deserialize)]
struct FlowSettings {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    policy: Option<String>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Native {
    project: LocalId,
    revision: Digest,
    #[serde(default)]
    action_revision: Option<Digest>,
}

/// How the pinned operations of one contract relate to one project.
#[derive(Default)]
struct Difference {
    changed: BTreeSet<String>,
    unchanged: BTreeSet<String>,
    removed: BTreeSet<String>,
    reads: bool,
}

impl FlowContracts {
    pub(super) fn read(report: &Value) -> Result<Self, ReviewToolFailure> {
        let report: FlowReport = decode(Ok(report.clone()))?;
        let template_owners = report
            .plan
            .contracts
            .values()
            .flat_map(|contract| contract.operations.values().flatten())
            .filter_map(|operation| templates::owner(&operation.activity))
            .collect();
        let outside = report
            .plan
            .contracts
            .iter()
            .filter(|(_, contract)| {
                contract
                    .provider
                    .split_once('.')
                    .is_some_and(|(namespace, _)| namespace == OUTSIDE_SYSTEM)
            })
            .map(|(name, _)| name.clone())
            .collect();
        // Several aliases can bind one provider document.
        let mut names = BTreeSet::new();
        let providers = report
            .plan
            .contracts
            .into_values()
            .filter(|contract| names.insert(contract.provider.clone()))
            .map(|contract| Provider {
                name: contract.provider,
                operations: contract
                    .operations
                    .into_values()
                    .flatten()
                    .filter_map(|operation| Some((Owner::of(&operation.activity)?, operation)))
                    .collect(),
            })
            .collect();
        Ok(Self {
            providers,
            outside,
            template_owners,
        })
    }

    /// Whether a contract pins a project of this product.
    pub(super) fn pin(&self, product: &str) -> bool {
        self.providers.iter().any(|provider| {
            provider
                .operations
                .iter()
                .any(|(owner, operation)| owner.product() == product && operation.native.is_some())
        })
    }

    pub(super) fn compare(
        &self,
        service: &Document,
        flow: &Product,
        projects: &[(&Product, ProjectFacts)],
        unread: impl Fn(&str) -> bool,
        findings: &mut Vec<Diagnostic>,
    ) {
        let warning = |message: String, action: String| {
            service.diagnostic_at_value(
                Severity::Warning,
                CONTRACTS_NOT_COMPARED,
                flow.source_pointer(),
                &message,
                &action,
            )
        };
        for provider in &self.providers {
            let file = provider.file(flow);
            // One finding for each file. An operation that can be exported
            // comes first, because its finding has a remedy.
            let unpinned = || {
                provider
                    .operations
                    .iter()
                    .filter(|(_, operation)| operation.native.is_none())
            };
            if let Some((owner, operation)) = unpinned()
                .find(|(_, operation)| operation.exportable())
                .or_else(|| unpinned().next())
            {
                findings.push(warning(
                    format!("Contract {file} does not say which version of a {} project it was made for, so it was not compared.", owner.label()),
                    if operation.exportable() {
                        "Write the contract with flow export."
                    } else {
                        "Compare it with the project yourself, because flow export does not write it. Keep these steps in a separate contract, so that it can write the others."
                    }
                    .to_owned(),
                ));
            }
            let mut targets: Vec<(Owner, &str)> = Vec::new();
            for (owner, operation) in &provider.operations {
                if let Some(native) = &operation.native {
                    let target = (*owner, native.project.as_str());
                    if !targets.contains(&target) {
                        targets.push(target);
                    }
                }
            }
            for (owner, id) in targets {
                let candidates = projects
                    .iter()
                    .filter(|(_, facts)| facts.owner() == Some((owner, id)))
                    .collect::<Vec<_>>();
                if candidates.is_empty() {
                    let label = owner.label();
                    if unread(owner.product()) {
                        findings.push(warning(
                            format!("Contract {file} was made for {label} project {id}. It was not compared, because a {label} project of this service could not be read."),
                            format!("Correct what is reported for the {label} project, then run the command again."),
                        ));
                    } else {
                        findings.push(warning(
                            format!("Contract {file} was made for {label} project {id}, which this service does not name, so it was not compared."),
                            format!("Add the project under products in service.yaml, or compare the contract with the project that owns {id}."),
                        ).into_advisory());
                    }
                    continue;
                }
                let differences = candidates
                    .iter()
                    .map(|(_, facts)| provider.difference(facts, owner, id))
                    .collect::<Option<Vec<_>>>();
                // Two projects can carry one native ID. One equal project is
                // enough.
                let Some(difference) = differences.and_then(|all| all.into_iter().next()) else {
                    continue;
                };
                let (project, _) = candidates[0];
                findings.push(service.diagnostic_at_value(
                    Severity::Error,
                    CONTRACT_OUTDATED,
                    flow.source_pointer(),
                    &difference.message(&file, owner, project),
                    &difference.action(&file, owner, project),
                ));
            }
        }
    }
}

impl Provider {
    fn file(&self, flow: &Product) -> String {
        flow.project
            .join("contracts/providers")
            .join(format!("{}.json", self.name))
            .display()
            .to_string()
    }

    /// `None` when the contract was made for the project as it is.
    fn difference(&self, facts: &ProjectFacts, owner: Owner, id: &str) -> Option<Difference> {
        let mut outdated = false;
        let mut difference = Difference::default();
        let pinned = self
            .operations
            .iter()
            .filter(|(target, _)| *target == owner)
            .filter_map(|(_, operation)| Some((operation, operation.native.as_ref()?)))
            .filter(|(_, native)| native.project.as_str() == id);
        for (operation, native) in pinned {
            let (name, current) = match facts {
                ProjectFacts::Breg {
                    revision, actions, ..
                } => {
                    outdated |= native.revision.as_str() != revision;
                    let Some(action) = &operation.settings.action else {
                        difference.reads = true;
                        continue;
                    };
                    let pinned = native.action_revision.as_ref().map(Digest::as_str);
                    (
                        action,
                        actions
                            .get(action)
                            .map(|revision| Some(revision.as_str()) == pinned),
                    )
                }
                ProjectFacts::Casework { policies, .. } => {
                    let Some(policy) = &operation.settings.policy else {
                        continue;
                    };
                    (
                        policy,
                        policies
                            .get(policy)
                            .map(|binding| binding.digest == native.revision.as_str()),
                    )
                }
                ProjectFacts::Notifications { .. } => continue,
            };
            outdated |= current != Some(true);
            match current {
                Some(true) => &mut difference.unchanged,
                Some(false) => &mut difference.changed,
                None => &mut difference.removed,
            }
            .insert(name.clone());
        }
        outdated.then_some(difference)
    }
}

impl Difference {
    fn message(&self, file: &str, owner: Owner, project: &Product) -> String {
        let label = owner.label();
        let name = project.id.as_str();
        let noun = match owner {
            Owner::Breg => "Action",
            Owner::Casework => "Policy",
        };
        let mut message =
            format!("Contract {file} was made for another version of {label} project {name}.");
        for (names, verdict) in [
            (&self.removed, "is no longer in the project"),
            (&self.changed, "itself has changed"),
            (&self.unchanged, "has not changed"),
        ] {
            for entry in names {
                message.push_str(&format!(" {noun} {entry} {verdict}."));
            }
        }
        if owner == Owner::Breg && self.changed.is_empty() && self.removed.is_empty() {
            message.push_str(if self.reads {
                " Something else in the register has. It can be the record the contract reads."
            } else {
                " Only something else in the register has."
            });
        }
        message
    }

    fn action(&self, file: &str, owner: Owner, project: &Product) -> String {
        let path = shell_word(&project.project.display().to_string());
        let explain = match owner {
            Owner::Breg => format!("bregctl explain model {path}"),
            Owner::Casework => format!("caseworkctl explain {path}"),
        };
        let first = if self.removed.is_empty() {
            ""
        } else {
            "Correct the mapping and the process, which use a name the project no longer has. "
        };
        let review = if self.changed.is_empty() && self.removed.is_empty() && !self.reads {
            ""
        } else {
            " Review what changed before you accept it."
        };
        format!(
            "{first}Run {explain} --format json > owner-report.json, then flow export MAPPING --owner-report owner-report.json --output NEW_FILE. Replace {} with NEW_FILE and run flow test.{review}",
            shell_word(file)
        )
    }
}
