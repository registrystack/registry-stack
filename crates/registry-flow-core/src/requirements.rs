// SPDX-License-Identifier: Apache-2.0
//! Capability inventory derived from the typed plan. Permissions are checked
//! separately against the *root* and the installed operation bindings.
use crate::{
    local::{Local, Transform},
    Activity, Checked, Field, Index, Kind, Plan, Process, Type, Wait,
};
use registry_platform_canonical_json::canonicalize_json;
use registry_platform_config::sha256_uri;
use serde::Serialize;
use serde_json::json;
use std::collections::BTreeSet;

#[derive(Clone, Debug, Default, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase")]
pub struct Requirements {
    pub features: BTreeSet<String>,
    pub processes: BTreeSet<String>,
    pub operations: BTreeSet<String>,
    pub selections: Index<BTreeSet<String>>,
}

impl Requirements {
    fn add(&mut self, child: &Self) {
        self.features.extend(child.features.iter().cloned());
        self.processes.extend(child.processes.iter().cloned());
        self.operations.extend(child.operations.iter().cloned());
        for (op, ids) in &child.selections {
            self.selections
                .entry(op.clone())
                .or_default()
                .extend(ids.iter().cloned());
        }
    }
    fn field(&mut self, f: &Field, nested: bool) {
        match f.kind {
            Type::Collection => {
                self.features.insert(
                    if nested {
                        "nested-collections"
                    } else {
                        "bounded-collections"
                    }
                    .into(),
                );
                for member in f.items.iter().flat_map(|fields| fields.values()) {
                    self.field(member, true)
                }
            }
            Type::String
            | Type::Integer
            | Type::Decimal
            | Type::Code
            | Type::Boolean
            | Type::Instant
            | Type::Date
            | Type::Reference => {}
        }
    }
    fn activity(&mut self, activity: Activity) {
        self.features.insert(activity.id().into());
    }
}

impl Activity {
    pub fn id(self) -> &'static str {
        match self {
            Activity::ReadRecord => "read-record",
            Activity::CallExternal => "call-external",
            Activity::CheckEvidence => "check-evidence",
            Activity::RequestPresentation => "request-presentation",
            Activity::OfferCredential => "offer-credential",
            Activity::CheckCredentialStatus => "check-credential-status",
            Activity::ProposalOperation => "proposal-operation",
            Activity::AwaitProposal => "await-proposal",
            Activity::HttpRequest => "http-request",
            Activity::AskAnOffice => "ask-an-office",
            Activity::RequestDecision => "request-decision",
            Activity::RunRegistryAction => "run-registry-action",
            Activity::NotifyASystem => "notify-a-system",
            Activity::RenderDocument => "render-document",
            Activity::StoreDocument => "store-document",
            Activity::GrantDocumentAccess => "grant-document-access",
            Activity::SendMessage => "send-message",
        }
    }
}
impl Plan {
    pub(crate) fn requirements_for(&self, p: &Process) -> Checked<Requirements> {
        let mut r = Requirements::default();
        r.processes.insert(p.id.clone());
        for field in p.input.values() {
            r.field(field, false)
        }
        for s in p.steps.values() {
            for field in s.local_outputs.values() {
                r.field(field, false)
            }
            match s.kind {
                Kind::Fork | Kind::Join => {
                    r.features.insert("parallel".into());
                }
                Kind::Call => {
                    if let Some(control) = &s.control {
                        r.features.insert(
                            match control {
                                crate::Control::Items { .. } => "items",
                                crate::Control::Repeat { .. } => "repeat",
                            }
                            .into(),
                        );
                    }
                    r.features.insert("call".into());
                    r.add(&self.composition.as_ref().unwrap().requirements[&s.reference]);
                }
                Kind::Wait => {
                    match s
                        .wait
                        .as_ref()
                        .ok_or_else(|| crate::execute::invalid(&s.id))?
                    {
                        Wait::Delay(_) | Wait::Field(_) | Wait::Instant(_) => {
                            r.features.insert("wait".into());
                        }
                    }
                }
                Kind::Service | Kind::User => {
                    let op = self
                        .operation(s)
                        .ok_or_else(|| crate::execute::invalid(&s.id))?;
                    r.activity(op.activity);
                    r.operations.insert(s.reference.clone());
                    let bytes = canonicalize_json(&json!(op))
                        .map_err(|_may_quote_provider_contract| crate::execute::invalid(&s.id))?;
                    r.selections
                        .entry(s.reference.clone())
                        .or_default()
                        .insert(sha256_uri(&bytes));
                    for field in op.inputs.values().chain(op.outputs.values()) {
                        r.field(field, false)
                    }
                }
                Kind::Local => {
                    let ops = match s
                        .local
                        .as_ref()
                        .ok_or_else(|| crate::execute::invalid(&s.id))?
                    {
                        Local::Each { calculations, .. } => {
                            r.features.insert("each-local".into());
                            calculations
                        }
                        Local::Prepare(ops) => ops,
                        Local::Script(_) => {
                            r.features.insert("local-script".into());
                            continue;
                        }
                    };
                    for op in ops.values() {
                        let name = match op {
                            Transform::Project(_) => "project",
                            Transform::Count(..) => "count",
                            Transform::Any(..) => "any",
                            Transform::Filter(..) => "filter",
                            Transform::Flatten(_) => "flatten",
                        };
                        r.features.insert(name.into());
                    }
                }
                Kind::Decide => {
                    r.features.insert("decision-table".into());
                }
                Kind::Timer => {
                    r.features.insert("owner-expiry".into());
                }
                Kind::Recheck => {
                    r.features.insert("recheck".into());
                }
                Kind::Callable
                | Kind::Event
                | Kind::Request
                | Kind::Split
                | Kind::Merge
                | Kind::End => {}
            }
        }
        Ok(r)
    }
}
