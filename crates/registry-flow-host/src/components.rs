// SPDX-License-Identifier: Apache-2.0
//! Resolve exact provider choices independently of connection aliases.
//! A settings tuple never selects authority outside its own operation.
use crate::{binding::Context, installation::Grant};
use registry_flow::{Error, Owner, Result};
use registry_flow_core::{
    Activity, Basis, Kind, Mapping, Operation, Process, Settings, Step, Type,
};
use serde::Deserialize;
use std::sync::Arc;

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema), schemars(!remote))]
#[serde(remote = "Self", deny_unknown_fields)]
pub(crate) struct Variant {
    #[serde(deserialize_with = "settings")]
    #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
    pub settings: Settings,
    pub register: Option<crate::register::Config>,
    pub human: Option<crate::human::Config>,
    pub delivery: Option<crate::delivery::Config>,
    pub notification: Option<Notification>,
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub external: Option<crate::external::Config>,
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub function: Option<crate::function::Config>,
    #[serde(rename = "directHttp")]
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub direct_http: Option<crate::external::direct::Config>,
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub adapter: Option<crate::adapter::Config>,
    #[cfg_attr(feature = "schema", schemars(skip))]
    pub commands: Option<crate::register::commands::Config>,
    #[cfg_attr(feature = "schema", schemars(skip))]
    #[serde(default, deserialize_with = "crate::evidence::present")]
    pub evidence: Option<crate::evidence::Config>,
}

impl<'de> Deserialize<'de> for Variant {
    fn deserialize<D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Self, D::Error> {
        let variant = Self::deserialize(input)?;
        if !variant.has_one_component() {
            return Err(serde::de::Error::custom(
                registry_platform_yaml::Invalid::expected(
                    "exactly one component for this variant",
                    "Select one component supported by this installation version, such as register, human, delivery or notification.",
                ),
            ));
        }
        Ok(variant)
    }
}

// Keep the provider's setting names (such as expiryHours) exactly as issued.
fn settings<'de, D: serde::Deserializer<'de>>(input: D) -> std::result::Result<Settings, D::Error> {
    use registry_platform_yaml::ExternalId;
    use std::collections::BTreeMap;

    Ok(BTreeMap::<ExternalId, String>::deserialize(input)?
        .into_iter()
        .map(|(key, value)| (key.into_string(), value))
        .collect())
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub(crate) struct Notification {}

impl Variant {
    pub fn kind(&self) -> &'static str {
        if self.evidence.is_some() {
            "evidence"
        } else if self.commands.is_some() {
            "commands"
        } else if self.register.is_some() {
            "register"
        } else if self.human.is_some() {
            "human"
        } else if self.delivery.is_some() {
            "delivery"
        } else if self.function.is_some() {
            "function"
        } else if self.direct_http.is_some() {
            "directHttp"
        } else if self.adapter.is_some() {
            "adapter"
        } else if self.external.is_some() {
            "external"
        } else {
            "notification"
        }
    }

    fn matches_export(&self, op: &Operation) -> bool {
        let Some(pin) = &op.native else { return true };
        if let Some(register) = &self.register {
            if pin.project != register.source || pin.revision != register.registry_revision {
                return false;
            }
            if let Some(read) = &register.read {
                return pin.record_type.as_ref() == Some(&read.record_type)
                    && pin.action_revision.is_none()
                    && pin.inputs.is_empty()
                    && pin.effects.is_empty()
                    && read.fields.len() == pin.outputs.len()
                    && read.fields.iter().all(|(flow, name)| {
                        pin.outputs.get(flow.as_str()).map(String::as_str) == Some(name.as_str())
                    });
            }
            if let Some(rows) = &register.collection {
                // A collection exports its row contract under the bounded
                // list. Its fields are checked by register::check_contract.
                return pin.record_type.as_ref() == Some(&rows.record_type)
                    && pin.action_revision.is_none()
                    && pin.inputs.is_empty()
                    && pin.effects.is_empty()
                    && pin.outputs.is_empty();
            }
            if let Some(action) = &register.action {
                return pin.action_revision.as_ref() == Some(&action.definition_revision)
                    && pin.record_type.is_none()
                    && pin.outputs.is_empty()
                    && pin.inputs.len() == action.inputs.len()
                    && action.inputs.iter().all(|(name, flow)| {
                        pin.inputs.get(flow.as_str()).map(String::as_str) == Some(name.as_str())
                    })
                    && pin.effects.len() == action.effects.len()
                    && pin
                        .effects
                        .iter()
                        .all(|key| action.effects.contains_key(key));
            }
        }
        if let Some(commands) = &self.commands {
            return commands.matches_pin(pin);
        }
        if let Some(human) = &self.human {
            return pin.revision == human.policy.digest
                && pin.record_type.is_none()
                && pin.action_revision.is_none()
                && pin.effects.is_empty()
                && pin.inputs.len() == human.display.len() + human.shown_files.len()
                && pin.outputs.len() == human.results.len()
                && human.display.iter().all(|(name, flow)| {
                    pin.inputs.get(flow.as_str()).map(String::as_str) == Some(name.as_str())
                })
                && human.shown_files.iter().all(|(name, selection)| {
                    pin.inputs.get(selection.input.as_str()).map(String::as_str)
                        == Some(name.as_str())
                })
                && human.results.iter().all(|(name, flow)| {
                    pin.outputs.get(flow.as_str()).map(String::as_str) == Some(name.as_str())
                });
        }
        false
    }

    fn has_one_component(&self) -> bool {
        usize::from(self.register.is_some())
            + usize::from(self.human.is_some())
            + usize::from(self.delivery.is_some())
            + usize::from(self.notification.is_some())
            + usize::from(self.external.is_some())
            + usize::from(self.function.is_some())
            + usize::from(self.direct_http.is_some())
            + usize::from(self.adapter.is_some())
            + usize::from(self.evidence.is_some())
            + usize::from(self.commands.is_some())
            == 1
    }

    fn accepts(&self, op: &Operation) -> bool {
        use Activity::*;
        // Only installed owners implementing the matching settlement
        // protocol may create work under the extended contract.
        if self
            .direct_http
            .as_ref()
            .is_some_and(|c| c.unguarded_write())
        {
            if !matches!(op.activity, HttpRequest | CallExternal)
                || op.recovery.settlement != Some(registry_flow_core::Settlement::Manual)
                || op.recovery.method != registry_flow_core::Method::Reconcile
                || op.recovery.protection != registry_flow_core::Protection::None
                || op.recovery.maximum_attempts.get() != 1
                || op.recovery.reconciliation_interval_seconds.is_some()
            {
                return false;
            }
        } else if let Some(method) = op.recovery.settlement {
            if method != registry_flow_core::Settlement::ByKey
                || !(op.activity.human()
                    || (matches!(
                        op.activity,
                        StoreDocument | GrantDocumentAccess | SendMessage
                    ) && self.delivery.is_some())
                    || matches!(
                        op.activity,
                        RunRegistryAction
                            | ProposalOperation
                            | OfferCredential
                            | RequestPresentation
                            | CallExternal
                            | HttpRequest
                    ))
            {
                return false;
            }
        }
        if !self.has_one_component() || !self.matches_export(op) {
            return false;
        }
        match op.activity {
            ReadRecord | RunRegistryAction => self.register.is_some(),
            ProposalOperation | AwaitProposal => self.commands.is_some(),
            CheckEvidence | RequestPresentation | OfferCredential | CheckCredentialStatus => {
                self.evidence.is_some() && op.evidence.is_some()
            }
            // The independently approved export has the signature only.
            // At activation the project supplies the checked request mapping.
            HttpRequest => self
                .direct_http
                .as_ref()
                .is_some_and(|c| c.allows_request(op)),
            CallExternal => {
                self.external.is_some() && op.fixed_read().is_some()
                    || self.direct_http.is_some() && op.direct_http().is_some()
                    || self
                        .adapter
                        .as_ref()
                        .is_some_and(|pin| crate::adapter::check_contract(pin, op).is_ok())
                    || self
                        .function
                        .as_ref()
                        .is_some_and(|pin| crate::function::accepts(pin, op))
            }
            AskAnOffice | RequestDecision => self.human.is_some(),
            RenderDocument | StoreDocument | GrantDocumentAccess | SendMessage => self
                .delivery
                .as_ref()
                .is_some_and(|config| config.fills_every_value(op)),
            NotifyASystem => self.notification.is_some() && notification_contract(op),
        }
    }

    pub fn install(&self, ctx: Context<'_>, prior: bool) -> Result<Arc<dyn Owner>> {
        if let Some(pin) = &self.evidence {
            return crate::evidence::install(pin, ctx, prior);
        }
        if let Some(pin) = &self.commands {
            return crate::register::commands::install(pin, ctx);
        }
        if let Some(pin) = &self.adapter {
            return crate::adapter::install(pin, ctx);
        }
        if let Some(pin) = &self.function {
            return crate::function::install(pin, ctx);
        }
        match (&self.register, &self.human, &self.delivery) {
            (Some(pin), None, None) => crate::register::install(pin, ctx),
            (None, Some(pin), None) => crate::human::install(pin, ctx, prior),
            (None, None, Some(pin)) => crate::delivery::install(pin, ctx),
            _ => Err(Error::Incompatible),
        }
    }
}

impl Grant {
    pub(crate) const VARIANT_COUNT: std::ops::RangeInclusive<usize> = 1..=128;

    pub(crate) fn external(&self) -> bool {
        self.variants
            .as_ref()
            .is_some_and(|v| !v.is_empty() && v.iter().all(|s| s.external.is_some()))
    }

    pub(crate) fn direct(&self) -> bool {
        self.variants
            .as_ref()
            .is_some_and(|v| !v.is_empty() && v.iter().all(|s| s.direct_http.is_some()))
    }

    pub(crate) fn valid_token(&self) -> bool {
        let present = self.token_ref.is_some() || self.private_key_jwt.is_some();
        if self.external() {
            return !present;
        }
        if self.direct() {
            return self.variants.iter().flatten().all(|v| {
                v.direct_http
                    .as_ref()
                    .is_some_and(|c| c.protected() == present)
            });
        }
        present
            && self
                .variants
                .iter()
                .flatten()
                .all(|v| v.direct_http.is_none() && v.external.is_none())
    }

    pub(crate) fn selection(&self, op: &Operation) -> Result<&Variant> {
        let mut selected = self
            .variants
            .iter()
            .flatten()
            .filter(|v| v.settings == op.settings);
        let variant = selected.next().ok_or(Error::Incompatible)?;
        if selected.next().is_some()
            || !variant.accepts(op)
            || self.reconciliation_role.is_some()
                != (op.recovery.settlement == Some(registry_flow_core::Settlement::Manual))
        {
            return Err(Error::Incompatible);
        }
        Ok(variant)
    }

    pub(crate) fn check_variants(&self, ops: &[Operation], versioned: bool) -> Result<()> {
        match &self.variants {
            None if !versioned && self.reconciliation_role.is_none() => Ok(()),
            Some(variants) if versioned && Self::VARIANT_COUNT.contains(&variants.len()) => {
                let mut actions = std::collections::BTreeMap::new();
                for variant in variants {
                    if let Some(register) = &variant.register {
                        if let Some(action) = &register.action {
                            let identity = (
                                &register.source,
                                &register.registry_revision,
                                &action.definition_revision,
                            );
                            if actions
                                .insert(&action.name, identity)
                                .is_some_and(|prior| prior != identity)
                            {
                                return Err(Error::Incompatible);
                            }
                        }
                    }
                    let mut matches = ops.iter().filter(|op| op.settings == variant.settings);
                    self.selection(matches.next().ok_or(Error::Incompatible)?)?;
                    if matches.next().is_some() {
                        return Err(Error::Incompatible);
                    }
                }
                Ok(())
            }
            _ => Err(Error::Incompatible),
        }
    }
}

// This is the receiver's actual wire protocol. It has no rejection receipt.
fn notification_contract(op: &Operation) -> bool {
    op.settings.is_empty()
        && op.inputs.len() == 2
        && op.outputs.len() == 2
        && op.origins.len() == 2
        && op.requires.is_empty()
        && op.initiator.is_none()
        && op.exclusive_key.is_none()
        && ["eventRef", "record"].iter().all(|key| {
            op.inputs
                .get(*key)
                .is_some_and(|f| !f.optional && f.kind == Type::Reference)
                && op
                    .origins
                    .get(*key)
                    .is_some_and(|o| o.start && o.basis.is_none())
        })
        && op.outputs.get("status").is_some_and(|s| {
            s.kind == Type::Code
                && !s.optional
                && s.codes.len() == 1
                && s.codes.iter().any(|c| c.as_str() == "acknowledged")
        })
        && op.outputs.get("ack").is_some_and(|a| {
            !a.optional && a.kind == Type::Reference && a.basis == Basis::Confirmed
        })
        && op.correlates.len() == 1
        && op.correlates.get("ack").map(String::as_str) == Some("eventRef")
}
pub(crate) fn check_notification(p: &Process, step: &Step, op: &Operation) -> Result<()> {
    let start = &p.steps[&p.start];
    if start.kind != Kind::Event
        || !notification_contract(op)
        || op.origins["eventRef"].field == op.origins["record"].field
    {
        return Err(Error::Incompatible);
    }
    for (name, o) in &op.origins {
        if !matches!(step.inputs.get(name), Some(Mapping::From(src)) if p.direct_source(src)==Some(format!("{}.{}",p.start,o.field).as_str()))
        {
            return Err(Error::Incompatible);
        }
    }
    Ok(())
}

#[test]
fn test_collection_identity() {
    let source = registry_flow_core::load("../../products/flow/examples/renewal-sites").unwrap();
    let op = source.plan.contracts["register"].operations["read"]
        .iter()
        .find(|o| o.settings["projection"] == "sites")
        .unwrap();
    let mut variant = serde_json::json!({"settings":op.settings,"register":{
        "source":"licensing","registryRevision": op.native.as_ref().unwrap().revision,
        "collection":{"recordType":"site","route":"sites","dataset":"licensing","output":"sites",
        "status":"current","identity":"site","version":"version","fields":{"name":"name"},
        "request":{"type":"relationship","sourceRecordType":"licence","sourceRoute":"licences",
        "path":"sites","route":"sites","from":"licence"},"maximumItems":2,
        "maximumBytes":32768,"maximumPages":1,"pageSize":2}}});
    let matches = |v| serde_json::from_value::<Variant>(v).unwrap().accepts(op);
    assert!(matches(variant.clone()));
    variant["register"]["collection"]["recordType"] = "licence".into();
    assert!(!matches(variant));
}

/// The settlement of a delivery step is judged before anything else about it.
/// Flow keeps a document itself, so its owner has no key to close. Notifications
/// closes the key of an email.
#[test]
fn only_an_owner_that_closes_a_key_may_settle_a_delivery_by_key() {
    let digest = format!("sha256:{}", "a".repeat(64));
    let origin = |field: &str| {
        serde_json::json!({"group":"request","field":field,"start":true,
            "trigger":{"provider":"service.letter","request":"submit","version":"1"}})
    };
    let code = |name: &str| serde_json::json!({"type":"code","basis":"confirmed","codes":[name]});
    let letter = serde_json::json!({"activity":"render-document",
        "settings":{"documentType":"letter","version":"1","locale":"en"},
        "recipient":"document-service","purpose":"create-document",
        "inputs":{"notice":{"type":"string","maximumLength":60,"basis":"confirmed","nonblankWithoutControls":true},
            "issuedAt":{"type":"instant","basis":"confirmed"}},
        "origins":{"notice":origin("notice"),"issuedAt":origin("issuedAt")},
        "outputs":{"status":code("rendered"),"content":{"type":"reference","basis":"confirmed"},
            "digest":{"type":"string","maximumLength":71,"basis":"confirmed"},
            "length":{"type":"integer","minimum":1,"maximum":16_777_216,"basis":"confirmed"},
            "mediaType":code("pdf")},
        "recovery":{"method":"lookup","settlement":"by-key","protection":"none","maximumAttempts":1,
            "retryDelaySeconds":1,"windowSeconds":600,"evidenceSeconds":86400}});
    let email = serde_json::json!({"activity":"send-message",
        "settings":{"sender":"office","template":"ready","version":"1","locale":"en",
            "selector":"applicant","evidence":"accepted"},
        "recipient":"applicant","purpose":"send-email",
        "inputs":{"application":{"type":"reference","basis":"confirmed"},
            "notice":{"type":"string","maximumLength":60,"basis":"confirmed","nonblankWithoutControls":true}},
        "origins":{"application":origin("application"),"notice":origin("notice")},
        "outputs":{"status":code("accepted"),"message":{"type":"reference","basis":"confirmed"}},
        "recovery":letter["recovery"]});
    let accepts = |op: &serde_json::Value, delivery: serde_json::Value| {
        let variant: Variant = serde_json::from_value(
            serde_json::json!({"settings":op["settings"],"delivery":delivery}),
        )
        .unwrap();
        let by_key: Operation = serde_json::from_value(op.clone()).unwrap();
        let mut open = by_key.clone();
        open.recovery.settlement = None;
        (variant.accepts(&by_key), variant.accepts(&open))
    };
    let render =
        serde_json::json!({"type":"render","packageDigest":digest,"data":{"notice":"notice"}});
    assert_eq!(accepts(&letter, render), (false, true));
    let message = serde_json::json!({"type":"message","transport":"smtp","data":{"notice":"notice"},
        "directory":{"entriesRef":"secret:file/recipients","entriesDigest":digest}});
    assert_eq!(accepts(&email, message), (true, true));
}

#[test]
fn an_exported_proposal_step_runs_only_against_the_action_it_was_written_for() {
    let source = registry_flow_core::load("../registry-flowctl/tests/fixtures/proposal").unwrap();
    let mut op = source.plan.contracts["register"].operations["apply"][0].clone();
    let digest = |c: char| format!("sha256:{}", c.to_string().repeat(64));
    let installed = |change: &dyn Fn(&mut serde_json::Value)| {
        let mut variant = serde_json::json!({"settings":op.settings.clone(),"commands":{
            "source":"registry","registryRevision":digest('d'),"action":"change-address",
            "definitionRevision":digest('a'),"version":"R2","operation":"apply",
            "maximumBytes":65536}});
        change(&mut variant["commands"]);
        serde_json::from_value::<Variant>(variant).unwrap()
    };
    let same = installed(&|_| {});
    let others = [
        installed(&|c| c["source"] = "other".into()),
        installed(&|c| c["registryRevision"] = digest('e').into()),
        installed(&|c| c["definitionRevision"] = digest('b').into()),
    ];
    // A contract written by hand carries no pin to compare.
    assert!(same.accepts(&op));
    let native = serde_json::json!({"project":"registry","revision":digest('d'),
        "actionRevision":digest('a'),"inputs":{},"outputs":{},"effects":[]});
    op.native = Some(serde_json::from_value(native).unwrap());
    assert!(same.accepts(&op));
    assert!(others.iter().all(|variant| !variant.accepts(&op)));
}
