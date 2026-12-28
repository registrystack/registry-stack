// SPDX-License-Identifier: Apache-2.0
//! Resolve the two approved handles from one authenticated register read.
//! The selector never comes from call values, a start or a derived field.
use super::*;
use registry_evidence_client::SelectorValue;
use registry_flow_core::{Basis, Occurrence, Plan, Process, Step, Type};
use registry_review_protocol::{HumanIdentity, SubjectBinding};

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceRead")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(super) struct Read {
    registry: LocalId,
    record_type: LocalId,
    applicant_issuer: registry_platform_yaml::Url,
    principal_claim: ExternalId,
    /// Trusted filing descriptor checked by the register reader.
    filing_digest: Digest,
    /// Owner API field carrying a previously approved subject binding.
    binding_field: Projection,
    /// Owner selector name to exact API field in the protected filing.
    pub(super) selectors: BTreeMap<ExternalId, Projection>,
}

#[derive(Clone, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "EvidenceProjection")
)]
#[serde(deny_unknown_fields)]
pub(super) struct Projection {
    output: ExternalId,
    field: ExternalId,
}

impl Read {
    /// A private operation accepts only approved owner references. The
    /// status asset is a separate BReg field, never an offer handle.
    pub(super) fn operation_fields(&self, op: &Operation) -> bool {
        let field = |name: &str| {
            self.selectors
                .iter()
                .find(|(k, _)| k.as_str() == name)
                .map(|(_, p)| p)
        };
        if field("filingRef").is_none() {
            return false;
        }
        if op.activity != Activity::CheckCredentialStatus {
            return self.selectors.len() == 1;
        }
        self.selectors.len() == 2
            && field("credentialRef").is_some_and(|p| {
                op.requires.get(2).is_some_and(|proof| {
                    proof.group == op.requires[0].group && proof.field == p.output.as_str()
                })
            })
    }

    pub(super) fn valid(&self, selection: &Evidence) -> bool {
        let mut fields = BTreeSet::new();
        let mut outputs = BTreeSet::from([&selection.filing, &selection.applicant]);
        (1..=registry_evidence_client::MAXIMUM_SELECTOR_VALUES).contains(&self.selectors.len())
            && self
                .selectors
                .values()
                .chain([&self.binding_field])
                .all(|p| fields.insert(&p.field) && outputs.insert(&p.output))
    }
}

pub(super) struct Source {
    step: String,
    operation: String,
}

pub(super) struct Identity {
    pub filing: String,
    pub binding: String,
    pub selectors: BTreeMap<String, SelectorValue>,
    pub origin_key: String,
}

fn trusted(field: &registry_flow_core::Field) -> bool {
    field.basis == Basis::Confirmed
        && !field.optional
        && !field.constant
        && !field.publish
        && field.on.is_empty()
}

impl Source {
    pub(super) fn resolve(
        cfg: &Config,
        plan: &Plan,
        process: &Process,
        step: &Step,
    ) -> Result<Self> {
        let selection = &cfg.selection;
        let [filing, applicant, ..] = step.evidence_sources() else {
            return Err(Error::Incompatible);
        };
        let (id, name) = filing.split_once('.').ok_or(Error::Incompatible)?;
        let producer = process.steps.get(id).ok_or(Error::Incompatible)?;
        let op = plan.operation(producer).ok_or(Error::Incompatible)?;
        let origin = plan
            .operation(step)
            .and_then(|op| op.requires.first())
            .ok_or(Error::Incompatible)?;
        let (alias, operation) = producer
            .reference
            .split_once('.')
            .ok_or(Error::Incompatible)?;
        if name != selection.filing.as_str()
            || applicant != &format!("{id}.{}", selection.applicant)
            || step.roles.get(selection.source.as_str()) != Some(filing)
            || op.activity != Activity::ReadRecord
            || origin.provider.as_deref() != Some(format!("breg.{}", cfg.read.registry).as_str())
            || op.native.as_ref().is_some_and(|pin| {
                pin.project != cfg.read.registry
                    || pin.record_type.as_ref() != Some(&cfg.read.record_type)
            })
            || plan.contracts.get(alias).map(|p| &p.provider) != origin.provider.as_ref()
            || origin.operation.as_ref().map(LocalId::as_str) != Some(operation)
            || origin.settings != producer.settings
            || [&selection.filing, &selection.applicant].iter().any(|key| {
                op.outputs
                    .get(key.as_str())
                    .is_none_or(|f| f.kind != Type::Reference || !trusted(f))
            })
        {
            return Err(Error::Incompatible);
        }
        for projection in cfg.read.selectors.values().chain([&cfg.read.binding_field]) {
            let f = op
                .outputs
                .get(projection.output.as_str())
                .ok_or(Error::Incompatible)?;
            if !trusted(f)
                || !matches!(
                    f.kind,
                    Type::String
                        | Type::Date
                        | Type::Boolean
                        | Type::Integer
                        | Type::Reference
                        | Type::Code
                )
                || op.native.as_ref().is_some_and(|pin| {
                    pin.outputs
                        .get(projection.output.as_str())
                        .map(String::as_str)
                        != Some(projection.field.as_str())
                })
            {
                return Err(Error::Incompatible);
            }
        }
        // A verified boolean alone carries no credential. Limit status
        // checks to the exact approved wallet producer and its original read.
        if let Some(role) = selection
            .credential
            .as_ref()
            .filter(|role| *role != &selection.source)
        {
            let [_, _, proof] = step.evidence_sources() else {
                return Err(Error::Incompatible);
            };
            let (site, field) = proof.split_once('.').ok_or(Error::Incompatible)?;
            let previous = process.steps.get(site).ok_or(Error::Incompatible)?;
            let issued = plan.operation(previous).ok_or(Error::Incompatible)?;
            let policy = issued.evidence.as_ref().ok_or(Error::Incompatible)?;
            let expected = plan
                .operation(step)
                .and_then(|op| op.requires.get(2))
                .ok_or(Error::Incompatible)?;
            if field != "status"
                || step.roles.get(role.as_str()) != Some(proof)
                || expected.provider.as_deref() != Some(cfg.provider.as_str())
                || previous.evidence_sources() != &step.evidence_sources()[..2]
                || policy.issuer != selection.issuer
                || policy.audience != selection.audience
                || !matches!(
                    (issued.activity, expected.code.as_ref().map(LocalId::as_str)),
                    (Activity::RequestPresentation, Some("verified"))
                        | (Activity::OfferCredential, Some("issued"))
                )
            {
                return Err(Error::Incompatible);
            }
        }
        Ok(Self {
            step: id.into(),
            operation: producer.reference.clone(),
        })
    }

    pub(super) fn identity(&self, cfg: &Config, r: &Invocation) -> Result<Identity> {
        let read = &cfg.read;
        let s = &cfg.selection;
        let prior = &r.protected["steps"][&self.step];
        let current: Occurrence = serde_json::from_value(r.protected["occurrence"].clone())?;
        let source: Occurrence = serde_json::from_value(prior["occurrence"].clone())?;
        let origin_key = prior["operationKey"].as_str().ok_or(Error::Invalid)?;
        if r.protected["roles"][s.source.as_str()] != format!("{}.{}", self.step, s.filing)
            || current.run != r.run.to_string()
            || current.step != r.step
            || source.step != self.step
            || source.run != current.run
            || source.scope != current.scope
            || prior["procedure"] != r.protected["procedure"]
            || prior["operation"] != self.operation
            || Digest::new(origin_key).is_err()
            || origin_key == r.operation_key
        {
            return Err(Error::Invalid);
        }
        let e = &prior["evidence"];
        let out = &prior["output"];
        let submitted = &e["submission"];
        let actor: HumanIdentity = serde_json::from_value(submitted["initiator"].clone())?;
        let subject: SubjectBinding = serde_json::from_value(submitted["subject"].clone())?;
        actor.check().map_err(crate::invalid_review)?;
        subject.check().map_err(crate::invalid_review)?;
        let _: DateTime<Utc> = serde_json::from_value(submitted["firstSubmittedAt"].clone())?;
        let revision = e["revision"]
            .as_u64()
            .filter(|n| *n > 0)
            .ok_or(Error::Invalid)?;
        let filing = digest(submitted)?;
        let mut document = e["facts"].as_object().ok_or(Error::Invalid)?.clone();
        if e["historical"] != false
            || e.get("proposalId").is_some()
            || e["source"] != read.registry.as_str()
            || subject.source != read.registry.as_str()
            || e["recordType"] != read.record_type.as_str()
            || subject.subject_type != read.record_type.as_str()
            || e["filingDigest"] != read.filing_digest.as_str()
            || e["recordId"] != subject.id
            || revision.to_string() != subject.version
            || actor.issuer != read.applicant_issuer.as_str()
            || actor.principal_claim != read.principal_claim.as_str()
            || out[s.applicant.as_str()] != digest(&actor)?
            || out[s.filing.as_str()] != filing
            || document
                .insert("recordId".into(), json!(subject.id))
                .is_some()
            || document
                .insert("revision".into(), json!(revision))
                .is_some()
            || digest(&document)? != subject.digest.as_str()
        {
            return Err(Error::Invalid);
        }
        let selection = e["selection"].as_object().ok_or(Error::Invalid)?;
        let fact = |p: &Projection| -> Result<&Value> {
            let value = &e["facts"][p.field.as_str()];
            if selection.get(p.output.as_str()).and_then(Value::as_str) != Some(p.field.as_str())
                || value.is_null()
                || out.get(p.output.as_str()) != Some(value)
            {
                return Err(Error::Invalid);
            }
            Ok(value)
        };
        let binding = fact(&read.binding_field)?
            .as_str()
            .filter(|s| !s.trim().is_empty())
            .ok_or(Error::Invalid)?
            .to_owned();
        let mut selectors = BTreeMap::new();
        for (name, field) in &read.selectors {
            let value = match fact(field)? {
                Value::String(v) => SelectorValue::String(v.clone()),
                Value::Bool(v) => SelectorValue::Boolean(*v),
                Value::Number(v) => SelectorValue::Integer(v.as_i64().ok_or(Error::Invalid)?),
                _ => return Err(Error::Invalid),
            };
            selectors.insert(name.to_string(), value);
        }
        Ok(Identity {
            filing,
            binding,
            selectors,
            origin_key: origin_key.into(),
        })
    }
}
