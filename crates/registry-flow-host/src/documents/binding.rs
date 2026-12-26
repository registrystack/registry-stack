// SPDX-License-Identifier: Apache-2.0
use super::*;
use registry_platform_yaml::{Digest, ExternalId};
use serde::de::DeserializeOwned;

pub(super) const REVIEW: &str = "offices.review";
pub(super) const RENDER: &str = "renderer.render";
pub(super) const STORE: &str = "store.reserve_and_upload";
pub(super) const GRANT: &str = "store.grant";
pub(super) const NOTICE: &str = "notices.send";

fn destination(operation: &str) -> Result<&'static str> {
    match operation {
        REVIEW => Ok("casework.municipal"),
        RENDER => Ok("render.certificates"),
        STORE | GRANT => Ok("documents.municipal"),
        NOTICE => Ok("messaging.counter"),
        _ => Err(Error::Invalid),
    }
}

pub(super) fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Invalid)
}

pub(super) fn digest(value: &impl Serialize) -> Result<String> {
    let bytes = registry_platform_canonical_json::canonicalize_json(&serde_json::to_value(value)?)
        .map_err(|_| Error::Invalid)?;
    Ok(registry_platform_config::sha256_uri(&bytes))
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Caller {
    pub issuer: String,
    pub subject: String,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Start {
    pub application: String,
    pub name: String,
    pub recipient: String,
    pub contact: String,
}

#[derive(Serialize)]
pub(super) struct Admission {
    pub caller: Caller,
    pub start: Start,
}

pub(super) type Bound = String;

impl Admission {
    pub fn read(r: &Invocation) -> Result<Self> {
        require(
            !r.run.is_nil()
                && r.deadline_seconds.is_none()
                && r.service_role == "certificate-worker"
                && r.destination == destination(&r.operation)?
                && Digest::new(&r.operation_key).is_ok()
                && r.protected["steps"].is_object(),
        )?;
        let caller: Caller = serde_json::from_value(r.protected["caller"].clone())?;
        let start: Start = serde_json::from_value(r.protected["start"].clone())?;
        require(
            [
                &r.step,
                &r.binding_revision,
                &r.audience,
                &caller.issuer,
                &caller.subject,
                &start.application,
                &start.recipient,
                &start.contact,
            ]
            .into_iter()
            .all(|v| v.trim() == v && ExternalId::new(v).is_ok())
                && !start.name.trim().is_empty()
                && start.name.chars().count() <= 128
                && !start.name.chars().any(char::is_control)
                && !start.contact.contains('@')
                && !start.contact.starts_with('+')
                && !start.contact.chars().all(|c| c.is_ascii_digit()),
        )?;
        Ok(Self { caller, start })
    }

    pub fn check_review(&self, r: &Invocation, office: &Office) -> Result<()> {
        require(
            r.step == office.step
                && r.operation == REVIEW
                && r.protected["steps"] == json!({})
                && r.call
                    == json!({"step":r.step,"operation":REVIEW,"policy":"certificate",
                "values":{"subject":self.start.application,"name":self.start.name}}),
        )
    }

    /// The resolved address is part of the private identity. Re-resolving
    /// a changed mapping must not retarget even the first dispatch.
    pub fn bind(&self, institution: &str, r: &Invocation, contact: &Recipient) -> Result<Bound> {
        require(matches!(contact, Recipient::Phone(_)) && contact.is_well_formed())?;
        digest(&(
            "certificate-v1",
            institution,
            r.run,
            &r.binding_revision,
            &r.service_role,
            self,
            contact,
        ))
    }
}

#[derive(Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub(super) struct Trace {
    pub bound: Bound,
    pub step: String,
    pub operation: String,
    pub key: String,
    pub digest: String,
}

impl Trace {
    pub fn new(r: &Invocation, bound: Bound, digest: String) -> Result<Self> {
        require(Digest::new(&digest).is_ok())?;
        Ok(Self {
            bound,
            step: r.step.clone(),
            operation: r.operation.clone(),
            key: r.operation_key.clone(),
            digest,
        })
    }

    pub fn confirm(self, receipt: &impl Serialize, output: Value) -> Observation {
        Observation::Confirmed {
            output,
            evidence: json!({"trace":self,"receipt":receipt}),
            completed_at: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct Evidence<T> {
    pub trace: Trace,
    pub receipt: T,
}

pub(super) struct Proof<'a, T> {
    pub trace: Trace,
    pub receipt: T,
    pub output: &'a Value,
    pub acceptance: &'a Value,
}

/// Require a unique, confirmed predecessor, including the original provider
/// operation identity. Rebuild the command and compare its digest at use.
pub(super) fn proof<'a, T: DeserializeOwned>(
    r: &'a Invocation,
    bound: &Bound,
    op: &str,
) -> Result<Proof<'a, T>> {
    let steps = r.protected["steps"].as_object().ok_or(Error::Invalid)?;
    let mut matching = steps.iter().filter(|(_, value)| value["operation"] == op);
    let (step, entry) = matching.next().ok_or(Error::Invalid)?;
    let Evidence { trace, receipt } = serde_json::from_value(entry["evidence"].clone())?;
    require(
        matching.next().is_none()
            && step != &r.step
            && !step.is_empty()
            && trace.step == *step
            && trace.operation == op
            && &trace.bound == bound
            && Digest::new(&trace.key).is_ok()
            && trace.key != r.operation_key
            && entry["output"].is_object()
            && (op == REVIEW || entry["acceptance"].is_null()),
    )?;
    Ok(Proof {
        trace,
        receipt,
        output: &entry["output"],
        acceptance: &entry["acceptance"],
    })
}

impl DocumentOwner {
    pub(super) fn effect<'a>(
        &'a self,
        run: &'a str,
        key: &'a str,
        operation: &'a str,
    ) -> Result<Effect<'a>> {
        Ok(Effect {
            institution: &self.institution,
            run,
            element: key,
            operation,
            destination: destination(operation)?,
        })
    }
}
