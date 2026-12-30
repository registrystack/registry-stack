// SPDX-License-Identifier: Apache-2.0

//! Publication consumes a verified decision and, on approval, the corresponding
//! creation revision. The host owns the read and approval protocols. This module
//! never issues a permit, schedules work or selects a successor operation.
use super::*;
use chrono::{DateTime, Utc};
use dispatch::{check_call, check_message, Message, RecipientRoute};
use registry_flow::VerifiedEvent;
use registry_platform_yaml::{Digest, ExternalId};
use registry_review_protocol::HumanIdentity;
use std::collections::BTreeMap;

#[derive(Clone, Serialize)]
pub struct Reader {
    pub recipient: String,
    /// Not part of what a run pins: an operator can add it while the run
    /// waits for it.
    #[serde(skip)]
    pub recipient_sign_in_issuer: Option<String>,
    pub contact: String,
}

pub struct PublicationInstallation {
    pub database: Arc<Database>,
    pub institution: String,
    pub document_generation: registry_document_generation_client::DocumentGenerationClient,
    pub documents: registry_documents_client::DocumentsClient,
    pub notifications: registry_notifications_client::NotificationsClientConfig,
    pub document_generation_token: Arc<dyn TokenProvider>,
    pub store_token: Arc<dyn TokenProvider>,
    pub grant_token: Arc<dyn TokenProvider>,
    pub message_token: Arc<dyn TokenProvider>,
    pub render_package_digest: String,
    pub policy: registry_documents_client::PolicyBinding,
    pub custodian: String,
    pub contacts: Arc<dyn DocumentContacts>,
    pub readers: BTreeMap<String, Reader>,
    pub budget_seconds: i64,
}

/// Supplied only by the verified register binding, from the exact revision
/// identified by its conditional Action receipt. No local clock is used.
#[derive(Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommittedPermit {
    pub permit: String,
    pub issued_at: DateTime<Utc>,
    pub capacity: i64,
    pub conditions: String,
}

/// The host revalidates the original protected application, review submission
/// and Action evidence on each attempt. This is never an authored input.
#[derive(Clone, Serialize)]
pub struct Publication {
    pub application: String,
    pub initiator: HumanIdentity,
    pub acceptance: ReviewAcceptance,
    pub review: ReviewResult,
    pub committed: Option<CommittedPermit>,
}

pub struct PublicationOwner {
    delivery: Delivery,
    readers: BTreeMap<String, Reader>,
    templates: [DocumentTemplate; 2],
}

fn prior<'a>(r: &'a Invocation, operation: &str) -> Result<&'a Value> {
    let mut items = r.protected["steps"]
        .as_object()
        .ok_or(Error::Invalid)?
        .iter()
        .filter(|(_, v)| v["operation"] == operation);
    let (step, entry) = items.next().ok_or(Error::Invalid)?;
    require(
        items.next().is_none()
            && step != &r.step
            && !step.is_empty()
            && entry["output"].is_object()
            && entry["evidence"].is_object(),
    )?;
    Ok(entry)
}

impl Publication {
    /// Compare typed receipts with the original protected projections. Neither
    /// a digest supplied by an author nor the display values alone suffice.
    fn validate(&self, r: &Invocation) -> Result<(VerifiedEvent, Decision)> {
        require(
            !r.run.is_nil()
                && r.service_role == "permit-worker"
                && r.deadline_seconds.is_none()
                && matches!(r.operation.as_str(), RENDER | STORE | GRANT | NOTICE)
                && r.destination == binding::destination(&r.operation)?
                && Digest::new(&r.operation_key).is_ok()
                && Digest::new(&self.application).is_ok()
                && [&r.step, &r.binding_revision, &r.audience]
                    .iter()
                    .all(|s| ExternalId::new(s.as_str()).is_ok())
                && r.protected.get("caller").is_none()
                && r.protected.get("start").is_none(),
        )?;
        let event: VerifiedEvent = serde_json::from_value(r.protected["producer"].clone())?;
        let subject = &self.review.subject;
        self.initiator.check().map_err(crate::invalid_review)?;
        self.acceptance.check().map_err(crate::invalid_review)?;
        require(
            event.revision > 0
                && event.revision.to_string() == subject.version
                && event.action_id.is_none()
                && Digest::new(&event.digest).is_ok()
                && !event.reference.is_empty()
                && !event.event_id.is_empty()
                && self.review.policy.id == "street_event"
                && self.review.policy.version == "2"
                && self
                    .acceptance
                    .due_at
                    .is_none_or(|d| self.review.completed_at < d),
        )?;
        let read = prior(r, "register.read")?;
        require(
            read["output"]["status"] == "current"
                && read["output"]["application"] == self.application
                && read["evidence"]["subject"] == serde_json::to_value(subject)?
                && read["evidence"]["initiator"] == serde_json::to_value(&self.initiator)?,
        )?;
        let approved = prior(r, REVIEW)?;
        let (decision, output) = review::decision(&self.acceptance, &self.review)?;
        require(
            approved["output"] == output
                && approved["evidence"]["result"] == serde_json::to_value(&self.review)?
                && approved["evidence"]["round"] == approved["acceptance"]["binding"]
                && approved["evidence"]["round"]["receipt"]
                    == serde_json::to_value(&self.acceptance)?,
        )?;
        match (&self.committed, &decision) {
            (Some(p), Decision::Approved) => {
                let registered = prior(r, "register.action")?;
                let attendance = read["output"]["attendance"]
                    .as_i64()
                    .ok_or(Error::Invalid)?;
                require(
                    (1..=10000).contains(&attendance)
                        && (attendance..=10000).contains(&p.capacity)
                        && p.conditions.chars().count() <= 200
                        && uuid::Uuid::parse_str(&p.permit)
                            .is_ok_and(|id| !id.is_nil() && id.to_string() == p.permit)
                        && registered["output"]
                            == json!({"status":"committed","permit":p.permit,
                        "issuedAt":p.issued_at,"capacity":p.capacity,"conditions":p.conditions}),
                )?;
            }
            (None, Decision::Refused(_)) => {
                require(
                    !r.protected["steps"]
                        .as_object()
                        .ok_or(Error::Invalid)?
                        .values()
                        .any(|step| step["operation"] == "register.action"),
                )?;
            }
            _ => return Err(Error::Invalid),
        }
        Ok((event, decision))
    }

    fn origin(&self) -> Result<Origin> {
        let review = &self.review;
        Origin::new(
            &review.subject.id,
            "casework.municipal",
            &review.policy.id,
            &review.request_id.to_string(),
            review.submission_digest.as_str(),
        )
        .map_err(failure)
    }
}

impl PublicationOwner {
    pub fn install(mut c: PublicationInstallation) -> Result<Self> {
        let readers = std::mem::take(&mut c.readers);
        if readers.is_empty()
            || readers.iter().any(|(alias, reader)| {
                !matches!(alias.as_str(), "counter" | "relief")
                    || [&reader.recipient, &reader.contact]
                        .into_iter()
                        .chain(&reader.recipient_sign_in_issuer)
                        .any(|s| ExternalId::new(s.as_str()).is_err())
            })
        {
            return Err(Error::Incompatible);
        }
        let template = |name, version| {
            DocumentTemplate::new(
                name,
                version,
                &c.render_package_digest,
                "en",
                ["permit", "capacity", "conditions"],
            )
            .map_err(crate::incompatible_delivery)
        };
        let templates = [template("permit", 1)?, template("permit-summary", 2)?];
        Ok(Self {
            delivery: Delivery::install(c)?,
            readers,
            templates,
        })
    }

    pub fn migrations(&self) -> &'static [registry_flow::Migration] {
        migrations()
    }

    async fn target(&self, p: &Publication, selector: Option<&str>) -> Result<Target> {
        let subject = &p.review.subject;
        let application = format!("{}:{}", subject.id, subject.version);
        let mut choices = BTreeMap::new();
        for (alias, reader) in &self.readers {
            let contact = match self
                .delivery
                .contacts
                .resolve(
                    &p.initiator.issuer,
                    &p.initiator.subject,
                    &application,
                    &reader.recipient,
                    &reader.contact,
                )
                .await
            {
                Ok(Recipient::Phone(phone)) => Recipient::Phone(phone),
                Ok(_) => return Err(Error::Denied),
                Err(Error::Denied) if selector != Some(alias.as_str()) => continue,
                Err(error) => return Err(error),
            };
            let mut target = Target::new(&reader.recipient, contact).map_err(failure)?;
            if let Some(issuer) = &reader.recipient_sign_in_issuer {
                target = target.signing_in_at(issuer).map_err(failure)?;
            }
            choices.insert(alias.clone(), target);
        }
        Target::directory(choices, selector).map_err(failure)
    }

    async fn plan<'a>(&'a self, r: &Invocation, p: &Publication) -> Result<(Trace, Command<'a>)> {
        let (event, decision) = p.validate(r)?;
        let selector = match r.operation.as_str() {
            GRANT | NOTICE => Some(r.call["selector"].as_str().ok_or(Error::Invalid)?),
            _ => None,
        };
        let route = RecipientRoute::Counter {
            application: &p.application,
            selector,
        };
        let target = self.target(p, selector).await?;
        let bound = digest(&(
            "publication-v1",
            &self.delivery.institution,
            r.run,
            &r.binding_revision,
            &r.service_role,
            &event,
            p,
            &self.readers,
            &target,
        ))?;
        let trace_bound = route.bound(&bound)?;
        let run = r.run.to_string();
        let effect = self.delivery.effect(&run, &r.operation_key, &r.operation)?;
        let (time, facts) = match &p.committed {
            Some(c) => (
                c.issued_at,
                vec![
                    ("permit", json!(c.permit)),
                    ("capacity", json!(c.capacity)),
                    ("conditions", json!(c.conditions)),
                ],
            ),
            None => (p.review.completed_at, vec![]),
        };
        let app = Application::new(effect, p.origin()?, target, facts).map_err(failure)?;
        let original = app.binding().map_err(failure)?;
        let command = match app
            .resolve(&original, &p.origin()?, time, decision)
            .map_err(failure)?
        {
            Reviewed::Refused(refusal) => {
                require(r.operation == NOTICE)?;
                check_message(
                    r,
                    "refused",
                    "1",
                    json!({"application":p.application,
                    "reason":p.review.public_reason}),
                    1,
                    selector,
                )?;
                Command::Message(Box::new(Message::Refused(refusal)))
            }
            Reviewed::Approved(approval) if r.operation == RENDER => {
                let (template, version, name) = match r.call["version"].as_str() {
                    Some("1") => (&self.templates[0], "1", "permit"),
                    Some("2") => (&self.templates[1], "2", "permit-summary"),
                    _ => return Err(Error::Invalid),
                };
                check_call(
                    r,
                    json!({"template":"permit","version":version,"documentType":name}),
                    serde_json::to_value(&p.committed)?,
                    1,
                )?;
                Command::Render(template.prepare(effect, &approval).map_err(failure)?)
            }
            Reviewed::Approved(approval) => {
                self.delivery
                    .custody(r, &bound, approval, route, &self.templates)?
            }
        };
        let trace = Trace::new(r, trace_bound, command.digest(&self.delivery, r).await?)?;
        if let Some(saved) = r.protected.get("prepared") {
            require(*saved == serde_json::to_value(&trace)?)?;
        }
        Ok((trace, command))
    }

    pub async fn permits(&self, r: &Invocation, p: Publication) -> bool {
        self.access(r, p).await.is_ok()
    }

    pub(crate) async fn access(&self, r: &Invocation, p: Publication) -> Result<()> {
        self.plan(r, &p).await.map(|_| ())
    }

    pub async fn prepare(&self, r: &Invocation, p: Publication) -> Result<Option<Value>> {
        require(r.protected.get("prepared").is_none())?;
        let (trace, _) = self.plan(r, &p).await?;
        Ok(Some(serde_json::to_value(trace)?))
    }

    pub async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
        p: Publication,
    ) -> Observation {
        let result = async {
            require(r.protected.get("prepared").is_some())?;
            let (trace, command) = self.plan(r, &p).await?;
            self.delivery
                .dispatch(r, mode, accepted, trace, command)
                .await
        }
        .await;
        result.unwrap_or_else(crate::failed_attempt)
    }
}
