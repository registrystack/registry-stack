// SPDX-License-Identifier: Apache-2.0

//! The certificate intake is a protected binding between a caller, an
//! application, a document reader and a contact reference. Only the installed
//! resolver can turn it into an address. Neither the process nor the owner
//! journal receives the address.
use async_trait::async_trait;
use chrono::TimeDelta;
use registry_casework_client::{CaseworkClient, CaseworkClientConfig};
use registry_flow::{Acceptance, Database, Error, Invocation, Mode, Observation, Owner, Result};
use registry_flow_delivery::{
    delivery::{Application, Decision, Origin, ResultKind, Reviewed, Target},
    documents::{DocumentTemplate, Store},
    handoff::Handoff,
    notices::{Evidence, Sender, Template, Transport},
    Effect, Failure, Mode as Exchange,
};
use registry_messaging_client::Recipient;
use registry_platform_httputil::client::{BearerToken, TokenProvider};
use registry_review_protocol::{ReviewAcceptance, ReviewResult};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::sync::Arc;

mod binding;
mod dispatch;
mod publication;
mod review;
pub use publication::{
    CommittedPermit, Publication, PublicationInstallation, PublicationOwner, Reader,
};

use binding::{digest, require, Admission, Bound, Trace, GRANT, NOTICE, RENDER, REVIEW, STORE};
use dispatch::Command;
use review::Office;

#[cfg(test)]
mod tests;

/// Implemented by the host's authorised contact directory. A missing,
/// ambiguous or no-longer-authorised tuple must fail closed.
#[async_trait]
pub trait DocumentContacts: Send + Sync {
    async fn resolve(
        &self,
        issuer: &str,
        subject: &str,
        application: &str,
        recipient: &str,
        contact: &str,
    ) -> Result<Recipient>;
}

pub struct DocumentInstallation {
    pub database: Arc<Database>,
    pub institution: String,
    pub office_url: url::Url,
    pub office_peer: registry_platform_httputil::PeerPolicy,
    pub office_token: Arc<dyn TokenProvider>,
    pub office_policy: registry_review_protocol::PolicyBinding,
    pub producer_id: String,
    pub producer_profile: String,
    pub source: String,
    pub render: registry_render_client::RenderClient,
    pub documents: registry_documents_client::DocumentsClient,
    pub messaging: registry_messaging_client::MessagingClientConfig,
    pub render_token: Arc<dyn TokenProvider>,
    pub store_token: Arc<dyn TokenProvider>,
    pub grant_token: Arc<dyn TokenProvider>,
    pub message_token: Arc<dyn TokenProvider>,
    pub render_package_digest: String,
    pub policy: registry_documents_client::PolicyBinding,
    pub custodian: String,
    pub contacts: Arc<dyn DocumentContacts>,
    pub review_step: String,
    pub budget_seconds: i64,
}

struct Delivery {
    database: Arc<Database>,
    institution: String,
    contacts: Arc<dyn DocumentContacts>,
    budget: TimeDelta,
    render: registry_render_client::RenderClient,
    render_token: Arc<dyn TokenProvider>,
    store: Store,
    store_token: Arc<dyn TokenProvider>,
    grant_token: Arc<dyn TokenProvider>,
    sender: Sender,
    ready: Template,
    refused: Template,
    message_token: Arc<dyn TokenProvider>,
}

fn migrations() -> &'static [registry_flow::Migration] {
    &[
        registry_flow::Migration {
            id: "handoff-v1",
            sql: registry_flow_delivery::handoff::MIGRATION,
        },
        registry_flow::Migration {
            id: "handoff-retention-v1",
            sql: registry_flow_delivery::handoff::RETENTION,
        },
    ]
}

impl Delivery {
    fn install(c: PublicationInstallation) -> Result<Self> {
        if c.policy.id.as_str() != "issued_certificates"
            || !(1..=3600).contains(&c.budget_seconds)
            || [&c.institution, &c.custodian]
                .into_iter()
                .any(|s| s.is_empty() || s.trim() != s || s.chars().any(char::is_control))
        {
            return Err(Error::Incompatible);
        }
        let template = |id, version, kind| {
            Template::new(
                "counter",
                id,
                version,
                "en",
                kind,
                Transport::SmsReports,
                Evidence::Delivered,
            )
            .map_err(|_| Error::Incompatible)
        };
        Ok(Self {
            database: c.database,
            institution: c.institution,
            contacts: c.contacts,
            budget: TimeDelta::seconds(c.budget_seconds),
            render: c.render,
            render_token: c.render_token,
            store: Store::new(
                c.documents,
                "documents.municipal",
                &c.custodian,
                c.policy,
                48,
            )
            .map_err(|_| Error::Incompatible)?,
            store_token: c.store_token,
            grant_token: c.grant_token,
            sender: Sender::new("messaging.counter", c.messaging)
                .map_err(|_| Error::Incompatible)?,
            ready: template("ready", "2", ResultKind::Ready)?,
            refused: template("refused", "1", ResultKind::Refusal)?,
            message_token: c.message_token,
        })
    }
}

pub struct DocumentOwner {
    delivery: Delivery,
    office: Office,
    casework: CaseworkClient,
    office_token: Arc<dyn TokenProvider>,
    certificate: DocumentTemplate,
}
impl DocumentOwner {
    pub fn install(c: DocumentInstallation) -> Result<Self> {
        if c.office_policy.id != "certificate"
            || c.office_policy.version != "1"
            || c.office_policy.check().is_err()
            || [
                &c.producer_id,
                &c.producer_profile,
                &c.source,
                &c.review_step,
            ]
            .into_iter()
            .any(|s| s.is_empty() || s.trim() != s || s.chars().any(char::is_control))
        {
            return Err(Error::Incompatible);
        }
        Ok(Self {
            office: Office {
                policy: c.office_policy,
                producer_id: c.producer_id,
                profile: c.producer_profile,
                source: c.source,
                step: c.review_step,
            },
            casework: CaseworkClient::new(
                CaseworkClientConfig::new(c.office_url, c.office_peer)
                    .with_maximum_mutation_retries(0),
            )
            .map_err(|_| Error::Incompatible)?,
            office_token: c.office_token,
            certificate: DocumentTemplate::new(
                "certificate",
                2,
                &c.render_package_digest,
                "en",
                ["name"],
            )
            .map_err(|_| Error::Incompatible)?,
            delivery: Delivery::install(PublicationInstallation {
                database: c.database,
                institution: c.institution,
                render: c.render,
                documents: c.documents,
                messaging: c.messaging,
                render_token: c.render_token,
                store_token: c.store_token,
                grant_token: c.grant_token,
                message_token: c.message_token,
                render_package_digest: c.render_package_digest,
                policy: c.policy,
                custodian: c.custodian,
                contacts: c.contacts,
                budget_seconds: c.budget_seconds,
                readers: Default::default(),
            })?,
        })
    }
    async fn plan<'a>(&'a self, r: &Invocation) -> Result<(Trace, Command<'a>)> {
        let admission = Admission::read(r)?;
        let start = &admission.start;
        let contact = self
            .delivery
            .contacts
            .resolve(
                &admission.caller.issuer,
                &admission.caller.subject,
                &start.application,
                &start.recipient,
                &start.contact,
            )
            .await?;
        let bound = admission.bind(&self.delivery.institution, r, &contact)?;
        let command = self.command(r, &admission, &bound, contact)?;
        let request = match &command {
            Command::Review(body) => self.office.digest(body)?.as_str().to_owned(),
            _ => command.digest(&self.delivery, r)?,
        };
        let trace = Trace::new(r, bound, request)?;
        if let Some(saved) = r.protected.get("prepared") {
            require(*saved == serde_json::to_value(&trace)?)?;
        }
        Ok((trace, command))
    }

    async fn attempt(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Result<Observation> {
        require(r.protected.get("prepared").is_some())?;
        let (trace, command) = self.plan(r).await?;
        if let Command::Review(submission) = command {
            return self.review(r, mode, accepted, trace, *submission).await;
        }
        let exchange = match mode {
            Mode::Dispatch if accepted.is_none() => Exchange::First,
            Mode::Lookup => Exchange::Lookup,
            _ => return Err(Error::Invalid),
        };
        require(accepted.is_none() || r.operation == NOTICE)?;
        self.delivery
            .dispatch(r, exchange, accepted, trace, command)
            .await
    }
}

async fn token(source: &Arc<dyn TokenProvider>) -> Result<BearerToken> {
    source.bearer_token().await.map_err(|_| Error::Denied)
}

fn failure(error: Failure) -> Error {
    match error {
        Failure::Denied | Failure::InactiveGrant => Error::Denied,
        Failure::Unavailable | Failure::Unknown | Failure::UnsafeRepeat => Error::Unavailable,
        Failure::Expired | Failure::InvalidEvidence | Failure::Binding => Error::Invalid,
    }
}

#[async_trait]
impl Owner for DocumentOwner {
    fn migrations(&self) -> &'static [registry_flow::Migration] {
        migrations()
    }

    async fn permits(&self, r: &Invocation) -> bool {
        self.plan(r).await.is_ok()
    }

    async fn prepare(&self, r: &Invocation) -> Result<Option<Value>> {
        require(r.protected.get("prepared").is_none())?;
        let (trace, _) = self.plan(r).await?;
        Ok(Some(serde_json::to_value(trace)?))
    }

    async fn observe(
        &self,
        r: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        match self.attempt(r, mode, accepted).await {
            Ok(observed) => observed,
            Err(Error::Denied | Error::Unauthenticated) => Observation::Denied,
            Err(Error::Unavailable) => Observation::Unknown,
            Err(_) => Observation::Invalid,
        }
    }
}
