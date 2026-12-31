// SPDX-License-Identifier: Apache-2.0
//! Bind each checked operation to exactly one installation. In particular,
//! neither a recovered request nor an example can choose a credential source.

use crate::{
    documents::{DocumentInstallation, DocumentOwner, PublicationInstallation, PublicationOwner},
    permit::PermitOwner,
    PermitInstallation,
};
use async_trait::async_trait;
use registry_flow::{
    Acceptance, Binding, Error, Invocation, Kind, Mode, Observation, Owner, Package, Result,
};
use registry_flow_delivery::{
    notification::{Connection, Operation, Prepared, Protection},
    Failure, Mode as Exchange,
};
use registry_platform_httputil::client::TokenProvider;
use serde_json::{json, Value};
use std::{collections::BTreeMap, sync::Arc};

pub struct NotificationInstallation {
    pub endpoint: url::Url,
    pub destination: String,
    pub version: u32,
    pub business_uniqueness: bool,
    pub token: Arc<dyn TokenProvider>,
}

struct Recipient {
    connection: Connection,
    token: Arc<dyn TokenProvider>,
    version: u32,
}

impl Recipient {
    fn command(&self, request: &Invocation) -> Result<Prepared> {
        if request.deadline_seconds.is_some() {
            return Err(Error::Denied);
        }
        self.connection
            .prepare_call(
                &request.destination,
                &request.step,
                &request.operation,
                self.version,
                &request.operation_key,
                &request.call,
            )
            .map_err(|_invalid_notification_call| Error::Invalid)
    }

    fn reservation(command: &Prepared) -> Value {
        json!({"digest":command.digest()})
    }

    fn permitted(&self, request: &Invocation) -> bool {
        self.command(request).is_ok_and(|command| {
            request
                .protected
                .get("prepared")
                .is_none_or(|saved| *saved == Self::reservation(&command))
        })
    }

    async fn observe(&self, request: &Invocation, mode: Mode) -> Observation {
        let Ok(command) = self.command(request) else {
            return Observation::Denied;
        };
        if request.protected.get("prepared") != Some(&Self::reservation(&command)) {
            return Observation::Denied;
        }
        let exchange = match mode {
            Mode::Close | Mode::ResumeUpload => return Observation::Invalid,
            Mode::Lookup => Exchange::Lookup,
            Mode::Dispatch => Exchange::First,
        };
        let token = match self.token.bearer_token().await.map_err(crate::no_token) {
            Ok(token) => token,
            Err(Error::Unavailable) if mode == Mode::Dispatch => return Observation::NotDispatched,
            Err(Error::Unavailable) => return Observation::Unknown,
            Err(_refused) => return Observation::Denied,
        };
        match self.connection.observe(&command, &token, exchange).await {
            Ok(None) if mode == Mode::Lookup => Observation::NoReceipt,
            Ok(None) => Observation::Invalid,
            Ok(Some(receipt)) => Observation::Confirmed {
                output: receipt.output(),
                evidence: json!({"receipt":receipt,"key":command.key(),"digest":command.digest()}),
                completed_at: None,
            },
            Err(
                Failure::Unknown
                | Failure::Unavailable
                | Failure::NoReceipt
                | Failure::Refused
                | Failure::NotSent
                | Failure::Busy(..),
            ) => Observation::Unknown,
            Err(Failure::Denied | Failure::NotAllowed | Failure::InactiveGrant) => {
                Observation::Denied
            }
            Err(
                Failure::Binding
                | Failure::InvalidEvidence
                | Failure::UnsafeRepeat
                | Failure::Expired
                | Failure::SignInIssuerMissing
                | Failure::SignInIssuerChanged,
            ) => Observation::Invalid,
        }
    }
}

pub struct ProductOwner {
    revision: String,
    bindings: BTreeMap<String, Binding>,
    recipients: BTreeMap<String, Recipient>,
    components: BTreeMap<(String, String), (String, Arc<dyn Owner>)>,
    permit: Option<PermitOwner>,
    documents: Option<DocumentOwner>,
    publication: Option<PublicationOwner>,
}

impl ProductOwner {
    /// The reviewed revision is supplied separately from the package.
    pub fn new(package: &Package, approved_revision: &str) -> Result<Self> {
        let revision = package.binding_revision()?;
        if revision != approved_revision {
            return Err(Error::Incompatible);
        }
        Ok(Self {
            revision,
            bindings: package.bindings.clone(),
            recipients: BTreeMap::new(),
            components: BTreeMap::new(),
            permit: None,
            documents: None,
            publication: None,
        })
    }

    /// Keep record reads and conditional writes on the same installed
    /// register. The office is a separate authority with its own audience.
    pub fn install_permit(
        &mut self,
        install: PermitInstallation,
        peer: registry_platform_httputil::PeerPolicy,
    ) -> Result<()> {
        let binding = |operation: &str| self.bindings.get(operation).ok_or(Error::Incompatible);
        let read = binding("register.read")?;
        let review = binding("offices.review")?;
        let write = binding("register.action")?;
        if self.permit.is_some()
            || self.documents.is_some()
            || read.kind != Kind::Read
            || review.kind != Kind::Review
            || review.business_uniqueness
            || write.kind != Kind::Exclusive
            || read.destination != format!("breg.{}", install.source)
            || write.destination != read.destination
            || write.audience != read.audience
            || !review.destination.starts_with("casework.")
            || read.role != review.role
            || read.role != write.role
            || !write.business_uniqueness
        {
            return Err(Error::Incompatible);
        }
        self.permit = Some(PermitOwner::install_with_peer_policy(install, peer)?);
        Ok(())
    }

    pub(crate) fn install_answers(&mut self, pins: Vec<crate::permit::AnswerPin>) -> Result<()> {
        let ask = self
            .bindings
            .get("offices.ask")
            .ok_or(Error::Incompatible)?;
        let decision = self
            .bindings
            .get("offices.review")
            .ok_or(Error::Incompatible)?;
        if ask.kind != Kind::Answer
            || ask.business_uniqueness
            || ask.destination != decision.destination
            || ask.audience != decision.audience
            || ask.role != decision.role
        {
            return Err(Error::Incompatible);
        }
        self.permit
            .as_mut()
            .ok_or(Error::Incompatible)?
            .install_answers(pins)
    }

    fn permit_for(&self, operation: &str) -> Option<&PermitOwner> {
        match operation {
            "offices.ask" => self
                .permit
                .as_ref()
                .filter(|owner| owner.accepts_questions()),
            "register.read" | "offices.review" | "register.action" => self.permit.as_ref(),
            _ => None,
        }
    }

    /// Install only the reviewed destinations and service identity. The
    /// supervisor and the counter do not receive these product grants.
    pub fn install_documents(&mut self, config: DocumentInstallation) -> Result<()> {
        if self.permit.is_some() || self.documents.is_some() || self.publication.is_some() {
            return Err(Error::Incompatible);
        }
        self.delivery_bindings("certificate-worker")?;
        self.documents = Some(DocumentOwner::install(config)?);
        Ok(())
    }

    pub fn install_publication(&mut self, config: PublicationInstallation) -> Result<()> {
        if self.documents.is_some()
            || self.publication.is_some()
            || !self
                .permit
                .as_ref()
                .is_some_and(|p| p.accepts_questions() && p.with_attendance())
        {
            return Err(Error::Incompatible);
        }
        self.delivery_bindings("permit-worker")?;
        self.publication = Some(PublicationOwner::install(config)?);
        Ok(())
    }

    fn delivery_bindings(&self, role: &str) -> Result<()> {
        for (name, destination, kind) in [
            ("offices.review", "casework.municipal", Kind::Review),
            ("renderer.render", "render.certificates", Kind::Other),
            (
                "store.reserve_and_upload",
                "documents.municipal",
                Kind::Other,
            ),
            ("store.grant", "documents.municipal", Kind::Other),
            ("notices.send", "messaging.counter", Kind::Notification),
        ] {
            let binding = self.bindings.get(name).ok_or(Error::Incompatible)?;
            if binding.destination != destination
                || binding.kind != kind
                || binding.role != role
                || binding.business_uniqueness
                || self.recipients.contains_key(name)
            {
                return Err(Error::Incompatible);
            }
        }
        Ok(())
    }

    fn publication_for(&self, operation: &str) -> Option<(&PublicationOwner, &PermitOwner)> {
        match operation {
            "renderer.render" | "store.reserve_and_upload" | "store.grant" | "notices.send" => {
                self.publication.as_ref().zip(self.permit.as_ref())
            }
            _ => None,
        }
    }

    fn documents_for(&self, operation: &str) -> Option<&DocumentOwner> {
        match operation {
            "offices.review"
            | "renderer.render"
            | "store.reserve_and_upload"
            | "store.grant"
            | "notices.send" => self.documents.as_ref(),
            _ => None,
        }
    }

    pub fn install_notification(
        &mut self,
        operation: &str,
        install: NotificationInstallation,
    ) -> Result<()> {
        let binding = self.bindings.get(operation).ok_or(Error::Incompatible)?;
        if binding.kind != Kind::Notification
            || binding.destination != install.destination
            || binding.business_uniqueness != install.business_uniqueness
            || self.recipients.contains_key(operation)
            || self.documents_for(operation).is_some()
            || self.publication_for(operation).is_some()
        {
            return Err(Error::Incompatible);
        }
        let (_, name) = operation.split_once('.').ok_or(Error::Invalid)?;
        let protection = if binding.business_uniqueness {
            Protection::UniqueEvent
        } else {
            Protection::LookupOnly
        };
        let selected = Operation::new(name, install.version, protection)
            .map_err(|_invalid_notification_operation| Error::Invalid)?;
        let connection = Connection::install(install.endpoint, &install.destination, [selected])
            .map_err(crate::incompatible_delivery)?;
        self.recipients.insert(
            operation.to_owned(),
            Recipient {
                connection,
                token: install.token,
                version: install.version,
            },
        );
        Ok(())
    }

    pub(crate) fn install_component(
        &mut self,
        process: &str,
        step: &registry_flow_core::Step,
        owner: Arc<dyn Owner>,
    ) -> Result<()> {
        if !self.bindings.contains_key(&step.reference)
            || self
                .components
                .insert(
                    (process.to_owned(), step.id.clone()),
                    (step.reference.clone(), owner),
                )
                .is_some()
        {
            return Err(Error::Incompatible);
        }
        Ok(())
    }

    pub(crate) async fn preflight_components(
        &self,
    ) -> std::result::Result<(), (&str, &str, Error)> {
        for ((process, step), (_, owner)) in &self.components {
            owner
                .preflight()
                .await
                .map_err(|error| (process.as_str(), step.as_str(), error))?;
        }
        Ok(())
    }

    /// The first step whose own files cannot be used. No owner is asked.
    pub(crate) fn check_own_files(&self) -> std::result::Result<(), (&str, &str, Error)> {
        for ((process, step), (_, owner)) in &self.components {
            owner
                .own_files()
                .map_err(|error| (process.as_str(), step.as_str(), error))?;
        }
        Ok(())
    }

    /// Each step that has a check, as process, step and operation.
    pub(crate) fn steps(&self) -> impl Iterator<Item = (&str, &str, &str)> {
        self.components
            .iter()
            .map(|((process, step), (operation, _))| {
                (process.as_str(), step.as_str(), operation.as_str())
            })
    }

    pub(crate) fn step(&self, process: &str, step: &str) -> Option<&dyn Owner> {
        self.components
            .get(&(process.to_owned(), step.to_owned()))
            .map(|(_, owner)| owner.as_ref())
    }

    pub(crate) async fn component_finding(
        &self,
        process: &str,
        step: &str,
    ) -> Option<registry_platform_yaml::Diagnostic> {
        self.step(process, step)?.preflight_finding().await
    }

    fn component(&self, request: &Invocation) -> Option<&dyn Owner> {
        let id = request.protected["process"].as_str()?;
        let (operation, owner) = self
            .components
            .get(&(id.to_owned(), request.step.clone()))?;
        (operation == &request.operation).then_some(owner.as_ref())
    }

    /// Require every reviewed operation to have its approved product owner.
    pub fn validate(&self) -> Result<()> {
        if self.bindings.keys().all(|op| {
            self.components
                .values()
                .any(|(operation, _)| operation == op)
                || self.recipients.contains_key(op)
                || self.permit_for(op).is_some()
                || self.documents_for(op).is_some()
                || self.publication_for(op).is_some()
        }) {
            Ok(())
        } else {
            Err(Error::Incompatible)
        }
    }

    fn authorized(&self, request: &Invocation) -> bool {
        self.revision == request.binding_revision
            && self
                .bindings
                .get(&request.operation)
                .is_some_and(|binding| {
                    binding.destination == request.destination
                        && binding.role == request.service_role
                        && binding.audience == request.audience
                })
    }
}

#[async_trait]
impl Owner for ProductOwner {
    fn completion_field(&self, request: &Invocation) -> Option<&str> {
        self.component(request)
            .map_or(Some("completedAt"), |owner| owner.completion_field(request))
    }

    async fn preflight(&self) -> Result<()> {
        self.preflight_components()
            .await
            .map_err(|(_, _, error)| error)
    }

    async fn access(&self, request: &Invocation) -> Result<()> {
        if !self.authorized(request) {
            return Err(Error::Denied);
        }
        if let Some(owner) = self.component(request) {
            return owner.access(request).await;
        }
        if let Some(permit) = self.permit_for(&request.operation) {
            return permit.access(request).await;
        }
        if let Some(documents) = self.documents_for(&request.operation) {
            return documents.access(request).await;
        }
        if let Some((owner, permit)) = self.publication_for(&request.operation) {
            return owner.access(request, permit.publication(request)?).await;
        }
        self.recipients
            .get(&request.operation)
            .filter(|recipient| recipient.permitted(request))
            .map(|_| ())
            .ok_or(Error::Denied)
    }

    fn migrations(&self) -> &'static [registry_flow::Migration] {
        // Only delivery owns additional tables. Every delivery operation
        // uses the same compiled journal and migration digest.
        if let Some(m) = self
            .components
            .values()
            .map(|(_, o)| o.migrations())
            .find(|m| !m.is_empty())
        {
            return m;
        }
        if let Some(owner) = &self.publication {
            return owner.migrations();
        }
        self.documents
            .as_ref()
            .map_or(&[], |owner| owner.migrations())
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        if !self.authorized(request) || request.protected.get("prepared").is_some() {
            return Err(Error::Denied);
        }
        if let Some(owner) = self.component(request) {
            return owner.prepare(request).await;
        }
        if let Some(permit) = self.permit_for(&request.operation) {
            return permit.prepare(request).await;
        }
        if let Some(documents) = self.documents_for(&request.operation) {
            return documents.prepare(request).await;
        }
        if let Some((owner, permit)) = self.publication_for(&request.operation) {
            return owner.prepare(request, permit.publication(request)?).await;
        }
        let recipient = self
            .recipients
            .get(&request.operation)
            .ok_or(Error::Denied)?;
        Ok(Some(Recipient::reservation(&recipient.command(request)?)))
    }

    async fn permits(&self, request: &Invocation) -> bool {
        self.access(request).await.is_ok()
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if !self.authorized(request) {
            return Observation::Denied;
        }
        if let Some(owner) = self.component(request) {
            return owner.observe(request, mode, accepted).await;
        }
        if let Some(permit) = self.permit_for(&request.operation) {
            return permit.observe(request, mode, accepted).await;
        }
        if let Some(documents) = self.documents_for(&request.operation) {
            return documents.observe(request, mode, accepted).await;
        }
        if let Some((owner, permit)) = self.publication_for(&request.operation) {
            let Ok(proof) = permit.publication(request) else {
                return Observation::Invalid;
            };
            return owner.observe(request, mode, accepted, proof).await;
        }
        if accepted.is_some() {
            return Observation::Denied;
        }
        match self.recipients.get(&request.operation) {
            Some(recipient) => recipient.observe(request, mode).await,
            None => Observation::Denied,
        }
    }
}
