// SPDX-License-Identifier: Apache-2.0

//! Independent render, reserve, upload, read and grant activities. Only a
//! verified ready version can become the input of a grant. Only a current
//! grant on that version can enable the ready template.
use std::collections::BTreeSet;

use base64::{engine::general_purpose::STANDARD, Engine};
use chrono::{DateTime, TimeDelta, Utc};
use registry_document_generation_client::{DocumentGenerationClient, DocumentTypeFit};
use registry_documents_client::{
    ActorKind, CustodianRef, DocumentGrantView, DocumentLabel, DocumentStatus, DocumentView,
    DocumentsClient, DocumentsClientError, GrantState, GranteeRef, IssueGrantRequest, PageRequest,
    PolicyBinding, ProblemCode, Receipt, ReservationView, ReserveDocumentRequest, Settlement,
    TransportKind, MAXIMUM_PAGE_SIZE,
};
use registry_platform_httputil::client::BearerToken;
use registry_platform_yaml::{Digest, ExternalId, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use zeroize::Zeroizing;

use crate::{
    delivery::{binding_digest, identifier, instant, local, valid_id, Approval},
    digest, Effect, Failure,
};

const PDF: &str = "application/pdf";
/// How long after its deadline an upload counts as lapsed. The clocks of Flow
/// and the owner can differ, and an upload that began in time can end late.
const LAPSE_MARGIN: TimeDelta = TimeDelta::minutes(5);

/// Frozen at the initial reservation, including if its response never arrives.
/// Document Store permanently spends the key and replays its original
/// receipt only during the owner's retention period.
#[derive(Clone, Copy, Serialize)]
pub struct RecoveryWindow {
    start: DateTime<Utc>,
    end: DateTime<Utc>,
}

impl RecoveryWindow {
    pub fn new(
        start: DateTime<Utc>,
        budget: TimeDelta,
        retention: TimeDelta,
    ) -> Result<Self, Failure> {
        if budget <= TimeDelta::zero() || budget > retention {
            return Err(Failure::Binding);
        }
        let end = start.checked_add_signed(budget).ok_or(Failure::Binding)?;
        Ok(Self { start, end })
    }

    pub fn check(&self, now: DateTime<Utc>) -> Result<(), Failure> {
        if now < self.start || now >= self.end {
            return Err(Failure::Expired);
        }
        Ok(())
    }
}

#[derive(Serialize)]
pub struct DocumentTemplate {
    name: LocalId,
    version: u32,
    package: Digest,
    locale: ExternalId,
    fields: BTreeSet<ExternalId>,
}

impl DocumentTemplate {
    pub fn new<'a>(
        name: &str,
        version: u32,
        package: &str,
        locale: &str,
        fields: impl IntoIterator<Item = &'a str>,
    ) -> Result<Self, Failure> {
        let mut projection = BTreeSet::new();
        for field in fields {
            if field.len() > 64
                || !field
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
                || !projection.insert(identifier(field)?)
            {
                return Err(Failure::Binding);
            }
        }
        if name.contains('_') || version == 0 || projection.len() > 128 {
            return Err(Failure::Binding);
        }
        Ok(Self {
            name: local(name)?,
            version,
            package: binding_digest(package)?,
            locale: identifier(locale)?,
            fields: projection,
        })
    }

    /// The digest of the package that the installation approved.
    pub fn package(&self) -> &str {
        self.package.as_str()
    }

    pub async fn preflight(
        &self,
        client: &DocumentGenerationClient,
        token: &BearerToken,
    ) -> Result<DocumentTypeFit, Failure> {
        client
            .check_document_type(
                token,
                self.name.as_str(),
                self.version,
                self.locale.as_str(),
                self.package.as_str(),
            )
            .await
            .map_err(|e| unrendered(e.status, e.code.is_some()))
    }

    pub fn prepare<'a>(
        &'a self,
        effect: Effect<'_>,
        approval: &Approval,
    ) -> Result<Render<'a>, Failure> {
        approval.application.check(effect)?;
        let mut data = Map::new();
        for field in &self.fields {
            let value = approval
                .application
                .facts
                .get(&local(field.as_str())?)
                .ok_or(Failure::Binding)?;
            data.insert(field.as_str().into(), value.clone());
        }
        self.project(
            effect,
            &approval.identity,
            approval.completed_at,
            &Value::Object(data),
        )
    }

    /// The authority for this exact input set comes from the checked,
    /// protected producer. It has no dependency on a human task or contact.
    pub fn project<'a>(
        &'a self,
        effect: Effect<'_>,
        subject: &str,
        issued_at: DateTime<Utc>,
        data: &Value,
    ) -> Result<Render<'a>, Failure> {
        binding_digest(subject)?;
        let object = data.as_object().ok_or(Failure::Binding)?;
        if object.len() != self.fields.len()
            || !self.fields.iter().all(|k| object.contains_key(k.as_str()))
        {
            return Err(Failure::Binding);
        }
        let request = json!({"locale":self.locale,"issuedAt":issued_at,"data":data});
        DocumentGenerationClient::validate_request(self.name.as_str(), &request)
            .map_err(|_invalid_render_request| Failure::Binding)?;
        let key = effect.key("render")?;
        let binding = digest(&(&key, self, &request, subject))?;
        Ok(Render {
            key,
            binding,
            template: self,
            request,
            subject: subject.to_owned(),
        })
    }
}

/// Only a problem with a code of Document Generation is its own word. Any other
/// answer can come from something in front of it, for example a proxy while the
/// service restarts. A PDF changes nothing outside, so the same request simply
/// goes again.
fn unrendered(status: Option<u16>, owner: bool) -> Failure {
    match status {
        Some(429) if owner => Failure::Busy(None, None),
        Some(401 | 403) if owner => Failure::Denied,
        _ => Failure::Unavailable,
    }
}

pub struct Render<'a> {
    key: String,
    binding: String,
    template: &'a DocumentTemplate,
    request: Value,
    subject: String,
}

impl Render<'_> {
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn digest(&self) -> &str {
        &self.binding
    }
    pub fn request(&self) -> &Value {
        &self.request
    }

    pub async fn render(
        &self,
        client: &DocumentGenerationClient,
        token: &BearerToken,
    ) -> Result<Content, Failure> {
        let document = client
            .render_pinned(
                token,
                self.template.name.as_str(),
                self.template.version,
                self.template.package.as_str(),
                &self.request,
            )
            .await
            .map_err(|e| render_failure(e.transport_kind, e.status, e.code.is_some()))?;
        if !document.warnings.is_empty() {
            return Err(Failure::InvalidEvidence);
        }
        let bytes = Zeroizing::new(
            STANDARD
                .decode(&document.pdf_base64)
                .map_err(|_may_quote_pdf_byte| Failure::InvalidEvidence)?,
        );
        let reference = ContentRef {
            subject: self.subject.clone(),
            render: self.binding.clone(),
            digest: Digest::new(document.pdf_digest)
                .map_err(|_invalid_owner_digest| Failure::InvalidEvidence)?,
            length: bytes.len() as u64,
            media_type: None,
        };
        Ok(Content { reference, bytes })
    }

    pub fn validate_reference(&self, reference: &ContentRef) -> Result<(), Failure> {
        if reference.subject != self.subject
            || reference.render != self.binding
            || reference.length == 0
            || reference.media_type.is_some()
        {
            return Err(Failure::Binding);
        }
        Ok(())
    }

    /// Rehydrate the protected bytes against the original invocation. Never
    /// derive a replacement digest from a later render.
    pub fn restore(&self, reference: ContentRef, bytes: Vec<u8>) -> Result<Content, Failure> {
        self.validate_reference(&reference)?;
        reference.restore(bytes)
    }
}

/// Persist only in protected Flow storage. The optional media type is
/// present for an authenticated file, absent for the original rendering protocol.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContentRef {
    subject: String,
    render: String,
    digest: Digest,
    length: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
}

impl ContentRef {
    pub fn file(
        subject: &str,
        source: &str,
        digest: &str,
        length: u64,
        media_type: &str,
    ) -> Result<Self, Failure> {
        binding_digest(subject)?;
        binding_digest(source)?;
        registry_documents_client::ContentType::new(media_type)
            .map_err(|_invalid_media_type| Failure::Binding)?;
        if !(1..=64 * 1024 * 1024).contains(&length) {
            return Err(Failure::Binding);
        }
        Ok(Self {
            subject: subject.into(),
            render: source.into(),
            digest: binding_digest(digest)?,
            length,
            media_type: Some(media_type.into()),
        })
    }
    pub fn source_digest(&self) -> &str {
        &self.render
    }
    pub fn subject(&self) -> &str {
        &self.subject
    }
    pub(crate) fn restore(self, bytes: Vec<u8>) -> Result<Content, Failure> {
        let reference = self;
        let bytes = Zeroizing::new(bytes);
        if reference.length != bytes.len() as u64
            || (reference.media_type.is_none() && !bytes.starts_with(b"%PDF-"))
            || registry_platform_config::sha256_uri(&bytes) != reference.digest.as_str()
        {
            return Err(Failure::Binding);
        }
        Ok(Content { reference, bytes })
    }
}

impl ContentRef {
    pub fn digest(&self) -> &str {
        self.digest.as_str()
    }
    pub fn length(&self) -> u64 {
        self.length
    }
    pub fn media_type(&self) -> &str {
        self.media_type.as_deref().unwrap_or(PDF)
    }
}

/// The host stages these bytes privately until the owner confirms custody.
/// The buffer is zeroized when released. Do not copy it into history or audit.
pub struct Content {
    reference: ContentRef,
    bytes: Zeroizing<Vec<u8>>,
}

impl Content {
    pub fn reference(&self) -> &ContentRef {
        &self.reference
    }
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

pub struct Store {
    destination: ExternalId,
    custodian: ExternalId,
    policy: PolicyBinding,
    expiry_hours: u32,
    pub(crate) independent: bool,
    client: DocumentsClient,
}

pub struct Reservation {
    key: String,
    upload_key: String,
    pub(crate) content: ContentRef,
    request: ReserveDocumentRequest,
    binding: String,
}

impl Reservation {
    pub fn key(&self) -> &str {
        &self.key
    }
    pub fn upload_key(&self) -> &str {
        &self.upload_key
    }
    pub fn digest(&self) -> &str {
        &self.binding
    }
    pub fn request(&self) -> &ReserveDocumentRequest {
        &self.request
    }
}

/// Owner's exact reservation paired with the protected invocation.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reserved {
    pub(crate) content: ContentRef,
    receipt: ReservationView,
    store: String,
}

impl Reserved {
    pub fn document(&self) -> &str {
        &self.receipt.document.id
    }
    pub fn version(&self) -> &str {
        &self.receipt.document.version.id
    }
    pub fn upload_expiry(&self) -> Result<DateTime<Utc>, Failure> {
        instant(&self.receipt.upload_expires_at)
    }
    /// Without content by now, this reservation can never get any.
    pub(crate) fn lapsed(&self) -> Result<bool, Failure> {
        Ok(self.upload_expiry()? + LAPSE_MARGIN <= Utc::now())
    }
}

pub enum Status {
    AwaitingContent,
    Pending,
    Rejected,
    /// The custodian removed the document. It never becomes ready again.
    Removed,
    Ready(Ready),
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ready {
    subject: String,
    store: String,
    document: String,
    version: String,
    digest: Digest,
    length: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    media_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    label: Option<String>,
}
impl Ready {
    pub fn holds(&self, content: &ContentRef) -> bool {
        self.subject == content.subject
            && self.digest == content.digest
            && self.length == content.length
            && self.media_type == content.media_type
    }
    pub fn document(&self) -> &str {
        &self.document
    }
    pub fn version(&self) -> &str {
        &self.version
    }
}

pub struct AccessRequest {
    key: String,
    binding: String,
    ready: Ready,
    request: IssueGrantRequest,
}
impl AccessRequest {
    pub(crate) fn accepts(&self, grant: &Grant, token: &BearerToken) -> bool {
        grant.covers(&self.ready) && self.names(&grant.receipt.grantee, token)
    }
    fn names(&self, answer: &GranteeRef, token: &BearerToken) -> bool {
        answer.answers(&self.request.grantee, token.unverified_issuer().as_deref())
    }
    pub fn key(&self) -> &str {
        &self.key
    }
    /// Commits to the document, the reader and the period. It leaves out the
    /// sign-in issuer, which an operator can still name after the step was
    /// prepared. The store compares the complete request under its key.
    pub fn digest(&self) -> &str {
        &self.binding
    }
    pub fn request(&self) -> &IssueGrantRequest {
        &self.request
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Grant {
    pub(crate) ready: Ready,
    pub(crate) receipt: DocumentGrantView,
}

impl Grant {
    pub fn valid_binding(&self) -> bool {
        self.covers(&self.ready)
            && self.receipt.state == GrantState::Active
            && self.receipt.revoked_at.is_none()
    }
    pub fn state(&self) -> GrantState {
        self.receipt.state
    }
    /// The person this grant opens for, as the store recorded them.
    pub fn recipient(&self) -> &GranteeRef {
        &self.receipt.grantee
    }

    pub fn covers(&self, ready: &Ready) -> bool {
        self.ready == *ready
            && self.receipt.document_id == ready.document
            && self.receipt.version_id == ready.version
    }
    pub fn id(&self) -> &str {
        &self.receipt.id
    }
    pub fn expires_at(&self) -> Result<DateTime<Utc>, Failure> {
        instant(&self.receipt.expires_at)
    }
    pub fn document(&self) -> &str {
        self.ready.document()
    }
    pub fn version(&self) -> &str {
        self.ready.version()
    }
    /// `token` is the one that asked the store for this grant.
    pub(crate) fn matches(&self, approval: &Approval, token: &BearerToken) -> bool {
        self.ready.subject == approval.identity
            && approval.application.target.selected().is_ok_and(|address| {
                self.receipt
                    .grantee
                    .answers(&address.reader(), token.unverified_issuer().as_deref())
            })
            && self.receipt.document_id == self.document()
            && self.receipt.version_id == self.version()
    }

    /// Compare the complete original issuance before interpreting a change
    /// of state. Only the document owner can confirm expiry or revocation.
    fn check_view(&self, view: &DocumentGrantView) -> Result<(), Failure> {
        let mut expected = self.receipt.clone();
        if expected.state != GrantState::Active || expected.revoked_at.is_some() {
            return Err(Failure::InvalidEvidence);
        }
        expected.state = view.state;
        expected.revoked_at.clone_from(&view.revoked_at);
        if &expected != view
            || view.document_id != self.document()
            || view.version_id != self.version()
        {
            return Err(Failure::InvalidEvidence);
        }
        match (view.state, view.revoked_at.as_deref()) {
            (GrantState::Expired, None) => Err(Failure::InactiveGrant),
            (GrantState::Revoked, Some(at)) if instant(at)? >= instant(&view.issued_at)? => {
                Err(Failure::InactiveGrant)
            }
            (GrantState::Active, None) if self.expires_at()? <= Utc::now() => {
                // Clock disagreement cannot authorise a send or prove expiry.
                Err(Failure::Unknown)
            }
            (GrantState::Active, None) => Ok(()),
            _ => Err(Failure::InvalidEvidence),
        }
    }
}

impl Store {
    /// Use the installed, digest-pinned policy for institutional custody.
    pub fn new(
        client: DocumentsClient,
        destination: &str,
        custodian: &str,
        policy: PolicyBinding,
        expiry_hours: u32,
    ) -> Result<Self, Failure> {
        if expiry_hours == 0 || policy.version.is_empty() {
            return Err(Failure::Binding);
        }
        Ok(Self {
            client,
            destination: identifier(destination)?,
            custodian: identifier(custodian)?,
            policy,
            expiry_hours,
            independent: false,
        })
    }

    /// A v2 custody identity excludes grant terms. Each access request
    /// independently commits to its reader and expiry. V1 retains its
    /// original serialized identity to recover in-flight work.
    pub fn independent(
        client: DocumentsClient,
        destination: &str,
        custodian: &str,
        policy: PolicyBinding,
        hours: Option<u32>,
    ) -> Result<Self, Failure> {
        if hours == Some(0) || policy.version.is_empty() {
            return Err(Failure::Binding);
        }
        Ok(Self {
            client,
            destination: identifier(destination)?,
            custodian: identifier(custodian)?,
            policy,
            expiry_hours: hours.unwrap_or_default(),
            independent: true,
        })
    }

    pub async fn check_policy(&self, token: &BearerToken) -> Result<(), Failure> {
        let policies = self.client.policies(token).await.map_err(failure)?.value;
        if !policies.items.iter().any(|p| {
            p.id == self.policy.id
                && p.version == self.policy.version
                && self.expiry_hours <= p.maximum_grant_expiry_hours
        }) {
            return Err(Failure::Denied);
        }
        Ok(())
    }

    /// Whether this Document Store can close a key for ever. An older one keeps
    /// a cancelled reservation or access open.
    pub async fn closes_keys(&self, token: &BearerToken) -> Result<bool, Failure> {
        self.client.closes_keys(token).await.map_err(failure)
    }

    fn binding(&self) -> Result<String, Failure> {
        if self.independent {
            return digest(&(
                "custody-v2",
                &self.destination,
                &self.policy,
                &self.custodian,
            ));
        }
        digest(&(
            &self.destination,
            &self.policy,
            &self.custodian,
            self.expiry_hours,
        ))
    }

    pub fn prepare_reservation(
        &self,
        effect: Effect<'_>,
        approval: &Approval,
        content: &ContentRef,
    ) -> Result<Reservation, Failure> {
        approval.application.check(effect)?;
        if effect.destination != self.destination.as_str() || content.subject != approval.identity {
            return Err(Failure::Binding);
        }
        self.prepare_document(effect, content, None)
    }

    pub fn prepare_document(
        &self,
        effect: Effect<'_>,
        content: &ContentRef,
        label: Option<&str>,
    ) -> Result<Reservation, Failure> {
        if effect.destination != self.destination.as_str()
            || content.length == 0
            || (self.independent && self.expiry_hours != 0)
        {
            return Err(Failure::Binding);
        }
        let request = ReserveDocumentRequest {
            policy_id: self.policy.id.as_str().to_owned(),
            custodian: Some(CustodianRef {
                sign_in_issuer: None,
                subject: self.custodian.clone(),
            }),
            expected_digest: content.digest.clone(),
            length: content.length,
            media_type: content.media_type().to_owned(),
            issuing_institution: None,
            label: label
                .map(DocumentLabel::new)
                .transpose()
                .map_err(|_invalid_document_label| Failure::Binding)?,
            party: None,
        };
        let key = effect.key("reserve")?;
        let upload_key = effect.key("upload")?;
        let binding = digest(&(&key, &upload_key, content, &request, self.binding()?))?;
        Ok(Reservation {
            key,
            upload_key,
            content: content.clone(),
            request,
            binding,
        })
    }

    fn check_reservation(&self, request: &Reservation) -> Result<(), Failure> {
        if request.binding
            != digest(&(
                &request.key,
                &request.upload_key,
                &request.content,
                &request.request,
                self.binding()?,
            ))?
        {
            return Err(Failure::Binding);
        }
        Ok(())
    }

    /// Issue only during an authorized dispatch. An uncertain reply
    /// must first be reconciled with the read-only receipt operation.
    pub async fn reserve(
        &self,
        request: &Reservation,
        token: &BearerToken,
        window: RecoveryWindow,
    ) -> Result<Reserved, Failure> {
        self.check_reservation(request)?;
        window.check(Utc::now())?;
        let receipt = self
            .client
            .reserve_document(token, request.key(), &request.request)
            .await
            .map_err(write_failure)?
            .value;
        self.reservation(request, receipt)
    }

    pub(crate) async fn reservation_receipt(
        &self,
        request: &Reservation,
        token: &BearerToken,
    ) -> Result<Option<Reserved>, Failure> {
        self.check_reservation(request)?;
        match self
            .client
            .reservation_receipt(token, request.key(), &request.request)
            .await
            .map_err(failure)?
            .value
        {
            Receipt::Absent => Ok(None),
            Receipt::Found(receipt) => self.reservation(request, receipt).map(Some),
        }
    }

    /// `None` is final: the owner closed the key, and a delayed request can
    /// reserve nothing. An owner that no longer keeps the answer reports
    /// `Expired`. That key did reserve something, so it never means closed.
    pub(crate) async fn settle_reservation(
        &self,
        request: &Reservation,
        token: &BearerToken,
    ) -> Result<Option<Reserved>, Failure> {
        self.check_reservation(request)?;
        match self
            .client
            .settle_reservation(token, request.key(), &request.request)
            .await
            .map_err(failure)?
            .value
        {
            Settlement::Closed => Ok(None),
            Settlement::Found(receipt) => self.reservation(request, receipt).map(Some),
        }
    }

    fn reservation(
        &self,
        request: &Reservation,
        receipt: ReservationView,
    ) -> Result<Reserved, Failure> {
        if request.request.label.as_ref().map(DocumentLabel::as_str)
            != receipt.document.label.as_deref()
        {
            return Err(Failure::InvalidEvidence);
        }
        // A policy can give custody to the account that asks. Flow sends a file
        // only into the custody that it names, so this reservation ends empty.
        if self.independent
            && receipt.document.custodian.subject != self.custodian
            && receipt.document.version.status == DocumentStatus::AwaitingContent
        {
            return Err(Failure::Refused);
        }
        let result = Reserved {
            content: request.content.clone(),
            receipt,
            store: self.binding()?,
        };
        self.validate_reserved(&result)?;
        Ok(result)
    }

    fn validate_reserved(&self, reserved: &Reserved) -> Result<(), Failure> {
        if reserved.store != self.binding()? {
            return Err(Failure::Binding);
        }
        let doc = &reserved.receipt.document;
        if !self.matches(
            doc,
            &reserved.content.digest,
            reserved.content.length,
            reserved.content.media_type(),
        ) || !valid_id(&doc.id)
            || !valid_id(&doc.version.id)
            || reserved.upload_expiry()? <= instant(&doc.version.reserved_at)?
        {
            return Err(Failure::InvalidEvidence);
        }
        Ok(())
    }

    fn matches(&self, doc: &DocumentView, digest: &Digest, length: u64, media_type: &str) -> bool {
        doc.policy == self.policy
            && doc.custodian.subject == self.custodian
            && doc.party.is_none()
            && (self.independent || doc.label.is_none())
            && doc.version.media_type == media_type
            && &doc.version.expected_digest == digest
            && doc.version.length == length
    }

    /// Upload is addressed by the owner's unique upload ID. Recover an
    /// uncertain upload by reading the reserved document first.
    pub async fn upload(
        &self,
        reserved: &Reserved,
        content: &Content,
        token: &BearerToken,
    ) -> Result<Status, Failure> {
        self.validate_reserved(reserved)?;
        if content.reference != reserved.content {
            return Err(Failure::Binding);
        }
        if reserved.upload_expiry()? <= Utc::now() {
            return Err(Failure::Expired);
        }
        let doc = self
            .client
            .upload_content(token, &reserved.receipt, content.bytes().to_vec().into())
            .await
            .map_err(failure)?
            .value;
        self.status(reserved, &doc)
    }

    pub async fn observe(
        &self,
        reserved: &Reserved,
        token: &BearerToken,
    ) -> Result<Status, Failure> {
        self.validate_reserved(reserved)?;
        let doc = self
            .client
            .document(token, reserved.document())
            .await
            .map_err(failure)?
            .value;
        self.status(reserved, &doc)
    }

    fn status(&self, reserved: &Reserved, doc: &DocumentView) -> Result<Status, Failure> {
        if doc.id != reserved.document()
            || doc.version.id != reserved.version()
            || doc.label != reserved.receipt.document.label
            || !self.matches(
                doc,
                &reserved.content.digest,
                reserved.content.length,
                reserved.content.media_type(),
            )
        {
            return Err(Failure::InvalidEvidence);
        }
        match doc.version.status {
            DocumentStatus::AwaitingContent if reserved.upload_expiry()? <= Utc::now() => {
                Err(Failure::Expired)
            }
            DocumentStatus::AwaitingContent => Ok(Status::AwaitingContent),
            DocumentStatus::Pending => Ok(Status::Pending),
            DocumentStatus::Rejected => Ok(Status::Rejected),
            DocumentStatus::ErasurePending | DocumentStatus::Erased => Ok(Status::Removed),
            DocumentStatus::Ready if doc.version.finalized_at.is_some() => {
                Ok(Status::Ready(Ready {
                    subject: reserved.content.subject.clone(),
                    store: reserved.store.clone(),
                    document: doc.id.clone(),
                    version: doc.version.id.clone(),
                    digest: doc.version.expected_digest.clone(),
                    length: doc.version.length,
                    media_type: reserved.content.media_type.clone(),
                    label: doc.label.clone(),
                }))
            }
            _ => Err(Failure::Unavailable),
        }
    }

    pub fn prepare_grant(
        &self,
        effect: Effect<'_>,
        approval: &Approval,
        ready: &Ready,
    ) -> Result<AccessRequest, Failure> {
        approval.application.check(effect)?;
        if effect.destination != self.destination.as_str()
            || ready.subject != approval.identity
            || ready.store != self.binding()?
        {
            return Err(Failure::Binding);
        }
        self.prepare_release(
            effect,
            approval.application.target.selected()?.reader(),
            ready,
        )
    }

    /// Re-read the exact live ready version. A caller-supplied document
    /// reference must have been authorized by a protected entitlement first.
    pub async fn ready(
        &self,
        token: &BearerToken,
        document: &str,
        version: &str,
        subject: &str,
        existing: Option<&Ready>,
    ) -> Result<Ready, Failure> {
        let (ready, releasable) = self
            .version(token, document, version, subject, existing)
            .await?;
        if !releasable {
            return Err(Failure::Denied);
        }
        Ok(ready)
    }

    /// The same version, also if it can no longer be released. Only a cancel
    /// may use it: closing the key of an access must not depend on a document
    /// that was removed since.
    pub async fn known(
        &self,
        token: &BearerToken,
        document: &str,
        version: &str,
        subject: &str,
        existing: Option<&Ready>,
    ) -> Result<Ready, Failure> {
        Ok(self
            .version(token, document, version, subject, existing)
            .await?
            .0)
    }

    async fn version(
        &self,
        token: &BearerToken,
        document: &str,
        version: &str,
        subject: &str,
        existing: Option<&Ready>,
    ) -> Result<(Ready, bool), Failure> {
        if !self.independent || !valid_id(document) || !valid_id(version) || self.expiry_hours == 0
        {
            return Err(Failure::Binding);
        }
        binding_digest(subject)?;
        let doc = self
            .client
            .document(token, document)
            .await
            .map_err(failure)?
            .value;
        if doc.id != document
            || doc.version.id != version
            || doc.policy != self.policy
            || doc.custodian.subject != self.custodian
            || doc.party.is_some()
            || doc.version.length == 0
        {
            return Err(Failure::Denied);
        }
        let releasable =
            doc.version.status == DocumentStatus::Ready && doc.version.finalized_at.is_some();
        let ready = Ready {
            subject: subject.into(),
            store: self.binding()?,
            document: doc.id,
            version: doc.version.id,
            digest: doc.version.expected_digest,
            length: doc.version.length,
            media_type: Some(doc.version.media_type),
            label: doc.label,
        };
        if let Some(prior) = existing {
            if prior.store != ready.store
                || prior.document != ready.document
                || prior.version != ready.version
                || prior.digest != ready.digest
                || prior.length != ready.length
                || prior.media_type.as_deref().unwrap_or(PDF)
                    != ready.media_type.as_deref().ok_or(Failure::Binding)?
                || prior.label != ready.label
            {
                return Err(Failure::Binding);
            }
            return Ok((prior.clone(), releasable));
        }
        Ok((ready, releasable))
    }

    pub fn prepare_release(
        &self,
        effect: Effect<'_>,
        reader: GranteeRef,
        ready: &Ready,
    ) -> Result<AccessRequest, Failure> {
        if effect.destination != self.destination.as_str()
            || ready.store != self.binding()?
            || self.expiry_hours == 0
            || reader.kind != ActorKind::Human
        {
            return Err(Failure::Binding);
        }
        let mut request = IssueGrantRequest {
            version_id: ready.version.clone(),
            grantee: GranteeRef {
                sign_in_issuer: None,
                ..reader
            },
            expiry_hours: Some(self.expiry_hours),
        };
        let key = effect.key("grant")?;
        let binding = digest(&(&key, &ready, &request))?;
        request.grantee.sign_in_issuer = reader.sign_in_issuer;
        Ok(AccessRequest {
            key,
            binding,
            ready: ready.clone(),
            request,
        })
    }

    pub async fn grant(
        &self,
        request: &AccessRequest,
        token: &BearerToken,
        window: RecoveryWindow,
    ) -> Result<Grant, Failure> {
        if request.ready.store != self.binding()? {
            return Err(Failure::Binding);
        }
        window.check(Utc::now())?;
        let receipt = self
            .client
            .issue_grant(
                token,
                request.key(),
                request.ready.document(),
                &request.request,
            )
            .await
            .map_err(|error| match error {
                // Flow has checked the rest of the request against the
                // version and the policy, and a period that is too long has a
                // code of its own.
                DocumentsClientError::Problem {
                    code: ProblemCode::RequestUnprocessable,
                    ..
                } if request.request.grantee.sign_in_issuer.is_none() => {
                    Failure::SignInIssuerMissing
                }
                error => write_failure(error),
            })?
            .value;
        self.issued(request, token, receipt)
    }

    pub(crate) async fn grant_receipt(
        &self,
        request: &AccessRequest,
        token: &BearerToken,
    ) -> Result<Option<Grant>, Failure> {
        self.check_issuance(request)?;
        match self
            .client
            .grant_receipt(
                token,
                request.key(),
                request.ready.document(),
                &request.request,
            )
            .await
            .map_err(failure)?
            .value
        {
            Receipt::Absent => Ok(None),
            Receipt::Found(receipt) => self.issued(request, token, receipt).map(Some),
        }
    }

    fn check_issuance(&self, request: &AccessRequest) -> Result<(), Failure> {
        if request.ready.store != self.binding()?
            || request.request.expiry_hours != Some(self.expiry_hours)
        {
            return Err(Failure::Binding);
        }
        Ok(())
    }

    /// Settle the key of a cancelled access step. `None` is final, as for a
    /// reservation. Settling revokes nothing: a grant that was already issued
    /// is reported in the state it has now.
    pub async fn settle_grant(
        &self,
        request: &AccessRequest,
        token: &BearerToken,
    ) -> Result<Option<Grant>, Failure> {
        self.check_issuance(request)?;
        match self
            .client
            .settle_grant(
                token,
                request.key(),
                request.ready.document(),
                &request.request,
            )
            .await
            .map_err(failure)?
            .value
        {
            Settlement::Closed => Ok(None),
            Settlement::Found(receipt) => self.recorded(request, token, receipt).map(Some),
        }
    }

    fn issued(
        &self,
        request: &AccessRequest,
        token: &BearerToken,
        receipt: DocumentGrantView,
    ) -> Result<Grant, Failure> {
        if receipt.state != GrantState::Active {
            return Err(Failure::InvalidEvidence);
        }
        self.recorded(request, token, receipt)
    }

    /// The grant that answers this request, in whatever state it is.
    fn recorded(
        &self,
        request: &AccessRequest,
        token: &BearerToken,
        receipt: DocumentGrantView,
    ) -> Result<Grant, Failure> {
        if !valid_id(&receipt.id)
            || receipt.document_id != request.ready.document
            || receipt.version_id != request.ready.version
            || !request.names(&receipt.grantee, token)
            || receipt.revoked_at.is_some() != (receipt.state == GrantState::Revoked)
            || instant(&receipt.expires_at)? - instant(&receipt.issued_at)?
                != TimeDelta::hours(i64::from(self.expiry_hours))
        {
            return Err(Failure::InvalidEvidence);
        }
        Ok(Grant {
            ready: request.ready.clone(),
            receipt,
        })
    }

    /// Check the current document and grant. An old issuance receipt does
    /// not establish continuing access. Only the exact grant can prove
    /// revocation, including when erasure has suspended release.
    pub async fn check_access(&self, grant: &Grant, token: &BearerToken) -> Result<(), Failure> {
        if grant.ready.store != self.binding()? {
            return Err(Failure::Binding);
        }
        let doc = self
            .client
            .document(token, grant.document())
            .await
            .map_err(failure)?
            .value;
        let issued_at = instant(&grant.receipt.issued_at)?;
        if doc.id != grant.document()
            || doc.version.id != grant.version()
            || doc.label != grant.ready.label
            || grant.expires_at()? - issued_at != TimeDelta::hours(i64::from(self.expiry_hours))
            || !self.matches(
                &doc,
                &grant.ready.digest,
                grant.ready.length,
                grant.ready.media_type.as_deref().unwrap_or(PDF),
            )
        {
            return Err(Failure::InvalidEvidence);
        }
        let mut page = PageRequest {
            limit: Some(MAXIMUM_PAGE_SIZE),
            cursor: None,
        };
        let mut cursors = BTreeSet::new();
        loop {
            let grants = self
                .client
                .document_grants(token, grant.document(), &page)
                .await
                .map_err(failure)?
                .value;
            if let Some(view) = grants.items.iter().find(|g| g.id == grant.receipt.id) {
                grant.check_view(view)?;
                return if doc.version.status == DocumentStatus::Ready
                    && doc.version.finalized_at.is_some()
                {
                    Ok(())
                } else {
                    Err(Failure::Unknown)
                };
            }
            // The owner's list is oldest first. Stop past this issuance,
            // but follow ties across pages and never chase a cursor cycle.
            let (Some(last), Some(next)) = (grants.items.last(), grants.next_cursor) else {
                break;
            };
            if instant(&last.issued_at)? > issued_at || !cursors.insert(next.clone()) {
                break;
            }
            page.cursor = Some(next);
        }
        Err(Failure::Unknown)
    }
}

/// A code shows that Document Generation itself answered. Its refusal of a
/// request would come again.
fn render_failure(transport: Option<TransportKind>, status: Option<u16>, owner: bool) -> Failure {
    match status {
        Some(401 | 403) if owner => Failure::NotAllowed,
        Some(400 | 404 | 405 | 413 | 415 | 422) if owner => Failure::Refused,
        _ if transport == Some(TransportKind::Connect) => Failure::NotSent,
        _ => unrendered(status, owner),
    }
}

/// The first write of a step. A refused connection carried nothing, and the
/// owner checks the account before it takes anything. Any other answer with an
/// error can come from something in between, so it proves no such thing.
fn write_failure(error: DocumentsClientError) -> Failure {
    match error {
        DocumentsClientError::Problem {
            status: 401 | 403, ..
        } => Failure::NotAllowed,
        DocumentsClientError::Transport {
            kind: TransportKind::Connect,
        } => Failure::NotSent,
        // Nobody signs in there, so the owner gave no access and never will.
        DocumentsClientError::Problem {
            code: ProblemCode::DocumentGrantIssuerUnknown,
            ..
        } => Failure::Refused,
        error => failure(error),
    }
}

/// A read that failed before the first write of a dispatch. This dispatch
/// changed nothing, whatever became of the read.
pub(crate) fn unwritten(error: Failure) -> Failure {
    match error {
        Failure::Unavailable | Failure::Unknown => Failure::NotSent,
        Failure::Denied => Failure::NotAllowed,
        error => error,
    }
}

fn failure(error: DocumentsClientError) -> Failure {
    match error {
        DocumentsClientError::Problem {
            status: 401 | 403, ..
        } => Failure::Denied,
        DocumentsClientError::Problem { status: 410, .. } => Failure::Expired,
        DocumentsClientError::Problem { status: 409, .. } => Failure::Binding,
        _ if error.is_outcome_unknown() => Failure::Unknown,
        _ => Failure::Unavailable,
    }
}

#[test]
fn a_key_that_the_store_leaves_open_for_now_is_neither_closed_nor_refused() {
    let limited = DocumentsClientError::Problem {
        status: 429,
        code: ProblemCode::IdempotencyClosingLimitExceeded,
        current_generation: None,
        trace_id: None,
    };
    assert_eq!(failure(limited), Failure::Unavailable);
}

#[test]
fn an_answer_that_is_not_of_the_owner_decides_nothing() {
    use registry_documents_client::DocumentsProtocolFailure;
    for status in [200, 401, 403, 404, 409, 410, 429, 502, 503, 504] {
        for trace_id in [None, Some("a".repeat(32))] {
            let foreign = || DocumentsClientError::Protocol {
                status,
                failure: DocumentsProtocolFailure::Status,
                trace_id: trace_id.clone(),
            };
            assert_eq!(failure(foreign()), Failure::Unknown, "{status}");
            assert_eq!(write_failure(foreign()), Failure::Unknown, "{status}");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use registry_documents_client::DocumentsProtocolFailure;

    #[test]
    fn only_the_owner_says_that_it_did_not_allow_a_write() {
        let denied = |status, code| DocumentsClientError::Problem {
            status,
            code,
            current_generation: None,
            trace_id: None,
        };
        let page = |status| DocumentsClientError::Protocol {
            status,
            failure: DocumentsProtocolFailure::Status,
            trace_id: None,
        };
        for (status, code) in [
            (401, ProblemCode::AuthenticationRefused),
            (403, ProblemCode::ProfileNotAuthorized),
        ] {
            assert_eq!(write_failure(denied(status, code)), Failure::NotAllowed);
            // A read says nothing about a write before it.
            let read = failure(denied(status, code));
            assert_eq!(read, Failure::Denied);
            assert_eq!(unwritten(read), Failure::NotAllowed);
            assert_eq!(write_failure(page(status)), Failure::Unknown);
            let render = |owner| render_failure(None, Some(status), owner);
            assert_eq!(render(true), Failure::NotAllowed);
            assert_eq!(render(false), Failure::Unavailable);
        }
    }
}
