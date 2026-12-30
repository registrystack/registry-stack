// SPDX-License-Identifier: Apache-2.0
//! Install the reviewed certificate operations against the same database as
//! the worker. Delivery is resolved separately from access to the document.

use super::{contacts::Directory, Site};
use crate::{
    documents::{DocumentInstallation, PublicationInstallation, Reader},
    installation::{Documents, Policy, Publication},
};
use registry_document_generation_client::{
    DocumentGenerationClient, DocumentGenerationClientConfig,
};
use registry_documents_client::{DocumentsClient, DocumentsClientConfig, PolicyBinding};
use registry_flow::{Database, Error, Plan, Result};
use registry_notifications_client::NotificationsClientConfig;
use registry_platform_httputil::PeerPolicy;
use std::sync::Arc;

impl Site {
    pub(super) fn certificates(
        &self,
        config: &Documents,
        runtime: &registry_flow::runtime::Runtime,
        database: &Database,
    ) -> Result<DocumentInstallation> {
        let plan = runtime.plan.checked();
        let peer = PeerPolicy::from_posture(self.posture.posture);
        if self.config.permit.is_some()
            || self.provider("intake")?.provider.as_str() != "service.counter"
            || !self.provider("intake")?.operations.is_empty()
            || config.custodian.as_str().trim().is_empty()
        {
            return Err(Error::Incompatible);
        }
        let mut reviews = plan
            .processes
            .values()
            .flat_map(|process| process.steps.values())
            .filter(|step| step.reference == "offices.review");
        let review = reviews.next().ok_or(Error::Incompatible)?;
        if reviews.next().is_some()
            || review.settings.get("policy").map(String::as_str)
                != Some(config.office_policy.id.as_str())
        {
            return Err(Error::Incompatible);
        }
        // Certificates select recipients from the authenticated intake.
        // Publication uses an operator-managed reader directory instead.
        let delivery = self.publication(
            &Publication {
                render_package_digest: config.render_package_digest.clone(),
                document_policy: Policy {
                    id: config.document_policy.id.clone(),
                    version: config.document_policy.version.clone(),
                    digest: config.document_policy.digest.clone(),
                },
                custodian: config.custodian.clone(),
                contacts_ref: config.contacts_ref.clone(),
                contacts_digest: config.contacts_digest.clone(),
                budget_seconds: config.budget_seconds,
                readers: Default::default(),
            },
            runtime,
            database,
        )?;
        Ok(DocumentInstallation {
            database: delivery.database,
            institution: delivery.institution,
            office_url: self.endpoint("offices")?,
            office_peer: peer,
            office_token: self.token("offices.review")?,
            office_policy: config.office_policy.binding()?,
            producer_id: config.producer_id.to_string(),
            producer_profile: self.grant("offices.review")?.profile.to_string(),
            source: config.source.to_string(),
            review_step: review.id.clone(),
            document_generation: delivery.document_generation,
            documents: delivery.documents,
            notifications: delivery.notifications,
            document_generation_token: delivery.document_generation_token,
            store_token: delivery.store_token,
            grant_token: delivery.grant_token,
            message_token: delivery.message_token,
            render_package_digest: delivery.render_package_digest,
            policy: delivery.policy,
            custodian: delivery.custodian,
            contacts: delivery.contacts,
            budget_seconds: delivery.budget_seconds,
        })
    }

    pub(super) fn publication(
        &self,
        config: &Publication,
        runtime: &registry_flow::runtime::Runtime,
        database: &Database,
    ) -> Result<PublicationInstallation> {
        let peer = PeerPolicy::from_posture(self.posture.posture);
        let package = runtime.plan.package();
        let contacts = Arc::new(Directory::new(
            self.resolver.clone(),
            config.contacts_ref.clone(),
            config.contacts_digest.clone(),
        )?);
        let document_generation = DocumentGenerationClient::new(
            DocumentGenerationClientConfig::new(self.endpoint("renderer")?.as_str()),
            peer,
        )
        .map_err(|_invalid_document_generation_connection| Error::Incompatible)?;
        let documents =
            DocumentsClient::new(DocumentsClientConfig::new(self.endpoint("store")?, peer))
                .map_err(|_invalid_store_connection| Error::Incompatible)?;
        let notifications = NotificationsClientConfig::new(self.endpoint("notices")?, peer);
        Ok(PublicationInstallation {
            database: Arc::new(database.clone()),
            institution: package.institution.clone(),
            document_generation,
            documents,
            notifications,
            document_generation_token: self.token("renderer.render")?,
            store_token: self.token("store.reserve_and_upload")?,
            grant_token: self.token("store.grant")?,
            message_token: self.token("notices.send")?,
            render_package_digest: config.render_package_digest.to_string(),
            policy: PolicyBinding {
                id: config.document_policy.id.clone(),
                version: config.document_policy.version.to_string(),
                digest: config.document_policy.digest.clone(),
            },
            custodian: config.custodian.to_string(),
            contacts,
            readers: config
                .readers
                .iter()
                .map(|(name, binding)| {
                    (
                        name.to_string(),
                        Reader {
                            recipient: binding.recipient.to_string(),
                            recipient_sign_in_issuer: binding
                                .recipient_sign_in_issuer
                                .as_ref()
                                .map(ToString::to_string),
                            contact: binding.contact.to_string(),
                        },
                    )
                })
                .collect(),
            budget_seconds: i64::from(config.budget_seconds.get()),
        })
    }
}
