// SPDX-License-Identifier: Apache-2.0
//! Install the reviewed certificate operations against the same database as
//! the worker. Delivery is resolved separately from access to the document.

use super::{contacts::Directory, Site};
use crate::{documents::DocumentInstallation, installation::Documents};
use registry_documents_client::{DocumentsClient, DocumentsClientConfig, PolicyBinding};
use registry_flow::{Database, Error, Plan, Result};
use registry_messaging_client::MessagingClientConfig;
use registry_platform_httputil::PeerPolicy;
use registry_render_client::{RenderClient, RenderClientConfig};
use std::sync::Arc;

impl Site {
    pub(super) fn certificates(
        &self,
        config: &Documents,
        runtime: &registry_flow::runtime::Runtime,
        database: &Database,
    ) -> Result<DocumentInstallation> {
        let plan = runtime.plan.checked();
        let package = runtime.plan.package();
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
        let contacts = Arc::new(Directory::new(
            self.resolver.clone(),
            config.contacts_ref.clone(),
            config.contacts_digest.clone(),
        )?);
        let render = RenderClient::new(
            RenderClientConfig::new(self.endpoint("renderer")?.as_str()),
            peer,
        )
        .map_err(|_| Error::Incompatible)?;
        let documents =
            DocumentsClient::new(DocumentsClientConfig::new(self.endpoint("store")?, peer))
                .map_err(|_| Error::Incompatible)?;
        let messaging = MessagingClientConfig::new(self.endpoint("notices")?, peer);
        Ok(DocumentInstallation {
            database: Arc::new(database.clone()),
            institution: package.institution.clone(),
            office_url: self.endpoint("offices")?,
            office_peer: peer,
            office_token: self.token("offices.review")?,
            office_policy: config.office_policy.binding()?,
            producer_id: config.producer_id.to_string(),
            producer_profile: self.grant("offices.review")?.profile.to_string(),
            source: config.source.to_string(),
            render,
            documents,
            messaging,
            render_token: self.token("renderer.render")?,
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
            review_step: review.id.clone(),
            budget_seconds: i64::from(config.budget_seconds.get()),
        })
    }
}
