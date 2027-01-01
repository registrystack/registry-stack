// SPDX-License-Identifier: Apache-2.0
//! Bind each checked operation to exactly one installation. In particular,
//! neither a recovered request nor an example can choose a credential source.

use async_trait::async_trait;
use registry_flow::{
    Acceptance, Binding, Error, Invocation, Mode, Observation, Owner, Package, Result,
};
use serde_json::Value;
use std::{collections::BTreeMap, sync::Arc};

pub struct ProductOwner {
    revision: String,
    bindings: BTreeMap<String, Binding>,
    components: BTreeMap<(String, String), (String, Arc<dyn Owner>)>,
}

/// A check finds something to correct. Its message for an owner that does not
/// allow the account names the token too.
pub(crate) fn not_allowed(error: Error) -> Error {
    match error {
        Error::Unauthenticated => Error::Denied,
        other => other,
    }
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
            components: BTreeMap::new(),
        })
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
                .map_err(|error| (process.as_str(), step.as_str(), not_allowed(error)))?;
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
        self.component(request)
            .ok_or(Error::Denied)?
            .access(request)
            .await
    }

    fn migrations(&self) -> &'static [registry_flow::Migration] {
        // Only delivery owns additional tables. Every delivery operation
        // uses the same compiled journal and migration digest.
        self.components
            .values()
            .map(|(_, o)| o.migrations())
            .find(|m| !m.is_empty())
            .unwrap_or_default()
    }

    async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        if !self.authorized(request) || request.protected.get("prepared").is_some() {
            return Err(Error::Denied);
        }
        self.component(request)
            .ok_or(Error::Denied)?
            .prepare(request)
            .await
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
            owner.observe(request, mode, accepted).await
        } else {
            Observation::Denied
        }
    }
}
