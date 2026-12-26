// SPDX-License-Identifier: Apache-2.0
//! Bind each checked operation to exactly one installation. In particular,
//! neither a recovered request nor an example can choose a credential source.

use async_trait::async_trait;
use registry_flow::{
    Acceptance, Binding, Error, Invocation, Kind, Mode, Observation, Owner, Package, Result,
};
use registry_flow_delivery::{
    notification::{Connection, Notification, Operation, Prepared, Protection},
    Failure, Mode as Exchange,
};
use registry_platform_httputil::client::TokenProvider;
use serde::Deserialize;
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
    operation: String,
    version: u32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NotifyCall {
    step: String,
    operation: String,
    values: Notification,
}

impl Recipient {
    fn command(&self, request: &Invocation) -> Result<Prepared> {
        let call: NotifyCall = serde_json::from_value(request.call.clone())?;
        if call.step != request.step
            || call.operation != request.operation
            || request.deadline_seconds.is_some()
        {
            return Err(Error::Denied);
        }
        self.connection
            .prepare_key(
                &request.destination,
                &self.operation,
                self.version,
                &request.operation_key,
                call.values,
            )
            .map_err(|_| Error::Invalid)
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
            Mode::Close => return Observation::Invalid,
            Mode::Lookup => Exchange::Lookup,
            Mode::Dispatch => Exchange::First,
        };
        let Ok(token) = self.token.bearer_token().await else {
            return Observation::Denied;
        };
        match self.connection.exchange(&command, &token, exchange).await {
            Ok(receipt) => Observation::Confirmed {
                output: json!({"status":"acknowledged","ack":receipt.event_ref}),
                evidence: json!({"receipt":receipt,"key":command.key(),"digest":command.digest()}),
                completed_at: None,
            },
            Err(Failure::Unknown | Failure::Unavailable) => Observation::Unknown,
            Err(Failure::Denied) => Observation::Denied,
            Err(
                Failure::Binding
                | Failure::InvalidEvidence
                | Failure::UnsafeRepeat
                | Failure::Expired,
            ) => Observation::Invalid,
        }
    }
}

pub struct ProductOwner {
    revision: String,
    bindings: BTreeMap<String, Binding>,
    recipients: BTreeMap<String, Recipient>,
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
        })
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
        {
            return Err(Error::Incompatible);
        }
        let (_, name) = operation.split_once('.').ok_or(Error::Invalid)?;
        let protection = if binding.business_uniqueness {
            Protection::UniqueEvent
        } else {
            Protection::LookupOnly
        };
        let selected =
            Operation::new(name, install.version, protection).map_err(|_| Error::Invalid)?;
        let connection = Connection::install(install.endpoint, &install.destination, [selected])
            .map_err(|_| Error::Incompatible)?;
        self.recipients.insert(
            operation.to_owned(),
            Recipient {
                connection,
                token: install.token,
                operation: name.to_owned(),
                version: install.version,
            },
        );
        Ok(())
    }

    /// Require every reviewed operation to have its approved product owner.
    pub fn validate(&self) -> Result<()> {
        if self
            .bindings
            .keys()
            .all(|op| self.recipients.contains_key(op))
        {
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

    /// Prepare without sending. Persist the returned binding before dispatch.
    pub async fn prepare(&self, request: &Invocation) -> Result<Option<Value>> {
        if !self.authorized(request) || request.protected.get("prepared").is_some() {
            return Err(Error::Denied);
        }
        let recipient = self
            .recipients
            .get(&request.operation)
            .ok_or(Error::Denied)?;
        Ok(Some(Recipient::reservation(&recipient.command(request)?)))
    }
}

#[async_trait]
impl Owner for ProductOwner {
    async fn permits(&self, request: &Invocation) -> bool {
        self.authorized(request)
            && self
                .recipients
                .get(&request.operation)
                .is_some_and(|recipient| recipient.permitted(request))
    }

    async fn observe(
        &self,
        request: &Invocation,
        mode: Mode,
        accepted: Option<&Acceptance>,
    ) -> Observation {
        if !self.authorized(request) || accepted.is_some() {
            return Observation::Denied;
        }
        match self.recipients.get(&request.operation) {
            Some(recipient) => recipient.observe(request, mode).await,
            None => Observation::Denied,
        }
    }
}
