// SPDX-License-Identifier: Apache-2.0
//! A separately installed owner for each reviewed delivery operation.
#[cfg(test)]
mod tests;

use async_trait::async_trait;
use chrono::{DateTime, TimeDelta, Utc};
use registry_document_generation_client::{
    DocumentGenerationClient, DocumentGenerationClientConfig,
};
use registry_documents_client::{DocumentsClient, DocumentsClientConfig, PolicyBinding};
use registry_flow::{
    Acceptance, Binding, Database, Error, Invocation, Mode, Observation, Owner, Result,
};
use registry_flow_core::{Activity, Basis, Mapping, Operation, Settings, Type};
use registry_flow_delivery::{
    delivery::ResultKind,
    documents::{ContentRef, DocumentTemplate, Grant, Ready, Store},
    handoff::Handoff,
    notices::{Evidence, Sender, Template, Transport},
    Effect, Failure, Mode as Exchange,
};
use registry_notifications_client::NotificationsClientConfig;
use registry_platform_config::{SecretReference, SecretResolver};
use registry_platform_httputil::client::{BearerToken, TokenProvider};
use registry_platform_yaml::{BoundedU32, Digest, ExternalId, LocalId};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::Arc,
};

use crate::binding::{Connection, Context};

mod directory;
mod dispatch;
mod file;
mod install;
mod returns;
pub(crate) use directory::unnamed;
#[cfg(test)]
pub(crate) use file::unreadable;
pub(crate) use install::{check_operation, install, preflight_problem};
pub(crate) use returns::check_message;

pub(crate) fn migrations() -> &'static [registry_flow::Migration] {
    use registry_flow_delivery::handoff;
    &[
        registry_flow::Migration {
            id: "handoff-v1",
            sql: handoff::MIGRATION,
        },
        registry_flow::Migration {
            id: "handoff-retention-v1",
            sql: handoff::RETENTION,
        },
        registry_flow::Migration {
            id: "handoff-upload-v1",
            sql: handoff::UPLOAD,
        },
        registry_flow::Migration {
            id: "handoff-terminal-v1",
            sql: handoff::TERMINAL,
        },
        registry_flow::Migration {
            id: "handoff-spent-v1",
            sql: handoff::SPENT,
        },
    ]
}

type Projection = BTreeMap<ExternalId, ExternalId>;

impl Config {
    /// Let this step of an earlier installation take a missing sign-in issuer
    /// from the list that the same step reads in the active one.
    pub(crate) fn follow(&mut self, active: &Self) {
        if let (
            Self::Grant { directory, .. } | Self::Message { directory, .. },
            Self::Grant {
                directory: list, ..
            }
            | Self::Message {
                directory: list, ..
            },
        ) = (self, active)
        {
            if let (Some(directory), Some(list)) = (directory, list) {
                directory.current = Some(Box::new(list.clone()));
            }
        }
    }

    /// Resolve custody from the selected operation, independently of aliases.
    /// The caller checks that the actual document producer is a store.
    pub(crate) fn linked_custody(&self) -> Option<(&Policy, &ExternalId)> {
        match self {
            Self::Grant {
                policy,
                custodian,
                document_role: Some(_),
                ..
            } => Some((policy, custodian)),
            Self::Message {
                access: Some(access),
                ..
            } => Some((&access.policy, &access.custodian)),
            _ => None,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DeliveryConfig", !remote, tag = "type"))]
#[serde(
    remote = "Self",
    rename_all = "kebab-case",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum Config {
    Render {
        package_digest: Digest,
        #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
        /// Template fields and the values they get. Leave it out if the step
        /// and the template use the same names.
        #[serde(default)]
        data: Projection,
    },
    Store {
        policy: Policy,
        custodian: ExternalId,
        content_role: LocalId,
        file_field: Option<ExternalId>,
    },
    Grant {
        policy: Policy,
        custodian: ExternalId,
        /// Who may open a document, by caller and case. Format v1alpha1 needs
        /// it. In v1alpha2 leave it out if the selector of the step is
        /// `initiator`, the person who applied.
        directory: Option<Directory>,
        document_role: Option<LocalId>,
    },
    Message {
        transport: Channel,
        /// The protected list of the operator. A message needs it only if the
        /// step writes the name of an office into `to`.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        directory: Option<Directory>,
        #[cfg_attr(feature = "schema", schemars(transform = crate::installation::external_keys))]
        /// Template fields and the values they get. Leave it out if the step
        /// and the template use the same names.
        #[serde(default)]
        data: Projection,
        access: Option<Access>,
    },
}

registry_platform_yaml::tagged_union!(Config);

impl Config {
    // The reviewed flow-delivery-v2 pin uses "kind" independently of the
    // operator file's discriminator. Keep the complete serialized variant.
    pub(crate) fn pin_value(&self) -> Result<Value> {
        let Value::Object(entries) = Config::serialize(self, serde_json::value::Serializer)? else {
            return Err(Error::Invalid);
        };
        let mut entries = entries.into_iter();
        let (Some((kind, Value::Object(mut members))), None) = (entries.next(), entries.next())
        else {
            return Err(Error::Invalid);
        };
        members.insert("kind".into(), Value::String(kind));
        Ok(Value::Object(members))
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DeliveryChannel"))]
#[serde(rename_all = "kebab-case")]
pub enum Channel {
    Email,
    Smtp,
    Sms,
    SmsReports,
}

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DeliveryDirectory"))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Directory {
    pub(crate) entries_ref: SecretReference,
    entries_digest: Digest,
    /// The list of the active installation, for a step that an earlier one
    /// pinned. It can add a sign-in issuer that the earlier list leaves out,
    /// and nothing else.
    #[serde(skip)]
    current: Option<Box<Directory>>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DeliveryPolicy"))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Policy {
    id: LocalId,
    version: ExternalId,
    digest: Digest,
}

#[derive(Clone, Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DeliveryAccess"))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Access {
    grant_role: LocalId,
    document_role: LocalId,
    policy: Policy,
    custodian: ExternalId,
    // The notice uses the grant expiry as its fixed Notifications deadline.
    // Even the longest payload retention permits only 30 days at acceptance.
    expiry_hours: BoundedU32<1, 720>,
}

struct Source {
    role: String,
    step: String,
    operation: String,
    fields: BTreeMap<String, String>,
    required_fields: BTreeSet<String>,
}

struct GrantCheck {
    document: Source,
    grant: Source,
    store: Store,
    connection: Connection,
}

enum Task {
    Render {
        client: DocumentGenerationClient,
        template: DocumentTemplate,
        data: Projection,
        consumed: bool,
    },
    Store {
        store: Store,
        source: Source,
        file: Option<Box<file::Office>>,
        reuse_after_ready: bool,
        reuse_after_rejection: bool,
    },
    Grant {
        store: Store,
        /// Without it the reader is the person who applied.
        directory: Option<Directory>,
        source: Option<Source>,
        check_grant_terms: bool,
    },
    Message {
        sender: Sender,
        template: Template,
        to: To,
        data: Projection,
        access: Option<Box<GrantCheck>>,
        notice: Option<Box<returns::Notice>>,
        /// Notifications can close the key of this message for ever.
        settles: bool,
        evidence: Evidence,
    },
}

/// Where a message goes.
enum To {
    /// The value of the step, as the run keeps it. Every repeat has the same.
    Address,
    /// An office of the operator's list, written into the step by name.
    Office(Directory, String),
    /// The entry for the caller or the event that started the run.
    Entry(Directory),
}

struct Delivery {
    process: String,
    step: String,
    operation: String,
    settings: Settings,
    fields: registry_flow_core::Fields,
    binding: Binding,
    pin: String,
    token: Arc<dyn TokenProvider>,
    resolver: Arc<SecretResolver>,
    database: Option<Database>,
    task: Task,
    v2: bool,
}

fn require(ok: bool) -> Result<()> {
    ok.then_some(()).ok_or(Error::Invalid)
}
fn digest(value: &impl Serialize) -> Result<String> {
    let bytes = registry_platform_canonical_json::canonicalize_json(&serde_json::to_value(value)?)
        .map_err(|_may_quote_delivery_data| Error::Invalid)?;
    Ok(registry_platform_config::sha256_uri(&bytes))
}
pub(crate) fn failure(error: Failure) -> Error {
    match error {
        Failure::Denied | Failure::NotAllowed | Failure::InactiveGrant => Error::Denied,
        Failure::Unavailable
        | Failure::Unknown
        | Failure::NoReceipt
        | Failure::Refused
        | Failure::NotSent
        | Failure::Busy(..)
        | Failure::UnsafeRepeat => Error::Unavailable,
        Failure::Binding
        | Failure::Expired
        | Failure::InvalidEvidence
        | Failure::SignInIssuerMissing
        | Failure::SignInIssuerChanged => Error::Invalid,
    }
}
async fn token(provider: &Arc<dyn TokenProvider>) -> Result<BearerToken> {
    provider.bearer_token().await.map_err(crate::no_token)
}
fn text<'a>(object: &'a Value, name: &str) -> Result<&'a str> {
    object[name]
        .as_str()
        .filter(|s| !s.trim().is_empty() && s.trim() == *s && !s.chars().any(char::is_control))
        .ok_or(Error::Invalid)
}

/// Give the template its values. One that the step may leave out and did leave
/// out is left out here too, and the template decides whether it needs it.
fn project(data: &Projection, values: &Value, reserved: &[&str]) -> Result<Value> {
    let object = values.as_object().ok_or(Error::Invalid)?;
    require(
        data.len() <= registry_flow_core::recovery::MAXIMUM_VALUES
            && object.keys().all(|name| {
                reserved.contains(&name.as_str()) || data.values().any(|v| v.as_str() == name)
            }),
    )?;
    let mut names = BTreeSet::new();
    let mut projected = serde_json::Map::new();
    for (field, source) in data {
        require(names.insert(source) && !reserved.contains(&source.as_str()))?;
        let Some(value) = object.get(source.as_str()) else {
            continue;
        };
        require(!value.is_null())?;
        projected.insert(field.to_string(), value.clone());
    }
    Ok(Value::Object(projected))
}
