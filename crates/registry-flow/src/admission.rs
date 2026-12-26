// SPDX-License-Identifier: Apache-2.0
//! Admission evidence is held in the protected ledger. It never travels
//! through an orchestration input, signal or activity receipt.

use crate::{model::digest, Error, Result};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

/// Original issuer and subject after token verification. The client ID
/// alone does not establish the subject on whose behalf a call was made.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerifiedCaller {
    pub issuer: String,
    pub subject: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct VerifiedEvent {
    pub source: String,
    pub event_id: String,
    pub event_type: String,
    pub schema: String,
    pub object_type: String,
    pub reference: String,
    pub revision: i64,
    pub digest: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub action_id: Option<String>,
}

/// The provider contract for a document request. Contact resolution
/// requires the issuing service's immutable binding to the caller.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DocumentStart {
    pub application: String,
    pub name: String,
    #[serde(deserialize_with = "opaque")]
    pub recipient: String,
    #[serde(deserialize_with = "opaque")]
    pub contact: String,
}

fn opaque<'de, D: serde::Deserializer<'de>>(d: D) -> std::result::Result<String, D::Error> {
    let value = String::deserialize(d)?;
    if value.len() > 512
        || !value.bytes().any(|b| b.is_ascii_alphabetic())
        || value
            .bytes()
            .any(|b| !b.is_ascii_alphanumeric() && !b"-_:.~/".contains(&b))
        || ["tel:", "mailto:", "sms:", "http:", "https:"]
            .iter()
            .any(|prefix| value.to_ascii_lowercase().starts_with(prefix))
    {
        return Err(serde::de::Error::custom("expected an opaque reference"));
    }
    Ok(value)
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields, tag = "kind", rename_all = "camelCase")]
pub(crate) enum Producer {
    Machine { caller: VerifiedCaller },
    Hook { event: VerifiedEvent },
}

impl Producer {
    pub(crate) fn protect(&self, input: &Value, target: &mut Value) -> Result<()> {
        match self {
            Self::Machine { caller } => {
                target["caller"] = serde_json::to_value(caller)?;
                if ["application", "name", "recipient", "contact"]
                    .iter()
                    .all(|k| input.get(k).is_some())
                {
                    let start: DocumentStart = serde_json::from_value(input.clone())?;
                    target["start"] = serde_json::to_value(start)?;
                }
            }
            Self::Hook { event } => target["producer"] = serde_json::to_value(event)?,
        }
        Ok(())
    }
}

pub(crate) fn protected_digest(input: &Value, producer: Option<&Value>) -> Result<String> {
    match producer {
        Some(origin) => digest(&json!({"input":input,"producer":origin})),
        None => digest(input),
    }
}

pub(crate) fn restore(
    input: &Value,
    producer: Option<Value>,
    expected: &str,
) -> Result<Option<Producer>> {
    if protected_digest(input, producer.as_ref())? != expected {
        return Err(Error::Incompatible);
    }
    producer
        .map(serde_json::from_value)
        .transpose()
        .map_err(Into::into)
}
