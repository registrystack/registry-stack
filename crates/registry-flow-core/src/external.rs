// SPDX-License-Identifier: Apache-2.0
//! Reviewed HTTP reads. An operation owns the endpoint alias, exact settings,
//! recipient, purpose and field bounds. This mapping grants no owner authority.
use crate::{fields, problem, Diagnostic, Fields, Index, Settings, Type};
use registry_platform_yaml::{LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

/// A reviewed calculation served by a service's immutable Session deployment.
/// The full pin belongs to the reviewed export and to the operator's installation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Function {
    pub service: LocalId,
    pub handler: LocalId,
    pub bundle_digest: registry_platform_yaml::Digest,
}

impl Function {
    pub fn accepts(&self, op: &crate::Operation) -> bool {
        use crate::{Activity, Basis, Method, Protection};
        let pin = self;
        let checked = op
            .inputs
            .values()
            .all(|f| matches!(f.basis, Basis::Confirmed | Basis::Derived));
        let scalar = |f: &crate::Field| {
            !f.optional
                && f.on.is_empty()
                && f.kind == Type::Integer
                && f.minimum.is_some()
                && f.maximum.is_some()
        };
        op.activity == Activity::CallExternal
            && op.function.as_ref() == Some(pin)
            && op.native.is_none()
            && op.http.is_none()
            && op.settings.len() == 1
            && op.settings.contains_key("version")
            && op.recovery.method == Method::Read
            && op.recovery.protection == Protection::None
            && op.recovery.settlement.is_none()
            && op.inputs.values().all(scalar)
            && op.outputs.contains_key("status")
            && op.outputs.iter().all(|(name, f)| {
                (f.basis == Basis::Proposed || checked && f.basis == Basis::Derived)
                    && if name == "status" {
                        f.kind == Type::Code && f.codes.len() == 1 && !f.optional && f.on.is_empty()
                    } else {
                        scalar(f)
                    }
            })
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct HttpRead {
    method: ReadMethod,
    /// Origin-relative path. A substitution occupies one complete segment.
    pub path: String,
    /// Preserve order, including repeated names. Omit for no query.
    #[serde(default)]
    pub query: Vec<Query>,
    /// Only the read-only transport's Accept header may be supplied.
    #[serde(default)]
    pub headers: Index<Parameter>,
    /// Exact response codes and an optional default for successful responses.
    pub responses: Index<ReadResponse>,
    /// Only the worker may apply this status after exhausting its budget.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub after_budget: Option<LocalId>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
enum ReadMethod {
    #[serde(rename = "GET")]
    Get,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Query {
    pub name: String,
    pub value: Parameter,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum Parameter {
    Value(String),
    From(String),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ReadResponse {
    pub status: LocalId,
    /// A fact in the JSON body that shows that the partner itself answered.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub when: Option<HttpWhen>,
    #[serde(default)]
    pub fields: Index<MappedField>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MappedField {
    #[serde(rename = "type")]
    pub kind: Type,
    /// Select exactly one source. A pointer addresses a JSON value.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub pointer: Option<String>,
    /// One occurrence of a reviewed response header.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub header: Option<String>,
    /// The complete UTF-8 text body.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub body: Option<Body>,
    /// Narrow the declared code set for this response. Omit to inherit it.
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub codes: Option<UniqueList<LocalId>>,
}

fn present<'de, T: Deserialize<'de>, D: serde::Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Body {
    Text,
}

fn invalid(at: &str, fix: &str) -> Diagnostic {
    problem(
        "external.invalid",
        at,
        "This HTTP read is incompatible with its declared contract.",
        fix,
    )
}

fn valid_pointer(pointer: &str) -> bool {
    (pointer.is_empty() || pointer.starts_with('/'))
        && pointer.len() <= 1024
        && !pointer.chars().any(char::is_control)
        && pointer
            .split('~')
            .skip(1)
            .all(|part| part.starts_with(['0', '1']))
}

fn eligible(status: u16) -> bool {
    matches!(status, 200..=299 | 404 | 410)
}

impl HttpRead {
    /// Map only explicit absence codes. A default does not turn a denial,
    /// redirect, unavailable peer or unrecognised error into a result.
    pub fn response(&self, code: u16) -> Option<&ReadResponse> {
        if !eligible(code) {
            return None;
        }
        self.responses.get(&code.to_string()).or_else(|| {
            if (200..=299).contains(&code) {
                self.responses.get("default")
            } else {
                None
            }
        })
    }

    /// Names that can be copied out of the response, without the local status.
    pub fn mapped_fields(&self) -> impl Iterator<Item = &str> {
        self.responses
            .values()
            .flat_map(|r| r.fields.keys().map(String::as_str))
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    /// All possible outcomes, including the worker's exhaustion outcome.
    pub fn statuses(&self) -> impl Iterator<Item = &str> {
        self.responses
            .values()
            .map(|r| r.status.as_str())
            .chain(self.after_budget.iter().map(|s| s.as_str()))
            .collect::<BTreeSet<_>>()
            .into_iter()
    }

    /// The host uses the same closed projection checks as the evaluator.
    pub fn validate_values(&self, fields: &Fields, values: &Value) -> Result<(), Diagnostic> {
        fields::validate(fields, values, "http")
    }

    /// The installer checks the surrounding operation's exact setting names
    /// and values before comparing them with every invocation.
    pub fn validate_settings(&self, settings: &Settings) -> Result<(), Diagnostic> {
        if settings.iter().any(|(k, v)| {
            !crate::model::CALL_SETTINGS.contains(&k.as_str()) || !fields::selection(v)
        }) {
            return Err(invalid(
                "settings",
                "Select only supported settings with canonical values.",
            ));
        }
        Ok(())
    }

    /// Check the complete mapping before the operation can be installed.
    pub fn validate(&self, inputs: &Fields, outputs: &Fields) -> Result<(), Diagnostic> {
        let fields_ok = |fields: &Fields| {
            fields.len() <= 128
                && fields
                    .iter()
                    .all(|(name, f)| fields::field_name(name) && f.well_formed())
        };
        if !fields_ok(inputs)
            || inputs
                .values()
                .any(|f| !f.on.is_empty() || f.kind == Type::Collection)
        {
            return Err(invalid(
                "inputs",
                "Declare bounded scalar inputs without result conditions.",
            ));
        }
        self.validate_request(inputs)?;
        let status = outputs
            .get("status")
            .ok_or_else(|| invalid("outputs", "Declare a required status code."))?;
        if !fields_ok(outputs)
            || status.kind != Type::Code
            || status.optional
            || !status.on.is_empty()
            || status.codes.iter().any(|c| c.as_str() == "expired")
            || outputs.iter().any(|(name, f)| {
                name == "receipt"
                    || matches!(f.kind, Type::Collection | Type::Reference)
                    || f.on.iter().any(|c| !status.codes.contains(c))
            })
        {
            return Err(invalid(
                "outputs",
                "Declare bounded scalar results with conditions from the required status code set.",
            ));
        }
        if self.after_budget.as_ref().is_some_and(|unavailable| {
            !status.codes.contains(unavailable)
                || fields::validate(outputs, &serde_json::json!({"status":unavailable}), "http")
                    .is_err()
        }) {
            return Err(invalid(
                "http.afterBudget",
                "Reserve one declared status that requires no response fields for exhaustion.",
            ));
        }
        if self.responses.is_empty() {
            return Err(invalid("http.responses", "Map at least one HTTP response."));
        }
        for (code, response) in &self.responses {
            if code != "default"
                && !code
                    .parse::<u16>()
                    .is_ok_and(|n| eligible(n) && n.to_string() == *code)
            {
                return Err(invalid(
                    "http.responses",
                    "Use an exact success code, 404, 410 or default.",
                ));
            }
            if self.after_budget.as_ref() == Some(&response.status)
                || !status.codes.contains(&response.status)
            {
                return Err(invalid(
                    "http.responses",
                    "Select a declared status distinct from the exhaustion status.",
                ));
            }
            response.validate(outputs, code)?;
        }
        if self.statuses().count() != status.codes.len() {
            return Err(invalid(
                "outputs.status.codes",
                "Declare exactly the mapped response statuses and the optional exhaustion status.",
            ));
        }
        Ok(())
    }

    fn validate_request(&self, inputs: &Fields) -> Result<(), Diagnostic> {
        let request_error = || {
            invalid("http.path","Use an origin-relative path with literal segments or one required input in braces per segment.")
        };
        let path = self.path.strip_prefix('/').ok_or_else(request_error)?;
        if self.path.len() > 4096 {
            return Err(request_error());
        }
        if !path.is_empty() {
            for part in path.split('/') {
                if let Some(field) = path_input(part) {
                    if inputs.get(field).is_none_or(|f| f.optional) {
                        return Err(request_error());
                    }
                } else if matches!(part, "" | "." | "..")
                    || !part.bytes().all(|c| {
                        c.is_ascii_alphanumeric() || matches!(c, b'-' | b'_' | b'.' | b'~')
                    })
                {
                    return Err(request_error());
                }
            }
        }
        if self.query.len() > 32
            || self.query.iter().any(|q| {
                q.name.is_empty()
                    || q.name.len() > 128
                    || q.name.chars().any(char::is_control)
                    || match &q.value {
                        Parameter::Value(v) => v.len() > 4096 || v.chars().any(char::is_control),
                        Parameter::From(name) => !inputs.contains_key(name),
                    }
            })
        {
            return Err(invalid(
                "http.query",
                "Supply up to 32 ordered query entries with a literal or a declared input.",
            ));
        }
        if self.headers.iter().any(|(name, param)| {
            name != "Accept"
                || match param {
                    Parameter::Value(v) => !valid_accept(v),
                    Parameter::From(k) => inputs
                        .get(k)
                        .is_none_or(|f| f.optional || f.kind != Type::String),
                }
        }) {
            return Err(invalid(
                "http.headers",
                "Use only Accept with a media type or a required text input.",
            ));
        }
        Ok(())
    }
}

/// Extract the input name from a whole path segment, without decoding it.
pub fn path_input(segment: &str) -> Option<&str> {
    segment.strip_prefix('{')?.strip_suffix('}')
}

/// Only a reviewed media type is sent, without any additional parameters.
pub fn valid_accept(value: &str) -> bool {
    matches!(value, "application/json" | "text/plain" | "*/*")
}

impl ReadResponse {
    fn validate(&self, outputs: &Fields, code: &str) -> Result<(), Diagnostic> {
        let error = || {
            invalid("http.responses","Map each required field for this status from one compatible JSON pointer, response header or text body.")
        };
        let active = |f: &crate::Field| f.on.is_empty() || f.on.contains(&self.status);
        if outputs.iter().any(|(key, f)| {
            key != "status" && active(f) && !f.optional && !self.fields.contains_key(key)
        }) {
            return Err(error());
        }
        let mut headers = BTreeSet::new();
        let mut text = false;
        let mut json = self.when.is_some();
        if self.when.as_ref().is_some_and(|w| !w.valid()) {
            return Err(error());
        }
        for (name, mapped) in &self.fields {
            let field = outputs.get(name).ok_or_else(error)?;
            if name == "status"
                || !active(field)
                || field.kind != mapped.kind
                || mapped.codes.as_ref().is_some_and(|codes| {
                    codes.is_empty() || codes.iter().any(|c| !field.codes.contains(c))
                })
            {
                return Err(error());
            }
            match (&mapped.pointer, &mapped.header, &mapped.body) {
                (Some(p), None, None) if valid_pointer(p) => json = true,
                (None, Some(h), None)
                    if !h.is_empty()
                        && h.len() <= 128
                        && h.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                        && headers.insert(h.to_ascii_lowercase()) => {}
                (None, None, Some(Body::Text)) if !text => text = true,
                _ => return Err(error()),
            }
            if mapped.pointer.is_none() && matches!(mapped.kind, Type::Boolean | Type::Integer) {
                return Err(error());
            }
        }
        if (text && json) || (matches!(code, "204" | "205") && (text || json)) || headers.len() > 32
        {
            return Err(error());
        }
        Ok(())
    }
}

/// Told to the author of a mapping and to its approver.
pub const UNPROVEN_REFUSAL: &str =
    "A server in between, or a wrong address, can give the same answer. The step then takes the mapped status for true.";

impl crate::Operation {
    /// What the approver has to know about the refusals of a read.
    pub fn unproven_note(&self) -> Option<String> {
        let codes = self.unproven_refusals();
        (!codes.is_empty()).then(|| {
            format!(
                "the answer {} counts without any proof that the partner gave it. {UNPROVEN_REFUSAL}",
                codes.join(" and ")
            )
        })
    }

    /// The refusals, for example a 404, that a read takes for a fact although
    /// nothing in the answer has to come from the partner.
    pub fn unproven_refusals(&self) -> Vec<&str> {
        let refusal = |code: &str| code.starts_with('4');
        let required = |name: &str| self.outputs.get(name).is_some_and(|f| !f.optional);
        match self.http.as_ref() {
            Some(Http::Fixed(read)) => read
                .responses
                .iter()
                .filter(|(code, r)| {
                    refusal(code)
                        && r.when.is_none()
                        && !r.fields.iter().any(|(name, f)| {
                            (f.pointer.is_some() || f.body.is_some()) && required(name)
                        })
                })
                .map(|(code, _)| code.as_str())
                .collect(),
            Some(Http::Direct(mapping)) if mapping.effect == Effect::Read => mapping
                .responses
                .iter()
                .filter(|(code, r)| {
                    refusal(code)
                        && r.when.is_none()
                        && !r
                            .fields
                            .values()
                            .any(|f| (f.pointer.is_some() || f.body.is_some()) && !f.optional)
                })
                .map(|(code, _)| code.as_str())
                .collect(),
            _ => Vec::new(),
        }
    }
}

mod direct;
pub use direct::*;
