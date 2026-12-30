// SPDX-License-Identifier: Apache-2.0
//! Direct requests carry data, never a service grant. The installer binds
//! the reviewed mapping to a peer, a credential policy and recovery proof.
use super::{path_input, present, valid_pointer, Body};
use crate::{
    fields, problem, Basis, Checked, Diagnostic, Field, Fields, Index, Method, Protection,
    Recovery, Settlement, Type,
};
use registry_platform_yaml::{shape_union, BoundedU32, DataLiteral, LocalId, UniqueList};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::BTreeSet;

mod render;
mod response;
pub use render::{PartValue, Payload, Rendered};
pub use response::{HttpField, HttpResponse, HttpWhen};

fn error(at: &str, fix: &str) -> Diagnostic {
    problem(
        "external.mapping",
        at,
        "The HTTP mapping is outside its declared contract.",
        fix,
    )
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Destination {
    #[default]
    Fixed,
    Unrestricted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Effect {
    Read,
    Write,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "HttpSource")
)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub enum Source {
    From(String),
    Value(#[cfg_attr(feature = "schema", schemars(schema_with = "literal_schema"))] DataLiteral),
}

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum HttpMethod {
    Literal(String),
    Mapped(Source),
}
shape_union!(HttpMethod { scalar => Literal, mapping => Mapped });

#[derive(Clone, Debug, Serialize)]
#[cfg_attr(
    feature = "schema",
    derive(schemars::JsonSchema),
    schemars(rename = "HttpHeader")
)]
#[serde(untagged)]
pub enum Header {
    One(Source),
    Many(Vec<Source>),
}
shape_union!(Header { mapping => One, list => Many });

impl Header {
    pub fn sources(&self) -> &[Source] {
        match self {
            Self::One(s) => std::slice::from_ref(s),
            Self::Many(s) => s,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct HttpParameter {
    pub name: String,
    pub value: Source,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpPart {
    pub name: String,
    pub media_type: String,
    pub source: Source,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub enum HttpBody {
    Json(Index<Source>),
    Form(Vec<HttpParameter>),
    Text(Source),
    File(Source),
    Multipart(Vec<HttpPart>),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct HttpLimits {
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub connect_timeout_milliseconds: Option<BoundedU32<1, 60000>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub attempt_timeout_milliseconds: Option<BoundedU32<1, 60000>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_request_bytes: Option<BoundedU32<1, 1048576>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_response_bytes: Option<BoundedU32<1, 1048576>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_redirects: Option<BoundedU32<0, 5>>,
    #[serde(
        default,
        deserialize_with = "present",
        skip_serializing_if = "Option::is_none"
    )]
    pub maximum_requests_per_minute: Option<BoundedU32<1, 60000>>,
}

// Let the platform reader select the closed variant before decoding its
// fields, so a nested failure retains the original source location.
#[derive(Clone, Debug, Deserialize)]
#[serde(remote = "Self", rename_all = "kebab-case")]
pub enum Http {
    #[serde(rename = "fixed-read")]
    Fixed(super::HttpRead),
    Direct(Box<HttpMapping>),
}
registry_platform_yaml::tagged_union!(Http);

impl Serialize for Http {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        #[serde(tag = "type", rename_all = "kebab-case")]
        enum Wire<'a> {
            FixedRead(&'a super::HttpRead),
            Direct(&'a HttpMapping),
        }
        match self {
            Self::Fixed(read) => Wire::FixedRead(read),
            Self::Direct(mapping) => Wire::Direct(mapping),
        }
        .serialize(serializer)
    }
}

impl Http {
    pub fn after_budget(&self) -> Option<&LocalId> {
        match self {
            Self::Fixed(read) => read.after_budget.as_ref(),
            Self::Direct(mapping) => mapping.after_budget.as_ref(),
        }
    }

    /// Whether this status is a clear statement of the other system. A 404
    /// also hides what the caller may not see, and nobody made the statement
    /// that is recorded after the last attempt.
    pub fn states(&self, status: &str) -> bool {
        let clear = |code: &str| code.starts_with('2') || matches!(code, "default" | "410");
        let stated = match self {
            Self::Fixed(read) => read
                .responses
                .iter()
                .all(|(code, r)| r.status.as_str() != status || clear(code)),
            Self::Direct(mapping) => mapping
                .responses
                .iter()
                .all(|(code, r)| r.status.as_str() != status || r.when.is_some() || clear(code)),
        };
        stated && self.after_budget().is_none_or(|s| s.as_str() != status)
    }
}
impl crate::Operation {
    pub fn direct_http(&self) -> Option<&HttpMapping> {
        match self.http.as_ref()? {
            Http::Direct(mapping) => Some(mapping),
            _ => None,
        }
    }
    pub fn fixed_read(&self) -> Option<&super::HttpRead> {
        match self.http.as_ref()? {
            Http::Fixed(read) => Some(read),
            _ => None,
        }
    }
}

// Both documents have a flat, closed shape. Derive their readers from one
// list so the platform reader keeps source positions even on a nested error.
macro_rules! contracts {
    ($($(#[$attr:meta])* $name:ident: $ty:ty),* $(,)?) => {
        #[derive(Clone, Debug, Serialize, Deserialize)]
        #[cfg_attr(feature="schema", derive(schemars::JsonSchema))]
        #[serde(rename_all="camelCase",deny_unknown_fields)]
        pub struct HttpRequest {
            pub connection: LocalId,
            pub inputs: Fields,
            pub recovery: Recovery,
            pub effect: Effect,
            $($(#[$attr])* pub $name: $ty,)*
        }
        #[derive(Clone, Debug, Serialize, Deserialize)]
        #[cfg_attr(feature="schema", derive(schemars::JsonSchema))]
        #[serde(rename_all="camelCase",deny_unknown_fields)]
        pub struct HttpMapping {
            pub effect: Effect,
            $($(#[$attr])* pub $name: $ty,)*
        }

        impl HttpRequest {
            pub fn mapping(&self) -> HttpMapping {
                HttpMapping { effect:self.effect, $($name:self.$name.clone(),)* }
            }
        }
    };
}

contracts! {
    #[serde(default)]
    destination: Destination,
    #[serde(default, deserialize_with="present", skip_serializing_if="Option::is_none")]
    path: Option<String>,
    #[serde(default, deserialize_with="present", skip_serializing_if="Option::is_none")]
    url: Option<Source>,
    method: HttpMethod,
    #[serde(default)]
    headers: Index<Header>,
    #[serde(default)]
    query: Vec<HttpParameter>,
    #[serde(default, deserialize_with="present", skip_serializing_if="Option::is_none")]
    body: Option<HttpBody>,
    #[serde(default, deserialize_with="present", skip_serializing_if="Option::is_none")]
    media_type: Option<String>,
    responses: Index<HttpResponse>,
    #[serde(default, deserialize_with="present", skip_serializing_if="Option::is_none")]
    after_budget: Option<LocalId>,
    #[serde(default, deserialize_with="present", skip_serializing_if="Option::is_none")]
    limits: Option<HttpLimits>,
}

impl HttpRequest {
    /// Returns only proposed data, including the routing status.
    pub fn validate(&self) -> Checked<Fields> {
        let mapping = self.mapping();
        mapping.check_request(&self.inputs, &self.recovery)?;
        mapping.outputs()
    }
}

fn token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 128
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// The installed proof policy uses the same JSON Pointer grammar as mappings.
pub fn valid_http_pointer(pointer: &str) -> bool {
    valid_pointer(pointer)
}

pub fn application_method(s: &str) -> bool {
    s.len() <= 32
        && token(s)
        && s.as_bytes()[0].is_ascii_alphabetic()
        && !matches!(
            s.to_ascii_uppercase().as_str(),
            "CONNECT" | "TRACE" | "TRACK" | "PRI" | "UPGRADE"
        )
}

fn safe_name(s: &str) -> bool {
    let lower = s.to_ascii_lowercase();
    !matches!(
        lower.as_str(),
        "host"
            | "cookie"
            | "set-cookie"
            | "authorization"
            | "proxy-authorization"
            | "connection"
            | "content-length"
            | "transfer-encoding"
            | "keep-alive"
            | "via"
            | "forwarded"
            | "upgrade"
            | "te"
            | "trailer"
            | "expect"
            | "accept-encoding"
            | "x-method-override"
            | "x-http-method"
            | "x-http-method-override"
            | "x-flow-request-digest"
            | "x-api-key"
            | "api-key"
            | "x-auth-token"
            | "x-access-token"
            | "www-authenticate"
            | "authentication-info"
            | "http2-settings"
            | "x-original-url"
            | "x-rewrite-url"
    ) && !lower.starts_with("x-forwarded-")
        && !lower.starts_with("proxy-")
        && !lower.starts_with("sec-")
}

// HTTP mappings and response conditions use a narrower domain than
// record comparisons. Keep this in step with valid_literal below.
#[cfg(feature = "schema")]
fn literal_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "anyOf": [
            {"type": "boolean"},
            {"type": "integer", "minimum": -9007199254740991i64, "maximum": 9007199254740991i64},
            {"type": "string", "maxLength": 65536, "description": "At most 65536 UTF-8 bytes."}
        ]
    })
}

fn valid_literal(v: &DataLiteral) -> bool {
    match v {
        DataLiteral::Null => false,
        DataLiteral::Boolean(_) => true,
        DataLiteral::String(v) => v.len() <= 65536,
        DataLiteral::Number(n) => n
            .as_i64()
            .is_some_and(|x| x.unsigned_abs() <= 9_007_199_254_740_991),
    }
}

fn file(f: &Field) -> bool {
    f.kind == Type::Reference && f.resource.is_some()
}

impl Source {
    fn valid(&self, inputs: &Fields, required: bool) -> bool {
        match self {
            Self::From(k) => {
                k == "operationKey"
                    || inputs
                        .get(k)
                        .is_some_and(|f| !file(f) && (!required || !f.optional))
            }
            Self::Value(v) => valid_literal(v),
        }
    }
    fn text(&self, inputs: &Fields, max: u32) -> bool {
        match self {
            Self::From(k) => inputs.get(k).is_some_and(|f| {
                !f.optional
                    && f.kind == Type::String
                    && f.maximum_length.is_some_and(|n| n.get() <= max)
            }),
            Self::Value(DataLiteral::String(v)) => {
                !v.is_empty() && v.len() <= max as usize && !v.chars().any(char::is_control)
            }
            _ => false,
        }
    }
    fn is_key(&self) -> bool {
        matches!(self,Self::From(k) if k=="operationKey")
    }
    fn file_input<'a>(&'a self, inputs: &Fields) -> Option<&'a str> {
        let Self::From(k) = self else { return None };
        inputs
            .get(k)
            .filter(|f| file(f) && !f.optional && f.basis == Basis::Confirmed)
            .map(|_| k.as_str())
    }
}

fn media(s: &str) -> bool {
    s.split_once('/')
        .is_some_and(|(a, b)| token(a) && token(b) && !s.contains('*'))
}

fn parameters(items: &[HttpParameter], inputs: &Fields) -> bool {
    items.len() <= 32
        && items.iter().all(|p| {
            !p.name.is_empty()
                && p.name.len() <= 128
                && !p.name.chars().any(char::is_control)
                && safe_name(&p.name)
                && p.value.valid(inputs, false)
        })
}

pub fn valid_http_path(path: &str, inputs: &Fields) -> bool {
    path == "/"
        || path.len() <= 4096
            && path.strip_prefix('/').is_some_and(|raw| {
                raw.split('/').all(|segment| {
                    if let Some(k) = path_input(segment) {
                        k == "operationKey"
                            || inputs.get(k).is_some_and(|f| !f.optional && !file(f))
                    } else {
                        !matches!(segment, "" | "." | "..")
                            && segment
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b"-_.~".contains(&b))
                    }
                })
            })
}

impl HttpMapping {
    pub fn validate(&self, inputs: &Fields, outputs: &Fields, recovery: &Recovery) -> Checked<()> {
        self.check_request(inputs, recovery)?;
        self.check_outputs(outputs)
    }

    /// The host revalidates the full projection after checking its proof.
    pub fn validate_values(&self, fields: &Fields, values: &Value) -> Checked<()> {
        fields::validate(fields, values, "http")
    }

    pub fn file_inputs<'a>(&'a self, inputs: &'a Fields) -> impl Iterator<Item = &'a str> {
        let mut files = BTreeSet::new();
        match self.body.as_ref() {
            Some(HttpBody::File(source)) => files.extend(source.file_input(inputs)),
            Some(HttpBody::Multipart(items)) => {
                files.extend(items.iter().filter_map(|p| p.source.file_input(inputs)))
            }
            _ => {}
        }
        files.into_iter()
    }

    fn carries_key(&self) -> bool {
        self.path
            .as_deref()
            .is_some_and(|p| p.split('/').any(|s| path_input(s) == Some("operationKey")))
            || self.query.iter().any(|q| q.value.is_key())
            || self
                .headers
                .values()
                .flat_map(Header::sources)
                .any(Source::is_key)
            || match &self.body {
                Some(HttpBody::Json(items)) => items.values().any(Source::is_key),
                Some(HttpBody::Text(s)) => s.is_key(),
                Some(HttpBody::Form(items)) => items.iter().any(|p| p.value.is_key()),
                Some(HttpBody::Multipart(items)) => items.iter().any(|p| p.source.is_key()),
                _ => false,
            }
    }

    fn check_request(&self, inputs: &Fields, r: &Recovery) -> Checked<()> {
        if inputs.len() > 128
            || inputs.iter().any(|(name, f)| {
                name == "operationKey"
                    || !fields::field_name(name)
                    || !f.well_formed()
                    || !f.on.is_empty()
                    || f.kind == Type::Collection
            })
        {
            return Err(error(
                "http.inputs",
                "Declare bounded inputs and reserve operationKey for the worker.",
            ));
        }
        match (self.destination, &self.path, &self.url) {
            (Destination::Fixed, Some(p), None) if valid_http_path(p, inputs) => {}
            (Destination::Unrestricted, None, Some(s)) if s.text(inputs, 4096) => {}
            _ => return Err(error(
                "http.destination",
                "Use a fixed path or an explicit unrestricted URL from a required, bounded source.",
            )),
        }
        let method = match &self.method {
            HttpMethod::Literal(s) | HttpMethod::Mapped(Source::Value(DataLiteral::String(s))) => {
                application_method(s)
            }
            HttpMethod::Mapped(s @ Source::From(_)) => s.text(inputs, 32),
            _ => false,
        };
        if !method || !parameters(&self.query, inputs) {
            return Err(error(
                "http.method",
                "Use a bounded application method and up to 32 ordered query pairs.",
            ));
        }
        let mut names = BTreeSet::new();
        if self.headers.values().map(|h|h.sources().len()).sum::<usize>()>32 ||
            self.headers.iter().any(|(name,h)| !token(name)|| !safe_name(name) || name.eq_ignore_ascii_case("content-type")
                || !names.insert(name.to_ascii_lowercase()) || h.sources().is_empty()
                || h.sources().iter().any(|s|!s.valid(inputs,true) || matches!(s, Source::Value(DataLiteral::String(v)) if !render::header_value(v)))) {
            return Err(error("http.headers","Select distinct ordinary headers with one or more bounded, required values."));
        }
        let valid = match (&self.body, self.media_type.as_deref()) {
            (None, None) => true,
            (Some(HttpBody::Json(map)), Some("application/json")) => {
                !map.is_empty()
                    && map.len() <= 128
                    && map.iter().all(|(p, s)| {
                        valid_pointer(p)
                            && p.matches('/').count() <= 32
                            && s.valid(inputs, false)
                            && !p.match_indices('/').any(|(i, _)| map.contains_key(&p[..i]))
                    })
            }
            (Some(HttpBody::Form(items)), Some("application/x-www-form-urlencoded")) => {
                !items.is_empty() && parameters(items, inputs)
            }
            (Some(HttpBody::Text(s)), Some(t)) => {
                media(t) && t.starts_with("text/") && s.valid(inputs, true)
            }
            (Some(HttpBody::File(s)), Some(t)) => media(t) && s.file_input(inputs).is_some(),
            (Some(HttpBody::Multipart(items)), Some("multipart/form-data")) => {
                !items.is_empty()
                    && items.len() <= 32
                    && items.iter().all(|p| {
                        token(&p.name)
                            && media(&p.media_type)
                            && (p.source.file_input(inputs).is_some()
                                || p.source.valid(inputs, true))
                    })
            }
            _ => false,
        };
        if !valid
            || self.body.is_some()
                && self
                    .method
                    .literal()
                    .is_some_and(|s| matches!(s, "GET" | "HEAD"))
        {
            return Err(error("http.body","Match body and mediaType. Use disjoint JSON pointers or ordered parts and declared sources."));
        }
        let checked = match (self.effect, r.method, r.protection, r.settlement) {
            (Effect::Read, Method::Read, Protection::None, None) => true,
            (
                Effect::Write,
                Method::Lookup,
                Protection::BusinessKey | Protection::None,
                Some(Settlement::ByKey),
            ) => {
                self.carries_key()
                    && (r.protection == Protection::BusinessKey || r.maximum_attempts.get() == 1)
            }
            (Effect::Write, Method::Reconcile, Protection::None, Some(Settlement::Manual)) => {
                r.maximum_attempts.get() == 1
            }
            _ => false,
        };
        if !checked
            || r.window_seconds > r.evidence_seconds
            || (r.maximum_attempts.get() - 1) * r.retry_delay_seconds.get()
                >= r.window_seconds.get()
            || r.reconciliation_interval_seconds
                .is_some_and(|n| r.method != Method::Lookup || n.get() >= r.window_seconds.get())
            || self
                .after_budget
                .as_ref()
                .is_some_and(|s| self.effect != Effect::Read || s.as_str() != "not-checked")
        {
            return Err(error("http.recovery","Use read/none, a by-key lookup with the original operation key, or single-attempt manual reconciliation."));
        }
        Ok(())
    }
}

impl HttpMethod {
    pub fn literal(&self) -> Option<&str> {
        match self {
            Self::Literal(s) | Self::Mapped(Source::Value(DataLiteral::String(s))) => Some(s),
            _ => None,
        }
    }
}
