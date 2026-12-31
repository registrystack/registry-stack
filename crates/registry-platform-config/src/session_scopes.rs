// SPDX-License-Identifier: Apache-2.0

//! External sign-in scope configuration shared by Session and issuer tooling.

use std::{collections::BTreeMap, fmt};

use registry_platform_yaml::{Invalid, UniqueList};
use serde::de::{
    self,
    value::{MapAccessDeserializer, SeqAccessDeserializer},
    MapAccess, SeqAccess, Visitor,
};
use serde::{Deserialize, Deserializer};

use crate::{identity_facts::valid_scope_token, session_functions::ResourceUri};

const MAXIMUM_SCOPE_BYTES: usize = 512;
const MAXIMUM_SCOPES: usize = 16;

/// One RFC 6749 scope token, retained exactly as written.
#[derive(Clone, Debug, Eq, Hash, PartialEq, serde::Serialize)]
pub struct ScopeToken(String);

impl ScopeToken {
    pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
        let text = text.into();
        if text.len() <= MAXIMUM_SCOPE_BYTES && valid_scope_token(&text) {
            Ok(Self(text))
        } else {
            Err(Invalid::expected(
                "an RFC 6749 scope token of 1 to 512 printable ASCII characters, without spaces, quotes, or backslashes",
                "Write the scope as one token, exactly as the authorization server issues it.",
            ))
        }
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ScopeToken {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(Invalid::into_error)
    }
}

/// The resource and permission that prove one human role.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, serde::Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PersonRole {
    pub audience: ResourceUri,
    pub scope: ScopeToken,
}

impl PersonRole {
    /// Standard sign-in scopes never establish a service role.
    pub fn standard_scope(scope: &str) -> bool {
        matches!(
            scope,
            "openid" | "profile" | "email" | "address" | "phone" | "roles" | "offline_access"
        )
    }
}

/// A bounded set of requested scopes, in authored order.
#[derive(Clone, Debug)]
pub struct ScopeList(UniqueList<ScopeToken>);

impl ScopeList {
    pub fn as_slice(&self) -> &[ScopeToken] {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ScopeList {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let list = UniqueList::deserialize(deserializer)?;
        if list.len() > MAXIMUM_SCOPES {
            return Err(de::Error::invalid_length(list.len(), &"0 to 16 items"));
        }
        Ok(Self(list))
    }
}

/// One common request or an exhaustive map of requests for admitted audiences.
#[derive(Clone, Debug)]
pub enum ProductTokenScopes {
    All(ScopeList),
    ByAudience(BTreeMap<ResourceUri, ScopeList>),
}

#[derive(Clone, Copy, Debug)]
pub enum ScopeAudienceMismatch<'a> {
    Unknown(&'a str),
    Missing(&'a str),
}

impl ScopeAudienceMismatch<'_> {
    pub fn diagnostic_details(self) -> (&'static str, String, &'static str) {
        match self {
            Self::Unknown(audience) => (
                "platform.session-runtime.unknown-product-scope-audience",
                format!("this sign-in kind does not admit the audience {audience}"),
                "Remove the audience from this scope map.",
            ),
            Self::Missing(audience) => (
                "platform.session-runtime.missing-product-scope-audience",
                format!("the scope map must name the admitted audience {audience}"),
                "Add the scope list for this audience. Use [] to request no scopes.",
            ),
        }
    }
}

impl ProductTokenScopes {
    /// Resolve the exact list for an already admitted audience. A missing map
    /// entry has no fallback.
    pub fn for_audience(&self, audience: &str) -> Option<&[ScopeToken]> {
        match self {
            Self::All(list) => Some(list.as_slice()),
            Self::ByAudience(map) => map
                .iter()
                .find(|(key, _)| key.as_str() == audience)
                .map(|(_, list)| list.as_slice()),
        }
    }

    pub fn audience_mismatches<'a>(
        &'a self,
        admitted: &[&'a str],
    ) -> Vec<ScopeAudienceMismatch<'a>> {
        let Self::ByAudience(map) = self else {
            return Vec::new();
        };
        map.keys()
            .map(ResourceUri::as_str)
            .filter(|key| !admitted.contains(key))
            .map(ScopeAudienceMismatch::Unknown)
            .chain(
                admitted
                    .iter()
                    .copied()
                    .filter(|key| self.for_audience(key).is_none())
                    .map(ScopeAudienceMismatch::Missing),
            )
            .collect()
    }

    pub fn requests_scopes(&self) -> bool {
        match self {
            Self::All(list) => !list.as_slice().is_empty(),
            Self::ByAudience(map) => map.values().any(|list| !list.as_slice().is_empty()),
        }
    }
}

impl<'de> Deserialize<'de> for ProductTokenScopes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ScopesVisitor;

        impl<'de> Visitor<'de> for ScopesVisitor {
            type Value = ProductTokenScopes;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a list of scopes or a mapping of audience URIs to scope lists")
            }

            fn visit_seq<A: SeqAccess<'de>>(self, seq: A) -> Result<Self::Value, A::Error> {
                ScopeList::deserialize(SeqAccessDeserializer::new(seq)).map(ProductTokenScopes::All)
            }

            fn visit_map<A: MapAccess<'de>>(self, map: A) -> Result<Self::Value, A::Error> {
                BTreeMap::deserialize(MapAccessDeserializer::new(map))
                    .map(ProductTokenScopes::ByAudience)
            }
        }

        deserializer.deserialize_any(ScopesVisitor)
    }
}

#[cfg(feature = "schema")]
mod schema {
    use registry_platform_yaml::ExternalId;
    use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};

    use super::{ProductTokenScopes, ResourceUri, ScopeList, ScopeToken};
    use super::{MAXIMUM_SCOPES, MAXIMUM_SCOPE_BYTES};

    impl JsonSchema for ScopeToken {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            "ScopeToken".into()
        }

        fn json_schema(_: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "type": "string",
                "minLength": 1,
                "maxLength": MAXIMUM_SCOPE_BYTES,
                "pattern": "^[!#-\\[\\]-~]+$",
            })
        }
    }

    impl JsonSchema for ScopeList {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            "ScopeList".into()
        }

        fn json_schema(generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "type": "array",
                "items": generator.subschema_for::<ScopeToken>(),
                "maxItems": MAXIMUM_SCOPES,
                "uniqueItems": true,
            })
        }
    }

    impl JsonSchema for ProductTokenScopes {
        fn schema_name() -> std::borrow::Cow<'static, str> {
            "ProductTokenScopes".into()
        }

        fn json_schema(generator: &mut SchemaGenerator) -> Schema {
            let list = ScopeList::json_schema(generator);
            let mut audience = generator.subschema_for::<ExternalId>();
            audience.insert(
                "allOf".into(),
                serde_json::json!([generator.subschema_for::<ResourceUri>()]),
            );
            json_schema!({
                "description": "A scope list shared by every admitted audience, or a map with one scope list for each admitted audience, including any Casework source audience. An empty list omits the scope parameter.",
                "oneOf": [
                    list,
                    {
                        "type": "object",
                        "minProperties": 1,
                        "maxProperties": 4,
                        "propertyNames": audience,
                        "additionalProperties": list,
                    },
                ],
            })
        }
    }
}
