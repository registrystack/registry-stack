// SPDX-License-Identifier: Apache-2.0

//! The settings of one Base Registry Engine binding.
//!
//! `registry` and `exchange` configure the outbound half: the deployment the
//! gateway acts on, and its own client identity at the authorization server.
//! `service` is what a citizen is told, and the registry entities the tools
//! work over. The program that serves the binding owns the rest of its runtime
//! file. Every credential is a `secret:env/` or `secret:file/` reference,
//! never inline text.

use registry_mcp_edge::config::bounded_restricting_list;
pub use registry_mcp_edge::config::{ExchangeConfig, ResourceUri, ScopeToken};
use registry_platform_config::{
    DevelopmentClass, DevelopmentOnlyRefused, DevelopmentSetting, DevelopmentWitness, FoundSetting,
    Gated, SettingOrigin,
};
use registry_platform_yaml::{BoundedU64, Invalid, LocalId, UniqueList, Url};
use serde::{Deserialize, Deserializer};

/// The most characters a citizen-facing service text may hold.
const MAXIMUM_SERVICE_TEXT_CHARS: usize = 4096;
/// The shortest and longest wait for one registry call.
const MINIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 100;
const MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS: u64 = 120_000;

/// The outbound half: the registry the gateway acts on.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct RegistryConfig {
    /// The registry deployment's base URL. An https URL with no query or
    /// fragment; plain HTTP is accepted on loopback in both postures.
    pub base_url: Url,
    /// The standing agent access profile every call names.
    pub access_profile: LocalId,
    /// The registry's token audience, requested as the exchange resource.
    pub audience: ResourceUri,
    /// The scopes requested for the delegated registry token.
    #[serde(deserialize_with = "bounded_restricting_list")]
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 128)))]
    pub scopes: UniqueList<ScopeToken>,
    /// How long one registry call may take before it is abandoned, in
    /// milliseconds.
    #[serde(default = "default_attempt_timeout")]
    pub attempt_timeout_milliseconds:
        BoundedU64<MINIMUM_ATTEMPT_TIMEOUT_MILLISECONDS, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS>,
}

fn default_attempt_timeout(
) -> BoundedU64<MINIMUM_ATTEMPT_TIMEOUT_MILLISECONDS, MAXIMUM_ATTEMPT_TIMEOUT_MILLISECONDS> {
    BoundedU64::new(10_000).expect("the default attempt timeout is within its bounds")
}

/// The authored service a citizen is told about, and the registry entities
/// its tools work over.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceConfig {
    pub name: ServiceText,
    pub description: ServiceText,
    /// What the citizen is told about the data the chat host will see.
    pub disclosure: ServiceText,
    pub details: DetailsConfig,
    pub application: ApplicationConfig,
    /// The citizen-facing review page; an application is reviewed and
    /// submitted there, never through the chat host. The review page's
    /// `publicOrigin`, with no path, query, or fragment. Plain HTTP requires
    /// declared development posture.
    #[cfg_attr(feature = "schema", schemars(extend("x-registry-development-only" = ["breg.posture.review-http-public-origin"])))]
    #[cfg_attr(feature = "schema", schemars(with = "Url"))]
    review_base_url: CheckedReviewOrigin,
}

static HTTP_REVIEW_ORIGIN: DevelopmentSetting = DevelopmentSetting {
    code: "breg.posture.review-http-public-origin",
    key: "reviewBaseUrl",
    summary: "The review base URL is plain http",
    production: "Use an https review base URL.",
};

/// The review page origin published in review links. Plain http is
/// development-only on every host.
#[derive(Clone, Debug, Deserialize)]
#[serde(transparent)]
struct ReviewOrigin(Url);

impl DevelopmentClass for ReviewOrigin {
    const SETTINGS: &'static [&'static DevelopmentSetting] = &[&HTTP_REVIEW_ORIGIN];

    fn development_setting(&self) -> Option<&'static DevelopmentSetting> {
        (self.0.to_url().scheme() == "http").then_some(&HTTP_REVIEW_ORIGIN)
    }
}

/// The URL stays gated for outbound use. Offline validation needs only
/// whether its path, query, and fragment have the shape of an origin.
#[derive(Clone, Debug)]
struct CheckedReviewOrigin {
    url: Gated<ReviewOrigin>,
    has_path: bool,
    has_query_or_fragment: bool,
}

impl<'de> Deserialize<'de> for CheckedReviewOrigin {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ReadOrigin;

        impl<'de> serde::de::Visitor<'de> for ReadOrigin {
            type Value = CheckedReviewOrigin;

            fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                formatter.write_str("a review URL")
            }

            fn visit_newtype_struct<D: serde::Deserializer<'de>>(
                self,
                deserializer: D,
            ) -> Result<Self::Value, D::Error> {
                let authored = Url::deserialize(deserializer)?;
                let parsed = authored.to_url();
                // Keep the loader's source location active while decoding the gate.
                let url =
                    Gated::deserialize(serde_json::Value::String(authored.as_str().to_owned()))
                        .map_err(serde::de::Error::custom)?;
                Ok(CheckedReviewOrigin {
                    url,
                    has_path: parsed.path() != "/",
                    has_query_or_fragment: parsed.query().is_some() || parsed.fragment().is_some(),
                })
            }
        }

        deserializer
            .deserialize_newtype_struct(registry_platform_yaml::DEVELOPMENT_ONLY, ReadOrigin)
    }
}

impl ServiceConfig {
    /// The review page origin, which only a development process may read when
    /// it is plain http.
    pub fn review_base_url(
        &self,
        development: Option<&DevelopmentWitness>,
    ) -> Result<&Url, DevelopmentOnlyRefused> {
        self.review_base_url
            .url
            .get(development)
            .map(|value| &value.0)
    }

    /// Whether the review URL has the path, query, and fragment of an origin.
    #[must_use]
    pub fn review_base_url_is_origin(&self) -> bool {
        !self.review_base_url.has_path && !self.review_base_url.has_query_or_fragment
    }

    /// The development-only setting this block holds, with its pointer under
    /// `service`, the pointer of this block in its runtime file.
    #[must_use]
    pub fn development_settings(&self, service: &str) -> Vec<FoundSetting> {
        self.review_base_url
            .url
            .development_setting()
            .map(|setting| FoundSetting {
                setting,
                pointer: Some(format!("{service}/reviewBaseUrl")),
                position: None,
                origin: SettingOrigin::RuntimeFile,
            })
            .into_iter()
            .collect()
    }
}

/// The Record type holding the citizen's own record, found through the agent
/// profile's linked lookup.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct DetailsConfig {
    pub record_type: LocalId,
}

/// The proposal-mode Action and its target input, resolved by the gateway.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ApplicationConfig {
    pub action: LocalId,
    /// The input identifier of the input that references the citizen's own
    /// record.
    pub target_input: LocalId,
}

/// Text checked by one rule, refused with one [`Invalid`] that names the
/// rule and never the value.
macro_rules! checked_text {
    ($(#[$meta:meta])* $name:ident, $valid:expr, $invalid:expr) => {
        $(#[$meta])*
        #[derive(Clone, Debug, PartialEq, Eq, Hash)]
        pub struct $name(String);

        impl $name {
            pub fn new(text: impl Into<String>) -> Result<Self, Invalid> {
                let text = text.into();
                let valid: fn(&str) -> bool = $valid;
                if valid(&text) {
                    Ok(Self(text))
                } else {
                    Err($invalid)
                }
            }

            /// The value as written.
            #[must_use]
            pub fn as_str(&self) -> &str {
                &self.0
            }
        }

        impl std::ops::Deref for $name {
            type Target = str;

            fn deref(&self) -> &str {
                &self.0
            }
        }

        impl<'de> Deserialize<'de> for $name {
            fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
                let text = String::deserialize(deserializer)?;
                Self::new(text).map_err(Invalid::into_error)
            }
        }
    };
}

checked_text!(
    /// Text a citizen reads: not blank, at most 4096 characters.
    ServiceText,
    |text| !text.trim().is_empty() && text.chars().count() <= MAXIMUM_SERVICE_TEXT_CHARS,
    Invalid::expected(
        "text of at most 4096 characters that is not blank",
        "Write the sentence the citizen reads, in at most 4096 characters."
    )
);

#[cfg(feature = "schema")]
mod schema_impls {
    use std::borrow::Cow;

    use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};

    use super::ServiceText;

    impl JsonSchema for ServiceText {
        fn schema_name() -> Cow<'static, str> {
            Cow::Borrowed("ServiceText")
        }

        fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
            json_schema!({
                "type": "string",
                "minLength": 1,
                "maxLength": 4096,
                "pattern": "\\S",
                "description": "Text a citizen reads: not blank, at most 4096 characters.",
            })
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use registry_platform_config::SecretReference;
    use registry_platform_yaml::ExternalId;

    use super::*;

    /// The outbound sections a unit test points at its own registry and
    /// authorization server.
    pub(crate) fn outbound_sections(
        base_url: &str,
        token_endpoint: &str,
    ) -> (RegistryConfig, ExchangeConfig) {
        let registry = RegistryConfig {
            base_url: Url::new(base_url).expect("base URL"),
            access_profile: LocalId::new("citizen-agent").expect("access profile"),
            audience: ResourceUri::new("urn:breg:citizen-address-correction").expect("audience"),
            scopes: UniqueList::new(vec![
                ScopeToken::new("address-correction:self").expect("scope")
            ])
            .expect("scopes"),
            // Use the runtime budget so loaded test runners do not impose a tighter deadline.
            attempt_timeout_milliseconds: default_attempt_timeout(),
        };
        let exchange = ExchangeConfig {
            token_endpoint: Url::new(token_endpoint).expect("token endpoint"),
            client_id: ExternalId::new("citizen-gateway").expect("client"),
            private_key_ref: SecretReference::parse("secret:file/unused").expect("reference"),
            assertion_audience: ExternalId::new("https://login.example.test").expect("audience"),
        };
        (registry, exchange)
    }

    pub(crate) fn service() -> ServiceConfig {
        service_reviewed_at("https://review.example.test/")
    }

    /// The test service, with its review page at `review_base_url`.
    pub(crate) fn service_reviewed_at(review_base_url: &str) -> ServiceConfig {
        ServiceConfig {
            name: ServiceText::new("Address correction").expect("service name"),
            description: ServiceText::new("Correct the postal address the registry holds for you.")
                .expect("service description"),
            disclosure: ServiceText::new("The assistant will see your current address.")
                .expect("service disclosure"),
            details: DetailsConfig {
                record_type: LocalId::new("person-address").expect("details record type"),
            },
            application: ApplicationConfig {
                action: LocalId::new("correct-address").expect("application action"),
                target_input: LocalId::new("address").expect("application target input"),
            },
            review_base_url: serde_json::from_value(serde_json::json!(review_base_url))
                .expect("review base URL"),
        }
    }
}
