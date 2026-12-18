//! The canonical JSON Schema of the shared runtime configuration blocks.

use serde_json::{Map, Value};

use crate::blocks::{
    AttachmentVerifierConfig, AuditKeyConfig, CallContextVerifierConfig, DatabaseConfig,
    JwksSource, ListenerConfig, MandateCheckConfig, MetricsListenerConfig, ObjectStorageConfig,
    OidcClientsConfig, OidcIssuerConfig, OidcPackageClientsConfig, PackageConfig,
    PooledDatabaseConfig, PrivateListenerConfig, SecretProvidersConfig,
    StrictSecretProvidersConfig, TaskGrantStatusConfig, UrlHookDestinationConfig,
};
use crate::caller_issuers::{
    AccessProfileClients, AllowedClients, CallerIssuerCore, CallerIssuers, ClientList,
};
use crate::PackageClients;

/// File name the shared-blocks generator writes.
pub const SHARED_BLOCKS_SCHEMA_FILE: &str = "runtime-config-blocks.schema.json";

/// Every shared block as a definition, keyed by the name a runtime schema
/// derived with schemars gives it.
#[derive(schemars::JsonSchema)]
#[allow(dead_code)]
struct SharedBlocks {
    secret_providers: SecretProvidersConfig,
    strict_secret_providers: StrictSecretProvidersConfig,
    database: DatabaseConfig,
    pooled_database: PooledDatabaseConfig,
    jwks_source: JwksSource,
    call_context: CallContextVerifierConfig,
    package: PackageConfig,
    listener: ListenerConfig,
    metrics_listener: MetricsListenerConfig,
    private_listener: PrivateListenerConfig,
    audit_key: AuditKeyConfig,
    oidc_issuer: OidcIssuerConfig,
    oidc_clients: OidcClientsConfig,
    oidc_package_clients: OidcPackageClientsConfig,
    task_grant_status: TaskGrantStatusConfig,
    mandate_check: MandateCheckConfig,
    object_storage: ObjectStorageConfig,
    attachment_verifier: AttachmentVerifierConfig,
    url_hook_destination: UrlHookDestinationConfig,
    caller_issuer_core: CallerIssuerCore<AllowedClients>,
    caller_issuer_core_from_package: CallerIssuerCore<PackageClients>,
    caller_issuer_core_from_access_profiles: CallerIssuerCore<AccessProfileClients>,
    caller_issuer_core_listed: CallerIssuerCore<ClientList>,
    caller_issuers: CallerIssuers<CallerIssuerCore<AllowedClients>>,
}

/// The pretty-printed shared-blocks document, newline terminated.
pub fn shared_blocks_document() -> Result<String, serde_json::Error> {
    let derived = serde_json::to_value(schemars::schema_for!(SharedBlocks))?;
    let definitions = derived.get("$defs").cloned().unwrap_or_default();
    let mut document = Map::new();
    document.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    document.insert(
        "title".to_owned(),
        Value::String("Registry Stack shared runtime configuration blocks".to_owned()),
    );
    document.insert("$defs".to_owned(), definitions);
    let mut rendered = serde_json::to_string_pretty(&Value::Object(document))?;
    rendered.push('\n');
    Ok(rendered)
}

/// Root `allOf` members stating that a static JWKS document at
/// `authentication.oidc.issuers.<id>.jwksSource.documentRef` names a secret
/// provider by its prefix, so a configuration where any issuer entry carries
/// one must enable that provider. The optional `authentication.callContext`
/// always uses a mounted JWKS document and needs the file provider.
pub fn jwks_document_provider_requirements() -> Value {
    let call_context = serde_json::json!({
        "properties": {"authentication": {"required": ["callContext"]}},
        "required": ["authentication"]
    });
    serde_json::json!([
        secret_provider_requirement(
            issuer_names_provider("^secret:env/"),
            "environment",
            "EnvironmentSecretProviderConfig"
        ),
        secret_provider_requirement(
            serde_json::json!({"anyOf": [issuer_names_provider("^secret:file/"), call_context]}),
            "file",
            "FileSecretProviderConfig"
        ),
    ])
}

fn issuer_names_provider(reference_pattern: &str) -> Value {
    let entry_names_the_provider = serde_json::json!({
        "properties": {
            "jwksSource": {
                "properties": {"documentRef": {"pattern": reference_pattern}},
                "required": ["documentRef"]
            }
        },
        "required": ["jwksSource"]
    });
    serde_json::json!({
        "properties": {
            "authentication": {
                "properties": {
                    "oidc": {
                        "properties": {
                            // Some entry names the provider: not every
                            // entry fails to.
                            "issuers": {
                                "not": {"additionalProperties": {"not": entry_names_the_provider}}
                            }
                        },
                        "required": ["issuers"]
                    }
                },
                "required": ["oidc"]
            }
        },
        "required": ["authentication"]
    })
}

fn secret_provider_requirement(condition: Value, provider: &str, definition: &str) -> Value {
    serde_json::json!({
        "if": condition,
        "then": {
            "properties": {
                "secretProviders": {
                    "properties": {
                        provider: {"$ref": format!("#/$defs/{definition}")}
                    },
                    "required": [provider]
                }
            },
            "required": ["secretProviders"]
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn null_admissions(node: &Value, pointer: &str, found: &mut Vec<String>) {
        match node {
            Value::Object(members) => {
                let kind = members.get("type");
                if kind == Some(&Value::from("null"))
                    || kind
                        .and_then(Value::as_array)
                        .is_some_and(|kinds| kinds.contains(&Value::from("null")))
                {
                    found.push(pointer.to_owned());
                }
                for (key, member) in members {
                    null_admissions(member, &format!("{pointer}/{key}"), found);
                }
            }
            Value::Array(items) => {
                for (index, item) in items.iter().enumerate() {
                    null_admissions(item, &format!("{pointer}/{index}"), found);
                }
            }
            _ => {}
        }
    }

    #[test]
    fn cfg_empty_1_the_shared_blocks_admit_null_where_the_reader_does_nowhere() {
        use registry_platform_yaml::{EnvelopeRule, Expect, FormatSpec, Reader};

        const PROVIDERS: FormatSpec<'static> = FormatSpec {
            kind: "SecretProviders",
            envelope: EnvelopeRule::Exempt {
                reason: "one shared block read alone",
            },
            removed_keys: &[],
        };
        for (member, yaml) in [("file", "file: null\n"), ("environment", "environment:\n")] {
            let refused = Reader::new("providers.yaml")
                .decode::<SecretProvidersConfig>(yaml.as_bytes(), &Expect::one(&PROVIDERS))
                .unwrap_err();
            let found: Vec<_> = refused
                .diagnostics()
                .iter()
                .map(|diagnostic| (diagnostic.code.as_str(), diagnostic.path.as_str()))
                .collect();
            assert_eq!(
                found,
                [("config.null-value", format!("/{member}").as_str())]
            );
        }

        let document: Value = serde_json::from_str(&shared_blocks_document().unwrap()).unwrap();
        let mut found = Vec::new();
        null_admissions(&document, "", &mut found);
        assert!(
            found.is_empty(),
            "the shared blocks admit null at {found:#?}"
        );
    }

    #[test]
    fn the_shared_document_includes_the_closed_call_context_verifier_block() {
        let document: Value = serde_json::from_str(&shared_blocks_document().unwrap()).unwrap();
        let context = document["$defs"]
            .get("CallContextVerifierConfig")
            .expect("shared CallContextVerifierConfig definition");
        let source = &context["properties"]["jwksSource"];
        for (block, keys) in [
            (context, ["trustDomain", "jwksSource"]),
            (source, ["type", "documentRef"]),
        ] {
            assert_eq!(block["additionalProperties"], false);
            assert_eq!(block["required"], serde_json::json!(keys));
            assert_eq!(block["properties"].as_object().unwrap().len(), keys.len());
        }
    }

    #[test]
    fn the_shared_document_includes_the_closed_mandate_check_block() {
        let document: Value = serde_json::from_str(&shared_blocks_document().unwrap()).unwrap();
        let binding = document["$defs"]
            .get("MandateCheckConfig")
            .expect("shared MandateCheckConfig definition");
        assert_eq!(binding["additionalProperties"], false);
        assert_eq!(
            binding["required"],
            serde_json::json!([
                "audience",
                "baseUrl",
                "tokenEndpoint",
                "clientAssertionAudience",
                "clientId",
                "privateKeyRef"
            ])
        );
        let properties = &binding["properties"];
        assert_eq!(properties.as_object().unwrap().len(), 8);
        for (field, definition) in [
            ("audience", "ExternalId"),
            ("baseUrl", "Url"),
            ("tokenEndpoint", "Url"),
            ("clientAssertionAudience", "ExternalId"),
            ("clientId", "ExternalId"),
            ("privateKeyRef", "SecretReference"),
            ("scope", "ExternalId"),
            ("caBundleRef", "SecretReference"),
        ] {
            assert_eq!(properties[field]["$ref"], format!("#/$defs/{definition}"));
        }
        assert_eq!(properties["scope"]["default"], "registry:mandates:check");
        assert!(properties["caBundleRef"].get("default").is_none());
    }

    #[test]
    fn the_issuer_set_schema_requires_one_issuer_as_the_reader_does() {
        let document: Value = serde_json::from_str(&shared_blocks_document().unwrap()).unwrap();
        let issuers = &document["$defs"]["CallerIssuers_CallerIssuerCore_OidcAllowedClients"]
            ["properties"]["issuers"];
        assert_eq!(issuers["minProperties"], 1, "{issuers:#}");
    }

    #[test]
    fn the_issuer_set_schema_types_its_keys_as_local_ids() {
        let document: Value = serde_json::from_str(&shared_blocks_document().unwrap()).unwrap();
        let issuers = &document["$defs"]["CallerIssuers_CallerIssuerCore_OidcAllowedClients"]
            ["properties"]["issuers"];
        assert_eq!(
            issuers["propertyNames"]["$ref"], "#/$defs/LocalId",
            "{issuers:#}"
        );
        assert_eq!(
            issuers["additionalProperties"]["$ref"], "#/$defs/CallerIssuerCore_OidcAllowedClients",
            "{issuers:#}"
        );
        assert!(issuers.get("patternProperties").is_none(), "{issuers:#}");
    }

    #[test]
    fn a_static_jwks_document_requires_the_provider_its_reference_names() {
        let requirement = |pattern: &str, provider: &str, definition: &str| {
            let entry = serde_json::json!({
                "properties": {
                    "jwksSource": {
                        "properties": {"documentRef": {"pattern": pattern}},
                        "required": ["documentRef"]
                    }
                },
                "required": ["jwksSource"]
            });
            serde_json::json!({
                "if": {
                    "properties": {
                        "authentication": {
                            "properties": {
                                "oidc": {
                                    "properties": {
                                        "issuers": {"not": {"additionalProperties": {"not": entry}}}
                                    },
                                    "required": ["issuers"]
                                }
                            },
                            "required": ["oidc"]
                        }
                    },
                    "required": ["authentication"]
                },
                "then": {
                    "properties": {
                        "secretProviders": {
                            "properties": {provider: {"$ref": format!("#/$defs/{definition}")}},
                            "required": [provider]
                        }
                    },
                    "required": ["secretProviders"]
                }
            })
        };
        let file = requirement("^secret:file/", "file", "FileSecretProviderConfig");
        assert_eq!(
            jwks_document_provider_requirements(),
            serde_json::json!([
                requirement(
                    "^secret:env/",
                    "environment",
                    "EnvironmentSecretProviderConfig"
                ),
                {
                    "if": {
                        "anyOf": [
                            file["if"],
                            {
                                "properties": {"authentication": {"required": ["callContext"]}},
                                "required": ["authentication"]
                            }
                        ]
                    },
                    "then": file["then"]
                },
            ])
        );
    }
}
