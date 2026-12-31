// SPDX-License-Identifier: Apache-2.0

//! JSON Schema derived from the session service's runtime configuration types.
//!
//! Regenerate with `cargo run -p registry-session --features schema --example
//! session-runtime-schema -- --output products/platform/generated/session-runtime`.

use std::{borrow::Cow, collections::BTreeMap};

use registry_platform_config::claims;
use registry_platform_config::session_scopes::{ProductTokenScopes, ScopeList};
use registry_platform_yaml::{Digest, LocalId, Url};
use schemars::generate::SchemaSettings;
use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde_json::{json, Value};

use crate::config::{
    Authority, ClaimName, ClusterName, FilterName, GatewayAddress, HostName, ModuleAudience,
    ModuleProduct, ResourceUri, RewritePrefix, RuntimeConfig, SourceProfile, RUNTIME_API_VERSION,
    RUNTIME_KIND, STATE_HASH_CLAIM,
};
use crate::gateway::{ROUTE_INVENTORY_API_VERSION, ROUTE_INVENTORY_KIND};

/// The `$id` of the runtime schema.
pub const RUNTIME_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/platform/session-runtime/session-runtime.v1alpha1.schema.json";
/// The file name of the committed runtime schema.
pub const RUNTIME_SCHEMA_FILE: &str = "session-runtime.schema.json";
/// The `$id` of the checked browser route inventory schema.
pub const ROUTE_INVENTORY_SCHEMA_ID: &str =
    "https://id.registrystack.org/schemas/platform/session-route-inventory/session-route-inventory.v1alpha1.schema.json";
/// The file name of the committed checked route inventory schema.
pub const ROUTE_INVENTORY_SCHEMA_FILE: &str = "session-route-inventory.v1alpha1.schema.json";

/// Every generated schema, by file name, as the bytes to commit.
pub fn schema_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut runtime = serde_json::to_value(schemars::schema_for!(RuntimeConfig))?;
    runtime["$schema"] = json!("https://json-schema.org/draft/2020-12/schema");
    runtime["$id"] = json!(RUNTIME_SCHEMA_ID);
    runtime["title"] = json!("Registry Stack session service runtime configuration");
    runtime["properties"]["apiVersion"]["const"] = json!(RUNTIME_API_VERSION);
    runtime["properties"]["kind"]["const"] = json!(RUNTIME_KIND);
    set_audit_destination_constraints(&mut runtime);
    set_rewrite_slash_constraints(&mut runtime);
    let page = &mut runtime["$defs"]["PageConfig"];
    page["allOf"] = json!([
        {
            "if": {"required": ["public"], "properties": {"public": {"const": true}}},
            "then": {"not": {"required": ["signIn"]}},
            "else": {"required": ["signIn"]}
        },
        {
            "if": {"required": ["match"], "properties": {"match": {"const": "exact"}}},
            "then": {"properties": {"prefix": {"pattern": "^/$"}}}
        }
    ]);
    let sign_in = &mut runtime["properties"]["signIns"]["additionalProperties"];
    sign_in["oneOf"] = json!([
        {"required": ["clientSecretRef"]},
        {"required": ["clientSigningKeyRef"]}
    ]);
    for member in ["clientSecretRef", "clientSigningKeyRef"] {
        let property = &mut sign_in["properties"][member];
        let schema = property.as_object_mut().expect("secret property");
        schema.remove("anyOf");
        schema.remove("default");
        property["$ref"] = json!("#/$defs/SecretReference");
    }
    sign_in["properties"]["clientSigningKeyRef"]["pattern"] = json!("^secret:file/");
    sign_in["dependentRequired"] = json!({
        "clientSigningKeyRef": ["identityProvider", "productTokens"],
        "identityProvider": ["productTokens"],
        "productTokens": ["identityProvider"]
    });
    for (member, definition) in [
        ("identityProvider", "IdentityProviderConfig"),
        ("productTokens", "ProductTokensConfig"),
    ] {
        let property = &mut sign_in["properties"][member];
        let schema = property.as_object_mut().expect("external sign-in property");
        schema.remove("anyOf");
        schema.remove("default");
        property["$ref"] = json!(format!("#/$defs/{definition}"));
    }
    runtime["$defs"]["ProductTokensConfig"]["properties"]["signingKeyRef"]["pattern"] =
        json!("^secret:file/");
    runtime["$defs"]["CallContextConfig"]["properties"]["signingKeyRef"]["pattern"] =
        json!("^secret:file/");
    runtime["$defs"]["PageCalls"]["properties"]["signingKeyRef"]["pattern"] =
        json!("^secret:file/");
    runtime["properties"]["personRoles"]["propertyNames"] = json!({"$ref": "#/$defs/LocalId"});
    let modules = &mut runtime["$defs"]["ModuleConfig"];
    modules["allOf"] = json!([
        {
            "if": {"required": ["pageCalls"]},
            "then": {"required": ["product", "signIns"], "properties": {
                "product": {"const": "flow"}, "signIns": {"minItems": 1},
                "directBrowserAccess": {"const": true}
            }},
            "else": {"if": {"required": ["product"], "properties": {"product": {"const": "flow"}}},
                     "then": {"required": ["signIns"], "properties": {"signIns": {"maxItems": 0}}}}
        },
        {
            "if": {"properties": {"audience": {"const": "person"}}},
            "then": {
                "required": ["product"],
                "properties": {"product": {"enum": ["breg", "documents"]}}
            }
        },
        {
            "if": {"required": ["sourceReads"]},
            "then": {
                "required": ["product", "signIns"],
                "properties": {"product": {"const": "casework"}}
            }
        }
    ]);
    runtime["allOf"] = json!([
        {
            "if": {"required": ["modules"], "properties": {"modules": {"contains": {"required": ["pageCalls"]}}}},
            "then": {"required": ["callContext"]}
        },
        {
            "if": {
                "not": {
                    "required": ["cookieNamespace"],
                    "properties": {"listener": {"properties": {
                        "tlsTermination": {"const": "development-loopback"}
                    }}}
                }
            },
            "then": {"properties": {"pages": {"items": {
                "if": {"properties": {"prefix": {"pattern": "^/$"}}},
                "then": {
                    "required": ["match"],
                    "properties": {"match": {"const": "exact"}}
                }
            }}}}
        },
        {
            "if": {
                "required": ["cookieNamespace"],
                "not": {"required": ["gateway"]},
                "properties": {"listener": {"properties": {
                    "tlsTermination": {"const": "development-loopback"}
                }}}
            },
            "else": {
                "properties": {
                    "functions": {"properties": {"serviceIdentities": {"items": {
                        "properties": {"productSigningKeys": {"maxProperties": 0}}
                    }}}}
                },
                // Without a function that has a service role, modules must admit a sign-in.
                // The runtime checks that each service-only module is actually used.
                "if": {"properties": {"functions": {"properties": {"entries": {
                    "additionalProperties": {"not": {"required": ["asService"]}}
                }}}}},
                "then": {"properties": {
                    "modules": {"items": {"properties": {"signIns": {"minItems": 1}}}}
                }}
            }
        },
        {
            "if": {"required": ["functions"], "properties": {
                "functions": {"required": ["machineAudience"]}
            }},
            "then": {"required": ["machineCheckListener"], "properties": {
                "gateway": {"properties": {"service": {"required": ["machineCheckPort"]}}}
            }},
            "else": {"not": {"required": ["machineCheckListener"]}, "properties": {
                "gateway": {"properties": {"service": {"not": {"required": ["machineCheckPort"]}}}}
            }}
        },
        // A webhook caller needs the webhook check listener and its port;
        // without one both are refused.
        {
            "if": {"required": ["functions"], "properties": {"functions": {"properties": {
                "entries": {"not": {"additionalProperties": {"properties": {
                    "callers": {"not": {"required": ["webhook"]}}
                }}}}
            }}}},
            "then": {"required": ["webhookCheckListener"], "properties": {
                "gateway": {"properties": {"service": {"required": ["webhookCheckPort"]}}}
            }},
            "else": {"not": {"required": ["webhookCheckListener"]}, "properties": {
                "gateway": {"properties": {"service": {"not": {"required": ["webhookCheckPort"]}}}}
            }}
        },
        {
            "if": {
                "required": ["modules"],
                "properties": {"modules": {"contains": {"required": ["sourceReads"]}}}
            },
            "then": {
                "required": ["reviewCheckListener"],
                "properties": {"gateway": {
                    "required": ["internalDoors"],
                    "properties": {
                        "internalDoors": {"required": ["review"]},
                        "service": {"required": ["reviewCheckPort"]}
                    }
                }}
            },
            "else": {
                "not": {"required": ["reviewCheckListener"]},
                "properties": {"gateway": {"properties": {
                    "internalDoors": {"not": {"required": ["review"]}},
                    "service": {"not": {"required": ["reviewCheckPort"]}}
                }}}
            }
        },
        // A functions block requires serviceId.
        {
            "if": {"required": ["functions"]},
            "then": {"properties": {"functions": {"required": ["serviceId"]}}}
        },
        // Functions admitting any non-public caller require callContext.
        {
            "if": {
                "required": ["functions"],
                "properties": {
                    "functions": {
                        "required": ["entries"],
                        "properties": {
                            "entries": {
                                "not": {
                                    "additionalProperties": {
                                        "properties": {
                                            "callers": {
                                                "not": {"anyOf": [
                                                    {"required": ["page"]},
                                                    {"required": ["webhook"]}
                                                ]},
                                                "properties": {
                                                    "machine": {"maxItems": 0}
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            },
            "then": {"required": ["callContext"]}
        },
        // A function needs the pass check listener; without one the listener
        // is refused.
        {
            "if": {"required": ["functions"]},
            "then": {"required": ["passCheckListener"]},
            "else": {"not": {"required": ["passCheckListener"]}}
        },
        // With a function, no module prefix holds /api/functions/.
        {
            "if": {"required": ["functions"]},
            "then": {"properties": {"modules": {"items": {
                "properties": {"prefix": {"not": {"pattern": "^/api/?$"}}}
            }}}}
        },
        // With a gateway block, a function needs the pass port, the
        // internal door and the function host; without a function the
        // gateway names none of them.
        {
            "if": {"required": ["functions"]},
            "then": {
                "properties": {
                    "gateway": {
                        "required": ["internalDoors", "functionHost"],
                        "properties": {
                            "service": {"required": ["passCheckPort"]},
                            "internalDoors": {"required": ["functions"]}
                        }
                    }
                }
            },
            "else": {
                "properties": {
                    "gateway": {
                        "not": {"required": ["functionHost"]},
                        "properties": {
                            "service": {"not": {"required": ["passCheckPort"]}},
                            "internalDoors": {"not": {"required": ["functions"]}}
                        }
                    }
                }
            }
        }
    ]);
    let function =
        &mut runtime["$defs"]["FunctionsConfig"]["properties"]["entries"]["additionalProperties"];
    function["allOf"] = json!([
        {
            "if": {"properties": {"callers": {"required": ["page"]}}},
            "then": {"properties": {"timeoutSeconds": {"maximum": 60}}}
        },
        {
            "if": {"properties": {"callers": {"required": ["public"]}}},
            "then": {
                "required": ["asService"],
                "properties": {
                    "timeoutSeconds": {"maximum": 60},
                    "asCaller": {"maxItems": 0},
                    "asService": {"properties": {"products": {"minItems": 1}}},
                    "callers": {
                        "not": {"anyOf": [{"required": ["page"]}, {"required": ["webhook"]}]},
                        "properties": {
                            "machine": {"maxItems": 0}
                        }
                    }
                }
            }
        }
    ]);
    // A function's prefix is its own path, which has no closing /.
    function["properties"]["prefix"] = json!({
        "description": "The path the function is reached at: /api/functions/ followed by its id, without a closing /. It holds that path and the paths below it.",
        "type": "string",
        "maxLength": 256,
        "pattern": "^/api/functions/[^/]+$"
    });
    let mut rendered = serde_json::to_string_pretty(&runtime)?;
    rendered.push('\n');
    let mut inventory = serde_json::to_string_pretty(&route_inventory_schema())?;
    inventory.push('\n');
    Ok([
        (RUNTIME_SCHEMA_FILE, rendered),
        (ROUTE_INVENTORY_SCHEMA_FILE, inventory),
    ]
    .into())
}

fn route_inventory_schema() -> Value {
    let mut generator = SchemaSettings::draft2020_12().into_generator();
    let id = generator.subschema_for::<LocalId>();
    let digest = generator.subschema_for::<Digest>();
    let product = generator.subschema_for::<ModuleProduct>();
    let rewrite = generator.subschema_for::<RewritePrefix>();
    let mut origin = json!(generator.subschema_for::<Url>());
    origin["pattern"] = json!("^https://127(?:\\.[0-9]{1,3}){3}(?::[0-9]{1,5})?$");
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "$id": ROUTE_INVENTORY_SCHEMA_ID,
        "$defs": generator.take_definitions(true),
        "title": "Checked Registry Session route inventory",
        "description": "Every configured module, page and service function in a verified Envoy assembly, with one selected Base Registry Engine browser binding. Prefix routes use the longest matching prefix at a path segment boundary. An exact root page matches only /. Casework source reads use the gateway's separate review door when configured.",
        "type": "object",
        "additionalProperties": false,
        "required": ["apiVersion", "kind", "publicOrigin", "gatewayDigest", "signInDigest", "selectedModule", "modules", "pages"],
        "properties": {
            "apiVersion": {"type": "string", "const": ROUTE_INVENTORY_API_VERSION},
            "kind": {"type": "string", "const": ROUTE_INVENTORY_KIND},
            "publicOrigin": origin,
            "gatewayDigest": digest,
            "signInDigest": digest,
            "selectedModule": id,
            "modules": {
                "type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": true,
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["id", "prefix", "signIns"],
                    "properties": {
                        "id": id,
                        "product": product,
                        "prefix": {"type": "string", "maxLength": 256, "pattern": "^/(?:(?!\\.\\.?(?:/|$))[A-Za-z0-9._:~-]+(?:/|$))+$"},
                        "prefixRewrite": rewrite,
                        "signIns": {"type": "array", "maxItems": 64, "uniqueItems": true, "items": id}
                    }
                }
            },
            "pages": {
                "type": "array", "maxItems": 64, "uniqueItems": true,
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["prefix"],
                    "oneOf": [
                        {"required": ["signIn"], "not": {"required": ["public"]}},
                        {"required": ["public"], "not": {"required": ["signIn"]}}
                    ],
                    "if": {"required": ["match"]},
                    "then": {"properties": {"prefix": {"pattern": "^/$"}}},
                    "else": {"properties": {"prefix": {"minLength": 2}}},
                    "properties": {
                        "prefix": {"type": "string", "maxLength": 256, "pattern": "^/(?:(?!\\.\\.?(?:/|$))[A-Za-z0-9._:~-]+(?:/|$))*$"},
                        "match": {"const": "exact", "description": "Present for an exact match of the root path /. Omit this member for a prefix match."},
                        "signIn": id,
                        "public": {"const": true}
                    }
                }
            },
            "functions": {
                "description": "Present only with service functions: each function's route, listed apart from the modules. A page's call to it reaches the function's host with a call pass and no token; the host reaches the listed modules as the caller through the gateway's internal listener.",
                "type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": true,
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["id", "prefix", "signIns", "modules"],
                    "properties": {
                        "id": id,
                        "prefix": {"type": "string", "maxLength": 256, "pattern": "^/api/functions/[A-Za-z0-9._:~-]+$"},
                        "signIns": {"type": "array", "maxItems": 64, "uniqueItems": true, "items": id},
                        "public": {"const": true},
                        "modules": {"type": "array", "maxItems": 64, "uniqueItems": true, "items": id}
                    }
                }
            }
        }
    })
}

/// File audit requires an absolute path. Stdout accepts no file-only setting.
fn set_audit_destination_constraints(schema: &mut Value) {
    schema["$defs"]["AuditConfig"]["properties"]["path"]["pattern"] =
        json!(registry_platform_audit::ABSOLUTE_AUDIT_PATH_PATTERN);
    let audit = &mut schema["$defs"]["AuditConfig"];
    audit["if"] = json!({
        "required": ["destination"],
        "properties": {"destination": {"const": "stdout"}}
    });
    audit["then"] = json!({"not": {"anyOf": [
        {"required": ["path"]},
        {"required": ["rotateBytes"]},
        {"required": ["retentionDays"]}
    ]}});
    audit["else"] = json!({"required": ["path", "retentionDays"]});
}

/// A route's prefix and its upstream's `prefixRewrite` both end with `/`, or
/// neither does, as the reader requires.
fn set_rewrite_slash_constraints(schema: &mut Value) {
    let rewrite_ends = |pattern: &str| json!({"properties": {"upstream": {"properties": {"prefixRewrite": {"pattern": pattern}}}}});
    for route in ["ModuleConfig", "PageConfig"] {
        let route = &mut schema["$defs"][route];
        route["if"] = json!({"properties": {"prefix": {"pattern": "/$"}}});
        route["then"] = rewrite_ends("/$");
        route["else"] = rewrite_ends("[^/]$");
    }
}

pub(crate) fn route_prefix_schema(_generator: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "string",
        "minLength": 2,
        "maxLength": 256,
        "pattern": "^/(?!session(?:/|$))(?!api/functions(?:/|$))(?!registry-call-pass$)(?!.*[%\\\\?#])(?:(?!\\.\\.?(?:/|$))[!-\\.0-~]+(?:/|$))+$",
    })
}

/// A signed-in page's hashed asset prefix: a route prefix that ends with `/`.
/// Whether it lies below its page is the reader's check.
pub(crate) fn hashed_asset_prefix_schema(generator: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "allOf": [
            route_prefix_schema(generator),
            {"pattern": "/$"}
        ]
    })
}

pub(crate) fn page_prefix_schema(generator: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "anyOf": [
            {"type": "string", "pattern": "^/$"},
            route_prefix_schema(generator)
        ]
    })
}

pub(crate) fn scopes_schema(generator: &mut SchemaGenerator) -> Schema {
    let mut schema = ScopeList::json_schema(generator);
    schema.insert("not".to_owned(), json!({"contains": {"const": "openid"}}));
    schema
}

pub(crate) fn product_token_scopes_schema(generator: &mut SchemaGenerator) -> Schema {
    ProductTokenScopes::json_schema(generator)
}

/// The source profile for each sign-in kind the review door admits, keyed
/// by kind.
pub(crate) fn source_profiles_schema(generator: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "object",
        "minProperties": 1,
        "propertyNames": generator.subschema_for::<LocalId>(),
        "additionalProperties": generator.subschema_for::<SourceProfile>(),
    })
}

/// String wrappers have custom readers, so their schemas state the same
/// lexical rules instead of describing the Rust newtype's storage.
macro_rules! text_schema {
    ($name:ident, $maximum:expr, $pattern:expr) => {
        impl JsonSchema for $name {
            fn schema_name() -> Cow<'static, str> {
                Cow::Borrowed(stringify!($name))
            }

            fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
                json_schema!({
                    "type": "string",
                    "minLength": 1,
                    "maxLength": $maximum,
                    "pattern": $pattern,
                })
            }
        }
    };
}

fn claim_name_pattern() -> String {
    let reserved = claims::PROTOCOL_CLAIMS
        .into_iter()
        .chain(claims::ISSUER_OWNED_CLAIMS)
        .chain([STATE_HASH_CLAIM])
        .filter(|name| *name != "sub")
        .collect::<Vec<_>>()
        .join("|");
    format!(
        "^(?!(?:{reserved})$|{})[A-Za-z0-9_.:-]+$",
        claims::ISSUER_OWNED_CLAIM_PREFIX
    )
}

text_schema!(ClaimName, 64, claim_name_pattern());
text_schema!(HostName, 253, "^[A-Za-z0-9._-]+$");
text_schema!(Authority, 260, "^[a-z0-9._:\\[\\]-]+$");
text_schema!(ClusterName, 128, "^[A-Za-z0-9._:-]+$");
text_schema!(FilterName, 128, "^[A-Za-z0-9._:-]+$");
text_schema!(SourceProfile, 128, "^[A-Za-z0-9._:-]+$");
text_schema!(RewritePrefix, 256, "^/(?!.*[%\\\\?#])[!-~]*$");

/// `unix:` and an absolute path of at most 100 visible ASCII characters with
/// no empty, `.` or `..` segment, or a host and a port: an IPv4 address or
/// a host name, or an IPv6 address in brackets as RFC 3986 writes it, and a
/// decimal port from 1 to 65535 without a leading zero. A host name may hold
/// what reads as an IPv4 address.
fn gateway_address_pattern() -> String {
    let h16 = "[0-9A-Fa-f]{1,4}";
    let octet = "(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])";
    let ls32 = format!("(?:{h16}:{h16}|{octet}(?:\\.{octet}){{3}})");
    let ipv6 = [
        format!("(?:{h16}:){{6}}{ls32}"),
        format!("::(?:{h16}:){{5}}{ls32}"),
        format!("(?:{h16})?::(?:{h16}:){{4}}{ls32}"),
        format!("(?:(?:{h16}:){{0,1}}{h16})?::(?:{h16}:){{3}}{ls32}"),
        format!("(?:(?:{h16}:){{0,2}}{h16})?::(?:{h16}:){{2}}{ls32}"),
        format!("(?:(?:{h16}:){{0,3}}{h16})?::{h16}:{ls32}"),
        format!("(?:(?:{h16}:){{0,4}}{h16})?::{ls32}"),
        format!("(?:(?:{h16}:){{0,5}}{h16})?::{h16}"),
        format!("(?:(?:{h16}:){{0,6}}{h16})?::"),
    ]
    .join("|");
    let port =
        "(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])";
    let unix = "unix:(?=/[!-~]{1,99}$)(?:/(?!\\.\\.?(?:/|$))[!-.0-~]+)+";
    format!("^(?:{unix}|(?!unix:)(?:\\[(?:{ipv6})\\]|[A-Za-z0-9._-]{{1,253}}):{port})$")
}

impl JsonSchema for GatewayAddress {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("GatewayAddress")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        json_schema!({
            "description": "unix: followed by an absolute path, or host:port with an IPv4 address, an IPv6 address in brackets or a host name.",
            "type": "string",
            "minLength": 1,
            "maxLength": 259,
            "pattern": gateway_address_pattern(),
        })
    }
}

impl JsonSchema for ModuleAudience {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ModuleAudience")
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        json_schema!({"anyOf": [
            {"type": "string", "const": "person"},
            generator.subschema_for::<ResourceUri>()
        ]})
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use jsonschema::{Draft, JSONSchema};
    use registry_platform_yaml::Reader;
    use serde_json::{json, Value};

    use super::*;
    use crate::config::{
        check_runtime,
        tests::{document, TEST_PRODUCTION},
    };

    const PRODUCT: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../products/platform");

    #[test]
    fn schema_refuses_unknown_source_module_member() {
        let schema = validator();
        assert!(schema.is_valid(&as_json(&document())));
        assert!(!schema.is_valid(&as_json(
            &crate::config::tests::document_with_unknown_module_member()
        )));
    }

    #[test]
    fn direct_browser_access_is_an_optional_boolean_in_the_schema_and_reader() {
        let validator = validator();
        for (value, accepted) in [
            ("false", true),
            ("true", true),
            ("'false'", false),
            ("null", false),
        ] {
            let text = document().replace(
                "    product: breg",
                &format!("    product: breg\n    directBrowserAccess: {value}"),
            );
            assert_ne!(text, document());
            assert_eq!(reader_accepts(&text), accepted, "reader: {value}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {value}"
            );
        }
    }

    #[test]
    fn preview_service_schema_limits_keys_to_the_preview() {
        let schema = validator();
        let mut runtime = as_json(&crate::config::functions_tests::development_service_keys());
        assert!(schema.is_valid(&runtime));
        runtime.as_object_mut().unwrap().remove("cookieNamespace");
        assert!(!schema.is_valid(&runtime));
        runtime["functions"]["serviceIdentities"][0]
            .as_object_mut()
            .unwrap()
            .remove("productSigningKeys");
        assert!(schema.is_valid(&runtime));
    }

    #[test]
    fn hosted_schema_accepts_service_only_modules_for_functions_with_a_service_role() {
        let schema = validator();
        for runtime in [
            crate::config::functions_tests::hosted_public_booking_runtime(),
            crate::config::functions_tests::hosted_flow_runtime(),
        ] {
            let mut runtime = as_json(&runtime);
            assert!(schema.is_valid(&runtime));
            runtime["functions"]["entries"]["renew"]
                .as_object_mut()
                .unwrap()
                .remove("asService");
            assert!(!schema.is_valid(&runtime));
        }
    }

    fn validator() -> JSONSchema {
        let schema: Value =
            serde_json::from_str(&schema_documents().unwrap()[RUNTIME_SCHEMA_FILE]).unwrap();
        JSONSchema::options()
            .with_draft(Draft::Draft202012)
            .compile(&schema)
            .unwrap_or_else(|error| panic!("the schema compiles as Draft 2020-12: {error}"))
    }

    fn as_json(text: &str) -> Value {
        Reader::new("runtime.yaml")
            .scan(text.as_bytes())
            .expect("the file is YAML")
            .expect("the file is not empty")
            .to_json_value()
    }

    fn reader_accepts(text: &str) -> bool {
        let (_directory, path) = crate::config::tests::written(text);
        check_runtime(&path, true, TEST_PRODUCTION)
            .diagnostics
            .is_empty()
    }

    #[test]
    fn committed_schemas_match_generated_bytes() {
        for (name, generated) in schema_documents().unwrap() {
            let committed = std::fs::read_to_string(
                Path::new(PRODUCT)
                    .join("generated/session-runtime")
                    .join(name),
            )
            .unwrap_or_else(|error| panic!("{name} reads: {error}"));
            assert_eq!(
                committed, generated,
                "{name} drifted; regenerate with `cargo run -p registry-session --features schema \
                 --example session-runtime-schema -- --output products/platform/generated/session-runtime`"
            );
        }
    }

    #[test]
    fn shared_blocks_are_embedded_unchanged() {
        let canonical: Value = serde_json::from_str(include_str!(
            "../../../products/platform/generated/runtime-config-blocks.schema.json"
        ))
        .unwrap();
        let document: Value =
            serde_json::from_str(&schema_documents().unwrap()[RUNTIME_SCHEMA_FILE]).unwrap();
        let definitions = document["$defs"].as_object().unwrap();
        let mut shared = 0;
        for (definition, schema) in definitions {
            if let Some(platform) = canonical["$defs"].get(definition) {
                assert_eq!(schema, platform, "changed shared block {definition}");
                shared += 1;
            }
        }
        assert!(shared > 0);
    }

    #[test]
    fn no_service_member_accepts_or_defaults_to_null() {
        fn visit(node: &Value, at: &str) {
            match node {
                Value::Object(object) => {
                    assert_ne!(
                        object.get("default"),
                        Some(&Value::Null),
                        "default null at {at}"
                    );
                    assert_ne!(
                        object.get("type"),
                        Some(&json!("null")),
                        "null type at {at}"
                    );
                    if let Some(Value::Array(types)) = object.get("type") {
                        assert!(!types.contains(&json!("null")), "nullable type at {at}");
                    }
                    for (key, value) in object {
                        visit(value, &format!("{at}/{key}"));
                    }
                }
                Value::Array(items) => {
                    for (index, value) in items.iter().enumerate() {
                        visit(value, &format!("{at}/{index}"));
                    }
                }
                _ => {}
            }
        }
        let canonical: Value = serde_json::from_str(include_str!(
            "../../../products/platform/generated/runtime-config-blocks.schema.json"
        ))
        .unwrap();
        let mut document: Value =
            serde_json::from_str(&schema_documents().unwrap()[RUNTIME_SCHEMA_FILE]).unwrap();
        document["$defs"]
            .as_object_mut()
            .unwrap()
            .retain(|name, _| canonical["$defs"].get(name).is_none());
        visit(&document, "");
    }

    #[test]
    fn the_committed_example_is_accepted_by_schema_and_reader() {
        let example = Path::new(PRODUCT).join("examples/session/runtime.yaml");
        let text = std::fs::read_to_string(example).unwrap();
        assert!(reader_accepts(&text));
        assert!(validator().is_valid(&as_json(&text)));
        assert!(validator().is_valid(&as_json(&document())));
    }

    #[test]
    fn reserved_claims_are_judged_alike_by_schema_and_reader() {
        let schema = validator();
        for (claim, allowed) in [
            ("sub", true),
            ("name", true),
            ("scope", false),
            ("registry_approver", false),
            ("registry_grant_id", false),
            ("s_hash", false),
        ] {
            let text = format!("{}me:\n  claims: [{claim}]\n", document());
            assert_eq!(schema.is_valid(&as_json(&text)), allowed, "{claim}");
            assert_eq!(reader_accepts(&text), allowed, "{claim}");
        }
    }

    #[test]
    fn an_exact_page_match_is_judged_alike_by_schema_and_reader() {
        let schema = validator();
        for (page, accepted) in [
            ("prefix: /\n    match: exact", true),
            ("prefix: /\n    match: prefix", false),
            ("prefix: /", false),
            ("prefix: /apply/\n    match: prefix", true),
            ("prefix: /apply/\n    match: exact", false),
            ("prefix: /\n    match: null", false),
        ] {
            let text = document().replace("prefix: /apply/", page);
            assert_eq!(reader_accepts(&text), accepted, "{page}");
            if !page.ends_with("null") {
                assert_eq!(schema.is_valid(&as_json(&text)), accepted, "{page}");
            }
        }
    }

    #[test]
    fn a_hashed_asset_prefix_shape_is_judged_alike_by_schema_and_reader() {
        let schema = validator();
        for (prefix, accepted) in [
            ("/apply/assets/", true),
            ("/apply/assets", false),
            ("apply/assets/", false),
            ("/apply/../assets/", false),
            ("/apply/a%20b/", false),
            ("/apply/a?b/", false),
        ] {
            let text = document().replacen(
                "  - prefix: /apply/\n",
                &format!("  - prefix: /apply/\n    hashedAssetPrefix: {prefix}\n"),
                1,
            );
            assert!(text.contains("hashedAssetPrefix"), "{prefix}");
            assert_eq!(reader_accepts(&text), accepted, "reader: {prefix}");
            assert_eq!(
                schema.is_valid(&as_json(&text)),
                accepted,
                "schema: {prefix}"
            );
        }
    }

    #[test]
    fn a_prefix_and_its_rewrite_are_judged_alike_by_schema_and_reader() {
        let validator = validator();
        let fixture = include_str!("../tests/gateway/runtime.yaml");
        assert!(reader_accepts(fixture));
        assert!(validator.is_valid(&as_json(fixture)));
        for (from, to, accepted) in [
            (
                "prefixRewrite: /functions/v1/renew\n",
                "prefixRewrite: /functions/v1/renew/\n",
                false,
            ),
            (
                "prefixRewrite: /functions/v1/\n",
                "prefixRewrite: /functions/v1\n",
                false,
            ),
            (
                "prefixRewrite: /functions/v1/renew\n",
                "prefixRewrite: /\n",
                false,
            ),
            (
                "prefixRewrite: /functions/v1/\n",
                "prefixRewrite: /\n",
                true,
            ),
            (
                "prefixRewrite: /functions/v1/renew\n",
                "prefixRewrite: /v2/renew\n",
                true,
            ),
            (
                "      cluster: pages\n",
                "      cluster: pages\n      prefixRewrite: /app\n",
                false,
            ),
            (
                "      cluster: pages\n",
                "      cluster: pages\n      prefixRewrite: /app/\n",
                true,
            ),
        ] {
            let text = fixture.replacen(from, to, 1);
            assert_ne!(text.as_str(), fixture, "{to}");
            assert_eq!(reader_accepts(&text), accepted, "reader: {to}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {to}"
            );
        }
        let public = fixture.replacen("    signIn: citizen\n", "    public: true\n", 1);
        for (rewrite, accepted) in [("/app", false), ("/app/", true)] {
            let text = public.replacen(
                "      cluster: pages\n",
                &format!("      cluster: pages\n      prefixRewrite: {rewrite}\n"),
                1,
            );
            assert_eq!(reader_accepts(&text), accepted, "public reader: {rewrite}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "public schema: {rewrite}"
            );
        }
    }

    #[test]
    fn a_function_is_judged_alike_by_schema_and_reader() {
        let validator = validator();
        let declared = crate::config::functions_tests::with_function();
        assert!(reader_accepts(&declared));
        assert!(validator.is_valid(&as_json(&declared)));
        for (from, to, accepted) in [
            ("passCheckListener: 127.0.0.1:8124\n", "", false),
            (
                "          signIns: [citizen]\n",
                "          signIns: [citizen]\n      timeoutSeconds: 60\n",
                true,
            ),
            (
                "          signIns: [citizen]\n",
                "          signIns: [citizen]\n      timeoutSeconds: 61\n",
                false,
            ),
            (
                "prefix: /api/functions/renew\n",
                "prefix: /api/functions/renew/\n",
                false,
            ),
            ("      prefix: /api/functions/renew\n", "", false),
            (
                "          signIns: [citizen]\n",
                "          signIns: []\n",
                false,
            ),
            ("\n    renew:\n", "\n    Renew:\n", false),
            (
                "{product: documents, module: documents}]",
                "{product: documents, module: documents}, {product: documents, module: documents}]",
                false,
            ),
            (
                "{product: documents, module: documents}",
                "{product: documents}",
                false,
            ),
            (
                "{product: documents, module: documents}",
                "{product: Documents, module: documents}",
                false,
            ),
            ("asCaller:", "modules:", false),
            (
                "  entries:\n",
                "  passes:\n    perSession: 64\n    perFunction: 2\n    total: 8\n  entries:\n",
                true,
            ),
            (
                "  entries:\n",
                "  passes:\n    perSession: 65\n  entries:\n",
                false,
            ),
            ("  serviceId: permits\n", "", false),
            ("  serviceId: permits\n", "  serviceId: Permits\n", false),
            (
                "  entries:\n    renew:\n",
                "  entries: {}\nunused:\n    renew:\n",
                false,
            ),
        ] {
            let text = declared.replacen(from, to, 1);
            assert_ne!(text, declared, "{to}");
            assert_eq!(reader_accepts(&text), accepted, "reader: {to}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {to}"
            );
        }
        let lone = document().replacen(
            "checkListener: 10.0.0.5:8121\n",
            "checkListener: 10.0.0.5:8121\npassCheckListener: 127.0.0.1:8124\n",
            1,
        );
        assert!(!reader_accepts(&lone));
        assert!(!validator.is_valid(&as_json(&lone)));
    }

    #[test]
    fn webhook_callers_are_judged_alike_by_schema_and_reader() {
        use crate::config::{functions_tests::with_webhooks, tests::without_call_context};

        let validator = validator();
        let webhooks = with_webhooks();
        let webhook_only = "      callers:\n        webhook: {scheme: standard-webhooks";
        for (label, text, accepted) in [
            ("webhook callers", webhooks.clone(), true),
            (
                "without the webhook check listener",
                webhooks.replace("webhookCheckListener: 127.0.0.1:8126\n", ""),
                false,
            ),
            (
                "without the webhook check port",
                webhooks.replace("    webhookCheckPort: 8126\n", ""),
                false,
            ),
            (
                "a webhook check listener without webhook callers",
                include_str!("../tests/gateway/runtime-machine.yaml").replace(
                    "machineCheckListener: 127.0.0.1:8123\n",
                    "machineCheckListener: 127.0.0.1:8123\nwebhookCheckListener: 127.0.0.1:8126\n",
                ),
                false,
            ),
            (
                "a public webhook function",
                webhooks.replace(
                    webhook_only,
                    "      asService: {role: lookup, products: [{product: permits, module: registry}]}\n      callers:\n        public: {}\n        webhook: {scheme: standard-webhooks",
                ).replace(
                    "  entries:\n",
                    "  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n  entries:\n",
                ),
                false,
            ),
            (
                "webhook callers without callContext",
                without_call_context(&webhooks),
                false,
            ),
        ] {
            assert_eq!(reader_accepts(&text), accepted, "reader: {label}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {label}"
            );
        }
    }

    #[test]
    fn call_context_and_service_id_are_judged_alike_by_schema_and_reader() {
        use crate::config::{
            functions_tests::{with_function, with_public_function},
            tests::{with_call_context, without_call_context, CALL_CONTEXT_BLOCK},
        };

        let validator = validator();
        let alike = |label: &str, text: &str, accepted: bool| {
            assert_eq!(reader_accepts(text), accepted, "reader: {label}");
            assert_eq!(
                validator.is_valid(&as_json(text)),
                accepted,
                "schema: {label}"
            );
        };

        let base = document();
        for (label, text, accepted) in [
            ("no-functions without callContext", base.clone(), true),
            (
                "no-functions with file callContext",
                format!("{base}{CALL_CONTEXT_BLOCK}"),
                true,
            ),
            (
                "env callContext signingKeyRef",
                with_call_context(&base, "  signingKeyRef: secret:env/CALL_CONTEXT_KEY\n"),
                false,
            ),
            (
                "inline callContext signingKeyRef",
                with_call_context(&base, "  signingKeyRef: inline\n"),
                false,
            ),
            (
                "env substitution in callContext signingKeyRef",
                with_call_context(&base, "  signingKeyRef: '${SECRET_REF}'\n"),
                false,
            ),
            (
                "empty callContext",
                format!("{base}callContext: {{}}\n"),
                false,
            ),
            (
                "unknown callContext member",
                with_call_context(
                    &base,
                    "  signingKeyRef: secret:file/call-context-key\n  extraMember: true\n",
                ),
                false,
            ),
            (
                "null callContext",
                format!("{base}callContext: null\n"),
                false,
            ),
            (
                "null signingKeyRef",
                with_call_context(&base, "  signingKeyRef: null\n"),
                false,
            ),
        ] {
            alike(label, &text, accepted);
        }

        let public_only = with_public_function();
        let page_with_key = with_function();
        let machine_fixture = include_str!("../tests/gateway/runtime-machine.yaml");
        let with_machine_entries = |entries_yaml: &str| {
            let entries_start = machine_fixture.find("  entries:\n").expect("entries");
            let pages_start = machine_fixture.find("pages:\n").expect("pages");
            format!(
                "{}  entries:\n{entries_yaml}{}",
                &machine_fixture[..entries_start],
                &machine_fixture[pages_start..]
            )
        };
        let machine_with_key = with_machine_entries(
            "    preview:\n      prefix: /api/functions/preview\n      callers:\n        machine:\n          - {clientId: permits-functions-caller}\n",
        );
        let mixed_public_and_page_without_key = public_only.replace(
            "pages:\n",
            "    signed:\n      prefix: /api/functions/signed\n      callers: {page: {roles: [], signIns: [citizen]}}\npages:\n",
        );
        let mixed_public_and_machine_with_key = with_machine_entries(
            "    browse:\n      prefix: /api/functions/browse\n      asService:\n        role: lookup\n        products: [{product: permits, module: registry}]\n      callers: {public: {}}\n    preview:\n      prefix: /api/functions/preview\n      callers:\n        machine:\n          - {clientId: permits-functions-caller}\n",
        )
        .replace(
            "  entries:\n",
            "  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n  entries:\n",
        );

        for (label, text, accepted) in [
            ("public-only without callContext", public_only.clone(), true),
            (
                "public-only with callContext",
                format!("{public_only}{CALL_CONTEXT_BLOCK}"),
                true,
            ),
            (
                "public-only with an empty machine list",
                public_only.replace(
                    "callers: {public: {}}",
                    "callers: {public: {}, machine: []}",
                ),
                true,
            ),
            (
                "public-only without serviceId",
                public_only.replace("  serviceId: permits\n", ""),
                false,
            ),
            (
                "page without serviceId",
                page_with_key.replace("  serviceId: permits\n", ""),
                false,
            ),
            ("page with callContext", page_with_key.clone(), true),
            (
                "page without callContext",
                without_call_context(&page_with_key),
                false,
            ),
            ("machine with callContext", machine_with_key.clone(), true),
            (
                "machine without callContext",
                without_call_context(&machine_with_key),
                false,
            ),
            (
                "mixed public and page without callContext",
                mixed_public_and_page_without_key.clone(),
                false,
            ),
            (
                "mixed public and page with callContext",
                format!("{mixed_public_and_page_without_key}{CALL_CONTEXT_BLOCK}"),
                true,
            ),
            (
                "mixed public and machine with callContext",
                mixed_public_and_machine_with_key.clone(),
                true,
            ),
            (
                "mixed public and machine without callContext",
                without_call_context(&mixed_public_and_machine_with_key),
                false,
            ),
            (
                "mixed service callers with callContext",
                machine_fixture.to_owned(),
                true,
            ),
            (
                "mixed service callers without callContext",
                without_call_context(machine_fixture),
                false,
            ),
        ] {
            alike(label, &text, accepted);
        }
    }

    #[test]
    fn service_scope_shape_is_judged_alike_by_schema_and_reader() {
        use crate::config::functions_tests::with_service_scope_map;

        let validator = validator();
        for (map, accepted) in [
            ("{permits: [records:lookup, records:claim]}", true),
            ("{}", true),
            ("{permits: []}", false),
            ("{permits: [records:lookup, records:lookup]}", false),
            ("{permits: ['records: lookup']}", false),
            ("{permits: ['records:lookup\\n']}", false),
            ("{Permits: [records:lookup]}", false),
            ("[records:lookup]", false),
            ("null", false),
        ] {
            let text = with_service_scope_map(map);
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {map}"
            );
            assert_eq!(reader_accepts(&text), accepted, "reader: {map}");
        }
    }

    /// The reserved paths, the function rewrite, and the gateway members a
    /// function needs.
    #[test]
    fn function_routes_are_judged_alike_by_schema_and_reader() {
        let validator = validator();
        let alike = |text: &str, accepted: bool, what: &str| {
            assert_eq!(reader_accepts(text), accepted, "reader: {what}");
            assert_eq!(
                validator.is_valid(&as_json(text)),
                accepted,
                "schema: {what}"
            );
        };
        let declared = crate::config::functions_tests::with_function();
        for (from, to, accepted) in [
            (
                "prefix: /api/documents/",
                "prefix: /api/functions/x/",
                false,
            ),
            ("prefix: /api/documents/", "prefix: /api/functions", false),
            ("prefix: /api/documents/", "prefix: /api/functionsx/", true),
            ("prefix: /api/documents/", "prefix: /api/", false),
            ("prefix: /api/documents/", "prefix: /api", false),
            ("prefix: /apply/", "prefix: /registry-call-pass/", true),
            ("prefix: /apply/", "prefix: /registry-call-pass", false),
            ("prefix: /apply/", "prefix: /registry-call-passes/", true),
            (
                "          signIns: [citizen]\n",
                "          signIns: [citizen]\n      upstream: {cluster: host}\n",
                false,
            ),
        ] {
            let text = declared.replacen(from, to, 1);
            assert_ne!(text, declared, "{to}");
            alike(&text, accepted, to);
        }
        // Without a function, a module may hold /api/functions/.
        let text = document().replacen("prefix: /api/documents/", "prefix: /api/", 1);
        alike(&text, true, "/api/ without a function");

        let gateway = include_str!("../tests/gateway/runtime-functions.yaml");
        const DOORS: &str =
            "  internalDoors:\n    functions: unix:/run/registry/doors/functions.sock\n";
        const HOST: &str = "  functionHost:\n    address: unix:/run/registry/functions/host.sock\n";
        alike(gateway, true, "the gateway fixture");
        for (from, to) in [
            ("    passCheckPort: 8124\n", ""),
            (DOORS, ""),
            (DOORS, "  internalDoors: {}\n"),
            (HOST, ""),
            (HOST, "  functionHost: {}\n"),
            (
                "    address: unix:/run/registry/functions/host.sock\n",
                "    address: unix:/run/registry/functions/host.sock\n    timeoutSeconds: 20\n",
            ),
            (DOORS, "  internalListener: 10.0.0.7:8130\n"),
            (
                "      timeoutSeconds: 20\n",
                "      timeoutSeconds: 20\n      upstream: {cluster: function-host}\n",
            ),
        ] {
            let text = gateway.replacen(from, to, 1);
            assert_ne!(text, gateway, "{from}");
            alike(&text, false, to);
        }
        let start = gateway.find("functions:\n  serviceId").expect("functions");
        let end = gateway.find("pages:\n").expect("pages");
        let without = format!("{}{}", &gateway[..start], &gateway[end..]).replacen(
            "passCheckListener: 127.0.0.1:8124\n",
            "",
            1,
        );
        // Without a function, the gateway names no function member.
        let members = ["    passCheckPort: 8124\n", DOORS, HOST];
        for kept in members {
            let text = members
                .iter()
                .filter(|member| **member != kept)
                .fold(without.clone(), |text, member| text.replacen(member, "", 1));
            alike(&text, false, kept);
        }
        let bare = members
            .iter()
            .fold(without.clone(), |text, member| text.replacen(member, "", 1));
        alike(&bare, true, "no function and no function members");
    }

    /// An address is judged alike by the schema and the reader.
    #[test]
    fn a_gateway_address_is_judged_alike_by_schema_and_reader() {
        let validator = validator();
        let gateway = include_str!("../tests/gateway/runtime-functions.yaml");
        let host = "    address: unix:/run/registry/functions/host.sock\n";
        let long_host = format!("{}:80", "a".repeat(253));
        let long_name = format!("{}:80", "a".repeat(254));
        let long_path = format!("unix:/{}", "a".repeat(99));
        let longer_path = format!("unix:/{}", "a".repeat(100));
        let cases: Vec<(&str, bool)> = vec![
            ("unix:/run/registry/functions/host.sock", true),
            ("unix:/run/registry/functions/./host.sock", false),
            ("unix:/run/registry/functions/../host.sock", false),
            ("unix:/run/registry//host.sock", false),
            ("unix:/run/registry/", false),
            ("unix:/", false),
            ("unix:run/host.sock", false),
            ("unix:80", false),
            ("unix:/run/ho st.sock", false),
            ("/run/registry/functions/host.sock", false),
            (&long_path, true),
            (&longer_path, false),
            ("127.0.0.1:8080", true),
            ("10.0.0.7:65535", true),
            ("10.0.0.7:65536", false),
            ("10.0.0.7:0", false),
            ("10.0.0.7:08080", false),
            ("10.0.0.7", false),
            ("function-host:8080", true),
            ("function_host.internal:8080", true),
            ("127.000.0.1:8080", true),
            ("[::1]:8080", true),
            ("[2001:db8::7]:8080", true),
            ("[::ffff:10.0.0.7]:8080", true),
            ("[1:2:3:4:5:6:7:8]:8080", true),
            ("[1:2:3:4:5:6:7::]:8080", true),
            ("[::2:3:4:5:6:7:8]:8080", true),
            ("[1:2:3:4:5:6:7:8:9]:8080", false),
            ("[1::2::3]:8080", false),
            ("[:::1]:8080", false),
            ("[12345::1]:8080", false),
            ("[::ffff:10.0.0.07]:8080", false),
            ("[1.2.3.4::]:8080", false),
            ("[fe80::1%eth0]:8080", false),
            ("::1:8080", false),
            ("[::1]", false),
            (&long_host, true),
            (&long_name, false),
        ];
        for (address, accepted) in cases {
            let text = gateway.replacen(host, &format!("    address: \"{address}\"\n"), 1);
            assert_ne!(text, gateway, "{address}");
            assert_eq!(reader_accepts(&text), accepted, "reader: {address}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {address}"
            );
        }
    }

    #[test]
    fn schema_refuses_native_signing_key() {
        let native = document();
        let signed = native.replace(
            "clientSecretRef: secret:file/citizen-secret",
            "clientSigningKeyRef: secret:file/citizen-key",
        );
        let schema = validator();
        assert!(schema.is_valid(&as_json(&native)));
        assert!(!schema.is_valid(&as_json(&signed)));
    }

    #[test]
    fn external_client_credentials_are_judged_alike_by_schema_and_reader() {
        let external = crate::config::tests::external_sign_in(
            &document(),
            "citizen",
            "https://identity.example",
        );
        let schema = validator();
        for (reference, accepted) in [
            ("clientSecretRef: secret:file/citizen-secret", true),
            ("clientSigningKeyRef: secret:file/citizen-key", true),
            ("clientSigningKeyRef: secret:env/CITIZEN_KEY", false),
        ] {
            let text = external.replace("clientSecretRef: secret:file/citizen-secret", reference);
            assert_eq!(schema.is_valid(&as_json(&text)), accepted);
            assert_eq!(reader_accepts(&text), accepted);
        }
    }

    #[test]
    fn runtime_members_are_judged_alike_by_schema_and_reader() {
        let validator = validator();
        for (from, to, accepted) in [
            ("version: 1", "version: 0", true),
            ("version: 1", "version: 4294967295", true),
            ("version: 1", "version: 4294967296", false),
            ("version: 1", "version: -1", false),
            ("scopes: [registry:read]", "scopes: []", true),
            (
                "scopes: [registry:read]",
                "scopes: [registry:read, registry:read]",
                false,
            ),
            (
                "scopes: [registry:read]",
                "scopes: ['registry read']",
                false,
            ),
            ("scopes: [registry:read]", "scopes: [openid]", false),
            (
                "jwks: https://id.example/oauth2/jwks",
                "jwks: https://id.example/oauth2/jwks\n  attemptTimeoutMilliseconds: 100",
                true,
            ),
            (
                "jwks: https://id.example/oauth2/jwks",
                "jwks: https://id.example/oauth2/jwks\n  attemptTimeoutMilliseconds: 99",
                false,
            ),
            (
                "jwks: https://id.example/oauth2/jwks",
                "jwks: https://id.example/oauth2/jwks\n  timeoutMilliseconds: 100",
                false,
            ),
            ("clientId: citizen-app", "clientId: ''", false),
            (
                "clientSecretRef: secret:file/citizen-secret",
                "clientSecretRef: inline",
                false,
            ),
            (
                "clientSecretRef: secret:file/citizen-secret",
                "clientSecretRef: secret:file/citizen-secret\n    clientSigningKeyRef: secret:file/citizen-key",
                false,
            ),
            ("    clientSecretRef: secret:file/citizen-secret\n", "", false),
            ("audience: person", "audience: 'urn:a b'", false),
            (
                "publicOrigin: https://app.example",
                "publicOrigin: app.example",
                false,
            ),
            ("prefix: /api/registry/", "prefix: api/registry", false),
            ("prefix: /api/registry/", "prefix: /api/registry", true),
            ("prefix: /api/registry/", "prefix: /api/registry/..", false),
            ("prefix: /api/registry/", "prefix: /api//registry", false),
            ("prefix: /apply/", "prefix: /session", false),
            ("prefix: /apply/", "prefix: /sess", true),
            ("prefix: /apply/", "prefix: /a", true),
            ("  citizen:\n", "  Citizen:\n", false),
            ("  citizen:\n", "  citizen:\n    id: redundant\n", false),
            (
                "path: /var/lib/session/audit.jsonl",
                "path: audit.jsonl",
                false,
            ),
            (
                "hashKeyRef: secret:env/SESSION_AUDIT_KEY",
                "hashKeyRef: inline",
                false,
            ),
            (
                "path: /var/lib/session/audit.jsonl\n  retentionDays: 90",
                "destination: stdout",
                true,
            ),
            (
                "path: /var/lib/session/audit.jsonl",
                "destination: stdout\n  path: /var/lib/session/audit.jsonl",
                false,
            ),
            (
                "\nsession:\n",
                "\nsession:\n  absoluteLifetimeSeconds: 299\n",
                false,
            ),
            (
                "\nsession:\n",
                "\nsession:\n  absoluteLifetimeSeconds: 86400\n",
                true,
            ),
            (
                "\nsession:\n",
                "\nsession:\n  idleLifetimeSeconds: null\n",
                false,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nme:\n  claims: [sub, nonce]",
                false,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nme:\n  claims: []",
                true,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nwhoAmI:\n  claims: []",
                false,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nunrecognized: true",
                false,
            ),
        ] {
            let text = document().replacen(from, to, 1);
            assert_ne!(text, document(), "{to}");
            assert_eq!(reader_accepts(&text), accepted, "reader: {to}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {to}"
            );
        }
    }
}
