// SPDX-License-Identifier: Apache-2.0

//! JSON Schema derived from the session service's runtime configuration types.
//!
//! Regenerate with `cargo run -p registry-session --features schema --example
//! session-runtime-schema -- --output products/platform/generated/session-runtime`.

use std::{borrow::Cow, collections::BTreeMap};

use registry_platform_yaml::{Digest, LocalId, Url};
use schemars::generate::SchemaSettings;
use schemars::{json_schema, JsonSchema, Schema, SchemaGenerator};
use serde_json::{json, Value};

use crate::config::{
    Authority, ClaimName, ClusterName, FilterName, HostName, ModuleAudience, ModuleProduct,
    ResourceUri, RewritePrefix, RuntimeConfig, ScopeToken, SourceProfile, RUNTIME_API_VERSION,
    RUNTIME_KIND,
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
    let modules = &mut runtime["$defs"]["ModuleConfig"];
    modules["allOf"] = json!([
        {
            "if": {"properties": {"audience": {"const": "person"}}},
            "then": {
                "required": ["product"],
                "properties": {"product": {"enum": ["breg", "documents"]}}
            }
        },
        {
            "if": {"required": ["sourcePair"]},
            "then": {
                "required": ["product", "signIns"],
                "properties": {"product": {"const": "casework"}}
            }
        }
    ]);
    runtime["allOf"] = json!([
        // A module with a source pair needs the sender listener; without one
        // the listener is refused.
        {
            "if": {
                "required": ["modules"],
                "properties": {"modules": {"contains": {"required": ["sourcePair"]}}}
            },
            "then": {"required": ["senderListener"]},
            "else": {"not": {"required": ["senderListener"]}}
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
        // With a gateway block, a function needs the pass port, the internal
        // listener and an upstream each; without a function the gateway
        // names neither. Without a gateway block no function names an
        // upstream.
        {
            "if": {"required": ["gateway"]},
            "then": {
                "if": {"required": ["functions"]},
                "then": {
                    "properties": {
                        "gateway": {
                            "required": ["internalListener"],
                            "properties": {"service": {"required": ["passCheckPort"]}}
                        },
                        "functions": {"properties": {"entries": {"items": {"required": ["upstream"]}}}}
                    }
                },
                "else": {
                    "properties": {
                        "gateway": {
                            "not": {"required": ["internalListener"]},
                            "properties": {"service": {"not": {"required": ["passCheckPort"]}}}
                        }
                    }
                }
            },
            "else": {
                "properties": {
                    "functions": {"properties": {"entries": {"items": {"not": {"required": ["upstream"]}}}}}
                }
            }
        }
    ]);
    // A function's prefix is its own path, which has no closing /.
    runtime["$defs"]["FunctionConfig"]["properties"]["prefix"] = json!({
        "description": "The path the function is reached at: /api/functions/ followed by its id, without a closing /. It holds that path and the paths below it.",
        "type": "string",
        "maxLength": 256,
        "pattern": "^/api/functions/[^/]+$"
    });
    // A function's path has no closing /, so neither has its rewrite.
    runtime["$defs"]["FunctionUpstreamConfig"]["properties"]["prefixRewrite"]["pattern"] =
        json!("[^/]$");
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
        "description": "Every configured module, page and service function in a verified Envoy assembly, with one selected Base Registry Engine browser binding, and the calls the session service sends itself for a Casework source pair. Routes use the longest matching prefix at a path segment boundary.",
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
                    "required": ["prefix", "signIn"],
                    "properties": {
                        "prefix": {"type": "string", "maxLength": 256, "pattern": "^/(?:(?!\\.\\.?(?:/|$))[A-Za-z0-9._:~-]+(?:/|$))+$"},
                        "signIn": id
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
                        "modules": {"type": "array", "maxItems": 64, "uniqueItems": true, "items": id}
                    }
                }
            },
            "senderRoutes": {
                "description": "Present only with a source pair: each Casework call the session service sends itself, with the source pair, instead of the module's upstream. The path is Casework's template under the module prefix; an identifier is a lower-case hyphenated UUID.",
                "type": "array", "minItems": 1, "maxItems": 64, "uniqueItems": true,
                "items": {
                    "type": "object", "additionalProperties": false,
                    "required": ["module", "operation", "method", "path"],
                    "properties": {
                        "module": id,
                        "operation": {"type": "string", "pattern": "^[a-z][A-Za-z0-9]{0,63}$"},
                        "method": {"type": "string", "enum": ["GET", "POST", "PUT", "DELETE"]},
                        "path": {"type": "string", "maxLength": 512, "pattern": "^(?:/(?:[A-Za-z0-9._:~-]+|\\{[a-z][A-Za-z0-9]{0,63}\\}))+$"}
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
    audit["else"] = json!({"required": ["path"]});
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

pub(crate) fn scopes_schema(generator: &mut SchemaGenerator) -> Schema {
    json_schema!({
        "type": "array",
        "items": generator.subschema_for::<ScopeToken>(),
        "maxItems": 16,
        "uniqueItems": true,
        "not": {"contains": {"const": "openid"}},
    })
}

/// The source profile of each sign-in kind a source-pair module admits, keyed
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

text_schema!(ScopeToken, 512, "^[!#-\\[\\]-~]+$");
text_schema!(
    ResourceUri,
    512,
    "^[A-Za-z][A-Za-z0-9+.-]*:(?!//[^/?#]*@)(?:[A-Za-z0-9._~:/?\\[\\]@!$&'()*+,;=-]|%[0-9A-Fa-f]{2})*$"
);
text_schema!(
    ClaimName,
    64,
    "^(?!(?:iss|aud|exp|nbf|iat|jti|nonce|at_hash|c_hash|s_hash|azp|cnf|sid)$)[A-Za-z0-9_.:-]+$"
);
text_schema!(HostName, 253, "^[A-Za-z0-9._-]+$");
text_schema!(Authority, 260, "^[a-z0-9._:\\[\\]-]+$");
text_schema!(ClusterName, 128, "^[A-Za-z0-9._:-]+$");
text_schema!(FilterName, 128, "^[A-Za-z0-9._:-]+$");
text_schema!(SourceProfile, 128, "^[A-Za-z0-9._:-]+$");
text_schema!(RewritePrefix, 256, "^/(?!.*[%\\\\?#])[!-~]*$");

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
    }

    #[test]
    fn a_source_pair_is_judged_alike_by_schema_and_reader() {
        let validator = validator();
        let paired = crate::config::source_pair_tests::paired();
        assert!(reader_accepts(&paired));
        assert!(validator.is_valid(&as_json(&paired)));
        for (from, to, accepted) in [
            ("product: casework\n", "product: messaging\n", false),
            ("    signIns: [staff]\n    sourcePair", "    sourcePair", false),
            ("staff: proposal-reviewer", "staff: 'proposal reviewer'", false),
            ("staff: proposal-reviewer", "Staff: proposal-reviewer", false),
            ("sourceAudience: person", "sourceAudience: urn:registry", true),
            ("sourceAudience: person", "sourceAudience: 'urn:a b'", false),
            (
                "      caBundleRef: secret:file/casework-ca.pem\n",
                "      caBundleRef: secret:file/casework-ca.pem\n      deadlineSeconds: 61\n",
                false,
            ),
            (
                "      caBundleRef: secret:file/casework-ca.pem\n",
                "      caBundleRef: secret:file/casework-ca.pem\n      maximumRequestBytes: 1048576\n",
                true,
            ),
            (
                "      caBundleRef: secret:file/casework-ca.pem\n",
                "      caBundleRef: secret:file/casework-ca.pem\n      peerTransport: tls\n",
                false,
            ),
            (
                "      caBundleRef: secret:file/casework-ca.pem\n",
                "      caBundleRef: secret:file/casework-ca.pem\n      unknownMember: 1\n",
                false,
            ),
            ("caBundleRef: secret:file/casework-ca.pem", "caBundleRef: inline", false),
            ("senderListener: 10.0.0.5:8122\n", "", false),
        ] {
            let text = paired.replacen(from, to, 1);
            assert_ne!(text, paired, "{to}");
            assert_eq!(reader_accepts(&text), accepted, "reader: {to}");
            assert_eq!(
                validator.is_valid(&as_json(&text)),
                accepted,
                "schema: {to}"
            );
        }
        let lone = document().replacen(
            "checkListener: 10.0.0.5:8121\n",
            "checkListener: 10.0.0.5:8121\nsenderListener: 10.0.0.5:8122\n",
            1,
        );
        assert!(!reader_accepts(&lone));
        assert!(!validator.is_valid(&as_json(&lone)));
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
            ("- id: renew", "- id: Renew", false),
            ("modules: [breg, documents]", "modules: [breg, breg]", false),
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
            ("  entries:\n", "  serviceId: permits\n  entries:\n", true),
            ("  entries:\n", "  serviceId: Permits\n  entries:\n", false),
            (
                "functions:\n  entries:\n    - id: renew\n",
                "functions:\n  entries: []\nunused:\n    - id: renew\n",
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
        alike(gateway, true, "the gateway fixture");
        for (from, to) in [
            ("    passCheckPort: 8124\n", ""),
            ("  internalListener: 127.0.0.1:8130\n", ""),
            (
                "      upstream:\n        cluster: function-host\n        prefixRewrite: /run/renew\n",
                "",
            ),
            ("prefixRewrite: /run/renew", "prefixRewrite: /run/renew/"),
        ] {
            let text = gateway.replacen(from, to, 1);
            assert_ne!(text, gateway, "{from}");
            alike(&text, false, from);
        }
        let start = gateway.find("functions:\n").expect("functions");
        let end = gateway.find("pages:\n").expect("pages");
        let without = format!("{}{}", &gateway[..start], &gateway[end..]).replacen(
            "passCheckListener: 127.0.0.1:8124\n",
            "",
            1,
        );
        // Without a function, the gateway names neither function member.
        for (removed, kept) in [
            ("", "both"),
            ("    passCheckPort: 8124\n", "internalListener"),
            ("  internalListener: 127.0.0.1:8130\n", "passCheckPort"),
        ] {
            alike(&without.replacen(removed, "", 1), false, kept);
        }
        let bare = without
            .replacen("    passCheckPort: 8124\n", "", 1)
            .replacen("  internalListener: 127.0.0.1:8130\n", "", 1);
        alike(&bare, true, "no function and no function members");
    }

    #[test]
    fn runtime_members_are_judged_alike_by_schema_and_reader() {
        let validator = validator();
        for (from, to, accepted) in [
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
                "path: /var/lib/session/audit.jsonl",
                "destination: stdout",
                true,
            ),
            (
                "path: /var/lib/session/audit.jsonl",
                "destination: stdout\n  path: /var/lib/session/audit.jsonl",
                false,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nsession:\n  absoluteLifetimeSeconds: 299",
                false,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nsession:\n  absoluteLifetimeSeconds: 86400",
                true,
            ),
            (
                "kind: PlatformSessionRuntimeConfig",
                "kind: PlatformSessionRuntimeConfig\nsession:\n  idleLifetimeSeconds: null",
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
