// SPDX-License-Identifier: Apache-2.0

//! Generated JSON Schema for the Scheduling runtime configuration.
//!
//! The schema is derived from the strict `RuntimeConfig` types, never written
//! by hand. Regenerate the committed document with:
//!
//! ```bash
//! cargo run -p registry-scheduling --features schema --example runtime-schema -- \
//!   --output products/scheduling/generated/runtime
//! ```
//!
//! The derived schema states the bounds the reader and `RuntimeConfig::check`
//! enforce, so a document an operator's editor accepts is one the runtime
//! starts on rather than one it refuses after the operator has already
//! written it.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use registry_scheduling_core::schema::{refuse_null, set_const};
use registry_scheduling_core::{
    RUNTIME_SCHEMA_FILE, SCHEDULING_RUNTIME_API_VERSION, SCHEDULING_RUNTIME_KIND,
    SCHEDULING_RUNTIME_SCHEMA_ID,
};

use crate::config::RuntimeConfig;

pub fn runtime_documents() -> Result<BTreeMap<&'static str, String>, serde_json::Error> {
    let mut derived = serde_json::to_value(schemars::schema_for!(RuntimeConfig))?;
    refuse_null_outside_shared_blocks(&mut derived)?;
    set_const(&mut derived, "apiVersion", SCHEDULING_RUNTIME_API_VERSION);
    set_const(&mut derived, "kind", SCHEDULING_RUNTIME_KIND);
    install_runtime_constraints(&mut derived);
    let mut object = match derived {
        Value::Object(object) => object,
        _ => unreachable!("schemars derives a schema object for RuntimeConfig"),
    };
    object.insert(
        "$schema".to_owned(),
        Value::String("https://json-schema.org/draft/2020-12/schema".to_owned()),
    );
    object.insert(
        "$id".to_owned(),
        Value::String(SCHEDULING_RUNTIME_SCHEMA_ID.to_owned()),
    );
    object.insert(
        "title".to_owned(),
        Value::String("Registry Scheduling runtime configuration".to_owned()),
    );
    let mut rendered = serde_json::to_string_pretty(&Value::Object(object))?;
    rendered.push('\n');
    Ok([(RUNTIME_SCHEMA_FILE, rendered)].into())
}

/// The reader refuses `null` in every member (CFG-EMPTY-1), so drop the
/// `null` schemars adds to each optional Scheduling member. The shared blocks
/// are embedded exactly as the platform publishes them.
fn refuse_null_outside_shared_blocks(schema: &mut Value) -> Result<(), serde_json::Error> {
    let shared: Value =
        serde_json::from_str(&registry_platform_config::schema::shared_blocks_document()?)?;
    let shared = shared
        .get("$defs")
        .and_then(Value::as_object)
        .map(|definitions| definitions.keys().cloned().collect::<BTreeSet<_>>())
        .unwrap_or_default();
    let Some(object) = schema.as_object_mut() else {
        return Ok(());
    };
    for (key, member) in object.iter_mut() {
        if key != "$defs" {
            refuse_null(member);
            continue;
        }
        if let Some(definitions) = member.as_object_mut() {
            for (name, definition) in definitions.iter_mut() {
                if !shared.contains(name) {
                    refuse_null(definition);
                }
            }
        }
    }
    Ok(())
}

/// State in the schema the bounds `RuntimeConfig::check` enforces at load
/// beyond the reader types and the shared blocks, which carry their own: the
/// audit destination has the shape `AuditConfig::destination` requires and
/// its file is absolute with no `..` segment, and a static JWKS document
/// names an enabled provider.
fn install_runtime_constraints(schema: &mut Value) {
    set_definition_property(
        schema,
        "AuditConfig",
        "path",
        "pattern",
        Value::String(registry_platform_audit::ABSOLUTE_AUDIT_PATH_PATTERN.to_owned()),
    );
    set_audit_destination_constraints(schema);
    // The shared block also admits the keyword `unrestricted`, which this
    // runtime refuses in every mode, so the member is restated as the list.
    if let Some(clients) = schema.pointer_mut("/$defs/IssuerConfig/properties/allowedClients") {
        *clients = serde_json::json!({
            "description": "The clients whose tokens the entry admits. `unrestricted`, which would admit every client the issuer verifies, is refused.",
            "items": {"type": "string", "minLength": 1},
            "minItems": 1,
            "type": "array",
            "uniqueItems": true
        });
    }
    if let Some(root) = schema.as_object_mut() {
        root.insert(
            "allOf".to_owned(),
            registry_platform_config::schema::jwks_document_provider_requirements(),
        );
    }
}

/// State the shape `AuditConfig::destination` requires: a `file`
/// destination, the default, names an absolute `path`, and `stdout` takes
/// none of the file-only settings.
fn set_audit_destination_constraints(schema: &mut Value) {
    if let Some(audit) = schema
        .pointer_mut("/$defs/AuditConfig")
        .and_then(Value::as_object_mut)
    {
        audit.insert(
            "if".to_owned(),
            serde_json::json!({
                "required": ["destination"],
                "properties": {"destination": {"const": "stdout"}}
            }),
        );
        audit.insert(
            "then".to_owned(),
            serde_json::json!({
                "not": {"anyOf": [
                    {"required": ["path"]},
                    {"required": ["rotateBytes"]},
                    {"required": ["retentionDays"]}
                ]}
            }),
        );
        audit.insert(
            "else".to_owned(),
            serde_json::json!({"required": ["path", "retentionDays"]}),
        );
    }
}

fn set_definition_property(
    schema: &mut Value,
    definition: &str,
    property: &str,
    keyword: &str,
    value: Value,
) {
    if let Some(member) = schema
        .get_mut("$defs")
        .and_then(|definitions| definitions.get_mut(definition))
        .and_then(|definition| definition.get_mut("properties"))
        .and_then(|properties| properties.get_mut(property))
        .and_then(Value::as_object_mut)
    {
        member.insert(keyword.to_owned(), value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{
        reads_block, DestinationsConfig, ReminderDestinationConfig, RetentionConfig,
        MAX_HOOK_DESTINATIONS, MAX_RECEIPT_RETENTION_DAYS,
    };
    use crate::operational::{OperationalProjectionConfig, OperationalResourceScope};
    use crate::source_busy::{
        BusyImportProfileConfig, MAX_BUSY_IMPORT_FRESHNESS_MINUTES, MAX_BUSY_IMPORT_SPAN_DAYS,
    };

    fn runtime_example() -> Value {
        let text = include_str!(
            "../../../products/scheduling/examples/standalone-exact-time/runtime.example.yaml"
        );
        RuntimeConfig::loader(crate::config::DEFAULT_POSTURE)
            .parse_str::<Value>(text, |_| None)
            .unwrap()
            .config
    }

    #[test]
    fn runtime_hooks_map_admits_explicit_private_plaintext() {
        let documents = runtime_documents().unwrap();
        let schema: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let mut runtime = runtime_example();
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&schema)
            .unwrap();
        runtime["destinations"]["hooks"]["observer"] = serde_json::json!({
            "url": "https://observer.example.test/events",
            "transport": "verified-tls",
            "allowedPrivateCidrs": ["10.20.0.0/24"],
            "hmacSha256KeyRef": "secret:file/observer-key"
        });
        assert!(validator.is_valid(&runtime));
        runtime["destinations"]["hooks"]["observer"]["url"] = "http://10.20.0.2/events".into();
        runtime["destinations"]["hooks"]["observer"]["transport"] =
            "private-network-plaintext".into();
        assert!(validator.is_valid(&runtime));
        let observer = &mut runtime["destinations"]["hooks"]["observer"];
        observer
            .as_object_mut()
            .unwrap()
            .remove("allowedPrivateCidrs");
        observer["url"] = "http://127.0.0.1/events".into();
        observer["transport"] = "loopback-plaintext".into();
        assert!(validator.is_valid(&runtime));
    }

    #[test]
    fn runtime_schema_is_deterministic_and_versioned() {
        let first = runtime_documents().unwrap();
        let second = runtime_documents().unwrap();
        assert_eq!(first, second);
        let document: Value = serde_json::from_str(&first[RUNTIME_SCHEMA_FILE]).unwrap();
        assert_eq!(document["$id"], SCHEDULING_RUNTIME_SCHEMA_ID);
        assert_eq!(
            document["$schema"],
            "https://json-schema.org/draft/2020-12/schema"
        );
        assert_eq!(
            document["title"],
            "Registry Scheduling runtime configuration"
        );
        assert_eq!(
            document["properties"]["apiVersion"]["const"],
            SCHEDULING_RUNTIME_API_VERSION
        );
        assert_eq!(
            document["properties"]["kind"]["const"],
            SCHEDULING_RUNTIME_KIND
        );
        // A missing identity block is refused at load, so the document
        // requires it.
        assert!(document["required"]
            .as_array()
            .unwrap()
            .contains(&Value::from("identity")));
    }

    #[test]
    fn the_schema_states_both_task_grant_status_choices_and_requires_one() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        // A missing member is refused at load (CFG-EMPTY-3), so the document
        // requires it and declares no default.
        assert!(document["required"]
            .as_array()
            .unwrap()
            .contains(&Value::from("taskGrantStatus")));
        let member = &document["properties"]["taskGrantStatus"];
        assert!(member.get("default").is_none(), "{member}");
        let forms = member["anyOf"].as_array().expect("two forms by node kind");
        assert_eq!(forms.len(), 2, "{member}");
        let keyword = forms
            .iter()
            .find(|form| form["type"] == "string")
            .expect("a keyword form");
        assert_eq!(keyword["const"], "unchecked-final-fifteen-minutes");
        let list = forms
            .iter()
            .find(|form| form["type"] == "array")
            .expect("a list form");
        assert_eq!(
            list["minItems"], 1,
            "an empty list is refused (CFG-EMPTY-2)"
        );
        assert_eq!(list["items"]["$ref"], "#/$defs/TaskGrantStatusConfig");
    }

    #[test]
    fn the_schema_states_the_bounds_the_runtime_enforces() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        for (definition, property) in [
            ("PackageConfig", "root"),
            ("FileSecretProviderConfig", "root"),
        ] {
            assert_eq!(
                document["$defs"][definition]["properties"][property]["pattern"], "^/",
                "{definition}.{property} must be absolute"
            );
        }
        assert_eq!(
            document["$defs"]["AuditConfig"]["properties"]["path"]["pattern"],
            registry_platform_audit::ABSOLUTE_AUDIT_PATH_PATTERN,
            "the audit path must be absolute with no `..` segment"
        );
        for property in ["runtimeUrlRef", "migrationUrlRef", "caBundleRef"] {
            assert_eq!(
                document["$defs"]["PooledDatabaseConfig"]["properties"][property]["$ref"],
                "#/$defs/SecretReference",
                "PooledDatabaseConfig.{property} must be a secret reference"
            );
        }
        for definition in [
            "ReminderDestinationConfig",
            "ReminderPurposeDestinationConfig",
            "UrlHookDestinationConfig",
        ] {
            for property in ["hmacSha256KeyRef", "previousHmacSha256KeyRef"] {
                assert_eq!(
                    document["$defs"][definition]["properties"][property]["$ref"],
                    "#/$defs/SecretReference",
                    "{definition}.{property} must be a secret reference"
                );
            }
        }
        assert_eq!(
            document["$defs"]["SecretProvidersConfig"]["anyOf"],
            serde_json::json!([
                {"required": ["file"], "properties": {"file": {"$ref": "#/$defs/FileSecretProviderConfig"}}},
                {"required": ["environment"], "properties": {"environment": {"$ref": "#/$defs/EnvironmentSecretProviderConfig"}}}
            ]),
            "at least one secret provider must be configured"
        );
        assert_eq!(
            document["$defs"]["JwksSource"]["oneOf"][2]["properties"]["documentRef"]["$ref"],
            "#/$defs/SecretReference"
        );
        // The shared blocks carry their own bounds into this schema.
        assert_eq!(
            document["$defs"]["AuditConfig"]["properties"]["hashKeyRef"]["$ref"],
            "#/$defs/SecretReference"
        );
        // `allowedClients` is decided in every issuer entry (CFG-EMPTY-2), and
        // only as a list: `unrestricted` is not a client list.
        let issuer = &document["$defs"]["IssuerConfig"];
        assert_eq!(
            issuer["required"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|member| *member == "allowedClients")
                .count(),
            1
        );
        let clients = &issuer["properties"]["allowedClients"];
        assert!(clients.get("default").is_none());
        assert!(clients.get("$ref").is_none(), "{clients}");
        assert_eq!(clients["type"], "array");
        assert_eq!(clients["minItems"], 1);
        assert_eq!(clients["items"]["minLength"], 1);
        // The description gives Scheduling's own reason for the refusal.
        let description = issuer["description"].as_str().unwrap();
        assert!(description.contains("every client the issuer verifies"));
        assert!(!description.contains("every route"));
        assert_eq!(clients["uniqueItems"], true);
        assert_eq!(
            document["$defs"]["OidcConfig"]["properties"]["issuers"]["minProperties"], 1,
            "at least one issuer entry"
        );
        let assertion_issuers = &issuer["properties"]["assertionIssuers"];
        assert_eq!(assertion_issuers["maxProperties"], 64);
        assert_eq!(assertion_issuers["propertyNames"]["maxLength"], 128);
        assert_eq!(assertion_issuers["additionalProperties"]["maxItems"], 16);
        assert_eq!(
            assertion_issuers["additionalProperties"]["items"]["maxLength"],
            512
        );
        assert_eq!(issuer["properties"]["issuer"]["$ref"], "#/$defs/Url");
        let audit = &document["$defs"]["AuditConfig"];
        assert_eq!(
            audit["properties"]["rotateBytes"]["minimum"],
            registry_platform_audit::MIN_AUDIT_ROTATE_BYTES
        );
        assert_eq!(
            audit["properties"]["retentionDays"]["maximum"],
            registry_platform_audit::MAX_AUDIT_RETAIN_DAYS
        );
        assert!(audit["properties"].get("retainDays").is_none());
        assert_eq!(audit["if"]["properties"]["destination"]["const"], "stdout");
        assert_eq!(
            audit["else"]["required"],
            serde_json::json!(["path", "retentionDays"])
        );
    }

    #[test]
    fn runtime_profile_schema_matches_the_reader_contract() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let oidc = &document["$defs"]["OidcConfig"]["properties"];
        for member in ["appointmentReadProfiles", "busyImportProfiles"] {
            assert_eq!(
                oidc[member]["propertyNames"]["$ref"], "#/$defs/LocalId",
                "{member} keys are local identifiers"
            );
        }

        let projection = &document["$defs"]["OperationalProjectionConfig"]["properties"]["fields"];
        assert_eq!(projection["uniqueItems"], true);
        assert!(!reads_block::<OperationalProjectionConfig>(
            &serde_json::json!({"fields": ["resource", "resource"]})
        ));

        let projection_products = &document["$defs"]["OperationalProjectionConfig"]["properties"]
            ["externalReferenceProducts"];
        assert_eq!(projection_products["uniqueItems"], true);
        assert_eq!(projection_products["items"]["$ref"], "#/$defs/LocalId");
        assert!(!reads_block::<OperationalProjectionConfig>(
            &serde_json::json!({
                "fields": ["resource"],
                "externalReferenceProducts": ["casework", "casework"]
            })
        ));

        let exact_resource_scope = document["$defs"]["OperationalResourceScope"]["oneOf"]
            .as_array()
            .unwrap()
            .iter()
            .find(|variant| variant["properties"]["type"]["const"] == "exact")
            .unwrap();
        let exact_ids = &exact_resource_scope["properties"]["ids"];
        assert_eq!(exact_ids["uniqueItems"], true);
        assert_eq!(exact_ids["items"]["$ref"], "#/$defs/LocalId");
        assert!(!reads_block::<OperationalResourceScope>(
            &serde_json::json!({"type": "exact", "ids": ["station-1", "station-1"]})
        ));

        let busy = &document["$defs"]["BusyImportProfileConfig"]["properties"];
        assert_eq!(busy["resources"]["uniqueItems"], true);
        assert_eq!(busy["resources"]["items"]["$ref"], "#/$defs/LocalId");
        for (member, minimum, maximum) in [
            (
                "maximumPastDays",
                0,
                registry_scheduling_core::MAXIMUM_HORIZON_DAYS,
            ),
            (
                "maximumFutureDays",
                0,
                registry_scheduling_core::MAXIMUM_HORIZON_DAYS,
            ),
            ("maximumSpanDays", 1, MAX_BUSY_IMPORT_SPAN_DAYS),
            (
                "maximumFreshnessMinutes",
                1,
                MAX_BUSY_IMPORT_FRESHNESS_MINUTES,
            ),
        ] {
            assert_eq!(busy[member]["minimum"], minimum);
            assert_eq!(busy[member]["maximum"], maximum);
        }
        let valid_busy = serde_json::json!({
            "scope": "scheduling:busy:staff",
            "sourceId": "staff-calendar",
            "resources": ["staff-a"],
            "maximumPastDays": 0,
            "maximumFutureDays": registry_scheduling_core::MAXIMUM_HORIZON_DAYS,
            "maximumSpanDays": MAX_BUSY_IMPORT_SPAN_DAYS,
            "maximumFreshnessMinutes": MAX_BUSY_IMPORT_FRESHNESS_MINUTES
        });
        assert!(reads_block::<BusyImportProfileConfig>(&valid_busy));
        let mut duplicate_busy = valid_busy.clone();
        duplicate_busy["resources"] = serde_json::json!(["staff-a", "staff-a"]);
        assert!(!reads_block::<BusyImportProfileConfig>(&duplicate_busy));

        assert!(reads_block::<OperationalResourceScope>(
            &serde_json::json!({"type": "unrestricted"})
        ));
        assert!(!reads_block::<OperationalResourceScope>(
            &serde_json::json!({"type": "unrestricted", "ids": ["station-1"]})
        ));
    }

    #[test]
    fn audit_schema_states_the_destination_rules_the_runtime_enforces() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let audit = serde_json::json!({
            "$defs": document["$defs"],
            "$ref": "#/$defs/AuditConfig"
        });
        let validator = jsonschema::JSONSchema::compile(&audit).unwrap();
        let key = "secret:env/AUDIT_HASH_KEY";
        for accepted in [
            serde_json::json!({"hashKeyRef": key, "path": "/var/lib/scheduling/audit.jsonl",
                "retentionDays": 90}),
            serde_json::json!({"hashKeyRef": key, "destination": "file", "path": "/audit.jsonl",
                "rotateBytes": 1_048_576, "retentionDays": 1}),
            serde_json::json!({"hashKeyRef": key, "destination": "stdout"}),
        ] {
            assert!(validator.is_valid(&accepted), "{accepted}");
            assert!(
                reads_block::<crate::config::AuditConfig>(&accepted),
                "{accepted}"
            );
        }
        for refused in [
            serde_json::json!({"hashKeyRef": key}),
            serde_json::json!({"hashKeyRef": key, "path": "/audit.jsonl"}),
            // The reader refuses an explicit null (CFG-EMPTY-1).
            serde_json::json!({"hashKeyRef": key, "path": null, "retentionDays": 1}),
            serde_json::json!({"hashKeyRef": key, "destination": "stdout", "path": null}),
            serde_json::json!({"hashKeyRef": key, "path": "audit.jsonl", "retentionDays": 1}),
            serde_json::json!({"hashKeyRef": key, "path": "/audit.jsonl", "retentionDays": 0}),
            serde_json::json!({"hashKeyRef": key, "path": "/audit.jsonl", "retainDays": 1}),
            serde_json::json!({"hashKeyRef": key, "destination": "stdout", "path": "/audit.jsonl"}),
            serde_json::json!({"hashKeyRef": key, "destination": "stdout", "rotateBytes": 1_048_576}),
            serde_json::json!({"hashKeyRef": key, "destination": "stdout", "retentionDays": 1}),
        ] {
            assert!(!validator.is_valid(&refused), "{refused}");
        }
    }

    #[test]
    fn optional_call_context_uses_the_shared_verifier_and_requires_the_file_provider() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let shared: Value = serde_json::from_str(
            &registry_platform_config::schema::shared_blocks_document().unwrap(),
        )
        .unwrap();
        assert_eq!(
            document["$defs"]["AuthenticationConfig"]["properties"]["callContext"]["$ref"],
            "#/$defs/CallContextVerifierConfig"
        );
        assert_eq!(
            document["$defs"]["CallContextVerifierConfig"],
            shared["$defs"]["CallContextVerifierConfig"]
        );

        let validator = jsonschema::JSONSchema::compile(&document).unwrap();
        let mut runtime = runtime_example();
        // The issuer uses discovery. Only the call context needs a mounted key set.
        runtime["secretProviders"] = serde_json::json!({"environment": {}});
        runtime["database"]["runtimeUrlRef"] = "secret:env/RUNTIME_URL".into();
        runtime["database"]["migrationUrlRef"] = "secret:env/MIGRATION_URL".into();
        runtime["audit"]["hashKeyRef"] = "secret:env/AUDIT_KEY".into();
        assert!(validator.is_valid(&runtime));

        runtime["authentication"]["callContext"] = serde_json::json!({
            "trustDomain": "https://session.example.test",
            "jwksSource": {"type": "static", "documentRef": "secret:file/session.json"}
        });
        let errors = validator
            .validate(&runtime)
            .expect_err("callContext requires secretProviders.file");
        let paths: Vec<_> = errors
            .map(|error| error.instance_path.to_string())
            .collect();
        assert_eq!(paths, ["/secretProviders"]);

        runtime["secretProviders"]["file"] = serde_json::json!({"root": "/run/secrets"});
        assert!(validator.is_valid(&runtime));
    }

    #[test]
    fn a_static_key_set_document_in_any_issuer_entry_needs_its_secret_provider() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let rule = serde_json::json!({"$defs": document["$defs"], "allOf": document["allOf"]});
        let validator = jsonschema::JSONSchema::compile(&rule).unwrap();
        let file_with = |partners: Value, providers: Option<Value>| {
            let mut file = serde_json::json!({"authentication": {"oidc": {"issuers": {
                "main": {"issuer": "https://id.example.org/realms/registry"},
                "partners": partners,
            }}}});
            if let Some(providers) = providers {
                file["secretProviders"] = providers;
            }
            validator.is_valid(&file)
        };
        let environment_document =
            serde_json::json!({"jwksSource": {"documentRef": "secret:env/PARTNER_JWKS"}});
        let file_document =
            serde_json::json!({"jwksSource": {"documentRef": "secret:file/partner-jwks"}});
        let environment = serde_json::json!({"environment": {}});

        assert!(!file_with(environment_document.clone(), None));
        assert!(file_with(environment_document, Some(environment.clone())));
        assert!(!file_with(file_document, Some(environment)));
        assert!(file_with(
            serde_json::json!({"issuer": "https://login.partner.example/v2.0"}),
            None
        ));
    }

    #[test]
    fn the_schema_states_the_database_identity_grammar_the_runtime_enforces() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let validator =
            jsonschema::JSONSchema::compile(&document["properties"]["identity"]).unwrap();
        let with_id =
            |database_id: &str| validator.is_valid(&serde_json::json!({"databaseId": database_id}));
        for accepted in ["scheduling-production", "a", "two words", "caf\u{e9}"] {
            assert!(with_id(accepted), "{accepted:?} must be accepted");
        }
        for refused in [
            "",
            " ",
            " leading",
            "trailing ",
            "\u{a0}no-break",
            "ideographic\u{3000}",
            "line\u{2028}",
            "bell\u{7}inside",
            "next-line\u{85}inside",
            "tab\tinside",
        ] {
            assert!(!with_id(refused), "{refused:?} must be refused");
        }
    }

    /// Issue #1916: every retention period the schema accepts is one the
    /// runtime starts on, and every one it refuses is one the runtime refuses.
    #[test]
    fn the_schema_states_the_retention_bounds_the_runtime_enforces() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let retention = serde_json::json!({
            "$defs": document["$defs"],
            "$ref": "#/$defs/RetentionConfig"
        });
        let validator = jsonschema::JSONSchema::compile(&retention).unwrap();
        let periods = [
            0,
            1,
            7,
            30,
            31,
            365,
            u64::from(MAX_RECEIPT_RETENTION_DAYS),
            u64::from(MAX_RECEIPT_RETENTION_DAYS) + 1,
        ];
        for claim_owner_days in periods {
            let document = serde_json::json!({"claimOwnerRetentionDays": claim_owner_days});
            assert_eq!(
                validator.is_valid(&document),
                reads_block::<RetentionConfig>(&document),
                "schema and runtime disagree on {document}"
            );
        }
        for attempt_receipt_days in periods {
            for hook_payload_days in periods {
                let document = serde_json::json!({
                    "receiptRetentionDays": attempt_receipt_days,
                    "hookPayloadRetentionDays": hook_payload_days,
                });
                assert_eq!(
                    validator.is_valid(&document),
                    reads_block::<RetentionConfig>(&document),
                    "the schema and the runtime disagree on {document}"
                );
            }
        }
    }

    /// Issue #1928: every hook destination binding the schema accepts is one
    /// the runtime starts on, and every one it refuses is one the runtime
    /// refuses, at each bound's edge on both sides.
    #[test]
    fn the_schema_states_the_hook_destination_bounds_the_runtime_enforces() {
        let documents = runtime_documents().unwrap();
        let document: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let destinations = serde_json::json!({
            "$defs": document["$defs"],
            "$ref": "#/$defs/DestinationsConfig"
        });
        let validator = jsonschema::JSONSchema::compile(&destinations).unwrap();
        let binding = |timeout: u32, attempts: u8| {
            serde_json::json!({
                "url": "https://events.example.test/scheduling",
                "hmacSha256KeyRef": "secret:file/hook-key",
                "attemptTimeoutMilliseconds": timeout,
                "maximumAttempts": attempts
            })
        };
        let mut cases = Vec::new();
        for (timeout, accepted) in [
            (0, false),
            (99, false),
            (100, true),
            (5_000, true),
            (10_000, true),
            (10_001, false),
            (u32::MAX, false),
        ] {
            cases.push((
                serde_json::json!({"appointment-events": binding(timeout, 8)}),
                accepted,
            ));
        }
        for (attempts, accepted) in [
            (0, false),
            (1, true),
            (8, true),
            (20, true),
            (21, false),
            (u8::MAX, false),
        ] {
            cases.push((
                serde_json::json!({"appointment-events": binding(5_000, attempts)}),
                accepted,
            ));
        }
        for (id, accepted) in [
            ("a".to_owned(), true),
            ("appointment-events".to_owned(), true),
            ("events_2".to_owned(), true),
            ("a".repeat(64), true),
            ("a".repeat(65), false),
            (String::new(), false),
            ("Events".to_owned(), false),
            ("2events".to_owned(), false),
            ("-events".to_owned(), false),
            ("events.v1".to_owned(), false),
            ("events v1".to_owned(), false),
            ("\u{e9}v\u{e9}nements".to_owned(), false),
            ("events\n".to_owned(), false),
        ] {
            cases.push((serde_json::json!({id: binding(5_000, 8)}), accepted));
        }
        for (count, accepted) in [
            (0, true),
            (1, true),
            (MAX_HOOK_DESTINATIONS, true),
            (MAX_HOOK_DESTINATIONS + 1, false),
        ] {
            let hooks: serde_json::Map<String, Value> = (0..count)
                .map(|n| (format!("destination-{n}"), binding(5_000, 8)))
                .collect();
            cases.push((Value::Object(hooks), accepted));
        }
        for (hooks, accepted) in cases {
            let document = serde_json::json!({"hooks": hooks});
            assert_eq!(
                reads_block::<DestinationsConfig>(&document),
                accepted,
                "the runtime decides {document} against its stated bounds"
            );
            assert_eq!(
                validator.is_valid(&document),
                accepted,
                "the schema and the runtime disagree on {document}"
            );
        }
    }

    #[test]
    fn reminder_schema_and_reader_refuse_explicit_transport() {
        let documents = runtime_documents().unwrap();
        let schema: Value = serde_json::from_str(&documents[RUNTIME_SCHEMA_FILE]).unwrap();
        let reminder = serde_json::json!({
            "$schema": schema["$schema"],
            "$defs": schema["$defs"],
            "$ref": "#/$defs/ReminderDestinationConfig"
        });
        let validator = jsonschema::JSONSchema::options()
            .with_draft(jsonschema::Draft::Draft202012)
            .compile(&reminder)
            .unwrap();
        let mut binding = serde_json::json!({
            "url": "https://receiver.example.test/reminders",
            "hmacSha256KeyRef": "secret:file/reminder-key",
            "allowedPrivateCidrs": ["10.20.0.0/24"],
            "purposes": {
                "reminder": {
                    "url": "https://receiver.example.test/purpose",
                    "hmacSha256KeyRef": "secret:file/purpose-key",
                }
            }
        });
        assert!(validator.is_valid(&binding));
        assert!(reads_block::<ReminderDestinationConfig>(&binding));
        for transport in [
            "verified-tls",
            "loopback-plaintext",
            "private-network-plaintext",
        ] {
            binding["transport"] = transport.into();
            assert!(!validator.is_valid(&binding), "{transport}");
            assert!(
                !reads_block::<ReminderDestinationConfig>(&binding),
                "{transport}"
            );
        }
    }

    #[test]
    fn committed_runtime_schema_matches_generated_bytes() {
        let generated = runtime_documents().unwrap();
        let committed = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/scheduling/generated/runtime")
            .join(RUNTIME_SCHEMA_FILE);
        assert_eq!(
            std::fs::read_to_string(committed).unwrap(),
            generated[RUNTIME_SCHEMA_FILE]
        );
    }
}
