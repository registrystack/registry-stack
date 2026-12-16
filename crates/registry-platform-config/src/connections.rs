// SPDX-License-Identifier: Apache-2.0

//! The offline contract for a deployment's function connection mappings.

use std::{collections::BTreeMap, net::IpAddr, path::Path};

use registry_platform_yaml::{
    BoundedU32, Diagnostic, LocalId, Report, SecretProvider, SecretReference,
};
use serde::{Deserialize, Serialize};

use crate::{service_compiler::valid_connection_name, RuntimeConfigLoader, RuntimeEnvelope};

pub const API_VERSION: &str = "id.registrystack.org/formats/platform/connections/v1alpha1";
pub const KIND: &str = "PlatformConnectionsConfig";

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConnectionsConfig {
    /// Destination settings keyed by the connection name from the service declaration.
    #[cfg_attr(feature = "schema", schemars(schema_with = "connection_map_schema"))]
    pub connections: BTreeMap<LocalId, ConnectionMapping>,
}

#[derive(Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionMapping {
    /// Set to `true`, with no other fields, to ask the deployment to provide a PostgreSQL database for this connection.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "provided_schema"))]
    pub provided: Option<bool>,
    /// A literal IP address or a lowercase DNS name.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "host_schema"))]
    pub host: Option<String>,
    /// The upstream TCP port.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "port_schema"))]
    pub port: Option<BoundedU32<1, 65535>>,
    /// A PostgreSQL database name of 1 to 63 UTF-8 bytes.
    #[cfg_attr(
        feature = "schema",
        schemars(
            extend("type" = "string"),
            length(min = 1, max = 63),
            regex(pattern = r"^[^\x00-\x1f\x7f]+$")
        )
    )]
    pub database: Option<String>,
    /// The PostgreSQL credential file under the deployment's credential directory.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "file_reference_schema"))]
    pub credential_ref: Option<SecretReference>,
    /// Optional PostgreSQL CA bundle file under the deployment's credential directory. Omit to verify against the runtime's public trusted roots.
    #[serde(default)]
    #[cfg_attr(feature = "schema", schemars(schema_with = "file_reference_schema"))]
    pub ca_bundle_ref: Option<SecretReference>,
}

/// Read the mapping without DNS resolution or access to the referenced files.
pub fn read_connections(file: &Path) -> Report {
    let loader = RuntimeConfigLoader::new_without_posture(RuntimeEnvelope {
        api_version: API_VERSION,
        kind: KIND,
    });
    let checked =
        loader.check_offline::<ConnectionsConfig>(file, false, |_| "stand-in.example.invalid");
    let Some(loaded) = checked.loaded.as_ref() else {
        return checked.report_with(KIND, []);
    };
    let mut findings = Vec::new();
    for (name, mapping) in &loaded.config.connections {
        let pointer = format!("/connections/{name}");
        if !valid_connection_name(name) {
            findings.push(checked.error_at_key(
                KIND,
                "platform.connections.invalid-name",
                &pointer,
                "A connection name must be a DNS label.",
                "Use 1 to 30 lower-case letters, digits and hyphens, starting with a letter and ending with a letter or digit.",
            ));
        }
        let has_target_member = mapping.host.is_some()
            || mapping.port.is_some()
            || mapping.database.is_some()
            || mapping.credential_ref.is_some()
            || mapping.ca_bundle_ref.is_some();
        if let Some(provided) = mapping.provided {
            if !provided {
                findings.push(checked.error_at(
                    KIND,
                    "platform.connections.invalid-provided",
                    &format!("{pointer}/provided"),
                    "A provided connection mapping must set provided to true.",
                    "Write provided: true with no other fields for a provided PostgreSQL database, or remove provided and supply host and port.",
                ));
            }
            if has_target_member {
                findings.push(checked.error_at_key(
                    KIND,
                    "platform.connections.provided-with-other-fields",
                    &format!("{pointer}/provided"),
                    "A provided connection mapping must not set any other member.",
                    "Keep only provided: true, or remove provided and supply the destination fields.",
                ));
            }
            continue;
        }
        match (&mapping.host, &mapping.port) {
            (None, None) => {
                findings.push(checked.error_at_key(
                    KIND,
                    "config.missing-key",
                    &pointer,
                    "A connection mapping requires either provided: true or both host and port.",
                    "Write provided: true for a provided PostgreSQL database, or supply both host and port.",
                ));
            }
            (None, Some(_)) => {
                findings.push(checked.error_at_key(
                    KIND,
                    "config.missing-key",
                    &pointer,
                    "the required member `host` is missing",
                    "Add `host`.",
                ));
            }
            (Some(_), None) => {
                findings.push(checked.error_at_key(
                    KIND,
                    "config.missing-key",
                    &pointer,
                    "the required member `port` is missing",
                    "Add `port`.",
                ));
            }
            (Some(_), Some(_)) => {}
        }
        if mapping.database.is_some() != mapping.credential_ref.is_some() {
            findings.push(checked.error_at_key(
                KIND,
                "config.missing-key",
                &pointer,
                "A PostgreSQL mapping requires both database and credentialRef.",
                "Supply both members for PostgreSQL. For TCP, omit both.",
            ));
        }
        if mapping.ca_bundle_ref.is_some()
            && (mapping.database.is_none() || mapping.credential_ref.is_none())
        {
            findings.push(checked.error_at_key(
                KIND,
                "platform.connections.ca-bundle-without-database",
                &format!("{pointer}/caBundleRef"),
                "A CA bundle applies only to a PostgreSQL mapping with both database and credentialRef.",
                "Supply both database and credentialRef for PostgreSQL, or remove caBundleRef.",
            ));
        }
        let mut error = |code, pointer: &str, message, action| {
            findings.push(checked.error_at(KIND, code, pointer, message, action));
        };
        for member in ["host", "database"] {
            let value_pointer = format!("{pointer}/{member}");
            if checked.defers(&value_pointer) {
                error(
                    "config.substitution-not-allowed",
                    &value_pointer,
                    "Connection mappings use literal values.",
                    "Write the value, or template the whole file.",
                );
            }
        }
        if let Some(host) = mapping.host.as_deref() {
            if let Some((code, message)) = host_refusal(host) {
                error(
                    code,
                    &format!("{pointer}/host"),
                    message,
                    "Use a destination IP address or lowercase DNS name permitted by the deployment.",
                );
            }
        }
        if mapping.database.as_ref().is_some_and(|database| {
            database.is_empty()
                || database.len() > 63
                || database.bytes().any(|byte| byte.is_ascii_control())
        }) {
            error(
                "platform.connections.invalid-database",
                &format!("{pointer}/database"),
                "The database name must contain 1 to 63 UTF-8 bytes and no ASCII control characters.",
                "Write a valid PostgreSQL database name.",
            );
        }
        if mapping
            .credential_ref
            .as_ref()
            .is_some_and(|reference| reference.provider() != SecretProvider::File)
        {
            error(
                "platform.connections.credential-provider",
                &format!("{pointer}/credentialRef"),
                "The credential must refer to a file.",
                "Write the reference as secret:file/name.",
            );
        }
        if mapping
            .ca_bundle_ref
            .as_ref()
            .is_some_and(|reference| reference.provider() != SecretProvider::File)
        {
            error(
                "platform.connections.ca-bundle-provider",
                &format!("{pointer}/caBundleRef"),
                "The CA bundle must refer to a file.",
                "Write the reference as secret:file/name.",
            );
        }
    }
    checked.report_with(KIND, findings)
}

fn host_refusal(host: &str) -> Option<(&'static str, &'static str)> {
    let refused = if let Ok(ip) = host.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(address) => {
                let octets = address.octets();
                matches!(octets[0], 0 | 127 | 224..=255)
                    || address.is_link_local()
                    // The reference Compose relay listens on this isolated bridge.
                    || matches!(
                        octets,
                        [100, 100, 100, 200] | [168, 63, 129, 16] | [172, 30, 51, 0..=15]
                    )
            }
            IpAddr::V6(address) => {
                address.is_unicast_link_local()
                    || address.is_multicast()
                    || address.to_ipv4_mapped().is_some()
                    // Include IPv4-compatible and IPv4-translated forms.
                    || matches!(
                        address.segments(),
                        [0, 0, 0, 0, 0, 0, ..]
                            | [0, 0, 0, 0, 0xffff, 0, ..]
                            | [0x64, 0xff9b, 0, 0, 0, 0, ..]
                            | [0x64, 0xff9b, 1, ..]
                            | [0x2002, ..]
                            | [0xfd00, 0xec2, ..]
                    )
            }
        }
    } else {
        if !valid_dns_host(host) {
            return Some((
                "platform.connections.invalid-host",
                "Write an IP address or a lowercase DNS name.",
            ));
        }
        host == "localhost"
            || host.ends_with(".localhost")
            || host == "metadata"
            || host.starts_with("metadata.")
    };
    refused.then_some((
        "platform.connections.refused-host",
        "Loopback, metadata and reserved destinations are refused.",
    ))
}

fn valid_dns_host(host: &str) -> bool {
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    host.len() <= 253
        && host.rsplit('.').next().is_some_and(|last| {
            last.bytes()
                .any(|byte| byte.is_ascii_lowercase() || byte == b'-')
        })
        && host.split('.').all(|label| {
            let bytes = label.as_bytes();
            bytes.len() <= 63
                && bytes.first().copied().is_some_and(alphanumeric)
                && bytes.last().copied().is_some_and(alphanumeric)
                && bytes.iter().all(|&byte| alphanumeric(byte) || byte == b'-')
        })
}

/// The check's machine-readable result, without any mapping values.
#[derive(Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ConnectionsCheckReport<'a> {
    pub ok: bool,
    pub command: &'static str,
    pub status: &'static str,
    pub api_version: &'static str,
    pub kind: &'static str,
    pub version: &'a str,
    pub diagnostics: &'a [Diagnostic],
}

pub const CHECK_REPORT_API_VERSION: &str =
    "id.registrystack.org/formats/platform/connections-check-report/v1alpha1";
pub const CHECK_REPORT_KIND: &str = "PlatformConnectionsCheckReport";

#[cfg(feature = "schema")]
fn connection_map_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "object",
        "propertyNames": crate::service_compiler::connection_name_schema(generator),
        "additionalProperties": generator.subschema_for::<ConnectionMapping>(),
    })
}

#[cfg(feature = "schema")]
fn file_reference_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut reference = generator.subschema_for::<SecretReference>();
    reference.insert("pattern".to_owned(), "^secret:file/".into());
    reference
}

#[cfg(feature = "schema")]
fn provided_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "boolean",
        "const": true,
    })
}

#[cfg(feature = "schema")]
fn port_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    generator.subschema_for::<BoundedU32<1, 65535>>()
}

#[cfg(feature = "schema")]
fn host_schema(_: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let label = "[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?";
    schemars::json_schema!({
        "type": "string",
        "anyOf": [
            {"format": "ipv4"},
            {"format": "ipv6"},
            {
                "maxLength": 253,
                "pattern": format!(r"^(?:{label}\.)*{label}$"),
                "not": {"pattern": r"(?:^|\.)[0-9]+$"}
            }
        ]
    })
}

#[cfg(feature = "schema")]
pub fn schemas() -> Result<[(&'static str, String); 2], serde_json::Error> {
    use serde_json::{json, to_string_pretty, to_value};

    let envelope = |schema: &mut serde_json::Value, id, version, kind| {
        schema["$id"] = json!(id);
        schema["properties"]["apiVersion"] = json!({"type": "string", "const": version});
        schema["properties"]["kind"] = json!({"type": "string", "const": kind});
    };
    let mut config = to_value(schemars::schema_for!(ConnectionsConfig))?;
    envelope(
        &mut config,
        "https://id.registrystack.org/schemas/platform/connections/connections.v1alpha1.schema.json",
        API_VERSION,
        KIND,
    );
    config["required"] = json!(["apiVersion", "kind", "connections"]);
    config["$defs"]["ConnectionMapping"]["if"] = json!({
        "required": ["provided"],
    });
    config["$defs"]["ConnectionMapping"]["then"] = json!({
        "maxProperties": 1,
    });
    config["$defs"]["ConnectionMapping"]["else"] = json!({
        "required": ["host", "port"],
    });
    config["$defs"]["ConnectionMapping"]["dependentRequired"] = json!({
        "database": ["credentialRef"],
        "credentialRef": ["database"],
        "caBundleRef": ["database", "credentialRef"],
    });
    for member in ["provided", "host", "port", "credentialRef", "caBundleRef"] {
        config["$defs"]["ConnectionMapping"]["properties"][member]
            .as_object_mut()
            .expect("each optional mapping member has an object schema")
            .remove("default");
    }

    let mut report = to_value(schemars::schema_for!(ConnectionsCheckReport<'static>))?;
    envelope(
        &mut report,
        "https://id.registrystack.org/schemas/platform/connections-check-report/connections-check-report.v1alpha1.schema.json",
        CHECK_REPORT_API_VERSION,
        CHECK_REPORT_KIND,
    );
    report["properties"]["command"] =
        json!({"type": "string", "const": "service-check-connections"});
    report["properties"]["status"] =
        json!({"type": "string", "enum": ["complete", "domain-refusal", "operational-failure"]});
    for definition in ["Diagnostic", "Related", "Source"] {
        report["$defs"][definition]["additionalProperties"] = json!(false);
    }
    for definition in ["Related", "Source"] {
        for field in ["line", "column"] {
            report["$defs"][definition]["properties"][field] = json!({
                "type": "integer", "minimum": 1, "maximum": u64::MAX
            });
        }
    }
    Ok([
        ("connections.schema.json", to_string_pretty(&config)? + "\n"),
        (
            "connections-check-report.schema.json",
            to_string_pretty(&report)? + "\n",
        ),
    ])
}

#[cfg(all(test, feature = "schema"))]
mod tests {
    #[test]
    fn generated_connections_schemas_match() {
        let [(_, config), (_, report)] = super::schemas().unwrap();
        assert_eq!(
            config,
            include_str!(
                "../../../products/platform/generated/connections/connections.schema.json"
            )
        );
        assert_eq!(
            report,
            include_str!(
                "../../../products/platform/generated/connections/connections-check-report.schema.json"
            )
        );
    }
}
