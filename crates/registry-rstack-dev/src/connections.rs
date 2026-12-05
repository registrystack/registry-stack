// SPDX-License-Identifier: Apache-2.0
//! Declaration-bound connection mappings and credentials for the preview host.

use anyhow::{Context, Result};
use registry_platform_config::{
    service_compiler::{CompiledConnection as Declaration, ConnectionKind as Kind},
    sha256_uri,
};
use registry_platform_yaml::{BoundedU32, LocalId};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    path::{Path, PathBuf},
};

use super::{
    docker::Docker,
    plan::{SemanticRefusal, SemanticResult},
    preview::BuildPlan,
    write_private,
};

pub(super) const DATABASES_MARKER: &str = "function-postgres";

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub(super) struct TcpAddress {
    /// A DNS name or an IP address of the development service.
    #[cfg_attr(feature = "schema", schemars(length(min = 1, max = 253)))]
    host: String,
    /// The destination TCP port.
    port: BoundedU32<1, 65535>,
}

#[cfg(feature = "schema")]
pub(super) fn tcp_addresses_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut name = generator.subschema_for::<LocalId>();
    name.insert(
        "pattern".to_owned(),
        "^[a-z]([a-z0-9-]{0,28}[a-z0-9])?$".into(),
    );
    schemars::json_schema!({
        "type": "object",
        "propertyNames": name,
        "additionalProperties": generator.subschema_for::<TcpAddress>(),
    })
}

impl TcpAddress {
    fn valid_host(&self) -> bool {
        let host = &self.host;
        host.parse::<IpAddr>().is_ok()
            || (host.len() <= 253
                && host
                    .strip_suffix('.')
                    .unwrap_or(host)
                    .split('.')
                    .all(|label| {
                        let label = label.as_bytes();
                        label.len() <= 63
                            && label.first().is_some_and(u8::is_ascii_alphanumeric)
                            && label.last().is_some_and(u8::is_ascii_alphanumeric)
                            && label
                                .iter()
                                .all(|byte| byte.is_ascii_alphanumeric() || *byte == b'-')
                    }))
    }
}

pub(super) fn check_mappings(
    declarations: &BTreeMap<LocalId, Declaration>,
    addresses: &BTreeMap<LocalId, TcpAddress>,
) -> SemanticResult<()> {
    for (key, declaration) in declarations {
        let name = key.as_str();
        if declaration.kind == Kind::Tcp && !addresses.contains_key(key) {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}"),
                format!("TCP connection {name} has no development mapping."),
                format!("Set connections.{name} in dev.yaml with its host and port."),
            ));
        }
    }
    for (key, address) in addresses {
        let name = key.as_str();
        if name.len() > 30 || name.contains('_') || name.ends_with('-') {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}"),
                "TCP connection names must end with a letter or digit and use at most 30 lowercase letters, digits or hyphens.",
                "Use the same valid connection name in dev.yaml and service.yaml.",
            ));
        }
        if declarations.get(key).map(|declaration| declaration.kind) != Some(Kind::Tcp) {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}"),
                format!("The service declares no TCP connection named {name}."),
                format!("Remove connections.{name} from dev.yaml, or declare it as tcp in service.yaml."),
            ));
        }
        if !address.valid_host() {
            return Err(SemanticRefusal::new(
                format!("/connections/{name}/host"),
                format!("TCP connection {name} needs a DNS name or an IP address."),
                format!("Set connections.{name}.host in dev.yaml without a scheme, port or path."),
            ));
        }
    }
    Ok(())
}

/// Stable, ASCII names with a digest of the full pair to distinguish prefixes
/// that truncate or normalise to the same spelling.
pub(super) fn postgres_names(service: &str, connection: &str) -> (String, String) {
    let qualified = format!("{service}/{connection}");
    let digest = sha256_uri(qualified.as_bytes());
    let prefix: String = qualified
        .bytes()
        .take(43)
        .map(|byte| {
            if byte.is_ascii_alphanumeric() {
                char::from(byte)
            } else {
                '_'
            }
        })
        .collect();
    let stem = format!("{prefix}_{}", &digest["sha256:".len()..][..16]);
    (format!("db_{stem}"), format!("rw_{stem}"))
}

/// Private inputs the preview host resolves to its HostCall values.
#[derive(Serialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub(super) enum HostInput {
    Postgres {
        #[serde(rename = "urlFile")]
        url_file: PathBuf,
    },
    Tcp(TcpAddress),
}

pub(super) fn start(
    root: &Path,
    run_id: &str,
    plan: &BuildPlan,
    addresses: &BTreeMap<LocalId, TcpAddress>,
    docker: &mut Option<Docker>,
    active: impl Fn() -> Result<()>,
) -> Result<BTreeMap<LocalId, HostInput>> {
    let used = plan.function_connection_names();
    let mut inputs = BTreeMap::new();
    if plan.has_postgres_connections() {
        if docker.is_none() {
            docker.replace(Docker::connect()?);
        }
        write_private(&root.join(DATABASES_MARKER), b"")?;
    }
    for (name, declaration) in &plan.connections {
        active()?;
        let input = match declaration.kind {
            Kind::Tcp => HostInput::Tcp(
                addresses
                    .get(name)
                    .context("missing checked TCP connection")?
                    .clone(),
            ),
            Kind::Postgres => {
                let service = plan
                    .service_id()
                    .context("missing preview connection service ID")?;
                let url = docker
                    .as_ref()
                    .context("missing connection Docker engine")?
                    .start_function_postgres(root, run_id, service.as_str(), name.as_str())
                    .with_context(|| {
                        format!("cannot start PostgreSQL connection {}", name.as_str())
                    })?;
                let url_file = root.join(format!("function-connection-{}-url", name.as_str()));
                write_private(&url_file, url.as_bytes())?;
                HostInput::Postgres { url_file }
            }
        };
        if used.contains(name) {
            inputs.insert(name.clone(), input);
        }
    }
    Ok(inputs)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn tcp_connections_need_a_matching_dev_yaml_mapping() {
        let declarations = BTreeMap::from([
            (
                LocalId::new("ledger").unwrap(),
                Declaration {
                    kind: Kind::Postgres,
                },
            ),
            (
                LocalId::new("mainframe").unwrap(),
                Declaration { kind: Kind::Tcp },
            ),
        ]);
        let missing = check_mappings(&declarations, &BTreeMap::new()).unwrap_err();
        assert!(missing
            .to_string()
            .contains("dev.yaml /connections/mainframe"));
        assert!(missing.to_string().contains("connections.mainframe"));

        let addresses: BTreeMap<LocalId, TcpAddress> = serde_json::from_value(json!({
            "mainframe": {"host": "::1", "port": 3270}
        }))
        .unwrap();
        assert!(check_mappings(&declarations, &addresses).is_ok());
        for name in ["ledger", "unlisted"] {
            let mut extra = addresses.clone();
            extra.insert(
                LocalId::new(name).unwrap(),
                addresses.values().next().unwrap().clone(),
            );
            assert!(check_mappings(&declarations, &extra)
                .unwrap_err()
                .to_string()
                .contains(&format!("dev.yaml /connections/{name}")));
        }
    }

    #[test]
    fn tcp_mapping_refuses_a_trailing_hyphen() {
        let name = LocalId::new("ledger-").unwrap();
        let declarations = BTreeMap::from([(name, Declaration { kind: Kind::Tcp })]);
        let addresses = serde_json::from_value(json!({
            "ledger-": {"host": "localhost", "port": 1234}
        }))
        .unwrap();
        let refusal = check_mappings(&declarations, &addresses).unwrap_err();
        assert!(refusal.to_string().contains("/connections/ledger-"));
        assert!(refusal.to_string().contains("end with a letter or digit"));
    }

    #[test]
    fn postgres_names_are_bounded_and_distinguish_normalised_names() {
        let service = "s".repeat(64);
        let connection = "a".repeat(30);
        let (database, role) = postgres_names(&service, &connection);
        assert!(database.len() <= 63 && role.len() <= 63);
        assert_ne!(database, role);
        assert_eq!(postgres_names(&service, &connection), (database, role));
        assert_ne!(
            postgres_names("service-a", "ledger"),
            postgres_names("service_a", "ledger")
        );
        assert_ne!(
            postgres_names(&service, &connection),
            postgres_names(&service, "elsewhere")
        );
    }
}
