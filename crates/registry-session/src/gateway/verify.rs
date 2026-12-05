// SPDX-License-Identifier: Apache-2.0

//! `gateway envoy --verify-assembled`: an assembled Envoy configuration checked
//! against what the runtime file generates.
//!
//! The check is an allow-list. It passes only a file it can read exactly as
//! Envoy reads it and whose every path to a request for the public authority
//! it can see: static resources, connection managers with inline routes, the
//! generated routes first in a virtual host of their own. Anything else is
//! refused with a finding that names the member and says why. It does not try
//! to model the rest of Envoy.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Read, Write},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    path::Path,
};

use registry_platform_config::{sha256_uri, TlsTermination};
use registry_platform_yaml::{Reader, Refusal, ScalarHook, ScalarSite, ScalarStyle};
use serde_json::{json, Value};

use super::*;
use crate::config::{door_sockets_overlap, FunctionConfig, GatewayAddress, ModuleProduct};
use crate::wire::{
    CALL_PASS_HEADER, CLIENT_HEADER, FETCH_SITE_HEADER, ORIGIN_HEADER, SOURCE_PROFILE_HEADER,
};

/// The most bytes of an assembled configuration `--verify-assembled` reads.
const MAXIMUM_ASSEMBLED_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const ROUTE_INVENTORY_API_VERSION: &str =
    "id.registrystack.org/formats/platform/session-route-inventory/v1alpha1";
pub(crate) const ROUTE_INVENTORY_KIND: &str = "PlatformSessionRouteInventory";

const MANAGER_TYPE: &str =
    "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
const ROUTER_TYPE: &str = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";
const CREDENTIAL_HEADERS: [&str; 5] = [
    AUTHORIZATION_HEADER,
    SOURCE_AUTHORIZATION_HEADER,
    COOKIE_HEADER,
    "set-cookie",
    CALL_PASS_HEADER,
];
/// The command operators that read what they format from an argument this
/// check cannot match against a header name: an expression (`CEL`,
/// `TYPED_CEL`) or a JSON list of other operators (`COALESCE`). `SECRET` and
/// `FILE_CONTENT` write out a secret or a file whatever serves them; their
/// formatters are refused too, and these stay refused should a build serve
/// them otherwise.
const UNREAD_COMMANDS: [&str; 5] = [
    "cel(",
    "typed_cel(",
    "coalesce(",
    "secret(",
    "file_content(",
];

/// The formatter extensions, by message type, that name what they read, so
/// the command check holds for them: metadata, and the request header without
/// its query. Every other `formatters` entry, or one without a type, is read
/// as copying a credential: CEL reads by an expression, a dynamic module runs
/// code, the secret and file content formatters write out what no header
/// names, and an unknown one could do any of these.
const NAMED_FORMATTERS: [&str; 2] = [
    "envoy.extensions.formatter.metadata.v3.Metadata",
    "envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery",
];

/// Members whose contents are free text to Envoy, so their keys may take any
/// case: metadata, a JSON body format and runtime values.
const FREE_FORM: [&str; 5] = [
    "metadata",
    "filter_metadata",
    "typed_filter_metadata",
    "json_format",
    "static_layer",
];

/// Members whose own keys are names (of filters or extensions) and whose
/// values are configuration again.
const NAMED: [&str; 2] = [
    "typed_per_filter_config",
    "typed_extension_protocol_options",
];

/// The plain words YAML 1.1 reads as booleans. Envoy's YAML reader does; the
/// platform reader, which follows YAML 1.2, reads them as text.
const YAML_1_1_BOOLEANS: [&str; 6] = ["y", "n", "yes", "no", "on", "off"];

/// Refuses, while the file is read, what Envoy and this check would read
/// differently: a field spelled other than in snake_case, which Envoy also
/// accepts as lowerCamelCase, and a YAML 1.1 boolean.
struct EnvoyReading;

impl ScalarHook for EnvoyReading {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        let Some((_, ancestors)) = site.keys.split_last() else {
            return Ok(());
        };
        let free = ancestors.iter().any(|key| FREE_FORM.contains(key))
            || ancestors.last().is_some_and(|key| NAMED.contains(key));
        if free || !site.text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Ok(());
        }
        Err(Refusal {
            code: "gateway.assembled.field-name".to_owned(),
            message: "this key holds an upper-case letter: Envoy also reads a field by its \
                      lowerCamelCase name, and this check reads only snake_case names"
                .to_owned(),
            suggested_action: "Write the field's snake_case name.".to_owned(),
        })
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        if site.style == ScalarStyle::Plain
            && YAML_1_1_BOOLEANS
                .iter()
                .any(|word| site.text.eq_ignore_ascii_case(word))
        {
            return Err(Refusal {
                code: "gateway.assembled.yaml-1-1-boolean".to_owned(),
                message: "a plain y, n, yes, no, on or off is a boolean to Envoy's YAML reader \
                          and text to this check: write true or false, or quote the word"
                    .to_owned(),
                suggested_action: "Write true or false, or quote the word if it is text."
                    .to_owned(),
            });
        }
        Ok(None)
    }
}

/// What the runtime file generates, parsed, for comparison with an assembled
/// configuration.
struct Expected {
    authority: String,
    /// The service's filters, in chain order.
    filters: Vec<Value>,
    /// Every generated route in order. The first [`PUBLIC_PATHS`] entries are
    /// the service's public routes.
    routes: Vec<Value>,
    /// The generated local reply mappers, which come first and in order.
    mappers: Vec<Value>,
    /// The generated static runtime layer, with a source pair.
    runtime_layer: Option<Value>,
    /// The Session clusters, in generation order; for a standalone file, the
    /// upstream clusters after them.
    clusters: Vec<Value>,
    /// The generated Session clusters alone: two, or three with a source pair.
    session_clusters: Vec<Value>,
    /// Every address and port a Session listener is reached at, as the
    /// gateway block and the runtime listeners write them, normalised by
    /// [`endpoint_host`].
    session_endpoints: Vec<(String, u64)>,
    /// The check and sender listeners, which answer a session cookie with
    /// credentials.
    private_listeners: Vec<PrivateListener>,
    /// The host's own filters the generated routes switch off.
    host_filters: Vec<String>,
    /// The host filters some generated route keeps on.
    kept: Vec<String>,
    /// The path prefixes the generated routes serve, `/session/` included.
    prefixes: Vec<String>,
    /// The clusters only generated routes may reach: every module and page
    /// upstream and the service's own.
    protected: Vec<String>,
    /// With a source pair, the sender routes' timeout in seconds.
    sender_timeout_seconds: Option<u64>,
    /// With a function, the generated internal listener, which the assembled
    /// file holds exactly, and the address it binds.
    internal_listener: Option<(Value, GatewayAddress)>,
    /// The generated Casework-only review listener and its bind address.
    review_listener: Option<(Value, GatewayAddress)>,
    /// With a function, the generated cluster of the function host, which no
    /// private manager may reach.
    function_clusters: Vec<String>,
    /// With a function, the generated internal listener's filters, which are
    /// held there exactly as generated: its head filter reads the internal
    /// door's prefix where the public one reads the functions'.
    internal_filters: Vec<Value>,
    /// With a function, the generated access log for the function routes.
    access_log: Vec<Value>,
}

impl Expected {
    fn new(config: &RuntimeConfig) -> Result<Self, GatewayError> {
        Self::from_fragments(config, generate(config)?)
    }

    fn from_fragments(
        config: &RuntimeConfig,
        files: Vec<super::GeneratedFile>,
    ) -> Result<Self, GatewayError> {
        let fragment = |name: &str| {
            files
                .iter()
                .find(|file| file.name == name)
                .ok_or_else(|| GatewayError::Refused(vec![format!("{name} is not generated")]))
                .and_then(parse_fragment)
        };
        let items = |value: Value| match value {
            Value::Array(items) => items,
            _ => Vec::new(),
        };
        let local_reply = fragment("local-reply.yaml")?;
        let mappers = local_reply
            .pointer("/local_reply_config/mappers")
            .cloned()
            .map(items)
            .filter(|mappers| !mappers.is_empty())
            .ok_or_else(|| {
                GatewayError::Refused(vec!["local-reply.yaml has no mapper".to_owned()])
            })?;
        fn route_upstream(
            upstream: Option<&crate::config::UpstreamConfig>,
        ) -> Option<(
            &str,
            &registry_platform_yaml::UniqueList<crate::config::FilterName>,
        )> {
            upstream.map(|upstream| (upstream.cluster.as_str(), &upstream.keep_host_filters))
        }
        let upstreams = config
            .modules
            .iter()
            .map(|module| {
                (
                    module.prefix.clone(),
                    route_upstream(module.upstream.as_ref()),
                )
            })
            .chain(
                config
                    .pages
                    .iter()
                    .map(|page| (page.prefix.clone(), route_upstream(page.upstream.as_ref()))),
            )
            .chain(
                config
                    .functions()
                    .iter()
                    .map(|function| (function.prefix(), None)),
            );
        let clusters = items(fragment("clusters.yaml")?);
        let runtime_layer = files
            .iter()
            .find(|file| file.name == "runtime-layer.yaml")
            .map(parse_fragment)
            .transpose()?;
        let mut kept = Vec::new();
        let mut prefixes = vec![SESSION_PREFIX.to_owned()];
        // With a function, the generated route for a path no function holds
        // serves the whole of the functions' prefix.
        if !config.functions().is_empty() {
            prefixes.push(FUNCTIONS_PREFIX.to_owned());
        }
        if config.has_machine_door() {
            prefixes.push(MACHINE_FUNCTIONS_PREFIX.to_owned());
        }
        let mut protected: Vec<String> = clusters
            .iter()
            .map(|cluster| name_of(cluster).to_owned())
            .collect();
        for (prefix, upstream) in upstreams {
            prefixes.push(prefix);
            if let Some((cluster, keep_host_filters)) = upstream {
                protected.push(cluster.to_owned());
                kept.extend(
                    keep_host_filters
                        .iter()
                        .map(|name| name.as_str().to_owned()),
                );
            }
        }
        let internal_listener = files
            .iter()
            .find(|file| file.name == "internal-listener.yaml")
            .map(parse_fragment)
            .transpose()?
            .zip(config.internal_door().cloned());
        let review_listener = files
            .iter()
            .find(|file| file.name == "review-listener.yaml")
            .map(parse_fragment)
            .transpose()?
            .zip(config.review_door().cloned());
        Ok(Self {
            authority: config
                .gateway_authority()
                .ok_or(GatewayError::NoGatewayBlock)?,
            filters: items(fragment("http-filters.yaml")?),
            routes: items(fragment("routes.yaml")?),
            mappers,
            runtime_layer,
            session_clusters: clusters.clone(),
            session_endpoints: session_endpoints(config),
            private_listeners: private_listeners(config),
            clusters,
            host_filters: config
                .gateway
                .iter()
                .flat_map(|gateway| gateway.host_filters.iter())
                .map(|name| name.as_str().to_owned())
                .collect(),
            kept,
            prefixes,
            protected,
            sender_timeout_seconds: super::sender_of(config)?.map(|sender| sender.timeout_seconds),
            function_clusters: internal_listener
                .iter()
                .map(|_| FUNCTIONS_CLUSTER.to_owned())
                .collect(),
            internal_filters: internal_listener
                .iter()
                .chain(review_listener.iter())
                .filter_map(|(listener, _)| {
                    listener.pointer("/filter_chains/0/filters/0/typed_config/http_filters")
                })
                .flat_map(|filters| filters.as_array().into_iter().flatten().cloned())
                .collect(),
            access_log: files
                .iter()
                .find(|file| file.name == "access-log.yaml")
                .map(parse_fragment)
                .transpose()?
                .map(items)
                .unwrap_or_default(),
            internal_listener,
            review_listener,
        })
    }

    fn is_session_cluster(&self, name: &str) -> bool {
        self.session_clusters
            .iter()
            .any(|cluster| name_of(cluster) == name)
    }
}

/// An endpoint address as compared with a Session listener's: an IP address
/// in its canonical form, with an IPv4-mapped IPv6 address as the IPv4
/// address it reaches, a name in lower case without a trailing dot.
fn endpoint_host(address: &str) -> String {
    address.parse::<IpAddr>().map_or_else(
        |_| address.trim_end_matches('.').to_ascii_lowercase(),
        |ip| ip.to_canonical().to_string(),
    )
}

/// Where a Session listener is reached: the gateway block's host at each of
/// its ports, and each runtime listener's own address.
fn session_endpoints(config: &RuntimeConfig) -> Vec<(String, u64)> {
    let mut endpoints = Vec::new();
    if let Some(gateway) = &config.gateway {
        let service = &gateway.service;
        let host = endpoint_host(service.host.as_str());
        for port in [
            Some(service.public_port.get()),
            Some(service.check_port.get()),
            service.sender_port.map(|port| port.get()),
            service.pass_check_port.map(|port| port.get()),
            service.machine_check_port.map(|port| port.get()),
            service.review_check_port.map(|port| port.get()),
        ]
        .into_iter()
        .flatten()
        {
            endpoints.push((host.clone(), u64::from(port)));
        }
    }
    for socket in [
        Some(config.listener.bind.0),
        Some(config.check_listener.0),
        config.sender_listener.map(|bind| bind.0),
        config.pass_check_listener.map(|bind| bind.0),
        config.machine_check_listener.map(|bind| bind.0),
        config.review_check_listener.map(|bind| bind.0),
    ]
    .into_iter()
    .flatten()
    {
        endpoints.push((
            socket.ip().to_canonical().to_string(),
            u64::from(socket.port()),
        ));
    }
    endpoints
}

/// A private listener, the check's, the sender's or the pass door's on the
/// service, or the gateway's internal listener: the ports it is reached and
/// bound at, the addresses that are its own (its bind address and, for a
/// Session listener, the gateway block's host when that is an address), and
/// whether it is bound to every address of its host.
struct PrivateListener {
    ports: Vec<u64>,
    addresses: Vec<IpAddr>,
    wildcard: bool,
}

fn private_listeners(config: &RuntimeConfig) -> Vec<PrivateListener> {
    let Some(gateway) = &config.gateway else {
        return Vec::new();
    };
    let service = &gateway.service;
    let host = service
        .host
        .as_str()
        .parse::<IpAddr>()
        .ok()
        .map(|ip| ip.to_canonical());
    let mut listeners: Vec<PrivateListener> = [
        Some((service.check_port.get(), config.check_listener.0)),
        service
            .sender_port
            .map(|port| port.get())
            .zip(config.sender_listener.map(|bind| bind.0)),
        service
            .pass_check_port
            .map(|port| port.get())
            .zip(config.pass_check_listener.map(|bind| bind.0)),
        service
            .machine_check_port
            .map(|port| port.get())
            .zip(config.machine_check_listener.map(|bind| bind.0)),
        service
            .review_check_port
            .map(|port| port.get())
            .zip(config.review_check_listener.map(|bind| bind.0)),
    ]
    .into_iter()
    .flatten()
    .map(|(port, bind)| PrivateListener {
        ports: vec![u64::from(port), u64::from(bind.port())],
        addresses: [Some(bind.ip().to_canonical()), host]
            .into_iter()
            .flatten()
            .collect(),
        wildcard: bind.ip().to_canonical().is_unspecified(),
    })
    .collect();
    // The internal listener lends a function host's pass to whoever reaches
    // it: no cluster may lead a host route there. Its socket file, in the
    // Unix form, is checked apart.
    for bind in [config.internal_door(), config.review_door()]
        .into_iter()
        .flatten()
        .filter_map(GatewayAddress::socket_addr)
    {
        listeners.push(PrivateListener {
            ports: vec![u64::from(bind.port())],
            addresses: vec![bind.ip().to_canonical()],
            wildcard: bind.ip().to_canonical().is_unspecified(),
        });
    }
    listeners
}

impl PrivateListener {
    /// Whether an endpoint at `address` and `port` could be this listener, as
    /// far as the file shows. A name may resolve to it, loopback or the
    /// unspecified address is its own host, and a wildcard listener answers on
    /// every address of that host. Only another literal address on a host
    /// whose listener is bound elsewhere is known to be apart.
    fn could_be(&self, address: &str, port: u64) -> bool {
        if !self.ports.contains(&port) {
            return false;
        }
        match address.parse::<IpAddr>() {
            Ok(ip) => {
                let ip = ip.to_canonical();
                ip.is_loopback()
                    || ip.is_unspecified()
                    || self.wildcard
                    || self.addresses.contains(&ip)
            }
            Err(_) => true,
        }
    }
}

/// Write a static Envoy configuration for a loopback deployment. The same
/// checked routes, filters and reply mappers are used for fragment integration.
pub fn write_standalone<'a>(
    runtime_config: &Path,
    output: &Path,
    listen: SocketAddr,
    upstreams: impl IntoIterator<Item = &'a str>,
    tls: Option<StandaloneTls<'_>>,
    posture: DeclaredPosture,
) -> Result<PostureReport, GatewayError> {
    refuse_input_output_alias(output, runtime_config)?;
    if let Some(tls) = &tls {
        refuse_input_output_alias(output, tls.certificate)?;
        refuse_input_output_alias(output, tls.key)?;
    }
    let loaded = load_gateway_config(runtime_config, posture, tls.is_some(), true)?;
    let mut expected = Expected::new(&loaded.config)?;
    let gateway = loaded
        .config
        .gateway
        .as_ref()
        .ok_or(GatewayError::NoGatewayBlock)?;
    if !expected.host_filters.is_empty() {
        return Err(standalone_refusal(
            "Remove gateway.hostFilters or integrate the generated fragments.",
        ));
    }
    if !loopback_socket(listen) {
        return Err(standalone_refusal(
            "Set --listen to a numeric loopback address and nonzero port.",
        ));
    }
    if !gateway
        .service
        .host
        .as_str()
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
    {
        return Err(standalone_refusal(
            "Set gateway.service.host to a numeric loopback address.",
        ));
    }
    let addresses = standalone_upstreams(&standalone_clusters(&expected), upstreams)?;
    standalone_internal_listener(&loaded.config, listen, &addresses)?;
    if tls.is_some() {
        let ingress = validate_checked_transport(&loaded.config, addresses.values().copied())?;
        if ingress != listen {
            return Err(standalone_refusal(
                "Make --listen match the numeric HTTPS publicOrigin.",
            ));
        }
    }
    let document = standalone_document(&mut expected, listen, addresses, tls.as_ref())?;
    let bytes = serde_json::to_vec_pretty(&document)
        .map_err(|_| standalone_refusal("Could not serialize the configuration."))?;
    let document = scan_assembly(output, &bytes)?;
    verify_document(&expected, &document)?;

    write_output(output, &bytes)?;
    Ok(loaded.posture)
}

/// A standalone gateway's internal doors follow the runtime's private
/// listener policy. Every socket is distinct from the other listeners and
/// upstreams. The function host remains on a Unix or numeric loopback socket.
fn standalone_internal_listener(
    config: &RuntimeConfig,
    listen: SocketAddr,
    upstreams: &BTreeMap<&str, SocketAddr>,
) -> Result<(), GatewayError> {
    let mut taken: Vec<SocketAddr> = [config.listener.bind.0, config.check_listener.0]
        .into_iter()
        .chain(config.sender_listener.map(|bind| bind.0))
        .chain(config.pass_check_listener.map(|bind| bind.0))
        .chain(config.machine_check_listener.map(|bind| bind.0))
        .chain(config.review_check_listener.map(|bind| bind.0))
        .chain([listen])
        .chain(upstreams.values().copied())
        .collect();
    for (address, member, private_door) in [
        (
            config.internal_door(),
            "gateway.internalDoors.functions",
            true,
        ),
        (config.review_door(), "gateway.internalDoors.review", true),
        (
            config.function_host(),
            "gateway.functionHost.address",
            false,
        ),
    ] {
        let Some(address) = address.filter(|address| address.unix_path().is_none()) else {
            continue;
        };
        let valid = |socket: SocketAddr| {
            if private_door {
                config.private_door_socket(socket)
            } else {
                loopback_socket(socket)
            }
        };
        let distinct = |socket: SocketAddr| {
            !taken
                .iter()
                .any(|other| door_sockets_overlap(socket, *other))
        };
        match address.socket_addr() {
            Some(socket) if valid(socket) && distinct(socket) => {
                taken.push(socket);
            }
            _ => {
                let numeric = if private_door {
                    "private numeric"
                } else {
                    "numeric loopback"
                };
                return Err(standalone_refusal(format!(
                    "Set {member} to a Unix socket, or to a {numeric} socket no other \
                     listener or upstream uses."
                )));
            }
        }
    }
    Ok(())
}

/// File paths as Envoy will see them. The generator reads neither file.
pub struct StandaloneTls<'a> {
    pub certificate: &'a Path,
    pub key: &'a Path,
}

fn standalone_clusters(expected: &Expected) -> BTreeSet<&str> {
    expected
        .protected
        .iter()
        .map(String::as_str)
        .filter(|name| !expected.is_session_cluster(name))
        .collect()
}

fn standalone_document(
    expected: &mut Expected,
    listen: SocketAddr,
    addresses: BTreeMap<&str, SocketAddr>,
    tls: Option<&StandaloneTls<'_>>,
) -> Result<Value, GatewayError> {
    let mut definitions = String::new();
    for (name, address) in addresses {
        cluster(
            &mut definitions,
            name,
            &address.ip().to_string(),
            u32::from(address.port()),
        );
    }
    if !definitions.is_empty() {
        let mut custom = parse_fragment(&GeneratedFile {
            name: "standalone-clusters",
            content: definitions,
        })?
        .as_array()
        .cloned()
        .ok_or_else(|| standalone_refusal("Could not assemble the upstream clusters."))?;
        if tls.is_some() {
            for cluster in &mut custom {
                cluster["type"] = json!("STATIC");
            }
        }
        expected.clusters.extend(custom);
    }

    let strip_port = expected
        .authority
        .rsplit_once(':')
        .is_none_or(|(_, port)| port.parse::<u16>().is_err());
    let mut filters = expected.filters.clone();
    filters.push(json!({
        "name": "envoy.filters.http.router",
        "typed_config": {"@type": ROUTER_TYPE},
    }));
    let mut document = json!({
        "static_resources": {
            "listeners": [{
                "name": "registry-session",
                "address": {"socket_address": {
                    "address": listen.ip().to_string(), "port_value": listen.port(),
                }},
                "filter_chains": [{"filters": [{
                    "name": "envoy.filters.network.http_connection_manager",
                    "typed_config": {
                        "@type": MANAGER_TYPE,
                        "stat_prefix": "registry_session",
                        "normalize_path": false,
                        "merge_slashes": false,
                        "path_with_escaped_slashes_action": "KEEP_UNCHANGED",
                        "strip_trailing_host_dot": true,
                        "strip_matching_host_port": strip_port,
                        "route_config": {
                            "name": "registry-session",
                            "virtual_hosts": [{
                                "name": "registry-session",
                                "domains": [&expected.authority],
                                "routes": &expected.routes,
                            }],
                        },
                        "local_reply_config": {"mappers": &expected.mappers},
                        "http_filters": filters,
                        "access_log": &expected.access_log,
                    },
                }]}],
            }],
            "clusters": &expected.clusters,
        },
    });
    for (listener, _) in expected
        .internal_listener
        .iter()
        .chain(expected.review_listener.iter())
    {
        document["static_resources"]["listeners"]
            .as_array_mut()
            .expect("the listener list")
            .push(listener.clone());
    }
    if let Some(layer) = &expected.runtime_layer {
        document["layered_runtime"] = json!({"layers": [layer]});
    }
    if let Some(tls) = tls {
        let certificate = checked_tls_path(tls.certificate)?;
        let key = checked_tls_path(tls.key)?;
        document["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"] = json!({
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {
                    "alpn_protocols": ["h2", "http/1.1"],
                    "tls_params": {"tls_minimum_protocol_version": "TLSv1_2"},
                    "tls_certificates": [{
                        "certificate_chain": {"filename": certificate},
                        "private_key": {"filename": key},
                    }],
                },
            },
        });
    }
    Ok(document)
}

fn checked_tls_path(path: &Path) -> Result<&str, GatewayError> {
    path.to_str()
        .filter(|value| path.is_absolute() && !value.chars().any(char::is_control))
        .ok_or_else(|| standalone_refusal("Use absolute UTF-8 filenames for gateway TLS material."))
}

fn refuse_input_output_alias(output: &Path, input: &Path) -> Result<(), GatewayError> {
    let canonical = |path: &Path| {
        path.canonicalize().ok().or_else(|| {
            let parent = path
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty());
            let directory = parent
                .unwrap_or_else(|| Path::new("."))
                .canonicalize()
                .ok()?;
            Some(directory.join(path.file_name()?))
        })
    };
    if output == input || canonical(output).is_some_and(|output| canonical(input) == Some(output)) {
        return Err(standalone_refusal(
            "Write the gateway output to a file distinct from its input files.",
        ));
    }
    Ok(())
}

fn validate_checked_transport(
    config: &RuntimeConfig,
    upstreams: impl IntoIterator<Item = SocketAddr>,
) -> Result<SocketAddr, GatewayError> {
    let gateway = config
        .gateway
        .as_ref()
        .ok_or(GatewayError::NoGatewayBlock)?;
    let origin = config.public_origin.to_url();
    let ingress = origin
        .host_str()
        .and_then(|host| host.parse::<Ipv4Addr>().ok())
        .zip(origin.port_or_known_default())
        .map(|(host, port)| SocketAddr::from((host, port)))
        .filter(|socket| origin.scheme() == "https" && loopback_socket(*socket))
        .ok_or_else(|| {
            standalone_refusal("Checked routes require a numeric IPv4 loopback HTTPS publicOrigin.")
        })?;
    let origin_authority = origin
        .port()
        .map_or_else(|| ingress.ip().to_string(), |_| ingress.to_string());
    if config.gateway_authority().as_deref() != Some(origin_authority.as_str())
        || !matches!(
            config.listener.tls_termination,
            TlsTermination::LoopbackPlaintext | TlsTermination::OperatorControlledUpstream
        )
        || config
            .issuer
            .endpoints()
            .iter()
            .any(|(_, endpoint)| endpoint.to_url().scheme() != "https")
    {
        return Err(standalone_refusal("Checked routes require the public authority, private Session listeners and HTTPS issuer endpoints."));
    }
    let host = gateway
        .service
        .host
        .as_str()
        .parse::<Ipv4Addr>()
        .ok()
        .filter(Ipv4Addr::is_loopback)
        .ok_or_else(|| {
            standalone_refusal("Checked routes require numeric IPv4 loopback Session listeners.")
        })?;
    let public = SocketAddr::from((host, gateway.service.public_port.get() as u16));
    let check = SocketAddr::from((host, gateway.service.check_port.get() as u16));
    let sender = gateway
        .service
        .sender_port
        .map(|port| SocketAddr::from((host, port.get() as u16)));
    let pass = gateway
        .service
        .pass_check_port
        .map(|port| SocketAddr::from((host, port.get() as u16)));
    let review = config.review_check_listener.map(|bind| bind.0);
    let machine = config.machine_check_listener.map(|bind| bind.0);
    // The function host remains loopback or Unix in the checked transport.
    // The two gateway-bound internal doors use the runtime's private policy.
    let mut function_sockets = Vec::new();
    for address in config
        .function_host()
        .into_iter()
        .filter(|address| address.unix_path().is_none())
    {
        function_sockets.push(address.socket_addr().ok_or_else(|| {
            standalone_refusal(
                "Checked routes require a Unix socket or a numeric IPv4 loopback socket for the \
                 function host.",
            )
        })?);
    }
    if public != config.listener.bind.0
        || check != config.check_listener.0
        || sender != config.sender_listener.map(|bind| bind.0)
        || pass != config.pass_check_listener.map(|bind| bind.0)
    {
        return Err(standalone_refusal(
            "Match the gateway's Session sockets to the runtime listeners.",
        ));
    }
    let mut sockets = BTreeSet::new();
    for socket in [ingress, public, check]
        .into_iter()
        .chain(sender)
        .chain(pass)
        .chain(machine)
        .chain(review)
        .chain(function_sockets)
        .chain(upstreams)
    {
        if !socket.is_ipv4() || !loopback_socket(socket) || !sockets.insert(socket) {
            return Err(standalone_refusal("Use a distinct numeric IPv4 loopback socket for each gateway listener and upstream."));
        }
    }
    let routes = config
        .modules
        .iter()
        .map(|module| module.upstream.as_ref())
        .chain(config.pages.iter().map(|page| page.upstream.as_ref()));
    let mut clusters = BTreeSet::from([
        PUBLIC_CLUSTER,
        CHECK_CLUSTER,
        SENDER_CLUSTER,
        PASS_CLUSTER,
        MACHINE_CLUSTER,
        REVIEW_CLUSTER,
        FUNCTIONS_CLUSTER,
    ]);
    if !gateway.host_filters.is_empty()
        || routes
            .map(|upstream| {
                upstream.map(|upstream| (&upstream.keep_host_filters, upstream.cluster.as_str()))
            })
            .any(|upstream| {
                upstream.is_none_or(|(kept, cluster)| !kept.is_empty() || !clusters.insert(cluster))
            })
    {
        return Err(standalone_refusal(
            "Checked routes require one exclusive cluster per route and no host filters.",
        ));
    }
    Ok(ingress)
}

fn verify_checked_transport<'a>(
    config: &RuntimeConfig,
    document: &'a Value,
) -> Result<StandaloneTls<'a>, GatewayError> {
    let refusal = || {
        standalone_refusal(
            "Use the complete dedicated loopback HTTPS Envoy assembly for checked route export.",
        )
    };
    let mut expected = Expected::new(config)?;
    let resources = &document["static_resources"];
    let chain = &resources["listeners"][0]["filter_chains"][0];
    let certificates =
        &chain["transport_socket"]["typed_config"]["common_tls_context"]["tls_certificates"][0];
    let certificate = certificates["certificate_chain"]["filename"]
        .as_str()
        .ok_or_else(refusal)?;
    let key = certificates["private_key"]["filename"]
        .as_str()
        .ok_or_else(refusal)?;
    let tls = StandaloneTls {
        certificate: Path::new(certificate),
        key: Path::new(key),
    };
    let clusters = resources["clusters"].as_array().ok_or_else(refusal)?;
    let addresses: BTreeMap<_, _> = standalone_clusters(&expected).into_iter().map(|name| {
        let endpoint = clusters.iter().find(|cluster| cluster["name"] == name)
            .and_then(|cluster| cluster.pointer("/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address/socket_address"))
            .ok_or_else(refusal)?;
        let ip = endpoint["address"].as_str().and_then(|value| value.parse::<Ipv4Addr>().ok()).ok_or_else(refusal)?;
        let port = endpoint["port_value"].as_u64().and_then(|port| u16::try_from(port).ok()).ok_or_else(refusal)?;
        Ok((name.to_owned(), SocketAddr::from((ip, port))))
    }).collect::<Result<_, GatewayError>>()?;
    let ingress = validate_checked_transport(config, addresses.values().copied())?;
    let by_name = addresses
        .iter()
        .map(|(name, socket)| (name.as_str(), *socket))
        .collect();
    standalone_internal_listener(config, ingress, &by_name)?;
    let wanted = standalone_document(&mut expected, ingress, by_name, Some(&tls))?;
    if document != &wanted {
        return Err(refusal());
    }
    verify_document(&expected, document)?;
    Ok(tls)
}

fn write_output(output: &Path, bytes: &[u8]) -> Result<(), GatewayError> {
    let parent = output
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let mut staged =
        tempfile::NamedTempFile::new_in(parent).map_err(|error| io_error(output, &error))?;
    staged
        .write_all(bytes)
        .and_then(|()| staged.write_all(b"\n"))
        .map_err(|error| io_error(output, &error))?;
    staged
        .persist(output)
        .map_err(|error| io_error(output, &error.error))?;
    Ok(())
}

fn loopback_socket(address: SocketAddr) -> bool {
    address.ip().is_loopback() && address.port() != 0
}

fn standalone_refusal(finding: impl Into<String>) -> GatewayError {
    GatewayError::Refused(vec![finding.into()])
}

fn standalone_upstreams<'a>(
    required: &BTreeSet<&str>,
    upstreams: impl IntoIterator<Item = &'a str>,
) -> Result<BTreeMap<&'a str, SocketAddr>, GatewayError> {
    let mut bindings = BTreeMap::new();
    for binding in upstreams {
        let (name, socket) = binding
            .split_once('=')
            .ok_or_else(|| standalone_refusal("Pass each --upstream as CLUSTER=ADDRESS."))?;
        if !required.contains(name) {
            return Err(standalone_refusal(
                "Name a configured module or page cluster in --upstream.",
            ));
        }
        let address = socket
            .parse()
            .ok()
            .filter(|address| loopback_socket(*address))
            .ok_or_else(|| {
                standalone_refusal(format!(
                    "Set --upstream for {name} to a numeric loopback address and nonzero port."
                ))
            })?;
        if bindings.insert(name, address).is_some() {
            return Err(standalone_refusal(format!(
                "Cluster {name} is supplied more than once."
            )));
        }
    }
    for &name in required {
        if !bindings.contains_key(name) {
            return Err(standalone_refusal(format!(
                "Pass --upstream for the required cluster {name}."
            )));
        }
    }
    Ok(bindings)
}

/// Check an assembled Envoy configuration offline against what the runtime
/// file generates now. The Session listeners' addresses must be written out
/// in the runtime file, as the check compares cluster endpoints with them.
///
/// The file is read as Envoy reads it or refused. Listeners, routes and
/// filters must be written inline. Every connection manager that could serve
/// the public authority holds the service's filters, as generated, at
/// the head of its chain, lists every host filter in `gateway.hostFilters`,
/// takes the generated mapper first, and serves the generated routes, as
/// generated and in order, first in a virtual host whose only domain is the
/// authority. No other route reaches a module, page or service cluster or
/// configures the service's filters, every other route removes the answer
/// marker, nothing adds it, and nothing in the file redirects.
pub fn verify_assembled(
    runtime_config: &Path,
    assembled: &Path,
    posture: DeclaredPosture,
) -> Result<PostureReport, GatewayError> {
    let loaded = load_gateway_config(runtime_config, posture, false, true)?;
    verify_loaded(&loaded.config, assembled)?;
    Ok(loaded.posture)
}

/// Project the checked gateway routes without upstream addresses or credentials.
/// The selected module supplies the browser client binding. The product still
/// decides what a route can call and who can call it.
pub fn write_verified_route_inventory(
    runtime_config: &Path,
    assembled: &Path,
    output: &Path,
    selection: &str,
    posture: DeclaredPosture,
) -> Result<PostureReport, GatewayError> {
    let loaded = load_gateway_config(runtime_config, posture, true, true)?;
    let config = &loaded.config;
    let assembly_bytes = read_assembly_bytes(assembled).map_err(|_| {
        standalone_refusal("Supply a readable, valid Envoy assembly for checked route export.")
    })?;
    let json_refusal =
        || standalone_refusal("Supply the generated standalone Envoy configuration as JSON.");
    let document = scan_assembly(assembled, &assembly_bytes).map_err(|_| json_refusal())?;
    if serde_json::from_slice::<Value>(&assembly_bytes).map_err(|_| json_refusal())? != document {
        return Err(json_refusal());
    }
    let tls = verify_checked_transport(config, &document)?;
    refuse_input_output_alias(output, runtime_config)?;
    refuse_input_output_alias(output, assembled)?;
    refuse_input_output_alias(output, tls.certificate)?;
    refuse_input_output_alias(output, tls.key)?;

    let module = config
        .modules
        .iter()
        .find(|module| module.id.as_str() == selection)
        .filter(|module| module.product == Some(ModuleProduct::Breg))
        .ok_or_else(|| standalone_refusal("Select one declared BReg product module."))?;
    let rewrite = module
        .upstream
        .as_ref()
        .and_then(|upstream| upstream.prefix_rewrite.as_ref())
        .map(|prefix| prefix.as_str());
    let overlap =
        |other: &str| lies_under(&module.prefix, other) || lies_under(other, &module.prefix);
    if module.prefix.len() > 256
        || !module.prefix.ends_with('/')
        || !module
            .prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._:-".contains(&byte))
    {
        return Err(standalone_refusal(
            "Use letters, digits or /._:- and a trailing slash in the selected BReg prefix.",
        ));
    }
    if rewrite != Some("/")
        || config
            .modules
            .iter()
            .any(|other| other.id != module.id && overlap(&other.prefix))
        || config.pages.iter().any(|page| overlap(&page.prefix))
    {
        return Err(standalone_refusal(
            "Select a disjoint BReg module prefix that rewrites to the product root.",
        ));
    }
    let function_prefixes: Vec<String> = config
        .functions()
        .iter()
        .map(FunctionConfig::prefix)
        .collect();
    let route_prefixes = config
        .modules
        .iter()
        .map(|module| &module.prefix)
        .chain(config.pages.iter().map(|page| &page.prefix))
        .chain(function_prefixes.iter());
    if route_prefixes.into_iter().any(|prefix| {
        !prefix
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"/._:~-".contains(&byte))
    }) {
        return Err(standalone_refusal(
            "Use checked route prefixes made of letters, digits, or /._:~-.",
        ));
    }
    if config.pages.iter().any(|page| {
        config.modules.iter().any(|module| {
            lies_under(&page.prefix, &module.prefix) || lies_under(&module.prefix, &page.prefix)
        })
    }) {
        return Err(standalone_refusal(
            "Use page prefixes disjoint from all module prefixes in a checked inventory.",
        ));
    }
    let sign_ins = config
        .sign_ins
        .iter()
        .map(|entry| entry.id.as_str())
        .collect::<BTreeSet<_>>();
    if !sign_ins.iter().any(|id| module.admits(id))
        || sign_ins.len() > 64
        || config.pages.len() > 64
        || config.modules.len() > 64
        || config.functions().len() > 64
    {
        return Err(standalone_refusal(
            "Checked routes require an admitted sign-in and at most 64 sign-ins, modules, pages \
             and functions.",
        ));
    }
    let modules: Vec<_> = config
        .modules
        .iter()
        .map(|module| {
            let admitted: Vec<_> = sign_ins.iter().filter(|id| module.admits(id)).collect();
            let mut route =
                json!({"id": module.id.as_str(), "prefix": module.prefix, "signIns": admitted});
            if let Some(product) = module.product {
                route["product"] = json!(product.as_str());
            }
            if let Some(rewrite) = module
                .upstream
                .as_ref()
                .and_then(|upstream| upstream.prefix_rewrite.as_ref())
            {
                route["prefixRewrite"] = json!(rewrite.as_str());
            }
            route
        })
        .collect();
    let pages: Vec<_> = config
        .pages
        .iter()
        .map(|page| json!({"prefix": page.prefix, "signIn": page.sign_in.as_str()}))
        .collect();
    // A function route is listed apart from the modules: its call carries a
    // pass to the function's host, never a token.
    let functions: Vec<_> = config
        .functions()
        .iter()
        .map(|function| {
            let callers: Vec<_> = sign_ins
                .iter()
                .filter(|id| function.admits_page(id))
                .collect();
            let mut modules: Vec<&str> = Vec::new();
            for pair in &function.as_caller {
                if !modules.contains(&pair.module.as_str()) {
                    modules.push(pair.module.as_str());
                }
            }
            json!({
                "id": function.id.as_str(),
                "prefix": function.prefix(),
                "signIns": callers,
                "modules": modules,
            })
        })
        .collect();
    let mut projection = json!({"modules": modules, "pages": pages});
    if !functions.is_empty() {
        projection["functions"] = json!(functions);
    }
    let projection = serde_json::to_vec(&projection)
        .map_err(|_| standalone_refusal("Could not serialize the sign-in projection."))?;
    let mut inventory = json!({
        "apiVersion": ROUTE_INVENTORY_API_VERSION,
        "kind": ROUTE_INVENTORY_KIND,
        "publicOrigin": config.public_origin.as_str().trim_end_matches('/'),
        "gatewayDigest": sha256_uri(&assembly_bytes),
        "signInDigest": sha256_uri(&projection),
        "selectedModule": selection,
        "modules": modules,
        "pages": pages,
    });
    if !functions.is_empty() {
        inventory["functions"] = json!(functions);
    }
    // The sender routes go to the session service, not to the module's
    // upstream: a client reading the inventory sees which calls the service
    // sends itself.
    if let Some(sender) = super::sender_of(config)? {
        let routes: Vec<_> = sender
            .routes
            .iter()
            .map(|route| {
                json!({
                    "module": sender.module,
                    "operation": route.shape.operation,
                    "method": route.shape.method,
                    "path": route.template,
                })
            })
            .collect();
        inventory["senderRoutes"] = json!(routes);
    }
    let bytes = serde_json::to_vec_pretty(&inventory)
        .map_err(|_| standalone_refusal("Could not serialize the verified route inventory."))?;
    write_output(output, &bytes)?;
    Ok(loaded.posture)
}

fn verify_loaded(config: &RuntimeConfig, assembled: &Path) -> Result<(), GatewayError> {
    let expected = Expected::new(config)?;
    let document = read_assembly(assembled)?;
    verify_document(&expected, &document)
}

fn read_assembly(assembled: &Path) -> Result<Value, GatewayError> {
    scan_assembly(assembled, &read_assembly_bytes(assembled)?)
}

fn read_assembly_bytes(assembled: &Path) -> Result<Vec<u8>, GatewayError> {
    let file = fs::File::open(assembled).map_err(|error| io_error(assembled, &error))?;
    let metadata = file
        .metadata()
        .map_err(|error| io_error(assembled, &error))?;
    if metadata.len() > MAXIMUM_ASSEMBLED_BYTES {
        return Err(GatewayError::Assembled(vec![
            "the assembled configuration is larger than 16 MiB".to_owned(),
        ]));
    }
    let mut bytes = Vec::new();
    file.take(MAXIMUM_ASSEMBLED_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error(assembled, &error))?;
    Ok(bytes)
}

fn scan_assembly(assembled: &Path, bytes: &[u8]) -> Result<Value, GatewayError> {
    if bytes.len() as u64 > MAXIMUM_ASSEMBLED_BYTES {
        return Err(GatewayError::Assembled(vec![
            "the assembled configuration is larger than 16 MiB".to_owned(),
        ]));
    }
    let mut reading = EnvoyReading;
    let document = Reader::new(assembled.display().to_string())
        .with_hook(&mut reading)
        .scan(bytes)
        .map_err(GatewayError::AssembledSyntax)?
        .ok_or_else(|| {
            GatewayError::Assembled(vec!["the assembled configuration is empty".to_owned()])
        })?
        .to_json_value();
    Ok(document)
}

fn verify_document(expected: &Expected, document: &Value) -> Result<(), GatewayError> {
    let mut findings = Vec::new();
    unseen_members(document, &mut findings);
    if let Some(dynamic) = document.get("dynamic_resources") {
        for member in ["lds_config", "ads_config"] {
            if dynamic.get(member).is_some() {
                findings.push(format!(
                    "dynamic_resources has {member}, which delivers listeners or routes this \
                     check cannot see: write them under static_resources"
                ));
            }
        }
        if dynamic.get("cds_config").is_some() {
            findings.push(
                "dynamic_resources has cds_config, which delivers clusters this check cannot \
                 see: write them under static_resources"
                    .to_owned(),
            );
        }
    }
    verify_clusters(expected, document, &mut findings);
    runtime_layers(document, &mut findings);
    if expected.runtime_layer.is_some() {
        regex_program_size(document, &mut findings);
    }
    credential_logs(document, &mut findings);
    if expected.sender_timeout_seconds.is_some()
        || expected.internal_listener.is_some()
        || expected.review_listener.is_some()
    {
        refused_extensions(expected, document, "", &mut findings);
    }
    let managers = listener_managers(document, &mut findings);
    stray_managers(document, &managers, &mut findings);
    let internal = private_door_rules(
        INTERNAL_LISTENER,
        "listener registry-session.internal",
        &expected.internal_listener,
        document,
        &mut findings,
    );
    let review = private_door_rules(
        REVIEW_LISTENER,
        "listener registry-session.review",
        &expected.review_listener,
        document,
        &mut findings,
    );
    let mut served = false;
    for (place, manager) in &managers {
        // The generated internal listener is held whole, above: its route to
        // the pass cluster and its catch-all virtual host are its own.
        if internal.is_some_and(|internal| *place == internal)
            || review.is_some_and(|review| *place == review)
        {
            continue;
        }
        if let Some(configuration) = manager.get("route_config") {
            verify_route_shapes(configuration, place, &mut findings);
        }
        let serves = can_serve(manager, &expected.authority);
        if serves || reaches_session(expected, manager) {
            let mut found = Vec::new();
            verify_path_processing(manager, &mut found);
            findings.extend(
                found
                    .into_iter()
                    .map(|finding| format!("{place}: {finding}")),
            );
        }
        if !serves {
            let mut found = Vec::new();
            verify_private_manager(manager, &expected.function_clusters, &mut found);
            findings.extend(
                found
                    .into_iter()
                    .map(|finding| format!("{place}: {finding}")),
            );
            continue;
        }
        served = true;
        let mut found = Vec::new();
        verify_manager(expected, manager, &mut found);
        findings.extend(
            found
                .into_iter()
                .map(|finding| format!("{place}: {finding}")),
        );
    }
    if !served {
        findings.push(format!(
            "no HTTP connection manager serves the authority {}",
            quoted(&expected.authority)
        ));
    }
    redirects_in(document, &mut findings);
    if findings.is_empty() {
        Ok(())
    } else {
        Err(GatewayError::Assembled(findings))
    }
}

/// The internal listener's rules. With a function, the file holds the
/// generated internal listener once, exactly as generated, and no other
/// listener binds its address; without one, no listener takes its name. The
/// listener's own place name is returned when it is held as generated, so
/// the manager rules skip it.
fn private_door_rules(
    listener_name: &str,
    place: &'static str,
    expected: &Option<(Value, GatewayAddress)>,
    document: &Value,
    findings: &mut Vec<String>,
) -> Option<&'static str> {
    let listeners = document
        .get("static_resources")
        .map_or(&[][..], |resources| array(resources, "listeners"));
    let named: Vec<&Value> = listeners
        .iter()
        .filter(|listener| text(listener, "name") == Some(listener_name))
        .collect();
    let Some((want, door)) = expected else {
        if !named.is_empty() {
            let feature = if listener_name == INTERNAL_LISTENER {
                "function"
            } else {
                "sourceReads"
            };
            findings.push(format!(
                "a listener is named {listener_name}, but the runtime file declares no {feature}: remove it"
            ));
        }
        return None;
    };
    for listener in listeners {
        if text(listener, "name") == Some(listener_name) {
            continue;
        }
        let mut addresses = Vec::new();
        socket_addresses(
            listener.get("address").unwrap_or(&Value::Null),
            &mut addresses,
        );
        socket_addresses(
            listener.get("additional_addresses").unwrap_or(&Value::Null),
            &mut addresses,
        );
        if addresses
            .iter()
            .any(|address| address.get("named_port").is_some())
        {
            findings.push(format!(
                "listener {} names its port (named_port), so this check cannot see whether it \
                 binds the internal listener's address: write port_value",
                name_of(listener)
            ));
        }
        let mut pipes = Vec::new();
        pipe_paths(listener.get("address").unwrap_or(&Value::Null), &mut pipes);
        pipe_paths(
            listener.get("additional_addresses").unwrap_or(&Value::Null),
            &mut pipes,
        );
        let shared = match door.socket_addr() {
            Some(bind) => addresses.iter().any(|address| {
                let port = address.get("port_value").and_then(status_value);
                let host = text(address, "address")
                    .and_then(|host| host.parse::<IpAddr>().ok())
                    .map(|ip| ip.to_canonical());
                port == Some(u64::from(bind.port()))
                    && host.is_none_or(|ip| {
                        ip == bind.ip().to_canonical()
                            || ip.is_unspecified()
                            || bind.ip().is_unspecified()
                    })
            }),
            None => door
                .unix_path()
                .is_some_and(|path| pipes.iter().any(|pipe| pipe == path)),
        };
        if shared {
            findings.push(format!(
                "listener {} could bind the internal listener's address: only the generated \
                 internal listener may listen there",
                name_of(listener)
            ));
        }
    }
    match named.as_slice() {
        [] => {
            findings.push(format!(
                "the generated listener {listener_name} is missing from static_resources.listeners"
            ));
            None
        }
        [one] if *one == want => Some(place),
        [_] => {
            findings.push(format!(
                "the listener {listener_name} differs from the generated one: it is held \
                 exactly as generated, its routes, filters and address included"
            ));
            None
        }
        _ => {
            findings.push(format!(
                "the listener {listener_name} is defined more than once"
            ));
            None
        }
    }
}

/// The cluster rules. Routes name clusters, so a route rule alone cannot see a
/// second cluster pointed at a Session listener; the sender's receives session
/// cookies. The Session clusters are as generated, and no other cluster has an
/// endpoint at a Session listener's address and port or picks its endpoints
/// where this check cannot see them. At the check or sender listener's port,
/// no other cluster has an endpoint that could be that listener (see
/// [`PrivateListener::could_be`]). What the file cannot show is not seen: a
/// literal address that is another address of the listener's host, or a
/// proxy or port mapping elsewhere that forwards to the listener.
fn verify_clusters(expected: &Expected, document: &Value, findings: &mut Vec<String>) {
    let clusters = document
        .get("static_resources")
        .map_or(&[][..], |resources| array(resources, "clusters"));
    for want in &expected.session_clusters {
        let name = name_of(want);
        let found: Vec<&Value> = clusters
            .iter()
            .filter(|cluster| text(cluster, "name") == Some(name))
            .collect();
        match found.as_slice() {
            [] => findings.push(format!(
                "the generated cluster {name} is missing from static_resources.clusters"
            )),
            [one] if *one == want => {}
            [_] => findings.push(format!(
                "the cluster {name} differs from the generated one: its address, port, timeout \
                 or bounds"
            )),
            _ => findings.push(format!("the cluster {name} is defined more than once")),
        }
    }
    for cluster in clusters {
        let name = name_of(cluster);
        if expected.is_session_cluster(name) {
            continue;
        }
        if let Some(how) = unseen_endpoints(cluster) {
            findings.push(format!(
                "cluster {name} {how}, so this check cannot see whether it reaches a Session \
                 listener"
            ));
        }
        let mut addresses = Vec::new();
        socket_addresses(
            cluster.get("load_assignment").unwrap_or(&Value::Null),
            &mut addresses,
        );
        if addresses
            .iter()
            .any(|address| address.get("named_port").is_some())
        {
            findings.push(format!(
                "cluster {name} names an endpoint port (named_port), so this check cannot see \
                 whether it reaches a Session listener: write port_value"
            ));
        }
        if addresses.iter().any(|address| {
            let host = text(address, "address").unwrap_or_default();
            let port = address.get("port_value").and_then(status_value);
            port.is_some_and(|port| {
                expected
                    .private_listeners
                    .iter()
                    .any(|listener| listener.could_be(host, port))
            })
        }) {
            findings.push(format!(
                "cluster {name} has an endpoint that could be the check, sender or pass \
                 listener, or the internal listener: a name, a loopback or unspecified address, \
                 the listener's own address, or any address when the listener is bound to all \
                 of them, at the listener's port. Only the generated Session clusters may reach \
                 it, so put the host's endpoint on another port or another literal address"
            ));
        }
        let mut pipes = Vec::new();
        pipe_paths(
            cluster.get("load_assignment").unwrap_or(&Value::Null),
            &mut pipes,
        );
        if expected
            .internal_listener
            .iter()
            .chain(expected.review_listener.iter())
            .filter_map(|(_, door)| door.unix_path())
            .any(|path| pipes.iter().any(|pipe| pipe == path))
        {
            findings.push(format!(
                "cluster {name} has an endpoint that reaches the internal listener's socket \
                 file. Only the function host may reach it, so point the host's endpoint \
                 elsewhere"
            ));
        }
        if addresses.iter().any(|address| {
            let host = text(address, "address").map(endpoint_host);
            let port = address.get("port_value").and_then(status_value);
            host.zip(port)
                .is_some_and(|endpoint| expected.session_endpoints.contains(&endpoint))
        }) {
            findings.push(format!(
                "cluster {name} has an endpoint at a Session listener's address and port, which \
                 only the generated Session clusters may reach"
            ));
        }
    }
}

/// How a cluster picks endpoints outside the file, if it does: from EDS, from
/// the request's own destination, or through a cluster extension such as a
/// dynamic forward proxy. Envoy reads the type's name in any case, or its
/// number.
fn unseen_endpoints(cluster: &Value) -> Option<&'static str> {
    if cluster.get("cluster_type").is_some() {
        return Some("is a cluster extension (cluster_type)");
    }
    let kind = match cluster.get("type") {
        Some(Value::String(kind)) => kind.to_ascii_uppercase(),
        Some(Value::Number(kind)) => match kind.as_u64() {
            Some(3) => "EDS".to_owned(),
            Some(4) => "ORIGINAL_DST".to_owned(),
            _ => String::new(),
        },
        _ => String::new(),
    };
    match kind.as_str() {
        "EDS" => Some("takes its endpoints from EDS"),
        "ORIGINAL_DST" => Some("sends to the request's original destination (ORIGINAL_DST)"),
        _ => None,
    }
}

/// The path of every `pipe` address in `value`, read lexically: without
/// empty or `.` segments, and with each `..` taking the segment before it.
/// A link elsewhere that leads to the same file is not seen.
fn pipe_paths(value: &Value, out: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "pipe" {
                    out.extend(text(child, "path").map(lexical_path));
                } else {
                    pipe_paths(child, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                pipe_paths(item, out);
            }
        }
        _ => {}
    }
}

fn lexical_path(path: &str) -> String {
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                segments.pop();
            }
            segment => segments.push(segment),
        }
    }
    let joined = segments.join("/");
    if path.starts_with('/') {
        format!("/{joined}")
    } else {
        joined
    }
}

/// Every `socket_address` in `value`.
fn socket_addresses<'a>(value: &'a Value, out: &mut Vec<&'a Value>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "socket_address" {
                    out.push(child);
                } else {
                    socket_addresses(child, out);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                socket_addresses(item, out);
            }
        }
        _ => {}
    }
}

/// A finding for every member anywhere in the file that delivers
/// configuration this check cannot read: discovery and wrapped configuration.
fn unseen_members(value: &Value, findings: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                let finding = match key.as_str() {
                    "rds" | "scoped_routes" => Some(
                        "routes are delivered by RDS or scoped routes, which this check cannot \
                         see: write the route configuration inline",
                    ),
                    "vhds" => Some(
                        "virtual hosts are delivered by VHDS, which this check cannot see: write \
                         them inline",
                    ),
                    "config_discovery" => Some(
                        "a filter is delivered by discovery (config_discovery), which this check \
                         cannot see: write its typed_config inline",
                    ),
                    "per_filter_config" => Some(
                        "per_filter_config is the legacy per-filter form, which this check does \
                         not read: use typed_per_filter_config",
                    ),
                    "@type"
                        if child
                            .as_str()
                            .is_some_and(|kind| kind.ends_with(".TypedStruct")) =>
                    {
                        Some(
                            "a TypedStruct wraps configuration this check cannot read: write the \
                             typed configuration itself",
                        )
                    }
                    _ => None,
                };
                if let Some(finding) = finding {
                    findings.push(finding.to_owned());
                }
                if !FREE_FORM.contains(&key.as_str()) {
                    unseen_members(child, findings);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                unseen_members(item, findings);
            }
        }
        _ => {}
    }
}

/// Whether a runtime key belongs to the service, as the local reply mapper's
/// key does.
fn own_runtime_key(key: &str) -> bool {
    key.starts_with(OWN_PREFIX) || key == OWN_PREFIX.trim_end_matches('.')
}

/// Every key of a runtime layer, nested objects joined with `.` as Envoy
/// joins them.
fn runtime_keys(prefix: &str, value: &Value, out: &mut Vec<String>) {
    if let Value::Object(map) = value {
        for (key, child) in map {
            let joined = if prefix.is_empty() {
                key.clone()
            } else {
                format!("{prefix}.{key}")
            };
            out.push(joined.clone());
            runtime_keys(&joined, child, out);
        }
    }
}

/// A finding for a runtime layer that sets, or could set from outside the
/// file, a key the service's mapper reads.
fn runtime_layers(document: &Value, findings: &mut Vec<String>) {
    let layers = document
        .get("layered_runtime")
        .map_or(&[][..], |runtime| array(runtime, "layers"));
    for layer in layers {
        let name = name_of(layer);
        if let Some(values) = layer.get("static_layer") {
            let mut keys = Vec::new();
            runtime_keys("", values, &mut keys);
            if keys.iter().any(|key| own_runtime_key(key)) {
                findings.push(format!(
                    "runtime layer {name} sets a key under {OWN_PREFIX}, which the service's \
                     local reply mapper reads"
                ));
            }
        } else if layer.get("admin_layer").is_none() {
            findings.push(format!(
                "runtime layer {name} is read from outside the file (a disk or RTDS layer), so \
                 this check cannot see whether it sets the service's runtime keys"
            ));
        }
    }
}

/// The values a static runtime layer gives `key`, in any of the forms Envoy
/// joins with `.`: written whole or nested.
fn runtime_values<'a>(prefix: &str, value: &'a Value, key: &str, out: &mut Vec<&'a Value>) {
    if let Value::Object(map) = value {
        for (name, child) in map {
            let joined = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}.{name}")
            };
            if joined == key {
                out.push(child);
            } else {
                runtime_values(&joined, child, key, out);
            }
        }
    }
}

/// With a source pair, the bound on a compiled regular expression that the
/// sender routes' patterns need, as the generated runtime layer sets it.
/// Envoy takes a runtime key from the last layer that sets it, so the last
/// static layer that sets the bound must set it at least as high; an admin
/// layer starts empty. Without it Envoy refuses the configuration at start.
fn regex_program_size(document: &Value, findings: &mut Vec<String>) {
    let layers = document
        .get("layered_runtime")
        .map_or(&[][..], |runtime| array(runtime, "layers"));
    let last = layers.iter().rev().find_map(|layer| {
        let mut values = Vec::new();
        runtime_values("", layer.get("static_layer")?, REGEX_SIZE_KEY, &mut values);
        // A layer that writes the key in two forms counts at its lower value.
        let lowest = values
            .iter()
            .map(|value| status_value(value).unwrap_or(0))
            .min()?;
        Some((name_of(layer), lowest))
    });
    match last {
        None => findings.push(format!(
            "no static runtime layer sets {REGEX_SIZE_KEY}, which the sender routes' path \
             patterns need at {REGEX_PROGRAM_SIZE} or more: add the generated \
             runtime-layer.yaml after the host's other layers"
        )),
        Some((name, size)) if size < u64::from(REGEX_PROGRAM_SIZE) => findings.push(format!(
            "runtime layer {name}, the last to set {REGEX_SIZE_KEY}, sets it below \
             {REGEX_PROGRAM_SIZE}, which the sender routes' path patterns need: put the \
             generated runtime-layer.yaml after it"
        )),
        Some(_) => {}
    }
}

/// The filter chains of a listener: every `filter_chains` entry and the
/// default one.
fn filter_chains(listener: &Value) -> impl Iterator<Item = &Value> {
    array(listener, "filter_chains")
        .iter()
        .chain(listener.get("default_filter_chain"))
}

/// Every listener's connection managers, named by their listener. A network
/// filter other than a connection manager is refused: this check cannot see
/// where it sends requests.
fn listener_managers<'a>(
    document: &'a Value,
    findings: &mut Vec<String>,
) -> Vec<(String, &'a Value)> {
    let listeners = document
        .get("static_resources")
        .map_or(&[][..], |resources| array(resources, "listeners"));
    let mut managers = Vec::new();
    for listener in listeners {
        let place = format!("listener {}", name_of(listener));
        for chain in filter_chains(listener) {
            for filter in array(chain, "filters") {
                match filter.get("typed_config") {
                    Some(typed) if text(typed, "@type") == Some(MANAGER_TYPE) => {
                        managers.push((place.clone(), typed));
                    }
                    _ => findings.push(format!(
                        "{place}: network filter {} is not an HTTP connection manager, so this \
                         check cannot see where it sends requests",
                        name_of(filter)
                    )),
                }
            }
        }
    }
    managers
}

/// A finding for every connection manager or HTTP filter chain outside a
/// listener's filter chains, where this check does not follow it, and for
/// every router's `upstream_http_filters`, which run on the requests a router
/// sends whatever the route.
fn stray_managers(value: &Value, managers: &[(String, &Value)], findings: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            let known = managers
                .iter()
                .any(|(_, manager)| std::ptr::eq(*manager, value));
            if !known
                && (text(value, "@type") == Some(MANAGER_TYPE) || map.contains_key("http_filters"))
            {
                findings.push(
                    "an HTTP connection manager or filter chain sits outside a listener's filter \
                     chains, where this check does not follow it"
                        .to_owned(),
                );
            }
            if map.contains_key("upstream_http_filters") {
                findings.push(
                    "a filter chain sets upstream_http_filters, which run on every request it \
                     sends upstream, where this check does not follow them"
                        .to_owned(),
                );
            }
            for (key, child) in map {
                if !FREE_FORM.contains(&key.as_str()) {
                    stray_managers(child, managers, findings);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                stray_managers(item, managers, findings);
            }
        }
        _ => {}
    }
}

/// An authority's host, lower case, without its port or a trailing dot.
fn host_part(authority: &str) -> String {
    let lower = authority.to_ascii_lowercase();
    let host = if lower.starts_with('[') {
        lower
            .split_once(']')
            .map_or(lower.as_str(), |(host, _)| host)
    } else {
        lower
            .rsplit_once(':')
            .map_or(lower.as_str(), |(host, _)| host)
    };
    host.trim_end_matches('.').to_owned()
}

fn has_port(authority: &str) -> bool {
    if authority.starts_with('[') {
        authority.contains("]:")
    } else {
        authority.contains(':')
    }
}

/// Whether a connection manager could serve the public authority or one of
/// its variants (another case, a port, a trailing dot): any wildcard domain,
/// or an exact one for the same host. A manager without an inline route
/// configuration counts as one that could.
fn can_serve(manager: &Value, authority: &str) -> bool {
    let Some(configuration) = manager.get("route_config") else {
        return true;
    };
    let host = host_part(authority);
    array(configuration, "virtual_hosts")
        .iter()
        .flat_map(|virtual_host| array(virtual_host, "domains"))
        .filter_map(Value::as_str)
        .any(|domain| domain.contains('*') || host_part(domain) == host)
}

fn name_of(value: &Value) -> &str {
    text(value, "name").unwrap_or("(unnamed)")
}

fn names_marker(value: Option<&Value>) -> bool {
    names_header(value, ANSWER_MARKER_HEADER)
}

fn names_header(value: Option<&Value>, header: &str) -> bool {
    value.and_then(Value::as_array).is_some_and(|names| {
        names.iter().any(|name| {
            name.as_str()
                .is_some_and(|name| name.eq_ignore_ascii_case(header))
        })
    })
}

fn header_name(value: &Value) -> bool {
    value
        .as_str()
        .is_some_and(|name| axum::http::HeaderName::from_bytes(name.as_bytes()).is_ok())
}

/// These are the Envoy types used by the header rules, checked independently
/// of the generated YAML. An unreadable entry must not disappear from a check.
fn header_option(value: &Value) -> bool {
    value.as_object().is_some_and(|option| {
        option.keys().all(|key| {
            matches!(
                key.as_str(),
                "header" | "append" | "append_action" | "keep_empty_value"
            )
        }) && value
            .get("header")
            .and_then(Value::as_object)
            .is_some_and(|header| {
                header.get("key").is_some_and(header_name)
                    && header
                        .keys()
                        .all(|key| matches!(key.as_str(), "key" | "value" | "raw_value"))
                    && !(header.contains_key("value") && header.contains_key("raw_value"))
                    && header.get("value").is_none_or(Value::is_string)
                    && header.get("raw_value").is_none_or(Value::is_string)
            })
            && value.get("append").is_none_or(Value::is_boolean)
            && value.get("keep_empty_value").is_none_or(Value::is_boolean)
            && value.get("append_action").is_none_or(|action| {
                action.as_u64().is_some_and(|index| index <= 3)
                    || action.as_str().is_some_and(|name| {
                        [
                            "APPEND_IF_EXISTS_OR_ADD",
                            "ADD_IF_ABSENT",
                            "OVERWRITE_IF_EXISTS_OR_ADD",
                            "OVERWRITE_IF_EXISTS",
                        ]
                        .iter()
                        .any(|action| action.eq_ignore_ascii_case(name))
                    })
            })
    })
}

fn check_list(
    value: &Value,
    member: &str,
    place: &str,
    entry_type: &str,
    valid: impl Fn(&Value) -> bool,
    findings: &mut Vec<String>,
) {
    if value.get(member).is_some_and(|list| {
        list.as_array()
            .is_none_or(|entries| !entries.iter().all(valid))
    }) {
        findings.push(format!("{place}: {member} must be a list of {entry_type}"));
    }
}

fn route_header_shapes(value: &Value, place: &str, findings: &mut Vec<String>) {
    for key in ["request_headers_to_add", "response_headers_to_add"] {
        check_list(
            value,
            key,
            place,
            "Envoy header options",
            header_option,
            findings,
        );
    }
    for key in ["request_headers_to_remove", "response_headers_to_remove"] {
        check_list(
            value,
            key,
            place,
            "HTTP header names",
            header_name,
            findings,
        );
    }
}

fn verify_route_shapes(configuration: &Value, place: &str, findings: &mut Vec<String>) {
    if !configuration.is_object() {
        findings.push(format!("{place}: route_config must be an object"));
        return;
    }
    let place = format!("{place}: route configuration {}", name_of(configuration));
    route_header_shapes(configuration, &place, findings);
    check_list(
        configuration,
        "virtual_hosts",
        &place,
        "objects",
        Value::is_object,
        findings,
    );
    for host in array(configuration, "virtual_hosts")
        .iter()
        .filter(|host| host.is_object())
    {
        let place = format!("{place}, virtual host {}", name_of(host));
        route_header_shapes(host, &place, findings);
        check_list(
            host,
            "domains",
            &place,
            "strings",
            Value::is_string,
            findings,
        );
        check_list(
            host,
            "routes",
            &place,
            "objects",
            Value::is_object,
            findings,
        );
        for route in array(host, "routes")
            .iter()
            .filter(|route| route.is_object())
        {
            let place = format!("{place}, route {}", name_of(route));
            route_header_shapes(route, &place, findings);
            match route.get("match") {
                Some(matcher) if matcher.is_object() => {
                    for member in ["headers", "query_parameters"] {
                        check_list(
                            matcher,
                            member,
                            &place,
                            "matcher objects",
                            Value::is_object,
                            findings,
                        );
                    }
                }
                _ => findings.push(format!("{place}: match must be an object")),
            }
            let mut actions = [
                "route",
                "redirect",
                "direct_response",
                "filter_action",
                "non_forwarding_action",
            ]
            .iter()
            .filter_map(|key| route.get(*key));
            if !actions.next().is_some_and(Value::is_object) || actions.next().is_some() {
                findings.push(format!(
                    "{place}: exactly one route action object is required"
                ));
            }
            let Some(action) = route.get("route").filter(|action| action.is_object()) else {
                continue;
            };
            for member in ["cluster", "cluster_header", "cluster_specifier_plugin"] {
                if action.get(member).is_some_and(|target| !target.is_string()) {
                    findings.push(format!("{place}: {member} must be a string"));
                }
            }
            if let Some(weighted) = action.get("weighted_clusters") {
                if !weighted.is_object() {
                    findings.push(format!("{place}: weighted_clusters must be an object"));
                    continue;
                }
                check_list(
                    weighted,
                    "clusters",
                    &place,
                    "objects",
                    Value::is_object,
                    findings,
                );
                for cluster in array(weighted, "clusters") {
                    route_header_shapes(cluster, &place, findings);
                }
            }
        }
    }
}

/// The header names an addition list (`response_headers_to_add`,
/// `request_headers_to_add`, a mapper's `headers_to_add`) sets, lower case.
fn added_headers(value: &Value, key: &str) -> Vec<String> {
    array(value, key)
        .iter()
        .filter_map(|entry| entry.get("header").and_then(|header| text(header, "key")))
        .map(str::to_ascii_lowercase)
        .collect()
}

fn adds_marker(value: &Value) -> bool {
    added_headers(value, "response_headers_to_add")
        .iter()
        .any(|key| key == ANSWER_MARKER_HEADER)
}

fn truthy(value: Option<&Value>) -> bool {
    value.and_then(Value::as_bool) == Some(true)
}

/// Whether any text in `value`, key or string, holds `needle`, in any case.
fn mentions(value: &Value, needle: &str) -> bool {
    let holds = |text: &str| text.to_ascii_lowercase().contains(needle);
    match value {
        Value::String(text) => holds(text),
        Value::Array(items) => items.iter().any(|item| mentions(item, needle)),
        Value::Object(map) => map
            .iter()
            .any(|(key, child)| holds(key) || mentions(child, needle)),
        _ => false,
    }
}

fn credential_logs(value: &Value, findings: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if matches!(key.as_str(), "access_log" | "upstream_log") {
                    if log_can_read_credentials(child) {
                        findings.push(format!(
                            "{key} references a credential header or an external format the check cannot read"
                        ));
                    }
                } else {
                    credential_logs(child, findings);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                credential_logs(item, findings);
            }
        }
        _ => {}
    }
}

fn log_can_read_credentials(value: &Value) -> bool {
    let reads = |format: &str| {
        CREDENTIAL_HEADERS.contains(&format.to_ascii_lowercase().as_str())
            || formats_credential(format)
    };
    match value {
        Value::String(format) => reads(format),
        Value::Array(items) => items.iter().any(log_can_read_credentials),
        Value::Object(map) => map.iter().any(|(key, value)| {
            // A JSON format's text is written out as given: only a command
            // operator in it reads anything. A literal that names a header,
            // such as the door value `cookie`, reads nothing.
            if key == "json_format" {
                return any_text(value, &formats_credential);
            }
            (key == "text_format_source" && text(value, "inline_string").is_none())
                || (key == "formatters" && unnamed_formatters(value))
                || log_can_read_credentials(value)
        }),
        _ => false,
    }
}

/// Whether any string in `value`, an output object such as a JSON format
/// whose keys are field names Envoy writes as given, holds. A key there is
/// only a label, even one that names a format member elsewhere.
fn any_text(value: &Value, holds: &dyn Fn(&str) -> bool) -> bool {
    match value {
        Value::String(format) => holds(format),
        Value::Array(items) => items.iter().any(|item| any_text(item, holds)),
        Value::Object(map) => map.values().any(|child| any_text(child, holds)),
        _ => false,
    }
}

/// Whether a format string reads a credential header through a command
/// operator, such as `%REQ(authorization)%` or `%RESP(set-cookie)%`, in any
/// case. A name the text only mentions, outside a command's arguments, is
/// not read. A command in `UNREAD_COMMANDS` counts as reading one: it can
/// read any header without naming it where this check looks, or write out a
/// secret or a file.
fn formats_credential(format: &str) -> bool {
    let format = format.to_ascii_lowercase();
    format.split('%').skip(1).any(|command| {
        UNREAD_COMMANDS
            .iter()
            .any(|unread| command.starts_with(unread))
            || command.split_once('(').is_some_and(|(_, args)| {
                args.split(['?', ')', ','])
                    .any(|name| CREDENTIAL_HEADERS.contains(&name.trim()))
            })
    })
}

/// Whether a format's `formatters` hold an entry outside `NAMED_FORMATTERS`,
/// judged by the message type after the last `/` of its type URL, or one
/// without a type.
fn unnamed_formatters(formatters: &Value) -> bool {
    let Some(entries) = formatters.as_array() else {
        return true;
    };
    entries.iter().any(|entry| {
        let message = entry
            .get("typed_config")
            .and_then(|typed| text(typed, "@type"))
            .and_then(|kind| kind.rsplit('/').next());
        !message.is_some_and(|message| NAMED_FORMATTERS.contains(&message))
    })
}

/// Whether any text in `value` formats a credential header, or is text this
/// check cannot read: a `raw_value`, which Envoy formats as it does a
/// `value`, a format read from a file, or a formatter extension outside
/// `NAMED_FORMATTERS`.
fn copies_credential(value: &Value) -> bool {
    match value {
        Value::String(text) => formats_credential(text),
        Value::Array(items) => items.iter().any(copies_credential),
        Value::Object(map) => map.iter().any(|(key, child)| {
            if key == "json_format" {
                return any_text(child, &formats_credential);
            }
            key == "raw_value"
                || (key == "text_format_source" && text(child, "inline_string").is_none())
                || (key == "formatters" && unnamed_formatters(child))
                || copies_credential(child)
        }),
        _ => false,
    }
}

fn is_router(filter: &Value) -> bool {
    filter
        .get("typed_config")
        .and_then(|typed| text(typed, "@type"))
        == Some(ROUTER_TYPE)
}

/// Whether a member configures one of the service's filters per route.
fn configures_own_filter(value: &Value) -> bool {
    value
        .get("typed_per_filter_config")
        .and_then(Value::as_object)
        .is_some_and(|switches| switches.keys().any(|key| key.starts_with(OWN_PREFIX)))
}

/// Whether a path matcher's value lies under `prefix`, in any case. A prefix
/// without a closing `/` holds its own path and the paths below it at a
/// segment boundary, as the generated `path_separated_prefix` match does. A
/// `?` is a boundary too: a host `prefix` match reads the query, so a value
/// that goes on with `?` matches the prefix's own path.
fn lies_under(path: &str, prefix: &str) -> bool {
    path.len() >= prefix.len()
        && path.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix.as_bytes())
        && (prefix.ends_with('/')
            || matches!(path.as_bytes().get(prefix.len()), None | Some(b'/' | b'?')))
}

fn verify_manager(expected: &Expected, manager: &Value, findings: &mut Vec<String>) {
    verify_chain(expected, manager, findings);
    for upgrade in array(manager, "upgrade_configs") {
        if upgrade.get("filters").is_some() {
            findings.push(format!(
                "the upgrade {} brings its own filter chain, which skips the service's filters: \
                 remove its filters so upgrades use the main chain",
                text(upgrade, "upgrade_type").unwrap_or("(unnamed)")
            ));
        }
    }
    let mappers = manager
        .pointer("/local_reply_config/mappers")
        .map_or(&[][..], |mappers| {
            mappers.as_array().map_or(&[][..], Vec::as_slice)
        });
    if mappers.first() != expected.mappers.first() {
        findings.push(
            "the first local reply mapper is not the generated one that gives the check's own 503 \
             back (a mapper ahead of it that matches the check's answers would answer instead)"
                .to_owned(),
        );
    }
    for (index, want) in expected.mappers.iter().enumerate().skip(1) {
        if mappers.get(index) != Some(want) {
            findings.push(format!(
                "local reply mapper {index} is not the generated one: the generated mappers come \
                 first, as generated and in order"
            ));
        }
    }
    for (index, mapper) in mappers.iter().enumerate().skip(expected.mappers.len()) {
        let place = format!("local reply mapper {index}");
        check_list(
            mapper,
            "headers_to_add",
            &place,
            "Envoy header options",
            header_option,
            findings,
        );
        if mentions(mapper, SOURCE_AUTHORIZATION_HEADER) {
            findings.push(format!(
                "local reply mapper {index} references {SOURCE_AUTHORIZATION_HEADER}"
            ));
        }
        if mentions(mapper, CALL_HEADER_PREFIX) {
            findings.push(format!(
                "local reply mapper {index} references a {CALL_HEADER_PREFIX}* header"
            ));
        }
        // A local reply skips the cookie strip: a filter ahead of it, such as
        // the cross-site refusal, answers before the strip runs.
        if added_headers(mapper, "headers_to_add")
            .iter()
            .any(|key| key == "set-cookie")
        {
            findings.push(format!(
                "local reply mapper {index} adds set-cookie, which a local reply would hand the \
                 browser past the cookie strip"
            ));
        }
        if copies_credential(mapper) {
            findings.push(format!(
                "local reply mapper {index} copies a credential header into the answer, or \
                 holds text this check cannot read (raw_value, a format file): a local reply \
                 on a guarded route would hand the browser its bearer"
            ));
        }
        if mapper
            .get("status_code")
            .and_then(status_value)
            .is_some_and(|status| (300..400).contains(&status))
        {
            findings.push(format!(
                "local reply mapper {index} answers with a 3xx status, which would turn the \
                 check's refusal into a redirect"
            ));
        }
        if added_headers(mapper, "headers_to_add")
            .iter()
            .any(|key| key == ANSWER_MARKER_HEADER)
        {
            findings.push(format!(
                "local reply mapper {index} adds the answer marker, which only the service's \
                 mapper may add"
            ));
        }
    }
    if manager
        .pointer("/local_reply_config/body_format")
        .is_some_and(copies_credential)
    {
        findings.push(
            "the local reply body format copies a credential header into the answer, or holds \
             text this check cannot read (raw_value, a format file)"
                .to_owned(),
        );
    }
    let Some(configuration) = manager.get("route_config") else {
        findings.push("the connection manager has no inline route configuration".to_owned());
        return;
    };
    if has_port(&expected.authority)
        && (truthy(manager.get("strip_any_host_port"))
            || truthy(manager.get("strip_matching_host_port"))
            || truthy(configuration.get("ignore_port_in_host_matching")))
    {
        findings.push(format!(
            "the connection manager strips the port from the host before routing \
             (strip_any_host_port, strip_matching_host_port or ignore_port_in_host_matching), \
             but the authority {} carries one, so the generated virtual host would not match",
            quoted(&expected.authority)
        ));
    }
    host_filter_overrides(configuration, findings);
    if let Some(timeout) = expected.sender_timeout_seconds {
        sender_call_timeouts(manager, timeout, findings);
        closed_members(
            manager,
            "the connection manager",
            &SENDER_MANAGER_KEYS,
            findings,
        );
        // A host mapper or body format would rewrite the sender routes'
        // answers the generated mappers leave alone, such as the CSRF
        // refusal, and could put request data into a page.
        let reply = manager.get("local_reply_config").unwrap_or(&Value::Null);
        closed_members(
            reply,
            "the local reply configuration",
            &["mappers"],
            findings,
        );
        for index in expected.mappers.len()..array(reply, "mappers").len() {
            findings.push(format!(
                "local reply mapper {index} follows the generated mappers, which around the \
                 sender routes must be the only ones: it could rewrite a sender route's answer"
            ));
        }
        for router in array(manager, "http_filters")
            .iter()
            .filter(|filter| is_router(filter))
        {
            closed_members(
                router.get("typed_config").unwrap_or(&Value::Null),
                "the router",
                &SENDER_ROUTER_KEYS,
                findings,
            );
        }
        closed_members(
            configuration,
            &format!("route configuration {}", name_of(configuration)),
            &SENDER_ROUTE_CONFIGURATION_KEYS,
            findings,
        );
    }
    verify_routes(expected, configuration, findings);
}

/// The manager's timeouts that could end a sender call before the sender
/// answers at its deadline. Each must be off (zero) or at least the sender
/// routes' timeout: a stream Envoy ends after the sender has sent the call on
/// may follow a write that landed.
fn sender_call_timeouts(manager: &Value, timeout: u64, findings: &mut Vec<String>) {
    for (member, value) in [
        ("stream_idle_timeout", manager.get("stream_idle_timeout")),
        ("request_timeout", manager.get("request_timeout")),
        (
            "max_stream_duration",
            manager.pointer("/common_http_protocol_options/max_stream_duration"),
        ),
    ] {
        let Some(value) = value else {
            continue;
        };
        let shorter = match duration_seconds(value) {
            Some(seconds) => seconds > 0.0 && seconds < timeout as f64,
            None => true,
        };
        if shorter {
            findings.push(format!(
                "the connection manager's {member} could end a call on the sender routes before \
                 the sender answers at its deadline: leave it unset, set it to zero, or set it \
                 to at least {timeout}s"
            ));
        }
    }
}

/// An Envoy duration as JSON writes it, `"1.5s"` or `{"seconds": 1, "nanos":
/// 500000000}`, in seconds. Any other form is none.
fn duration_seconds(value: &Value) -> Option<f64> {
    match value {
        Value::String(text) => text
            .strip_suffix('s')?
            .parse::<f64>()
            .ok()
            .filter(|seconds| seconds.is_finite() && *seconds >= 0.0),
        Value::Object(map) => {
            if map.keys().any(|key| key != "seconds" && key != "nanos") {
                return None;
            }
            let part = |key: &str| match map.get(key) {
                None => Some(0.0),
                Some(value) => value.as_u64().map(|value| value as f64),
            };
            Some(part("seconds")? + part("nanos")? / 1e9)
        }
        _ => None,
    }
}

/// The members a connection manager that holds the sender routes may set.
/// Around the sender routes this check is closed: a member Envoy would apply
/// to the sender's calls or answers, and that is not listed here, is refused,
/// whatever it does. The specific checks still run, with their own findings.
const SENDER_MANAGER_KEYS: [&str; 23] = [
    // What the standalone generator writes.
    "@type",
    "stat_prefix",
    "normalize_path",
    "merge_slashes",
    "path_with_escaped_slashes_action",
    "strip_trailing_host_dot",
    "strip_matching_host_port",
    "route_config",
    "local_reply_config",
    "http_filters",
    // Held to fixed rules by their own checks: the host port strip (only
    // where the authority has no port), upgrades (no filters of their own),
    // access logs (no credential), and the timeouts that could end a sender
    // call (no shorter than the sender routes' timeout).
    "strip_any_host_port",
    "upgrade_configs",
    "access_log",
    "stream_idle_timeout",
    "request_timeout",
    "common_http_protocol_options",
    // The protocol, the forwarded-for headers, which the sender neither reads
    // nor passes on, and limits that end a request only before it reaches
    // the sender (header time and size), or a connection after its answer
    // (drain, close).
    "codec_type",
    "use_remote_address",
    "xff_num_trusted_hops",
    "request_headers_timeout",
    "max_request_headers_kb",
    "drain_timeout",
    "delayed_close_timeout",
];

/// The members of the router filter's configuration a manager that holds the
/// sender routes may set: its type, statistics and tracing spans, the
/// `x-envoy-*` headers it adds, which the sender does not read, and upstream
/// logs, which the log check holds to no credential.
const SENDER_ROUTER_KEYS: [&str; 6] = [
    "@type",
    "dynamic_stats",
    "start_child_span",
    "suppress_envoy_headers",
    "upstream_log",
    "upstream_log_options",
];

/// The members a route configuration that holds the sender routes may set:
/// the generator's own, and response headers, which the answer check limits
/// to literal security headers that leave the sender's own in place.
const SENDER_ROUTE_CONFIGURATION_KEYS: [&str; 3] =
    ["name", "virtual_hosts", "response_headers_to_add"];

/// The members the virtual host of the sender routes may set: the
/// generator's own, and response headers, as for the route configuration.
const SENDER_VIRTUAL_HOST_KEYS: [&str; 4] =
    ["name", "domains", "routes", "response_headers_to_add"];

/// A finding for every member of `value` outside `allowed`.
fn closed_members(value: &Value, place: &str, allowed: &[&str], findings: &mut Vec<String>) {
    for key in value.as_object().into_iter().flat_map(|map| map.keys()) {
        if !allowed.contains(&key.as_str()) {
            findings.push(format!(
                "{place} sets {key}, which is not allowed around the sender routes: Envoy could \
                 apply it to the sender's calls or answers, so only listed members may be set \
                 there"
            ));
        }
    }
}

/// The clusters of the check and sender listeners, which answer a session
/// cookie with credentials and trust the gateway to hold the generated
/// routes in front of them.
const PRIVATE_CLUSTERS: [&str; 5] = [
    CHECK_CLUSTER,
    SENDER_CLUSTER,
    PASS_CLUSTER,
    REVIEW_CLUSTER,
    MACHINE_CLUSTER,
];

/// The packages of the Envoy extensions that run code this check cannot
/// read, inline or loaded from elsewhere: Lua, Wasm, Go and dynamic modules,
/// in any category (HTTP, network and listener filters, access loggers,
/// bootstrap extensions, stat sinks, cluster specifiers).
const CODE_PACKAGES: [&str; 4] = ["lua", "wasm", "golang", "dynamic_modules"];

/// The package of the Envoy extensions that tap traffic, as an HTTP filter or
/// a transport socket: they write whole requests and answers to a sink.
const TAP_PACKAGES: [&str; 1] = ["tap"];

/// Whether a type URL names an extension in one of `packages`.
fn in_packages(kind: &str, packages: &[&str]) -> bool {
    let name = kind.rsplit('/').next().unwrap_or(kind);
    name.split('.').any(|part| {
        packages
            .iter()
            .any(|package| part.eq_ignore_ascii_case(package))
    })
}

/// Whether a type URL names an extension that runs code.
fn runs_code(kind: &str) -> bool {
    in_packages(kind, &CODE_PACKAGES)
}

/// Why an extension of type `kind` may not appear beside the sender routes.
fn refused_extension(kind: &str) -> Option<&'static str> {
    if runs_code(kind) {
        Some(
            "runs code (Lua, Wasm, Go or a dynamic module) this check cannot read, and could \
             call the check or sender cluster or read a credential unseen",
        )
    } else if in_packages(kind, &TAP_PACKAGES) {
        Some(
            "taps traffic: it captures whole requests and answers, cookies and bearers \
             included, and writes them to a sink",
        )
    } else {
        None
    }
}

/// With a source pair, a finding for every typed configuration anywhere in
/// the file, wrapped or not, whose type runs code or taps traffic. Envoy
/// shares its clusters across listeners, loggers and extensions, so such code
/// could call the check or sender cluster, or read a credential, without
/// naming either where this check reads, and a tap writes credentials out
/// whatever its configuration names. The generated filters, as generated,
/// are exempt, and so is a per-route configuration that only switches its
/// filter off, as the generated routes write for the cookie strip.
fn refused_extensions(expected: &Expected, value: &Value, place: &str, findings: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if expected.filters.contains(value)
                || expected.internal_filters.contains(value)
                || only_disables(map)
            {
                return;
            }
            if let Some(kind) = text(value, "@type") {
                if let Some(reason) = refused_extension(kind) {
                    findings.push(format!(
                        "{place} is {kind}, which {reason}: with a source pair or a function \
                         nothing in the file may"
                    ));
                    return;
                }
            }
            for (key, child) in map {
                let inner = if place.is_empty() {
                    key.clone()
                } else {
                    format!("{place}.{key}")
                };
                refused_extensions(expected, child, &inner, findings);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let label = text(item, "name").map_or_else(|| index.to_string(), str::to_owned);
                refused_extensions(expected, item, &format!("{place}[{label}]"), findings);
            }
        }
        _ => {}
    }
}

/// Whether a configuration holds only its type and `disabled: true`, which
/// switches its filter off for a route and runs nothing.
fn only_disables(map: &serde_json::Map<String, Value>) -> bool {
    map.len() == 2 && map.contains_key("@type") && map.get("disabled") == Some(&Value::Bool(true))
}

/// Refuses a per-route configuration of a host filter, at any level of the
/// route configuration, that names the check or sender cluster: the host
/// filter would call that listener outside the generated flow.
fn host_filter_overrides(value: &Value, findings: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            for (key, child) in map {
                if key == "typed_per_filter_config" {
                    for (name, config) in child.as_object().into_iter().flatten() {
                        if name.starts_with(OWN_PREFIX) {
                            continue;
                        }
                        for cluster in PRIVATE_CLUSTERS {
                            if mentions(config, cluster) {
                                findings.push(format!(
                                    "a per-route configuration of the host filter {name} names \
                                     the cluster {cluster}, which only the generated routes and \
                                     filters may reach"
                                ));
                            }
                        }
                    }
                } else {
                    host_filter_overrides(child, findings);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                host_filter_overrides(item, findings);
            }
        }
        _ => {}
    }
}

/// Whether a connection manager's routes name a Session cluster.
fn reaches_session(expected: &Expected, manager: &Value) -> bool {
    let configuration = manager.get("route_config").unwrap_or(&Value::Null);
    expected
        .session_clusters
        .iter()
        .any(|cluster| mentions(configuration, name_of(cluster)))
}

/// The path processing the generated routes rely on: none. A route matches
/// the path as the browser sent it, the sender matches that same spelling
/// again, and a near miss (an empty segment, a dot segment, an escaped slash)
/// reaches the ordinary module route. A manager that merged slashes,
/// normalised the path or unescaped slashes first would hand a near miss to a
/// sender route in its canonical form. Each option is written out: left out,
/// `normalize_path` and the escaped-slash action follow runtime keys. Refusing
/// a path with an escaped slash rewrites nothing, so it passes too.
fn verify_path_processing(manager: &Value, findings: &mut Vec<String>) {
    let keeps_escapes = match manager.get("path_with_escaped_slashes_action") {
        Some(Value::String(action)) => ["KEEP_UNCHANGED", "REJECT_REQUEST"]
            .iter()
            .any(|kept| action.eq_ignore_ascii_case(kept)),
        Some(Value::Number(action)) => matches!(action.as_u64(), Some(1 | 2)),
        _ => false,
    };
    for (member, want, holds) in [
        (
            "normalize_path",
            "false",
            manager.get("normalize_path") == Some(&Value::Bool(false)),
        ),
        (
            "merge_slashes",
            "false",
            manager.get("merge_slashes") == Some(&Value::Bool(false)),
        ),
        (
            "path_with_escaped_slashes_action",
            "KEEP_UNCHANGED or REJECT_REQUEST",
            keeps_escapes,
        ),
    ] {
        if !holds {
            findings.push(format!(
                "the connection manager must set {member} to {want}: the generated routes and \
                 the sender read the path as the browser sent it, and a manager that rewrites \
                 it first can turn a near miss into a sender path"
            ));
        }
    }
    if manager.get("path_normalization_options").is_some() {
        findings.push(
            "the connection manager sets path_normalization_options, which rewrite the path \
             before the generated routes match it: remove them"
                .to_owned(),
        );
    }
}

/// The rules for a connection manager that cannot serve the public authority.
/// Its routes may reach the module and page clusters, as an internal hop
/// does, but nothing in it may name the check or the sender cluster: those
/// listeners answer a session cookie with credentials and trust the gateway
/// in front of them to hold the generated routes. A route that picks its
/// cluster at request time could reach either, so it is refused too, and so
/// is a virtual host whose routes sit in a `matcher` this check cannot read.
fn verify_private_manager(
    manager: &Value,
    function_clusters: &[String],
    findings: &mut Vec<String>,
) {
    for cluster in PRIVATE_CLUSTERS {
        if mentions(manager, cluster) {
            findings.push(format!(
                "the connection manager names the cluster {cluster}, which only the generated \
                 routes and filters of a manager that serves the public authority may reach"
            ));
        }
    }
    // A function's host takes the call headers as the service set them: a
    // route that reaches it without the check could forge them.
    for cluster in function_clusters {
        if mentions(manager, &cluster.to_ascii_lowercase()) {
            findings.push(format!(
                "the connection manager names the cluster {cluster}, a function's host, which \
                 only the generated function route may reach"
            ));
        }
    }
    let configuration = manager.get("route_config").unwrap_or(&Value::Null);
    for host in array(configuration, "virtual_hosts") {
        if host.get("matcher").is_some() {
            findings.push(format!(
                "virtual host {} has matcher, which this check cannot read: write its routes \
                 inline",
                name_of(host)
            ));
        }
        for route in array(host, "routes") {
            let Some(action) = route.get("route") else {
                continue;
            };
            let weighted = action
                .get("weighted_clusters")
                .map_or(&[][..], |weighted| array(weighted, "clusters"));
            for member in [
                "cluster_header",
                "cluster_specifier_plugin",
                "inline_cluster_specifier_plugin",
            ] {
                if action.get(member).is_some()
                    || weighted.iter().any(|cluster| cluster.get(member).is_some())
                {
                    findings.push(format!(
                        "route {} of virtual host {} picks its cluster at request time \
                         ({member}), so this check cannot see whether it reaches the check or \
                         sender listener",
                        name_of(route),
                        name_of(host)
                    ));
                }
            }
        }
    }
}

/// The service's filters first, as generated; every other filter but the
/// router listed as a host filter; the router last.
fn verify_chain(expected: &Expected, manager: &Value, findings: &mut Vec<String>) {
    let chain = array(manager, "http_filters");
    for (index, want) in expected.filters.iter().enumerate() {
        if chain.get(index) == Some(want) {
            continue;
        }
        let name = name_of(want);
        match chain
            .iter()
            .position(|filter| text(filter, "name") == Some(name))
        {
            None => findings.push(format!(
                "the {name} filter is missing from the filter chain"
            )),
            Some(at) if chain[at] == *want => findings.push(format!(
                "the {name} filter is at position {at} of the filter chain and must be at \
                 position {index}: the service's filters run before the host's"
            )),
            Some(_) => findings.push(format!(
                "the {name} filter differs from the generated one: its enabled state, failure \
                 mode, address, timeout, allowed headers or code"
            )),
        }
    }
    if chain.last().is_none_or(|last| !is_router(last))
        || chain.iter().filter(|filter| is_router(filter)).count() != 1
    {
        findings.push(
            "the filter chain must end with the router (typed as \
             envoy.extensions.filters.http.router.v3.Router) and hold it once"
                .to_owned(),
        );
    }
    for (index, filter) in chain.iter().enumerate().skip(expected.filters.len()) {
        if is_router(filter) {
            if filter
                .pointer("/typed_config/upstream_http_filters")
                .is_some()
            {
                findings.push(
                    "the router has upstream_http_filters, which run on every route's upstream \
                     request and answer, the generated routes' included, and no route can \
                     switch them off: remove them"
                        .to_owned(),
                );
            }
            continue;
        }
        let name = name_of(filter);
        if name.starts_with(OWN_PREFIX) {
            findings.push(format!(
                "a second {name} filter at position {index}: the service's filters appear once, \
                 at the head of the chain"
            ));
            continue;
        }
        if !expected.host_filters.iter().any(|listed| listed == name) {
            findings.push(format!(
                "the host filter {name} is not listed in gateway.hostFilters, so it would run on \
                 the generated routes: list it there, and keep it on a route with \
                 keepHostFilters only where it must run"
            ));
        }
        let typed = filter.get("typed_config").unwrap_or(&Value::Null);
        if mentions(typed, ANSWER_MARKER_HEADER) {
            findings.push(format!(
                "the host filter {name} names the answer marker, which only the service may set"
            ));
        }
        if mentions(filter, SOURCE_AUTHORIZATION_HEADER) {
            findings.push(format!(
                "the host filter {name} references {SOURCE_AUTHORIZATION_HEADER}, which only the session filters may handle"
            ));
        }
        if mentions(filter, CALL_HEADER_PREFIX) {
            findings.push(format!(
                "the host filter {name} references a {CALL_HEADER_PREFIX}* header, which only the \
                 session filters may handle"
            ));
        }
        if copies_credential(typed) {
            findings.push(format!(
                "the host filter {name} copies a credential header, or holds text this check \
                 cannot read (raw_value, a format file)"
            ));
        }
        for cluster in PRIVATE_CLUSTERS {
            if mentions(filter, cluster) {
                findings.push(format!(
                    "the host filter {name} names the cluster {cluster}, which only the \
                     generated routes and filters may reach"
                ));
            }
        }
        if expected.kept.iter().any(|kept| kept == name)
            && (mentions(typed, AUTHORIZATION_HEADER) || mentions(typed, SOURCE_PROFILE_HEADER))
        {
            findings.push(format!(
                "the host filter {name}, which a generated route keeps, names authorization or the source profile"
            ));
        }
    }
    for name in &expected.host_filters {
        if !chain
            .iter()
            .any(|filter| text(filter, "name") == Some(name.as_str()))
        {
            findings.push(format!(
                "the host filter {name}, which the generated routes switch off, is not in the \
                 filter chain"
            ));
        }
    }
}

/// The rules for a member above the routes, or a route itself: no switch for
/// the service's filters, no marker addition, no mirroring, a host filter's
/// per-route configuration held to the rules for the filter itself, and above
/// the generated routes no credential header addition. `kept` lists the host
/// filters a generated route keeps on.
fn level_rules(
    value: &Value,
    place: &str,
    above_generated: bool,
    kept: &[String],
    findings: &mut Vec<String>,
) {
    if configures_own_filter(value) {
        findings.push(format!(
            "{place} configures one of the service's filters, which only the generated routes \
             may do"
        ));
    }
    for (name, config) in value
        .get("typed_per_filter_config")
        .and_then(Value::as_object)
        .into_iter()
        .flatten()
        .filter(|(name, _)| !name.starts_with(OWN_PREFIX))
    {
        let mut refuse = |what: &str| {
            findings.push(format!(
                "{place} has a per-route configuration of the host filter {name} that {what}"
            ));
        };
        if mentions(config, ANSWER_MARKER_HEADER) {
            refuse("names the answer marker, which only the service may set");
        }
        if mentions(config, SOURCE_AUTHORIZATION_HEADER) {
            refuse(&format!(
                "references {SOURCE_AUTHORIZATION_HEADER}, which only the session filters may \
                 handle"
            ));
        }
        if mentions(config, CALL_HEADER_PREFIX) {
            refuse(&format!(
                "references a {CALL_HEADER_PREFIX}* header, which only the session filters may \
                 handle"
            ));
        }
        if copies_credential(config) {
            refuse(
                "copies a credential header, or holds text this check cannot read (raw_value, \
                 a format file)",
            );
        }
        if (above_generated || kept.iter().any(|kept| kept == name))
            && (mentions(config, AUTHORIZATION_HEADER) || mentions(config, SOURCE_PROFILE_HEADER))
        {
            refuse(
                "names authorization or the source profile, where it applies to a generated \
                 route",
            );
        }
    }
    if adds_marker(value) {
        findings.push(format!("{place} adds the answer marker to its answers"));
    }
    if !array(value, "request_mirror_policies").is_empty() {
        findings.push(format!(
            "{place} mirrors requests (request_mirror_policies), which would copy them, \
             credentials included, to another cluster"
        ));
    }
    if above_generated {
        // A copy of a credential under another name is not removed where the
        // original is, so it would reach upstreams and logs: the check has put
        // the bearer in `authorization`, and the cookie stays for the sender.
        for entry in array(value, "request_headers_to_add") {
            if copies_credential(entry) {
                findings.push(format!(
                    "{place} adds the request header {} with a value that copies a credential \
                     header, or holds text this check cannot read (raw_value), above the \
                     generated routes",
                    entry
                        .pointer("/header/key")
                        .and_then(Value::as_str)
                        .unwrap_or("(unnamed)")
                        .to_ascii_lowercase()
                ));
            }
        }
        for header in added_headers(value, "request_headers_to_add") {
            if header == AUTHORIZATION_HEADER || header == COOKIE_HEADER {
                findings.push(format!(
                    "{place} adds the {header} request header above the generated routes, \
                     which would replace or add a credential on them"
                ));
            }
        }
        for header in [AUTHORIZATION_HEADER, SOURCE_AUTHORIZATION_HEADER] {
            if names_header(value.get("request_headers_to_remove"), header) {
                findings.push(format!(
                    "{place} removes the {header} request header above the generated routes"
                ));
            }
        }
        // The check reads these inside the filter chain, before any route
        // change; the sender reads them after the router, as the route
        // configuration leaves them.
        let added = added_headers(value, "request_headers_to_add");
        for header in [ORIGIN_HEADER, FETCH_SITE_HEADER, CLIENT_HEADER] {
            if names_header(value.get("request_headers_to_remove"), header)
                || added.iter().any(|added| added == header)
            {
                findings.push(format!(
                    "{place} adds or removes the {header} request header above the generated \
                     routes, which the sender reads as the browser sent it"
                ));
            }
        }
        if names_header(
            value.get("request_headers_to_remove"),
            SOURCE_PROFILE_HEADER,
        ) || value
            .get("request_headers_to_add")
            .is_some_and(|entries| mentions(entries, SOURCE_PROFILE_HEADER))
        {
            findings.push(format!(
                "{place} changes or references {SOURCE_PROFILE_HEADER} above the generated routes"
            ));
        }
    }
    // The call headers are the check's alone: a route or a level above it
    // that sets, removes or copies one would forge or leak a call's facts.
    for member in [
        "request_headers_to_add",
        "response_headers_to_add",
        "request_headers_to_remove",
        "response_headers_to_remove",
    ] {
        if value
            .get(member)
            .is_some_and(|entries| mentions(entries, CALL_HEADER_PREFIX))
        {
            findings.push(format!(
                "{place} names a {CALL_HEADER_PREFIX}* header in {member}, which only the \
                 service sets and the session filters remove"
            ));
        }
    }
    for member in ["request_headers_to_add", "response_headers_to_add"] {
        if value
            .get(member)
            .is_some_and(|entries| mentions(entries, SOURCE_AUTHORIZATION_HEADER))
        {
            findings.push(format!(
                "{place} references {SOURCE_AUTHORIZATION_HEADER} in {member}"
            ));
        }
    }
}

/// The request headers the sender reads, checks or copies to Casework, as
/// the router hands the request on: the credentials and source selection it
/// refuses, the page rules, the body's description, the write preconditions,
/// and the headers it copies. A test holds this list to the sender's own.
const SENDER_REQUEST_HEADERS: [&str; 16] = [
    AUTHORIZATION_HEADER,
    SOURCE_AUTHORIZATION_HEADER,
    SOURCE_PROFILE_HEADER,
    COOKIE_HEADER,
    ORIGIN_HEADER,
    CLIENT_HEADER,
    FETCH_SITE_HEADER,
    "content-type",
    "content-length",
    "content-encoding",
    "transfer-encoding",
    "accept",
    "accept-language",
    "idempotency-key",
    "if-match",
    "traceparent",
];

/// Above the sender routes, no member adds or removes a request header the
/// sender reads: the router applies the change before the sender sees the
/// request, so a fixed `If-Match` or a dropped `Idempotency-Key` would reach
/// Casework as the reviewer's own.
fn sender_request_rules(value: &Value, place: &str, findings: &mut Vec<String>) {
    let added = added_headers(value, "request_headers_to_add");
    for header in SENDER_REQUEST_HEADERS {
        if added.iter().any(|added| added == header)
            || names_header(value.get("request_headers_to_remove"), header)
        {
            findings.push(format!(
                "{place} adds or removes the {header} request header above the sender routes, \
                 which the sender reads as the browser sent it"
            ));
        }
    }
}

/// The response headers added above the sender routes that may change their
/// answers: each only tightens what a browser does with the answer, so none
/// can carry a credential, make the answer cacheable, change its type, or
/// open it to another origin.
const SENDER_ANSWER_HEADERS: [&str; 5] = [
    "strict-transport-security",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "content-security-policy",
];

/// The headers of [`SENDER_ANSWER_HEADERS`] the sender sets on every answer
/// itself. Envoy applies a member's additions after the route's, to the
/// sender's answer, so above the sender routes neither may replace the
/// sender's value. A policy added beside it only tightens what the browser
/// allows, as the browser applies every policy it gets, and a browser reads
/// the first `x-content-type-options` value, so an appended one must be
/// `nosniff` too. One added only where absent leaves the sender's answers and
/// the generated mappers' answers alone, as both carry these headers; it does
/// apply, as written, to a gateway answer on a sender route that no generated
/// mapper matches, such as the CSRF refusal.
const SENDER_SEALED_HEADERS: [&str; 2] = ["content-security-policy", "x-content-type-options"];

/// The headers a function route seals its host's answers with.
const FUNCTION_SEALED_HEADERS: [&str; 2] = ["cache-control", "x-content-type-options"];

/// What a header addition does to a header the answer already has.
#[derive(Clone, Copy, Eq, PartialEq)]
enum Addition {
    /// Adds a value beside it (`APPEND_IF_EXISTS_OR_ADD`, the default, or
    /// the legacy `append: true`).
    Beside,
    /// Leaves it alone (`ADD_IF_ABSENT`).
    IfAbsent,
    /// Replaces it, or says so in a way this check does not read: an
    /// overwrite action, the legacy `append: false`, or both members at once.
    Replaces,
}

fn addition(entry: &Value) -> Addition {
    match (entry.get("append"), entry.get("append_action")) {
        (None, None) | (Some(Value::Bool(true)), None) => Addition::Beside,
        (None, Some(Value::String(action)))
            if action.eq_ignore_ascii_case("APPEND_IF_EXISTS_OR_ADD") =>
        {
            Addition::Beside
        }
        (None, Some(Value::String(action))) if action.eq_ignore_ascii_case("ADD_IF_ABSENT") => {
            Addition::IfAbsent
        }
        (None, Some(Value::Number(action))) => match action.as_u64() {
            Some(0) => Addition::Beside,
            Some(1) => Addition::IfAbsent,
            _ => Addition::Replaces,
        },
        _ => Addition::Replaces,
    }
}

/// The rules for the response headers a member above the generated routes
/// changes, which every generated route inherits. No addition copies a
/// credential header: the check puts the bearer in the request's
/// `authorization` header, so a value formatted from it would hand the bearer
/// to the browser. With a source pair, the sender's answer is as the sender
/// filtered it, apart from the literal headers in [`SENDER_ANSWER_HEADERS`].
/// With a function, nothing above the routes removes, replaces or weakens the
/// headers the function route seals its host's answers with.
fn answer_rules(
    value: &Value,
    place: &str,
    sender: bool,
    functions: bool,
    findings: &mut Vec<String>,
) {
    for entry in array(value, "response_headers_to_add") {
        let header = entry.get("header").unwrap_or(&Value::Null);
        let key = text(header, "key")
            .unwrap_or("(unnamed)")
            .to_ascii_lowercase();
        let value = text(header, "value");
        if header.get("raw_value").is_some() {
            findings.push(format!(
                "{place} adds the response header {key} from raw_value, which this check does \
                 not read: write it as value"
            ));
        } else if value.is_some_and(formats_credential) {
            findings.push(format!(
                "{place} adds the response header {key} with a value that copies a credential \
                 header, which would hand it to the browser on the generated routes"
            ));
        }
        let literal =
            header.get("raw_value").is_none() && value.is_some_and(|value| !value.contains('%'));
        if sender && !(literal && SENDER_ANSWER_HEADERS.contains(&key.as_str())) {
            findings.push(format!(
                "{place} adds the response header {key} to the sender routes' answers: above \
                 them only a literal {} may be added",
                SENDER_ANSWER_HEADERS.join(", ")
            ));
        } else if sender && SENDER_SEALED_HEADERS.contains(&key.as_str()) {
            let action = addition(entry);
            let weaker_nosniff = key == "x-content-type-options"
                && action == Addition::Beside
                && !value.is_some_and(|value| value.trim().eq_ignore_ascii_case("nosniff"));
            if action == Addition::Replaces || weaker_nosniff {
                findings.push(format!(
                    "{place} adds the response header {key} to the sender routes' answers in a \
                     way that could replace or weaken the sender's own: append it \
                     (APPEND_IF_EXISTS_OR_ADD, with nosniff for x-content-type-options) or add \
                     it with ADD_IF_ABSENT, and never with an overwrite action or append: false"
                ));
            }
        }
    }
    if functions {
        for entry in array(value, "response_headers_to_add") {
            let header = entry.get("header").unwrap_or(&Value::Null);
            let key = text(header, "key").unwrap_or("").to_ascii_lowercase();
            if !FUNCTION_SEALED_HEADERS.contains(&key.as_str()) {
                continue;
            }
            let action = addition(entry);
            let weaker_nosniff = key == "x-content-type-options"
                && action == Addition::Beside
                && !text(header, "value")
                    .is_some_and(|value| value.trim().eq_ignore_ascii_case("nosniff"));
            if action == Addition::Replaces || weaker_nosniff {
                findings.push(format!(
                    "{place} adds the response header {key} in a way that could replace or \
                     weaken the function routes' own: append it (APPEND_IF_EXISTS_OR_ADD, with \
                     nosniff for x-content-type-options) or add it with ADD_IF_ABSENT"
                ));
            }
        }
        for name in array(value, "response_headers_to_remove")
            .iter()
            .filter_map(Value::as_str)
            .map(str::to_ascii_lowercase)
            .filter(|name| FUNCTION_SEALED_HEADERS.contains(&name.as_str()))
        {
            findings.push(format!(
                "{place} removes the response header {name}, which the function routes seal \
                 their hosts' answers with"
            ));
        }
    }
    if sender {
        for name in array(value, "response_headers_to_remove")
            .iter()
            .filter_map(Value::as_str)
            .filter(|name| !name.eq_ignore_ascii_case(ANSWER_MARKER_HEADER))
        {
            findings.push(format!(
                "{place} removes the response header {} from the sender routes' answers, which \
                 reach the browser as the sender filtered them",
                name.to_ascii_lowercase()
            ));
        }
    }
}

fn verify_routes(expected: &Expected, configuration: &Value, findings: &mut Vec<String>) {
    let configuration_name = name_of(configuration);
    let sender = expected.is_session_cluster(SENDER_CLUSTER);
    level_rules(
        configuration,
        &format!("route configuration {configuration_name}"),
        true,
        &expected.kept,
        findings,
    );
    let functions = expected.internal_listener.is_some();
    answer_rules(
        configuration,
        &format!("route configuration {configuration_name}"),
        sender,
        functions,
        findings,
    );
    if sender {
        sender_request_rules(
            configuration,
            &format!("route configuration {configuration_name}"),
            findings,
        );
    }
    let configuration_removes = names_marker(configuration.get("response_headers_to_remove"));
    let hosts = array(configuration, "virtual_hosts");
    let owning: Vec<usize> = hosts
        .iter()
        .enumerate()
        .filter(|(_, host)| {
            array(host, "domains").iter().any(|domain| {
                domain
                    .as_str()
                    .is_some_and(|domain| domain.eq_ignore_ascii_case(&expected.authority))
            })
        })
        .map(|(index, _)| index)
        .collect();
    let authority = quoted(&expected.authority);
    let generated_host = match owning.as_slice() {
        [] => {
            findings.push(format!(
                "no virtual host names the authority {authority} exactly: put the generated \
                 routes first in a virtual host whose only domain is the authority"
            ));
            None
        }
        [one] => Some(*one),
        _ => {
            findings.push(format!(
                "more than one virtual host names the authority {authority}"
            ));
            None
        }
    };
    for (host_index, host) in hosts.iter().enumerate() {
        let host_name = text(host, "name").map_or_else(|| format!("#{host_index}"), str::to_owned);
        let generated = generated_host == Some(host_index);
        if host.get("matcher").is_some() {
            findings.push(format!(
                "virtual host {host_name} has matcher, which this check cannot read: write its \
                 routes inline"
            ));
        }
        if generated && array(host, "domains").len() != 1 {
            findings.push(format!(
                "virtual host {host_name} serves the authority {authority} and other domains: \
                 the generated routes need a virtual host of their own, whose only domain is \
                 the authority"
            ));
        }
        level_rules(
            host,
            &format!("virtual host {host_name}"),
            generated,
            &expected.kept,
            findings,
        );
        if generated {
            answer_rules(
                host,
                &format!("virtual host {host_name}"),
                sender,
                functions,
                findings,
            );
            if sender {
                sender_request_rules(host, &format!("virtual host {host_name}"), findings);
                closed_members(
                    host,
                    &format!("virtual host {host_name}"),
                    &SENDER_VIRTUAL_HOST_KEYS,
                    findings,
                );
            }
        }
        let above_removes =
            configuration_removes || names_marker(host.get("response_headers_to_remove"));
        let routes = array(host, "routes");
        let mut first_host_route = 0;
        if generated {
            if above_removes {
                // The public routes and the sender routes keep the marker on
                // the service's own answers.
                for route in expected
                    .routes
                    .iter()
                    .filter(|route| !names_marker(route.get("response_headers_to_remove")))
                {
                    let kind = if route.pointer("/route/cluster") == Some(&json!(SENDER_CLUSTER)) {
                        "a sender route"
                    } else {
                        "a public session route"
                    };
                    findings.push(format!(
                        "route {} is {kind} and loses the answer marker to a removal on virtual \
                         host {host_name} or its route configuration",
                        name_of(route)
                    ));
                }
            }
            for (index, want) in expected.routes.iter().enumerate() {
                if routes.get(index) == Some(want) {
                    continue;
                }
                let name = name_of(want);
                if routes.contains(want) {
                    findings.push(format!(
                        "the generated route {name} is not at position {index} of virtual host \
                         {host_name}: the generated routes come first, as generated and in order"
                    ));
                } else {
                    findings.push(format!(
                        "the generated route {name} is missing from virtual host {host_name}, or \
                         differs from the generated one"
                    ));
                }
            }
            first_host_route = expected.routes.len();
        }
        for (index, route) in routes.iter().enumerate() {
            if generated && index < first_host_route && expected.routes.get(index) == Some(route) {
                continue;
            }
            let place = format!("route {} of virtual host {host_name}", name_of(route));
            if generated && index < first_host_route && !expected.routes.contains(route) {
                findings.push(format!(
                    "{place} comes before the generated routes, which come first"
                ));
            }
            verify_host_route(expected, route, &place, generated, above_removes, findings);
        }
    }
}

/// The rules for a route the service did not generate.
fn verify_host_route(
    expected: &Expected,
    route: &Value,
    place: &str,
    in_generated_host: bool,
    above_removes: bool,
    findings: &mut Vec<String>,
) {
    if !above_removes && !names_marker(route.get("response_headers_to_remove")) {
        findings.push(format!(
            "{place} does not remove the answer marker from its answers"
        ));
    }
    level_rules(route, place, false, &expected.kept, findings);
    let matcher = route.get("match").unwrap_or(&Value::Null);
    if array(matcher, "headers").iter().any(|header| {
        text(header, "name").is_some_and(|name| {
            name.eq_ignore_ascii_case(":authority") || name.eq_ignore_ascii_case("host")
        }) && truthy(header.get("invert_match"))
    }) {
        findings.push(format!(
            "{place} matches the authority with invert_match, which matches every other \
             authority, the public one included"
        ));
    }
    if let Some(action) = route.get("route") {
        if !array(action, "request_mirror_policies").is_empty() {
            findings.push(format!(
                "{place} mirrors requests (request_mirror_policies), which would copy them, \
                 credentials included, to another cluster"
            ));
        }
        let mut clusters: Vec<&str> = text(action, "cluster").into_iter().collect();
        if let Some(weighted) = action.get("weighted_clusters") {
            for (index, cluster) in array(weighted, "clusters").iter().enumerate() {
                clusters.extend(text(cluster, "name"));
                let place = format!("weighted cluster {index} of {place}");
                if cluster.get("cluster_header").is_some() {
                    findings.push(format!(
                        "{place} picks its cluster at request time (cluster_header), so this \
                         check cannot see whether it reaches a module or page"
                    ));
                }
                level_rules(cluster, &place, false, &expected.kept, findings);
            }
        }
        for cluster in clusters {
            if expected
                .protected
                .iter()
                .any(|protected| protected == cluster)
            {
                findings.push(format!(
                    "{place} reaches the cluster {cluster}, which only the generated routes may \
                     reach"
                ));
            }
        }
        for member in [
            "cluster_header",
            "cluster_specifier_plugin",
            "inline_cluster_specifier_plugin",
        ] {
            if action.get(member).is_some() {
                findings.push(format!(
                    "{place} picks its cluster at request time ({member}), so this check cannot \
                     see whether it reaches a module or page"
                ));
            }
        }
    }
    if !in_generated_host {
        return;
    }
    let Some(path) = ["prefix", "path", "path_separated_prefix"]
        .iter()
        .find_map(|key| text(matcher, key))
    else {
        findings.push(format!(
            "{place} matches paths in a way this check cannot compare with the generated \
             prefixes: only prefix, path and path_separated_prefix are read"
        ));
        return;
    };
    if lies_under(path, SESSION_PREFIX) || path.eq_ignore_ascii_case("/session") {
        findings.push(format!(
            "{place} matches a path under /session/, which the service keeps for its own routes"
        ));
    } else if let Some(prefix) = expected
        .prefixes
        .iter()
        .find(|prefix| lies_under(path, prefix))
    {
        findings.push(format!(
            "{place} matches a path under the generated prefix {}, which only the generated \
             route serves",
            quoted(prefix)
        ));
    }
}

/// A status as a number, whether written as one or as a string.
fn status_value(value: &Value) -> Option<u64> {
    value
        .as_u64()
        .or_else(|| value.as_str().and_then(|text| text.trim().parse().ok()))
}

/// Whether a route redirects: a `redirect` action, an internal redirect
/// policy, or a direct reply with a 3xx status.
pub(super) fn redirects(route: &Value) -> bool {
    route.get("redirect").is_some()
        || route
            .get("route")
            .is_some_and(|action| action.get("internal_redirect_policy").is_some())
        || route
            .get("direct_response")
            .and_then(|reply| reply.get("status"))
            .and_then(status_value)
            .is_some_and(|status| (300..400).contains(&status))
}

/// Whether a virtual host redirects plain-text requests to TLS. Envoy reads
/// an enum's name in any case, or its number.
fn requires_tls(host: &Value) -> bool {
    match host.get("require_tls") {
        None => false,
        Some(Value::String(level)) => !level.eq_ignore_ascii_case("NONE"),
        Some(Value::Number(level)) => level.as_u64() != Some(0),
        Some(_) => true,
    }
}

/// A finding for every redirect in any route configuration of the file.
fn redirects_in(value: &Value, findings: &mut Vec<String>) {
    match value {
        Value::Object(map) => {
            if let Some(hosts) = map.get("virtual_hosts").and_then(Value::as_array) {
                for host in hosts {
                    let host_name = name_of(host);
                    if requires_tls(host) {
                        findings.push(format!(
                            "virtual host {host_name} redirects plain-text requests (require_tls)"
                        ));
                    }
                    for route in array(host, "routes") {
                        if redirects(route) {
                            findings.push(format!(
                                "route {} of virtual host {host_name} redirects",
                                name_of(route)
                            ));
                        }
                    }
                }
            }
            for child in map.values() {
                redirects_in(child, findings);
            }
        }
        Value::Array(items) => {
            for item in items {
                redirects_in(item, findings);
            }
        }
        _ => {}
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::config::tests::TEST_PRODUCTION;
    use crate::gateway::tests::{files, fragment_of, functions_fixture_text, sequence, FIXTURE};

    const MANAGER: &str = "/static_resources/listeners/0/filter_chains/0/filters/0/typed_config";

    /// A passing assembled configuration for the runtime file `text`: the
    /// generated fragments in place, the host's filters behind them, and one
    /// host route.
    fn assembled_from(text: &str) -> Value {
        let config = crate::config::tests::load(text).expect("gateway fixture");
        let authority = config.gateway_authority().expect("an authority");
        let generated = files(&config);
        let mut chain = sequence(fragment_of(&generated, "http-filters.yaml"));
        for name in [
            "envoy.filters.http.cors",
            "envoy.filters.http.basic_auth",
            "envoy.filters.http.rbac",
        ] {
            chain.push(json!({ "name": name }));
        }
        chain.push(router());
        let mut routes = sequence(fragment_of(&generated, "routes.yaml"));
        routes.push(json!({
            "name": "host-api",
            "match": { "prefix": "/rest/" },
            "route": { "cluster": "api" },
            "response_headers_to_remove": ["registry-session-answer"],
        }));
        let reply = fragment_of(&generated, "local-reply.yaml");
        let mut clusters = sequence(fragment_of(&generated, "clusters.yaml"));
        clusters.extend(
            config
                .modules
                .iter()
                .filter_map(|module| module.upstream.as_ref())
                .map(|upstream| upstream.cluster.as_str())
                .collect::<std::collections::BTreeSet<_>>()
                .into_iter()
                .map(|name| json!({"name": name, "type": "STATIC"})),
        );
        let mut document = json!({"static_resources": {"clusters": clusters, "listeners": [{"name": "main", "filter_chains": [{"filters": [{
            "name": "envoy.filters.network.http_connection_manager",
            "typed_config": {
                "@type": MANAGER_TYPE,
                "normalize_path": false,
                "merge_slashes": false,
                "path_with_escaped_slashes_action": "KEEP_UNCHANGED",
                "http_filters": chain,
                "local_reply_config": reply["local_reply_config"],
                "route_config": {"name": "local", "virtual_hosts": [
                    {"name": "app", "domains": [authority], "routes": routes}
                ]},
            },
        }]}]}]}});
        if generated
            .iter()
            .any(|file| file.name == "runtime-layer.yaml")
        {
            document["layered_runtime"] =
                json!({"layers": [fragment_of(&generated, "runtime-layer.yaml")]});
        }
        if generated
            .iter()
            .any(|file| file.name == "internal-listener.yaml")
        {
            listeners(&mut document).push(fragment_of(&generated, "internal-listener.yaml"));
        }
        if generated
            .iter()
            .any(|file| file.name == "review-listener.yaml")
        {
            listeners(&mut document).push(fragment_of(&generated, "review-listener.yaml"));
        }
        if generated.iter().any(|file| file.name == "access-log.yaml") {
            manager(&mut document)["access_log"] = fragment_of(&generated, "access-log.yaml");
        }
        document
    }

    fn internal(document: &mut Value) -> &mut Value {
        listeners(document)
            .iter_mut()
            .find(|listener| text(listener, "name") == Some(INTERNAL_LISTENER))
            .expect("the internal listener")
    }

    fn function_findings(document: &Value) -> Vec<String> {
        match verified_against(&functions_fixture_text(), document) {
            Err(GatewayError::Assembled(findings)) => findings,
            other => panic!("expected findings, got {other:?}"),
        }
    }

    fn function_refuses(document: &Value, needle: &str) {
        let found = function_findings(document);
        assert!(
            found.iter().any(|finding| finding.contains(needle)),
            "no finding mentions {needle:?}: {found:?}"
        );
    }

    // The service functions: the internal listener and the pass door.

    #[test]
    fn an_assembly_with_the_generated_internal_listener_passes() {
        let document = assembled_from(&functions_fixture_text());
        verified_against(&functions_fixture_text(), &document).expect("the assembly passes");
    }

    #[test]
    fn the_assembled_review_listener_must_keep_its_fixed_route_filters_and_headers() {
        const ROUTE: &str = "/route_config/virtual_hosts/0/routes/0";
        let runtime = include_str!("../../tests/gateway/runtime-review.yaml");
        let valid = assembled_from(runtime);
        verified_against(runtime, &valid).expect("the assembled review listener passes");

        fn review(document: &mut Value) -> &mut Value {
            listeners(document)
                .iter_mut()
                .find(|listener| text(listener, "name") == Some(REVIEW_LISTENER))
                .expect("review listener")
        }

        type Mutation = (&'static str, fn(&mut Value));
        let cases: [Mutation; 5] = [
            ("different cluster", |manager| {
                manager.pointer_mut(ROUTE).unwrap()["route"]["cluster"] = json!("casework");
            }),
            ("missing head filter", |manager| {
                manager["http_filters"].as_array_mut().unwrap().remove(0);
            }),
            ("missing check", |manager| {
                let filters = manager["http_filters"].as_array_mut().unwrap();
                let at = filters
                    .iter()
                    .position(|filter| filter["name"] == REVIEW_LISTENER)
                    .unwrap();
                filters.remove(at);
            }),
            ("wider upstream headers", |manager| {
                let filter = manager["http_filters"]
                    .as_array_mut()
                    .unwrap()
                    .iter_mut()
                    .find(|filter| filter["name"] == REVIEW_LISTENER)
                    .unwrap();
                filter.pointer_mut("/typed_config/http_service/authorization_response/allowed_upstream_headers/patterns")
                    .unwrap().as_array_mut().unwrap().push(json!({"exact": "cookie"}));
            }),
            ("missing header strip", |manager| {
                manager.pointer_mut(ROUTE).unwrap()["request_headers_to_remove"] =
                    json!(["cookie"]);
            }),
        ];
        for (case, mutate) in cases {
            let mut document = valid.clone();
            let manager = review(&mut document)
                .pointer_mut("/filter_chains/0/filters/0/typed_config")
                .expect("review connection manager");
            mutate(manager);
            match verified_against(runtime, &document) {
                Err(GatewayError::Assembled(findings)) => assert!(
                    findings.iter().any(|finding| finding
                        .contains("registry-session.review differs from the generated one")),
                    "{case}: {findings:?}"
                ),
                other => panic!("{case}: expected a refusal, got {other:?}"),
            }
        }

        let mut document = valid;
        let mut second = review(&mut document).clone();
        second["name"] = json!("another-listener");
        second["address"] = json!({"pipe": {"path": "/run/registry/other.sock"}});
        listeners(&mut document).push(second);
        match verified_against(runtime, &document) {
            Err(GatewayError::Assembled(findings)) => assert!(
                findings
                    .iter()
                    .any(|finding| finding.contains("listener another-listener")
                        && finding.contains("route registry-session.review.source")
                        && finding.contains("which only the generated routes may reach")),
                "review route on another listener: {findings:?}"
            ),
            other => panic!("review route on another listener: expected a refusal, got {other:?}"),
        }
    }

    #[test]
    fn the_internal_listener_must_be_held_exactly_once_as_generated() {
        let mut document = assembled_from(&functions_fixture_text());
        listeners(&mut document)
            .retain(|listener| text(listener, "name") != Some(INTERNAL_LISTENER));
        function_refuses(&document, "registry-session.internal is missing");

        let mut document = assembled_from(&functions_fixture_text());
        let copy = internal(&mut document).clone();
        listeners(&mut document).push(copy);
        function_refuses(&document, "defined more than once");

        let edits: [(&str, Value); 7] = [
            // A route to a module no function reaches.
            (
                "/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes/1/match",
                json!({"prefix": "/api/documents/"}),
            ),
            // The incoming bearer reaching the product unchanged.
            (
                "/filter_chains/0/filters/0/typed_config/http_filters/1/typed_config/http_service/authorization_response/allowed_upstream_headers/patterns",
                json!([]),
            ),
            // The pass door switched off.
            (
                "/filter_chains/0/filters/0/typed_config/http_filters/1/disabled",
                json!(true),
            ),
            // The call and source headers no longer stripped.
            (
                "/filter_chains/0/filters/0/typed_config/http_filters/0/typed_config/default_source_code/inline_string",
                json!("function envoy_on_request(handle)
end
"),
            ),
            // A cookie forwarded to the product.
            (
                "/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes/1/request_headers_to_remove",
                json!(["registry-source-authorization"]),
            ),
            // Another address.
            ("/address/pipe/path", json!("/tmp/doors/functions.sock")),
            // A path rewritten before the routes read it.
            (
                "/filter_chains/0/filters/0/typed_config/normalize_path",
                json!(true),
            ),
        ];
        for (pointer, value) in edits {
            let mut document = assembled_from(&functions_fixture_text());
            let listener = internal(&mut document);
            match listener.pointer_mut(pointer) {
                Some(slot) => *slot = value,
                None => {
                    let (parent, key) = pointer.rsplit_once('/').expect("a parent");
                    listener
                        .pointer_mut(parent)
                        .and_then(Value::as_object_mut)
                        .unwrap_or_else(|| panic!("{parent}"))
                        .insert(key.to_owned(), value);
                }
            }
            function_refuses(&document, "differs from the generated one");
        }
    }

    #[test]
    fn without_functions_no_listener_takes_the_internal_name() {
        let mut document = assembled();
        let generated = files(
            &crate::config::tests::load(&functions_fixture_text()).expect("the fixture loads"),
        );
        listeners(&mut document).push(fragment_of(&generated, "internal-listener.yaml"));
        refuses(&document, "declares no function");
    }

    /// The functions fixture with its internal door on a private TCP socket.
    fn socket_door() -> String {
        functions_fixture_text().replace(
            "    functions: unix:/run/registry/doors/functions.sock\n",
            "    functions: 10.0.0.9:8130\n",
        )
    }

    fn socket_door_refuses(document: &Value, needle: &str) {
        match verified_against(&socket_door(), document) {
            Err(GatewayError::Assembled(found)) => assert!(
                found.iter().any(|finding| finding.contains(needle)),
                "no finding mentions {needle:?}: {found:?}"
            ),
            other => panic!("expected findings, got {other:?}"),
        }
    }

    #[test]
    fn an_assembly_with_a_socket_internal_door_passes() {
        let document = assembled_from(&socket_door());
        verified_against(&socket_door(), &document).expect("the assembly passes");
    }

    #[test]
    fn no_other_listener_binds_the_internal_listeners_address() {
        for address in ["10.0.0.9", "0.0.0.0"] {
            let mut document = assembled_from(&socket_door());
            listeners(&mut document)[0]["address"] =
                json!({"socket_address": {"address": address, "port_value": 8130}});
            socket_door_refuses(&document, "could bind the internal listener's address");
        }
        let mut document = assembled_from(&socket_door());
        listeners(&mut document)[0]["address"] =
            json!({"socket_address": {"address": "127.0.0.1", "port_value": 8131}});
        verified_against(&socket_door(), &document).expect("another port passes");
    }

    #[test]
    fn no_other_listener_binds_the_internal_doors_socket_file() {
        let door = json!({"pipe": {"path": "/run/registry/doors/functions.sock"}});
        let mut document = assembled_from(&functions_fixture_text());
        listeners(&mut document)[0]["address"] = door.clone();
        function_refuses(&document, "could bind the internal listener's address");
        // The same file by another spelling.
        let mut document = assembled_from(&functions_fixture_text());
        listeners(&mut document)[0]["address"] =
            json!({"pipe": {"path": "/run/registry//doors/x/../functions.sock"}});
        function_refuses(&document, "could bind the internal listener's address");
        let mut document = assembled_from(&functions_fixture_text());
        listeners(&mut document)[0]["additional_addresses"] = json!([{"address": door}]);
        function_refuses(&document, "could bind the internal listener's address");
        // Another socket file, or any TCP socket, is apart from it.
        for address in [
            json!({"pipe": {"path": "/run/registry/doors/other.sock"}}),
            json!({"socket_address": {"address": "0.0.0.0", "port_value": 8130}}),
        ] {
            let mut document = assembled_from(&functions_fixture_text());
            listeners(&mut document)[0]["additional_addresses"] = json!([{"address": address}]);
            verified_against(&functions_fixture_text(), &document)
                .unwrap_or_else(|error| panic!("{address}: {error:?}"));
        }
    }

    #[test]
    fn no_host_cluster_reaches_the_internal_doors_socket_file() {
        let mut document = assembled_from(&functions_fixture_text());
        document["static_resources"]["clusters"]
            .as_array_mut()
            .expect("clusters")
            .push(json!({
                "name": "side",
                "type": "STATIC",
                "load_assignment": {"cluster_name": "side", "endpoints": [{"lb_endpoints": [
                    {"endpoint": {"address": {"pipe": {"path": "/run/registry/doors/functions.sock"}}}}
                ]}]},
            }));
        function_refuses(&document, "reaches the internal listener's socket file");
    }

    #[test]
    fn only_the_internal_listener_names_the_pass_cluster() {
        // A host route to the pass cluster on the public manager.
        let mut document = assembled_from(&functions_fixture_text());
        host_routes(&mut document).push(json!({
            "name": "late",
            "match": {"prefix": "/door/"},
            "route": {"cluster": PASS_CLUSTER},
            "response_headers_to_remove": ["registry-session-answer"],
        }));
        assert!(!function_findings(&document).is_empty());
        // A copy of the internal listener under another name is held to the
        // public rules, which it fails.
        let mut document = assembled_from(&functions_fixture_text());
        let mut other = internal(&mut document).clone();
        other["name"] = json!("side");
        other["address"] = json!({"socket_address": {"address": "10.0.0.9", "port_value": 9000}});
        listeners(&mut document).push(other);
        assert!(function_findings(&document)
            .iter()
            .any(|finding| finding.starts_with("listener side:")));
        // A private manager that names it.
        let mut document = assembled_from(&functions_fixture_text());
        listeners(&mut document).push(json!({"name": "side", "filter_chains": [{"filters": [{
            "name": "envoy.filters.network.http_connection_manager",
            "typed_config": {
                "@type": MANAGER_TYPE,
                "http_filters": [router()],
                "route_config": {"name": "side", "virtual_hosts": [{
                    "name": "side", "domains": ["internal.example"], "routes": [
                        {"name": "x", "match": {"prefix": "/"}, "route": {"cluster": PASS_CLUSTER}}
                    ]
                }]},
            },
        }]}]}));
        function_refuses(&document, "names the cluster registry-session-pass");
        // A host cluster that could be the pass listener or the internal
        // listener.
        for (host, port) in [("localhost", 8124), ("127.0.0.1", 8130)] {
            let mut document = assembled_from(&socket_door());
            document["static_resources"]["clusters"]
                .as_array_mut()
                .expect("clusters")
                .push(json!({
                    "name": "side",
                    "type": "STATIC",
                    "load_assignment": {"cluster_name": "side", "endpoints": [{"lb_endpoints": [
                        {"endpoint": {"address": {"socket_address": {"address": host, "port_value": port}}}}
                    ]}]},
                }));
            socket_door_refuses(&document, "could be the check, sender or pass listener");
        }
    }

    #[test]
    fn nothing_but_the_service_handles_a_call_header() {
        // Facts set over the check's.
        let mut document = assembled_from(&functions_fixture_text());
        manager(&mut document)["route_config"]["request_headers_to_add"] = json!([{
            "header": {"key": "Registry-Call-Person", "value": "e30"},
            "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
        }]);
        function_refuses(&document, "registry-call-");
        // A pass copied to the browser under another name.
        let mut document = assembled_from(&functions_fixture_text());
        virtual_hosts_of(&mut document)[0]["response_headers_to_add"] = json!([{
            "header": {"key": "x-debug", "value": "%REQ(registry-call-pass)%"},
        }]);
        function_refuses(&document, "registry-call-");
        // A pass removed or a fact dropped above the routes.
        let mut document = assembled_from(&functions_fixture_text());
        manager(&mut document)["route_config"]["request_headers_to_remove"] =
            json!(["registry-call-deadline"]);
        function_refuses(&document, "registry-call-");
        // A pass written to a log.
        let mut document = assembled_from(&functions_fixture_text());
        manager(&mut document)["access_log"] =
            file_log(json!({"text_format": "%REQ(registry-call-pass)%"}));
        function_refuses(&document, "credential");
        // A pass in a local reply.
        let mut document = assembled_from(&functions_fixture_text());
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({
                "filter": {"status_code_filter": {"comparison": {"op": "EQ", "value": {"default_value": 500, "runtime_key": "x"}}}},
                "headers_to_add": [{"header": {"key": "x-pass", "value": "%REQ(Registry-Call-Pass)%"}}],
            }));
        function_refuses(&document, "copies a credential header");
        // A host filter, and a per-route configuration, that reads a fact.
        let mut document = assembled_from(&functions_fixture_text());
        let at = chain(&mut document).len() - 1;
        chain(&mut document).insert(
            at,
            json!({"name": "envoy.filters.http.rbac", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC",
                "rules": {"policies": {"p": {"permissions": [{"header": {"name": "registry-call-caller"}}]}}},
            }}),
        );
        function_refuses(&document, "registry-call-");
        let mut document = assembled_from(&functions_fixture_text());
        virtual_hosts_of(&mut document)[0]["typed_per_filter_config"] = json!({
            "envoy.filters.http.cors": {"@type": "type.googleapis.com/envoy.extensions.filters.http.cors.v3.CorsPolicy",
                "allow_headers": "registry-call-id"},
        });
        function_refuses(&document, "registry-call-");
    }

    #[test]
    fn with_a_function_no_extension_runs_code_anywhere_in_the_file() {
        let mut document = assembled_from(&functions_fixture_text());
        let mut side = listener(
            "side",
            json!(["internal.example"]),
            json!([
                {"name": "x", "match": {"prefix": "/"}, "direct_response": {"status": 204}}
            ]),
        );
        side["filter_chains"][0]["filters"][0]["typed_config"]["http_filters"] = json!([
            {"name": "envoy.filters.http.lua", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
                "default_source_code": {"inline_string": "function envoy_on_request(h) end"}}},
            router(),
        ]);
        side["address"] = json!({"socket_address": {"address": "10.0.0.9", "port_value": 9000}});
        listeners(&mut document).push(side);
        function_refuses(&document, "envoy.extensions.filters.http.lua.v3.Lua");
    }

    #[test]
    fn no_private_manager_reaches_a_function_host() {
        let mut document = assembled_from(&functions_fixture_text());
        let mut side = listener(
            "side",
            json!(["internal.example"]),
            json!([
                {"name": "x", "match": {"prefix": "/"}, "route": {"cluster": FUNCTIONS_CLUSTER}}
            ]),
        );
        side["address"] = json!({"socket_address": {"address": "10.0.0.9", "port_value": 9000}});
        listeners(&mut document).push(side);
        function_refuses(&document, "names the cluster registry-session-functions");
    }

    #[test]
    fn no_other_address_of_a_listener_binds_the_internal_listener() {
        for extra in [
            json!({"socket_address": {"address": "10.0.0.9", "port_value": 8130}}),
            json!({"socket_address": {"address": "0.0.0.0", "port_value": 8130}}),
        ] {
            let mut document = assembled_from(&socket_door());
            listeners(&mut document)[0]["additional_addresses"] = json!([{"address": extra}]);
            socket_door_refuses(&document, "could bind the internal listener's address");
        }
        let mut document = assembled_from(&socket_door());
        listeners(&mut document)[0]["additional_addresses"] = json!([{"address":
            {"socket_address": {"address": "127.0.0.1", "named_port": "internal"}}}]);
        socket_door_refuses(&document, "named_port");
    }

    #[test]
    fn no_host_local_reply_sets_a_cookie() {
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({
                "filter": {"status_code_filter": {"comparison": {"op": "EQ", "value": {"default_value": 403, "runtime_key": "x"}}}},
                "headers_to_add": [{"header": {"key": "Set-Cookie", "value": "__Host-registry-session=a; Path=/"}}],
            }));
        refuses(&document, "set-cookie");
    }

    #[test]
    fn with_a_function_nothing_above_the_routes_weakens_the_sealing_headers() {
        for header in ["x-content-type-options", "Cache-Control"] {
            let mut document = assembled_from(&functions_fixture_text());
            manager(&mut document)["route_config"]["response_headers_to_remove"] = json!([header]);
            function_refuses(&document, "removes the response header");
        }
        for (header, value, action) in [
            ("x-content-type-options", "sniff", "APPEND_IF_EXISTS_OR_ADD"),
            (
                "cache-control",
                "public, max-age=600",
                "OVERWRITE_IF_EXISTS_OR_ADD",
            ),
        ] {
            let mut document = assembled_from(&functions_fixture_text());
            virtual_hosts_of(&mut document)[0]["response_headers_to_add"] = json!([{
                "header": {"key": header, "value": value},
                "append_action": action,
            }]);
            function_refuses(&document, "replace or weaken");
        }
        // Appending a stricter value, or adding one where none is, stays allowed.
        let mut document = assembled_from(&functions_fixture_text());
        virtual_hosts_of(&mut document)[0]["response_headers_to_add"] = json!([
            {"header": {"key": "x-content-type-options", "value": "nosniff"},
             "append_action": "APPEND_IF_EXISTS_OR_ADD"},
            {"header": {"key": "cache-control", "value": "no-store"},
             "append_action": "ADD_IF_ABSENT"},
        ]);
        verified_against(&functions_fixture_text(), &document).expect("a stricter header passes");
    }

    #[test]
    fn a_function_route_is_held_as_generated() {
        let mut document = assembled_from(&functions_fixture_text());
        route(&mut document, "function-renew")["request_headers_to_remove"] =
            json!(["cookie", "registry-source-authorization"]);
        assert!(!function_findings(&document).is_empty());
        let mut document = assembled_from(&functions_fixture_text());
        host_routes(&mut document).retain(|route| text(route, "name") != Some("function-renew"));
        assert!(!function_findings(&document).is_empty());
        // A host route to the function's host cluster.
        let mut document = assembled_from(&functions_fixture_text());
        host_routes(&mut document).push(json!({
            "name": "late",
            "match": {"prefix": "/host/"},
            "route": {"cluster": FUNCTIONS_CLUSTER},
            "response_headers_to_remove": ["registry-session-answer"],
        }));
        function_refuses(&document, "reaches the cluster registry-session-functions");
    }

    /// The generated access logs pass the rule against credentials in a log,
    /// which still refuses one that names a credential header beside them.
    #[test]
    fn the_generated_access_logs_pass_and_a_credential_beside_them_does_not() {
        let document = assembled_from(&functions_fixture_text());
        assert!(manager(&mut document.clone())["access_log"]
            .as_array()
            .is_some_and(|logs| !logs.is_empty()));
        verified_against(&functions_fixture_text(), &document).expect("the assembly passes");
        for field in [
            "%REQ(registry-call-pass)%",
            "%REQ(Authorization)%",
            "%REQ(cookie)%",
            "%RESP(set-cookie)%",
        ] {
            let mut document = assembled_from(&functions_fixture_text());
            manager(&mut document)["access_log"][0]["typed_config"]["log_format"]["json_format"]
                ["leak"] = json!(field);
            function_refuses(&document, "access_log references a credential");
        }
    }

    /// The route that sends a path no function holds to the check is held
    /// as generated, and no host route below it may take a path under the
    /// functions' prefix.
    #[test]
    fn the_unknown_function_route_is_held_as_generated() {
        let mut document = assembled_from(&functions_fixture_text());
        host_routes(&mut document)
            .retain(|route| text(route, "name") != Some(UNKNOWN_FUNCTION_ROUTE));
        function_refuses(
            &document,
            "registry-session.unknown-function is missing from virtual host",
        );
        let mut document = assembled_from(&functions_fixture_text());
        route(&mut document, UNKNOWN_FUNCTION_ROUTE)["typed_per_filter_config"]
            .as_object_mut()
            .expect("per-filter configuration")
            .remove(CHECK_FILTER);
        assert!(!function_findings(&document).is_empty());
        for prefix in ["/api/functions/other/", "/API/functions/x"] {
            let mut document = assembled_from(&functions_fixture_text());
            host_routes(&mut document).push(json!({
                "name": "late",
                "match": {"prefix": prefix},
                "route": {"cluster": "api"},
                "response_headers_to_remove": ["registry-session-answer"],
            }));
            function_refuses(&document, "under the generated prefix \"/api/functions/\"");
        }
    }

    fn assembled() -> Value {
        assembled_from(FIXTURE)
    }

    #[test]
    fn page_header_shapes_are_checked_in_both_postures() {
        let mut document = assembled();
        for page in ["page-apply", "page-staff"] {
            assert_eq!(
                route(&mut document, page)["request_headers_to_remove"],
                json!(["cookie", "authorization", "registry-source-authorization"])
            );
            assert_eq!(
                route(&mut document, page)["response_headers_to_add"],
                json!([{"header": {"key": "cache-control", "value": "no-cache"},
                        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}])
            );
        }
        for posture in [TEST_PRODUCTION, DEVELOPMENT] {
            verify_with_posture(FIXTURE, &document, posture).expect("typed routes");
            for (place, field, malformed) in [
                (
                    "page-apply",
                    "response_headers_to_add",
                    json!(["x-fixture"]),
                ),
                ("host-api", "request_headers_to_remove", json!([7])),
                (
                    "host-api",
                    "request_headers_to_add",
                    json!([{"header": {"key": "x-fixture", "value": false}}]),
                ),
                ("host-api", "route", json!("api")),
                ("host-api", "route", json!({"cluster": false})),
            ] {
                let mut changed = document.clone();
                route(&mut changed, place)[field] = malformed;
                let Err(GatewayError::Assembled(findings)) =
                    verify_with_posture(FIXTURE, &changed, posture)
                else {
                    panic!("{place}/{field} passed");
                };
                assert!(
                    findings.iter().any(|finding| finding.contains(field)),
                    "{findings:?}"
                );
            }
        }
    }

    #[test]
    fn ordinary_casework_requires_the_selector_on_the_authorization_request() {
        let generic = FIXTURE.replace(
            "id: casework\n    product: casework\n",
            "id: review-compat\n",
        );
        for runtime in [FIXTURE, &generic] {
            let mut document = assembled_from(runtime);
            verified_against(runtime, &document).expect("selector-aware authorization filter");
            let patterns = manager(&mut document)
                .pointer_mut("/http_filters/2/typed_config/allowed_headers/patterns")
                .and_then(Value::as_array_mut)
                .expect("authorization request allow-list");
            patterns.retain(|pattern| pattern["exact"] != SOURCE_PROFILE_HEADER);
            let Err(GatewayError::Assembled(findings)) = verified_against(runtime, &document)
            else {
                panic!("the legacy selector-blind filter passed verification");
            };
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.contains("allowed headers")),
                "{findings:?}"
            );
        }
    }

    #[test]
    fn guarded_routes_protect_the_selector_at_both_outer_scopes() {
        for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
            for (field, mutation) in [
                (
                    "request_headers_to_add",
                    json!([{"header": {
                        "key": "Registry-Source-Profile", "value": "fixture"
                    }}]),
                ),
                (
                    "request_headers_to_remove",
                    json!(["Registry-Source-Profile"]),
                ),
            ] {
                let mut document = assembled();
                manager(&mut document).pointer_mut(pointer).unwrap()[field] = mutation;
                let Err(GatewayError::Assembled(findings)) = verified_against(FIXTURE, &document)
                else {
                    panic!("outer selector mutation passed verification");
                };
                assert!(
                    findings
                        .iter()
                        .any(|finding| finding.contains(SOURCE_PROFILE_HEADER)),
                    "{findings:?}"
                );
            }
        }
    }

    fn file_log(format: Value) -> Value {
        json!([{
            "name": "envoy.access_loggers.file",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog",
                "path": "/dev/stdout",
                "log_format": format,
            }
        }])
    }

    #[test]
    fn ordinary_access_log_formats_are_checked_for_credentials() {
        let mut document = assembled();
        let mut default = file_log(json!({"text_format": "%REQ(x-fixture)%"}));
        manager(&mut document)["access_log"] = default.clone();
        verified_against(FIXTURE, &document).expect("ordinary custom log format");
        default[0]["typed_config"]
            .as_object_mut()
            .unwrap()
            .remove("log_format");
        manager(&mut document)["access_log"] = default;
        verified_against(FIXTURE, &document).expect("ordinary default log format");
        manager(&mut document)["access_log"] = file_log(json!({"text_format": "%REQ(Cookie)%"}));
        assert!(matches!(
            verified_against(FIXTURE, &document),
            Err(GatewayError::Assembled(_))
        ));
        // In a JSON format a literal that names a header is only text, and a
        // command that reads one is refused.
        manager(&mut document)["access_log"] =
            file_log(json!({"json_format": {"door": "cookie", "kind": "Authorization"}}));
        verified_against(FIXTURE, &document).expect("a literal in a JSON format");
        manager(&mut document)["access_log"] =
            file_log(json!({"json_format": {"door": "cookie", "seen": "%REQ(cookie)%"}}));
        refuses(&document, "access_log references a credential");
    }

    #[test]
    fn isolation_validates_the_head_filter_and_native_log_scopes() {
        let mut document = assembled();
        let filters = chain(&mut document);
        assert_eq!(filters[0]["name"], SOURCE_STRIP_FILTER);
        filters.swap(0, 1);
        refuses(&document, SOURCE_STRIP_FILTER);
        for (at, log) in [
            (
                "manager",
                json!({"typed_config": {"log_format": {"json_format": {"sample": "%REQ(Cookie)%"}}}}),
            ),
            (
                "router",
                json!({"typed_config": {"additional_request_headers_to_log": ["Authorization"]}}),
            ),
            (
                "router",
                json!({"typed_config": {"log_format": {"text_format_source": {"filename": "/fixture/log-format"}}}}),
            ),
        ] {
            let mut document = assembled();
            if at == "manager" {
                manager(&mut document)["access_log"] = json!([log]);
            } else {
                chain(&mut document).last_mut().unwrap()["typed_config"]["upstream_log"] =
                    json!([log]);
            }
            refuses(&document, "credential");
        }
    }

    #[test]
    fn ordinary_routes_preserve_source_credential_stripping() {
        let fixture = FIXTURE;
        let source = "registry-source-authorization";
        let mut document = assembled_from(fixture);
        assert!(verified_against(fixture, &document).is_ok());
        let filters = manager(&mut document)["http_filters"].as_array().unwrap();
        let sanitizes = filters
            .iter()
            .position(|filter| {
                filter["typed_config"]["default_source_code"]["inline_string"]
                    .as_str()
                    .is_some_and(|script| script.contains(source))
            })
            .expect("the gateway sanitizes incoming source credentials");
        let checks = filters
            .iter()
            .position(|filter| filter["name"] == "registry-session.check")
            .unwrap();
        assert!(sanitizes < checks);

        let mut removed = document.clone();
        route(&mut removed, "module-casework")["request_headers_to_remove"] = json!(["cookie"]);
        assert!(verified_against(fixture, &removed).is_err());

        for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
            for (operation, value) in [
                (
                    "request_headers_to_add",
                    json!([{"header":{"key": source, "value":"synthetic"}}]),
                ),
                ("request_headers_to_remove", json!([source])),
            ] {
                let mut changed = document.clone();
                manager(&mut changed).pointer_mut(pointer).unwrap()[operation] = value;
                assert!(
                    verified_against(fixture, &changed).is_err(),
                    "{pointer}/{operation}"
                );
            }
        }
    }

    const MANAGER_TYPE: &str = "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";

    fn router() -> Value {
        json!({
            "name": "envoy.filters.http.router",
            "typed_config": {"@type": "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router"},
        })
    }

    /// A listener holding one connection manager with `domains` and `routes`
    /// and only a router in its chain.
    fn listener(name: &str, domains: Value, routes: Value) -> Value {
        json!({"name": name, "filter_chains": [{"filters": [{
            "name": "envoy.filters.network.http_connection_manager",
            "typed_config": {
                "@type": MANAGER_TYPE,
                "http_filters": [router()],
                "route_config": {"name": name, "virtual_hosts": [
                    {"name": name, "domains": domains, "routes": routes}
                ]},
            },
        }]}]})
    }

    fn listeners(document: &mut Value) -> &mut Vec<Value> {
        document["static_resources"]["listeners"]
            .as_array_mut()
            .expect("listeners")
    }

    fn virtual_hosts_of(document: &mut Value) -> &mut Vec<Value> {
        manager(document)["route_config"]["virtual_hosts"]
            .as_array_mut()
            .expect("virtual hosts")
    }

    /// Verify the assembled file `text`, written as given, against the fixture.
    fn verified_text(text: &str) -> Result<(), GatewayError> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(&runtime, FIXTURE).expect("runtime file");
        let path = root.join("envoy.yaml");
        fs::write(&path, text).expect("assembled file");
        verify_assembled(&runtime, &path, TEST_PRODUCTION).map(drop)
    }

    /// The passing assembled file as text, with `from` replaced by `to` once.
    fn assembled_text(from: &str, to: &str) -> String {
        let text = serde_json::to_string(&assembled_from(FIXTURE)).expect("json");
        assert_eq!(text.matches(from).count(), 1, "{from} occurs once");
        text.replacen(from, to, 1)
    }

    fn refuses_text(text: &str, needle: &str) {
        match verified_text(text) {
            Err(GatewayError::AssembledSyntax(report)) => {
                assert!(report.render_human().contains(needle), "{report:?}");
            }
            Err(GatewayError::Assembled(found)) => assert!(
                found.iter().any(|finding| finding.contains(needle)),
                "no finding mentions {needle:?}: {found:?}"
            ),
            other => panic!("expected findings mentioning {needle:?}, got {other:?}"),
        }
    }

    fn manager(document: &mut Value) -> &mut Value {
        document
            .pointer_mut(MANAGER)
            .expect("the connection manager")
    }

    fn chain(document: &mut Value) -> &mut Vec<Value> {
        manager(document)
            .get_mut("http_filters")
            .and_then(Value::as_array_mut)
            .expect("the filter chain")
    }

    fn host_routes(document: &mut Value) -> &mut Vec<Value> {
        manager(document)
            .pointer_mut("/route_config/virtual_hosts/0/routes")
            .and_then(Value::as_array_mut)
            .expect("the virtual host's routes")
    }

    fn route<'a>(document: &'a mut Value, name: &str) -> &'a mut Value {
        host_routes(document)
            .iter_mut()
            .find(|route| text(route, "name") == Some(name))
            .unwrap_or_else(|| panic!("route {name}"))
    }

    fn verified_against(runtime_text: &str, document: &Value) -> Result<(), GatewayError> {
        verify_with_posture(runtime_text, document, TEST_PRODUCTION)
    }

    const DEVELOPMENT: DeclaredPosture = DeclaredPosture {
        posture: registry_platform_posture::Posture::Development,
        ..TEST_PRODUCTION
    };

    fn verify_with_posture(
        runtime_text: &str,
        document: &Value,
        posture: DeclaredPosture,
    ) -> Result<(), GatewayError> {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(&runtime, runtime_text).expect("runtime file");
        let path = root.join("envoy.yaml");
        fs::write(&path, serde_json::to_string(document).expect("json")).expect("assembled file");
        verify_assembled(&runtime, &path, posture).map(drop)
    }

    fn findings(document: &Value) -> Vec<String> {
        match verified_against(FIXTURE, document) {
            Err(GatewayError::Assembled(findings)) => findings,
            other => panic!("expected findings, got {other:?}"),
        }
    }

    /// Assert that some finding contains `needle`.
    fn refuses(document: &Value, needle: &str) {
        let found = findings(document);
        assert!(
            found.iter().any(|finding| finding.contains(needle)),
            "no finding mentions {needle:?}: {found:?}"
        );
    }

    fn marker_removing_route(name: &str, matcher: Value) -> Value {
        json!({
            "name": name,
            "match": matcher,
            "route": { "cluster": "api" },
            "response_headers_to_remove": ["registry-session-answer"],
        })
    }

    #[test]
    fn a_complete_assembled_configuration_passes() {
        verified_against(FIXTURE, &assembled()).expect("passes");
    }

    // Test 17: what `--verify-assembled` refuses around the source pair.

    fn paired_text() -> String {
        crate::gateway::tests::paired_fixture_text()
    }

    fn paired_findings(document: &Value) -> Vec<String> {
        match verified_against(&paired_text(), document) {
            Err(GatewayError::Assembled(findings)) => findings,
            other => panic!("expected findings, got {other:?}"),
        }
    }

    fn paired_refuses(document: &Value, needle: &str) {
        let found = paired_findings(document);
        assert!(
            found.iter().any(|finding| finding.contains(needle)),
            "no finding mentions {needle:?}: {found:?}"
        );
    }

    fn clusters_of(document: &mut Value) -> &mut Vec<Value> {
        document["static_resources"]["clusters"]
            .as_array_mut()
            .expect("clusters")
    }

    fn endpoint_cluster(name: &str, address: &str, port: u64) -> Value {
        json!({"name": name, "type": "STRICT_DNS", "load_assignment": {
            "cluster_name": name,
            "endpoints": [{"lb_endpoints": [{"endpoint": {"address": {"socket_address": {
                "address": address, "port_value": port,
            }}}}]}],
        }})
    }

    const LIST: &str = "registry-session.sender.listReviewTasks";

    #[test]
    fn a_complete_assembly_with_a_source_pair_passes() {
        let document = assembled_from(&paired_text());
        verified_against(&paired_text(), &document).expect("passes");
        let clusters = document["static_resources"]["clusters"]
            .as_array()
            .expect("clusters");
        assert!(clusters
            .iter()
            .any(|cluster| cluster["name"] == "registry-session-sender"));
    }

    #[test]
    fn a_paired_assembly_needs_the_regex_program_size_of_its_runtime_layer() {
        let runtime = paired_text();
        let generated = json!({"name": "registry-session",
            "static_layer": {"re2.max_program_size.error_level": 1024}});
        let key = "re2.max_program_size.error_level";
        let document = assembled_from(&runtime);
        assert_eq!(document["layered_runtime"], json!({"layers": [generated]}));
        for layers in [
            json!([{"name": "host", "static_layer": {"re2": {"max_program_size": {"error_level": 4096}}}}]),
            json!([{"name": "host", "static_layer": {key: 100}}, generated]),
            json!([generated, {"name": "host", "static_layer": {key: 2048}}, {"name": "admin", "admin_layer": {}}]),
        ] {
            let mut document = assembled_from(&runtime);
            document["layered_runtime"] = json!({ "layers": layers });
            verified_against(&runtime, &document)
                .unwrap_or_else(|error| panic!("{layers}: {error}"));
        }
        let mut document = assembled_from(&runtime);
        document
            .as_object_mut()
            .expect("document")
            .remove("layered_runtime");
        paired_refuses(&document, key);
        for layers in [
            json!([]),
            json!([{"name": "host", "static_layer": {"overload.global_downstream_max_connections": 10}}]),
            json!([generated, {"name": "host", "static_layer": {key: 100}}]),
            json!([generated, {"name": "host", "static_layer": {"re2": {"max_program_size": {"error_level": 100}}}}]),
            json!([generated, {"name": "host", "static_layer": {key: "many"}}]),
            json!([{"name": "registry-session", "static_layer": {key: 1023}}]),
        ] {
            let mut document = assembled_from(&runtime);
            document["layered_runtime"] = json!({ "layers": layers });
            let found = paired_findings(&document);
            assert!(
                found.iter().any(|finding| finding.contains(key)),
                "{layers}: {found:?}"
            );
        }
        // Without a source pair no pattern needs the larger bound.
        verified_against(FIXTURE, &assembled()).expect("no runtime layer needed");
    }

    #[test]
    fn a_sender_route_changed_in_any_way_is_refused() {
        /// One change to a sender route.
        type Change = fn(&mut Value);
        let changes: [(&str, Change); 7] = [
            ("the check on", |route| {
                route["typed_per_filter_config"]["registry-session.check"] = json!({
                    "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
                    "check_settings": {},
                });
            }),
            ("CSRF off", |route| {
                route["typed_per_filter_config"]
                    .as_object_mut()
                    .expect("switches")
                    .remove("registry-session.csrf");
            }),
            ("the cookie strip on", |route| {
                route["typed_per_filter_config"]
                    .as_object_mut()
                    .expect("switches")
                    .remove("registry-session.strip-cookies");
            }),
            ("the cookie removed", |route| {
                route["request_headers_to_remove"] =
                    json!(["cookie", "registry-source-authorization"]);
            }),
            ("a host filter kept", |route| {
                route["typed_per_filter_config"]
                    .as_object_mut()
                    .expect("switches")
                    .remove("envoy.filters.http.rbac");
            }),
            ("retries on", |route| {
                route["route"]["retry_policy"]["num_retries"] = json!(2)
            }),
            ("the marker removed", |route| {
                route["response_headers_to_remove"] =
                    json!(["registry-session-answer", "registry-source-authorization"]);
            }),
        ];
        for (change, apply) in changes {
            let mut document = assembled_from(&paired_text());
            apply(route(&mut document, LIST));
            let found = paired_findings(&document);
            assert!(
                found.iter().any(|finding| finding.contains(LIST)
                    && finding.contains("differs from the generated one")),
                "{change}: {found:?}"
            );
        }
    }

    #[test]
    fn a_missing_or_reordered_sender_route_is_refused() {
        let mut document = assembled_from(&paired_text());
        host_routes(&mut document).retain(|route| route["name"] != LIST);
        paired_refuses(&document, LIST);

        let mut document = assembled_from(&paired_text());
        let routes = host_routes(&mut document);
        let first = routes
            .iter()
            .position(|route| route["name"] == LIST)
            .expect("the task list route");
        routes.swap(first, first + 1);
        paired_refuses(&document, "is not at position");
    }

    #[test]
    fn a_marker_removal_above_the_routes_strips_the_sender_routes_and_fails() {
        for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
            let mut document = assembled_from(&paired_text());
            manager(&mut document).pointer_mut(pointer).expect("level")
                ["response_headers_to_remove"] = json!(["registry-session-answer"]);
            let found = paired_findings(&document);
            // One finding per public and sender route, and one for the
            // member itself, which the closed check refuses around the sender
            // routes.
            assert_eq!(found.len(), 5 + 25 + 1, "{pointer}: {found:?}");
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains(LIST) && finding.contains("answer marker")),
                "{found:?}"
            );
        }
    }

    #[test]
    fn no_host_route_reaches_the_sender_cluster() {
        let mut document = assembled_from(&paired_text());
        route(&mut document, "host-api")["route"]["cluster"] = json!("registry-session-sender");
        paired_refuses(&document, "reaches the cluster registry-session-sender");
    }

    #[test]
    fn no_level_above_the_generated_routes_changes_a_header_the_sender_reads() {
        for runtime in [FIXTURE.to_owned(), paired_text()] {
            for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
                for header in ["Origin", "sec-fetch-site", "Registry-Client"] {
                    for (member, value) in [
                        (
                            "request_headers_to_add",
                            json!([{"header": {"key": header, "value": "same-origin"}}]),
                        ),
                        ("request_headers_to_remove", json!([header])),
                    ] {
                        let mut document = assembled_from(&runtime);
                        manager(&mut document).pointer_mut(pointer).expect("level")[member] = value;
                        let Err(GatewayError::Assembled(found)) =
                            verified_against(&runtime, &document)
                        else {
                            panic!("{pointer} {member} {header} passed");
                        };
                        let lower = header.to_ascii_lowercase();
                        assert!(
                            found.iter().any(|finding| finding.contains(&lower)),
                            "{pointer} {member} {header}: {found:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn a_host_cluster_whose_endpoint_is_a_session_listener_is_refused() {
        for (runtime, address, port) in [
            (FIXTURE.to_owned(), "registry-session", 8120),
            (FIXTURE.to_owned(), "Registry-Session.", 8121),
            (FIXTURE.to_owned(), "10.0.0.5", 8121),
            // The same IPv4 listener, written as an IPv4-mapped IPv6 address.
            (FIXTURE.to_owned(), "::ffff:10.0.0.5", 8120),
            (FIXTURE.to_owned(), "::FFFF:a00:5", 8120),
            (paired_text(), "registry-session", 8122),
            (paired_text(), "10.0.0.5", 8122),
        ] {
            let mut document = assembled_from(&runtime);
            clusters_of(&mut document).push(endpoint_cluster("side", address, port));
            let Err(GatewayError::Assembled(found)) = verified_against(&runtime, &document) else {
                panic!("{address}:{port} passed");
            };
            assert!(
                found.iter().any(|finding| finding.contains("cluster side")
                    && finding.contains("Session listener")),
                "{address}:{port}: {found:?}"
            );
        }
        let mut document = assembled_from(&paired_text());
        clusters_of(&mut document).push(endpoint_cluster("side", "registry-session", 9000));
        clusters_of(&mut document).push(endpoint_cluster("other", "10.0.0.6", 8122));
        verified_against(&paired_text(), &document).expect("other endpoints pass");
    }

    #[test]
    fn an_ipv4_mapped_unspecified_bind_is_a_wildcard_listener() {
        // The runtime file refuses this bind for the check listener, so it is
        // set on the loaded configuration directly.
        let mut config = crate::config::tests::load(&paired_text()).expect("paired fixture");
        config.check_listener = registry_platform_config::ListenerBind(
            "[::ffff:0.0.0.0]:8121".parse().expect("an address"),
        );
        let listeners = private_listeners(&config);
        assert!(listeners[0].wildcard);
        assert!(listeners[0].could_be("10.0.0.9", 8121));
    }

    #[test]
    fn a_deferred_listener_address_is_refused_rather_than_judged_by_its_stand_in() {
        let document = assembled_from(&paired_text());
        for (from, to, pointer) in [
            (
                "bind: 10.0.0.5:8120",
                "bind: ${SESSION_TEST_UNSET_BIND}",
                "/listener",
            ),
            (
                "checkListener: 10.0.0.5:8121",
                "checkListener: ${SESSION_TEST_UNSET_CHECK}",
                "/checkListener",
            ),
            (
                "senderListener: 10.0.0.5:8122",
                "senderListener: ${SESSION_TEST_UNSET_SENDER}",
                "/senderListener",
            ),
        ] {
            let runtime = paired_text();
            assert_eq!(runtime.matches(from).count(), 1, "{from}");
            let runtime = runtime.replacen(from, to, 1);
            match verify_with_posture(&runtime, &document, TEST_PRODUCTION) {
                Err(GatewayError::Deferred(found)) => assert!(
                    found
                        .iter()
                        .any(|finding| finding.path.starts_with(pointer)),
                    "{pointer}: {found:?}"
                ),
                other => panic!("{pointer}: expected a deferred refusal, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_host_cluster_that_could_be_the_check_or_sender_listener_is_refused() {
        let paired = paired_text();
        let wildcard = paired
            .replacen("bind: 10.0.0.5:8120", "bind: 0.0.0.0:8120", 1)
            .replacen(
                "  tlsTermination: operator-controlled-upstream\n",
                "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
                1,
            )
            .replacen(
                "checkListener: 10.0.0.5:8121\n",
                "checkListener: 0.0.0.0:8121\n",
                1,
            );
        for (runtime, address, port) in [
            // A name may resolve to the listener, loopback included.
            (&paired, "localhost", 8121),
            (&paired, "session.localtest.me", 8122),
            (&paired, "casework-relay.internal", 8121),
            // The listener's own host, by loopback or the unspecified address.
            (&paired, "127.0.0.1", 8121),
            (&paired, "127.0.0.53", 8122),
            (&paired, "::1", 8121),
            (&paired, "::ffff:127.0.0.1", 8122),
            (&paired, "0.0.0.0", 8121),
            // A wildcard-bound listener answers on every address of its host.
            (&wildcard, "10.0.0.9", 8121),
        ] {
            let mut document = assembled_from(runtime);
            clusters_of(&mut document).push(endpoint_cluster("side", address, port));
            let Err(GatewayError::Assembled(found)) = verified_against(runtime, &document) else {
                panic!("{address}:{port} passed");
            };
            assert!(
                found.iter().any(|finding| finding.contains("cluster side")
                    && finding.contains("could be the check, sender or pass listener")),
                "{address}:{port}: {found:?}"
            );
        }
        let mut document = assembled_from(&paired);
        let mut named = endpoint_cluster("side", "10.0.0.6", 0);
        named["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"] = json!({"address": "10.0.0.6", "named_port": "check"});
        clusters_of(&mut document).push(named);
        paired_refuses(&document, "cluster side");
        // Another address at a private port, and a name at another port, pass.
        let mut document = assembled_from(&paired);
        clusters_of(&mut document).push(endpoint_cluster("other", "10.0.0.6", 8121));
        clusters_of(&mut document).push(endpoint_cluster("named", "api.internal", 8120));
        verified_against(&paired, &document).expect("separate endpoints pass");
    }

    #[test]
    fn the_session_clusters_are_the_generated_ones() {
        let mut document = assembled_from(&paired_text());
        let sender = clusters_of(&mut document)
            .iter_mut()
            .find(|cluster| cluster["name"] == "registry-session-sender")
            .expect("the sender cluster");
        sender["circuit_breakers"]["thresholds"][0]["max_requests"] = json!(1024);
        paired_refuses(&document, "cluster registry-session-sender differs");

        let mut document = assembled_from(&paired_text());
        clusters_of(&mut document).retain(|cluster| cluster["name"] != "registry-session-sender");
        paired_refuses(&document, "cluster registry-session-sender is missing");

        let mut document = assembled();
        let check = clusters_of(&mut document)
            .iter_mut()
            .find(|cluster| cluster["name"] == "registry-session-check")
            .expect("the check cluster");
        check["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"]["address"] = json!("elsewhere");
        refuses(&document, "cluster registry-session-check differs");
    }

    #[test]
    fn clusters_whose_endpoints_this_check_cannot_see_are_refused() {
        let mut document = assembled();
        document["dynamic_resources"] = json!({"cds_config": {"ads": {}}});
        refuses(&document, "cds_config");
        for (member, value) in [
            ("type", json!("ORIGINAL_DST")),
            ("type", json!("original_dst")),
            ("type", json!(4)),
            ("type", json!("EDS")),
            ("type", json!(3)),
            (
                "cluster_type",
                json!({"name": "envoy.clusters.dynamic_forward_proxy"}),
            ),
        ] {
            let mut document = assembled();
            let mut cluster = endpoint_cluster("side", "192.0.2.1", 80);
            cluster[member] = value.clone();
            clusters_of(&mut document).push(cluster);
            refuses(&document, "cluster side");
        }
    }

    #[test]
    fn generated_routes_in_a_wildcard_virtual_host_fail() {
        for domains in [json!(["*"]), json!(["app.example*"]), json!(["*.example"])] {
            let mut document = assembled();
            virtual_hosts_of(&mut document)[0]["domains"] = domains;
            refuses(&document, "names the authority");
        }
    }

    #[test]
    fn generated_routes_must_have_their_virtual_host_to_themselves() {
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["domains"] = json!(["app.example", "*"]);
        refuses(&document, "of their own");
        let mut document = assembled();
        virtual_hosts_of(&mut document).push(json!({
            "name": "twin",
            "domains": ["APP.example"],
            "routes": [marker_removing_route("twin", json!({"prefix": "/"}))],
        }));
        refuses(&document, "more than one virtual host");
    }

    #[test]
    fn a_session_route_that_leaves_a_host_filter_on_fails() {
        for name in [
            "registry-session.sign-in",
            "registry-session.callback",
            "registry-session.sign-out",
            "registry-session.me",
            "registry-session.signed-out",
            "registry-session.reserved",
        ] {
            let mut document = assembled();
            route(&mut document, name)["typed_per_filter_config"]
                .as_object_mut()
                .expect("per-filter config")
                .remove("envoy.filters.http.rbac")
                .expect("the host filter is switched off in the generated route");
            refuses(&document, name);
        }
    }

    #[test]
    fn a_module_route_with_its_check_switched_off_fails() {
        let mut document = assembled();
        route(&mut document, "module-registry")["typed_per_filter_config"]
            ["registry-session.check"] = json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthzPerRoute",
            "disabled": true,
        });
        refuses(&document, "module-registry");
    }

    #[test]
    fn a_module_route_without_its_check_entry_fails() {
        let mut document = assembled();
        route(&mut document, "module-registry")["typed_per_filter_config"]
            .as_object_mut()
            .expect("per-filter config")
            .remove("registry-session.check");
        refuses(&document, "module-registry");
    }

    #[test]
    fn a_host_route_ahead_of_the_generated_routes_fails() {
        let mut document = assembled();
        host_routes(&mut document)
            .insert(0, marker_removing_route("early", json!({ "prefix": "/" })));
        refuses(&document, "comes before the generated routes");
    }

    #[test]
    fn a_host_route_for_another_authority_may_not_come_first_either() {
        let mut document = assembled();
        let mut early = marker_removing_route("early", json!({ "prefix": "/" }));
        early["match"]["headers"] = json!([{
            "name": ":authority",
            "string_match": { "exact": "internal.example" },
        }]);
        host_routes(&mut document).insert(0, early);
        refuses(&document, "comes before the generated routes");
    }

    #[test]
    fn generated_routes_in_a_wildcard_host_while_another_serves_the_authority_fail() {
        let mut document = assembled();
        let hosts = manager(&mut document)["route_config"]["virtual_hosts"]
            .as_array_mut()
            .expect("virtual hosts");
        hosts[0]["domains"] = json!(["*"]);
        hosts.push(json!({
            "name": "public",
            "domains": ["app.example"],
            "routes": [marker_removing_route("host-api", json!({ "prefix": "/" }))],
        }));
        refuses(
            &document,
            "the generated route registry-session.sign-in is missing from virtual host public",
        );
    }

    #[test]
    fn no_virtual_host_for_the_authority_fails() {
        let mut document = assembled();
        manager(&mut document)["route_config"]["virtual_hosts"][0]["domains"] =
            json!(["other.example"]);
        refuses(&document, "no HTTP connection manager serves the authority");
    }

    #[test]
    fn generated_routes_out_of_order_fail() {
        let mut document = assembled();
        host_routes(&mut document).swap(0, 1);
        refuses(&document, "in order");
    }

    #[test]
    fn the_check_filter_with_failure_mode_allow_fails() {
        let mut document = assembled();
        chain(&mut document)[2]["typed_config"]["failure_mode_allow"] = json!(true);
        refuses(&document, "registry-session.check filter differs");
    }

    #[test]
    fn a_changed_check_timeout_address_or_header_list_fails() {
        for (pointer, value) in [
            (
                "/typed_config/http_service/server_uri/timeout",
                json!("30s"),
            ),
            (
                "/typed_config/http_service/server_uri/cluster",
                json!("elsewhere"),
            ),
            (
                "/typed_config/allowed_headers/patterns",
                json!([{ "exact": "cookie" }]),
            ),
        ] {
            let mut document = assembled();
            *chain(&mut document)[2]
                .pointer_mut(pointer)
                .expect("the member") = value;
            refuses(&document, "registry-session.check filter differs");
        }
    }

    #[test]
    fn the_check_filter_after_the_router_or_the_host_filters_fails() {
        let mut document = assembled();
        let check = chain(&mut document).remove(2);
        chain(&mut document).push(check);
        refuses(&document, "registry-session.check filter is at position");
        let mut document = assembled();
        let strip = chain(&mut document).remove(3);
        chain(&mut document).insert(4, strip);
        refuses(
            &document,
            "registry-session.strip-cookies filter is at position",
        );
    }

    #[test]
    fn the_check_filter_in_another_connection_manager_fails() {
        let mut document = assembled();
        let check = chain(&mut document).remove(2);
        document["static_resources"]["listeners"]
            .as_array_mut()
            .expect("listeners")
            .push(json!({"name": "other", "filter_chains": [{"filters": [{
                "name": "envoy.filters.network.http_connection_manager",
                "typed_config": {"http_filters": [check]},
            }]}]}));
        refuses(&document, "registry-session.check filter is missing");
    }

    #[test]
    fn a_missing_csrf_or_cookie_strip_filter_fails() {
        let mut document = assembled();
        chain(&mut document).remove(3);
        refuses(
            &document,
            "registry-session.strip-cookies filter is missing",
        );
        let mut document = assembled();
        chain(&mut document).remove(1);
        refuses(&document, "registry-session.csrf filter");
    }

    #[test]
    fn a_host_route_that_switches_off_the_cookie_strip_fails() {
        let mut document = assembled();
        route(&mut document, "host-api")["typed_per_filter_config"] = json!({
            "registry-session.strip-cookies": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute",
                "disabled": true,
            },
        });
        refuses(&document, "configures one of the service's filters");
    }

    #[test]
    fn a_host_mapper_ahead_of_the_generated_one_fails() {
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .insert(
                0,
                json!({
                    "filter": {"status_code_filter": {"comparison": {
                        "op": "EQ", "value": {"default_value": 503},
                    }}},
                    "body_format_override": {"text_format": "unavailable"},
                }),
            );
        refuses(&document, "first local reply mapper");
    }

    #[test]
    fn a_session_mapper_without_its_path_condition_fails() {
        let mut document = assembled();
        let mappers = manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers");
        let filters = mappers[2]["filter"]["and_filter"]["filters"]
            .as_array_mut()
            .expect("the session mapper's filters");
        let before = filters.len();
        filters.retain(|filter| filter.get("header_filter").is_none());
        assert_eq!(filters.len(), before - 1, "the path condition was there");
        refuses(&document, "local reply mapper 2");
    }

    #[test]
    fn a_missing_session_mapper_fails() {
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .truncate(2);
        refuses(&document, "local reply mapper 2");
    }

    /// Without the mapper that gives the check's own 503 back, a carried
    /// answer would reach the browser as 424.
    #[test]
    fn a_missing_restoring_mapper_fails() {
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .remove(0);
        refuses(&document, "first local reply mapper");
    }

    /// The mapper for a failed check must not lose its condition, or it
    /// would rewrite the check's own marked answers.
    #[test]
    fn a_failed_check_mapper_without_its_marker_condition_fails() {
        let mut document = assembled();
        let mappers = manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers");
        let filters = mappers[1]["filter"]["and_filter"]["filters"]
            .as_array_mut()
            .expect("the failed check mapper's filters");
        let before = filters.len();
        filters.retain(|filter| filter.get("extension_filter").is_none());
        assert_eq!(filters.len(), before - 1, "the marker condition was there");
        refuses(&document, "local reply mapper 1");
    }

    #[test]
    fn an_exact_path_module_passes_and_host_routes_beside_it_are_judged_by_segment() {
        assert!(serde_json::to_string(&assembled())
            .expect("json")
            .contains("\"path_separated_prefix\":\"/api/extension/renew\""));
        assert!(lies_under("/api/extension/renew", "/api/extension/renew"));
        assert!(lies_under("/API/extension/renew/x", "/api/extension/renew"));
        assert!(!lies_under(
            "/api/extension/renewal",
            "/api/extension/renew"
        ));
        assert!(lies_under("/api/extension/renewal", "/api/extension/"));
        assert!(!lies_under("/api/extension", "/api/extension/"));
        for matcher in [
            json!({ "path": "/api/extension/renew" }),
            json!({ "path": "/API/extension/renew" }),
            json!({ "prefix": "/api/extension/renew/x" }),
            json!({ "path_separated_prefix": "/api/extension/renew" }),
        ] {
            let mut document = assembled();
            host_routes(&mut document).push(marker_removing_route("late", matcher.clone()));
            refuses(&document, "matches a path under the generated prefix");
        }
    }

    #[test]
    fn a_host_prefix_that_reaches_an_exact_path_module_through_its_query_fails() {
        // Envoy's `prefix` match reads the query too, so `/API/extension/renew?`
        // matches `/API/extension/renew?x`, the exact path in another case.
        let mut document = assembled();
        host_routes(&mut document).push(marker_removing_route(
            "late",
            json!({ "prefix": "/API/extension/renew?" }),
        ));
        refuses(&document, "matches a path under the generated prefix");
        assert!(lies_under("/API/extension/renew?", "/api/extension/renew"));
        assert!(!lies_under("/api/documents?", "/api/documents/"));
    }

    #[test]
    fn a_missing_local_reply_mapper_fails() {
        let mut document = assembled();
        manager(&mut document)
            .as_object_mut()
            .expect("manager")
            .remove("local_reply_config");
        refuses(&document, "first local reply mapper");
    }

    #[test]
    fn a_host_route_on_a_session_path_without_the_removal_fails_and_so_does_one_with_it() {
        let mut document = assembled();
        let hosts = manager(&mut document)["route_config"]["virtual_hosts"]
            .as_array_mut()
            .expect("virtual hosts");
        hosts.push(
            json!({"name": "internal", "domains": ["internal.example"], "routes": [
                {"name": "x", "match": {"path": "/session/me"}, "route": {"cluster": "api"}},
            ]}),
        );
        refuses(&document, "does not remove the answer marker");
        let mut document = assembled();
        host_routes(&mut document).push(marker_removing_route(
            "late",
            json!({ "path": "/session/me" }),
        ));
        refuses(&document, "matches a path under /session/");
    }

    #[test]
    fn a_marker_added_by_a_virtual_host_or_the_route_configuration_fails() {
        let add = json!([{"header": {"key": "registry-session-answer", "value": "1"}}]);
        let mut document = assembled();
        manager(&mut document)["route_config"]["virtual_hosts"][0]["response_headers_to_add"] =
            add.clone();
        refuses(&document, "virtual host app adds the answer marker");
        let mut document = assembled();
        manager(&mut document)["route_config"]["response_headers_to_add"] = add;
        refuses(
            &document,
            "route configuration local adds the answer marker",
        );
    }

    #[test]
    fn routes_delivered_by_rds_are_refused_because_they_cannot_be_seen() {
        let mut document = assembled();
        let manager = manager(&mut document);
        manager
            .as_object_mut()
            .expect("manager")
            .remove("route_config");
        manager["rds"] = json!({"route_config_name": "local", "config_source": {"ads": {}}});
        refuses(&document, "RDS");
    }

    #[test]
    fn a_redirect_in_any_form_fails() {
        let redirecting = [
            json!({"redirect": {"path_redirect": "/elsewhere"}}),
            json!({"route": {"cluster": "api", "internal_redirect_policy": {"max_internal_redirects": 1}}}),
            json!({"direct_response": {"status": 302}}),
            json!({"direct_response": {"status": "302"}}),
        ];
        for action in redirecting {
            let mut document = assembled();
            let host = route(&mut document, "host-api");
            host.as_object_mut().expect("route").remove("route");
            for (key, value) in action.as_object().expect("action") {
                host[key.as_str()] = value.clone();
            }
            refuses(&document, "host-api");
            assert!(
                findings(&document)
                    .iter()
                    .any(|finding| finding.contains("redirects")),
                "{action}"
            );
        }
        let mut document = assembled();
        manager(&mut document)["route_config"]["virtual_hosts"][0]["require_tls"] = json!("ALL");
        refuses(&document, "require_tls");
    }

    #[test]
    fn a_host_route_without_the_removal_fails_naming_it() {
        let mut document = assembled();
        route(&mut document, "host-api")
            .as_object_mut()
            .expect("route")
            .remove("response_headers_to_remove");
        let found = findings(&document);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].contains("host-api"), "{found:?}");
    }

    #[test]
    fn a_removal_above_the_routes_strips_the_public_routes_and_fails() {
        let mut document = assembled();
        manager(&mut document)["route_config"]["response_headers_to_remove"] =
            json!(["registry-session-answer"]);
        let found = findings(&document);
        assert_eq!(found.len(), 5, "{found:?}");
        assert!(found
            .iter()
            .all(|finding| finding.contains("public session route")));
    }

    #[test]
    fn a_host_filter_the_routes_switch_off_must_be_in_the_chain() {
        let mut document = assembled();
        let rbac = chain(&mut document)
            .iter_mut()
            .find(|filter| text(filter, "name") == Some("envoy.filters.http.rbac"))
            .expect("the rbac filter");
        rbac["name"] = json!("envoy.filters.http.rbak");
        refuses(&document, "host filter envoy.filters.http.rbac");
    }

    #[test]
    fn an_authority_with_a_port_is_refused_when_the_host_strips_ports() {
        let ported = FIXTURE.replacen(
            "publicOrigin: https://app.example",
            "publicOrigin: https://app.example:8443",
            1,
        );
        let mut document = assembled_from(&ported);
        verified_against(&ported, &document).expect("passes without port stripping");
        for member in ["strip_any_host_port", "strip_matching_host_port"] {
            manager(&mut document)[member] = json!(true);
            let Err(GatewayError::Assembled(found)) = verified_against(&ported, &document) else {
                panic!("expected findings for {member}");
            };
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("strips the port")),
                "{found:?}"
            );
            manager(&mut document)
                .as_object_mut()
                .expect("manager")
                .remove(member);
        }
        // Without a port in the authority, stripping is harmless.
        let mut plain = assembled();
        manager(&mut plain)["strip_any_host_port"] = json!(true);
        verified_against(FIXTURE, &plain).expect("passes");
    }

    #[test]
    fn a_file_with_no_session_connection_manager_fails() {
        let mut document = assembled();
        listeners(&mut document).clear();
        let found = findings(&document);
        assert!(
            found[0].contains("no HTTP connection manager serves the authority"),
            "{found:?}"
        );
    }

    #[test]
    fn verifying_reads_the_runtime_file_without_the_environment() {
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime = root.join("runtime.yaml");
        fs::write(
            &runtime,
            FIXTURE.replacen(
                "prefix: /api/registry/",
                "prefix: ${SESSION_TEST_PREFIX}",
                1,
            ),
        )
        .expect("runtime file");
        let path = root.join("envoy.yaml");
        fs::write(
            &path,
            serde_json::to_string(&assembled_from(FIXTURE)).expect("json"),
        )
        .expect("file");
        assert!(matches!(
            verify_assembled(&runtime, &path, TEST_PRODUCTION),
            Err(GatewayError::Deferred(_))
        ));
    }

    // Reading the file as Envoy reads it.

    #[test]
    fn anchors_aliases_merge_keys_and_tags_are_refused() {
        for (from, to) in [
            ("\"name\":\"main\"", "\"name\": &listener \"main\""),
            (
                "\"name\":\"main\"",
                "\"name\": &listener \"main\", \"stat_prefix\": *listener",
            ),
            (
                "\"name\":\"main\"",
                "\"name\":\"main\", <<: {\"per_connection_buffer_limit_bytes\": 1}",
            ),
            ("\"name\":\"main\"", "\"name\": !ignore \"main\""),
        ] {
            let text = assembled_text(from, to);
            assert!(
                matches!(verified_text(&text), Err(GatewayError::AssembledSyntax(report)) if !report.diagnostics().is_empty()),
                "{to}"
            );
        }
    }

    #[test]
    fn a_camel_case_key_is_refused() {
        let text = assembled_text(
            "\"domains\":[\"app.example\"]",
            "\"domains\":[\"app.example\"],\"responseHeadersToAdd\":[{\"header\":{\"key\":\"registry-session-answer\",\"value\":\"1\"}}]",
        );
        refuses_text(&text, "snake_case");
        let text = assembled_text(
            "\"route\":{\"cluster\":\"api\"}",
            "\"route\":{\"cluster\":\"api\"},\"typedPerFilterConfig\":{\"registry-session.strip-cookies\":{\"@type\":\"type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute\",\"disabled\":true}}",
        );
        refuses_text(&text, "snake_case");
    }

    #[test]
    fn upper_case_keys_inside_metadata_pass() {
        let mut document = assembled();
        route(&mut document, "host-api")["metadata"] =
            json!({"filter_metadata": {"Example.Filter": {"SomeKey": "Value"}}});
        verified_against(FIXTURE, &document).expect("passes");
    }

    #[test]
    fn a_yaml_1_1_boolean_is_refused() {
        for word in ["on", "Yes", "OFF", "n", "y"] {
            let text = assembled_text(
                "\"@type\":\"type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\"",
                &format!(
                    "\"@type\":\"type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\",\"strip_any_host_port\": {word}"
                ),
            );
            refuses_text(&text, "true or false");
        }
    }

    #[test]
    fn a_quoted_yaml_1_1_word_is_a_string_and_passes() {
        let mut document = assembled();
        route(&mut document, "host-api")["response_headers_to_add"] =
            json!([{"header": {"key": "x-example", "value": "on"}}]);
        verified_against(FIXTURE, &document).expect("passes");
    }

    #[test]
    fn require_tls_none_passes_in_any_case() {
        for level in ["NONE", "none", "None"] {
            let mut document = assembled();
            virtual_hosts_of(&mut document)[0]["require_tls"] = json!(level);
            verified_against(FIXTURE, &document).expect(level);
        }
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["require_tls"] = json!("external_only");
        refuses(&document, "require_tls");
    }

    // Static resources only.

    #[test]
    fn listeners_or_routes_by_discovery_are_refused() {
        for (member, value) in [
            ("lds_config", json!({"ads": {}})),
            ("ads_config", json!({"api_type": "GRPC"})),
        ] {
            let mut document = assembled();
            document["dynamic_resources"] = json!({ member: value });
            refuses(&document, member);
        }
        let mut document = assembled();
        manager(&mut document)["route_config"]["vhds"] = json!({"config_source": {"ads": {}}});
        refuses(&document, "VHDS");
        let mut document = assembled();
        chain(&mut document).insert(
            4,
            json!({"name": "host-ecds", "config_discovery": {"config_source": {"ads": {}}}}),
        );
        refuses(&document, "config_discovery");
    }

    #[test]
    fn rds_in_a_second_connection_manager_is_refused() {
        let mut document = assembled();
        let mut second = listener("second", json!(["internal.example"]), json!([]));
        let typed = &mut second["filter_chains"][0]["filters"][0]["typed_config"];
        typed
            .as_object_mut()
            .expect("manager")
            .remove("route_config");
        typed["rds"] = json!({"route_config_name": "x", "config_source": {"ads": {}}});
        listeners(&mut document).push(second);
        refuses(&document, "RDS");
    }

    // Every connection manager.

    #[test]
    fn an_http3_listener_without_the_filters_is_refused() {
        let mut document = assembled();
        let mut h3 = listener(
            "h3",
            json!(["app.example"]),
            json!([marker_removing_route(
                "documents",
                json!({"prefix": "/api/documents/"})
            ),]),
        );
        h3["udp_listener_config"] = json!({"quic_options": {}});
        h3["filter_chains"][0]["filters"][0]["typed_config"]["codec_type"] = json!("HTTP3");
        listeners(&mut document).push(h3);
        refuses(&document, "listener h3");
    }

    #[test]
    fn an_internal_manager_with_exact_internal_domains_passes() {
        let mut document = assembled();
        listeners(&mut document).push(listener(
            "internal",
            json!(["documents.internal", "documents.internal:8080"]),
            json!([{"name": "direct", "match": {"prefix": "/"}, "route": {"cluster": "documents"}}]),
        ));
        verified_against(FIXTURE, &document).expect("passes");
    }

    #[test]
    fn an_internal_manager_may_not_reach_the_check_or_sender_listener() {
        let runtime = paired_text();
        for (cluster, action) in [
            (
                "registry-session-check",
                json!({"cluster": "registry-session-check"}),
            ),
            (
                "registry-session-sender",
                json!({"cluster": "registry-session-sender"}),
            ),
            (
                "registry-session-sender",
                json!({"weighted_clusters": {"clusters": [
                    {"name": "documents", "weight": 1},
                    {"name": "registry-session-sender", "weight": 1},
                ]}}),
            ),
        ] {
            let mut document = assembled_from(&runtime);
            listeners(&mut document).push(listener(
                "internal",
                json!(["documents.internal"]),
                json!([{"name": "direct", "match": {"prefix": "/"}, "route": action}]),
            ));
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.starts_with("listener internal")
                        && finding.contains(cluster)),
                "{cluster}: {found:?}"
            );
        }
        for action in [
            json!({"cluster_header": "x-cluster"}),
            json!({"weighted_clusters": {"clusters": [{"cluster_header": "x-cluster", "weight": 1}]}}),
        ] {
            let mut document = assembled_from(&runtime);
            listeners(&mut document).push(listener(
                "internal",
                json!(["documents.internal"]),
                json!([{"name": "direct", "match": {"prefix": "/"}, "route": action}]),
            ));
            paired_refuses(&document, "cluster_header");
        }
        // A host filter of its own that calls the check listener.
        let mut document = assembled_from(&runtime);
        let mut internal = listener("internal", json!(["documents.internal"]), json!([]));
        let check = chain(&mut document)[2].clone();
        internal["filter_chains"][0]["filters"][0]["typed_config"]["http_filters"]
            .as_array_mut()
            .expect("chain")
            .insert(
                0,
                json!({"name": "internal.check", "typed_config": check["typed_config"]}),
            );
        listeners(&mut document).push(internal);
        paired_refuses(&document, "registry-session-check");
        // Internal routes to product clusters stay the host's.
        let mut document = assembled_from(&runtime);
        listeners(&mut document).push(listener(
            "internal",
            json!(["documents.internal"]),
            json!([{"name": "direct", "match": {"prefix": "/"}, "route": {"cluster": "casework"}}]),
        ));
        verified_against(&runtime, &document).expect("an internal route to a product passes");
    }

    #[test]
    fn a_host_filter_in_the_public_manager_may_not_reach_the_check_or_sender_listener() {
        let runtime = paired_text();
        let calls = |cluster: &str| {
            json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                   "http_service": {"server_uri": {"uri": "http://side", "cluster": cluster,
                                                   "timeout": "1s"}}})
        };
        for cluster in ["registry-session-check", "registry-session-sender"] {
            // A listed host filter whose own configuration calls the listener.
            let mut document = assembled_from(&runtime);
            let at = chain(&mut document)
                .iter()
                .position(|filter| filter["name"] == "envoy.filters.http.cors")
                .expect("a host filter");
            chain(&mut document)[at]["typed_config"] = calls(cluster);
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("envoy.filters.http.cors")
                        && finding.contains(cluster)),
                "chain {cluster}: {found:?}"
            );
            // The same call as a per-route override of a listed host filter.
            let per_route = || {
                json!({"envoy.filters.http.cors": {
                    "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                    "config": calls(cluster)}})
            };
            for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")
                    ["typed_per_filter_config"] = per_route();
                let found = paired_findings(&document);
                assert!(
                    found
                        .iter()
                        .any(|finding| finding.contains("envoy.filters.http.cors")
                            && finding.contains(cluster)),
                    "{pointer} {cluster}: {found:?}"
                );
            }
            let mut document = assembled_from(&runtime);
            route(&mut document, "host-api")["typed_per_filter_config"] = per_route();
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("envoy.filters.http.cors")
                        && finding.contains(cluster)),
                "route {cluster}: {found:?}"
            );
            let mut document = assembled_from(&runtime);
            route(&mut document, "host-api")["route"] = json!({"weighted_clusters": {"clusters": [
                {"name": "api", "weight": 1, "typed_per_filter_config": per_route()},
            ]}});
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("envoy.filters.http.cors")
                        && finding.contains(cluster)),
                "weighted {cluster}: {found:?}"
            );
        }
        // A listed host filter that calls another service passes.
        let mut document = assembled_from(&runtime);
        let at = chain(&mut document)
            .iter()
            .position(|filter| filter["name"] == "envoy.filters.http.cors")
            .expect("a host filter");
        chain(&mut document)[at]["typed_config"] = calls("auth-side");
        route(&mut document, "host-api")["typed_per_filter_config"] = json!({"envoy.filters.http.cors": {
                "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                "config": calls("auth-side")}});
        verified_against(&runtime, &document).expect("another service passes");
    }

    #[test]
    fn a_manager_timeout_that_could_end_a_sender_call_first_is_refused() {
        // The paired fixture's sender deadline is 14 seconds, so its routes
        // time out at 15.
        let runtime = paired_text();
        let set = |document: &mut Value, member: &str, value: Value| {
            let manager = manager(document);
            if member == "max_stream_duration" {
                manager["common_http_protocol_options"] = json!({member: value});
            } else {
                manager[member] = value;
            }
        };
        for (member, value) in [
            ("stream_idle_timeout", json!("5s")),
            (
                "stream_idle_timeout",
                json!({"seconds": 14, "nanos": 999_000_000}),
            ),
            ("request_timeout", json!("14.5s")),
            ("max_stream_duration", json!("3s")),
            ("request_timeout", json!("soon")),
        ] {
            let mut document = assembled_from(&runtime);
            set(&mut document, member, value.clone());
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains(member) && finding.contains("sender")),
                "{member} {value}: {found:?}"
            );
        }
        for (member, value) in [
            ("stream_idle_timeout", json!("300s")),
            ("stream_idle_timeout", json!("0s")),
            ("request_timeout", json!("15s")),
            ("request_timeout", json!({"seconds": 0})),
            ("max_stream_duration", json!("60s")),
        ] {
            let mut document = assembled_from(&runtime);
            set(&mut document, member, value.clone());
            verified_against(&runtime, &document)
                .unwrap_or_else(|error| panic!("{member} {value}: {error:?}"));
        }
        // A sender route's own timeout is the generated one.
        let mut document = assembled_from(&runtime);
        route(
            &mut document,
            &format!("registry-session.sender.{}", "listReviewTasks"),
        )["route"]["timeout"] = json!("1s");
        paired_refuses(&document, "registry-session.sender.listReviewTasks");
        // Without a source pair the manager's timeouts are the host's.
        let mut document = assembled();
        manager(&mut document)["stream_idle_timeout"] = json!("1s");
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn a_host_filters_per_route_configuration_is_held_to_the_filters_own_rules() {
        let per_route = |name: &str, config: Value| {
            json!({name: {
                "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                "config": config}})
        };
        // The levels a per-route configuration can sit at, and whether each
        // lies above the generated routes.
        let place = |document: &mut Value, level: &str, value: Value| match level {
            "route configuration" => {
                manager(document)["route_config"]["typed_per_filter_config"] = value;
            }
            "virtual host" => virtual_hosts_of(document)[0]["typed_per_filter_config"] = value,
            "route" => route(document, "host-api")["typed_per_filter_config"] = value,
            _ => {
                route(document, "host-api")["route"] = json!({"weighted_clusters": {"clusters": [
                    {"name": "api", "weight": 1, "typed_per_filter_config": value},
                ]}});
            }
        };
        let cors = "envoy.filters.http.cors";
        for level in [
            "route configuration",
            "virtual host",
            "route",
            "weighted cluster",
        ] {
            let above = matches!(level, "route configuration" | "virtual host");
            for (config, refused) in [
                (
                    json!({"set": {"key": "registry-session-answer", "value": "1"}}),
                    true,
                ),
                (json!({"remove": "registry-source-authorization"}), true),
                (
                    json!({"set": {"key": "x-copy", "value": "%REQ(cookie)%"}}),
                    true,
                ),
                (json!({"set": {"key": "x-copy", "raw_value": "eA=="}}), true),
                (json!({"allow": "authorization"}), above),
                (json!({"allow": "registry-source-profile"}), above),
                (json!({"allow": "x-request-id"}), false),
            ] {
                let mut document = assembled();
                place(&mut document, level, per_route(cors, config.clone()));
                let result = verified_against(FIXTURE, &document);
                if refused {
                    let Err(GatewayError::Assembled(found)) = result else {
                        panic!("{level} {config} passed");
                    };
                    assert!(
                        found.iter().any(|finding| finding.contains(cors)
                            && finding.contains("per-route configuration")),
                        "{level} {config}: {found:?}"
                    );
                } else {
                    result.unwrap_or_else(|error| panic!("{level} {config}: {error:?}"));
                }
            }
        }
        // A filter a generated route keeps may not name authorization at any
        // level.
        let mut document = assembled();
        place(
            &mut document,
            "route",
            per_route("envoy.filters.http.rbac", json!({"allow": "authorization"})),
        );
        refuses(&document, "envoy.filters.http.rbac");
        // A host filter's own configuration may not copy a credential either.
        let mut document = assembled();
        chain(&mut document)[4]["typed_config"] = json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
            "mutations": {"request_mutations": [{"append": {"header": {
                "key": "x-copy", "value": "%REQ(authorization)%"}}}]},
        });
        refuses(&document, "copies a credential");
    }

    /// Whether the paired assembly with `edit` applied is refused for setting
    /// `key` around the sender routes.
    fn closed_world_refuses(edit: impl FnOnce(&mut Value), key: &str) {
        let mut document = assembled_from(&paired_text());
        edit(&mut document);
        let found = paired_findings(&document);
        assert!(
            found
                .iter()
                .any(|finding| finding.contains(&format!("sets {key},"))
                    && finding.contains("sender routes")),
            "{key}: {found:?}"
        );
    }

    #[test]
    fn around_the_sender_routes_the_route_configuration_takes_only_listed_keys() {
        for (key, value) in [
            ("internal_only_headers", json!(["if-match"])),
            ("most_specific_header_mutations_wins", json!(true)),
            ("ignore_path_parameters_in_path_matching", json!(true)),
            (
                "request_headers_to_add",
                json!([{"header": {"key": "x-site", "value": "a"}}]),
            ),
            ("request_headers_to_remove", json!(["x-debug"])),
            ("typed_per_filter_config", json!({})),
            ("cluster_specifier_plugins", json!([])),
            ("validate_clusters", json!(false)),
        ] {
            closed_world_refuses(
                |document| manager(document)["route_config"][key] = value,
                key,
            );
        }
    }

    #[test]
    fn the_virtual_host_of_the_sender_routes_takes_only_listed_keys() {
        // A retry policy here would not replay a sender call today, as each
        // sender route sets its own policy with no retry, and Envoy does not
        // merge the two; it is refused all the same.
        for (key, value) in [
            ("retry_policy", json!({"retry_on": "5xx", "num_retries": 2})),
            ("hedge_policy", json!({"initial_requests": 2})),
            ("request_mirror_policies", json!([{"cluster": "api"}])),
            ("rate_limits", json!([])),
            ("cors", json!({})),
            ("virtual_clusters", json!([])),
            ("matcher", json!({})),
            ("typed_per_filter_config", json!({})),
            (
                "request_headers_to_add",
                json!([{"header": {"key": "x-site", "value": "a"}}]),
            ),
            ("request_headers_to_remove", json!(["x-debug"])),
            ("response_headers_to_remove", json!(["x-debug"])),
            ("include_request_attempt_count", json!(true)),
            ("include_attempt_count_in_response", json!(true)),
            ("per_request_buffer_limit_bytes", json!(1024)),
            ("require_tls", json!("NONE")),
        ] {
            closed_world_refuses(|document| virtual_hosts_of(document)[0][key] = value, key);
        }
        // The generated sender routes keep their own policy, with no retry.
        let mut document = assembled_from(&paired_text());
        let senders: Vec<&Value> = host_routes(&mut document)
            .iter()
            .filter(|route| route["route"]["cluster"] == "registry-session-sender")
            .collect();
        assert_eq!(senders.len(), 25);
        for route in senders {
            assert_eq!(route["route"]["retry_policy"], json!({"num_retries": 0}));
        }
        // Another virtual host, and a file without a source pair, stay open.
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["retry_policy"] = json!({"num_retries": 2});
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn a_manager_that_holds_the_sender_routes_takes_only_listed_keys() {
        for (key, value) in [
            ("early_header_mutation_extensions", json!([])),
            ("tracing", json!({})),
            ("internal_address_config", json!({})),
            ("scheme_header_transformation", json!({})),
            ("request_id_extension", json!({})),
            ("add_user_agent", json!(true)),
        ] {
            closed_world_refuses(|document| manager(document)[key] = value, key);
        }
        let runtime = paired_text();
        let mut document = assembled_from(&runtime);
        let hcm = manager(&mut document);
        for (key, value) in [
            ("stat_prefix", json!("ingress")),
            ("codec_type", json!("AUTO")),
            ("use_remote_address", json!(true)),
            ("xff_num_trusted_hops", json!(1)),
            ("stream_idle_timeout", json!("300s")),
            ("request_headers_timeout", json!("10s")),
            ("drain_timeout", json!("5s")),
            ("delayed_close_timeout", json!("1s")),
            ("max_request_headers_kb", json!(60)),
            (
                "common_http_protocol_options",
                json!({"idle_timeout": "3600s"}),
            ),
            ("strip_trailing_host_dot", json!(true)),
            ("access_log", json!([])),
        ] {
            hcm[key] = value;
        }
        verified_against(&runtime, &document).expect("listed keys pass");
    }

    #[test]
    fn the_router_of_the_sender_routes_takes_only_listed_keys() {
        for (key, value) in [
            ("respect_expected_rq_timeout", json!(true)),
            (
                "strict_check_headers",
                json!(["x-envoy-upstream-rq-timeout-ms"]),
            ),
        ] {
            closed_world_refuses(
                |document| {
                    chain(document).last_mut().expect("router")["typed_config"][key] = value;
                },
                key,
            );
        }
        let runtime = paired_text();
        let mut document = assembled_from(&runtime);
        let router = &mut chain(&mut document).last_mut().expect("router")["typed_config"];
        router["suppress_envoy_headers"] = json!(true);
        router["dynamic_stats"] = json!(false);
        router["start_child_span"] = json!(false);
        verified_against(&runtime, &document).expect("listed router keys pass");
    }

    #[test]
    fn around_the_sender_routes_a_host_filter_that_runs_code_is_refused() {
        let runtime = paired_text();
        let lua = "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua";
        for typed in [
            json!({"@type": lua, "default_source_code": {"inline_string": "function envoy_on_request(h) end"}}),
            json!({"@type": lua, "default_source_code": {"filename": "/etc/envoy/host.lua"}}),
            json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm", "config": {}}),
            json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.golang.v3alpha.Config", "library_path": "/lib/x.so"}),
            json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.dynamic_modules.v3.DynamicModuleFilter"}),
            // Wrapped in a matcher, the code still runs.
            json!({"@type": "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher",
                   "extension_config": {"name": "inner", "typed_config": {"@type": lua}}}),
        ] {
            let mut document = assembled_from(&runtime);
            let at = chain(&mut document)
                .iter()
                .position(|filter| filter["name"] == "envoy.filters.http.cors")
                .expect("a host filter");
            chain(&mut document)[at]["typed_config"] = typed.clone();
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("envoy.filters.http.cors")
                        && finding.contains("runs code")),
                "{typed}: {found:?}"
            );
        }
        // Its per-route source, at any level.
        let per_route = json!({"envoy.filters.http.cors": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute",
            "source_code": {"filename": "/etc/envoy/route.lua"}}});
        for level in [
            "route configuration",
            "virtual host",
            "route",
            "weighted cluster",
        ] {
            let mut document = assembled_from(&runtime);
            match level {
                "route configuration" => {
                    manager(&mut document)["route_config"]["typed_per_filter_config"] =
                        per_route.clone();
                }
                "virtual host" => {
                    virtual_hosts_of(&mut document)[0]["typed_per_filter_config"] =
                        per_route.clone();
                }
                "route" => {
                    route(&mut document, "host-api")["typed_per_filter_config"] = per_route.clone();
                }
                _ => {
                    route(&mut document, "host-api")["route"] = json!({"weighted_clusters": {"clusters": [
                        {"name": "api", "weight": 1, "typed_per_filter_config": per_route.clone()},
                    ]}});
                }
            }
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("envoy.filters.http.cors")
                        && finding.contains("runs code")),
                "{level}: {found:?}"
            );
        }
        // Without a source pair a host may run its own code.
        let mut document = assembled();
        chain(&mut document)[4]["typed_config"] =
            json!({"@type": lua, "default_source_code": {"filename": "/etc/envoy/host.lua"}});
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn beside_the_sender_routes_no_connection_manager_runs_a_host_filter_that_runs_code() {
        let runtime = paired_text();
        let lua = "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua";
        let internal_with = |filter: Option<Value>, per_route: Option<(&str, Value)>| {
            let mut internal = listener(
                "internal",
                json!(["documents.internal"]),
                json!([{"name": "direct", "match": {"prefix": "/"}, "route": {"cluster": "documents"}}]),
            );
            let manager = &mut internal["filter_chains"][0]["filters"][0]["typed_config"];
            if let Some(filter) = filter {
                manager["http_filters"]
                    .as_array_mut()
                    .expect("chain")
                    .insert(0, filter);
            }
            if let Some((pointer, config)) = per_route {
                manager.pointer_mut(pointer).expect("level")["typed_per_filter_config"] = config;
            }
            internal
        };
        let refused = |internal: Value, what: &str| {
            let mut document = assembled_from(&runtime);
            listeners(&mut document).push(internal);
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("listeners[internal]")
                        && finding.contains("runs code")),
                "{what}: {found:?}"
            );
        };
        // A file-backed script names no cluster, yet can call any of them.
        for typed in [
            json!({"@type": lua, "default_source_code": {"filename": "/etc/envoy/side.lua"}}),
            json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.wasm.v3.Wasm", "config": {}}),
            json!({"@type": "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher",
                   "extension_config": {"name": "inner", "typed_config": {"@type": lua}}}),
        ] {
            let filter = json!({"name": "side", "typed_config": typed.clone()});
            refused(internal_with(Some(filter), None), &typed.to_string());
        }
        // Its per-route source, at any level, whichever filter it names.
        let per_route = |name: &str| {
            json!({name: {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute",
                "source_code": {"filename": "/etc/envoy/route.lua"}}})
        };
        for pointer in [
            "/route_config",
            "/route_config/virtual_hosts/0",
            "/route_config/virtual_hosts/0/routes/0",
        ] {
            for name in ["side", "registry-session.strip-cookies"] {
                refused(
                    internal_with(None, Some((pointer, per_route(name)))),
                    &format!("{pointer} {name}"),
                );
            }
        }
        // A copy of a generated filter runs the generated code only.
        let mut document = assembled_from(&runtime);
        let generated = chain(&mut document)
            .iter()
            .find(|filter| filter["name"] == "registry-session.strip-cookies")
            .expect("the generated cookie strip")
            .clone();
        assert!(
            text(&generated["typed_config"], "@type").is_some_and(runs_code),
            "the generated cookie strip is Lua"
        );
        listeners(&mut document).push(internal_with(Some(generated), None));
        verified_against(&runtime, &document).expect("a generated filter copy passes");
        // Without a source pair another manager may run the host's code.
        let mut document = assembled();
        listeners(&mut document).push(internal_with(
            Some(json!({"name": "side", "typed_config":
                {"@type": lua, "default_source_code": {"filename": "/etc/envoy/side.lua"}}})),
            None,
        ));
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn with_a_source_pair_no_extension_anywhere_in_the_file_runs_code() {
        fn wasm_log() -> Value {
            json!([{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.access_loggers.wasm.v3.WasmAccessLog",
                "config": {}}}])
        }
        let runtime = paired_text();
        type Change = fn(&mut Value);
        let cases: [(&str, Change); 8] = [
            (
                "access_log",
                (|document: &mut Value| {
                    manager(document)["access_log"] = wasm_log();
                }),
            ),
            (
                "access_log",
                (|document: &mut Value| {
                    manager(document)["access_log"] = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.access_loggers.dynamic_modules.v3.DynamicModuleAccessLog"}}]);
                }),
            ),
            (
                "upstream_log",
                (|document: &mut Value| {
                    let router = chain(document)
                        .iter_mut()
                        .find(|filter| is_router(filter))
                        .expect("the router");
                    router["typed_config"]["upstream_log"] = wasm_log();
                }),
            ),
            (
                "bootstrap_extensions",
                (|document: &mut Value| {
                    document["bootstrap_extensions"] = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.wasm.v3.WasmService",
                    "singleton": true, "config": {}}}]);
                }),
            ),
            (
                "stats_sinks",
                (|document: &mut Value| {
                    document["stats_sinks"] = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.stat_sinks.wasm.v3.Wasm",
                    "config": {}}}]);
                }),
            ),
            (
                "listener_filters",
                (|document: &mut Value| {
                    listeners(document)[0]["listener_filters"] = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.listener.dynamic_modules.v3.DynamicModuleListenerFilter"}}]);
                }),
            ),
            (
                "clusters[",
                (|document: &mut Value| {
                    document["static_resources"]["clusters"][0]["filters"] = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.filters.network.golang.v3alpha.Config",
                    "library_path": "/lib/side.so"}}]);
                }),
            ),
            // Wrapped, the access logger still runs.
            (
                "access_log",
                (|document: &mut Value| {
                    manager(document)["access_log"] = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.common.matching.v3.ExtensionWithMatcher",
                    "extension_config": {"name": "inner", "typed_config": {
                        "@type": "type.googleapis.com/envoy.extensions.access_loggers.wasm.v3.WasmAccessLog"}}}}]);
                }),
            ),
        ];
        for (place, change) in cases {
            let mut document = assembled_from(&runtime);
            change(&mut document);
            let found = paired_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains(place) && finding.contains("runs code")),
                "{place}: {found:?}"
            );
        }
        // A CEL access log filter only decides whether a line is written.
        let mut document = assembled_from(&runtime);
        manager(&mut document)["access_log"] = json!([{
            "name": "envoy.access_loggers.file",
            "filter": {"extension_filter": {"name": "cel", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter",
                "expression": "response.code >= 500"}}},
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog",
                "path": "/dev/stdout"},
        }]);
        verified_against(&runtime, &document).expect("a CEL access log filter passes");
        // Without a source pair the host's extensions are its own.
        let mut document = assembled();
        manager(&mut document)["access_log"] = wasm_log();
        document["bootstrap_extensions"] = json!([{"name": "side", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.wasm.v3.WasmService", "config": {}}}]);
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn around_the_sender_routes_the_local_reply_holds_only_the_generated_mappers() {
        let runtime = paired_text();
        let mut document = assembled_from(&runtime);
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({
                "filter": {"status_code_filter": {"comparison": {
                    "op": "EQ", "value": {"default_value": 403, "runtime_key": "host.403"}}}},
                "body_format_override": {"text_format": "<h1>Refused</h1>", "content_type": "text/html"},
            }));
        let found = paired_findings(&document);
        assert!(
            found
                .iter()
                .any(|finding| finding.contains("local reply mapper 9")
                    && finding.contains("sender routes")),
            "{found:?}"
        );
        let mut document = assembled_from(&runtime);
        manager(&mut document)["local_reply_config"]["body_format"] = json!({"text_format_source": {"inline_string": "%REQ(:path)%"}, "content_type": "text/html"});
        closed_world_refuses_in(&mut document, "body_format");
        // Without a source pair, a host mapper after the generated ones stays.
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({
                "filter": {"status_code_filter": {"comparison": {
                    "op": "EQ", "value": {"default_value": 403, "runtime_key": "host.403"}}}},
                "body_format_override": {"text_format": "Refused", "content_type": "text/plain"},
            }));
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    fn closed_world_refuses_in(document: &mut Value, key: &str) {
        let found = paired_findings(document);
        assert!(
            found
                .iter()
                .any(|finding| finding.contains(&format!("sets {key},"))
                    && finding.contains("sender routes")),
            "{key}: {found:?}"
        );
    }

    #[test]
    fn upstream_http_filters_are_refused() {
        let upstream = json!([{"name": "copy", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
            "mutations": {"request_mutations": [{"append": {"header": {
                "key": "x-copy", "value": "%REQ(authorization)%"}}}]},
        }}]);
        // On the public manager's router.
        let runtime = paired_text();
        let mut document = assembled_from(&runtime);
        chain(&mut document).last_mut().expect("router")["typed_config"]["upstream_http_filters"] =
            upstream.clone();
        let found = paired_findings(&document);
        assert!(
            found
                .iter()
                .any(|finding| finding.contains("router")
                    && finding.contains("upstream_http_filters")),
            "{found:?}"
        );
        // On an internal manager's router.
        let mut document = assembled_from(&runtime);
        let mut internal = listener("internal", json!(["documents.internal"]), json!([]));
        internal["filter_chains"][0]["filters"][0]["typed_config"]["http_filters"][0]
            ["typed_config"]["upstream_http_filters"] = upstream;
        listeners(&mut document).push(internal);
        paired_refuses(&document, "upstream_http_filters");
    }

    #[test]
    fn a_manager_that_routes_to_session_keeps_the_path_as_sent() {
        for member in [
            "normalize_path",
            "merge_slashes",
            "path_with_escaped_slashes_action",
        ] {
            let mut document = assembled();
            manager(&mut document)
                .as_object_mut()
                .expect("manager")
                .remove(member);
            refuses(&document, member);
        }
        for (member, value) in [
            ("normalize_path", json!(true)),
            ("merge_slashes", json!(true)),
            (
                "path_with_escaped_slashes_action",
                json!("UNESCAPE_AND_FORWARD"),
            ),
            (
                "path_with_escaped_slashes_action",
                json!("unescape_and_redirect"),
            ),
            ("path_with_escaped_slashes_action", json!(4)),
            (
                "path_with_escaped_slashes_action",
                json!("IMPLEMENTATION_SPECIFIC_DEFAULT"),
            ),
            (
                "path_normalization_options",
                json!({"forwarding_transformation": {"operations": [{"merge_slashes": {}}]}}),
            ),
        ] {
            let mut document = assembled();
            manager(&mut document)[member] = value.clone();
            refuses(&document, member);
        }
        // Neither keeping nor refusing an escaped slash rewrites the path.
        for value in [
            json!("keep_unchanged"),
            json!(1),
            json!("REJECT_REQUEST"),
            json!(2),
        ] {
            let mut document = assembled();
            manager(&mut document)["path_with_escaped_slashes_action"] = value.clone();
            verified_against(FIXTURE, &document).unwrap_or_else(|error| panic!("{value}: {error}"));
        }
        // An internal manager that reaches a Session listener is held to the
        // same processing; one that reaches only products is not.
        let mut document = assembled();
        listeners(&mut document).push(listener(
            "internal",
            json!(["documents.internal"]),
            json!([{"name": "session", "match": {"prefix": "/"},
                    "route": {"cluster": "registry-session-public"}}]),
        ));
        refuses(
            &document,
            "listener internal: the connection manager must set merge_slashes",
        );
    }

    #[test]
    fn a_near_miss_becomes_a_sender_path_only_when_the_manager_rewrites_it() {
        use crate::gateway::tests::{matching_sender_routes, paired_fixture, sender_routes_of};
        let routes = sender_routes_of(&paired_fixture());
        let canonical = "/api/casework/v1/review-tasks";
        assert_eq!(
            matching_sender_routes(&routes, "GET", canonical),
            [LIST.to_owned()]
        );
        // Each near miss is the path a browser sends; each option, set, hands
        // the routes and the sender the canonical path instead.
        for (member, value, near_miss) in [
            (
                "merge_slashes",
                json!(true),
                "/api/casework//v1/review-tasks",
            ),
            (
                "normalize_path",
                json!(true),
                "/api/casework/v1/./review-tasks",
            ),
            (
                "path_with_escaped_slashes_action",
                json!("UNESCAPE_AND_FORWARD"),
                "/api/casework/v1%2Freview-tasks",
            ),
        ] {
            assert_eq!(
                matching_sender_routes(&routes, "GET", near_miss),
                Vec::<String>::new(),
                "{near_miss} as sent reaches the ordinary route"
            );
            let mut document = assembled_from(&paired_text());
            manager(&mut document)[member] = value;
            paired_refuses(&document, member);
        }
    }

    #[test]
    fn a_manager_that_can_serve_the_authority_gets_the_full_check() {
        for domains in [
            json!(["*"]),
            json!(["*.example"]),
            json!(["APP.example:443"]),
            json!(["app.example."]),
        ] {
            let mut document = assembled();
            listeners(&mut document).push(listener(
                "other",
                domains.clone(),
                json!([marker_removing_route("x", json!({"prefix": "/"}))]),
            ));
            refuses(&document, "listener other");
        }
    }

    #[test]
    fn a_network_filter_other_than_the_connection_manager_is_refused() {
        let mut document = assembled();
        listeners(&mut document).push(json!({"name": "raw", "filter_chains": [{"filters": [{
            "name": "envoy.filters.network.tcp_proxy",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
                "stat_prefix": "raw",
                "cluster": "documents",
            },
        }]}]}));
        refuses(&document, "not an HTTP connection manager");
    }

    #[test]
    fn a_wrapped_typed_config_is_refused() {
        let mut document = assembled();
        let typed = manager(&mut document).clone();
        *manager(&mut document) = json!({
            "@type": "type.googleapis.com/xds.type.v3.TypedStruct",
            "type_url": "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager",
            "value": typed,
        });
        refuses(&document, "TypedStruct");
    }

    // Upgrades.

    #[test]
    fn an_upgrade_with_its_own_filter_chain_is_refused() {
        let mut document = assembled();
        manager(&mut document)["upgrade_configs"] =
            json!([{"upgrade_type": "websocket", "filters": [router()]}]);
        refuses(&document, "upgrade");
        let mut document = assembled();
        manager(&mut document)["upgrade_configs"] = json!([{"upgrade_type": "websocket"}]);
        verified_against(FIXTURE, &document).expect("an upgrade on the main chain passes");
    }

    // Per-filter switches and other levels.

    fn strip_switch() -> Value {
        json!({"registry-session.strip-cookies": {
            "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
            "disabled": true,
        }})
    }

    #[test]
    fn a_session_switch_above_or_below_the_route_is_refused() {
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["typed_per_filter_config"] = strip_switch();
        refuses(&document, "configures one of the service's filters");
        let mut document = assembled();
        manager(&mut document)["route_config"]["typed_per_filter_config"] = strip_switch();
        refuses(&document, "configures one of the service's filters");
        let mut document = assembled();
        let host = route(&mut document, "host-api");
        host["route"] = json!({"weighted_clusters": {"clusters": [
            {"name": "api", "weight": 1, "typed_per_filter_config": strip_switch()},
        ]}});
        refuses(&document, "configures one of the service's filters");
        let mut document = assembled();
        route(&mut document, "host-api")["per_filter_config"] = json!({"x": {}});
        refuses(&document, "per_filter_config");
    }

    #[test]
    fn a_second_instance_of_a_session_filter_is_refused() {
        let mut document = assembled();
        let mut second = chain(&mut document)[2].clone();
        second["typed_config"]["failure_mode_allow"] = json!(true);
        chain(&mut document).insert(5, second);
        refuses(&document, "second");
    }

    #[test]
    fn a_later_local_reply_mapper_that_redirects_is_refused() {
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({
                "filter": {"status_code_filter": {"comparison": {
                    "op": "EQ", "value": {"default_value": 401, "runtime_key": "x"},
                }}},
                "status_code": 302,
                "headers_to_add": [{"header": {"key": "location", "value": "/"}}],
            }));
        refuses(&document, "local reply mapper 3");
    }

    #[test]
    fn a_runtime_layer_that_could_set_the_mappers_key_is_refused() {
        for layer in [
            json!({"name": "s", "static_layer": {"registry-session.local-reply.status": 500}}),
            json!({"name": "s", "static_layer": {"registry-session": {"local-reply": {"status": 500}}}}),
            json!({"name": "d", "disk_layer": {"symlink_root": "/srv/runtime"}}),
        ] {
            let mut document = assembled();
            document["layered_runtime"] = json!({"layers": [layer]});
            refuses(&document, "runtime");
        }
        let mut document = assembled();
        document["layered_runtime"] = json!({"layers": [
            {"name": "s", "static_layer": {"overload.global_downstream_max_connections": 1000}},
            {"name": "a", "admin_layer": {}},
        ]});
        verified_against(FIXTURE, &document).expect("other runtime keys pass");
    }

    #[test]
    fn a_host_filter_naming_the_answer_marker_is_refused() {
        let mut document = assembled();
        chain(&mut document)[4]["typed_config"] = json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
            "mutations": {"response_mutations": [{"append": {"header": {
                "key": "Registry-Session-Answer", "value": "1",
            }}}]},
        });
        refuses(&document, "envoy.filters.http.cors names the answer marker");
    }

    #[test]
    fn a_kept_host_filter_naming_authorization_is_refused_and_an_unkept_one_passes() {
        let names_authorization = json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
            "default_source_code": {"inline_string": "function envoy_on_request(h) h:headers():remove('Authorization') end"},
        });
        let mut document = assembled();
        chain(&mut document)[6]["typed_config"] = names_authorization.clone();
        refuses(&document, "envoy.filters.http.rbac");
        let mut document = assembled();
        chain(&mut document)[4]["typed_config"] = names_authorization;
        verified_against(FIXTURE, &document).expect("a filter no route keeps passes");
    }

    #[test]
    fn a_header_addition_above_the_routes_naming_authorization_or_cookie_is_refused() {
        let add = |key: &str| json!([{"header": {"key": key, "value": "x"}, "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]);
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["request_headers_to_add"] = add("Authorization");
        refuses(&document, "authorization");
        let mut document = assembled();
        manager(&mut document)["route_config"]["request_headers_to_add"] = add("cookie");
        refuses(&document, "cookie");
    }

    fn response_header(key: &str, value: &str) -> Value {
        json!([{"header": {"key": key, "value": value}, "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}])
    }

    #[test]
    fn a_response_header_above_the_routes_that_copies_a_credential_is_refused() {
        for runtime in [FIXTURE.to_owned(), paired_text()] {
            for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
                for (key, value) in [
                    ("x-echo", "%REQ(Authorization)%"),
                    ("x-echo", "Bearer %REQ(x-other?authorization):64%"),
                    ("x-echo", "%REQUEST_HEADER(cookie)%"),
                    ("x-echo", "%RESP(Set-Cookie)%"),
                    ("x-content-type-options", "%REQ( authorization )%"),
                ] {
                    let mut document = assembled_from(&runtime);
                    manager(&mut document).pointer_mut(pointer).expect("level")
                        ["response_headers_to_add"] = response_header(key, value);
                    let Err(GatewayError::Assembled(found)) = verified_against(&runtime, &document)
                    else {
                        panic!("{pointer} {value} passed");
                    };
                    assert!(
                        found
                            .iter()
                            .any(|finding| finding.contains("copies a credential header")),
                        "{pointer} {value}: {found:?}"
                    );
                }
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")
                    ["response_headers_to_add"] = json!([{"header": {"key": "x-echo", "raw_value": "JVJFUShhdXRob3JpemF0aW9uKSU="}}]);
                let Err(GatewayError::Assembled(found)) = verified_against(&runtime, &document)
                else {
                    panic!("{pointer} raw_value passed");
                };
                assert!(
                    found.iter().any(|finding| finding.contains("raw_value")),
                    "{pointer}: {found:?}"
                );
            }
        }
        // A literal that names a credential header copies nothing.
        for (key, value) in [
            ("vary", "Authorization, Cookie"),
            ("x-request", "%REQ(x-request-id)%"),
        ] {
            let mut document = assembled();
            virtual_hosts_of(&mut document)[0]["response_headers_to_add"] =
                response_header(key, value);
            verified_against(FIXTURE, &document).expect(value);
        }
    }

    #[test]
    fn a_cel_format_is_read_as_one_that_copies_a_credential() {
        let cel = json!([{"name": "envoy.formatter.cel", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.formatter.cel.v3.Cel"}}]);
        // In an access log, either kind, as text or JSON, in any case.
        for format in [
            json!({"text_format": "%CEL(request.headers['cookie'])%"}),
            json!({"text_format_source": {"inline_string": "%cel(request.headers)%\n"}}),
            json!({"json_format": {"seen": "%Cel(request.headers['authorization'])%"}}),
            json!({"text_format": "%REQ(x-fixture)%", "formatters": cel.clone()}),
            json!({"json_format": {"seen": "%TYPED_CEL(request.headers['authorization'])%"}}),
            json!({"text_format": "%typed_cel(request.headers)%"}),
            // A secret or a file's content, whichever formatter serves it.
            json!({"text_format": "%SECRET(side)%"}),
            json!({"json_format": {"seen": "%file_content(/run/secrets/side)%"}}),
            // COALESCE names its headers in JSON, which may escape them.
            json!({"text_format": "%COALESCE({\"operators\": [{\"command\": \"REQ\", \"param\": \"\\u0061uthorization\"}]})%"}),
            // A formatter extension other than metadata or the query-less
            // request header: code, a secret, a file's content.
            json!({"text_format": "%REQ(x-fixture)%", "formatters": [{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.formatter.dynamic_modules.v3.DynamicModuleFormatter"}}]}),
            json!({"text_format": "%SECRET(side)%", "formatters": [{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.formatter.generic_secret.v3.GenericSecret"}}]}),
            json!({"text_format": "%FILE_CONTENT(/etc/side)%", "formatters": [{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.formatter.file_content.v3.FileContent"}}]}),
        ] {
            let mut document = assembled();
            manager(&mut document)["access_log"] = file_log(format.clone());
            refuses(&document, "access_log references a credential");
            let mut document = assembled();
            chain(&mut document).last_mut().expect("the router")["typed_config"]["upstream_log"] =
                file_log(format.clone());
            refuses(&document, "upstream_log references a credential");
        }
        // In a local reply, the body format or a mapper's.
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["body_format"] =
            json!({"text_format": "%CEL(request.headers['authorization'])%"});
        refuses(&document, "copies a credential header");
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({"filter": {"status_code_filter": {"comparison": {
                    "op": "EQ", "value": {"default_value": 504, "runtime_key": "x"}}}},
                "body_format_override": {"text_format": "unavailable", "formatters": cel}}));
        refuses(&document, "copies a credential header");
        // A CEL access log filter only decides whether a line is written.
        let mut document = assembled();
        let mut log = file_log(json!({"text_format": "%REQ(x-fixture)%"}));
        log[0]["filter"] = json!({"extension_filter": {"name": "cel", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.access_loggers.filters.cel.v3.ExpressionFilter",
            "expression": "request.headers['cookie'] != ''"}}});
        manager(&mut document)["access_log"] = log;
        verified_against(FIXTURE, &document).expect("a CEL access log filter passes");
        // The metadata and query-less request header formatters name what
        // they read.
        let mut document = assembled();
        manager(&mut document)["access_log"] = file_log(json!({
            "text_format": "%METADATA(ROUTE:side)% %REQ_WITHOUT_QUERY(x-fixture)%",
            "formatters": [
                {"name": "envoy.formatter.metadata", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.formatter.metadata.v3.Metadata"}},
                {"name": "envoy.formatter.req_without_query", "typed_config": {
                    "@type": "type.googleapis.com/envoy.extensions.formatter.req_without_query.v3.ReqWithoutQuery"}},
            ],
        }));
        verified_against(FIXTURE, &document).expect("named formatters pass");
        // A formatter entry is judged by its message type alone, after the
        // last `/` of its type URL, whatever the prefix.
        let mut document = assembled();
        manager(&mut document)["access_log"] = file_log(json!({
            "text_format": "%METADATA(ROUTE:side)%",
            "formatters": [{"name": "side", "typed_config": {
                "@type": "example.org/registry/envoy.extensions.formatter.metadata.v3.Metadata"}}],
        }));
        verified_against(FIXTURE, &document).expect("an exact message type passes");
        for entry in [
            // Outside the formatter package.
            json!({"name": "side", "typed_config": {"@type": "type.googleapis.com/acme.side.v1.Formatter"}}),
            json!({"name": "side", "typed_config": {"@type": "example.org/acme.side.v1.Formatter"}}),
            // Lookalikes of an allowed type.
            json!({"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.formatter.metadata.v3.MetadataSide"}}),
            json!({"name": "side", "typed_config": {
                "@type": "type.googleapis.com/acme.envoy.extensions.formatter.metadata.v3.Metadata"}}),
            json!({"name": "side", "typed_config": {
                "@type": "envoy.extensions.formatter.metadata.v3.Metadata/acme.side.v1.Formatter"}}),
            // No type at all.
            json!({"name": "envoy.formatter.metadata"}),
            json!({"name": "side", "typed_config": {}}),
            // A formatter's name with an empty or generic message type.
            json!({"name": "envoy.formatter.file_content", "typed_config": {
                "@type": "type.googleapis.com/google.protobuf.Empty"}}),
            json!({"name": "envoy.formatter.generic_secret", "typed_config": {
                "@type": "type.googleapis.com/google.protobuf.Struct"}}),
        ] {
            let format = json!({"text_format": "%REQ(x-fixture)%", "formatters": [entry.clone()]});
            let mut document = assembled();
            manager(&mut document)["access_log"] = file_log(format.clone());
            refuses(&document, "access_log references a credential");
            let mut document = assembled();
            manager(&mut document)["local_reply_config"]["body_format"] = format;
            refuses(&document, "copies a credential header");
        }
        // The operator checks hold whatever the formatters are.
        let mut document = assembled();
        manager(&mut document)["access_log"] = file_log(json!({
            "text_format": "%CEL(request.headers['cookie'])%",
            "formatters": [{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.formatter.metadata.v3.Metadata"}}],
        }));
        refuses(&document, "access_log references a credential");
        // Inside a JSON format, `formatters` is an output field like any
        // other; its values are still read for the refused operators.
        let field =
            |value: &str| json!({"json_format": {"formatters": value, "code": "%RESPONSE_CODE%"}});
        let mut document = assembled();
        manager(&mut document)["access_log"] = file_log(field("%RESPONSE_CODE%"));
        verified_against(FIXTURE, &document).expect("a log field named formatters passes");
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["body_format"] = field("%RESPONSE_CODE%");
        verified_against(FIXTURE, &document).expect("a reply field named formatters passes");
        let mut document = assembled();
        manager(&mut document)["access_log"] = file_log(field("%CEL(request.headers['cookie'])%"));
        refuses(&document, "access_log references a credential");
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["body_format"] =
            field("%CEL(request.headers['cookie'])%");
        refuses(&document, "copies a credential header");
        // The format's own `formatters` member beside a JSON format is still
        // judged by type.
        let unknown = json!([{"name": "side", "typed_config": {"@type": "type.googleapis.com/acme.side.v1.Formatter"}}]);
        let mut document = assembled();
        manager(&mut document)["access_log"] = file_log(json!({
            "json_format": {"code": "%RESPONSE_CODE%"}, "formatters": unknown.clone()}));
        refuses(&document, "access_log references a credential");
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["body_format"] =
            json!({"json_format": {"code": "%RESPONSE_CODE%"}, "formatters": unknown});
        refuses(&document, "copies a credential header");
    }

    #[test]
    fn with_a_source_pair_no_tap_anywhere_in_the_file() {
        let runtime = paired_text();
        let mut document = assembled_from(&runtime);
        let router = chain(&mut document).pop().expect("the router");
        chain(&mut document).push(json!({"name": "envoy.filters.http.tap", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.tap.v3.Tap",
            "common_config": {"static_config": {"output_config": {"sinks": [
                {"file_per_tap": {"path_prefix": "/tmp/tap"}}]}}}}}));
        chain(&mut document).push(router);
        let found = paired_findings(&document);
        assert!(
            found
                .iter()
                .any(|finding| finding.contains("envoy.filters.http.tap")
                    && finding.contains("captures")),
            "{found:?}"
        );
        let mut document = assembled_from(&runtime);
        let socket = &mut listeners(&mut document)[0]["filter_chains"][0]["transport_socket"];
        let inner = socket.take();
        *socket = json!({"name": "envoy.transport_sockets.tap", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tap.v3.Tap",
            "common_config": {"static_config": {"output_config": {"sinks": [
                {"file_per_tap": {"path_prefix": "/tmp/tap"}}]}}},
            "transport_socket": inner}});
        let found = paired_findings(&document);
        assert!(
            found.iter().any(|finding| finding.contains("transport_socket")
                && finding.contains("captures")),
            "{found:?}"
        );
    }

    #[test]
    fn a_later_local_reply_mapper_that_copies_a_credential_is_refused() {
        for mapper in [
            json!({"filter": {"status_code_filter": {"comparison": {
                    "op": "EQ", "value": {"default_value": 504, "runtime_key": "x"}}}},
                "headers_to_add": [{"header": {"key": "x-echo", "value": "%REQ(authorization)%"}}]}),
            json!({"filter": {"status_code_filter": {"comparison": {
                    "op": "EQ", "value": {"default_value": 504, "runtime_key": "x"}}}},
                "body_format_override": {"text_format": "%REQ(Authorization)%"}}),
        ] {
            let mut document = assembled();
            manager(&mut document)["local_reply_config"]["mappers"]
                .as_array_mut()
                .expect("mappers")
                .push(mapper);
            refuses(&document, "copies a credential header");
        }
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["body_format"] =
            json!({"json_format": {"seen": "%REQ(cookie)%"}});
        refuses(&document, "copies a credential header");
        // A mapper may select on the header without copying it.
        let mut document = assembled();
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers")
            .push(json!({"filter": {"header_filter": {"header": {
                "name": "authorization", "present_match": true}}},
                "status_code": 401}));
        verified_against(FIXTURE, &document).expect("a header filter copies nothing");
    }

    #[test]
    fn above_the_sender_routes_only_listed_literal_answer_headers_are_added() {
        let runtime = paired_text();
        for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
            for (member, value) in [
                (
                    "response_headers_to_add",
                    response_header("set-cookie", "registry-session=x"),
                ),
                (
                    "response_headers_to_add",
                    response_header("Content-Type", "text/html"),
                ),
                (
                    "response_headers_to_add",
                    response_header("cache-control", "max-age=600"),
                ),
                (
                    "response_headers_to_add",
                    response_header("access-control-allow-origin", "*"),
                ),
                (
                    "response_headers_to_add",
                    response_header("x-frame-options", "%REQ(x-frame)%"),
                ),
                (
                    "response_headers_to_add",
                    json!([{"header": {"key": "x-frame-options", "raw_value": "REVOWQ=="}}]),
                ),
                ("response_headers_to_remove", json!(["content-type"])),
                ("response_headers_to_remove", json!(["cache-control"])),
            ] {
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")[member] = value.clone();
                let Err(GatewayError::Assembled(found)) = verified_against(&runtime, &document)
                else {
                    panic!("{pointer} {member} {value} passed");
                };
                assert!(
                    found
                        .iter()
                        .any(|finding| finding.contains("the sender routes' answers")),
                    "{pointer} {member} {value}: {found:?}"
                );
            }
            let mut document = assembled_from(&runtime);
            manager(&mut document).pointer_mut(pointer).expect("level")
                ["response_headers_to_add"] = json!([
                {"header": {"key": "Strict-Transport-Security", "value": "max-age=63072000"}},
                {"header": {"key": "x-content-type-options", "value": "nosniff"},
                 "append_action": "ADD_IF_ABSENT"},
                {"header": {"key": "x-frame-options", "value": "DENY"}},
                {"header": {"key": "referrer-policy", "value": "no-referrer"}},
                {"header": {"key": "content-security-policy", "value": "default-src 'none'"},
                 "append_action": "ADD_IF_ABSENT"},
            ]);
            verified_against(&runtime, &document).expect("listed literal headers pass");
        }
        // Without a source pair the same additions are the host's to make.
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["response_headers_to_add"] =
            response_header("cache-control", "max-age=600");
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn host_security_headers_leave_the_senders_own_policy_in_place() {
        let runtime = paired_text();
        // The host's site-wide security headers, as a virtual host or route
        // configuration commonly adds them.
        let site = |csp: Value, nosniff: &str, nosniff_action: Value| {
            let mut headers = vec![
                json!({"header": {"key": "strict-transport-security", "value": "max-age=63072000"},
                       "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}),
                json!({"header": {"key": "x-frame-options", "value": "SAMEORIGIN"},
                       "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}),
                json!({"header": {"key": "referrer-policy", "value": "strict-origin"}}),
            ];
            for (key, value, action) in [
                ("Content-Security-Policy", "default-src 'self'", csp),
                ("x-content-type-options", nosniff, nosniff_action),
            ] {
                let mut entry = json!({"header": {"key": key, "value": value}});
                if let Value::Object(action) = action {
                    entry.as_object_mut().expect("entry").extend(action);
                }
                headers.push(entry);
            }
            Value::Array(headers)
        };
        let keeps = || json!({"append_action": "ADD_IF_ABSENT"});
        let appends = || json!({"append_action": "APPEND_IF_EXISTS_OR_ADD"});
        for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
            // Added only where absent, or beside the sender's: a browser
            // applies every policy it gets, and reads the first nosniff.
            for (csp, nosniff, nosniff_action) in [
                (keeps(), "nosniff", keeps()),
                (
                    json!({"append_action": "add_if_absent"}),
                    "off",
                    json!({"append_action": 1}),
                ),
                (Value::Null, "nosniff", Value::Null),
                (appends(), "NoSniff", json!({"append": true})),
                (
                    json!({"append": true}),
                    "nosniff",
                    json!({"append_action": 0}),
                ),
            ] {
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")
                    ["response_headers_to_add"] = site(csp, nosniff, nosniff_action);
                verified_against(&runtime, &document).expect(pointer);
            }
            for (name, csp, nosniff, nosniff_action) in [
                (
                    "content-security-policy",
                    json!({"append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}),
                    "nosniff",
                    keeps(),
                ),
                (
                    "content-security-policy",
                    json!({"append_action": "OVERWRITE_IF_EXISTS"}),
                    "nosniff",
                    keeps(),
                ),
                (
                    "content-security-policy",
                    json!({"append_action": 2}),
                    "nosniff",
                    keeps(),
                ),
                (
                    "content-security-policy",
                    json!({"append": false}),
                    "nosniff",
                    keeps(),
                ),
                (
                    "content-security-policy",
                    json!({"append": true, "append_action": "ADD_IF_ABSENT"}),
                    "nosniff",
                    keeps(),
                ),
                (
                    "x-content-type-options",
                    keeps(),
                    "nosniff",
                    json!({"append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}),
                ),
                (
                    "x-content-type-options",
                    keeps(),
                    "nosniff",
                    json!({"append": false}),
                ),
                ("x-content-type-options", keeps(), "none", Value::Null),
                ("x-content-type-options", keeps(), "sniff", appends()),
            ] {
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")
                    ["response_headers_to_add"] = site(csp, nosniff, nosniff_action.clone());
                let found = paired_findings(&document);
                assert!(
                    found
                        .iter()
                        .any(|finding| finding.contains(name) && finding.contains("ADD_IF_ABSENT")),
                    "{pointer} {name} {nosniff} {nosniff_action}: {found:?}"
                );
            }
        }
        // Without a source pair the host's policy is the host's.
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["response_headers_to_add"] =
            response_header("content-security-policy", "default-src 'self'");
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    #[test]
    fn a_request_header_above_the_routes_that_copies_a_credential_is_refused() {
        for runtime in [FIXTURE.to_owned(), paired_text()] {
            for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
                for header in [
                    json!({"key": "x-copy", "value": "%REQ(authorization)%"}),
                    json!({"key": "x-copy", "value": "%REQ(Cookie)%"}),
                    json!({"key": "x-copy", "value": "%REQ(x-other?authorization)%"}),
                    json!({"key": "x-copy", "raw_value": "JVJFUShjb29raWUpJQ=="}),
                ] {
                    let mut document = assembled_from(&runtime);
                    manager(&mut document).pointer_mut(pointer).expect("level")
                        ["request_headers_to_add"] = json!([{"header": header}]);
                    let Err(GatewayError::Assembled(found)) = verified_against(&runtime, &document)
                    else {
                        panic!("{pointer} {header} passed");
                    };
                    assert!(
                        found
                            .iter()
                            .any(|finding| finding.contains("request header x-copy")),
                        "{pointer} {header}: {found:?}"
                    );
                }
            }
        }
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["request_headers_to_add"] =
            json!([{"header": {"key": "x-request", "value": "%REQ(x-request-id)%"}}]);
        verified_against(FIXTURE, &document).expect("another header passes");
    }

    #[test]
    fn inherited_changes_to_a_header_the_sender_reads_are_refused() {
        let runtime = paired_text();
        for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
            for (header, member, change) in [
                (
                    "if-match",
                    "request_headers_to_add",
                    json!([{"header": {"key": "If-Match", "value": "\"7\""},
                         "append_action": "OVERWRITE_IF_EXISTS_OR_ADD"}]),
                ),
                (
                    "idempotency-key",
                    "request_headers_to_add",
                    json!([{"header": {"key": "idempotency-key", "value": "fixed"}}]),
                ),
                (
                    "content-type",
                    "request_headers_to_add",
                    json!([{"header": {"key": "content-type", "value": "application/json"},
                         "append_action": "ADD_IF_ABSENT"}]),
                ),
                (
                    "content-length",
                    "request_headers_to_remove",
                    json!(["Content-Length"]),
                ),
                (
                    "traceparent",
                    "request_headers_to_remove",
                    json!(["traceparent"]),
                ),
                (
                    "accept-language",
                    "request_headers_to_add",
                    json!([{"header": {"key": "accept-language", "value": "en"}}]),
                ),
            ] {
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")[member] = change;
                let found = paired_findings(&document);
                assert!(
                    found
                        .iter()
                        .any(|finding| finding.contains(header)
                            && finding.contains("the sender reads")),
                    "{pointer} {header}: {found:?}"
                );
            }
            // Around the sender routes no request header change is listed, so
            // even one the sender does not read is refused, by the closed check.
            for member in ["request_headers_to_add", "request_headers_to_remove"] {
                let mut document = assembled_from(&runtime);
                manager(&mut document).pointer_mut(pointer).expect("level")[member] =
                    if member == "request_headers_to_add" {
                        json!([{"header": {"key": "x-site", "value": "main"}}])
                    } else {
                        json!(["x-debug"])
                    };
                let found = paired_findings(&document);
                assert!(
                    found
                        .iter()
                        .any(|finding| finding.contains(&format!("sets {member},"))),
                    "{pointer} {member}: {found:?}"
                );
            }
        }
        // Without a source pair nothing reads them after the router.
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["request_headers_to_add"] =
            json!([{"header": {"key": "if-match", "value": "\"7\""}}]);
        verified_against(FIXTURE, &document).expect("no sender route");
    }

    /// Every request header the sender's browser checks name is in
    /// [`SENDER_REQUEST_HEADERS`], so the verifier's list follows the
    /// sender's.
    #[test]
    fn the_sender_request_headers_cover_what_the_sender_reads() {
        let source = include_str!("../sender/browser.rs");
        let constants = [
            ("ORIGIN_HEADER", ORIGIN_HEADER),
            ("CLIENT_HEADER", CLIENT_HEADER),
            ("FETCH_SITE_HEADER", FETCH_SITE_HEADER),
            ("SOURCE_AUTHORIZATION_HEADER", SOURCE_AUTHORIZATION_HEADER),
            ("SOURCE_PROFILE_HEADER", SOURCE_PROFILE_HEADER),
        ];
        let mut read = Vec::new();
        for list in [
            "CREDENTIAL_HEADERS",
            "SINGLE_VALUE_HEADERS",
            "COPIED_ALWAYS",
            "COPIED_WHEN_NAMED",
        ] {
            let start = source
                .find(&format!("const {list}: ["))
                .unwrap_or_else(|| panic!("{list} in sender/browser.rs"));
            let body = &source[start..];
            let body = &body[body.find("= [").expect("array") + 3..body.find("];").expect("end")];
            for item in body
                .split(',')
                .map(str::trim)
                .filter(|item| !item.is_empty())
            {
                let name = item
                    .strip_prefix('"')
                    .and_then(|item| item.strip_suffix('"'));
                read.push(name.map(str::to_owned).unwrap_or_else(|| {
                    constants
                        .iter()
                        .find(|(constant, _)| *constant == item)
                        .unwrap_or_else(|| panic!("{item} in {list}: map it here"))
                        .1
                        .to_owned()
                }));
            }
        }
        for (at, _) in source.match_indices("header::") {
            let constant: String = source[at + 8..]
                .chars()
                .take_while(|c| c.is_ascii_uppercase() || *c == '_')
                .collect();
            if !constant.is_empty() {
                read.push(constant.to_ascii_lowercase().replace('_', "-"));
            }
        }
        assert!(read.len() > 15, "{read:?}");
        for name in read {
            assert!(
                SENDER_REQUEST_HEADERS.contains(&name.as_str()),
                "the sender reads {name}, which SENDER_REQUEST_HEADERS leaves out"
            );
        }
    }

    #[test]
    fn request_mirroring_is_refused() {
        let mut document = assembled();
        route(&mut document, "host-api")["route"]["request_mirror_policies"] =
            json!([{"cluster": "mirror"}]);
        refuses(&document, "mirror");
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["request_mirror_policies"] =
            json!([{"cluster": "mirror"}]);
        refuses(&document, "mirror");
    }

    // Virtual hosts.

    #[test]
    fn a_host_route_under_a_generated_prefix_is_refused() {
        for prefix in ["/api/registry/legacy/", "/API/Registry/", "/Session/x"] {
            let mut document = assembled();
            host_routes(&mut document)
                .push(marker_removing_route("late", json!({ "prefix": prefix })));
            refuses(&document, "under");
        }
    }

    #[test]
    fn a_host_route_matched_in_a_way_the_check_cannot_compare_is_refused() {
        let mut document = assembled();
        host_routes(&mut document).push(marker_removing_route(
            "regex",
            json!({"safe_regex": {"regex": "/.*"}}),
        ));
        refuses(&document, "cannot compare");
    }

    #[test]
    fn an_inverted_authority_match_is_refused() {
        let mut document = assembled();
        let mut late = marker_removing_route("late", json!({ "prefix": "/rest2/" }));
        late["match"]["headers"] = json!([{
            "name": ":authority",
            "string_match": { "exact": "internal.example" },
            "invert_match": true,
        }]);
        host_routes(&mut document).push(late);
        refuses(&document, "invert_match");
    }

    #[test]
    fn a_host_route_to_a_module_page_or_service_cluster_is_refused() {
        for action in [
            json!({"cluster": "documents"}),
            json!({"cluster": "pages"}),
            json!({"cluster": "registry-session-check"}),
            json!({"weighted_clusters": {"clusters": [{"name": "documents", "weight": 1}]}}),
        ] {
            let mut document = assembled();
            virtual_hosts_of(&mut document).push(json!({
                "name": "other",
                "domains": ["*"],
                "routes": [{
                    "name": "side",
                    "match": {"prefix": "/"},
                    "route": action,
                    "response_headers_to_remove": ["registry-session-answer"],
                }],
            }));
            refuses(&document, "only the generated routes may reach");
        }
        let mut document = assembled();
        route(&mut document, "host-api")["route"] = json!({"cluster_header": "x-cluster"});
        refuses(&document, "cluster_header");
    }

    #[test]
    fn a_weighted_cluster_header_is_refused() {
        let mut document = assembled();
        route(&mut document, "host-api")["route"] = json!({"weighted_clusters": {"clusters": [
            {"cluster_header": "x-cluster", "weight": 1},
        ]}});
        refuses(
            &document,
            "weighted cluster 0 of route host-api of virtual host app picks its cluster at \
             request time (cluster_header)",
        );
    }

    #[test]
    fn a_virtual_host_matcher_in_an_internal_manager_is_refused() {
        let runtime = paired_text();
        let mut document = assembled_from(&runtime);
        let mut internal = listener("internal", json!(["documents.internal"]), json!([]));
        internal["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]
            ["virtual_hosts"][0]["matcher"] = json!({"matcher_tree": {
                "input": {"name": "target", "typed_config": {
                    "@type": "type.googleapis.com/envoy.type.matcher.v3.HttpRequestHeaderMatchInput",
                    "header_name": "x-target"}},
                "exact_match_map": {"map": {"any": {"action": {"name": "route",
                    "typed_config": {"@type": "type.googleapis.com/envoy.config.route.v3.Route",
                        "match": {"prefix": "/"}, "route": {"cluster_header": "x-target"}}}}}}}});
        listeners(&mut document).push(internal);
        paired_refuses(
            &document,
            "listener internal: virtual host internal has matcher",
        );
    }

    #[test]
    fn a_virtual_host_matcher_is_refused() {
        let mut document = assembled();
        virtual_hosts_of(&mut document)[0]["matcher"] = json!({});
        refuses(&document, "virtual host app has matcher");
    }

    #[test]
    fn ignoring_the_port_in_host_matching_is_refused_when_the_authority_has_one() {
        let ported = FIXTURE.replacen(
            "publicOrigin: https://app.example",
            "publicOrigin: https://app.example:8443",
            1,
        );
        let mut document = assembled_from(&ported);
        manager(&mut document)["route_config"]["ignore_port_in_host_matching"] = json!(true);
        let Err(GatewayError::Assembled(found)) = verified_against(&ported, &document) else {
            panic!("expected findings");
        };
        assert!(
            found
                .iter()
                .any(|finding| finding.contains("strips the port")),
            "{found:?}"
        );
    }

    // Host filters on the generated routes.

    #[test]
    fn a_host_filter_not_listed_is_refused() {
        let mut document = assembled();
        chain(&mut document).insert(
            5,
            json!({"name": "host.rewrite", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
                "default_source_code": {"inline_string": "function envoy_on_request(h) h:headers():replace(':path', '/legacy/') h:clearRouteCache() end"},
            }}),
        );
        refuses(
            &document,
            "host.rewrite is not listed in gateway.hostFilters",
        );
    }

    #[test]
    fn a_hand_removed_host_filter_switch_on_a_module_route_is_refused() {
        let mut document = assembled();
        route(&mut document, "module-data")["typed_per_filter_config"]
            .as_object_mut()
            .expect("per-filter config")
            .remove("envoy.filters.http.cors")
            .expect("the unkept filter is switched off");
        refuses(&document, "module-data");
    }

    #[test]
    fn the_router_must_end_the_chain() {
        let mut document = assembled();
        chain(&mut document).pop();
        refuses(&document, "router");
        let mut document = assembled();
        let router = chain(&mut document).pop().expect("router");
        chain(&mut document).insert(4, router);
        refuses(&document, "router");
    }
}
