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
use registry_platform_oidc::call_context::{
    ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER,
};
use registry_platform_yaml::{Reader, Refusal, ScalarHook, ScalarSite, ScalarStyle};
use serde_json::{json, Value};

use super::*;
use crate::config::{
    door_sockets_overlap, FunctionConfig, GatewayAddress, ModuleProduct, PageConfig,
};
use crate::wire::{
    CALL_CONTEXT_HEADERS, CALL_PASS_HEADER, CLIENT_HEADER, FETCH_SITE_HEADER, ORIGIN_HEADER,
    SOURCE_PROFILE_HEADER,
};

/// The most bytes of an assembled configuration `--verify-assembled` reads.
const MAXIMUM_ASSEMBLED_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const ROUTE_INVENTORY_API_VERSION: &str =
    "id.registrystack.org/formats/platform/session-route-inventory/v1alpha1";
pub(crate) const ROUTE_INVENTORY_KIND: &str = "PlatformSessionRouteInventory";

const MANAGER_TYPE: &str =
    "type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager";
const ROUTER_TYPE: &str = "type.googleapis.com/envoy.extensions.filters.http.router.v3.Router";
const CREDENTIAL_HEADERS: [&str; 8] = [
    AUTHORIZATION_HEADER,
    SOURCE_AUTHORIZATION_HEADER,
    COOKIE_HEADER,
    "set-cookie",
    CALL_PASS_HEADER,
    ACTING_FOR_HEADER,
    ACTING_FOR_ACTOR_HEADER,
    TXN_TOKEN_HEADER,
];

/// The protected call-context or acting-for header `value` names, if any.
/// Checks the longer `-actor` name first so findings name the exact header.
fn mentioned_call_context_header(value: &Value) -> Option<&'static str> {
    [ACTING_FOR_ACTOR_HEADER, ACTING_FOR_HEADER, TXN_TOKEN_HEADER]
        .into_iter()
        .find(|header| mentions(value, header))
}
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

/// Members that hold only data, each after the member it sits in: Envoy reads
/// an `@type` there as a plain word, and a key there as a name. Both members
/// are needed, because an author chooses the names of filters and of map
/// entries. The rule for a pair, read in the Envoy v1.39.6 API and its contrib
/// extensions:
///
/// - No field called by the outer name is a map, so the inner name is always a
///   field of a message, never an entry's name. This also holds when the outer
///   name is itself an entry's name, whose value is one message.
/// - Every field called by the inner name is a `Struct`, or a map of them.
///
/// `metadata` as an inner name breaks the second rule: a `Metadata` message
/// also holds typed messages, and a metadata matcher can hold an extension.
/// Node metadata is therefore data by its place in the file, in
/// [`holds_data`], as are the static runtime layers.
const PLAIN_DATA: [(&str, &str); 7] = [
    ("metadata", "filter_metadata"),
    ("metadata_match", "filter_metadata"),
    // The metadata an ext_authz, ext_proc or fault filter works with.
    ("typed_config", "filter_metadata"),
    ("log_format", "json_format"),
    ("body_format", "json_format"),
    ("body_format_override", "json_format"),
    ("format_string", "json_format"),
];

/// The access logger that has a JSON format of its own, in the deprecated
/// members [`FILE_LOG_FORMATS`].
const FILE_LOG_TYPE: &str =
    "type.googleapis.com/envoy.extensions.access_loggers.file.v3.FileAccessLog";

const FILE_LOG_FORMATS: [&str; 2] = ["json_format", "typed_json_format"];

/// Members whose own keys are names (of filters or extensions) and whose
/// values are configuration again, each after the member it sits in. The
/// first rule of [`PLAIN_DATA`] holds here too.
const NAMED: [(&str, &str); 7] = [
    ("route_config", "typed_per_filter_config"),
    ("virtual_hosts", "typed_per_filter_config"),
    ("routes", "typed_per_filter_config"),
    ("clusters", "typed_per_filter_config"),
    ("clusters", "typed_extension_protocol_options"),
    ("metadata", "typed_filter_metadata"),
    ("metadata_match", "typed_filter_metadata"),
];

/// What stands for an entry of a list among the member keys that lead to it.
const LIST_ENTRY: &str = "";

/// Whether the last of `keys`, the member keys from the file's root, holds
/// only data by its name and place. The reader's hook reports the keys without
/// [`LIST_ENTRY`].
fn holds_data(keys: &[&str]) -> bool {
    match keys {
        ["node", "metadata"]
        | ["layered_runtime", "layers", "static_layer"]
        | ["layered_runtime", "layers", LIST_ENTRY, "static_layer"] => true,
        [.., outer, inner] => PLAIN_DATA.contains(&(*outer, *inner)),
        _ => false,
    }
}

/// The member keys that lead to the member or list entry `key` of a value.
fn inside<'a>(keys: &[&'a str], key: &'a str) -> Vec<&'a str> {
    [keys, &[key]].concat()
}

/// The members of `map` that can hold configuration, each with the keys that
/// lead to it. `keys` lead to `map`.
fn configured<'a>(
    keys: &'a [&'a str],
    map: &'a serde_json::Map<String, Value>,
) -> impl Iterator<Item = (&'a String, Vec<&'a str>, &'a Value)> {
    map.iter()
        .map(|(key, child)| (key, inside(keys, key), child))
        .filter(|(key, keys, _)| !holds_data(keys) && !is_file_log_format(map, key))
}

/// The plain words YAML 1.1 reads as booleans. Envoy's YAML reader does; the
/// platform reader, which follows YAML 1.2, reads them as text.
const YAML_1_1_BOOLEANS: [&str; 6] = ["y", "n", "yes", "no", "on", "off"];

/// Refuses, while the file is read, what Envoy and this check would read
/// differently: a field spelled other than in snake_case, which Envoy also
/// accepts as lowerCamelCase, a YAML 1.1 boolean, and a backslash in single
/// quotes where Envoy reads the file as JSON.
struct EnvoyReading {
    /// Whether Envoy reads the file as JSON, which it decides by the name.
    json: bool,
}

impl EnvoyReading {
    fn of(file: &Path) -> Self {
        let yaml = file.extension().is_some_and(|extension| {
            extension.eq_ignore_ascii_case("yaml") || extension.eq_ignore_ascii_case("yml")
        });
        Self { json: !yaml }
    }

    fn escapes(&self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        if !self.json || site.style != ScalarStyle::SingleQuoted || !site.text.contains('\\') {
            return Ok(());
        }
        Err(Refusal {
            code: "gateway.assembled.single-quoted-escape".to_owned(),
            message: "the file name does not end in .yaml or .yml, so Envoy reads the file as \
                      JSON, where a backslash in single quotes starts an escape: this check \
                      reads it as text"
                .to_owned(),
            suggested_action: "Write the text in double quotes, with each backslash doubled."
                .to_owned(),
        })
    }
}

impl ScalarHook for EnvoyReading {
    fn key(&mut self, site: &ScalarSite<'_>) -> Result<(), Refusal> {
        self.escapes(site)?;
        let Some((_, ancestors)) = site.keys.split_last() else {
            return Ok(());
        };
        // A key is read before the `@type` beside it, so the formats of a file
        // access log go by name here.
        let data = |keys: &[&str]| {
            holds_data(keys)
                || matches!(keys, [.., "typed_config", inner] if FILE_LOG_FORMATS.contains(inner))
        };
        let free = (1..=ancestors.len()).any(|end| data(&ancestors[..end]))
            || matches!(ancestors, [.., outer, inner] if NAMED.contains(&(*outer, *inner)));
        if free || !site.text.bytes().any(|byte| byte.is_ascii_uppercase()) {
            return Ok(());
        }
        Err(Refusal {
            code: "gateway.assembled.field-name".to_owned(),
            message: "this key holds an upper-case letter: Envoy also reads a field by its \
                      lowerCamelCase name, and this check reads only snake_case names"
                .to_owned(),
            suggested_action: "Write the field's snake_case name, or write a name of your own \
                               in lower case."
                .to_owned(),
        })
    }

    fn value(&mut self, site: &ScalarSite<'_>) -> Result<Option<String>, Refusal> {
        self.escapes(site)?;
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
    /// The Session clusters, in generation order; for a standalone file, the
    /// upstream clusters after them.
    clusters: Vec<Value>,
    /// The Session clusters without the upstreams.
    session_clusters: Vec<Value>,
    /// Every address and port a Session listener is reached at, as the
    /// gateway block and the runtime listeners write them, normalised by
    /// [`endpoint_host`].
    session_endpoints: Vec<(String, u64)>,
    /// The private check listeners, which may answer with credentials.
    private_listeners: Vec<PrivateListener>,
    /// The host's own filters the generated routes switch off.
    host_filters: Vec<String>,
    /// The host filters some generated route keeps on.
    kept: Vec<String>,
    /// The path matches the generated routes serve, `/session/` included.
    paths: Vec<(PageMatch, String)>,
    /// The clusters only generated routes may reach: every module and page
    /// upstream and the service's own.
    protected: Vec<String>,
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
    public_routes: bool,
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
                    (PageMatch::Prefix, module.prefix.clone()),
                    route_upstream(module.upstream.as_ref()),
                )
            })
            .chain(config.pages.iter().map(|page| {
                (
                    (page.match_mode, page.prefix.clone()),
                    route_upstream(page.upstream.as_ref()),
                )
            }))
            .chain(
                config
                    .functions()
                    .iter()
                    .map(|function| ((PageMatch::Prefix, function.prefix()), None)),
            );
        let clusters = items(fragment("clusters.yaml")?);
        let mut kept = Vec::new();
        let mut paths = vec![(PageMatch::Prefix, SESSION_PREFIX.to_owned())];
        // With a function, the generated route for a path no function holds
        // serves the whole of the functions' prefix.
        if !config.functions().is_empty() {
            paths.push((PageMatch::Prefix, FUNCTIONS_PREFIX.to_owned()));
        }
        if config.has_machine_door() {
            paths.push((PageMatch::Prefix, MACHINE_FUNCTIONS_PREFIX.to_owned()));
        }
        if config.has_webhook_door() {
            paths.push((
                PageMatch::Prefix,
                WEBHOOK_FUNCTIONS_PREFIX.trim_end_matches('/').to_owned(),
            ));
        }
        let mut protected: Vec<String> = clusters
            .iter()
            .map(|cluster| name_of(cluster).to_owned())
            .collect();
        for (path, upstream) in upstreams {
            paths.push(path);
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
            paths,
            protected,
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
            public_routes: config.pages.iter().any(|page| page.public)
                || config
                    .functions()
                    .iter()
                    .any(crate::config::FunctionConfig::is_public),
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
            service.pass_check_port.map(|port| port.get()),
            service.machine_check_port.map(|port| port.get()),
            service.webhook_check_port.map(|port| port.get()),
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
        config.pass_check_listener.map(|bind| bind.0),
        config.machine_check_listener.map(|bind| bind.0),
        config.webhook_check_listener.map(|bind| bind.0),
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

/// A private listener, a check listener on the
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
            .pass_check_port
            .map(|port| port.get())
            .zip(config.pass_check_listener.map(|bind| bind.0)),
        service
            .machine_check_port
            .map(|port| port.get())
            .zip(config.machine_check_listener.map(|bind| bind.0)),
        service
            .webhook_check_port
            .map(|port| port.get())
            .zip(config.webhook_check_listener.map(|bind| bind.0)),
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
        .chain(config.pass_check_listener.map(|bind| bind.0))
        .chain(config.machine_check_listener.map(|bind| bind.0))
        .chain(config.webhook_check_listener.map(|bind| bind.0))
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
    if let Some(tls) = tls {
        let certificate = checked_tls_path(tls.certificate)?;
        let key = checked_tls_path(tls.key)?;
        document["static_resources"]["listeners"][0]["filter_chains"][0]["transport_socket"] = json!({
            "name": "envoy.transport_sockets.tls",
            "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext",
                "common_tls_context": {
                    "alpn_protocols": ["h2", "http/1.1"],
                    // Offer the hybrid post-quantum group first, with classical fallbacks.
                    "tls_params": {
                        "tls_minimum_protocol_version": "TLSv1_2",
                        "ecdh_curves": ["X25519MLKEM768", "X25519", "P-256"],
                    },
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
    let pass = config.pass_check_listener.map(|bind| bind.0);
    let review = config.review_check_listener.map(|bind| bind.0);
    let machine = config.machine_check_listener.map(|bind| bind.0);
    let webhook = config.webhook_check_listener.map(|bind| bind.0);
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
        || pass.map(|bind| u32::from(bind.port()))
            != gateway.service.pass_check_port.map(|port| port.get())
    {
        return Err(standalone_refusal(
            "Match the gateway's Session sockets to the runtime listeners.",
        ));
    }
    let mut sockets = BTreeSet::new();
    for socket in [ingress, public, check]
        .into_iter()
        .chain(pass)
        .chain(machine)
        .chain(webhook)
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
        PASS_CLUSTER,
        MACHINE_CLUSTER,
        WEBHOOK_CLUSTER,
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
    verify_assembled_with_door_ports(runtime_config, assembled, posture, None, None)
}

/// Verify the assembly and any internal door ports selected by the deployment.
pub fn verify_assembled_with_door_ports(
    runtime_config: &Path,
    assembled: &Path,
    posture: DeclaredPosture,
    functions: Option<u16>,
    review: Option<u16>,
) -> Result<PostureReport, GatewayError> {
    use crate::config::AddressForm;

    let loaded = load_gateway_config(runtime_config, posture, false, true)?;
    for (field, address, expected) in [
        (
            "gateway.internalDoors.functions",
            loaded.config.internal_door(),
            functions,
        ),
        (
            "gateway.internalDoors.review",
            loaded.config.review_door(),
            review,
        ),
    ] {
        if let Some(expected) = expected {
            if !matches!(address.map(GatewayAddress::form), Some(AddressForm::Socket(_, port)) if port == expected)
            {
                return Err(standalone_refusal(format!(
                    "{field} must listen on TCP port {expected} for this deployment."
                )));
            }
        }
    }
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
    if !module.direct_browser_access {
        return Err(standalone_refusal(
            "Select a BReg module that allows direct browser access.",
        ));
    }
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
        || config
            .pages
            .iter()
            .any(|page| page_overlaps_prefix(page, &module.prefix))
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
        config
            .modules
            .iter()
            .any(|module| page_overlaps_prefix(page, &module.prefix))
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
            let admitted: Vec<_> = sign_ins
                .iter()
                .filter(|id| module.admits_browser(id))
                .collect();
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
        .map(|page| {
            let mut item = match &page.sign_in {
                Some(kind) => json!({"prefix": page.prefix, "signIn": kind.as_str()}),
                None => json!({"prefix": page.prefix, "public": true}),
            };
            if page.match_mode == PageMatch::Exact {
                item["match"] = json!(page.match_mode);
            }
            item
        })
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
            let mut route = json!({
                "id": function.id.as_str(),
                "prefix": function.prefix(),
                "signIns": callers,
                "modules": modules,
            });
            if function.is_public() {
                route["public"] = json!(true);
            }
            route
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
    let mut reading = EnvoyReading::of(assembled);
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
    list_shapes(document, &mut findings);
    unseen_members(document, &[], &mut findings);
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
    credential_logs(document, &mut findings);
    if expected.internal_listener.is_some() || expected.review_listener.is_some() {
        refused_extensions(expected, document, &[], "", &mut findings);
    }
    let managers = listener_managers(expected, document, &mut findings);
    stray_managers(document, &[], &managers, &mut findings);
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
        if credential_tracing(manager) {
            findings.push(format!(
                "{place}: tracing references a credential header or an input other than correlation"
            ));
        }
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
        let place = format!("listener {}", name_of(listener));
        for address in &addresses {
            check_number(address, "port_value", &place, findings);
        }
        let mut pipes = Vec::new();
        pipe_paths(listener.get("address").unwrap_or(&Value::Null), &mut pipes);
        pipe_paths(
            listener.get("additional_addresses").unwrap_or(&Value::Null),
            &mut pipes,
        );
        let shared = match door.socket_addr() {
            Some(bind) => addresses.iter().any(|address| {
                let port = address.get("port_value").and_then(whole_number);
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
/// second cluster pointed at a private check listener. The Session clusters are
/// as generated, and no other cluster has an
/// endpoint at a Session listener's address and port or picks its endpoints
/// where this check cannot see them. At a private Session listener's port,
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
        // Pin the function host cluster above and check its endpoint as an
        // upstream. Only clusters that actually serve Session are exempt.
        if name != FUNCTIONS_CLUSTER && expected.is_session_cluster(name) {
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
        for address in &addresses {
            check_number(address, "port_value", &format!("cluster {name}"), findings);
        }
        if addresses.iter().any(|address| {
            let host = text(address, "address").unwrap_or_default();
            let port = address.get("port_value").and_then(whole_number);
            port.is_some_and(|port| {
                expected
                    .private_listeners
                    .iter()
                    .any(|listener| listener.could_be(host, port))
            })
        }) {
            findings.push(format!(
                "cluster {name} has an endpoint that could be a private Session listener, or the internal listener: a name, a loopback or unspecified address, \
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
            let port = address.get("port_value").and_then(whole_number);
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
    let kind = cluster.get("type")?;
    let is = |name: &str, number: u64| {
        kind.as_str()
            .is_some_and(|kind| kind.eq_ignore_ascii_case(name))
            || whole_number(kind) == Some(number)
    };
    if is("EDS", 3) {
        Some("takes its endpoints from EDS")
    } else if is("ORIGINAL_DST", 4) {
        Some("sends to the request's original destination (ORIGINAL_DST)")
    } else {
        None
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
fn unseen_members(value: &Value, keys: &[&str], findings: &mut Vec<String>) {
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
            }
            for (_, keys, child) in configured(keys, map) {
                unseen_members(child, &keys, findings);
            }
        }
        Value::Array(items) => {
            for item in items {
                unseen_members(item, &inside(keys, LIST_ENTRY), findings);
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
    expected: &Expected,
    document: &'a Value,
    findings: &mut Vec<String>,
) -> Vec<(String, &'a Value)> {
    let listeners = document
        .get("static_resources")
        .map_or(&[][..], |resources| array(resources, "listeners"));
    let mut managers = Vec::new();
    for listener in listeners {
        let place = format!("listener {}", name_of(listener));
        let first_manager = managers.len();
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
        // Listener access logs apply to the connection across its filter chains.
        if expected.public_routes
            && listener.get("access_log").is_some_and(|logs| {
                !logs.is_null() && logs.as_array().is_none_or(|entries| !entries.is_empty())
            })
            && managers[first_manager..]
                .iter()
                .any(|(_, manager)| can_serve(manager, &expected.authority))
        {
            findings.push(format!(
                "{place}: remove its top-level access_log, which can record public routes"
            ));
        }
    }
    managers
}

/// A finding for every connection manager or HTTP filter chain outside a
/// listener's filter chains, where this check does not follow it, and for
/// every router's `upstream_http_filters`, which run on the requests a router
/// sends whatever the route.
fn stray_managers(
    value: &Value,
    keys: &[&str],
    managers: &[(String, &Value)],
    findings: &mut Vec<String>,
) {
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
            for (_, keys, child) in configured(keys, map) {
                stray_managers(child, &keys, managers, findings);
            }
        }
        Value::Array(items) => {
            for item in items {
                stray_managers(item, &inside(keys, LIST_ENTRY), managers, findings);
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

/// Refuses a member that is not a list where Envoy's field is one, or a list
/// with an entry that `valid` refuses. Envoy reads null as an empty list.
fn check_list(
    value: &Value,
    member: &str,
    place: &str,
    entry_type: &str,
    valid: impl Fn(&Value) -> bool,
    findings: &mut Vec<String>,
) {
    if value.get(member).is_some_and(|list| {
        !list.is_null()
            && list
                .as_array()
                .is_none_or(|entries| !entries.iter().all(valid))
    }) {
        findings.push(format!(
            "{place}: {member} must be a list of {entry_type}: write a list, also for one entry"
        ));
    }
}

/// The lists between the file's root and the route configurations that this
/// check reads with [`array`], which gives nothing for any other value.
/// [`verify_route_shapes`] does the same for a route configuration.
fn list_shapes(document: &Value, findings: &mut Vec<String>) {
    let mut objects = |value: &Value, member: &str, place: &str| {
        check_list(value, member, place, "objects", Value::is_object, findings);
    };
    let resources = document.get("static_resources").unwrap_or(&Value::Null);
    for member in ["listeners", "clusters"] {
        objects(resources, member, "static_resources");
    }
    let runtime = document.get("layered_runtime").unwrap_or(&Value::Null);
    objects(runtime, "layers", "layered_runtime");
    for listener in array(resources, "listeners") {
        let place = format!("listener {}", name_of(listener));
        objects(listener, "filter_chains", &place);
        for chain in filter_chains(listener) {
            objects(chain, "filters", &format!("{place}, filter chain"));
            for manager in array(chain, "filters")
                .iter()
                .filter_map(|filter| filter.get("typed_config"))
            {
                for member in ["http_filters", "access_log", "upgrade_configs"] {
                    objects(manager, member, &place);
                }
                if let Some(reply) = manager.get("local_reply_config") {
                    objects(reply, "mappers", &format!("{place}, local_reply_config"));
                }
            }
        }
    }
}

/// Refuses mirror policies of a route level that are not a list.
fn mirror_shapes(value: &Value, place: &str, findings: &mut Vec<String>) {
    check_list(
        value,
        "request_mirror_policies",
        place,
        "objects",
        Value::is_object,
        findings,
    );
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
    mirror_shapes(configuration, &place, findings);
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
        mirror_shapes(host, &place, findings);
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
            mirror_shapes(action, &place, findings);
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

/// Whether a member is true. Envoy also reads a boolean from a text, and
/// refuses a text that is neither a true nor a false word.
fn truthy(value: Option<&Value>) -> bool {
    match value {
        Some(Value::Bool(value)) => *value,
        Some(Value::String(text)) => !["false", "f", "no", "n", "0"]
            .iter()
            .any(|word| text.eq_ignore_ascii_case(word)),
        _ => false,
    }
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
                    if log_can_read_credentials(child, key) {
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

/// Tracing applies to both the manager and routes. Envoy merges route tags
/// with the manager tags, and both scopes can format span names.
fn credential_tracing(manager: &Value) -> bool {
    let routes = array(&manager["route_config"], "virtual_hosts")
        .iter()
        .flat_map(|host| array(host, "routes"));
    std::iter::once(manager)
        .chain(routes)
        .filter_map(|entry| entry.get("tracing"))
        .any(|tracing| {
            tracing.as_object().is_none_or(|members| {
                members.iter().any(|(key, value)| match key.as_str() {
                    "operation" | "upstream_operation" => {
                        !value.as_str().is_some_and(correlation_format)
                    }
                    "custom_tags" => !value
                        .as_array()
                        .is_some_and(|tags| tags.iter().all(correlation_tag)),
                    "client_sampling"
                    | "random_sampling"
                    | "overall_sampling"
                    | "verbose"
                    | "max_path_tag_length"
                    | "provider"
                    | "spawn_upstream_span"
                    | "no_context_propagation" => false,
                    _ => true,
                })
            })
        })
}

fn correlation_tag(tag: &Value) -> bool {
    tag.as_object().is_some_and(|fields| {
        fields.len() == 2
            && text(tag, "tag").is_some()
            && (tag
                .get("literal")
                .and_then(|literal| text(literal, "value"))
                .is_some()
                || text(tag, "value").is_some_and(correlation_format)
                || tag
                    .get("request_header")
                    .and_then(|header| text(header, "name"))
                    .is_some_and(correlation_header))
    })
}

fn correlation_header(header: &str) -> bool {
    [
        "x-request-id",
        "x-correlation-id",
        "traceparent",
        "registry-call-id",
    ]
    .iter()
    .any(|allowed| header.eq_ignore_ascii_case(allowed))
}

fn correlation_format(format: &str) -> bool {
    let mut parts = format.split('%');
    parts.next();
    while let Some(command) = parts.next() {
        if parts.next().is_none() {
            return false;
        }
        if !matches!(command, "" | "TRACE_ID" | "SPAN_ID")
            && !command
                .strip_prefix("REQ(")
                .and_then(|header| header.strip_suffix(')'))
                .is_some_and(correlation_header)
        {
            return false;
        }
    }
    true
}

fn log_can_read_credentials(value: &Value, member: &str) -> bool {
    let reads = |format: &str| {
        CREDENTIAL_HEADERS.contains(&format.to_ascii_lowercase().as_str())
            || formats_credential(format)
    };
    match value {
        Value::String(format) => reads(format),
        Value::Array(items) => items
            .iter()
            .any(|item| log_can_read_credentials(item, LIST_ENTRY)),
        Value::Object(map) => map.iter().any(|(key, value)| {
            // A JSON format's text is written out as given: only a command
            // operator in it reads anything. A literal that names a header,
            // such as the door value `cookie`, reads nothing.
            if is_json_format(map, member, key) {
                return any_text(value, &formats_credential);
            }
            (key == "text_format_source" && text(value, "inline_string").is_none())
                || (key == "formatters" && unnamed_formatters(value))
                || log_can_read_credentials(value, key)
        }),
        _ => false,
    }
}

/// Whether the member `key` of `map` is a JSON format: an output object whose
/// keys are only labels. `member` is the member that holds `map`.
fn is_json_format(map: &serde_json::Map<String, Value>, member: &str, key: &str) -> bool {
    (key == "json_format" && PLAIN_DATA.contains(&(member, key))) || is_file_log_format(map, key)
}

/// Whether the member `key` of `map` is a file access log's own JSON format.
fn is_file_log_format(map: &serde_json::Map<String, Value>, key: &str) -> bool {
    FILE_LOG_FORMATS.contains(&key)
        && map.get("@type").and_then(Value::as_str) == Some(FILE_LOG_TYPE)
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
    copies_credential_in(value, "")
}

/// [`copies_credential`] for the value of the member `member`.
fn copies_credential_in(value: &Value, member: &str) -> bool {
    match value {
        Value::String(text) => formats_credential(text),
        Value::Array(items) => items
            .iter()
            .any(|item| copies_credential_in(item, LIST_ENTRY)),
        Value::Object(map) => map.iter().any(|(key, child)| {
            if is_json_format(map, member, key) {
                return any_text(child, &formats_credential);
            }
            key == "raw_value"
                || (key == "text_format_source" && text(child, "inline_string").is_none())
                || (key == "formatters" && unnamed_formatters(child))
                || copies_credential_in(child, key)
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

fn page_overlaps_prefix(page: &PageConfig, prefix: &str) -> bool {
    lies_under(&page.prefix, prefix)
        || (page.match_mode == PageMatch::Prefix && lies_under(prefix, &page.prefix))
}

fn verify_manager(expected: &Expected, manager: &Value, findings: &mut Vec<String>) {
    verify_chain(expected, manager, findings);
    if expected.public_routes {
        if array(manager, "access_log")
            .iter()
            .any(|log| !expected.access_log.contains(log))
            || mentions(manager, "upstream_log")
        {
            findings.push(
                "a manager serving public routes may use only the generated Session access logs, which exclude public requests"
                    .to_owned(),
            );
        }
        if manager.get("tracing").is_some() {
            findings.push(
                "a manager serving public routes must have request tracing disabled".to_owned(),
            );
        }
    }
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
        if added_headers(mapper, "headers_to_add")
            .iter()
            .any(|header| header == FUNCTION_OUTCOME_HEADER)
        {
            findings.push(format!(
                "local reply mapper {index} adds {FUNCTION_OUTCOME_HEADER}, which only the function binding or a generated mapper may set"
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
        check_number(mapper, "status_code", &place, findings);
        if mapper
            .get("status_code")
            .and_then(whole_number)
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
        .is_some_and(|format| copies_credential_in(format, "body_format"))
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
    verify_routes(expected, configuration, findings);
}

/// The clusters of private listeners that may answer with credentials and
/// trust the gateway to hold the generated
/// routes in front of them.
const PRIVATE_CLUSTERS: [&str; 5] = [
    CHECK_CLUSTER,
    PASS_CLUSTER,
    REVIEW_CLUSTER,
    MACHINE_CLUSTER,
    WEBHOOK_CLUSTER,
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

/// Why an extension of type `kind` may not appear alongside a private door.
fn refused_extension(kind: &str) -> Option<&'static str> {
    if runs_code(kind) {
        Some(
            "runs code (Lua, Wasm, Go or a dynamic module) this check cannot read, and could \
             call a private Session cluster or read a credential unseen",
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

/// With a review door or function, a finding for every typed configuration
/// anywhere in the file, wrapped or not, whose type runs code or taps traffic. Envoy
/// shares its clusters across listeners, loggers and extensions, so such code
/// could call a private Session cluster, or read a credential, without
/// naming either where this check reads, and a tap writes credentials out
/// whatever its configuration names. The generated filters, as generated,
/// are exempt, and so is a per-route configuration that only switches its
/// filter off, as the generated routes write for the cookie strip. An `@type`
/// inside plain data configures nothing. `keys` lead to `value`.
fn refused_extensions(
    expected: &Expected,
    value: &Value,
    keys: &[&str],
    place: &str,
    findings: &mut Vec<String>,
) {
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
                        "{place} is {kind}, which {reason}: with a review door or a function \
                         nothing in the file may"
                    ));
                    return;
                }
            }
            for (key, keys, child) in configured(keys, map) {
                let inner = if place.is_empty() {
                    key.clone()
                } else {
                    format!("{place}.{key}")
                };
                refused_extensions(expected, child, &keys, &inner, findings);
            }
        }
        Value::Array(items) => {
            for (index, item) in items.iter().enumerate() {
                let label = text(item, "name").map_or_else(|| index.to_string(), str::to_owned);
                refused_extensions(
                    expected,
                    item,
                    &inside(keys, LIST_ENTRY),
                    &format!("{place}[{label}]"),
                    findings,
                );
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
/// route configuration, that names a private Session cluster: the host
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

/// The check and the router must judge the same path. A connection manager
/// preserves its spelling or rejects escaped slashes before routing it.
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
                 checks read the path as the caller sent it"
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
/// does, but nothing in it may name a private Session cluster. These
/// listeners may answer with credentials and trust the gateway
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
                         ({member}), so this check cannot see whether it reaches a private \
                         Session listener",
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
        if expected.kept.iter().any(|kept| kept == name) {
            if mentions(typed, AUTHORIZATION_HEADER) || mentions(typed, SOURCE_PROFILE_HEADER) {
                findings.push(format!(
                    "the host filter {name}, which a generated route keeps, names authorization or the source profile"
                ));
            }
            if let Some(header) = mentioned_call_context_header(typed) {
                findings.push(format!(
                    "the host filter {name}, which a generated route keeps, names {header}"
                ));
            }
            if mentions(typed, FUNCTION_OUTCOME_HEADER) {
                findings.push(format!(
                    "the host filter {name}, which a generated route keeps, names {FUNCTION_OUTCOME_HEADER}"
                ));
            }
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
        if above_generated || kept.iter().any(|kept| kept == name) {
            if mentions(config, AUTHORIZATION_HEADER) || mentions(config, SOURCE_PROFILE_HEADER) {
                refuse(
                    "names authorization or the source profile, where it applies to a generated \
                     route",
                );
            }
            if let Some(header) = mentioned_call_context_header(config) {
                refuse(&format!(
                    "names {header}, where it applies to a generated route"
                ));
            }
            if mentions(config, FUNCTION_OUTCOME_HEADER) {
                refuse(&format!(
                    "references {FUNCTION_OUTCOME_HEADER}, where it applies to a generated route"
                ));
            }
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
        // the bearer in `authorization`.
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
            if CALL_CONTEXT_HEADERS.contains(&header.as_str()) {
                findings.push(format!(
                    "{place} adds the {header} request header above the generated routes, \
                     which would replace or add a call-context header on them"
                ));
            }
            if header == FUNCTION_OUTCOME_HEADER {
                findings.push(format!(
                    "{place} adds the {header} request header above the generated routes"
                ));
            }
        }
        for header in [AUTHORIZATION_HEADER, SOURCE_AUTHORIZATION_HEADER]
            .into_iter()
            .chain(CALL_CONTEXT_HEADERS)
        {
            if names_header(value.get("request_headers_to_remove"), header) {
                findings.push(format!(
                    "{place} removes the {header} request header above the generated routes"
                ));
            }
        }
        // The check reads these inside the filter chain, before route
        // header changes apply.
        let added = added_headers(value, "request_headers_to_add");
        for header in [ORIGIN_HEADER, FETCH_SITE_HEADER, CLIENT_HEADER] {
            if names_header(value.get("request_headers_to_remove"), header)
                || added.iter().any(|added| added == header)
            {
                findings.push(format!(
                    "{place} adds or removes the {header} request header above the generated \
                     routes"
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
/// to the browser.
/// With a function, nothing above the routes removes, replaces or weakens the
/// headers the function route seals its host's answers with.
fn answer_rules(value: &Value, place: &str, functions: bool, findings: &mut Vec<String>) {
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
    }
    if functions {
        for entry in array(value, "response_headers_to_add") {
            let header = entry.get("header").unwrap_or(&Value::Null);
            let key = text(header, "key").unwrap_or("").to_ascii_lowercase();
            if key == FUNCTION_OUTCOME_HEADER {
                findings.push(format!(
                    "{place} adds the response header {key}, which the function binding sets"
                ));
            }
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
        if names_header(
            value.get("response_headers_to_remove"),
            FUNCTION_OUTCOME_HEADER,
        ) {
            findings.push(format!(
                "{place} removes the response header {FUNCTION_OUTCOME_HEADER}, which the function binding sets"
            ));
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
}

fn verify_routes(expected: &Expected, configuration: &Value, findings: &mut Vec<String>) {
    let configuration_name = name_of(configuration);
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
        functions,
        findings,
    );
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
                functions,
                findings,
            );
        }
        let above_removes =
            configuration_removes || names_marker(host.get("response_headers_to_remove"));
        let routes = array(host, "routes");
        let mut first_host_route = 0;
        if generated {
            if above_removes {
                // The public routes keep the marker on
                // the service's own answers.
                for route in expected
                    .routes
                    .iter()
                    .filter(|route| !names_marker(route.get("response_headers_to_remove")))
                {
                    findings.push(format!(
                        "route {} is a public session route and loses the answer marker to a removal on virtual \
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
    let Some((field, path)) = ["prefix", "path", "path_separated_prefix"]
        .into_iter()
        .find_map(|key| text(matcher, key).map(|path| (key, path)))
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
    } else if let Some((mode, matched)) = expected.paths.iter().find(|(mode, matched)| {
        match mode {
            PageMatch::Prefix => lies_under(path, matched),
            PageMatch::Exact => {
                // A host prefix can name the start of the query string.
                let path = if field == "prefix" {
                    path.split_once('?').map_or(path, |(path, _)| path)
                } else {
                    path
                };
                mode.holds(matched, path)
            }
        }
    }) {
        let label = match mode {
            PageMatch::Prefix => "under the generated prefix",
            PageMatch::Exact => "at the generated exact path",
        };
        findings.push(format!(
            "{place} matches a path {label} {}, which only the generated route serves",
            quoted(matched)
        ));
    }
}

/// A whole number as Envoy reads one: a number, or a text that holds one, also
/// with an exponent or a fraction of zero. Envoy reads more forms, which give
/// none here: [`check_number`] refuses them.
fn whole_number(value: &Value) -> Option<u64> {
    let whole = |number: f64| {
        (number.fract() == 0.0 && (0.0..=f64::from(u32::MAX)).contains(&number))
            .then_some(number as u64)
    };
    match value {
        Value::Number(number) => number.as_u64().or_else(|| number.as_f64().and_then(whole)),
        Value::String(text) => {
            let text = text.trim();
            text.parse()
                .ok()
                .or_else(|| text.parse().ok().and_then(whole))
        }
        _ => None,
    }
}

/// Refuses a number member that [`whole_number`] cannot read. Envoy reads null
/// as an absent member.
fn check_number(value: &Value, member: &str, place: &str, findings: &mut Vec<String>) {
    if value
        .get(member)
        .is_some_and(|number| !number.is_null() && whole_number(number).is_none())
    {
        findings.push(format!(
            "{place}: {member} is not a whole number this check reads: write it in decimal digits"
        ));
    }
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
            .and_then(whole_number)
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
                        if let Some(reply) = route.get("direct_response") {
                            let place =
                                format!("route {} of virtual host {host_name}", name_of(route));
                            check_number(reply, "status", &place, findings);
                        }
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
    use crate::gateway::tests::{
        files, fragment_of, functions_fixture_text, public_fixture_text, sequence,
        with_hashed_assets, FIXTURE, MACHINE_FIXTURE,
    };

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
            socket_door_refuses(&document, "could be a private Session listener");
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
    fn the_assembly_cannot_change_the_function_outcome_header() {
        let header = "Registry-Function-Outcome";
        for (member, value) in [
            ("response_headers_to_remove", json!([header])),
            (
                "response_headers_to_add",
                json!([{"header": {"key": header, "value": "unknown"}}]),
            ),
            (
                "request_headers_to_add",
                json!([{"header": {"key": header, "value": "unknown"}}]),
            ),
        ] {
            let mut document = assembled_from(&functions_fixture_text());
            manager(&mut document)["route_config"][member] = value.clone();
            function_refuses(&document, "registry-function-outcome");
            let mut document = assembled_from(&functions_fixture_text());
            virtual_hosts_of(&mut document)[0][member] = value;
            function_refuses(&document, "registry-function-outcome");
        }

        let mut document = assembled_from(&functions_fixture_text());
        manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("local reply mappers")
            .push(json!({
                "filter": {"status_code_filter": {"comparison": {"op": "EQ", "value": {"default_value": 409}}}},
                "headers_to_add": [{"header": {"key": header, "value": "unknown"}}],
            }));
        function_refuses(&document, "registry-function-outcome");
    }

    #[test]
    fn the_verifier_pins_the_direction_of_function_outcome_stripping() {
        for (from, to) in [
            ("  headers:remove(function_outcome_header)\n", ""),
            (
                "function envoy_on_response(handle)\n",
                "function envoy_on_response(handle)\n  handle:headers():remove(function_outcome_header)\n",
            ),
        ] {
            let mut document = assembled_from(&functions_fixture_text());
            let head = chain(&mut document)
                .iter_mut()
                .find(|filter| name_of(filter) == SOURCE_STRIP_FILTER)
                .expect("the generated head filter");
            let script = &mut head["typed_config"]["default_source_code"]["inline_string"];
            let original = script.as_str().expect("the generated Lua");
            let tampered = original.replacen(from, to, 1);
            assert_ne!(tampered, original);
            *script = json!(tampered);
            function_refuses(&document, SOURCE_STRIP_FILTER);
        }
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

    #[test]
    fn public_routes_refuse_a_host_log_without_the_public_exclusion() {
        let runtime = public_fixture_text();
        let mut document = assembled_from(&runtime);
        verified_against(&runtime, &document).expect("a public assembly uses the generated logs");
        manager(&mut document)["access_log"][0]
            .as_object_mut()
            .unwrap()
            .remove("filter");
        let Err(GatewayError::Assembled(findings)) = verified_against(&runtime, &document) else {
            panic!("a public assembly cannot log individual public requests");
        };
        assert!(findings
            .iter()
            .any(|finding| finding.contains("exclude public requests")));
    }

    #[test]
    fn public_routes_refuse_listener_access_logs_including_on_the_default_chain() {
        let runtime = public_fixture_text();
        for default_chain in [false, true] {
            let mut document = assembled_from(&runtime);
            let main = &mut listeners(&mut document)[0];
            if default_chain {
                let chain = main["filter_chains"][0].take();
                main["filter_chains"] = json!([]);
                main["default_filter_chain"] = chain;
            }
            for none in [json!([]), Value::Null] {
                listeners(&mut document)[0]["access_log"] = none;
                verified_against(&runtime, &document)
                    .expect("the public listener has no access logs");
            }

            listeners(&mut document)[0]["access_log"] =
                file_log(json!({"text_format": "%RESPONSE_CODE%"}));
            let Err(GatewayError::Assembled(findings)) = verified_against(&runtime, &document)
            else {
                panic!("a listener serving public routes accepted a listener access log");
            };
            assert!(findings.iter().any(|finding| finding.contains(
                "listener main: remove its top-level access_log, which can record public routes"
            )));
        }
    }

    #[test]
    fn listener_access_logs_pass_on_signed_only_and_independent_listeners() {
        let log = file_log(json!({"text_format": "%RESPONSE_CODE%"}));
        let signed_runtime = functions_fixture_text();
        let mut signed = assembled_from(&signed_runtime);
        listeners(&mut signed)[0]["access_log"] = log.clone();
        verified_against(&signed_runtime, &signed).expect("a signed-only listener can log");

        let public_runtime = public_fixture_text();
        let mut public = assembled_from(&public_runtime);
        let mut unrelated = listener(
            "documents",
            json!(["documents.internal"]),
            json!([{"name": "direct", "match": {"prefix": "/"}, "route": {"cluster": "documents"}}]),
        );
        unrelated["access_log"] = log;
        listeners(&mut public).push(unrelated);
        verified_against(&public_runtime, &public).expect("an independent listener can log");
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
    fn an_assembly_with_a_hashed_asset_route_verifies_and_keeps_its_header() {
        let runtime = with_hashed_assets(FIXTURE, "/apply/", "/apply/assets/");
        let document = assembled_from(&runtime);
        for posture in [TEST_PRODUCTION, DEVELOPMENT] {
            verify_with_posture(&runtime, &document, posture).expect("the generated asset route");
        }
        // A host cannot set the long-lived header on every answer, widen it
        // to shared caches, or drop the metadata that limits it to a 200.
        for (member, value) in [
            (
                "/response_headers_to_add/0/header/value",
                json!("private, max-age=31536000, immutable"),
            ),
            (
                "/response_headers_to_add/0/header/value",
                json!("public, max-age=31536000, immutable"),
            ),
            (
                "/metadata/filter_metadata/registry-session.strip-source-authorization/hashed_assets",
                json!(false),
            ),
        ] {
            let mut changed = document.clone();
            *route(&mut changed, "hashed-assets-apply-assets")
                .pointer_mut(member)
                .unwrap_or_else(|| panic!("{member}")) = value;
            verified_against(&runtime, &changed).expect_err("a changed asset route is refused");
        }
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

    #[test]
    fn tracing_refuses_credential_tags_and_opaque_formats() {
        for header in CREDENTIAL_HEADERS {
            let mut document = assembled();
            manager(&mut document)["tracing"] = json!({
                "custom_tags": [{"tag": "fixture", "request_header": {"name": header.to_ascii_uppercase()}}]
            });
            refuses(&document, "tracing references a credential");
        }
        for (field, value) in [
            ("operation", "%REQ(authorization)%"),
            ("upstream_operation", "%REQ(registry-call-pass)%"),
            ("operation", "%CEL('fixture')%"),
        ] {
            let mut document = assembled();
            host_routes(&mut document)[0]["tracing"][field] = json!(value);
            refuses(&document, "tracing references a credential");
        }
        let mut document = assembled();
        host_routes(&mut document)[0]["tracing"]["custom_tags"] = json!([
            {"tag": "fixture", "environment": {"name": "TRACE_TEST_ONLY"}}
        ]);
        refuses(&document, "tracing references a credential");
    }

    #[test]
    fn correlation_only_tracing_passes() {
        let mut document = assembled();
        manager(&mut document)["tracing"] = json!({
            "custom_tags": [{"tag": "request", "request_header": {"name": "X-Request-Id"}}],
            "operation": "gateway %REQ(x-request-id)%"
        });
        let mut route = marker_removing_route("correlated", json!({"prefix": "/other/"}));
        route["tracing"] = json!({
            "custom_tags": [{"tag": "trace", "value": "%REQ(traceparent)%"}],
            "upstream_operation": "product %REQ(registry-call-id)%"
        });
        host_routes(&mut document).push(route);
        verified_against(FIXTURE, &document).expect("correlation tracing passes");
    }

    // Additional assembly checks with the review door configured.

    fn review_text() -> String {
        include_str!("../../tests/gateway/runtime-review.yaml").to_owned()
    }

    fn review_findings(document: &Value) -> Vec<String> {
        match verified_against(&review_text(), document) {
            Err(GatewayError::Assembled(findings)) => findings,
            other => panic!("expected findings, got {other:?}"),
        }
    }

    fn review_refuses(document: &Value, needle: &str) {
        let found = review_findings(document);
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

    #[test]
    fn no_level_above_the_generated_routes_changes_a_header_the_check_reads() {
        for runtime in [FIXTURE.to_owned(), review_text()] {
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
    fn even_a_generated_function_host_cluster_cannot_reach_a_session_listener() {
        let mut config = crate::config::tests::load(&review_text()).expect("review fixture");
        for address in ["10.0.0.5:8120", "127.0.0.1:8124", "127.0.0.1:8125"] {
            // Exercise the cluster check independently of the runtime-file check.
            config
                .gateway
                .as_mut()
                .unwrap()
                .function_host
                .as_mut()
                .unwrap()
                .address = GatewayAddress::new(address).unwrap();
            let expected = Expected::new(&config).expect("expected fragments");
            let document = json!({"static_resources": {"clusters": expected.clusters}});
            let mut findings = Vec::new();
            verify_clusters(&expected, &document, &mut findings);
            assert!(
                findings
                    .iter()
                    .any(|finding| finding.contains(FUNCTIONS_CLUSTER)
                        && finding.contains("Session listener")),
                "{address}: {findings:?}"
            );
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
            (review_text(), "registry-session", 8125),
            (review_text(), "127.0.0.1", 8125),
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
        let mut document = assembled_from(&review_text());
        clusters_of(&mut document).push(endpoint_cluster("side", "registry-session", 9000));
        clusters_of(&mut document).push(endpoint_cluster("other", "10.0.0.6", 8125));
        verified_against(&review_text(), &document).expect("other endpoints pass");
    }

    #[test]
    fn an_ipv4_mapped_unspecified_bind_is_a_wildcard_listener() {
        // The runtime file refuses this bind for the check listener, so it is
        // set on the loaded configuration directly.
        let mut config = crate::config::tests::load(&review_text()).expect("review fixture");
        config.check_listener = registry_platform_config::ListenerBind(
            "[::ffff:0.0.0.0]:8121".parse().expect("an address"),
        );
        let listeners = private_listeners(&config);
        assert!(listeners[0].wildcard);
        assert!(listeners[0].could_be("10.0.0.9", 8121));
    }

    #[test]
    fn a_deferred_listener_address_is_refused_rather_than_judged_by_its_stand_in() {
        let document = assembled_from(&review_text());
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
                "reviewCheckListener: 127.0.0.1:8125",
                "reviewCheckListener: ${SESSION_TEST_UNSET_REVIEW}",
                "/reviewCheckListener",
            ),
        ] {
            let runtime = review_text();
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
    fn a_host_cluster_that_could_be_a_private_listener_is_refused() {
        let runtime = review_text();
        let wildcard = runtime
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
            (&runtime, "localhost", 8121),
            (&runtime, "session.localtest.me", 8125),
            (&runtime, "casework-relay.internal", 8121),
            // The listener's own host, by loopback or the unspecified address.
            (&runtime, "127.0.0.1", 8121),
            (&runtime, "127.0.0.53", 8125),
            (&runtime, "::1", 8121),
            (&runtime, "::ffff:127.0.0.1", 8125),
            (&runtime, "0.0.0.0", 8121),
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
                    && finding.contains("could be a private Session listener")),
                "{address}:{port}: {found:?}"
            );
        }
        let mut document = assembled_from(&runtime);
        let mut named = endpoint_cluster("side", "10.0.0.6", 0);
        named["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]["address"]
            ["socket_address"] = json!({"address": "10.0.0.6", "named_port": "check"});
        clusters_of(&mut document).push(named);
        review_refuses(&document, "cluster side");
        // Another address at a private port, and a name at another port, pass.
        let mut document = assembled_from(&runtime);
        clusters_of(&mut document).push(endpoint_cluster("other", "10.0.0.6", 8121));
        clusters_of(&mut document).push(endpoint_cluster("named", "api.internal", 8120));
        verified_against(&runtime, &document).expect("separate endpoints pass");
    }

    #[test]
    fn the_session_clusters_are_the_generated_ones() {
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
            "registry-session.acting-for",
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
    fn an_assembly_must_keep_the_machine_retry_header() {
        let runtime = include_str!("../../tests/gateway/runtime-machine.yaml");
        let mut document = assembled_from(runtime);
        verified_against(runtime, &document).expect("the generated assembly passes");

        let mappers = manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .expect("mappers");
        let machine_failure = mappers
            .iter_mut()
            .find(|mapper| {
                mapper["body_format_override"]["json_format"]["code"] == "function.upstream-failed"
                    && mapper["body_format_override"]["json_format"]["status"] == 503
            })
            .expect("machine upstream failure mapper");
        machine_failure["headers_to_add"]
            .as_array_mut()
            .unwrap()
            .retain(|header| header["header"]["key"] != "retry-after");

        let Err(GatewayError::Assembled(findings)) = verified_against(runtime, &document) else {
            panic!("the assembly must keep the retry header");
        };
        assert!(findings
            .iter()
            .any(|finding| finding.contains("is not the generated one")));
    }

    #[test]
    fn an_assembly_must_keep_the_post_dispatch_outcome_marker() {
        let runtime = include_str!("../../tests/gateway/runtime-machine.yaml");
        let mut document = assembled_from(runtime);
        verified_against(runtime, &document).expect("the generated assembly passes");
        let mappers = manager(&mut document)["local_reply_config"]["mappers"]
            .as_array_mut()
            .unwrap();
        let headers = mappers
            .iter_mut()
            .filter_map(|mapper| mapper["headers_to_add"].as_array_mut())
            .find(|headers| {
                headers
                    .iter()
                    .any(|header| header["header"]["key"] == FUNCTION_OUTCOME_HEADER)
            })
            .expect("a gateway outcome mapper");
        headers.retain(|header| header["header"]["key"] != FUNCTION_OUTCOME_HEADER);
        let Err(GatewayError::Assembled(findings)) = verified_against(runtime, &document) else {
            panic!("an assembly must keep the generated outcome header");
        };
        assert!(findings
            .iter()
            .any(|finding| finding.contains("is not the generated one")));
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
    fn an_exact_root_page_is_verified_beside_host_routes_and_functions() {
        let runtime =
            functions_fixture_text().replace("prefix: /apply/", "prefix: /\n    match: exact");
        let mut document = assembled_from(&runtime);
        assert_eq!(route(&mut document, "page-")["match"], json!({"path":"/"}));
        assert_eq!(
            route(&mut document, "page-")["request_headers_to_remove"],
            json!(["cookie", "authorization", "registry-source-authorization"])
        );
        verified_against(&runtime, &document)
            .expect("a host route below the root path can coexist");

        let mut broad = document.clone();
        route(&mut broad, "page-")["match"] = json!({"prefix":"/"});
        assert!(verified_against(&runtime, &broad).is_err());
        for matcher in [json!({"path":"/"}), json!({"prefix":"/?view="})] {
            let mut conflicted = document.clone();
            host_routes(&mut conflicted).push(marker_removing_route("late-root", matcher));
            let err =
                verified_against(&runtime, &conflicted).expect_err("root is owned by Session");
            let GatewayError::Assembled(findings) = err else {
                panic!("{err:?}");
            };
            assert!(
                findings.iter().any(|finding| finding.contains("late-root")),
                "{findings:?}"
            );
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
        assert_eq!(found.len(), 6, "{found:?}");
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
    fn an_internal_manager_may_not_reach_a_private_listener() {
        let runtime = review_text();
        for (cluster, action) in [
            (
                "registry-session-check",
                json!({"cluster": "registry-session-check"}),
            ),
            (
                "registry-session-review",
                json!({"cluster": "registry-session-review"}),
            ),
            (
                "registry-session-review",
                json!({"weighted_clusters": {"clusters": [
                    {"name": "documents", "weight": 1},
                    {"name": "registry-session-review", "weight": 1},
                ]}}),
            ),
        ] {
            let mut document = assembled_from(&runtime);
            listeners(&mut document).push(listener(
                "internal",
                json!(["documents.internal"]),
                json!([{"name": "direct", "match": {"prefix": "/"}, "route": action}]),
            ));
            let found = review_findings(&document);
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
            review_refuses(&document, "cluster_header");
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
        review_refuses(&document, "registry-session-check");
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
    fn a_host_filter_in_the_public_manager_may_not_reach_a_private_listener() {
        let runtime = review_text();
        let calls = |cluster: &str| {
            json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                   "http_service": {"server_uri": {"uri": "http://side", "cluster": cluster,
                                                   "timeout": "1s"}}})
        };
        for cluster in ["registry-session-check", "registry-session-review"] {
            // A listed host filter whose own configuration calls the listener.
            let mut document = assembled_from(&runtime);
            let at = chain(&mut document)
                .iter()
                .position(|filter| filter["name"] == "envoy.filters.http.cors")
                .expect("a host filter");
            chain(&mut document)[at]["typed_config"] = calls(cluster);
            let found = review_findings(&document);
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
                let found = review_findings(&document);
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
            let found = review_findings(&document);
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
            let found = review_findings(&document);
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

    #[test]
    fn with_a_review_door_a_host_filter_that_runs_code_is_refused() {
        let runtime = review_text();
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
            let found = review_findings(&document);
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
            let found = review_findings(&document);
            assert!(
                found
                    .iter()
                    .any(|finding| finding.contains("envoy.filters.http.cors")
                        && finding.contains("runs code")),
                "{level}: {found:?}"
            );
        }
        // Without a private door a host may run its own code.
        let mut document = assembled();
        chain(&mut document)[4]["typed_config"] =
            json!({"@type": lua, "default_source_code": {"filename": "/etc/envoy/host.lua"}});
        verified_against(FIXTURE, &document).expect("no private door");
    }

    #[test]
    fn with_a_review_door_no_connection_manager_runs_a_host_filter_that_runs_code() {
        let runtime = review_text();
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
            let found = review_findings(&document);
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
        // Without a private door another manager may run the host's code.
        let mut document = assembled();
        listeners(&mut document).push(internal_with(
            Some(json!({"name": "side", "typed_config":
                {"@type": lua, "default_source_code": {"filename": "/etc/envoy/side.lua"}}})),
            None,
        ));
        verified_against(FIXTURE, &document).expect("no private door");
    }

    #[test]
    fn with_a_review_door_no_extension_anywhere_in_the_file_runs_code() {
        fn wasm_log() -> Value {
            json!([{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/envoy.extensions.access_loggers.wasm.v3.WasmAccessLog",
                "config": {}}}])
        }
        let runtime = review_text();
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
            let found = review_findings(&document);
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
        // Without a private door the host's extensions are its own.
        let mut document = assembled();
        manager(&mut document)["access_log"] = wasm_log();
        document["bootstrap_extensions"] = json!([{"name": "side", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.wasm.v3.WasmService", "config": {}}}]);
        verified_against(FIXTURE, &document).expect("no private door");
    }

    #[test]
    fn upstream_http_filters_are_refused() {
        let upstream = json!([{"name": "copy", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
            "mutations": {"request_mutations": [{"append": {"header": {
                "key": "x-copy", "value": "%REQ(authorization)%"}}}]},
        }}]);
        // On the public manager's router.
        let runtime = review_text();
        let mut document = assembled_from(&runtime);
        chain(&mut document).last_mut().expect("router")["typed_config"]["upstream_http_filters"] =
            upstream.clone();
        let found = review_findings(&document);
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
        review_refuses(&document, "upstream_http_filters");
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
        for runtime in [FIXTURE.to_owned(), review_text()] {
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
    fn a_typed_json_format_of_a_file_log_is_read_as_a_json_format() {
        let log = |kind: &str, format: Value| {
            json!([{"name": "envoy.access_loggers.file", "typed_config": {
                "@type": kind, "path": "/dev/stdout", "typed_json_format": format}}])
        };
        for format in [
            json!({"formatters": "%START_TIME%"}),
            json!({"door": "cookie", "nested": {"text_format_source": "%RESPONSE_CODE%"}}),
        ] {
            let mut document = assembled();
            manager(&mut document)["access_log"] = log(FILE_LOG_TYPE, format.clone());
            verified_against(FIXTURE, &document)
                .unwrap_or_else(|error| panic!("{format}: {error:?}"));
            // Another logger's member of that name is not known to be one.
            let mut document = assembled();
            manager(&mut document)["access_log"] =
                log("type.googleapis.com/acme.side.v1.Logger", format);
            refuses(&document, "access_log references a credential");
        }
        for format in [
            json!({"seen": "%REQ(cookie)%"}),
            json!({"formatters": "%REQ(Authorization)%"}),
            json!({"nested": [{"seen": "%CEL(request.headers['cookie'])%"}]}),
        ] {
            let mut document = assembled();
            manager(&mut document)["access_log"] = log(FILE_LOG_TYPE, format.clone());
            refuses(&document, "access_log references a credential");
            // A host filter that writes such a log is read the same way.
            let mut document = assembled();
            chain(&mut document).last_mut().expect("the router")["typed_config"]["upstream_log"] =
                log(FILE_LOG_TYPE, format.clone());
            refuses(&document, "upstream_log references a credential");
            assert!(copies_credential(&log(FILE_LOG_TYPE, format)));
        }
        assert!(!copies_credential(&log(
            FILE_LOG_TYPE,
            json!({"formatters": "%START_TIME%"})
        )));
        // The format members beside it are still judged.
        let mut document = assembled();
        let mut beside = log(FILE_LOG_TYPE, json!({"code": "%RESPONSE_CODE%"}));
        beside[0]["typed_config"]["log_format"] = json!({"text_format": "%RESPONSE_CODE%",
            "formatters": [{"name": "side", "typed_config": {
                "@type": "type.googleapis.com/acme.side.v1.Formatter"}}]});
        manager(&mut document)["access_log"] = beside;
        refuses(&document, "access_log references a credential");
    }

    #[test]
    fn with_a_review_door_a_type_name_in_plain_data_is_not_an_extension() {
        let runtime = review_text();
        let lua = json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua"});
        let data = json!({"side": {"note": lua, "nested": [{"note": lua}]}});
        let verified = |document: &Value, case: &str| {
            verified_against(&runtime, document)
                .unwrap_or_else(|error| panic!("{case}: {error:?}"));
        };
        let mut document = assembled_from(&runtime);
        route(&mut document, "host-api")["metadata"] = json!({"filter_metadata": data});
        verified(&document, "route metadata");
        let mut document = assembled_from(&runtime);
        listeners(&mut document)[0]["metadata"] = json!({"filter_metadata": data});
        verified(&document, "listener metadata");
        let mut document = assembled_from(&runtime);
        manager(&mut document)["access_log"] =
            file_log(json!({"json_format": {"note": lua, "code": "%RESPONSE_CODE%"}}));
        verified(&document, "an access log format");
        let mut document = assembled_from(&runtime);
        manager(&mut document)["local_reply_config"]["body_format"] =
            json!({"json_format": {"note": lua}});
        verified(&document, "a reply body format");
    }

    /// The names that hold plain data may also be the names of a filter, a
    /// map entry or an unknown member. An extension there is refused.
    #[test]
    fn with_a_review_door_an_extension_with_a_data_members_name_is_refused() {
        let runtime = review_text();
        let lua = json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.LuaPerRoute",
            "source_code": {"filename": "/etc/envoy/route.lua"}});
        let refused = |document: &Value, case: &str| {
            let found = review_findings(document);
            assert!(
                found.iter().any(|finding| finding.contains("runs code")),
                "{case}: {found:?}"
            );
        };
        // As the name of a filter in a per-route or a protocol configuration.
        for name in [
            "metadata",
            "filter_metadata",
            "typed_filter_metadata",
            "log_format",
            "body_format",
            "body_format_override",
            "json_format",
            "static_layer",
        ] {
            for member in [
                "typed_per_filter_config",
                "typed_extension_protocol_options",
            ] {
                let mut document = assembled_from(&runtime);
                route(&mut document, "host-api")[member] = json!({ name: lua });
                refused(&document, &format!("{member}.{name}"));
            }
            // As a key of a matcher's map, whose value is a message.
            let mut document = assembled_from(&runtime);
            route(&mut document, "host-api")["matcher_tree"] = json!({"exact_match_map": {
                "map": {name: {"action": {"name": "side", "typed_config": lua}}}}});
            refused(&document, &format!("a matcher entry {name}"));
        }
        for (case, value) in [
            // Beside the data, in the member that holds it.
            ("metadata", json!({"filter_metadata": {}, "side": lua})),
            ("metadata", lua.clone()),
            (
                "log_format",
                json!({"json_format": {}, "formatters": [{"name": "side", "typed_config": lua}]}),
            ),
            // Typed messages, not plain data.
            ("metadata", json!({"typed_filter_metadata": {"side": lua}})),
            // The pair must be direct, and in this order.
            ("metadata", json!([{"filter_metadata": lua}])),
            ("metadata", json!({"side": {"filter_metadata": lua}})),
            ("metadata", json!({"json_format": lua})),
            ("side", json!({"filter_metadata": lua})),
            ("side", json!({"json_format": lua})),
        ] {
            let mut document = assembled_from(&runtime);
            route(&mut document, "host-api")[case] = value.clone();
            refused(&document, &format!("{case}: {value}"));
        }
    }

    /// The members that hold data in some place, each also a valid name for a
    /// filter or a map entry, and a name that no member has.
    const ENTRY_NAMES: [&str; 6] = [
        "side",
        "metadata",
        "filter_metadata",
        "typed_filter_metadata",
        "json_format",
        "static_layer",
    ];

    /// A passing assembled file and what its runtime file generates, read once
    /// for the many changes a test judges.
    struct Base {
        expected: Expected,
        document: Value,
    }

    impl Base {
        fn new(runtime: &str) -> Self {
            let config = crate::config::tests::load(runtime).expect("gateway fixture");
            Self {
                expected: Expected::new(&config).expect("the generated fragments"),
                document: assembled_from(runtime),
            }
        }

        /// Asserts that the file with `change` passes, or is refused for
        /// `reason`.
        fn judges(&self, change: impl FnOnce(&mut Value), reason: Option<&str>, case: &str) {
            let mut document = self.document.clone();
            change(&mut document);
            let bytes = serde_json::to_vec(&document).expect("json");
            let found = match scan_assembly(Path::new("envoy.yaml"), &bytes)
                .and_then(|document| verify_document(&self.expected, &document))
            {
                Ok(()) => String::new(),
                Err(GatewayError::Assembled(findings)) => findings.join("\n"),
                Err(GatewayError::AssembledSyntax(report)) => report.render_human(),
                Err(error) => panic!("{case}: {error:?}"),
            };
            match reason {
                None => assert_eq!(found, "", "{case}"),
                Some(reason) => assert!(found.contains(reason), "{case}: {found:?}"),
            }
        }
    }

    /// A host filter in the public chain, in the place of a listed one.
    fn set_host_filter(document: &mut Value, typed: Value) {
        let filter = chain(document)
            .iter_mut()
            .find(|filter| text(filter, "name") == Some("envoy.filters.http.cors"))
            .expect("the listed host filter");
        filter["typed_config"] = typed;
    }

    /// A composite filter whose one named filter chain is `entry`.
    fn composite(name: &str, entry: Value) -> Value {
        json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.composite.v3.Composite",
            "named_filter_chains": {name: entry},
        })
    }

    /// The configuration of one filter in a named filter chain.
    fn one_filter(typed: Value) -> Value {
        json!({"typed_config": [{"name": "side", "typed_config": typed}]})
    }

    #[test]
    fn a_named_filter_chain_is_read_whatever_its_name() {
        let mutation = |key: &str, value: &str| {
            one_filter(json!({
                "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
                "mutations": {"response_mutations": [{"append": {"header": {
                    "key": "x-side", key: value}}}]}}))
        };
        let transform = |format: Value| {
            one_filter(json!({
                "@type": "type.googleapis.com/envoy.extensions.filters.http.transform.v3.TransformConfig",
                "response_transformation": {"body_transformation": {"body_format": format}}}))
        };
        let wrapped = json!({
            "@type": "type.googleapis.com/xds.type.v3.TypedStruct",
            "type_url": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
            "value": {"default_source_code": {"inline_string": "function envoy_on_request(h) end"}}});
        let lua = json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua",
            "default_source_code": {"inline_string": "function envoy_on_request(h) end"}});
        let cases = [
            ("a plain filter", mutation("value", "1"), None),
            (
                "a JSON format",
                transform(json!({"json_format": {"Code": "%RESPONSE_CODE%"}})),
                None,
            ),
            (
                "a wrapped configuration",
                one_filter(wrapped),
                Some("TypedStruct wraps"),
            ),
            (
                "discovery",
                json!({"typed_config": [{"name": "side", "config_discovery": {
                    "config_source": {"ads": {}}}}]}),
                Some("(config_discovery)"),
            ),
            (
                "a connection manager",
                one_filter(json!({"@type": MANAGER_TYPE})),
                Some("sits outside a listener's filter chains"),
            ),
            (
                "upstream filters",
                one_filter(
                    json!({"@type": ROUTER_TYPE, "upstream_http_filters": [{"name": "side"}]}),
                ),
                Some("sets upstream_http_filters"),
            ),
            (
                "upstream filters in lowerCamelCase",
                one_filter(
                    json!({"@type": ROUTER_TYPE, "upstreamHttpFilters": [{"name": "side"}]}),
                ),
                Some("snake_case"),
            ),
            (
                "the entry's own field in lowerCamelCase",
                json!({"typedConfig": []}),
                Some("snake_case"),
            ),
            (
                "raw_value",
                mutation("raw_value", "JVJFUShjb29raWUpJQ=="),
                Some("copies a credential header"),
            ),
            (
                "rawValue",
                mutation("rawValue", "JVJFUShjb29raWUpJQ=="),
                Some("snake_case"),
            ),
            (
                "a format from a file",
                transform(json!({"text_format_source": {"filename": "/etc/envoy/format"}})),
                Some("copies a credential header"),
            ),
            (
                "an unnamed formatter",
                transform(json!({"text_format": "side", "formatters": [{"name": "side"}]})),
                Some("copies a credential header"),
            ),
        ];
        for runtime in [FIXTURE.to_owned(), review_text()] {
            let base = Base::new(&runtime);
            for name in ENTRY_NAMES {
                for (case, entry, reason) in &cases {
                    base.judges(
                        |document| set_host_filter(document, composite(name, entry.clone())),
                        *reason,
                        &format!("{name}: {case}"),
                    );
                }
            }
        }
        let base = Base::new(&review_text());
        for name in ENTRY_NAMES {
            base.judges(
                |document| set_host_filter(document, composite(name, one_filter(lua.clone()))),
                Some("runs code"),
                name,
            );
        }
    }

    #[test]
    fn a_configuration_by_name_is_read_whatever_its_name() {
        type Place = fn(&mut Value, Value);
        let places: [(&str, Place); 3] = [
            (
                "typed_per_filter_config",
                (|document: &mut Value, entries: Value| {
                    route(document, "host-api")["typed_per_filter_config"] = entries;
                }),
            ),
            (
                "typed_extension_protocol_options",
                (|document: &mut Value, entries: Value| {
                    let mut cluster = endpoint_cluster("side", "192.0.2.10", 8443);
                    cluster["typed_extension_protocol_options"] = entries;
                    clusters_of(document).push(cluster);
                }),
            ),
            (
                "a matcher's map",
                (|document: &mut Value, entries: Value| {
                    set_host_filter(
                        document,
                        json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC",
                            "matcher": {"matcher_tree": {"exact_match_map": {"map": entries}}}}),
                    );
                }),
            ),
        ];
        let base = Base::new(FIXTURE);
        let side = "type.googleapis.com/acme.side.v1.Side";
        for (place, set) in places {
            for name in ENTRY_NAMES.into_iter().chain([
                "node",
                "layers",
                "layered_runtime",
                "typed_config",
                "log_format",
                "typed_per_filter_config",
            ]) {
                for (entry, reason) in [
                    (json!({"@type": side, "side": 1}), None),
                    (
                        json!({"@type": "type.googleapis.com/xds.type.v3.TypedStruct"}),
                        Some("TypedStruct wraps"),
                    ),
                    (
                        json!({"@type": side, "http_filters": []}),
                        Some("sits outside a listener's filter chains"),
                    ),
                    // An entry holds a field called `metadata` or
                    // `static_layer` as any other.
                    (
                        json!({"@type": side, "metadata": [{"typed_value": {
                            "@type": "type.googleapis.com/xds.type.v3.TypedStruct"}}]}),
                        Some("TypedStruct wraps"),
                    ),
                    (
                        json!({"@type": side, "static_layer": {"config_discovery": {}}}),
                        Some("(config_discovery)"),
                    ),
                    (
                        json!({"@type": side, "upstreamHttpFilters": []}),
                        Some("snake_case"),
                    ),
                    (
                        json!({"@type": side, "metadata": {"upstreamHttpFilters": []}}),
                        Some("snake_case"),
                    ),
                ] {
                    let case = format!("{place}.{name}: {entry}");
                    base.judges(
                        |document| set(document, json!({ name: entry })),
                        reason,
                        &case,
                    );
                }
            }
        }
    }

    #[test]
    fn a_format_in_a_named_log_configuration_is_read_whatever_its_name() {
        let base = Base::new(FIXTURE);
        for name in ENTRY_NAMES {
            for (format, passes) in [
                (json!({"text_format": "%RESPONSE_CODE%"}), true),
                (json!({"json_format": {"door": "cookie"}}), true),
                (json!({"json_format": {"door": "%REQ(cookie)%"}}), false),
                (
                    json!({"text_format_source": {"filename": "/etc/envoy/format"}}),
                    false,
                ),
                (
                    json!({"text_format": "side", "formatters": [{"name": "side"}]}),
                    false,
                ),
            ] {
                let log = json!([{"name": "side", "typed_config": {
                    "@type": "type.googleapis.com/acme.side.v1.Logger",
                    "sinks": {name: {"log_format": format}}}}]);
                let case = format!("{name}: {format}");
                let reason = (!passes).then_some("access_log references a credential");
                base.judges(
                    |document| manager(document)["access_log"] = log.clone(),
                    reason,
                    &case,
                );
                let reason = (!passes).then_some("upstream_log references a credential");
                base.judges(
                    |document| {
                        chain(document).last_mut().expect("the router")["typed_config"]
                            ["upstream_log"] = log;
                    },
                    reason,
                    &case,
                );
            }
        }
    }

    /// A metadata matcher and the set_metadata filter have a field called
    /// `metadata` that is not a `Metadata` message.
    #[test]
    fn with_a_review_door_a_matcher_in_a_metadata_member_is_read() {
        let base = Base::new(&review_text());
        let custom =
            |kind: &str| json!({"custom": {"name": "side", "typed_config": {"@type": kind}}});
        for (kind, reason) in [
            ("type.googleapis.com/acme.side.v1.Matcher", None),
            (
                "type.googleapis.com/envoy.extensions.string_matcher.lua.v3.Lua",
                Some("runs code"),
            ),
        ] {
            base.judges(|document| set_host_filter(document,
                json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.rbac.v3.RBAC",
                    "rules": {"policies": {"side": {
                        "permissions": [{"any": true}],
                        "principals": [{"metadata": {"filter": "side", "path": [{"key": "side"}],
                            "value": {"string_match": custom(kind)}}}]}}}})), reason, kind);
        }
    }

    #[test]
    fn data_is_accepted_with_keys_in_any_case_and_any_type_name() {
        type Place = fn(&mut Value, Value);
        let metadata: [(&str, Place); 10] = [
            ("a route", |document, data| {
                route(document, "host-api")["metadata"] = json!({"filter_metadata": data});
            }),
            ("a route's endpoint choice", |document, data| {
                route(document, "host-api")["route"]["metadata_match"] =
                    json!({"filter_metadata": data});
            }),
            ("a virtual host", |document, data| {
                virtual_hosts_of(document)[0]["metadata"] = json!({"filter_metadata": data});
            }),
            ("a route configuration", |document, data| {
                manager(document)["route_config"]["metadata"] = json!({"filter_metadata": data});
            }),
            ("a listener", |document, data| {
                listeners(document)[0]["metadata"] = json!({"filter_metadata": data});
            }),
            ("a filter chain", |document, data| {
                listeners(document)[0]["filter_chains"][0]["metadata"] =
                    json!({"filter_metadata": data});
            }),
            ("a cluster and its endpoints", |document, data| {
                let mut cluster = endpoint_cluster("side", "192.0.2.10", 8443);
                cluster["metadata"] = json!({"filter_metadata": data});
                let locality = &mut cluster["load_assignment"]["endpoints"][0];
                locality["metadata"] = json!({"filter_metadata": data});
                locality["lb_endpoints"][0]["metadata"] = json!({"filter_metadata": data});
                clusters_of(document).push(cluster);
            }),
            ("the node", |document, data| {
                document["node"] = json!({"id": "side", "cluster": "side", "metadata": data});
            }),
            ("a runtime layer", |document, data| {
                document["layered_runtime"] =
                    json!({"layers": [{"name": "side", "static_layer": data}]});
            }),
            ("a host filter", |document, data| {
                set_host_filter(
                    document,
                    json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.ext_authz.v3.ExtAuthz",
                        "filter_metadata": data}),
                );
            }),
        ];
        let formats: [(&str, Place); 7] = [
            ("an access log", |document, data| {
                manager(document)["access_log"] = file_log(json!({"json_format": data}));
            }),
            ("a file access log's json_format", |document, data| {
                manager(document)["access_log"] = json!([{"name": "side", "typed_config": {
                    "@type": FILE_LOG_TYPE, "path": "/dev/stdout", "json_format": data}}]);
            }),
            ("a file access log's typed_json_format", |document, data| {
                manager(document)["access_log"] = json!([{"name": "side", "typed_config": {
                    "@type": FILE_LOG_TYPE, "path": "/dev/stdout", "typed_json_format": data}}]);
            }),
            ("a reply body", |document, data| {
                manager(document)["local_reply_config"]["body_format"] =
                    json!({"json_format": data});
            }),
            ("a reply mapper's body", |document, data| {
                manager(document)["local_reply_config"]["mappers"]
                    .as_array_mut()
                    .expect("the mappers")
                    .push(json!({"body_format_override": {"json_format": data}}));
            }),
            ("a direct response", |document, data| {
                let route = route(document, "host-api")
                    .as_object_mut()
                    .expect("a route");
                route.remove("route");
                route.insert(
                    "direct_response".to_owned(),
                    json!({"status": 404, "body_format": {"json_format": data}}),
                );
            }),
            ("a filter state value", |document, data| {
                set_host_filter(
                    document,
                    json!({"@type": "type.googleapis.com/envoy.extensions.filters.http.set_filter_state.v3.Config",
                        "on_request_headers": [{"object_key": "side", "format_string": {
                            "json_format": data}}]}),
                );
            }),
        ];
        let data = json!({"Side.Filter": {
            "SomeKey": "%RESPONSE_CODE%",
            "upstreamHttpFilters": [],
            "http_filters": [{"rds": "side", "config_discovery": "side"}],
            "wrapped": {"@type": "type.googleapis.com/xds.type.v3.TypedStruct"},
            "typed": {"@type": "type.googleapis.com/envoy.extensions.filters.http.lua.v3.Lua"},
        }});
        for runtime in [FIXTURE.to_owned(), review_text()] {
            let base = Base::new(&runtime);
            for (place, set) in metadata.iter().chain(&formats) {
                base.judges(|document| set(document, data.clone()), None, place);
            }
        }
    }

    #[test]
    fn a_name_in_any_case_is_accepted_for_a_typed_configuration() {
        type Place = fn(&mut Value, Value);
        let typed_metadata: Place = |document, entries| {
            route(document, "host-api")["metadata"] = json!({"typed_filter_metadata": entries});
        };
        let places: [(&str, Place); 7] = [
            ("a route's typed metadata", typed_metadata),
            (
                "an endpoint choice's typed metadata",
                |document, entries| {
                    route(document, "host-api")["route"]["metadata_match"] =
                        json!({"typed_filter_metadata": entries});
                },
            ),
            ("a route", |document, entries| {
                route(document, "host-api")["typed_per_filter_config"] = entries;
            }),
            ("a weighted cluster", |document, entries| {
                route(document, "host-api")["route"] = json!({"weighted_clusters": {"clusters": [
                    {"name": "api", "weight": 1, "typed_per_filter_config": entries}]}});
            }),
            ("a virtual host", |document, entries| {
                virtual_hosts_of(document)[0]["typed_per_filter_config"] = entries;
            }),
            ("a route configuration", |document, entries| {
                manager(document)["route_config"]["typed_per_filter_config"] = entries;
            }),
            ("a cluster", |document, entries| {
                let mut cluster = endpoint_cluster("side", "192.0.2.10", 8443);
                cluster["typed_extension_protocol_options"] = entries;
                clusters_of(document).push(cluster);
            }),
        ];
        let base = Base::new(FIXTURE);
        for (place, set) in places {
            for (entry, reason) in [
                (
                    json!({"@type": "type.googleapis.com/acme.side.v1.Side", "some_field": 1}),
                    None,
                ),
                (
                    json!({"@type": "type.googleapis.com/acme.side.v1.Side", "someField": 1}),
                    Some("snake_case"),
                ),
                (
                    json!({"@type": "type.googleapis.com/xds.type.v3.TypedStruct", "value": {}}),
                    Some("TypedStruct wraps"),
                ),
            ] {
                let case = format!("{place}: {entry}");
                base.judges(
                    |document| set(document, json!({"Side.Filter": entry})),
                    reason,
                    &case,
                );
            }
        }
    }

    #[test]
    fn a_list_must_be_written_as_a_list() {
        const LISTENER: &str = "/static_resources/listeners/0";
        const CHAIN: &str = "/static_resources/listeners/0/filter_chains/0";
        // The member's holder, the member, and an entry for a list that the
        // passing file does not have.
        let lists = [
            ("/static_resources", "listeners", None),
            ("/static_resources", "clusters", None),
            (LISTENER, "filter_chains", None),
            (CHAIN, "filters", None),
            (MANAGER, "http_filters", None),
            (&format!("{MANAGER}/local_reply_config"), "mappers", None),
            (
                &format!("{MANAGER}/route_config/virtual_hosts/0"),
                "routes",
                None,
            ),
            (
                "/layered_runtime",
                "layers",
                Some(json!({"name": "side", "static_layer": {"side.key": 1}})),
            ),
            (
                MANAGER,
                "access_log",
                Some(file_log(json!({"text_format": "%REQ(x-fixture)%"}))[0].clone()),
            ),
            (
                MANAGER,
                "upgrade_configs",
                Some(json!({"upgrade_type": "websocket"})),
            ),
        ];
        let base = Base::new(FIXTURE);
        for (holder, member, entry) in lists {
            let set = |value: Value| {
                move |document: &mut Value| {
                    if holder == "/layered_runtime" {
                        document["layered_runtime"] = json!({});
                    }
                    document.pointer_mut(holder).expect("the holder")[member] = value;
                }
            };
            let list = match entry {
                Some(entry) => vec![entry],
                None => base
                    .document
                    .pointer(&format!("{holder}/{member}"))
                    .and_then(Value::as_array)
                    .expect("a list")
                    .clone(),
            };
            let reason = format!("{member} must be a list of objects");
            base.judges(set(json!(list)), None, &format!("{member} as a list"));
            base.judges(
                set(list[0].clone()),
                Some(&reason),
                &format!("{member} as an object"),
            );
            let mut nested = list.clone();
            nested.push(json!([list[0]]));
            base.judges(
                set(json!(nested)),
                Some(&reason),
                &format!("{member} with a list in the list"),
            );
        }
        // Envoy reads null as an empty list.
        base.judges(
            |document| {
                document["layered_runtime"] = json!({"layers": null});
                for member in ["access_log", "upgrade_configs"] {
                    manager(document)[member] = Value::Null;
                }
                manager(document)["route_config"]["request_mirror_policies"] = Value::Null;
                manager(document)["route_config"]["request_headers_to_add"] = Value::Null;
            },
            None,
            "null",
        );
    }

    #[test]
    fn the_rules_for_the_entries_of_a_list_need_a_list() {
        type Place = fn(&mut Value, Value);
        let listener = |chains: Value| {
            json!({"name": "side", "filter_chains": chains, "address": {
                "socket_address": {"address": "192.0.2.1", "port_value": 9999}}})
        };
        let proxy = json!({"name": "side", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.network.tcp_proxy.v3.TcpProxy",
            "stat_prefix": "side", "cluster": CHECK_CLUSTER}});
        let public = public_fixture_text();
        let cases: [(&str, &str, Place, Value, Value, &str); 6] = [
            (
                FIXTURE,
                "a listener's filter_chains",
                |document, listener| listeners(document).push(listener),
                listener(json!([{"filters": [proxy]}])),
                listener(json!({"filters": [proxy]})),
                "listener side: filter_chains must be a list",
            ),
            (
                FIXTURE,
                "a filter chain's filters",
                |document, listener| listeners(document).push(listener),
                listener(json!([{"filters": [proxy]}])),
                listener(json!([{"filters": proxy}])),
                "listener side, filter chain: filters must be a list",
            ),
            (
                FIXTURE,
                "runtime layers",
                |document, layers| document["layered_runtime"] = json!({"layers": layers}),
                json!([{"name": "side", "static_layer": {"registry-session.side": 1}}]),
                json!({"name": "side", "static_layer": {"registry-session.side": 1}}),
                "layered_runtime: layers must be a list",
            ),
            (
                FIXTURE,
                "a route configuration's mirror policies",
                |document, policies| {
                    manager(document)["route_config"]["request_mirror_policies"] = policies;
                },
                json!([{"cluster": "api"}]),
                json!({"cluster": "api"}),
                "request_mirror_policies must be a list",
            ),
            (
                FIXTURE,
                "a virtual host's mirror policies",
                |document, policies| {
                    virtual_hosts_of(document)[0]["request_mirror_policies"] = policies;
                },
                json!([{"cluster": "api"}]),
                json!({"cluster": "api"}),
                "request_mirror_policies must be a list",
            ),
            (
                &public,
                "a public manager's access logs",
                |document, logs| manager(document)["access_log"] = logs,
                file_log(json!({"text_format": "%REQ(x-fixture)%"})),
                file_log(json!({"text_format": "%REQ(x-fixture)%"}))[0].clone(),
                "listener main: access_log must be a list",
            ),
        ];
        for (runtime, case, set, list, object, reason) in cases {
            let base = Base::new(runtime);
            // As a list, the entry is refused by its own rule.
            let mut document = base.document.clone();
            set(&mut document, list);
            assert!(
                verify_document(&base.expected, &document).is_err(),
                "{case}"
            );
            base.judges(|document| set(document, object), Some(reason), case);
        }
        let base = Base::new(FIXTURE);
        base.judges(
            |document| {
                route(document, "host-api")["route"]["request_mirror_policies"] =
                    json!({"cluster": "side"});
            },
            Some("request_mirror_policies must be a list"),
            "a route's mirror policies",
        );
    }

    #[test]
    fn a_number_in_another_form_is_the_same_number() {
        let base = Base::new(FIXTURE);
        for port in [
            json!("8120"),
            json!("8120.0"),
            json!("8.12e3"),
            json!(8120.0),
        ] {
            base.judges(
                |document| {
                    let mut cluster = endpoint_cluster("side", "registry-session", 0);
                    cluster["load_assignment"]["endpoints"][0]["lb_endpoints"][0]["endpoint"]
                        ["address"]["socket_address"]["port_value"] = port.clone();
                    clusters_of(document).push(cluster);
                },
                Some("cluster side"),
                &format!("port {port}"),
            );
        }
        for kind in [json!("3"), json!(3.0), json!("4"), json!(4.0)] {
            base.judges(
                |document| {
                    let mut cluster = endpoint_cluster("side", "192.0.2.1", 80);
                    cluster["type"] = kind.clone();
                    clusters_of(document).push(cluster);
                },
                Some("cluster side"),
                &format!("type {kind}"),
            );
        }
        for kind in [json!("1"), json!(1), json!("strict_dns")] {
            base.judges(
                |document| {
                    let mut cluster = endpoint_cluster("side", "192.0.2.1", 80);
                    cluster["type"] = kind.clone();
                    clusters_of(document).push(cluster);
                },
                None,
                &format!("type {kind}"),
            );
        }
    }

    #[test]
    fn a_number_that_is_not_in_decimal_digits_is_refused() {
        type Place = fn(&mut Value, Value);
        const REPLY: &str = "/route_config/virtual_hosts/0/routes";
        let places: [(&str, &str, Place, u64); 4] = [
            (
                FIXTURE,
                "cluster side: port_value",
                |document, port| {
                    let mut cluster = endpoint_cluster("side", "registry-session", 0);
                    *cluster
                        .pointer_mut("/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address/socket_address/port_value")
                        .expect("the port") = port;
                    clusters_of(document).push(cluster);
                },
                9000,
            ),
            (
                &review_text(),
                "listener side: port_value",
                |document, port| {
                    listeners(document).push(json!({"name": "side", "address": {
                        "socket_address": {"address": "192.0.2.1", "port_value": port}}}));
                },
                9000,
            ),
            (
                FIXTURE,
                "route side of virtual host app: status",
                |document, status| {
                    let mut route = marker_removing_route("side", json!({"prefix": "/side/"}));
                    route.as_object_mut().expect("a route").remove("route");
                    route["direct_response"] = json!({"status": status});
                    manager(document)
                        .pointer_mut(REPLY)
                        .and_then(Value::as_array_mut)
                        .expect("the routes")
                        .push(route);
                },
                404,
            ),
            (
                FIXTURE,
                "status_code",
                |document, status| {
                    manager(document)["local_reply_config"]["mappers"]
                        .as_array_mut()
                        .expect("the mappers")
                        .push(json!({"status_code": status}));
                },
                404,
            ),
        ];
        for (runtime, member, set, number) in places {
            let base = Base::new(runtime);
            for number in [json!(number), json!(number.to_string()), Value::Null] {
                base.judges(
                    |document| set(document, number.clone()),
                    None,
                    &format!("{member} {number}"),
                );
            }
            for number in ["0x1FB8", "0x1.fb8p12", "0x12E", "", "-1"] {
                let reason = format!("{member} is not a whole number this check reads");
                base.judges(
                    |document| set(document, json!(number)),
                    Some(&reason),
                    &format!("{member} {number:?}"),
                );
            }
        }
    }

    #[test]
    fn a_boolean_written_as_text_is_the_same_boolean() {
        let base = Base::new(&FIXTURE.replacen(
            "publicOrigin: https://app.example",
            "publicOrigin: https://app.example:8443",
            1,
        ));
        for (value, reason) in [
            ("true", Some("strips the port")),
            ("T", Some("strips the port")),
            ("yes", Some("strips the port")),
            ("1", Some("strips the port")),
            ("false", None),
            ("No", None),
            ("0", None),
        ] {
            base.judges(
                |document| manager(document)["strip_any_host_port"] = json!(value),
                reason,
                value,
            );
        }
    }

    #[test]
    fn a_backslash_in_single_quotes_is_read_only_in_a_yaml_file() {
        for (file, text, passes) in [
            ("envoy.yaml", r"{'side': 'a\.b'}", true),
            ("envoy.YML", r"{'a\.b': 1}", true),
            ("envoy.json", r"{'side': 'a\.b'}", false),
            ("envoy.json", r"{'\u0073ide': 1}", false),
            ("envoy.conf", r"{'\u0073ide': 1}", false),
            ("envoy.json", r"{'side': 'a.b'}", true),
            ("envoy.json", r#"{"side": "a\\.b"}"#, true),
        ] {
            match scan_assembly(Path::new(file), text.as_bytes()) {
                Ok(_) => assert!(passes, "{file}: {text}"),
                Err(GatewayError::AssembledSyntax(report)) => assert!(
                    !passes
                        && report
                            .render_human()
                            .contains("Envoy reads the file as JSON"),
                    "{file}: {text}: {report:?}"
                ),
                Err(error) => panic!("{file}: {text}: {error:?}"),
            }
        }
    }

    #[test]
    fn with_a_review_door_no_tap_anywhere_in_the_file() {
        let runtime = review_text();
        let mut document = assembled_from(&runtime);
        let router = chain(&mut document).pop().expect("the router");
        chain(&mut document).push(json!({"name": "envoy.filters.http.tap", "typed_config": {
            "@type": "type.googleapis.com/envoy.extensions.filters.http.tap.v3.Tap",
            "common_config": {"static_config": {"output_config": {"sinks": [
                {"file_per_tap": {"path_prefix": "/tmp/tap"}}]}}}}}));
        chain(&mut document).push(router);
        let found = review_findings(&document);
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
        let found = review_findings(&document);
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
    fn a_request_header_above_the_routes_that_copies_a_credential_is_refused() {
        for runtime in [FIXTURE.to_owned(), review_text()] {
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
        let runtime = review_text();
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
        review_refuses(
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

    fn assert_refused_against(runtime: &str, document: &Value, needle: &str, context: &str) {
        let Err(GatewayError::Assembled(found)) = verified_against(runtime, document) else {
            panic!("{context}: expected refusal mentioning {needle:?}");
        };
        assert!(
            found.iter().any(|finding| finding.contains(needle)),
            "{context}: no finding mentions {needle:?}: {found:?}"
        );
    }

    fn listener_filters_mut<'a>(
        document: &'a mut Value,
        listener_name: &str,
    ) -> &'a mut Vec<Value> {
        listeners(document)
            .iter_mut()
            .find(|listener| text(listener, "name") == Some(listener_name))
            .unwrap_or_else(|| panic!("listener {listener_name}"))
            .pointer_mut("/filter_chains/0/filters/0/typed_config/http_filters")
            .and_then(Value::as_array_mut)
            .unwrap_or_else(|| panic!("http_filters on {listener_name}"))
    }

    fn filter_mut<'a>(filters: &'a mut [Value], name: &str) -> &'a mut Value {
        filters
            .iter_mut()
            .find(|filter| text(filter, "name") == Some(name))
            .unwrap_or_else(|| panic!("filter {name}"))
    }

    fn header_mutation(request_mutation: Value) -> Value {
        json!({
            "@type": "type.googleapis.com/envoy.extensions.filters.http.header_mutation.v3.HeaderMutation",
            "mutations": {"request_mutations": [request_mutation]},
        })
    }

    fn standalone_fixture() -> (String, Value) {
        let fixture_host = crate::config::tests::load(FIXTURE)
            .expect("gateway fixture")
            .listener
            .bind
            .0
            .ip()
            .to_string();
        let loopback = Ipv4Addr::LOCALHOST;
        let loopback_host = loopback.to_string();
        let runtime = FIXTURE
            .replace(fixture_host.as_str(), &loopback_host)
            .replacen(
                "    host: registry-session\n",
                &format!("    host: {loopback_host}\n"),
                1,
            )
            .replacen(
                "  hostFilters:\n    - envoy.filters.http.cors\n    - envoy.filters.http.basic_auth\n    - envoy.filters.http.rbac\n",
                "",
                1,
            )
            .replacen("      keepHostFilters:\n        - envoy.filters.http.rbac\n", "", 1);
        assert!(
            !runtime.contains("hostFilters")
                && !runtime.contains("keepHostFilters")
                && !runtime.contains(fixture_host.as_str()),
            "standalone runtime derived from FIXTURE"
        );
        let directory = tempfile::tempdir().expect("temporary directory");
        let root = directory
            .path()
            .canonicalize()
            .expect("canonical directory");
        let runtime_path = root.join("runtime.yaml");
        let output_path = root.join("envoy.json");
        fs::write(&runtime_path, &runtime).expect("standalone runtime file");
        let upstreams: Vec<String> = [
            ("casework", 18101),
            ("data-api", 18102),
            ("documents", 18103),
            ("functions", 18104),
            ("pages", 18105),
            ("registry", 18106),
        ]
        .into_iter()
        .map(|(cluster, port)| format!("{cluster}={}", SocketAddr::from((loopback, port))))
        .collect();
        write_standalone(
            &runtime_path,
            &output_path,
            SocketAddr::from((loopback, 18080)),
            upstreams.iter().map(String::as_str),
            None,
            TEST_PRODUCTION,
        )
        .expect("standalone gateway writes and passes verification");
        let bytes = fs::read(&output_path).expect("standalone output bytes");
        let document: Value = serde_json::from_slice(&bytes).expect("standalone JSON");
        verified_against(&runtime, &document).expect("baseline standalone assembly passes");
        (runtime, document)
    }

    type FilterSelector = fn(&mut Value) -> &mut Value;

    fn assert_refuses_dropped_forwarded_header(
        runtime: &str,
        valid: &Value,
        header: &str,
        label: &str,
        filter_name: &str,
        needle: &str,
        select_filter: FilterSelector,
    ) {
        let mut document = valid.clone();
        let patterns = select_filter(&mut document)
            .pointer_mut("/typed_config/allowed_headers/patterns")
            .and_then(Value::as_array_mut)
            .unwrap_or_else(|| panic!("{label}: {filter_name} allowed_headers"));
        let before = patterns.len();
        patterns.retain(|pattern| pattern["exact"].as_str() != Some(header));
        assert!(
            patterns.len() < before,
            "{label}: {filter_name} must forward {header}"
        );
        assert_refused_against(
            runtime,
            &document,
            needle,
            &format!("{label} {filter_name} missing {header}"),
        );
    }

    fn assert_refuses_altered_upstream_allowlist(
        runtime: &str,
        valid: &Value,
        label: &str,
        filter_name: &str,
        needle: &str,
        select_filter: FilterSelector,
    ) {
        const AUTH_RESP_PTR: &str = "/typed_config/http_service/authorization_response";
        const UPSTREAM_PTR: &str =
            "/typed_config/http_service/authorization_response/allowed_upstream_headers/patterns";

        for header in CALL_CONTEXT_UPSTREAM_HEADERS {
            let mut document = valid.clone();
            let patterns = select_filter(&mut document)
                .pointer_mut(UPSTREAM_PTR)
                .and_then(Value::as_array_mut)
                .unwrap_or_else(|| panic!("{label}: {filter_name} allowed_upstream_headers"));
            let before = patterns.len();
            patterns.retain(|pattern| pattern["exact"].as_str() != Some(header));
            assert!(
                patterns.len() < before,
                "{label}: {filter_name} must allow overwriting {header}"
            );
            assert_refused_against(
                runtime,
                &document,
                needle,
                &format!("{label} {filter_name} dropped {header}"),
            );
        }

        let mut document = valid.clone();
        select_filter(&mut document)
            .pointer_mut(UPSTREAM_PTR)
            .and_then(Value::as_array_mut)
            .unwrap_or_else(|| panic!("{label}: {filter_name} allowed_upstream_headers"))
            .push(json!({"exact": ACTING_FOR_ACTOR_HEADER}));
        assert_refused_against(
            runtime,
            &document,
            needle,
            &format!("{label} {filter_name} added {ACTING_FOR_ACTOR_HEADER}"),
        );

        let mut document = valid.clone();
        select_filter(&mut document)
            .pointer_mut(AUTH_RESP_PTR)
            .unwrap_or_else(|| panic!("{label}: {filter_name} authorization_response"))
            ["allowed_upstream_headers_to_append"] =
            json!({"patterns": [{"exact": CALL_CONTEXT_UPSTREAM_HEADERS[0]}]});
        assert_refused_against(
            runtime,
            &document,
            needle,
            &format!("{label} {filter_name} appending context header"),
        );
    }

    #[test]
    fn an_assembled_webhook_gateway_verifies_and_keeps_its_door_closed() {
        let runtime = crate::config::functions_tests::with_webhooks();
        let valid = assembled_from(&runtime);
        verified_against(&runtime, &valid).expect("the webhook assembly passes");

        fn webhook_route(document: &mut Value) -> &mut Value {
            host_routes(document)
                .iter_mut()
                .find(|route| text(route, "name") == Some("webhook-function-receive"))
                .expect("the webhook route")
        }
        type Tamper = fn(&mut Value);
        let tampered: [(&str, Tamper); 5] = [
            ("a body check turned off", |document| {
                webhook_route(document)["typed_per_filter_config"]["registry-session.webhook"]
                    ["check_settings"] = json!({});
            }),
            ("a path token passed to the host", |document| {
                webhook_route(document)["route"]
                    .as_object_mut()
                    .expect("route action")
                    .remove("regex_rewrite");
            }),
            ("a cookie sent to the check", |document| {
                filter_mut(chain(document), "registry-session.webhook")["typed_config"]
                    ["allowed_headers"]["patterns"]
                    .as_array_mut()
                    .expect("patterns")
                    .push(json!({"exact": "cookie"}));
            }),
            ("a bearer allowed upstream", |document| {
                filter_mut(chain(document), "registry-session.webhook")["typed_config"]
                    ["http_service"]["authorization_response"]["allowed_upstream_headers"]
                    ["patterns"]
                    .as_array_mut()
                    .expect("patterns")
                    .push(json!({"exact": "authorization"}));
            }),
            ("the check sent elsewhere", |document| {
                let clusters = document
                    .pointer_mut("/static_resources/clusters")
                    .and_then(Value::as_array_mut)
                    .expect("clusters");
                let cluster = clusters
                    .iter_mut()
                    .find(|cluster| text(cluster, "name") == Some("registry-session-webhook"))
                    .expect("the webhook cluster");
                *cluster
                    .pointer_mut("/load_assignment/endpoints/0/lb_endpoints/0/endpoint/address/socket_address/port_value")
                    .expect("port") = json!(9999);
            }),
        ];
        for (label, tamper) in tampered {
            let mut document = valid.clone();
            tamper(&mut document);
            assert!(
                matches!(
                    verified_against(&runtime, &document),
                    Err(GatewayError::Assembled(_))
                ),
                "{label}"
            );
        }
        // Only the generated webhook routes reach the webhook check: another
        // listener that could hand it a forged delivery is refused.
        let mut document = valid.clone();
        let mut side = listener("side", json!(["side.internal"]), json!([]));
        side["filter_chains"][0]["filters"][0]["typed_config"]["route_config"]["virtual_hosts"]
            [0]["routes"] = json!([{"name": "side", "match": {"prefix": "/"},
                                    "route": {"cluster": "registry-session-webhook"}}]);
        listeners(&mut document).push(side);
        assert_refused_against(
            &runtime,
            &document,
            "registry-session-webhook",
            "a side listener reaching the webhook check",
        );
    }

    #[test]
    fn assembled_verifier_rejects_missing_forwarded_party_or_txn_token_header() {
        for (label, runtime, has_internal, has_machine, has_review) in [
            ("ordinary", FIXTURE.to_owned(), false, false, false),
            ("functions", functions_fixture_text(), true, false, false),
            ("public", public_fixture_text(), true, false, false),
            ("machine", MACHINE_FIXTURE.to_owned(), true, true, false),
            ("review", review_text(), true, false, true),
        ] {
            let valid = assembled_from(&runtime);
            verified_against(&runtime, &valid).expect("baseline assembly passes");

            for header in CALL_CONTEXT_HEADERS {
                assert_refuses_dropped_forwarded_header(
                    &runtime,
                    &valid,
                    header,
                    label,
                    CHECK_FILTER,
                    "allowed headers",
                    |document| filter_mut(chain(document), CHECK_FILTER),
                );
                if has_machine {
                    assert_refuses_dropped_forwarded_header(
                        &runtime,
                        &valid,
                        header,
                        label,
                        MACHINE_FILTER,
                        "allowed headers",
                        |document| filter_mut(chain(document), MACHINE_FILTER),
                    );
                }
                if has_internal {
                    assert_refuses_dropped_forwarded_header(
                        &runtime,
                        &valid,
                        header,
                        label,
                        PASS_FILTER,
                        "registry-session.internal differs from the generated one",
                        |document| {
                            filter_mut(
                                listener_filters_mut(document, INTERNAL_LISTENER),
                                PASS_FILTER,
                            )
                        },
                    );
                }
                if has_review {
                    assert_refuses_dropped_forwarded_header(
                        &runtime,
                        &valid,
                        header,
                        label,
                        REVIEW_LISTENER,
                        "registry-session.review differs from the generated one",
                        |document| {
                            filter_mut(
                                listener_filters_mut(document, REVIEW_LISTENER),
                                REVIEW_LISTENER,
                            )
                        },
                    );
                }
            }
        }

        // Standalone verifier rejects missing forwarded context headers too.
        let (standalone_runtime, standalone) = standalone_fixture();
        for header in CALL_CONTEXT_HEADERS {
            assert_refuses_dropped_forwarded_header(
                &standalone_runtime,
                &standalone,
                header,
                "standalone",
                CHECK_FILTER,
                "allowed headers",
                |document| filter_mut(chain(document), CHECK_FILTER),
            );
        }
    }

    #[test]
    fn assembled_verifier_rejects_altered_context_header_allowlists() {
        const UPSTREAM_PTR: &str =
            "/typed_config/http_service/authorization_response/allowed_upstream_headers/patterns";

        // Module (CHECK_FILTER) and pass (PASS_FILTER) must keep the exact
        // overwriting allow-list for txn-token and registry-acting-for only,
        // never actor and never appending.
        for (label, runtime, has_internal) in [
            ("ordinary", FIXTURE.to_owned(), false),
            ("functions", functions_fixture_text(), true),
        ] {
            let valid = assembled_from(&runtime);
            verified_against(&runtime, &valid).expect("baseline assembly passes");

            assert_refuses_altered_upstream_allowlist(
                &runtime,
                &valid,
                label,
                CHECK_FILTER,
                "allowed headers",
                |document| filter_mut(chain(document), CHECK_FILTER),
            );
            if has_internal {
                assert_refuses_altered_upstream_allowlist(
                    &runtime,
                    &valid,
                    label,
                    PASS_FILTER,
                    "registry-session.internal differs from the generated one",
                    |document| {
                        filter_mut(
                            listener_filters_mut(document, INTERNAL_LISTENER),
                            PASS_FILTER,
                        )
                    },
                );
            }
        }

        // Machine and review checks never forward any of the three context
        // headers upstream; adding one to their allow-lists is refused.
        let review_runtime = review_text();
        let no_upstream_doors: [(&str, &str, &str, &str, FilterSelector); 2] = [
            (
                "machine",
                MACHINE_FIXTURE,
                MACHINE_FILTER,
                "allowed headers",
                |document| filter_mut(chain(document), MACHINE_FILTER),
            ),
            (
                "review",
                &review_runtime,
                REVIEW_LISTENER,
                "registry-session.review differs from the generated one",
                |document| {
                    filter_mut(
                        listener_filters_mut(document, REVIEW_LISTENER),
                        REVIEW_LISTENER,
                    )
                },
            ),
        ];
        for (label, runtime, filter_name, needle, select_filter) in no_upstream_doors {
            let valid = assembled_from(runtime);
            for header in CALL_CONTEXT_HEADERS {
                let mut document = valid.clone();
                select_filter(&mut document)
                    .pointer_mut(UPSTREAM_PTR)
                    .and_then(Value::as_array_mut)
                    .unwrap_or_else(|| panic!("{label} allowed_upstream_headers"))
                    .push(json!({"exact": header}));
                assert_refused_against(
                    runtime,
                    &document,
                    needle,
                    &format!("{label} {filter_name} added upstream {header}"),
                );
            }
        }

        // Route-level removal runs after ext_authz; adding any context header to
        // request_headers_to_remove on a generated route is refused.
        {
            let mut document = assembled();
            route(&mut document, "module-registry")["request_headers_to_remove"]
                .as_array_mut()
                .expect("module-registry request_headers_to_remove")
                .push(json!(CALL_CONTEXT_UPSTREAM_HEADERS[0]));
            refuses(&document, "differs from the generated one");

            let mut document = assembled_from(&functions_fixture_text());
            internal(&mut document)
                .pointer_mut(
                    "/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes",
                )
                .and_then(Value::as_array_mut)
                .expect("internal routes")
                .iter_mut()
                .find(|entry| {
                    text(entry, "name") == Some("registry-session.internal.product-permits")
                })
                .expect("permits product route")["request_headers_to_remove"]
                .as_array_mut()
                .expect("product request_headers_to_remove")
                .push(json!(CALL_CONTEXT_UPSTREAM_HEADERS[0]));
            function_refuses(
                &document,
                "registry-session.internal differs from the generated one",
            );

            let mut document = assembled_from(&review_runtime);
            listeners(&mut document)
                .iter_mut()
                .find(|listener| text(listener, "name") == Some(REVIEW_LISTENER))
                .expect("review listener")
                .pointer_mut(
                    "/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes/0/request_headers_to_remove",
                )
                .and_then(Value::as_array_mut)
                .expect("review source request_headers_to_remove")
                .push(json!(CALL_CONTEXT_UPSTREAM_HEADERS[0]));
            review_refuses(
                &document,
                "registry-session.review differs from the generated one",
            );
        }

        // Standalone verifier rejects altered allow-lists on its generated file.
        let (runtime, valid) = standalone_fixture();
        assert_refuses_altered_upstream_allowlist(
            &runtime,
            &valid,
            "standalone",
            CHECK_FILTER,
            "allowed headers",
            |document| filter_mut(chain(document), CHECK_FILTER),
        );
    }

    #[test]
    fn assembled_gateway_refuses_host_filter_or_log_touching_context_headers() {
        verified_against(FIXTURE, &assembled()).expect("baseline assembly passes");

        for header in CALL_CONTEXT_HEADERS {
            let upper = header.to_ascii_uppercase();
            let copy_req = format!("%REQ({header})%");

            // A kept host filter may not add, change or remove any context header
            // on a protected route.
            for mutation in [
                json!({"append": {"header": {"key": &upper, "value": "forged"}}}),
                json!({"remove": &upper}),
            ] {
                let mut document = assembled();
                assert_eq!(chain(&mut document)[6]["name"], "envoy.filters.http.rbac");
                chain(&mut document)[6]["typed_config"] = header_mutation(mutation);
                refuses(&document, "envoy.filters.http.rbac");
            }

            // Even an unkept host filter may not copy a context header.
            {
                let mut document = assembled();
                assert_eq!(chain(&mut document)[4]["name"], "envoy.filters.http.cors");
                chain(&mut document)[4]["typed_config"] = header_mutation(json!({
                    "append": {"header": {"key": "x-copy", "value": &copy_req}},
                }));
                refuses(&document, "copies a credential");
            }

            // Per-route host-filter overrides and header mutations above the
            // generated routes may not add, remove or copy context headers.
            let level_mutations = [
                (
                    "request_headers_to_add",
                    json!([{
                        "header": {"key": &upper, "value": "forged"},
                        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                    }]),
                    header,
                ),
                ("request_headers_to_remove", json!([&upper]), header),
                (
                    "request_headers_to_add",
                    json!([{"header": {"key": "x-copy", "value": &copy_req}}]),
                    "copies a credential header",
                ),
                (
                    "response_headers_to_add",
                    response_header("x-echo", &copy_req),
                    "copies a credential header",
                ),
            ];
            for pointer in ["/route_config", "/route_config/virtual_hosts/0"] {
                for config in [
                    json!({"set": {"key": &upper, "value": "forged"}}),
                    json!({"remove": &upper}),
                ] {
                    let mut document = assembled();
                    manager(&mut document).pointer_mut(pointer).expect("level")
                        ["typed_per_filter_config"] = json!({
                        "envoy.filters.http.cors": {
                            "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                            "config": config,
                        }
                    });
                    let found = findings(&document);
                    assert!(
                        found.iter().any(|finding| {
                            finding.contains("envoy.filters.http.cors")
                                && finding.contains("per-route configuration")
                        }),
                        "{pointer} {header}: {found:?}"
                    );
                }

                for (member, value, needle) in &level_mutations {
                    let mut document = assembled();
                    manager(&mut document).pointer_mut(pointer).expect("level")[*member] =
                        value.clone();
                    refuses(&document, needle);
                }
            }

            // A per-route override of a kept host filter on a host route may
            // not mention a context header either.
            {
                let mut document = assembled();
                host_routes(&mut document)
                    .iter_mut()
                    .find(|entry| text(entry, "name") == Some("host-api"))
                    .expect("host-api route")["typed_per_filter_config"] = json!({
                    "envoy.filters.http.rbac": {
                        "@type": "type.googleapis.com/envoy.config.route.v3.FilterConfig",
                        "config": {"remove": &upper},
                    }
                });
                let found = findings(&document);
                assert!(
                    found.iter().any(|finding| {
                        finding.contains("envoy.filters.http.rbac")
                            && finding.contains("per-route configuration")
                    }),
                    "host-api kept filter {header}: {found:?}"
                );
            }

            // A local reply mapper or body format may not copy a context header.
            {
                let mut document = assembled();
                manager(&mut document)["local_reply_config"]["mappers"]
                    .as_array_mut()
                    .expect("mappers")
                    .push(json!({
                        "filter": {"status_code_filter": {"comparison": {
                            "op": "EQ",
                            "value": {"default_value": 504, "runtime_key": "x"},
                        }}},
                        "headers_to_add": [{"header": {
                            "key": "x-echo",
                            "value": format!("%REQ({upper})%"),
                        }}],
                    }));
                refuses(&document, "copies a credential header");

                let mut document = assembled();
                manager(&mut document)["local_reply_config"]["body_format"] = json!({
                    "text_format_source": {"inline_string": &copy_req},
                });
                refuses(&document, "copies a credential header");
            }

            // Access logs and router upstream logs may not reference context headers.
            for log in [
                file_log(json!({"text_format": format!("%REQ({upper})%")})),
                file_log(json!({"json_format": {"seen": &copy_req}})),
            ] {
                let mut document = assembled();
                manager(&mut document)["access_log"] = log;
                refuses(&document, "access_log references a credential");
            }
            for log in [
                file_log(json!({"text_format": &copy_req})),
                json!([{"typed_config": {"additional_request_headers_to_log": [&upper]}}]),
            ] {
                let mut document = assembled();
                chain(&mut document).last_mut().expect("router")["typed_config"]["upstream_log"] =
                    log;
                refuses(&document, "upstream_log references a credential");
            }
        }

        // Control: literal header names in a JSON log format read nothing and pass.
        {
            let mut document = assembled();
            manager(&mut document)["access_log"] = file_log(json!({
                "json_format": {
                    "kind": CALL_CONTEXT_UPSTREAM_HEADERS[0],
                    "party": CALL_CONTEXT_UPSTREAM_HEADERS[1],
                }
            }));
            verified_against(FIXTURE, &document).expect("literal JSON log fields pass");
        }

        // Standalone verifier applies the same log and protected-header rules.
        let (standalone_runtime, standalone) = standalone_fixture();
        for header in CALL_CONTEXT_HEADERS {
            let copy_req = format!("%REQ({header})%");
            let mut document = standalone.clone();
            manager(&mut document)["access_log"] = file_log(json!({"text_format": &copy_req}));
            assert_refused_against(
                &standalone_runtime,
                &document,
                "access_log references a credential",
                &format!("standalone access_log {header}"),
            );

            let mut document = standalone.clone();
            chain(&mut document).last_mut().expect("router")["typed_config"]["upstream_log"] =
                file_log(json!({"text_format": &copy_req}));
            assert_refused_against(
                &standalone_runtime,
                &document,
                "upstream_log references a credential",
                &format!("standalone upstream_log {header}"),
            );

            for (member, value, needle) in [
                (
                    "request_headers_to_add",
                    json!([{
                        "header": {"key": header, "value": "forged"},
                        "append_action": "OVERWRITE_IF_EXISTS_OR_ADD",
                    }]),
                    header,
                ),
                ("request_headers_to_remove", json!([header]), header),
                (
                    "response_headers_to_add",
                    response_header("x-echo", &copy_req),
                    "copies a credential header",
                ),
            ] {
                let mut document = standalone.clone();
                virtual_hosts_of(&mut document)[0][member] = value;
                assert_refused_against(
                    &standalone_runtime,
                    &document,
                    needle,
                    &format!("standalone {member} {header}"),
                );
            }

            let mut document = standalone.clone();
            let at = chain(&mut document).len() - 1;
            chain(&mut document).insert(
                at,
                json!({
                    "name": "operator.mutate",
                    "typed_config": header_mutation(json!({"remove": header})),
                }),
            );
            assert_refused_against(
                &standalone_runtime,
                &document,
                "operator.mutate is not listed in gateway.hostFilters",
                &format!("standalone operator filter {header}"),
            );
        }
    }

    #[test]
    fn assembled_verifier_requires_exact_acting_for_route_and_rejects_omission() {
        let document = assembled();
        verified_against(FIXTURE, &document)
            .expect("assembled gateway with acting-for route passes");

        let routes = document
            .pointer("/static_resources/listeners/0/filter_chains/0/filters/0/typed_config/route_config/virtual_hosts/0/routes")
            .and_then(Value::as_array)
            .expect("virtual host routes");
        let acting_for_pos = routes
            .iter()
            .position(|entry| text(entry, "name") == Some("registry-session.acting-for"))
            .expect("assembled gateway must include registry-session.acting-for");
        let reserved_pos = routes
            .iter()
            .position(|entry| text(entry, "name") == Some("registry-session.reserved"))
            .expect("reserved route");
        assert!(
            acting_for_pos < reserved_pos,
            "registry-session.acting-for must precede registry-session.reserved"
        );
        assert_eq!(
            routes[acting_for_pos]["match"],
            json!({ "path": "/session/acting-for" })
        );
        assert_eq!(
            routes[acting_for_pos]["route"],
            json!({ "cluster": "registry-session-public" })
        );

        let mut omitted = assembled();
        let removed = host_routes(&mut omitted).remove(acting_for_pos);
        assert_eq!(text(&removed, "name"), Some("registry-session.acting-for"));
        refuses(
            &omitted,
            "the generated route registry-session.acting-for is missing",
        );

        let mut after_reserved = assembled();
        let moved = host_routes(&mut after_reserved).remove(acting_for_pos);
        host_routes(&mut after_reserved).insert(reserved_pos, moved);
        refuses(
            &after_reserved,
            "the generated route registry-session.acting-for is not at position",
        );
    }
}
