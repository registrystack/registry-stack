// SPDX-License-Identifier: Apache-2.0

//! Closed transport profile for checked declarations. The ordinary gateway
//! verifier has a broader contract for operator-authored assemblies.

use std::{
    collections::BTreeSet,
    net::{Ipv4Addr, SocketAddrV4},
    path::Path,
};

use registry_platform_config::{ListenerNetworkExposure, RuntimeFileCheck, TlsTermination};
use registry_platform_yaml::LocalId;
use serde_json::{json, Value};

use super::{
    checked_routes::{checked_prefix, overlaps, Finding, MAXIMUM_ENTRIES},
    verify::{Expected, MANAGER_TYPE, ROUTER_TYPE},
    GatewayRuntime, RuntimeConfig, ANSWER_MARKER_HEADER, CHECK_CLUSTER, PUBLIC_CLUSTER,
};

pub(super) type Refusal = (Finding, String);

const RESOURCES: &str = "/static_resources";
const LISTENERS: &str = "/static_resources/listeners";
const LISTENER: &str = "/static_resources/listeners/0";
const CHAINS: &str = "/static_resources/listeners/0/filter_chains";
const CHAIN: &str = "/static_resources/listeners/0/filter_chains/0";
const TLS: &str = "/static_resources/listeners/0/filter_chains/0/transport_socket";
const MANAGER: &str = "/static_resources/listeners/0/filter_chains/0/filters/0/typed_config";
const CLUSTERS: &str = "/static_resources/clusters";
const TLS_TYPE: &str =
    "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext";
const MANAGER_NAME: &str = "envoy.filters.network.http_connection_manager";

pub(super) fn ineligible_authored_transport(
    file: &RuntimeFileCheck<RuntimeConfig>,
) -> Option<&'static str> {
    [
        "/publicOrigin",
        "/listener",
        "/listener/bind",
        "/listener/tlsTermination",
        "/listener/networkExposure",
        "/checkListener",
        "/issuer",
        "/issuer/id",
        "/issuer/authorization",
        "/issuer/endSession",
        "/issuer/token",
        "/issuer/revocation",
        "/issuer/jwks",
        "/issuer/attemptTimeoutMilliseconds",
    ]
    .into_iter()
    .find(|path| file.defers(path))
    .or_else(|| {
        ["/listener", "/issuer"]
            .into_iter()
            .find(|path| file.defers_within(path))
    })
    .or_else(|| {
        [
            (
                "/listener/tlsTermination",
                &["loopback-plaintext", "operator-controlled-upstream"][..],
            ),
            ("/listener/networkExposure", &["private-address"][..]),
        ]
        .into_iter()
        .find_map(|(path, accepted)| {
            file.authored_scalar(path)
                .is_some_and(|(value, _)| !accepted.contains(&value))
                .then_some(path)
        })
    })
}

fn loopback(host: &str) -> Option<Ipv4Addr> {
    let address = host.parse::<Ipv4Addr>().ok()?;
    (address.is_loopback() && host == address.to_string()).then_some(address)
}

pub(super) fn runtime_sockets(runtime: &GatewayRuntime) -> Result<[SocketAddrV4; 3], Refusal> {
    let config = &runtime.loaded.config;
    let origin = config.public_origin.to_url();
    let invalid_origin = || (Finding::PublicOrigin, "/publicOrigin".to_owned());
    let host = origin.host_str().ok_or_else(invalid_origin)?;
    let ingress_ip = loopback(host).ok_or_else(invalid_origin)?;
    let ingress_port = origin
        .port_or_known_default()
        .filter(|port| *port > 0)
        .ok_or_else(invalid_origin)?;
    if origin.scheme() != "https" {
        return Err(invalid_origin());
    }

    let gateway = config
        .gateway
        .as_ref()
        .ok_or((Finding::RuntimeRefused, "/gateway".to_owned()))?;
    let authority = origin
        .port()
        .map_or_else(|| host.to_owned(), |port| format!("{host}:{port}"));
    if gateway
        .authority
        .as_ref()
        .is_some_and(|value| value.as_str() != authority)
    {
        return Err((Finding::PublicOrigin, "/gateway/authority".to_owned()));
    }

    for (pointer, endpoint) in config.issuer.endpoints() {
        if endpoint.to_url().scheme() != "https" {
            return Err((Finding::TransportSettings, pointer.to_owned()));
        }
    }
    if !matches!(
        config.listener.tls_termination,
        TlsTermination::LoopbackPlaintext | TlsTermination::OperatorControlledUpstream
    ) {
        return Err((
            Finding::TransportSettings,
            "/listener/tlsTermination".to_owned(),
        ));
    }
    if config.listener.network_exposure != ListenerNetworkExposure::PrivateAddress {
        return Err((
            Finding::TransportSettings,
            "/listener/networkExposure".to_owned(),
        ));
    }

    let service = &gateway.service;
    let ip = loopback(service.host.as_str())
        .ok_or((Finding::SessionSocket, "/gateway/service/host".to_owned()))?;
    let public = SocketAddrV4::new(ip, service.public_port.get() as u16);
    let check = SocketAddrV4::new(ip, service.check_port.get() as u16);
    if public == check {
        return Err((
            Finding::SessionSocket,
            "/gateway/service/checkPort".to_owned(),
        ));
    }
    for (path, actual, expected) in [
        ("/listener/bind", config.listener.bind.0, public),
        ("/checkListener", config.check_listener.0, check),
    ] {
        if actual != std::net::SocketAddr::V4(expected)
            || runtime
                .file
                .authored_scalar(path)
                .is_none_or(|(value, _)| value != expected.to_string())
        {
            return Err((Finding::SessionSocket, path.to_owned()));
        }
    }

    if !gateway.host_filters.is_empty() {
        return Err((Finding::RuntimeFilters, "/gateway/hostFilters".to_owned()));
    }
    let upstreams = config
        .modules
        .iter()
        .enumerate()
        .map(|(index, item)| ("modules", index, item.upstream.as_ref()))
        .chain(
            config
                .pages
                .iter()
                .enumerate()
                .map(|(index, item)| ("pages", index, item.upstream.as_ref())),
        );
    let mut names = BTreeSet::from([PUBLIC_CLUSTER, CHECK_CLUSTER]);
    for (list, index, upstream) in upstreams {
        let path = || format!("/{list}/{index}/upstream");
        let upstream = upstream.ok_or_else(|| (Finding::RuntimeInventory, path()))?;
        if !names.insert(upstream.cluster.as_str()) {
            return Err((Finding::RuntimeInventory, format!("{}/cluster", path())));
        }
        if !upstream.keep_host_filters.is_empty() {
            return Err((
                Finding::RuntimeFilters,
                format!("{}/keepHostFilters", path()),
            ));
        }
    }

    Ok([SocketAddrV4::new(ingress_ip, ingress_port), public, check])
}

fn keys(value: &Value, allowed: &[&str]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == allowed.len() && allowed.iter().all(|key| object.contains_key(*key))
    })
}

fn only(value: &Value) -> Option<&Value> {
    let [item] = value.as_array()?.as_slice() else {
        return None;
    };
    Some(item)
}

fn local_id(value: &Value) -> Option<&str> {
    value.as_str().filter(|value| LocalId::new(*value).is_ok())
}

fn socket(value: &Value) -> Option<SocketAddrV4> {
    let address = &value["socket_address"];
    if !keys(value, &["socket_address"]) || !keys(address, &["address", "port_value"]) {
        return None;
    }
    let host = loopback(address["address"].as_str()?)?;
    let port = u16::try_from(address["port_value"].as_u64()?).ok()?;
    (port > 0).then(|| SocketAddrV4::new(host, port))
}

fn closed_tls(value: &Value) -> bool {
    let typed = &value["typed_config"];
    let common = &typed["common_tls_context"];
    let Some(cert) = only(&common["tls_certificates"]) else {
        return false;
    };
    let filename = |value: &Value| {
        keys(value, &["filename"])
            && value["filename"]
                .as_str()
                .is_some_and(|path| Path::new(path).is_absolute() && !path.contains('\0'))
    };
    keys(value, &["name", "typed_config"])
        && value["name"] == "envoy.transport_sockets.tls"
        && keys(typed, &["@type", "common_tls_context"])
        && typed["@type"] == TLS_TYPE
        && keys(common, &["alpn_protocols", "tls_certificates"])
        && common["alpn_protocols"] == json!(["h2", "http/1.1"])
        && keys(cert, &["certificate_chain", "private_key"])
        && filename(&cert["certificate_chain"])
        && filename(&cert["private_key"])
}

fn profile(path: &str) -> Refusal {
    (Finding::AssemblyProfile, path.to_owned())
}

pub(super) fn verify_profile(
    expected: &Expected,
    document: &Value,
    sockets: [SocketAddrV4; 3],
    strip_matching_port: bool,
) -> Result<(), Refusal> {
    if !keys(document, &["static_resources"]) {
        return Err(profile(""));
    }
    let resources = &document["static_resources"];
    if !keys(resources, &["listeners", "clusters"]) {
        return Err(profile(RESOURCES));
    }
    let listener = only(&resources["listeners"]).ok_or_else(|| profile(LISTENERS))?;
    if !keys(listener, &["name", "address", "filter_chains"])
        || local_id(&listener["name"]).is_none()
        || socket(&listener["address"]) != Some(sockets[0])
    {
        return Err(profile(LISTENER));
    }
    let chain = only(&listener["filter_chains"]).ok_or_else(|| profile(CHAINS))?;
    if !keys(chain, &["transport_socket", "filters"]) {
        return Err(profile(CHAIN));
    }
    if !closed_tls(&chain["transport_socket"]) {
        return Err(profile(TLS));
    }
    let filter = only(&chain["filters"]).ok_or_else(|| profile(&format!("{CHAIN}/filters")))?;
    if !keys(filter, &["name", "typed_config"]) || filter["name"] != MANAGER_NAME {
        return Err(profile(&format!("{CHAIN}/filters/0")));
    }

    verify_manager(expected, &filter["typed_config"], strip_matching_port)?;
    verify_clusters(expected, &resources["clusters"], sockets)
}

fn verify_manager(
    expected: &Expected,
    manager: &Value,
    strip_matching_port: bool,
) -> Result<(), Refusal> {
    let mut members = vec![
        "@type",
        "stat_prefix",
        "codec_type",
        "strip_trailing_host_dot",
        "route_config",
        "http_filters",
        "local_reply_config",
    ];
    if strip_matching_port {
        members.push("strip_matching_host_port");
    }
    if !keys(manager, &members)
        || manager["@type"] != MANAGER_TYPE
        || local_id(&manager["stat_prefix"]).is_none()
        || manager["codec_type"] != "AUTO"
        || manager["strip_trailing_host_dot"] != true
        || (strip_matching_port && manager["strip_matching_host_port"] != true)
    {
        return Err(profile(MANAGER));
    }
    let http_filters = format!("{MANAGER}/http_filters");
    let filters = manager["http_filters"]
        .as_array()
        .ok_or_else(|| profile(&http_filters))?;
    let (router, generated_filters) = filters.split_last().ok_or_else(|| profile(&http_filters))?;
    if generated_filters.len() > expected.filters.len()
        || router
            != &json!({
                "name": "envoy.filters.http.router",
                "typed_config": {"@type": ROUTER_TYPE},
            })
    {
        return Err(profile(&http_filters));
    }
    if generated_filters != expected.filters.as_slice() {
        return Err((Finding::AssemblyMismatch, http_filters));
    }
    if manager["local_reply_config"] != expected.local_reply["local_reply_config"] {
        return Err((
            Finding::AssemblyMismatch,
            format!("{MANAGER}/local_reply_config"),
        ));
    }
    let route_config = &manager["route_config"];
    let route_config_path = format!("{MANAGER}/route_config");
    if !keys(route_config, &["name", "virtual_hosts"]) || local_id(&route_config["name"]).is_none()
    {
        return Err(profile(&route_config_path));
    }
    let host = only(&route_config["virtual_hosts"])
        .ok_or_else(|| profile(&format!("{route_config_path}/virtual_hosts")))?;
    let host_path = format!("{route_config_path}/virtual_hosts/0");
    if !keys(host, &["name", "domains", "routes"])
        || local_id(&host["name"]).is_none()
        || host["domains"] != json!([expected.authority])
    {
        return Err(profile(&host_path));
    }
    let routes_path = format!("{host_path}/routes");
    let routes = host["routes"]
        .as_array()
        .ok_or_else(|| profile(&routes_path))?;
    let tail = routes
        .strip_prefix(expected.routes.as_slice())
        .ok_or_else(|| (Finding::AssemblyMismatch, routes_path.clone()))?;
    if tail.len() > MAXIMUM_ENTRIES {
        return Err(profile(&routes_path));
    }
    let mut names = BTreeSet::new();
    let mut prefixes: Vec<_> = expected.prefixes.iter().map(String::as_str).collect();
    for (index, route) in routes.iter().enumerate() {
        let refusal = || profile(&format!("{routes_path}/{index}"));
        let name = route["name"]
            .as_str()
            .filter(|name| names.insert(*name))
            .ok_or_else(refusal)?;
        if index < expected.routes.len() {
            continue;
        }
        let prefix = route["match"]["prefix"]
            .as_str()
            .filter(|prefix| checked_prefix(prefix))
            .ok_or_else(refusal)?;
        if LocalId::new(name).is_err()
            || prefixes.iter().any(|other| overlaps(prefix, other))
            || *route
                != json!({
                    "name": name,
                    "match": {"prefix": prefix},
                    "direct_response": {"status": 404},
                    "response_headers_to_remove": [ANSWER_MARKER_HEADER],
                })
        {
            return Err(refusal());
        }
        prefixes.push(prefix);
    }
    Ok(())
}

fn inventory(path: &str) -> Refusal {
    (Finding::ClusterInventory, path.to_owned())
}

fn verify_clusters(
    expected: &Expected,
    clusters: &Value,
    sockets: [SocketAddrV4; 3],
) -> Result<(), Refusal> {
    let clusters = clusters.as_array().ok_or_else(|| inventory(CLUSTERS))?;
    for (offset, name) in [PUBLIC_CLUSTER, CHECK_CLUSTER].into_iter().enumerate() {
        let mut matching = clusters
            .iter()
            .enumerate()
            .filter(|(_, cluster)| cluster["name"] == name);
        let (index, cluster) = matching
            .next()
            .ok_or((Finding::ReservedClusters, CLUSTERS.to_owned()))?;
        if matching.next().is_some() || *cluster != expected.clusters[offset] {
            return Err((Finding::ReservedClusters, format!("{CLUSTERS}/{index}")));
        }
    }

    let mut names: BTreeSet<_> = expected.protected.iter().map(String::as_str).collect();
    if clusters.len() != names.len() {
        return Err(inventory(CLUSTERS));
    }
    let mut occupied = BTreeSet::from(sockets);
    if occupied.len() != sockets.len() {
        return Err(inventory(CLUSTERS));
    }
    for (index, cluster) in clusters.iter().enumerate() {
        let path = format!("{CLUSTERS}/{index}");
        let name = cluster["name"]
            .as_str()
            .filter(|name| names.remove(name))
            .ok_or_else(|| inventory(&path))?;
        if matches!(name, PUBLIC_CLUSTER | CHECK_CLUSTER) {
            continue;
        }
        let assignment = &cluster["load_assignment"];
        let locality = only(&assignment["endpoints"]).ok_or_else(|| inventory(&path))?;
        let lb = only(&locality["lb_endpoints"]).ok_or_else(|| inventory(&path))?;
        let endpoint = &lb["endpoint"];
        if !keys(
            cluster,
            &["name", "type", "connect_timeout", "load_assignment"],
        ) || cluster["type"] != "STATIC"
            || cluster["connect_timeout"] != "2s"
            || !keys(assignment, &["cluster_name", "endpoints"])
            || assignment["cluster_name"] != name
            || !keys(locality, &["lb_endpoints"])
            || !keys(lb, &["endpoint"])
            || !keys(endpoint, &["address"])
            || !socket(&endpoint["address"]).is_some_and(|destination| occupied.insert(destination))
        {
            return Err(inventory(&path));
        }
    }
    Ok(())
}
