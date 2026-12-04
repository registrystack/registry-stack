// SPDX-License-Identifier: Apache-2.0

//! The `sourcePair` block of a Casework module and the `senderListener` it
//! needs.
//!
//! A Casework project whose review policy reads its source live needs, on the
//! reviewer's calls, a second bearer for the source (`Registry-Source-
//! Authorization`) and the source access profile (`Registry-Source-Profile`)
//! beside the Casework bearer. For the closed set of calls that take them, the
//! service sends the call to Casework itself, from its own listener, so the
//! source bearer never travels on a check response. This block says where
//! Casework is, how the service reaches it, which source audience the second
//! bearer has, and which source profile each sign-in kind uses. A page never
//! chooses any of them.

use std::{collections::BTreeMap, net::IpAddr};

use registry_platform_config::{
    ExplicitClass, ExplicitProductionSetting, ListenerBind, ListenerNetworkExposure,
    PrivateListenerConfig, SecretReference, Stated,
};
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU32, BoundedU64, Invalid, LocalId, Url,
};
use serde::{Deserialize, Deserializer};

use super::{
    block_finding, clean_prefix, prefix_holds, Finding, ModuleAudience, ModuleConfig,
    ModuleProduct, RuntimeConfig,
};
use crate::sender::shapes::prefix_holds_a_shape;

/// The longest sender deadline, in seconds.
const MAXIMUM_DEADLINE_SECONDS: u64 = 60;
/// The sender deadline when the file names none: below the page client's
/// default timeout of 10 seconds, so a page does not give up on a write the
/// service is still sending.
const DEFAULT_DEADLINE_SECONDS: u64 = 9;
/// The largest request body the sender may be allowed to read: 1 MiB.
const MAXIMUM_REQUEST_BYTES: u32 = 1_048_576;
/// The request body bound when the file names none: 256 KiB.
const DEFAULT_REQUEST_BYTES: u32 = 262_144;
/// The most sends in flight across every session.
const MAXIMUM_CONCURRENT_SENDS: u32 = 64;
const DEFAULT_CONCURRENT_SENDS: u32 = 32;
/// The most sends in flight for one session.
const MAXIMUM_CONCURRENT_SENDS_PER_SESSION: u32 = 32;
const DEFAULT_CONCURRENT_SENDS_PER_SESSION: u32 = 8;

static CONTROLLED_LOOPBACK: ExplicitProductionSetting = ExplicitProductionSetting {
    code: "platform.posture.session-sender-controlled-loopback",
    key: "peerTransport",
    summary: "Reviewers' tokens go to Casework over plain HTTP on a loopback address, trusting every process that can bind or read it",
};

/// How the service reaches the Casework peer.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq)]
#[cfg_attr(feature = "schema", derive(serde::Serialize, schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum PeerTransport {
    /// HTTPS, verified against `caBundleRef` only. The default.
    #[default]
    VerifiedTls,
    /// Plain HTTP to a numeric loopback address. Every process that can bind
    /// or read that address is trusted with reviewers' tokens. An explicit
    /// production setting.
    ControlledLoopback,
}

impl ExplicitClass for PeerTransport {
    const SETTINGS: &'static [&'static ExplicitProductionSetting] = &[&CONTROLLED_LOOPBACK];

    fn explicit_setting(&self) -> Option<&'static ExplicitProductionSetting> {
        match self {
            Self::VerifiedTls => None,
            Self::ControlledLoopback => Some(&CONTROLLED_LOOPBACK),
        }
    }
}

checked_text!(
    /// A source access profile identifier, as Casework reads it from
    /// `Registry-Source-Profile`: 1 to 128 ASCII letters, digits, `-`, `_`,
    /// `.` or `:`.
    SourceProfile,
    |text| {
        (1..=128).contains(&text.len())
            && text
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b':'))
    },
    Invalid::expected(
        "a source access profile of 1 to 128 ASCII letters, digits, hyphens, underscores, dots, \
         or colons",
        "Write the source access profile exactly as the source declares it."
    )
);

/// The source pair the service attaches when it sends a reviewer's call to
/// Casework.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct SourcePairConfig {
    /// The audience of the second bearer, the source token: `person` for the
    /// file's `personAudience`, or an absolute URI. Every kind the module
    /// admits gets it at sign-in.
    pub source_audience: ModuleAudience,
    /// The source access profile sent with each sign-in kind's calls, keyed by
    /// kind. Every kind in the module's `signIns` needs one, and only those.
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "crate::schema::source_profiles_schema")
    )]
    pub source_profiles: BTreeMap<LocalId, SourceProfile>,
    /// Casework's origin with an optional base path that ends with `/`, as the
    /// service reaches it: `https` with `caBundleRef`, or `http` to a numeric
    /// loopback address with `peerTransport: controlled-loopback`.
    pub peer: Url,
    /// Secret reference to the PEM roots that verify the peer. Required for
    /// `https`; the system roots are never used.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "SecretReference", skip_serializing_if = "Option::is_none")
    )]
    pub ca_bundle_ref: Option<SecretReference>,
    /// `verified-tls` (the default) or `controlled-loopback`, an explicit
    /// production setting for plain HTTP to a numeric loopback address.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "Stated<PeerTransport>",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub peer_transport: Option<Stated<PeerTransport>>,
    /// How long one send may take, from reading the request body to the end of
    /// Casework's answer. The generated gateway route waits one second more.
    /// Default: 9.
    #[serde(default = "default_deadline")]
    pub deadline_seconds: BoundedU64<1, MAXIMUM_DEADLINE_SECONDS>,
    /// The largest request body the sender reads. Default: 262144.
    #[serde(default = "default_request_bytes")]
    pub maximum_request_bytes: BoundedU32<1, MAXIMUM_REQUEST_BYTES>,
    /// The most sends in flight across every session. Default: 32.
    #[serde(default = "default_concurrent_sends")]
    pub maximum_concurrent_sends: BoundedU32<1, MAXIMUM_CONCURRENT_SENDS>,
    /// The most sends in flight for one session, at most
    /// `maximumConcurrentSends`. Default: 8.
    #[serde(default = "default_concurrent_sends_per_session")]
    pub maximum_concurrent_sends_per_session: BoundedU32<1, MAXIMUM_CONCURRENT_SENDS_PER_SESSION>,
}

fn default_deadline() -> BoundedU64<1, MAXIMUM_DEADLINE_SECONDS> {
    BoundedU64::new(DEFAULT_DEADLINE_SECONDS).expect("the default deadline is within its bounds")
}

fn default_request_bytes() -> BoundedU32<1, MAXIMUM_REQUEST_BYTES> {
    BoundedU32::new(DEFAULT_REQUEST_BYTES).expect("the default body bound is within its bounds")
}

fn default_concurrent_sends() -> BoundedU32<1, MAXIMUM_CONCURRENT_SENDS> {
    BoundedU32::new(DEFAULT_CONCURRENT_SENDS).expect("the default cap is within its bounds")
}

fn default_concurrent_sends_per_session() -> BoundedU32<1, MAXIMUM_CONCURRENT_SENDS_PER_SESSION> {
    BoundedU32::new(DEFAULT_CONCURRENT_SENDS_PER_SESSION)
        .expect("the default per-session cap is within its bounds")
}

impl SourcePairConfig {
    /// The transport the file states, `verified-tls` when it states none.
    #[must_use]
    pub fn peer_transport(&self) -> PeerTransport {
        self.peer_transport
            .as_ref()
            .map_or(PeerTransport::VerifiedTls, |stated| *stated.get())
    }

    /// The source profile for calls of sign-in kind `kind`.
    #[must_use]
    pub fn source_profile(&self, kind: &str) -> Option<&SourceProfile> {
        self.source_profiles
            .iter()
            .find(|(declared, _)| declared.as_str() == kind)
            .map(|(_, profile)| profile)
    }
}

impl RuntimeConfig {
    /// The module that carries the source pair, with its block. A file the
    /// loader accepts has at most one.
    #[must_use]
    pub fn source_pair(&self) -> Option<(&ModuleConfig, &SourcePairConfig)> {
        self.modules
            .iter()
            .find_map(|module| module.source_pair.as_ref().map(|pair| (module, pair)))
    }

    /// The audience `audience` names: its own URI, or the person audience.
    /// `None` only for a document the loader refuses.
    #[must_use]
    pub fn audience_of<'a>(&'a self, audience: &'a ModuleAudience) -> Option<&'a str> {
        match audience {
            ModuleAudience::Person => self
                .person_audience
                .as_ref()
                .map(super::ResourceUri::as_str),
            ModuleAudience::Resource(resource) => Some(resource.as_str()),
        }
    }
}

/// Every refusal and warning about the source pair and its listener.
pub(super) fn source_pair_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let mut first: Option<usize> = None;
    for (index, module) in config.modules.iter().enumerate() {
        let Some(pair) = &module.source_pair else {
            continue;
        };
        let base = format!("/modules/{index}/sourcePair");
        if module.product != Some(ModuleProduct::Casework) {
            findings.push(Finding::new(
                "platform.session-runtime.source-pair-not-casework",
                &base,
                "sourcePair is accepted only on a module with product: casework",
                "Move sourcePair to the Casework module, or remove it.",
            ));
        }
        if first.is_some() {
            findings.push(Finding::new(
                "platform.session-runtime.source-pair-duplicate",
                &base,
                "another module already has a sourcePair, and a file holds at most one",
                "Keep sourcePair on one Casework module.",
            ));
        } else {
            first = Some(index);
        }
        source_profile_findings(module, pair, &base, findings);
        source_audience_findings(config, module, pair, &base, defers, findings);
        peer_findings(config, pair, &base, defers, findings);
        if pair.maximum_concurrent_sends_per_session.get() > pair.maximum_concurrent_sends.get() {
            findings.push(Finding::new(
                "platform.session-runtime.source-pair-session-cap-above-global",
                &format!("{base}/maximumConcurrentSendsPerSession"),
                "maximumConcurrentSendsPerSession is above maximumConcurrentSends",
                "Write a per-session cap no higher than the global cap.",
            ));
        }
        shadow_findings(config, index, module, findings);
        rewrite_findings(index, module, pair, defers, findings);
    }
    sender_listener_findings(config, first, defers, findings);
}

/// The paired module's ordinary route, when it has one, reaches the same
/// Casework path as the sender. Its effective rewrite (`prefixRewrite`, or the
/// prefix itself, since a route without one forwards the path as it is) must be
/// the peer's base path, without its closing `/` when the prefix has none.
/// Otherwise a public path other than the sender's own could reach a Casework
/// call only the sender sends, past the check that refuses those calls by
/// their public path.
fn rewrite_findings(
    index: usize,
    module: &ModuleConfig,
    pair: &SourcePairConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let Some(upstream) = &module.upstream else {
        return;
    };
    let rewrite_pointer = format!("/modules/{index}/upstream/prefixRewrite");
    // A value still to come from the environment is compared once it does.
    if [
        rewrite_pointer.clone(),
        format!("/modules/{index}/prefix"),
        format!("/modules/{index}/sourcePair/peer"),
    ]
    .iter()
    .any(|deferred| defers(deferred))
    {
        return;
    }
    // A peer that is no URL is refused on its own.
    let Ok(peer) = url::Url::parse(pair.peer.as_str()) else {
        return;
    };
    let base = peer.path();
    let prefix = module.prefix.as_str();
    let sender = if prefix.ends_with('/') {
        base
    } else {
        base.strip_suffix('/').unwrap_or(base)
    };
    let (ordinary, pointer) = match &upstream.prefix_rewrite {
        Some(rewrite) => (rewrite.as_str(), rewrite_pointer),
        None => (prefix, format!("/modules/{index}/upstream")),
    };
    if ordinary != sender {
        // A prefix without its closing / and a peer at the root leave no
        // rewrite to match: the sender's mapping is then the empty path.
        let action = if sender.is_empty() {
            "End the prefix with / and set prefixRewrite: /, or give the peer a base path below \
             the root."
        } else {
            "Set prefixRewrite to the peer's base path (without its closing / when the prefix \
             has none)."
        };
        findings.push(Finding::new(
            "platform.session-runtime.source-pair-rewrite-differs",
            &pointer,
            "the ordinary route of the module with sourcePair reaches another Casework path than \
             the sender sends to (without prefixRewrite it forwards the public path as it is), \
             so another public path could reach a Casework call only the sender may send",
            action,
        ));
    }
}

/// The module names its kinds, and the profiles name exactly those kinds: the
/// profile is fixed per kind by the operator, never chosen by a page.
fn source_profile_findings(
    module: &ModuleConfig,
    pair: &SourcePairConfig,
    base: &str,
    findings: &mut Vec<Finding>,
) {
    let Some(kinds) = &module.sign_ins else {
        findings.push(Finding::new(
            "platform.session-runtime.source-pair-sign-ins-required",
            base,
            "a module with sourcePair must list the sign-in kinds it admits under signIns",
            "List the module's kinds under signIns, and give each a source profile.",
        ));
        return;
    };
    for kind in kinds.iter() {
        if !pair.source_profiles.contains_key(kind) {
            findings.push(Finding::new(
                "platform.session-runtime.source-profile-missing",
                &format!("{base}/sourceProfiles"),
                &format!(
                    "sourceProfiles names no source profile for the kind {}, which the module \
                     admits",
                    kind.as_str()
                ),
                "Give every kind in the module's signIns a source profile.",
            ));
        }
    }
    for kind in pair.source_profiles.keys() {
        if !kinds.iter().any(|admitted| admitted == kind) {
            findings.push(Finding::new(
                "platform.session-runtime.source-profile-unknown-kind",
                &format!(
                    "{base}/sourceProfiles/{}",
                    escape_pointer_segment(kind.as_str())
                ),
                "sourceProfiles names a kind the module's signIns does not admit",
                "Remove the entry, or add the kind to the module's signIns.",
            ));
        }
    }
}

/// The source audience exists, differs from Casework's own, and is shared with
/// no other product than the source's.
fn source_audience_findings(
    config: &RuntimeConfig,
    module: &ModuleConfig,
    pair: &SourcePairConfig,
    base: &str,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let pointer = format!("{base}/sourceAudience");
    if defers(&pointer) || defers("/personAudience") {
        return;
    }
    let Some(source) = config.audience_of(&pair.source_audience) else {
        findings.push(Finding::new(
            "platform.session-runtime.person-audience-missing",
            &pointer,
            "the source audience is the person audience, but personAudience is not declared",
            "Declare personAudience, or write the source audience as an absolute URI.",
        ));
        return;
    };
    // A module audience still to come from the environment is compared once
    // it does, not through its stand-in.
    let module_pointer = |index: usize| format!("/modules/{index}/audience");
    let own = base
        .strip_suffix("/sourcePair")
        .map(|module| format!("{module}/audience"));
    if !own.as_deref().is_some_and(defers) && config.module_audience(module) == Some(source) {
        findings.push(Finding::new(
            "platform.session-runtime.source-audience-not-distinct",
            &pointer,
            "the source audience is the Casework module's own audience, so the two tokens of \
             the pair would be one",
            "Write the source's audience, distinct from the Casework audience.",
        ));
        return;
    }
    if pair.source_audience == ModuleAudience::Person {
        return;
    }
    let shared = config.modules.iter().enumerate().any(|(index, other)| {
        !matches!(other.product, Some(ModuleProduct::Breg))
            && !defers(&module_pointer(index))
            && config.module_audience(other) == Some(source)
    });
    if shared {
        findings.push(Finding::new(
            "platform.session-runtime.source-audience-shared",
            &pointer,
            "the source audience is the audience of a module that is not a BReg module",
            "Write the audience of the source the Casework project reads.",
        ));
    }
}

/// The peer is one origin with an optional base path, reached over verified
/// TLS, or over plain HTTP to a numeric loopback address only when the file
/// says so.
fn peer_findings(
    config: &RuntimeConfig,
    pair: &SourcePairConfig,
    base: &str,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let peer_pointer = format!("{base}/peer");
    if let Some(reference) = &pair.ca_bundle_ref {
        let field = format!("{}.caBundleRef", base[1..].replace('/', "."));
        if let Err(error) = config
            .secret_providers
            .check_reference(&field, reference.as_str())
        {
            findings.push(block_finding(&error));
        }
    }
    if defers(&peer_pointer) {
        return;
    }
    let url = pair.peer.to_url();
    // Written as it parses, so the address the service dials is the one the
    // file shows: no dot segment, default port, or upper-case scheme or host.
    if pair.peer.as_str() != url.as_str() || !peer_is_origin_and_base_path(&url) {
        findings.push(Finding::new(
            "platform.session-runtime.source-pair-peer-not-origin",
            &peer_pointer,
            "peer is not an http or https origin with an optional base path that ends with /, \
             written in its canonical form, without user information, query, or fragment",
            "Write the origin the service reaches Casework at, such as \
             https://casework.internal:8543/.",
        ));
        return;
    }
    let transport = pair.peer_transport();
    match (url.scheme(), transport) {
        ("https", PeerTransport::VerifiedTls) => {
            if pair.ca_bundle_ref.is_none() {
                findings.push(Finding::new(
                    "platform.session-runtime.source-pair-ca-bundle-missing",
                    &peer_pointer,
                    "an https peer needs caBundleRef: the service never uses the system roots \
                     for it",
                    "Name the PEM roots that verify Casework's certificate under caBundleRef.",
                ));
            }
        }
        ("https", PeerTransport::ControlledLoopback) => findings.push(Finding::new(
            "platform.session-runtime.source-pair-transport-mismatch",
            &format!("{base}/peerTransport"),
            "peerTransport controlled-loopback applies only to a plain http peer",
            "Remove peerTransport for an https peer.",
        )),
        (_, PeerTransport::VerifiedTls) => findings.push(Finding::new(
            "platform.session-runtime.source-pair-plain-peer",
            &peer_pointer,
            "peer uses plain http, which needs peerTransport: controlled-loopback and a numeric \
             loopback address",
            "Write an https peer with caBundleRef, or a numeric loopback http peer with \
             peerTransport: controlled-loopback.",
        )),
        (_, PeerTransport::ControlledLoopback) => {
            if !numeric_loopback(&url) {
                findings.push(Finding::new(
                    "platform.session-runtime.source-pair-loopback-not-numeric",
                    &peer_pointer,
                    "a controlled-loopback peer must be a numeric loopback address such as \
                     127.0.0.1 or [::1], never a name",
                    "Write the loopback address Casework listens on.",
                ));
            }
            if pair.ca_bundle_ref.is_some() {
                findings.push(Finding::new(
                    "platform.session-runtime.source-pair-ca-bundle-unused",
                    &format!("{base}/caBundleRef"),
                    "caBundleRef applies only to an https peer",
                    "Remove caBundleRef, or use an https peer.",
                ));
            }
        }
    }
}

fn peer_is_origin_and_base_path(url: &url::Url) -> bool {
    matches!(url.scheme(), "http" | "https")
        && url.host().is_some()
        && url.username().is_empty()
        && url.password().is_none()
        && url.query().is_none()
        && url.fragment().is_none()
        && url.path().ends_with('/')
        && clean_prefix(url.path())
}

/// Whether the host is written as a loopback IP address, not a name.
fn numeric_loopback(url: &url::Url) -> bool {
    let host = url.host_str().unwrap_or_default();
    host.trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<IpAddr>()
        .is_ok_and(|address| address.is_loopback())
}

/// No other module or page prefix below the source-pair module's prefix may
/// take a shape call away from the sender. Such a call would reach the other
/// route without the source pair.
fn shadow_findings(
    config: &RuntimeConfig,
    index: usize,
    module: &ModuleConfig,
    findings: &mut Vec<Finding>,
) {
    let own = module.prefix.as_str();
    let routes = config
        .modules
        .iter()
        .enumerate()
        .filter(|(other, _)| *other != index)
        .map(|(other, route)| (format!("/modules/{other}/prefix"), route.prefix.as_str()))
        .chain(
            config
                .pages
                .iter()
                .enumerate()
                .map(|(page, route)| (format!("/pages/{page}/prefix"), route.prefix.as_str())),
        );
    let bare = own.trim_end_matches('/');
    for (pointer, prefix) in routes {
        if prefix.len() <= own.len() || !prefix_holds(own, prefix) {
            continue;
        }
        if prefix_holds_a_shape(&prefix[bare.len()..]) {
            findings.push(Finding::new(
                "platform.session-runtime.source-pair-shape-shadowed",
                &pointer,
                "the prefix sits under the source-pair module's prefix and holds a Casework call \
                 that needs the source pair, which would then reach this route without it",
                "Move the route outside the Casework module's prefix, or below a path no source-pair \
                 call uses.",
            ));
        }
    }
}

/// `senderListener` is required with a source pair and refused without one. It
/// follows the check listener's exposure rules and differs from both other
/// listeners.
fn sender_listener_findings(
    config: &RuntimeConfig,
    source_pair: Option<usize>,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let Some(sender) = config.sender_listener else {
        if let Some(index) = source_pair {
            findings.push(Finding::new(
                "platform.session-runtime.sender-listener-missing",
                &format!("/modules/{index}/sourcePair"),
                "a module has sourcePair, but the file names no senderListener",
                "Name the private address the gateway sends source-pair calls to under \
                 senderListener.",
            ));
        }
        sender_port_findings(config, source_pair, findings);
        return;
    };
    if source_pair.is_none() {
        findings.push(Finding::new(
            "platform.session-runtime.sender-listener-without-source-pair",
            "/senderListener",
            "senderListener is named, but no module has a sourcePair",
            "Remove senderListener, or add sourcePair to the Casework module.",
        ));
    }
    let listener = PrivateListenerConfig {
        bind: sender,
        ..config.listener
    };
    if !listener.is_valid() {
        findings.push(Finding::new(
            "platform.session-runtime.sender-public-bind",
            "/senderListener",
            "senderListener is not a loopback or private address the listener's tlsTermination \
             and networkExposure allow",
            "Bind a loopback address, or a private address only the gateway can reach.",
        ));
    }
    if config.listener.network_exposure == ListenerNetworkExposure::ContainerPrivate
        && sender.ip().is_unspecified()
    {
        findings.push(Finding::warning(
            "platform.session-runtime.sender-listener-unspecified",
            "/senderListener",
            "senderListener binds the unspecified address in a container network, so every peer \
             on that network can reach the sender, which sends reviewers' calls with their \
             tokens to anyone holding a session cookie",
            "Bind the address only the gateway reaches, or restrict the sender port to the \
             gateway with a network policy.",
        ));
    }
    let same = |other: ListenerBind| other == sender;
    if (same(config.listener.bind) && !defers("/listener/bind"))
        || (same(config.check_listener) && !defers("/checkListener"))
    {
        findings.push(Finding::new(
            "platform.session-runtime.sender-listener-not-distinct",
            "/senderListener",
            "senderListener is the same address as listener.bind or checkListener",
            "Give the sender its own address, reachable only by the gateway.",
        ));
    }
    sender_port_findings(config, source_pair, findings);
}

/// With a gateway block, the gateway reaches the sender on its own port.
fn sender_port_findings(
    config: &RuntimeConfig,
    source_pair: Option<usize>,
    findings: &mut Vec<Finding>,
) {
    let Some(gateway) = &config.gateway else {
        return;
    };
    let service = &gateway.service;
    match (service.sender_port, source_pair) {
        (None, Some(_)) => findings.push(Finding::new(
            "platform.session-runtime.gateway-sender-port-missing",
            "/gateway/service",
            "a module has sourcePair, but gateway.service names no senderPort",
            "Name the port of the service's senderListener under gateway.service.senderPort.",
        )),
        (Some(_), None) => findings.push(Finding::new(
            "platform.session-runtime.gateway-sender-port-without-source-pair",
            "/gateway/service/senderPort",
            "gateway.service.senderPort is named, but no module has a sourcePair",
            "Remove senderPort, or add sourcePair to the Casework module.",
        )),
        (Some(port), Some(_))
            if port.get() == service.public_port.get()
                || port.get() == service.check_port.get() =>
        {
            findings.push(Finding::new(
                "platform.session-runtime.gateway-ports-equal",
                "/gateway/service/senderPort",
                "gateway.service.senderPort is the same port as publicPort or checkPort",
                "Give the sender its own port, the one senderListener binds.",
            ));
        }
        _ => {}
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::config::{
        check_runtime,
        tests::{code, document, findings_of, found, load, refused, written, TEST_PRODUCTION},
    };

    /// [`document`] with a source pair on its Casework module.
    pub(crate) fn paired() -> String {
        document()
            .replace(
                "checkListener: 10.0.0.5:8121\n",
                "checkListener: 10.0.0.5:8121\nsenderListener: 10.0.0.5:8122\n",
            )
            .replace(
                "    signIns: [staff]\n",
                "    signIns: [staff]\n    sourcePair:\n      sourceAudience: person\n      \
                 sourceProfiles:\n        staff: proposal-reviewer\n      peer: \
                 https://casework.internal:8543/\n      caBundleRef: secret:file/casework-ca.pem\n",
            )
    }

    /// [`paired`] with the BReg and Documents modules admitting only citizens,
    /// so the staff kind reaches no BReg route.
    pub(crate) fn paired_without_breg_route() -> String {
        paired()
            .replace(
                "    prefix: /api/registry/\n    audience: person\n",
                "    prefix: /api/registry/\n    audience: person\n    signIns: [citizen]\n",
            )
            .replace(
                "    prefix: /api/documents/\n    audience: person\n",
                "    prefix: /api/documents/\n    audience: person\n    signIns: [citizen]\n",
            )
    }

    fn with_peer(peer: &str, extra: &str) -> String {
        paired().replace(
            "      peer: https://casework.internal:8543/\n      caBundleRef: \
                 secret:file/casework-ca.pem\n",
            &format!("      peer: {peer}\n{extra}"),
        )
    }

    // Test 1: the block's own rules, the audience sets and the listener.

    #[test]
    fn a_source_pair_on_the_casework_module_loads_with_its_defaults() {
        let config = load(&paired()).unwrap_or_else(|error| panic!("{error}"));
        let (module, pair) = config.source_pair().expect("the source pair");
        assert_eq!(module.id.as_str(), "casework");
        assert_eq!(pair.peer_transport(), PeerTransport::VerifiedTls);
        assert_eq!(
            pair.source_profile("staff").unwrap().as_str(),
            "proposal-reviewer"
        );
        assert!(pair.source_profile("citizen").is_none());
        assert_eq!(pair.deadline_seconds.get(), 9);
        assert_eq!(pair.maximum_request_bytes.get(), 262_144);
        assert_eq!(pair.maximum_concurrent_sends.get(), 32);
        assert_eq!(pair.maximum_concurrent_sends_per_session.get(), 8);
        assert_eq!(
            config.sender_listener.map(ListenerBind::socket_addr),
            Some("10.0.0.5:8122".parse().unwrap())
        );
        let (_directory, path) = written(&paired());
        let check = check_runtime(&path, true, TEST_PRODUCTION);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
        assert!(check.explicit_settings.is_empty());
    }

    #[test]
    fn the_source_audience_enters_every_admitted_kind_without_a_breg_route() {
        let plain = load(
            &paired_without_breg_route()
                .replace("senderListener: 10.0.0.5:8122\n", "")
                .replace(
                    "    sourcePair:\n      sourceAudience: person\n      sourceProfiles:\n        \
                     staff: proposal-reviewer\n      peer: https://casework.internal:8543/\n      \
                     caBundleRef: secret:file/casework-ca.pem\n",
                    "",
                ),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            plain.audience_set("staff"),
            ["https://casework.example/api"]
        );
        let paired = load(&paired_without_breg_route()).unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            paired.audience_set("staff"),
            ["https://api.example/person", "https://casework.example/api"]
        );
        assert_eq!(
            paired.audience_set("citizen"),
            ["https://api.example/person"]
        );
        let own = load(&paired_without_breg_route().replace(
            "sourceAudience: person",
            "sourceAudience: https://registry.example/api",
        ))
        .unwrap_or_else(|error| panic!("{error}"));
        assert_eq!(
            own.audience_set("staff"),
            [
                "https://casework.example/api",
                "https://registry.example/api"
            ]
        );
    }

    #[test]
    fn a_source_pair_belongs_to_one_casework_module() {
        refused(
            &paired().replace("product: casework\n", "product: messaging\n"),
            &code("source-pair-not-casework"),
            "/modules/2/sourcePair",
        );
        let second = paired().replace(
            "pages:\n",
            "  - id: casework-two\n    product: casework\n    prefix: /api/casework-two/\n    \
             audience: https://casework.example/api\n    signIns: [staff]\n    sourcePair:\n      \
             sourceAudience: person\n      sourceProfiles:\n        staff: proposal-reviewer\n      \
             peer: https://casework.internal:8543/\n      caBundleRef: \
             secret:file/casework-ca.pem\npages:\n",
        );
        refused(
            &second,
            &code("source-pair-duplicate"),
            "/modules/3/sourcePair",
        );
    }

    #[test]
    fn every_admitted_kind_has_exactly_one_source_profile() {
        refused(
            &paired().replace("    signIns: [staff]\n    sourcePair", "    sourcePair"),
            &code("source-pair-sign-ins-required"),
            "/modules/2/sourcePair",
        );
        refused(
            &paired().replace(
                "signIns: [staff]\n    sourcePair",
                "signIns: [staff, citizen]\n    sourcePair",
            ),
            &code("source-profile-missing"),
            "/modules/2/sourcePair/sourceProfiles",
        );
        refused(
            &paired().replace(
                "        staff: proposal-reviewer\n",
                "        staff: proposal-reviewer\n        citizen: proposal-reviewer\n",
            ),
            &code("source-profile-unknown-kind"),
            "/modules/2/sourcePair/sourceProfiles/citizen",
        );
        let two = load(
            &paired()
                .replace(
                    "signIns: [staff]\n    sourcePair",
                    "signIns: [staff, citizen]\n    sourcePair",
                )
                .replace(
                    "        staff: proposal-reviewer\n",
                    "        staff: proposal-reviewer\n        citizen: proposal-supervisor\n",
                ),
        )
        .unwrap_or_else(|error| panic!("{error}"));
        let (_, pair) = two.source_pair().unwrap();
        assert_eq!(
            pair.source_profile("staff").unwrap().as_str(),
            "proposal-reviewer"
        );
        assert_eq!(
            pair.source_profile("citizen").unwrap().as_str(),
            "proposal-supervisor"
        );
    }

    /// A module audience still to come from the environment is compared with
    /// the source audience once it resolves, not through its stand-in.
    #[test]
    fn a_deferred_casework_audience_is_compared_once_it_resolves() {
        let text = paired().replace(
            "    audience: https://casework.example/api\n",
            "    audience: ${SESSION_TEST_UNSET_CASEWORK_AUDIENCE}\n",
        );
        assert_ne!(text, paired());
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, false, TEST_PRODUCTION);
        assert!(check.diagnostics.is_empty(), "{:?}", check.diagnostics);
    }

    #[test]
    fn the_source_audience_is_declared_distinct_and_not_another_products() {
        refused(
            &paired().replace("personAudience: https://api.example/person\n", "").replace(
                "  - id: breg\n    product: breg\n    prefix: /api/registry/\n    audience: \
                 person\n  - id: documents\n    product: documents\n    prefix: /api/documents/\n    \
                 audience: person\n",
                "",
            ),
            &code("person-audience-missing"),
            "/modules/0/sourcePair/sourceAudience",
        );
        refused(
            &paired().replace(
                "sourceAudience: person",
                "sourceAudience: https://casework.example/api",
            ),
            &code("source-audience-not-distinct"),
            "/modules/2/sourcePair/sourceAudience",
        );
        let messaging = paired()
            .replace("sourceAudience: person", "sourceAudience: urn:messaging")
            .replace(
                "pages:\n",
                "  - id: messaging\n    product: messaging\n    prefix: /api/messaging/\n    \
                 audience: urn:messaging\npages:\n",
            );
        refused(
            &messaging,
            &code("source-audience-shared"),
            "/modules/2/sourcePair/sourceAudience",
        );
        let breg = paired()
            .replace("sourceAudience: person", "sourceAudience: urn:registry")
            .replace(
                "pages:\n",
                "  - id: registry\n    product: breg\n    prefix: /api/registry-own/\n    \
                 audience: urn:registry\npages:\n",
            );
        assert!(findings_of(&breg).is_empty(), "{:?}", findings_of(&breg));
    }

    #[test]
    fn a_route_under_the_casework_prefix_may_not_take_a_source_pair_call() {
        refused(
            &paired().replace(
                "  - prefix: /staff/\n",
                "  - prefix: /api/casework/v1/review-tasks/\n    signIn: staff\n  - prefix: /staff/\n",
            ),
            &code("source-pair-shape-shadowed"),
            "/pages/1/prefix",
        );
        refused(
            &paired().replace(
                "pages:\n",
                "  - id: drafts\n    prefix: \
                 /api/casework/v1/review-tasks/00000000-0000-4000-8000-000000000001/draft\n    \
                 audience: urn:drafts\npages:\n",
            ),
            &code("source-pair-shape-shadowed"),
            "/modules/3/prefix",
        );
        let beside = paired().replace(
            "  - prefix: /staff/\n",
            "  - prefix: /api/casework/v1/review-policies/\n    signIn: staff\n  - prefix: /staff/\n",
        );
        assert!(
            findings_of(&beside).is_empty(),
            "{:?}",
            findings_of(&beside)
        );
    }

    #[test]
    fn the_sender_listener_comes_with_a_source_pair_and_stands_alone() {
        refused(
            &paired().replace("senderListener: 10.0.0.5:8122\n", ""),
            &code("sender-listener-missing"),
            "/modules/2/sourcePair",
        );
        refused(
            &document().replace(
                "checkListener: 10.0.0.5:8121\n",
                "checkListener: 10.0.0.5:8121\nsenderListener: 10.0.0.5:8122\n",
            ),
            &code("sender-listener-without-source-pair"),
            "/senderListener",
        );
        for taken in ["10.0.0.5:8120", "10.0.0.5:8121"] {
            refused(
                &paired().replace(
                    "senderListener: 10.0.0.5:8122",
                    &format!("senderListener: {taken}"),
                ),
                &code("sender-listener-not-distinct"),
                "/senderListener",
            );
        }
        refused(
            &paired().replace(
                "senderListener: 10.0.0.5:8122",
                "senderListener: 203.0.113.9:8122",
            ),
            &code("sender-public-bind"),
            "/senderListener",
        );
        let container = paired()
            .replace(
                "  tlsTermination: operator-controlled-upstream\n",
                "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
            )
            .replace("senderListener: 10.0.0.5:8122", "senderListener: 0.0.0.0:8122");
        assert_eq!(
            findings_of(&container),
            [(
                code("sender-listener-unspecified"),
                "/senderListener".to_owned()
            )]
        );
    }

    /// The paired module's ordinary route, when it has one, reaches the same
    /// Casework path as the sender: its rewrite, or its own prefix when it has
    /// none, is the peer's base path. No other public path then reaches a
    /// Casework call the sender alone sends.
    #[test]
    fn the_paired_modules_ordinary_rewrite_keeps_the_senders_mapping() {
        let routed = |prefix: &str, upstream: &str, peer: &str| {
            paired()
                .replace(
                    "    prefix: /api/casework/\n",
                    &format!("    prefix: {prefix}\n"),
                )
                .replace(
                    "    signIns: [staff]\n    sourcePair:\n",
                    &format!("{upstream}    signIns: [staff]\n    sourcePair:\n"),
                )
                .replace(
                    "      peer: https://casework.internal:8543/\n",
                    &format!("      peer: {peer}\n"),
                )
        };
        let rewrite = |to: &str| {
            format!("    upstream:\n      cluster: casework\n      prefixRewrite: {to}\n")
        };
        let differs = |text: &str| {
            findings_of(text).iter().any(|(found, path)| {
                found == &code("source-pair-rewrite-differs")
                    && path.starts_with("/modules/2/upstream")
            })
        };
        let bare = "    upstream:\n      cluster: casework\n";
        let root = "https://casework.internal:8543/";
        let based = "https://casework.internal:8543/casework/";
        for text in [
            routed("/api/casework/", "", root),
            routed("/casework/", bare, based),
            routed("/api/casework/", &rewrite("/"), root),
            routed("/api/casework/", &rewrite("/casework/"), based),
            routed("/api/casework", &rewrite("/casework"), based),
        ] {
            assert!(!differs(&text), "{text}");
        }
        for text in [
            routed("/api/casework/", &rewrite("/v1/"), root),
            routed("/api/casework/", &rewrite("/api/"), root),
            routed("/api/casework/", &rewrite("/"), based),
            routed("/api/casework/", &rewrite("/casework/v1/"), based),
            // No rewrite forwards the public path as it is.
            routed("/api/casework/", bare, root),
            routed("/v1/", bare, root),
            routed("/casework/", bare, root),
        ] {
            assert!(differs(&text), "{text}");
        }
        // Without a closing / on the prefix, a peer at the root leaves no
        // rewrite that matches: the advice says what does.
        for upstream in [bare.to_owned(), rewrite("/v1")] {
            let (_directory, path) = written(&routed("/api/casework", &upstream, root));
            let check = check_runtime(&path, true, TEST_PRODUCTION);
            let found = check
                .diagnostics
                .iter()
                .find(|found| found.code == code("source-pair-rewrite-differs"))
                .unwrap_or_else(|| panic!("{:?}", check.diagnostics));
            assert_eq!(
                found.suggested_action,
                "End the prefix with / and set prefixRewrite: /, or give the peer a base \
                     path below the root.",
                "{upstream}"
            );
        }
        // A peer still to come from the environment is compared once it does.
        let deferred = routed(
            "/api/casework/",
            &rewrite("/casework/"),
            "${SESSION_TEST_UNSET_PEER}",
        );
        let (_directory, path) = written(&deferred);
        let check = check_runtime(&path, false, TEST_PRODUCTION);
        assert!(
            !check
                .diagnostics
                .iter()
                .any(|found| found.code == code("source-pair-rewrite-differs")),
            "{:?}",
            check.diagnostics
        );
    }

    #[test]
    fn the_caps_are_bounded_and_the_session_cap_stays_under_the_global_one() {
        refused(
            &paired().replace(
                "      caBundleRef: secret:file/casework-ca.pem\n",
                "      caBundleRef: secret:file/casework-ca.pem\n      maximumConcurrentSends: 4\n      \
                 maximumConcurrentSendsPerSession: 8\n",
            ),
            &code("source-pair-session-cap-above-global"),
            "/modules/2/sourcePair/maximumConcurrentSendsPerSession",
        );
        for (member, value) in [
            ("deadlineSeconds", "0"),
            ("deadlineSeconds", "61"),
            ("maximumRequestBytes", "1048577"),
            ("maximumConcurrentSends", "65"),
            ("maximumConcurrentSendsPerSession", "33"),
        ] {
            let text = paired().replace(
                "      caBundleRef: secret:file/casework-ca.pem\n",
                &format!(
                    "      caBundleRef: secret:file/casework-ca.pem\n      {member}: {value}\n"
                ),
            );
            assert!(
                findings_of(&text)
                    .iter()
                    .any(|(_, path)| path == &format!("/modules/2/sourcePair/{member}")),
                "{member}: {value}"
            );
        }
        let bounds = load(&paired().replace(
            "      caBundleRef: secret:file/casework-ca.pem\n",
            "      caBundleRef: secret:file/casework-ca.pem\n      deadlineSeconds: 60\n      \
             maximumRequestBytes: 1048576\n      maximumConcurrentSends: 64\n      \
             maximumConcurrentSendsPerSession: 32\n",
        ))
        .unwrap_or_else(|error| panic!("{error}"));
        let (_, pair) = bounds.source_pair().unwrap();
        assert_eq!(pair.deadline_seconds.get(), 60);
        assert_eq!(pair.maximum_request_bytes.get(), 1_048_576);
        assert_eq!(pair.maximum_concurrent_sends.get(), 64);
        assert_eq!(pair.maximum_concurrent_sends_per_session.get(), 32);
    }

    /// A rewrite still to come from the environment, on the paired module or
    /// a page, loads offline and is checked once it resolves.
    #[test]
    fn a_deferred_rewrite_is_checked_once_it_resolves() {
        let routed = |casework_prefix: &str, rewrite: &str| {
            format!(
                "{}gateway:\n  service:\n    host: 10.0.0.5\n    publicPort: 8120\n    \
                 checkPort: 8121\n    senderPort: 8122\n",
                paired()
            )
            .replace(
                "    prefix: /api/registry/\n",
                "    prefix: /api/registry/\n    upstream: {cluster: breg}\n",
            )
            .replace(
                "    prefix: /api/documents/\n",
                "    prefix: /api/documents/\n    upstream: {cluster: documents}\n",
            )
            .replace(
                "    prefix: /api/casework/\n",
                &format!(
                    "    prefix: {casework_prefix}\n    upstream:\n      cluster: casework\n      \
                     prefixRewrite: {rewrite}\n"
                ),
            )
            .replace(
                "    signIn: citizen\n",
                "    signIn: citizen\n    upstream:\n      cluster: pages\n      \
                 prefixRewrite: ${SESSION_TEST_UNSET_PAGE_REWRITE}\n",
            )
            .replace(
                "    signIn: staff\n",
                "    signIn: staff\n    upstream: {cluster: pages}\n",
            )
        };
        for prefix in ["/api/casework/", "/api/casework"] {
            let text = routed(prefix, "${SESSION_TEST_UNSET_CASEWORK_REWRITE}");
            let (_directory, path) = written(&text);
            let check = check_runtime(&path, false, TEST_PRODUCTION);
            assert!(
                check.diagnostics.is_empty(),
                "{prefix}: {:?}",
                check.diagnostics
            );
        }
        // Resolved, the rewrite is held to the sender's mapping.
        std::env::set_var("SESSION_TEST_SET_CASEWORK_REWRITE", "/v1/");
        std::env::set_var("SESSION_TEST_SET_PAGE_REWRITE", "/");
        let text = routed("/api/casework/", "${SESSION_TEST_SET_CASEWORK_REWRITE}").replace(
            "${SESSION_TEST_UNSET_PAGE_REWRITE}",
            "${SESSION_TEST_SET_PAGE_REWRITE}",
        );
        let (_directory, path) = written(&text);
        let check = check_runtime(&path, true, TEST_PRODUCTION);
        let codes: Vec<_> = check
            .diagnostics
            .iter()
            .map(|found| (found.code.clone(), found.path.clone()))
            .collect();
        assert_eq!(
            codes,
            [(
                code("source-pair-rewrite-differs"),
                "/modules/2/upstream/prefixRewrite".to_owned()
            )]
        );
    }

    #[test]
    fn the_gateway_reaches_the_sender_on_its_own_port() {
        let gateway = "gateway:\n  service:\n    host: 10.0.0.5\n    publicPort: 8120\n    \
                       checkPort: 8121\n";
        let with_gateway = |text: String, service_extra: &str| {
            format!("{text}{gateway}{service_extra}")
                .replace(
                    "    prefix: /api/registry/\n",
                    "    prefix: /api/registry/\n    upstream: {cluster: breg}\n",
                )
                .replace(
                    "    prefix: /api/documents/\n",
                    "    prefix: /api/documents/\n    upstream: {cluster: documents}\n",
                )
                .replace(
                    "    prefix: /api/casework/\n",
                    "    prefix: /api/casework/\n    upstream: {cluster: casework, prefixRewrite: /}\n",
                )
                .replace(
                    "    signIn: citizen\n",
                    "    signIn: citizen\n    upstream: {cluster: pages}\n",
                )
                .replace(
                    "    signIn: staff\n",
                    "    signIn: staff\n    upstream: {cluster: pages}\n",
                )
        };
        let accepted = with_gateway(paired(), "    senderPort: 8122\n");
        assert!(
            findings_of(&accepted).is_empty(),
            "{:?}",
            findings_of(&accepted)
        );
        refused(
            &with_gateway(paired(), ""),
            &code("gateway-sender-port-missing"),
            "/gateway/service",
        );
        refused(
            &with_gateway(paired(), "    senderPort: 8121\n"),
            &code("gateway-ports-equal"),
            "/gateway/service/senderPort",
        );
        refused(
            &with_gateway(document(), "    senderPort: 8122\n"),
            &code("gateway-sender-port-without-source-pair"),
            "/gateway/service/senderPort",
        );
    }

    // Test 2: the peer rules.

    #[test]
    fn an_https_peer_needs_its_own_roots() {
        refused(
            &with_peer("https://casework.internal:8543/", ""),
            &code("source-pair-ca-bundle-missing"),
            "/modules/2/sourcePair/peer",
        );
        refused(
            &with_peer(
                "https://casework.internal:8543/",
                "      caBundleRef: secret:env/CASEWORK_CA\n      peerTransport: controlled-loopback\n",
            ),
            &code("source-pair-transport-mismatch"),
            "/modules/2/sourcePair/peerTransport",
        );
        refused(
            &paired()
                .replace(
                    "secretProviders:\n  file:\n    root: /run/secrets\n  environment: {}\n",
                    "secretProviders:\n  environment: {}\n",
                )
                .replace(
                    "clientSecretRef: secret:file/citizen-secret",
                    "clientSecretRef: secret:env/CITIZEN",
                )
                .replace(
                    "clientSecretRef: secret:file/staff-secret",
                    "clientSecretRef: secret:env/STAFF",
                ),
            &code("undeclared-secret-provider"),
            "/modules/2/sourcePair/caBundleRef",
        );
        let explicit = with_peer(
            "https://casework.internal:8543/casework/",
            "      caBundleRef: secret:env/CASEWORK_CA\n      peerTransport: verified-tls\n",
        );
        assert!(
            findings_of(&explicit).is_empty(),
            "{:?}",
            findings_of(&explicit)
        );
    }

    #[test]
    fn the_peer_is_one_origin_with_an_optional_base_path() {
        for peer in [
            "https://casework.internal:8543",
            "https://casework.internal:8543/casework",
            "https://casework.internal:8543/?a=b",
            "https://casework.internal:8543/#top",
            "https://casework.internal:8543/a/../",
            "https://casework.internal:8543//",
        ] {
            let text = with_peer(peer, "      caBundleRef: secret:file/casework-ca.pem\n");
            assert_eq!(
                findings_of(&text),
                [(
                    code("source-pair-peer-not-origin"),
                    "/modules/2/sourcePair/peer".to_owned()
                )],
                "{peer}"
            );
        }
        // The URL reader itself refuses user information and other schemes.
        for peer in [
            "https://user@casework.internal:8543/",
            "ftp://casework.internal/",
        ] {
            let text = with_peer(peer, "      caBundleRef: secret:file/casework-ca.pem\n");
            assert!(
                findings_of(&text)
                    .iter()
                    .any(|(_, path)| path == "/modules/2/sourcePair/peer"),
                "{peer}"
            );
        }
    }

    #[test]
    fn plain_http_needs_the_stated_loopback_transport_and_a_numeric_address() {
        refused(
            &with_peer("http://127.0.0.1:8500/", ""),
            &code("source-pair-plain-peer"),
            "/modules/2/sourcePair/peer",
        );
        refused(
            &with_peer("http://10.0.0.9:8500/", ""),
            &code("source-pair-plain-peer"),
            "/modules/2/sourcePair/peer",
        );
        for peer in [
            "http://localhost:8500/",
            "http://10.0.0.9:8500/",
            "http://casework:8500/",
        ] {
            refused(
                &with_peer(peer, "      peerTransport: controlled-loopback\n"),
                &code("source-pair-loopback-not-numeric"),
                "/modules/2/sourcePair/peer",
            );
        }
        refused(
            &with_peer(
                "http://127.0.0.1:8500/",
                "      caBundleRef: secret:file/casework-ca.pem\n      peerTransport: \
                 controlled-loopback\n",
            ),
            &code("source-pair-ca-bundle-unused"),
            "/modules/2/sourcePair/caBundleRef",
        );
    }

    #[test]
    fn controlled_loopback_is_an_explicit_production_setting_with_no_warning() {
        for peer in ["http://127.0.0.1:8500/", "http://[::1]:8500/"] {
            let text = with_peer(peer, "      peerTransport: controlled-loopback\n");
            let (_directory, path) = written(&text);
            let check = check_runtime(&path, true, TEST_PRODUCTION);
            assert!(
                check.diagnostics.is_empty(),
                "{peer}: {:?}",
                check.diagnostics
            );
            let codes: Vec<_> = check
                .explicit_settings
                .iter()
                .map(|found| (found.setting.code, found.pointer.clone()))
                .collect();
            assert_eq!(
                codes,
                [(
                    "platform.posture.session-sender-controlled-loopback",
                    Some("/modules/2/sourcePair/peerTransport".to_owned())
                )]
            );
            let loaded = RuntimeConfig::load(&path, TEST_PRODUCTION)
                .unwrap_or_else(|error| panic!("{error}"));
            let notices = loaded.posture.explicit_setting_notices();
            assert_eq!(notices.len(), 1);
            assert!(
                notices[0].starts_with(
                    "Explicit production setting platform.posture.session-sender-controlled-loopback \
                     at /modules/2/sourcePair/peerTransport."
                ),
                "{notices:?}"
            );
            let (_, pair) = loaded.config.source_pair().unwrap();
            assert_eq!(pair.peer_transport(), PeerTransport::ControlledLoopback);
        }
        found(
            &with_peer("http://127.0.0.1:8500/", ""),
            &code("source-pair-plain-peer"),
            "/modules/2/sourcePair/peer",
        );
    }
}
