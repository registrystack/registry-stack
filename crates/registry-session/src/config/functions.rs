// SPDX-License-Identifier: Apache-2.0

//! The `functions` block, the `callPasses` bounds and the `passListener` a
//! function needs.
//!
//! A service function is the host's own code, reached under
//! `/api/functions/<id>`. A call to it gets no product token. The check gives
//! it a call pass instead: an opaque handle bound to the person's session, the
//! function, the modules it declares and a deadline. The function's product
//! calls come back through the gateway's internal listener with the pass, and
//! the pass door, on its own listener, swaps it for the person's token for one
//! declared module. This block says which modules each function reaches, who
//! may call it and how long a call may last.

use registry_platform_config::{ListenerBind, ListenerNetworkExposure, PrivateListenerConfig};
use registry_platform_yaml::{escape_pointer_segment, BoundedU32, Identified, LocalId, UniqueList};
use serde::Deserialize;

use super::{
    clean_prefix, prefix_holds, ClusterName, FilterName, Finding, RewritePrefix, RuntimeConfig,
    SESSION_PREFIX,
};

/// The path every function is reached under: `/api/functions/<id>`, the
/// function's own path and the paths below it.
pub const FUNCTIONS_PREFIX: &str = "/api/functions/";

/// The path on the internal listener at which a function host gives back a
/// pass before its deadline.
pub const RELEASE_PATH: &str = "/registry-call-pass";

/// The longest a function call may last, in seconds: a pass never lives
/// longer.
const MAXIMUM_FUNCTION_SECONDS: u32 = 60;
const DEFAULT_FUNCTION_SECONDS: u32 = 10;
const MAXIMUM_PASSES_PER_SESSION: u32 = 64;
const DEFAULT_PASSES_PER_SESSION: u32 = 16;
const MAXIMUM_LIVE_PASSES: u32 = 1_000_000;
const DEFAULT_LIVE_PASSES: u32 = 4096;

fn default_function_seconds() -> BoundedU32<1, MAXIMUM_FUNCTION_SECONDS> {
    BoundedU32::new(DEFAULT_FUNCTION_SECONDS)
        .expect("the default function timeout is within its bounds")
}

fn default_passes_per_session() -> BoundedU32<1, MAXIMUM_PASSES_PER_SESSION> {
    BoundedU32::new(DEFAULT_PASSES_PER_SESSION)
        .expect("the default per-session pass bound is within its bounds")
}

fn default_live_passes() -> BoundedU32<1, MAXIMUM_LIVE_PASSES> {
    BoundedU32::new(DEFAULT_LIVE_PASSES).expect("the default live pass bound is within its bounds")
}

/// How many call passes may be live at once. A call over either bound is
/// refused busy at once and mints nothing.
#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CallPassesConfig {
    /// The most live passes one session holds. Default: 16.
    #[serde(default = "default_passes_per_session")]
    pub maximum_per_session: BoundedU32<1, MAXIMUM_PASSES_PER_SESSION>,
    /// The most live passes across every session. Default: 4096.
    #[serde(default = "default_live_passes")]
    pub maximum_live: BoundedU32<1, MAXIMUM_LIVE_PASSES>,
}

impl Default for CallPassesConfig {
    fn default() -> Self {
        Self {
            maximum_per_session: default_passes_per_session(),
            maximum_live: default_live_passes(),
        }
    }
}

/// One service function, keyed by its id.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionConfig {
    /// The function's id, the key it is written under. It is reached at
    /// `/api/functions/<id>` and below.
    pub id: LocalId,
    /// The modules whose products the function reaches as the person who
    /// called it, by module id. Each has a product, and no two share one.
    /// Declaring a module never widens what the person may do: a call reaches
    /// it only when the module admits the caller's sign-in kind.
    #[serde(default)]
    pub modules: UniqueList<LocalId>,
    /// Who may call the function.
    pub callers: FunctionCallersConfig,
    /// How long one call may last: the route's timeout and the pass's
    /// deadline. Default: 10.
    #[serde(default = "default_function_seconds")]
    pub timeout_seconds: BoundedU32<1, MAXIMUM_FUNCTION_SECONDS>,
    /// The host's cluster the gateway forwards the function's calls to.
    /// Required when the file has a `gateway` block.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "FunctionUpstreamConfig",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub upstream: Option<FunctionUpstreamConfig>,
}

impl Identified for FunctionConfig {
    fn id(&self) -> &str {
        self.id.as_str()
    }
}

impl FunctionConfig {
    /// The path the function is reached at, without a closing `/`: it holds
    /// that path and the paths below it.
    #[must_use]
    pub fn prefix(&self) -> String {
        format!("{FUNCTIONS_PREFIX}{}", self.id.as_str())
    }

    /// Whether a person signed in as `kind` may call the function from a
    /// page.
    #[must_use]
    pub fn admits_page(&self, kind: &str) -> bool {
        self.callers
            .page
            .as_ref()
            .is_some_and(|page| page.sign_ins.iter().any(|allowed| allowed.as_str() == kind))
    }
}

/// The callers a function admits. Each kind of caller is named once.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionCallersConfig {
    /// A page of the service, with the person's session cookie.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "PageCallerConfig", skip_serializing_if = "Option::is_none")
    )]
    pub page: Option<PageCallerConfig>,
}

/// A page caller: the sign-in kinds that may call the function.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageCallerConfig {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub sign_ins: UniqueList<LocalId>,
}

/// Where the gateway forwards a function's calls. The route's timeout is the
/// function's `timeoutSeconds`.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionUpstreamConfig {
    /// The host's cluster name.
    pub cluster: ClusterName,
    /// The prefix the gateway puts in place of `/api/functions/<id>`. It
    /// ends without `/`, as the function's own path does.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "RewritePrefix", skip_serializing_if = "Option::is_none")
    )]
    pub prefix_rewrite: Option<RewritePrefix>,
    /// Names from `gateway.hostFilters` that stay on for this route.
    #[serde(default)]
    pub keep_host_filters: UniqueList<FilterName>,
}

impl RuntimeConfig {
    /// The function `id`.
    #[must_use]
    pub fn function(&self, id: &str) -> Option<&FunctionConfig> {
        self.functions
            .iter()
            .find(|function| function.id.as_str() == id)
    }

    /// Whether any function names the module `id`, so the internal listener
    /// routes to it.
    #[must_use]
    pub fn function_reaches(&self, module: &str) -> bool {
        self.functions
            .iter()
            .any(|function| function.modules.iter().any(|id| id.as_str() == module))
    }
}

/// Every refusal and warning about the functions, their listener and their
/// gateway members.
pub(super) fn function_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let any = !config.functions.is_empty();
    for (index, module) in config.modules.iter().enumerate() {
        let pointer = format!("/modules/{index}/prefix");
        reserved_prefix(&pointer, &module.prefix, findings);
        // With a function, a module above `/api/functions` would take a
        // mistyped function call, and carry a product token on it.
        if any
            && clean_prefix(&module.prefix)
            && !prefix_holds(&module.prefix, SESSION_PREFIX)
            && !prefix_holds(
                FUNCTIONS_PREFIX.trim_end_matches('/'),
                module.prefix.trim_end_matches('/'),
            )
            && prefix_holds(&module.prefix, FUNCTIONS_PREFIX)
        {
            findings.push(Finding::new(
                "platform.session-runtime.prefix-holds-functions",
                &pointer,
                "the module's prefix holds /api/functions/, so a call to a function the file \
                 does not declare would reach the module with a product token",
                "Choose a module prefix that does not hold /api/functions/.",
            ));
        }
    }
    for (index, page) in config.pages.iter().enumerate() {
        reserved_prefix(&format!("/pages/{index}/prefix"), &page.prefix, findings);
    }
    for function in &config.functions {
        one_function(config, function, findings);
    }
    pass_listener_findings(config, any, defers, findings);
    gateway_findings(config, any, findings);
    internal_listener_findings(config, defers, findings);
}

/// `gateway.internalListener` follows the pass listener's exposure rules and
/// differs from every listener of the service: only the function hosts may
/// reach it.
fn internal_listener_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    const POINTER: &str = "/gateway/internalListener";
    let Some(internal) = config
        .gateway
        .as_ref()
        .and_then(|gateway| gateway.internal_listener)
    else {
        return;
    };
    if defers(POINTER) {
        return;
    }
    let listener = PrivateListenerConfig {
        bind: internal,
        ..config.listener
    };
    if !listener.is_valid() {
        findings.push(Finding::new(
            "platform.session-runtime.internal-listener-public-bind",
            POINTER,
            "gateway.internalListener is not a loopback or private address the listener's \
             tlsTermination and networkExposure allow",
            "Bind a loopback address, or a private address only the function hosts can reach.",
        ));
    }
    if config.listener.network_exposure == ListenerNetworkExposure::ContainerPrivate
        && internal.ip().is_unspecified()
    {
        findings.push(Finding::warning(
            "platform.session-runtime.internal-listener-unspecified",
            POINTER,
            "gateway.internalListener binds the unspecified address in a container network, so \
             every peer on that network can swap a call pass it holds for a person's token",
            "Bind the address only the function hosts reach, or restrict the port to them with \
             a network policy.",
        ));
    }
    let same = |other: ListenerBind| other == internal;
    if (same(config.listener.bind) && !defers("/listener/bind"))
        || (same(config.check_listener) && !defers("/checkListener"))
        || (config.sender_listener.is_some_and(same) && !defers("/senderListener"))
        || (config.pass_listener.is_some_and(same) && !defers("/passListener"))
    {
        findings.push(Finding::new(
            "platform.session-runtime.internal-listener-not-distinct",
            POINTER,
            "gateway.internalListener is the same address as listener.bind, checkListener, \
             senderListener or passListener",
            "Give the internal listener its own address, reachable only by the function hosts.",
        ));
    }
}

/// A module or page may not sit at or under `/api/functions/`, or hold the
/// release path: a function's calls must never take a module's route, which
/// would carry a product token.
fn reserved_prefix(pointer: &str, prefix: &str, findings: &mut Vec<Finding>) {
    let functions = FUNCTIONS_PREFIX.trim_end_matches('/');
    if prefix_holds(functions, prefix.trim_end_matches('/')) {
        findings.push(Finding::new(
            "platform.session-runtime.prefix-under-functions",
            pointer,
            "the prefix is /api/functions or under it, which the service keeps for functions, \
             whose calls carry a call pass and never a product token",
            "Declare the function under functions, or choose a prefix outside /api/functions/.",
        ));
    }
    // A prefix that holds the release path and is refused for another
    // reason, such as `/`, carries that finding alone.
    if clean_prefix(prefix)
        && !prefix_holds(prefix, SESSION_PREFIX)
        && prefix_holds(prefix, RELEASE_PATH)
    {
        findings.push(Finding::new(
            "platform.session-runtime.prefix-holds-release-path",
            pointer,
            "the prefix holds /registry-call-pass, the path at which a function host gives back a \
             call pass",
            "Choose a prefix that does not hold /registry-call-pass.",
        ));
    }
}

fn one_function(config: &RuntimeConfig, function: &FunctionConfig, findings: &mut Vec<Finding>) {
    let base = format!(
        "/functions/{}",
        escape_pointer_segment(function.id.as_str())
    );
    let mut products = Vec::new();
    for (position, id) in function.modules.iter().enumerate() {
        let pointer = format!("{base}/modules/{position}");
        let Some(module) = config.modules.iter().find(|module| module.id == *id) else {
            findings.push(Finding::new(
                "platform.session-runtime.function-module-unknown",
                &pointer,
                "the function names a module that modules does not declare",
                "Name a declared module by its id.",
            ));
            continue;
        };
        let Some(product) = module.product else {
            findings.push(Finding::new(
                "platform.session-runtime.function-module-without-product",
                &pointer,
                "the function names a module that declares no product",
                "Name a module that declares its product.",
            ));
            continue;
        };
        if products.contains(&product) {
            findings.push(Finding::new(
                "platform.session-runtime.function-product-repeated",
                &pointer,
                "the function names two modules of the same product, so its client for that \
                 product would have two addresses",
                "Name one module of each product.",
            ));
        }
        products.push(product);
    }
    let Some(page) = &function.callers.page else {
        findings.push(Finding::new(
            "platform.session-runtime.function-without-caller",
            &format!("{base}/callers"),
            "the function names no caller, so nothing may call it",
            "Name the callers that may call the function, such as page.",
        ));
        return;
    };
    if page.sign_ins.is_empty() {
        findings.push(Finding::new(
            "platform.session-runtime.empty-function-sign-ins",
            &format!("{base}/callers/page/signIns"),
            "a page caller must name a sign-in kind",
            "List the declared sign-in kinds that may call the function.",
        ));
    }
    for (position, kind) in page.sign_ins.iter().enumerate() {
        if config.sign_in(kind.as_str()).is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.undeclared-sign-in-kind",
                &format!("{base}/callers/page/signIns/{position}"),
                "the function names a sign-in kind that signIns does not declare",
                "Declare the kind under signIns, or name a declared kind.",
            ));
        }
    }
}

/// `passListener` is required with a function and refused without one. It
/// follows the check listener's exposure rules and differs from every other
/// listener.
fn pass_listener_findings(
    config: &RuntimeConfig,
    any: bool,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let Some(pass) = config.pass_listener else {
        if any {
            findings.push(Finding::new(
                "platform.session-runtime.pass-listener-missing",
                "/functions",
                "the file declares functions, but names no passListener",
                "Name the private address the gateway's internal listener checks call passes at \
                 under passListener.",
            ));
        }
        return;
    };
    if !any {
        findings.push(Finding::new(
            "platform.session-runtime.pass-listener-without-function",
            "/passListener",
            "passListener is named, but the file declares no function",
            "Remove passListener, or declare a function.",
        ));
    }
    let listener = PrivateListenerConfig {
        bind: pass,
        ..config.listener
    };
    if !listener.is_valid() {
        findings.push(Finding::new(
            "platform.session-runtime.pass-public-bind",
            "/passListener",
            "passListener is not a loopback or private address the listener's tlsTermination \
             and networkExposure allow",
            "Bind a loopback address, or a private address only the gateway can reach.",
        ));
    }
    if config.listener.network_exposure == ListenerNetworkExposure::ContainerPrivate
        && pass.ip().is_unspecified()
    {
        findings.push(Finding::warning(
            "platform.session-runtime.pass-listener-unspecified",
            "/passListener",
            "passListener binds the unspecified address in a container network, so every peer \
             on that network can reach the pass door, which hands out a person's token to \
             anyone holding a live call pass",
            "Bind the address only the gateway reaches, or restrict the pass port to the \
             gateway with a network policy.",
        ));
    }
    let same = |other: ListenerBind| other == pass;
    if (same(config.listener.bind) && !defers("/listener/bind"))
        || (same(config.check_listener) && !defers("/checkListener"))
        || (config.sender_listener.is_some_and(same) && !defers("/senderListener"))
    {
        findings.push(Finding::new(
            "platform.session-runtime.pass-listener-not-distinct",
            "/passListener",
            "passListener is the same address as listener.bind, checkListener or senderListener",
            "Give the pass door its own address, reachable only by the gateway.",
        ));
    }
}

/// With a gateway block, functions need the pass port, the internal listener
/// and an upstream each; without functions, neither port nor listener is
/// accepted. Without a gateway block no function upstream is.
fn gateway_findings(config: &RuntimeConfig, any: bool, findings: &mut Vec<Finding>) {
    let Some(gateway) = &config.gateway else {
        for function in &config.functions {
            if function.upstream.is_some() {
                findings.push(Finding::new(
                    "platform.session-runtime.upstream-without-gateway",
                    &format!(
                        "/functions/{}/upstream",
                        escape_pointer_segment(function.id.as_str())
                    ),
                    "the function names an upstream, but the file has no gateway block",
                    "Add the gateway block, or remove the upstream.",
                ));
            }
        }
        return;
    };
    let service = &gateway.service;
    match (service.pass_port, any) {
        (None, true) => findings.push(Finding::new(
            "platform.session-runtime.gateway-pass-port-missing",
            "/gateway/service",
            "the file declares functions, but gateway.service names no passPort",
            "Name the port of the service's passListener under gateway.service.passPort.",
        )),
        (Some(_), false) => findings.push(Finding::new(
            "platform.session-runtime.gateway-pass-port-without-function",
            "/gateway/service/passPort",
            "gateway.service.passPort is named, but the file declares no function",
            "Remove passPort, or declare a function.",
        )),
        (Some(port), true)
            if port.get() == service.public_port.get()
                || port.get() == service.check_port.get()
                || service
                    .sender_port
                    .is_some_and(|sender| sender.get() == port.get()) =>
        {
            findings.push(Finding::new(
                "platform.session-runtime.gateway-ports-equal",
                "/gateway/service/passPort",
                "gateway.service.passPort is the same port as publicPort, checkPort or senderPort",
                "Give the pass door its own port, the one passListener binds.",
            ));
        }
        _ => {}
    }
    match (gateway.internal_listener, any) {
        (None, true) => findings.push(Finding::new(
            "platform.session-runtime.internal-listener-missing",
            "/gateway",
            "the file declares functions, but the gateway block names no internalListener",
            "Name the address the gateway listens on for function hosts' product calls under \
             gateway.internalListener.",
        )),
        (Some(_), false) => findings.push(Finding::new(
            "platform.session-runtime.internal-listener-without-function",
            "/gateway/internalListener",
            "gateway.internalListener is named, but the file declares no function",
            "Remove internalListener, or declare a function.",
        )),
        _ => {}
    }
    for function in &config.functions {
        let pointer = format!(
            "/functions/{}",
            escape_pointer_segment(function.id.as_str())
        );
        let Some(upstream) = &function.upstream else {
            findings.push(Finding::new(
                "platform.session-runtime.upstream-missing",
                &pointer,
                "the function has no upstream, which the gateway block needs to forward it",
                "Name the host's cluster under upstream.cluster.",
            ));
            continue;
        };
        if upstream
            .prefix_rewrite
            .as_ref()
            .is_some_and(|rewrite| rewrite.as_str().ends_with('/'))
        {
            findings.push(Finding::new(
                "platform.session-runtime.prefix-rewrite-slash-mismatch",
                &format!("{pointer}/upstream/prefixRewrite"),
                "a function's path has no closing /, so a prefixRewrite that ends with / would \
                 write paths such as /v1//x",
                "Write the rewrite without the closing /.",
            ));
        }
        for (position, kept) in upstream.keep_host_filters.iter().enumerate() {
            if !gateway.host_filters.iter().any(|filter| filter == kept) {
                findings.push(Finding::new(
                    "platform.session-runtime.unknown-host-filter",
                    &format!("{pointer}/upstream/keepHostFilters/{position}"),
                    "the upstream keeps a host filter that gateway.hostFilters does not list",
                    "List the filter under gateway.hostFilters, or remove it here.",
                ));
            }
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::config::tests::{code, document, findings_of, load, refused};

    /// [`document`] with one function the citizen may call from a page,
    /// reaching the BReg and Documents modules, with its pass listener.
    pub(crate) fn with_function() -> String {
        document()
            .replace(
                "checkListener: 10.0.0.5:8121\n",
                "checkListener: 10.0.0.5:8121\npassListener: 10.0.0.5:8123\n",
            )
            .replace(
                "pages:\n",
                "functions:\n  renew:\n    modules: [breg, documents]\n    callers:\n      \
                 page:\n        signIns: [citizen]\npages:\n",
            )
    }

    #[test]
    fn a_function_loads_with_its_defaults() {
        let config = load(&with_function()).expect("loads");
        let function = config.function("renew").expect("declared");
        assert_eq!(function.prefix(), "/api/functions/renew");
        assert_eq!(function.timeout_seconds.get(), 10);
        assert!(function.admits_page("citizen"));
        assert!(!function.admits_page("staff"));
        assert!(config.function_reaches("breg"));
        assert!(!config.function_reaches("casework"));
        assert_eq!(config.call_passes.maximum_per_session.get(), 16);
        assert_eq!(config.call_passes.maximum_live.get(), 4096);
    }

    #[test]
    fn function_rules_are_refused_with_their_codes() {
        let callers = "    callers:\n      page:\n        signIns: [citizen]\n";
        let cases = [
            (
                with_function().replace("[breg, documents]", "[breg, missing]"),
                "function-module-unknown",
                "/functions/renew/modules/1",
            ),
            (
                with_function().replace(callers, "    callers: {}\n"),
                "function-without-caller",
                "/functions/renew/callers",
            ),
            (
                with_function().replace("signIns: [citizen]\npages", "signIns: [nobody]\npages"),
                "undeclared-sign-in-kind",
                "/functions/renew/callers/page/signIns/0",
            ),
            (
                with_function().replace("passListener: 10.0.0.5:8123\n", ""),
                "pass-listener-missing",
                "/functions",
            ),
            (
                document().replace(
                    "checkListener: 10.0.0.5:8121\n",
                    "checkListener: 10.0.0.5:8121\npassListener: 10.0.0.5:8123\n",
                ),
                "pass-listener-without-function",
                "/passListener",
            ),
            (
                with_function()
                    .replace("passListener: 10.0.0.5:8123", "passListener: 10.0.0.5:8121"),
                "pass-listener-not-distinct",
                "/passListener",
            ),
            (
                with_function().replace(
                    "passListener: 10.0.0.5:8123",
                    "passListener: 203.0.113.9:8123",
                ),
                "pass-public-bind",
                "/passListener",
            ),
            (
                with_function().replace("prefix: /apply/", "prefix: /api/functions/apply/"),
                "prefix-under-functions",
                "/pages/0/prefix",
            ),
            (
                with_function().replace("prefix: /apply/", "prefix: /api/functions"),
                "prefix-under-functions",
                "/pages/0/prefix",
            ),
            (
                with_function().replace("prefix: /apply/", "prefix: /registry-call-pass"),
                "prefix-holds-release-path",
                "/pages/0/prefix",
            ),
            (
                with_function().replace(
                    "  - id: documents\n    product: documents\n",
                    "  - id: documents\n    product: breg\n",
                ),
                "function-product-repeated",
                "/functions/renew/modules/1",
            ),
        ];
        for (text, name, pointer) in cases {
            refused(&text, &code(name), pointer);
        }
    }

    const GATEWAY_FUNCTIONS: &str = include_str!("../../tests/gateway/runtime-functions.yaml");

    #[test]
    fn the_internal_listener_is_private_and_its_own() {
        let at = |bind: &str| {
            GATEWAY_FUNCTIONS.replace(
                "internalListener: 127.0.0.1:8130",
                &format!("internalListener: {bind}"),
            )
        };
        refused(
            &at("203.0.113.9:8130"),
            &code("internal-listener-public-bind"),
            "/gateway/internalListener",
        );
        for taken in ["10.0.0.5:8120", "10.0.0.5:8121", "10.0.0.5:8123"] {
            refused(
                &at(taken),
                &code("internal-listener-not-distinct"),
                "/gateway/internalListener",
            );
        }
        let wildcard = at("0.0.0.0:8130").replace(
            "  tlsTermination: operator-controlled-upstream\n",
            "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
        );
        assert!(findings_of(&wildcard).contains(&(
            code("internal-listener-unspecified"),
            "/gateway/internalListener".to_owned()
        )));
        assert_eq!(
            findings_of(GATEWAY_FUNCTIONS),
            Vec::<(String, String)>::new()
        );
    }

    /// A module whose prefix holds `/api/functions` would take a mistyped
    /// function call, and carry a product token on it.
    #[test]
    fn no_module_prefix_holds_the_functions_prefix() {
        for prefix in ["/api/", "/api"] {
            let text = with_function().replace(
                "    prefix: /api/documents/\n",
                &format!("    prefix: {prefix}\n"),
            );
            assert!(
                findings_of(&text).contains(&(
                    code("prefix-holds-functions"),
                    "/modules/1/prefix".to_owned()
                )),
                "{prefix}: {:?}",
                findings_of(&text)
            );
        }
    }

    #[test]
    fn a_function_may_not_reach_a_module_without_a_product() {
        let text = with_function().replace(
            "  - id: documents\n    product: documents\n    prefix: /api/documents/\n    \
             audience: person\n",
            "  - id: documents\n    prefix: /api/documents/\n    \
             audience: https://documents.example/api\n",
        );
        refused(
            &text,
            &code("function-module-without-product"),
            "/functions/renew/modules/1",
        );
    }

    #[test]
    fn the_function_timeout_is_bounded_to_sixty_seconds() {
        let at = |seconds: u32| {
            with_function().replace(
                "        signIns: [citizen]\npages",
                &format!("        signIns: [citizen]\n    timeoutSeconds: {seconds}\npages"),
            )
        };
        refused(
            &at(61),
            "config.out-of-range",
            "/functions/renew/timeoutSeconds",
        );
        assert_eq!(
            load(&at(60)).expect("loads").functions[0]
                .timeout_seconds
                .get(),
            60
        );
    }

    #[test]
    fn a_kind_only_a_function_admits_still_reaches_something() {
        let text = with_function()
            .replace("  - prefix: /apply/\n    signIn: citizen\n", "")
            .replace(
                "    prefix: /api/registry/\n    audience: person\n",
                "    prefix: /api/registry/\n    audience: person\n    signIns: [staff]\n",
            )
            .replace(
                "    prefix: /api/documents/\n    audience: person\n",
                "    prefix: /api/documents/\n    audience: person\n    signIns: [staff]\n",
            );
        assert_eq!(findings_of(&text), Vec::<(String, String)>::new());
    }
}
