// SPDX-License-Identifier: Apache-2.0

//! The `functions` block, with its entries and the bounds on their call
//! passes, and the `passCheckListener` a function needs.
//!
//! A service function is the host's own code, reached under
//! `/api/functions/<id>`. A call to it gets no product token. The check gives
//! it a call pass instead: an opaque handle bound to the person's session, the
//! function, the products it declares and a deadline. The function's product
//! calls come back through the gateway's internal door with the pass, at
//! `/products/<product>/...`, and the pass door, on its own listener, swaps it
//! for the person's token to the module that reaches that product. This block
//! says which products each function reaches and through which module, who
//! may call it and how long a call may last. The gateway block says where the
//! function host is and where its internal door listens.

use registry_platform_config::{
    ListenerBind, ListenerNetworkExposure, PrivateListenerConfig, SecretReference,
};
use registry_platform_yaml::{BoundedU32, Digest, Identified, LocalId, UniqueList};
use serde::{Deserialize, Serialize};

use super::{
    block_finding, clean_prefix, default_per_person, prefix_holds, ExternalId, Finding,
    GatewayAddress, RateLimitConfig, ResourceUri, RuntimeConfig, SESSION_PREFIX,
};

/// The path every function is reached under: `/api/functions/<id>`, the
/// function's own path and the paths below it.
pub const FUNCTIONS_PREFIX: &str = "/api/functions/";
/// Public ingress for a function called with a service's bearer.
pub const MACHINE_FUNCTIONS_PREFIX: &str = "/api/machine/functions/";

/// The path on the internal door at which a function host gives back a pass
/// before its deadline.
pub const RELEASE_PATH: &str = "/registry-call-pass";

/// The longest a function call may last, in seconds: a pass never lives
/// longer.
const MAXIMUM_PAGE_FUNCTION_SECONDS: u32 = 60;
const MAXIMUM_FUNCTION_SECONDS: u32 = 900;
const DEFAULT_FUNCTION_SECONDS: u32 = 10;
const MAXIMUM_PASSES_PER_SESSION: u32 = 64;
const DEFAULT_PASSES_PER_SESSION: u32 = 16;
const MAXIMUM_PASSES: u32 = 1_000_000;
const DEFAULT_PASSES_PER_FUNCTION: u32 = 64;
const DEFAULT_PASSES: u32 = 1024;

fn default_function_seconds() -> BoundedU32<1, MAXIMUM_FUNCTION_SECONDS> {
    BoundedU32::new(DEFAULT_FUNCTION_SECONDS)
        .expect("the default function timeout is within its bounds")
}

fn default_passes_per_session() -> BoundedU32<1, MAXIMUM_PASSES_PER_SESSION> {
    BoundedU32::new(DEFAULT_PASSES_PER_SESSION)
        .expect("the default per-session pass bound is within its bounds")
}

fn default_passes_per_function() -> BoundedU32<1, MAXIMUM_PASSES> {
    BoundedU32::new(DEFAULT_PASSES_PER_FUNCTION)
        .expect("the default per-function pass bound is within its bounds")
}

fn default_passes() -> BoundedU32<1, MAXIMUM_PASSES> {
    BoundedU32::new(DEFAULT_PASSES).expect("the default pass bound is within its bounds")
}

/// The service's functions and the bounds on their call passes.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionsConfig {
    /// The id of the service the functions belong to.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "LocalId", skip_serializing_if = "Option::is_none")
    )]
    pub service_id: Option<LocalId>,
    /// The digest of the service declaration the functions were built from.
    /// A swap names it in bare hex and is refused when it differs.
    pub declaration_digest: Digest,
    /// How many call passes may be live at once.
    #[serde(default)]
    pub passes: PassesConfig,
    /// Dedicated audience for machine and Coordinator callers.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "ResourceUri", skip_serializing_if = "Option::is_none")
    )]
    pub machine_audience: Option<ResourceUri>,
    /// A person's function calls charged once on their first service-authority swap.
    #[serde(default = "default_per_person")]
    pub service_calls_per_person: RateLimitConfig,
    /// Operator-provisioned client identity for each service authority role.
    #[serde(default)]
    pub service_identities: Vec<ServiceIdentityConfig>,
    /// The functions, keyed by id. Their order carries no meaning: they are
    /// held sorted by id.
    #[serde(deserialize_with = "registry_platform_yaml::id_keyed_by_local_id")]
    #[cfg_attr(feature = "schema", schemars(schema_with = "entries_schema"))]
    pub entries: Vec<FunctionConfig>,
}

/// The schema of `entries`: a mapping keyed by each function's id, with at
/// least one.
#[cfg(feature = "schema")]
fn entries_schema(generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    let mut schema = registry_platform_yaml::id_keyed_schema::<FunctionConfig>(generator);
    schema.insert("minProperties".to_owned(), 1.into());
    schema
}

/// How many call passes may be live at once. A call over any bound is
/// refused busy at once and mints nothing. A pass holds its slot until it is
/// given back or its deadline passes.
#[derive(Clone, Copy, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PassesConfig {
    /// The most live passes one session holds. Default: 16.
    #[serde(default = "default_passes_per_session")]
    pub per_session: BoundedU32<1, MAXIMUM_PASSES_PER_SESSION>,
    /// The most live passes of one function. Default: 64.
    #[serde(default = "default_passes_per_function")]
    pub per_function: BoundedU32<1, MAXIMUM_PASSES>,
    /// The most live passes across every session and function. Default:
    /// 1024.
    #[serde(default = "default_passes")]
    pub total: BoundedU32<1, MAXIMUM_PASSES>,
}

impl Default for PassesConfig {
    fn default() -> Self {
        Self {
            per_session: default_passes_per_session(),
            per_function: default_passes_per_function(),
            total: default_passes(),
        }
    }
}

/// One service function.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionConfig {
    /// The function's id, the key it is written under. It is reached at
    /// `/api/functions/<id>` and below.
    pub id: LocalId,
    /// The path the function is reached at: `/api/functions/<id>`, without a
    /// closing `/`. It holds that path and the paths below it.
    pub prefix: String,
    /// The products the function reaches as the person who called it, each
    /// with the module of this file that reaches it. A product is named once
    /// per function, and with one module across the functions. Declaring a
    /// product never widens what the person may do: a call reaches it only
    /// when its module admits the caller's sign-in kind.
    #[serde(default)]
    pub as_caller: UniqueList<ProductModule>,
    /// Products reached with the declared service role.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(
            with = "ServiceAuthorityConfig",
            skip_serializing_if = "Option::is_none"
        )
    )]
    pub as_service: Option<ServiceAuthorityConfig>,
    /// Who may call the function.
    pub callers: FunctionCallersConfig,
    /// How long one call may last: the pass's deadline. The gateway's route
    /// waits two seconds more. Default: 10.
    #[serde(default = "default_function_seconds")]
    pub timeout_seconds: BoundedU32<1, MAXIMUM_FUNCTION_SECONDS>,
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

    /// Whether the entry's `prefix` is its own path.
    fn prefix_is_its_own(&self) -> bool {
        self.prefix == self.prefix()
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

    pub(crate) fn has_machine_caller(&self) -> bool {
        !self.callers.machine.is_empty() || !self.callers.coordinator.is_empty()
    }

    pub(crate) fn machine_clients(&self) -> impl Iterator<Item = &ExternalId> {
        self.callers
            .machine
            .iter()
            .map(|entry| &entry.client_id)
            .chain(
                self.callers
                    .coordinator
                    .iter()
                    .map(|entry| &entry.client_id),
            )
    }

    pub(crate) fn authorities(&self) -> impl Iterator<Item = &ProductModule> {
        self.as_caller.iter().chain(
            self.as_service
                .iter()
                .flat_map(|service| service.products.iter()),
        )
    }
}

/// A provisioned client whose key Session resolves at startup.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceIdentityConfig {
    pub role: LocalId,
    pub client_id: ExternalId,
    pub signing_key_ref: SecretReference,
}

/// The role and products a function may reach under service authority.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ServiceAuthorityConfig {
    pub role: LocalId,
    pub products: UniqueList<ProductModule>,
}

/// A product a function reaches, and the module of this file that reaches
/// it.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ProductModule {
    /// The product's name, as the service's author wrote it. The function's
    /// host reaches it at `/products/<product>` on the internal door.
    pub product: LocalId,
    /// The id of the module that reaches the product. It declares a
    /// `product`.
    pub module: LocalId,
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
    #[serde(default)]
    pub machine: Vec<MachineCallerConfig>,
    #[serde(default)]
    pub coordinator: Vec<CoordinatorCallerConfig>,
}

/// A listed bearer client and its role. Omit the role for the default client.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct MachineCallerConfig {
    pub client_id: ExternalId,
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "LocalId", skip_serializing_if = "Option::is_none")
    )]
    pub role: Option<LocalId>,
}

/// A listed Coordinator project client, with no machine role.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct CoordinatorCallerConfig {
    pub client_id: ExternalId,
}

/// A page caller: the sign-in kinds that may call the function.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct PageCallerConfig {
    #[cfg_attr(feature = "schema", schemars(length(min = 1)))]
    pub sign_ins: UniqueList<LocalId>,
}

/// The gateway's internal doors: listeners the gateway binds for one kind of
/// caller each.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct InternalDoorsConfig {
    /// The address the gateway listens on for the function host's product
    /// calls, each made with a call pass: `unix:<absolute path>` or a numeric
    /// `<address>:<port>`. Required when the file declares a function,
    /// refused otherwise. Only the function host may reach it.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "GatewayAddress", skip_serializing_if = "Option::is_none")
    )]
    pub functions: Option<GatewayAddress>,
    /// The private address only Casework may reach for source reads.
    #[serde(default)]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "GatewayAddress", skip_serializing_if = "Option::is_none")
    )]
    pub review: Option<GatewayAddress>,
}

/// Where the gateway reaches the function host, which serves every function
/// at its public path.
#[derive(Clone, Debug, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct FunctionHostConfig {
    /// The function host's address: `unix:<absolute path>` or
    /// `<host>:<port>`.
    pub address: GatewayAddress,
}

impl RuntimeConfig {
    /// The service's functions, none without a `functions` block.
    #[must_use]
    pub fn functions(&self) -> &[FunctionConfig] {
        self.functions
            .as_ref()
            .map_or(&[], |functions| &functions.entries[..])
    }

    /// The hex of the declaration digest the functions were built from,
    /// none without a `functions` block.
    #[must_use]
    pub fn declaration_digest(&self) -> Option<&str> {
        self.functions
            .as_ref()
            .map(|functions| functions.declaration_digest.hex())
    }

    /// The bounds on live call passes.
    #[must_use]
    pub fn passes(&self) -> PassesConfig {
        self.functions
            .as_ref()
            .map_or_else(PassesConfig::default, |functions| functions.passes)
    }

    /// The function `id`.
    #[must_use]
    pub fn function(&self, id: &str) -> Option<&FunctionConfig> {
        self.functions()
            .iter()
            .find(|function| function.id.as_str() == id)
    }

    /// Every product some function reaches as its caller, once, with its
    /// module, in the order the functions first name them. The internal door
    /// has one route for each.
    #[must_use]
    pub fn caller_products(&self) -> Vec<&ProductModule> {
        let mut products: Vec<&ProductModule> = Vec::new();
        for pair in self
            .functions()
            .iter()
            .flat_map(FunctionConfig::authorities)
        {
            if !products.iter().any(|seen| seen.product == pair.product) {
                products.push(pair);
            }
        }
        products
    }

    /// The address of the gateway's internal door for function hosts.
    #[must_use]
    pub fn internal_door(&self) -> Option<&GatewayAddress> {
        self.gateway
            .as_ref()?
            .internal_doors
            .as_ref()?
            .functions
            .as_ref()
    }

    /// The address the gateway reaches the function host at.
    #[must_use]
    pub fn function_host(&self) -> Option<&GatewayAddress> {
        self.gateway
            .as_ref()?
            .function_host
            .as_ref()
            .map(|host| &host.address)
    }

    pub(crate) fn machine_audience(&self) -> Option<&str> {
        self.functions
            .as_ref()?
            .machine_audience
            .as_ref()
            .map(ResourceUri::as_str)
    }

    pub(crate) fn has_machine_door(&self) -> bool {
        self.functions()
            .iter()
            .any(FunctionConfig::has_machine_caller)
    }

    pub(crate) fn private_door_socket(&self, socket: std::net::SocketAddr) -> bool {
        !socket.ip().to_canonical().is_loopback()
            && (PrivateListenerConfig {
                bind: ListenerBind(socket),
                ..self.listener
            })
            .is_valid()
    }
}

/// Every refusal and warning about the functions, their listener and their
/// gateway members.
pub(super) fn function_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let any = !config.functions().is_empty();
    if let Some(block) = &config.functions {
        service_identities_findings(config, block, findings);
        machine_findings(config, defers, findings);
    } else if config.machine_check_listener.is_some()
        || config
            .gateway
            .as_ref()
            .is_some_and(|gateway| gateway.service.machine_check_port.is_some())
    {
        machine_findings(config, defers, findings);
    }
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
    // The internal door has one route per product, to one module.
    let mut routed: Vec<&ProductModule> = Vec::new();
    for function in config.functions() {
        let base = entry_pointer(function.id.as_str());
        one_function(config, function, &base, findings);
        for (authority, products) in [
            ("asCaller", Some(&function.as_caller)),
            (
                "asService/products",
                function
                    .as_service
                    .as_ref()
                    .map(|service| &service.products),
            ),
        ] {
            let earlier = routed.len();
            for (position, pair) in products
                .into_iter()
                .flat_map(|products| products.iter())
                .enumerate()
            {
                if routed[..earlier]
                    .iter()
                    .any(|seen| seen.product == pair.product && seen.module != pair.module)
                {
                    findings.push(Finding::new(
                        "platform.session-runtime.function-product-two-modules",
                        &format!("{base}/{authority}/{position}/module"),
                        "another function reaches this product through another module, but the \
                     internal door has one route per product",
                        "Reach the product through the same module in every function.",
                    ));
                }
                routed.push(pair);
            }
        }
    }
    pass_check_listener_findings(config, any, defers, findings);
    gateway_findings(config, any, findings);
    internal_door_findings(config, defers, findings);
}

/// `gateway.internalDoors.functions` differs from every other address in the
/// file: only the function host may reach it. The gateway binds it, so a
/// socket address is numeric and follows the listener's exposure rules.
fn internal_door_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    const POINTER: &str = "/gateway/internalDoors/functions";
    let Some(door) = config.internal_door() else {
        return;
    };
    if defers(POINTER) {
        return;
    }
    let host = config
        .function_host()
        .filter(|_| !defers("/gateway/functionHost/address"));
    if let Some(path) = door.unix_path() {
        if host.and_then(GatewayAddress::unix_path) == Some(path) {
            findings.push(not_distinct());
        }
        return;
    }
    let Some(socket) = door.socket_addr() else {
        findings.push(Finding::new(
            "platform.session-runtime.internal-door-host-name",
            POINTER,
            "gateway.internalDoors.functions names a host, but the gateway binds this address, \
             so it needs a numeric address",
            "Write a numeric address and port, or unix: followed by an absolute path.",
        ));
        return;
    };
    if socket.ip().to_canonical().is_loopback() {
        findings.push(Finding::new(
            "platform.session-runtime.internal-door-loopback",
            POINTER,
            "a loopback functions door puts the function host in the pass check's network namespace",
            "Use a Unix socket or a private address the function host reaches from its own network namespace.",
        ));
    } else if !config.private_door_socket(socket) {
        findings.push(Finding::new(
            "platform.session-runtime.internal-door-public-bind",
            POINTER,
            "gateway.internalDoors.functions is not a private address the \
             listener's tlsTermination and networkExposure allow",
            "Bind a Unix socket, or a private address only the function host can reach.",
        ));
    }
    if config.listener.network_exposure == ListenerNetworkExposure::ContainerPrivate
        && socket.ip().is_unspecified()
    {
        findings.push(Finding::warning(
            "platform.session-runtime.internal-door-unspecified",
            POINTER,
            "gateway.internalDoors.functions binds the unspecified address in a container \
             network, so every peer on that network can swap a call pass it holds for a \
             person's token",
            "Bind the address only the function host reaches, or restrict the port to it with \
             a network policy.",
        ));
    }
    let same = |other: ListenerBind| super::door_sockets_overlap(socket, other.socket_addr());
    if (same(config.listener.bind) && !defers("/listener/bind"))
        || (same(config.check_listener) && !defers("/checkListener"))
        || (config.sender_listener.is_some_and(same) && !defers("/senderListener"))
        || (config.pass_check_listener.is_some_and(same) && !defers("/passCheckListener"))
        || (config.machine_check_listener.is_some_and(same) && !defers("/machineCheckListener"))
        || (config.review_check_listener.is_some_and(same) && !defers("/reviewCheckListener"))
        || host
            .and_then(GatewayAddress::socket_addr)
            .is_some_and(|other| super::door_sockets_overlap(socket, other))
    {
        findings.push(not_distinct());
    }
}

/// The internal door shares an address with another member of the file.
fn not_distinct() -> Finding {
    Finding::new(
        "platform.session-runtime.internal-door-not-distinct",
        "/gateway/internalDoors/functions",
        "gateway.internalDoors.functions overlaps a Session listener or gateway.functionHost.address",
        "Give the internal door its own address, reachable only by the function host.",
    )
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

/// The JSON pointer of the function at `index`.
fn entry_pointer(id: &str) -> String {
    format!("/functions/entries/{id}")
}

fn one_function(
    config: &RuntimeConfig,
    function: &FunctionConfig,
    base: &str,
    findings: &mut Vec<Finding>,
) {
    if function.callers.page.is_some()
        && function.timeout_seconds.get() > MAXIMUM_PAGE_FUNCTION_SECONDS
    {
        findings.push(Finding::new(
            "config.out-of-range",
            &format!("{base}/timeoutSeconds"),
            "a function with a page caller has a timeout of at most 60 seconds",
            "Set timeoutSeconds to an integer from 1 to 60.",
        ));
    }
    if !function.prefix_is_its_own() {
        findings.push(Finding::new(
            "platform.session-runtime.function-prefix-not-its-own",
            &format!("{base}/prefix"),
            "a function's prefix is /api/functions/ followed by its id, with no closing /",
            "Write the function's prefix as /api/functions/<id>.",
        ));
    }
    let mut clients = std::collections::HashSet::new();
    if function
        .machine_clients()
        .any(|client| !clients.insert(client.as_str()))
    {
        findings.push(Finding::new(
            "platform.session-runtime.function-client-repeated", &format!("{base}/callers"),
            "a clientId is listed more than once among the function's machine and Coordinator callers",
            "Name each clientId exactly once.",
        ));
    }
    if let Some(service) = &function.as_service {
        let role_is_declared = config.functions.as_ref().is_some_and(|block| {
            block
                .service_identities
                .iter()
                .any(|identity| identity.role == service.role)
        });
        if !role_is_declared {
            findings.push(Finding::new(
                "platform.session-runtime.function-service-role-unknown",
                &format!("{base}/asService/role"),
                "asService names a role that has no serviceIdentities entry",
                "Declare the service identity for the role.",
            ));
        }
        let mut names = std::collections::HashSet::new();
        for (index, pair) in service.products.iter().enumerate() {
            let valid = names.insert(pair.product.as_str())
                && config
                    .modules
                    .iter()
                    .any(|module| module.id == pair.module && module.product.is_some());
            if !valid {
                findings.push(Finding::new(
                    "platform.session-runtime.function-service-product",
                    &format!("{base}/asService/products/{index}"),
                    "asService products must be distinct and resolve to declared product modules",
                    "Name each product once and choose its declared module.",
                ));
            }
        }
    }
    let mut products: Vec<&LocalId> = Vec::new();
    let sign_ins = function.callers.page.as_ref().map(|page| &page.sign_ins);
    for (position, pair) in function.as_caller.iter().enumerate() {
        let at = format!("{base}/asCaller/{position}");
        if products.contains(&&pair.product) {
            findings.push(Finding::new(
                "platform.session-runtime.function-product-repeated",
                &format!("{at}/product"),
                "the function names the same product twice, so the product would have two \
                 modules",
                "Name each product once.",
            ));
        }
        products.push(&pair.product);
        let pointer = format!("{at}/module");
        let Some(module) = config
            .modules
            .iter()
            .find(|module| module.id == pair.module)
        else {
            findings.push(Finding::new(
                "platform.session-runtime.function-module-unknown",
                &pointer,
                "the function names a module that modules does not declare",
                "Name a declared module by its id.",
            ));
            continue;
        };
        if module.product.is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.function-module-without-product",
                &pointer,
                "the function names a module that declares no product",
                "Name a module that declares its product.",
            ));
            continue;
        }
        // The check keeps, at each call, only the products whose module
        // admits the caller's kind: a module no caller kind is admitted to
        // would never be reached.
        if sign_ins.is_some_and(|kinds| !kinds.iter().any(|kind| module.admits(kind.as_str()))) {
            findings.push(Finding::new(
                "platform.session-runtime.function-module-not-admitted",
                &pointer,
                "the module admits none of the sign-in kinds that may call the function, so \
                 the function could never reach the product",
                "Name a module the function's callers may call, or add their kind to the \
                 module's signIns.",
            ));
        }
    }
    let Some(page) = &function.callers.page else {
        if function.has_machine_caller() && function.as_caller.is_empty() {
            return;
        }
        findings.push(Finding::new(
            "platform.session-runtime.function-without-caller",
            &format!("{base}/callers"),
            "the function needs callers and asCaller needs a page caller",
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

fn service_identities_findings(
    config: &RuntimeConfig,
    block: &FunctionsConfig,
    findings: &mut Vec<Finding>,
) {
    let mut roles = std::collections::HashSet::new();
    for (index, identity) in block.service_identities.iter().enumerate() {
        let client_id_matches = block.service_id.as_ref().is_some_and(|service| {
            identity.client_id.as_str()
                == format!("{}-functions-{}", service.as_str(), identity.role.as_str())
        });
        if !roles.insert(identity.role.as_str()) || !client_id_matches {
            findings.push(Finding::new(
                "platform.session-runtime.function-service-identity", &format!("/functions/serviceIdentities/{index}"),
                "each service identity requires a distinct role and a clientId derived from the serviceId and role",
                "Use the generated service identity for the role.",
            ));
        }
        if let Err(error) = config.secret_providers.check_reference(
            &format!("functions.serviceIdentities.{index}.signingKeyRef"),
            identity.signing_key_ref.as_str(),
        ) {
            findings.push(block_finding(&error));
        }
    }
}

fn machine_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    const CHECK: &str = "/machineCheckListener";
    const AUDIENCE: &str = "/functions/machineAudience";
    let enabled = config.has_machine_door();
    let check = config.machine_check_listener;
    let audience = config.machine_audience();
    if audience.is_some() != enabled {
        findings.push(Finding::new(
            "platform.session-runtime.machine-audience-required", AUDIENCE,
            "machineAudience and a machine or Coordinator caller must be configured together",
            "Generate a dedicated machineAudience for functions with machine or Coordinator callers.",
        ));
    }
    if let Some(audience) = audience.filter(|_| !defers(AUDIENCE)) {
        let person = config
            .person_audience
            .as_ref()
            .is_some_and(|person| !defers("/personAudience") && person.as_str() == audience);
        let module = config.modules.iter().enumerate().any(|(index, module)| {
            module
                .audiences()
                .enumerate()
                .any(|(position, product_audience)| {
                    let member = match (position, module.source_pair.is_some()) {
                        (0, _) => "audience",
                        (1, true) => "sourcePair/sourceAudience",
                        _ => "sourceReads/sourceAudience",
                    };
                    !defers(&format!("/modules/{index}/{member}"))
                        && config.audience_of(product_audience) == Some(audience)
                })
        });
        if person || module {
            findings.push(Finding::new(
                "platform.session-runtime.machine-audience-shared",
                AUDIENCE,
                "machineAudience cannot be the person audience or an audience obtained at sign-in",
                "Use the functions resource audience and keep it out of all product modules.",
            ));
        }
    }
    if check.is_some() != enabled {
        findings.push(Finding::new(
            "platform.session-runtime.machine-check-listener-required", CHECK,
            "machineCheckListener is required exactly when functions admit machine or Coordinator callers",
            "Configure the machine check listener only with machine or Coordinator callers.",
        ));
    }
    if let Some(check) = check.filter(|_| !defers(CHECK)) {
        let socket = check.socket_addr();
        let occupied = [
            (Some(config.listener.bind), "/listener/bind"),
            (Some(config.check_listener), "/checkListener"),
            (config.sender_listener, "/senderListener"),
            (config.pass_check_listener, "/passCheckListener"),
            (config.review_check_listener, "/reviewCheckListener"),
        ]
        .iter()
        .any(|(other, pointer)| *other == Some(check) && !defers(pointer))
            || [
                (config.internal_door(), "/gateway/internalDoors/functions"),
                (config.review_door(), "/gateway/internalDoors/review"),
                (config.function_host(), "/gateway/functionHost/address"),
            ]
            .iter()
            .any(|(address, pointer)| {
                !defers(pointer) && address.and_then(GatewayAddress::socket_addr) == Some(socket)
            });
        if !check.ip().is_loopback() || occupied {
            findings.push(Finding::new(
                "platform.session-runtime.machine-check-listener-private",
                CHECK,
                "the machine check listener needs its own loopback address",
                "Bind a distinct loopback address in the gateway's shared network namespace.",
            ));
        }
    }
    if let Some(gateway) = &config.gateway {
        let service = &gateway.service;
        let port = service.machine_check_port;
        if port.is_some() != enabled
            || port.is_some_and(|port| {
                port == service.public_port
                    || port == service.check_port
                    || [
                        service.pass_check_port,
                        service.review_check_port,
                        service.sender_port,
                    ]
                    .contains(&Some(port))
                    || check.is_some_and(|check| {
                        !defers(CHECK) && u32::from(check.socket_addr().port()) != port.get()
                    })
            })
        {
            findings.push(Finding::new(
                "platform.session-runtime.machine-check-port", "/gateway/service/machineCheckPort",
                "machineCheckPort is required for machine callers and must match the distinct machineCheckListener port",
                "Use the machine check listener's port.",
            ));
        }
    }
    if enabled {
        let paths =
            config
                .modules
                .iter()
                .enumerate()
                .map(|(index, item)| (format!("/modules/{index}/prefix"), item.prefix.as_str()))
                .chain(
                    config.pages.iter().enumerate().map(|(index, item)| {
                        (format!("/pages/{index}/prefix"), item.prefix.as_str())
                    }),
                );
        let prefix = MACHINE_FUNCTIONS_PREFIX.trim_end_matches('/');
        for (pointer, other) in paths {
            let other = other.trim_end_matches('/');
            if !defers(&pointer)
                && (other.is_empty() || prefix_holds(prefix, other) || prefix_holds(other, prefix))
            {
                findings.push(Finding::new(
                    "platform.session-runtime.machine-function-prefix-overlap",
                    &pointer,
                    "the prefix overlaps the machine function routes",
                    "Give the module or page a prefix outside the machine function routes.",
                ));
            }
        }
    }
}

/// `passCheckListener` is required with a function and refused without
/// one. It binds loopback, in the network namespace the service shares with
/// the gateway, so a function host never reaches the pass door directly,
/// and differs from every other listener.
fn pass_check_listener_findings(
    config: &RuntimeConfig,
    any: bool,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    const POINTER: &str = "/passCheckListener";
    let Some(pass) = config.pass_check_listener else {
        if any {
            findings.push(Finding::new(
                "platform.session-runtime.pass-check-listener-missing",
                "/functions",
                "the file declares functions, but names no passCheckListener",
                "Name the loopback address the gateway checks call passes at under \
                 passCheckListener.",
            ));
        }
        return;
    };
    if !any {
        findings.push(Finding::new(
            "platform.session-runtime.pass-check-listener-without-function",
            POINTER,
            "passCheckListener is named, but the file declares no function",
            "Remove passCheckListener, or declare a function.",
        ));
    }
    if !pass.ip().is_loopback() {
        findings.push(Finding::new(
            "platform.session-runtime.pass-check-listener-not-loopback",
            POINTER,
            "passCheckListener is not a loopback address. The pass door answers a live call \
             pass with the person's token, so a function host that reached it directly could \
             hold that token past the pass's deadline",
            "Bind a loopback address in the network namespace the service shares with the \
             gateway.",
        ));
    }
    let same = |other: ListenerBind| other == pass;
    if (same(config.listener.bind) && !defers("/listener/bind"))
        || (same(config.check_listener) && !defers("/checkListener"))
        || (config.sender_listener.is_some_and(same) && !defers("/senderListener"))
    {
        findings.push(Finding::new(
            "platform.session-runtime.pass-check-listener-not-distinct",
            POINTER,
            "passCheckListener is the same address as listener.bind, checkListener or \
             senderListener",
            "Give the pass door its own loopback address.",
        ));
    }
}

/// With a gateway block, functions need the pass port, the internal door and
/// the function host; without functions, none of them is accepted.
fn gateway_findings(config: &RuntimeConfig, any: bool, findings: &mut Vec<Finding>) {
    let Some(gateway) = &config.gateway else {
        return;
    };
    let service = &gateway.service;
    match (service.pass_check_port, any) {
        (None, true) => findings.push(Finding::new(
            "platform.session-runtime.gateway-pass-check-port-missing",
            "/gateway/service",
            "the file declares functions, but gateway.service names no passCheckPort",
            "Name the port of the service's passCheckListener under \
             gateway.service.passCheckPort.",
        )),
        (Some(_), false) => findings.push(Finding::new(
            "platform.session-runtime.gateway-pass-check-port-without-function",
            "/gateway/service/passCheckPort",
            "gateway.service.passCheckPort is named, but the file declares no function",
            "Remove passCheckPort, or declare a function.",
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
                "/gateway/service/passCheckPort",
                "gateway.service.passCheckPort is the same port as publicPort, checkPort or \
                 senderPort",
                "Give the pass door its own port, the one passCheckListener binds.",
            ));
        }
        _ => {}
    }
    let doors = gateway.internal_doors.as_ref();
    match (doors.and_then(|doors| doors.functions.as_ref()), any) {
        (None, true) => findings.push(Finding::new(
            "platform.session-runtime.internal-door-missing",
            if doors.is_some() {
                "/gateway/internalDoors"
            } else {
                "/gateway"
            },
            "the file declares functions, but the gateway block names no \
             internalDoors.functions",
            "Name the address the gateway listens on for the function host's product calls \
             under gateway.internalDoors.functions.",
        )),
        (Some(_), false) => findings.push(Finding::new(
            "platform.session-runtime.internal-door-without-function",
            "/gateway/internalDoors/functions",
            "gateway.internalDoors.functions is named, but the file declares no function",
            "Remove internalDoors.functions, or declare a function.",
        )),
        _ => {}
    }
    match (&gateway.function_host, any) {
        (None, true) => findings.push(Finding::new(
            "platform.session-runtime.function-host-missing",
            "/gateway",
            "the file declares functions, but the gateway block names no functionHost",
            "Name the address the gateway forwards function calls to under \
             gateway.functionHost.address.",
        )),
        (Some(_), false) => findings.push(Finding::new(
            "platform.session-runtime.function-host-without-function",
            "/gateway/functionHost",
            "gateway.functionHost is named, but the file declares no function",
            "Remove functionHost, or declare a function.",
        )),
        _ => {}
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use crate::config::tests::{code, document, findings_of, found, load, refused};

    #[test]
    fn machine_audience_must_be_distinct_from_every_sign_in_grant() {
        let fixture = include_str!("../../tests/gateway/runtime-machine.yaml");
        assert!(load(fixture).is_ok());
        for audience in [
            "https://api.example/person",
            "https://casework.example/api",
            "https://functions.example/api",
        ] {
            let changed = fixture.replace("urn:registry:service:permits:functions", audience);
            found(
                &changed,
                &code("machine-audience-shared"),
                "/functions/machineAudience",
            );
        }
    }

    /// [`document`] with one function the citizen may call from a page,
    /// reaching the `permits` product through the BReg module and the
    /// `documents` product through the Documents module, with its pass check
    /// listener.
    pub(crate) fn with_function() -> String {
        document()
            .replace(
                "checkListener: 10.0.0.5:8121\n",
                "checkListener: 10.0.0.5:8121\npassCheckListener: 127.0.0.1:8124\n",
            )
            .replace(
                "pages:\n",
                "functions:\n  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n  entries:\n    renew:\n      prefix: /api/functions/renew\n      \
                 asCaller: [{product: permits, module: breg}, {product: documents, \
                 module: documents}]\n      callers:\n        page:\n          \
                 signIns: [citizen]\npages:\n",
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
        let reached: Vec<(&str, &str)> = config
            .caller_products()
            .iter()
            .map(|pair| (pair.product.as_str(), pair.module.as_str()))
            .collect();
        assert_eq!(reached, [("permits", "breg"), ("documents", "documents")]);
        let passes = config.passes();
        assert_eq!(passes.per_session.get(), 16);
        assert_eq!(passes.per_function.get(), 64);
        assert_eq!(passes.total.get(), 1024);
        let config = load(&with_function().replace(
            "  entries:\n",
            "  serviceId: permits\n  passes:\n    perSession: 4\n    perFunction: 8\n    \
             total: 32\n  entries:\n",
        ))
        .expect("loads");
        let passes = config.passes();
        assert_eq!(
            (
                passes.per_session.get(),
                passes.per_function.get(),
                passes.total.get()
            ),
            (4, 8, 32)
        );
        assert_eq!(
            config
                .functions
                .as_ref()
                .and_then(|functions| functions.service_id.as_ref())
                .map(registry_platform_yaml::LocalId::as_str),
            Some("permits")
        );
    }

    #[test]
    fn function_rules_are_refused_with_their_codes() {
        let callers = "      callers:\n        page:\n          signIns: [citizen]\n";
        let cases = [
            (
                with_function().replace("module: documents}", "module: missing}"),
                "function-module-unknown",
                "/functions/entries/renew/asCaller/1/module",
            ),
            (
                with_function().replace("{product: documents,", "{product: permits,"),
                "function-product-repeated",
                "/functions/entries/renew/asCaller/1/product",
            ),
            // Casework admits staff only, and only a citizen may call.
            (
                with_function().replace("module: documents}", "module: casework}"),
                "function-module-not-admitted",
                "/functions/entries/renew/asCaller/1/module",
            ),
            // The internal door has one route per product.
            (
                with_function().replace(
                    "pages:\n",
                    "    status:\n      prefix: /api/functions/status\n      \
                     asCaller: [{product: permits, module: documents}]\n      callers:\n        \
                     page:\n          signIns: [citizen]\npages:\n",
                ),
                "function-product-two-modules",
                "/functions/entries/status/asCaller/0/module",
            ),
            (
                with_function().replace(callers, "      callers: {}\n"),
                "function-without-caller",
                "/functions/entries/renew/callers",
            ),
            (
                with_function().replace("signIns: [citizen]\npages", "signIns: [nobody]\npages"),
                "undeclared-sign-in-kind",
                "/functions/entries/renew/callers/page/signIns/0",
            ),
            (
                with_function().replace("passCheckListener: 127.0.0.1:8124\n", ""),
                "pass-check-listener-missing",
                "/functions",
            ),
            (
                document().replace(
                    "checkListener: 10.0.0.5:8121\n",
                    "checkListener: 10.0.0.5:8121\npassCheckListener: 127.0.0.1:8124\n",
                ),
                "pass-check-listener-without-function",
                "/passCheckListener",
            ),
            (
                with_function().replace(
                    "checkListener: 10.0.0.5:8121",
                    "checkListener: 127.0.0.1:8124",
                ),
                "pass-check-listener-not-distinct",
                "/passCheckListener",
            ),
            (
                with_function().replace(
                    "prefix: /api/functions/renew\n",
                    "prefix: /api/functions/renew/\n",
                ),
                "function-prefix-not-its-own",
                "/functions/entries/renew/prefix",
            ),
            (
                with_function().replace(
                    "prefix: /api/functions/renew\n",
                    "prefix: /api/functions/other\n",
                ),
                "function-prefix-not-its-own",
                "/functions/entries/renew/prefix",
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
        ];
        for (text, name, pointer) in cases {
            refused(&text, &code(name), pointer);
        }
        for (text, pointer) in [
            (
                with_function().replace("asCaller:", "modules:"),
                "/functions/entries/renew/modules",
            ),
            (
                with_function().replace("module: breg}", "module: breg, audience: person}"),
                "/functions/entries/renew/asCaller/0/audience",
            ),
        ] {
            refused(&text, "config.unknown-key", pointer);
        }
    }

    /// Two projects of one product kind are two products: a function may
    /// reach both, and two functions may reach one product through the same
    /// module.
    #[test]
    fn a_function_may_reach_two_products_of_one_kind() {
        let text = with_function().replace(
            "  - id: documents\n    product: documents\n",
            "  - id: documents\n    product: breg\n",
        );
        assert_eq!(findings_of(&text), Vec::<(String, String)>::new());
        let text = with_function().replace(
            "pages:\n",
            "    status:\n      prefix: /api/functions/status\n      \
             asCaller: [{product: permits, module: breg}]\n      callers:\n        \
             page:\n          signIns: [citizen]\npages:\n",
        );
        assert_eq!(findings_of(&text), Vec::<(String, String)>::new());
        assert_eq!(load(&text).expect("loads").caller_products().len(), 2);
    }

    const GATEWAY_FUNCTIONS: &str = include_str!("../../tests/gateway/runtime-functions.yaml");

    /// The internal door and the function host in the fixture.
    const DOOR: &str = "    functions: unix:/run/registry/doors/functions.sock\n";
    const HOST: &str = "    address: unix:/run/registry/functions/host.sock\n";

    /// The diagnostics of `text` with their severity, development loopback
    /// aside.
    fn graded(text: &str) -> Vec<(String, String, registry_platform_yaml::Severity)> {
        let (_directory, path) = crate::config::tests::written(text);
        crate::config::check_runtime(&path, true, crate::config::tests::TEST_DEVELOPMENT)
            .diagnostics
            .into_iter()
            .filter(|diagnostic| diagnostic.code != crate::config::DEVELOPMENT_LOOPBACK.code)
            .map(|diagnostic| (diagnostic.code, diagnostic.path, diagnostic.severity))
            .collect()
    }

    /// [`GATEWAY_FUNCTIONS`] without its functions block or the pass check
    /// listener.
    fn without_functions() -> String {
        let start = GATEWAY_FUNCTIONS
            .find("functions:\n  serviceId")
            .expect("functions");
        let end = GATEWAY_FUNCTIONS.find("pages:\n").expect("pages");
        format!(
            "{}{}",
            &GATEWAY_FUNCTIONS[..start],
            &GATEWAY_FUNCTIONS[end..]
        )
        .replacen("passCheckListener: 127.0.0.1:8124\n", "", 1)
        .replacen("    passCheckPort: 8124\n", "", 1)
    }

    #[test]
    fn the_internal_door_is_private_and_its_own() {
        const POINTER: &str = "/gateway/internalDoors/functions";
        let at = |address: &str| {
            GATEWAY_FUNCTIONS.replace(DOOR, &format!("    functions: \"{address}\"\n"))
        };
        assert_eq!(
            findings_of(GATEWAY_FUNCTIONS),
            Vec::<(String, String)>::new()
        );
        refused(
            &at("203.0.113.9:8130"),
            &code("internal-door-public-bind"),
            POINTER,
        );
        for taken in ["10.0.0.5:8120", "10.0.0.5:8121"] {
            refused(&at(taken), &code("internal-door-not-distinct"), POINTER);
        }
        // A loopback door can also conflict with the pass check listener.
        found(
            &at("127.0.0.1:8124"),
            &code("internal-door-not-distinct"),
            POINTER,
        );
        // The function host's own socket file, or its own address.
        refused(
            &at("unix:/run/registry/functions/host.sock"),
            &code("internal-door-not-distinct"),
            POINTER,
        );
        let both = at("10.0.0.7:8130").replace(HOST, "    address: 10.0.0.7:8130\n");
        refused(&both, &code("internal-door-not-distinct"), POINTER);
        // The gateway binds the door, so its host is an address.
        refused(
            &at("function-door:8130"),
            &code("internal-door-host-name"),
            POINTER,
        );
        let wildcard = at("0.0.0.0:8130").replace(
            "  tlsTermination: operator-controlled-upstream\n",
            "  tlsTermination: operator-controlled-upstream\n  networkExposure: container-private\n",
        );
        assert!(graded(&wildcard).contains(&(
            code("internal-door-unspecified"),
            POINTER.to_owned(),
            registry_platform_yaml::Severity::Warning
        )));
        found(
            &wildcard.replace("0.0.0.0:8130", "0.0.0.0:8124"),
            &code("internal-door-not-distinct"),
            POINTER,
        );
        // A loopback door would put the function host beside the pass check.
        for loopback in ["127.0.0.1:8130", "[::1]:8130"] {
            assert_eq!(
                graded(&at(loopback)),
                [(
                    code("internal-door-loopback"),
                    POINTER.to_owned(),
                    registry_platform_yaml::Severity::Error
                )],
                "{loopback}"
            );
        }
        for private in ["10.0.0.7:8130", "unix:/tmp/doors/functions.sock"] {
            assert_eq!(
                findings_of(&at(private)),
                Vec::<(String, String)>::new(),
                "{private}"
            );
        }
        refused(
            &at("/run/registry/doors/functions.sock"),
            "config.invalid-value",
            POINTER,
        );
        refused(
            &GATEWAY_FUNCTIONS.replace(
                "  internalDoors:\n",
                "  internalListener: 10.0.0.7:8130\n  internalDoors:\n",
            ),
            "config.unknown-key",
            "/gateway/internalListener",
        );
    }

    #[test]
    fn a_function_needs_the_internal_door_and_the_function_host() {
        refused(
            &GATEWAY_FUNCTIONS.replace(&format!("  internalDoors:\n{DOOR}"), ""),
            &code("internal-door-missing"),
            "/gateway",
        );
        refused(
            &GATEWAY_FUNCTIONS.replace(
                &format!("  internalDoors:\n{DOOR}"),
                "  internalDoors: {}\n",
            ),
            &code("internal-door-missing"),
            "/gateway/internalDoors",
        );
        refused(
            &GATEWAY_FUNCTIONS.replace(&format!("  functionHost:\n{HOST}"), ""),
            &code("function-host-missing"),
            "/gateway",
        );
        let without = without_functions();
        assert_eq!(
            findings_of(&without),
            [
                (
                    code("internal-door-without-function"),
                    "/gateway/internalDoors/functions".to_owned()
                ),
                (
                    code("function-host-without-function"),
                    "/gateway/functionHost".to_owned()
                ),
            ]
        );
        let bare = without
            .replace(&format!("  internalDoors:\n{DOOR}"), "")
            .replace(&format!("  functionHost:\n{HOST}"), "");
        assert_eq!(findings_of(&bare), Vec::<(String, String)>::new());
    }

    /// The function host is one block, and a function entry names no
    /// upstream of its own.
    #[test]
    fn the_function_host_is_one_address_for_every_function() {
        let config = load(GATEWAY_FUNCTIONS).expect("loads");
        assert_eq!(
            config.function_host().and_then(|host| host.unix_path()),
            Some("/run/registry/functions/host.sock")
        );
        assert_eq!(
            config.internal_door().and_then(|door| door.unix_path()),
            Some("/run/registry/doors/functions.sock")
        );
        let socket = GATEWAY_FUNCTIONS.replace(HOST, "    address: function-host:8080\n");
        assert_eq!(findings_of(&socket), Vec::<(String, String)>::new());
        refused(
            &GATEWAY_FUNCTIONS.replace(HOST, &format!("{HOST}    timeoutSeconds: 20\n")),
            "config.unknown-key",
            "/gateway/functionHost/timeoutSeconds",
        );
        refused(
            &GATEWAY_FUNCTIONS.replace(HOST, "    address: /run/registry/functions/host.sock\n"),
            "config.invalid-value",
            "/gateway/functionHost/address",
        );
        refused(
            &GATEWAY_FUNCTIONS.replace(
                "      timeoutSeconds: 20\n",
                "      timeoutSeconds: 20\n      upstream:\n        cluster: function-host\n",
            ),
            "config.unknown-key",
            "/functions/entries/renew/upstream",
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
            "/functions/entries/renew/asCaller/1/module",
        );
    }

    /// The pass door answers a live pass with the person's token, so only
    /// the gateway, in the service's own network namespace, may reach it.
    #[test]
    fn the_pass_check_listener_binds_loopback_only() {
        for bind in [
            "10.0.0.5:8124",
            "192.168.1.4:8124",
            "203.0.113.9:8124",
            "0.0.0.0:8124",
            "\"[::]:8124\"",
        ] {
            refused(
                &with_function().replace(
                    "passCheckListener: 127.0.0.1:8124",
                    &format!("passCheckListener: {bind}"),
                ),
                &code("pass-check-listener-not-loopback"),
                "/passCheckListener",
            );
        }
        for bind in ["127.0.0.1:8124", "127.0.0.2:8124", "\"[::1]:8124\""] {
            let text = with_function().replace(
                "passCheckListener: 127.0.0.1:8124",
                &format!("passCheckListener: {bind}"),
            );
            assert_eq!(findings_of(&text), Vec::<(String, String)>::new(), "{bind}");
        }
    }

    /// The block names the declaration its functions were built from, as a
    /// `sha256:` digest. The pass door compares its hex with the one a swap
    /// sends.
    #[test]
    fn the_declaration_digest_is_a_sha256_digest() {
        let config = load(&with_function()).expect("loads");
        assert_eq!(
            config.declaration_digest(),
            Some("dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd")
        );
        let digest = "  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n";
        refused(
            &with_function().replace(digest, "  declarationDigest: dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n"),
            "config.invalid-value",
            "/functions/declarationDigest",
        );
        refused(
            &with_function().replace(digest, ""),
            "config.missing-key",
            "/functions",
        );
    }

    /// Entries are written as a mapping from each function's id to the rest
    /// of the entry: their order carries no meaning, and the reader refuses
    /// a list and a repeated id.
    #[test]
    fn entries_are_a_mapping_keyed_by_each_functions_id() {
        let config = load(&with_function()).expect("loads");
        assert_eq!(config.functions()[0].id.as_str(), "renew");
        refused(
            &with_function().replace("  entries:\n    renew:\n", "  entries:\n    - id: renew\n"),
            "config.invalid-type",
            "/functions/entries",
        );
        let repeated = with_function().replace(
            "pages:\n",
            "    renew:\n      prefix: /api/functions/renew\n      callers:\n        page:\n          \
             signIns: [citizen]\npages:\n",
        );
        refused(&repeated, "yaml.duplicate-key", "/functions/entries/renew");
        refused(
            &with_function().replace("  entries:\n    renew:\n", "  entries:\n    Renew:\n"),
            "config.invalid-value",
            "/functions/entries/Renew",
        );
    }

    #[test]
    fn the_pass_bounds_are_bounded() {
        let at = |key: &str, value: u32| {
            with_function().replace(
                "  entries:\n",
                &format!("  passes:\n    {key}: {value}\n  entries:\n"),
            )
        };
        refused(
            &at("perSession", 65),
            "config.out-of-range",
            "/functions/passes/perSession",
        );
        refused(
            &at("perFunction", 0),
            "config.out-of-range",
            "/functions/passes/perFunction",
        );
        refused(
            &at("total", 0),
            "config.out-of-range",
            "/functions/passes/total",
        );
        refused(
            &with_function().replace("  entries:\n", "  callPasses: {}\n  entries:\n"),
            "config.unknown-key",
            "/functions/callPasses",
        );
    }

    #[test]
    fn the_function_timeout_is_bounded_to_sixty_seconds() {
        let at = |seconds: u32| {
            with_function().replace(
                "          signIns: [citizen]\npages",
                &format!("          signIns: [citizen]\n      timeoutSeconds: {seconds}\npages"),
            )
        };
        refused(
            &at(61),
            "config.out-of-range",
            "/functions/entries/renew/timeoutSeconds",
        );
        assert_eq!(
            load(&at(60)).expect("loads").functions()[0]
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
                "asCaller: [{product: permits, module: breg}, {product: documents, module: \
                 documents}]",
                "asCaller: []",
            )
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
