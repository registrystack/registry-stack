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

pub use registry_platform_config::session_functions::RELEASE_PATH;
use registry_platform_config::{
    session_functions::{
        FunctionStream, PageMatch, PassCaps, ProductModule, SessionFunction, SessionFunctionsBlock,
        FUNCTIONS_PREFIX, MACHINE_FUNCTIONS_PREFIX, MAXIMUM_SERVICE_SCOPE_PRODUCTS,
        WEBHOOK_FUNCTIONS_PREFIX,
    },
    ListenerBind, ListenerNetworkExposure, PrivateListenerConfig,
};
use registry_platform_httputil::client::validate_requested_scopes;
use registry_platform_yaml::LocalId;
use serde::Deserialize;

use super::{
    block_finding, clean_prefix, prefix_holds, Finding, GatewayAddress, ModuleProduct,
    RuntimeConfig, SESSION_PREFIX,
};

/// The longest a page function call may last, in seconds.
const MAXIMUM_PAGE_FUNCTION_SECONDS: u32 = 60;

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
    pub fn functions(&self) -> &[SessionFunction] {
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
    pub fn passes(&self) -> PassCaps {
        self.functions
            .as_ref()
            .map_or_else(PassCaps::default, |functions| functions.passes)
    }

    /// The function `id`.
    #[must_use]
    pub fn function(&self, id: &str) -> Option<&SessionFunction> {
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
            .flat_map(SessionFunction::authorities)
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
        self.functions.as_ref()?.machine_audience.as_deref()
    }

    pub(crate) fn has_machine_door(&self) -> bool {
        self.functions()
            .iter()
            .any(SessionFunction::has_machine_caller)
    }

    /// Whether a function admits a webhook caller, which Session verifies on
    /// its own check listener.
    pub(crate) fn has_webhook_door(&self) -> bool {
        self.functions()
            .iter()
            .any(|function| function.callers.webhook.is_some())
    }

    pub(crate) fn is_default_machine_client(&self, client: &str) -> bool {
        client
            .strip_suffix("-functions-caller")
            .zip(
                self.functions
                    .as_ref()
                    .and_then(|block| block.service_id.as_ref()),
            )
            .is_some_and(|(service, id)| id.as_str() == service)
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
        if block.service_id.is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.function-service-id-missing",
                "/functions/serviceId",
                "the functions block requires serviceId",
                "Declare the service identifier under functions.serviceId.",
            ));
        }
        if requires_call_context_signing_key(config) && config.call_context.is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.call-context-key-missing",
                "/callContext/signingKeyRef",
                "functions admitting non-public callers require callContext.signingKeyRef",
                "Configure callContext.signingKeyRef with a secret:file/ reference to a dedicated private signing JWK.",
            ));
        }
        service_identities_findings(config, block, defers, findings);
        machine_findings(config, defers, findings);
        webhook_findings(config, defers, findings);
    } else {
        let service = config.gateway.as_ref().map(|gateway| &gateway.service);
        if config.machine_check_listener.is_some()
            || service.is_some_and(|service| service.machine_check_port.is_some())
        {
            machine_findings(config, defers, findings);
        }
        if config.webhook_check_listener.is_some()
            || service.is_some_and(|service| service.webhook_check_port.is_some())
        {
            webhook_findings(config, defers, findings);
        }
    }
    for (index, module) in config.modules.iter().enumerate() {
        let pointer = format!("/modules/{index}/prefix");
        reserved_prefix(&pointer, &module.prefix, PageMatch::Prefix, findings);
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
        reserved_prefix(
            &format!("/pages/{index}/prefix"),
            &page.prefix,
            page.match_mode,
            findings,
        );
    }
    // The internal door has one route per product, to one module.
    let mut routed: Vec<&ProductModule> = Vec::new();
    for function in config.functions() {
        let base = entry_pointer(function.id.as_str());
        one_function(config, function, &base, defers, findings);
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
    gateway_findings(config, any, defers, findings);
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
        if !config.preview_root() {
            findings.push(Finding::new(
                "platform.session-runtime.internal-door-loopback",
                POINTER,
                "a loopback functions door puts the function host in the pass check's network namespace",
                "Use a Unix socket or a private address the function host reaches from its own network namespace.",
            ));
        }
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
        || (config.pass_check_listener.is_some_and(same) && !defers("/passCheckListener"))
        || (config.machine_check_listener.is_some_and(same) && !defers("/machineCheckListener"))
        || (config.webhook_check_listener.is_some_and(same) && !defers("/webhookCheckListener"))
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
fn reserved_prefix(pointer: &str, prefix: &str, mode: PageMatch, findings: &mut Vec<Finding>) {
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
        && !mode.holds(prefix, SESSION_PREFIX)
        && mode.holds(prefix, RELEASE_PATH)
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

fn function_product_not_callable(pointer: &str, product: ModuleProduct) -> Finding {
    Finding::new(
        "platform.session-runtime.function-product-not-callable",
        pointer,
        &format!(
            "a function cannot call a module declaring product {}",
            product.as_str()
        ),
        "Remove this product from the function, or reach that module from a page instead.",
    )
}

pub(super) fn requires_call_context_signing_key(config: &RuntimeConfig) -> bool {
    config.functions().iter().any(|function| {
        function.callers.page.is_some()
            || function.has_machine_caller()
            || function.callers.webhook.is_some()
    })
}

/// The checks of a function's `stream`, as `rstack` makes them of the
/// declaration it was written from.
fn stream_findings(
    function: &SessionFunction,
    stream: FunctionStream,
    base: &str,
    findings: &mut Vec<Finding>,
) {
    if function.callers.webhook.is_some() {
        findings.push(Finding::new(
            "platform.session-runtime.function-stream-caller",
            &format!("{base}/stream"),
            "a streaming function cannot have a webhook caller",
            "Remove callers.webhook, or remove stream. A webhook sender reads one whole answer.",
        ));
    }
    let maximum = &format!("{base}/stream/maximumSeconds");
    if stream.maximum_seconds.get() < function.timeout_seconds.get() {
        findings.push(Finding::new(
            "platform.session-runtime.function-stream-range",
            maximum,
            "stream.maximumSeconds must not be below timeoutSeconds",
            "Raise stream.maximumSeconds, or lower timeoutSeconds.",
        ));
    }
    if function.is_public() && stream.maximum_seconds.get() > MAXIMUM_PAGE_FUNCTION_SECONDS {
        findings.push(Finding::new(
            "platform.session-runtime.function-stream-range",
            maximum,
            "stream.maximumSeconds must be between 1 and 60 for a public function",
            "Lower stream.maximumSeconds to 60 or less, or use a page or machine caller.",
        ));
    }
}

fn one_function(
    config: &RuntimeConfig,
    function: &SessionFunction,
    base: &str,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    if function.is_public() {
        public_findings(config, function, base, findings);
    }
    if (function.callers.page.is_some() || function.is_public())
        && function.timeout_seconds.get() > MAXIMUM_PAGE_FUNCTION_SECONDS
    {
        findings.push(Finding::new(
            "config.out-of-range",
            &format!("{base}/timeoutSeconds"),
            "a function with a page or public caller has a timeout of at most 60 seconds",
            "Set timeoutSeconds to an integer from 1 to 60.",
        ));
    }
    if let Some(stream) = function.stream {
        stream_findings(function, stream, base, findings);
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
            "platform.session-runtime.function-client-repeated",
            &format!("{base}/callers"),
            "a clientId is listed more than once among the function's machine callers",
            "Name each clientId exactly once.",
        ));
    }
    for (index, client_id) in function.machine_clients().enumerate() {
        if config
            .sign_ins
            .iter()
            .any(|sign_in| sign_in.client_id == *client_id)
        {
            findings.push(Finding::new(
                "platform.session-runtime.function-machine-caller",
                &format!("{base}/callers/machine/{index}/clientId"),
                &format!(
                    "function {} lists a sign-in client as a machine caller",
                    function.id
                ),
                "Use a dedicated function caller clientId.",
            ));
        }
    }
    let named_machine_roles = function
        .callers
        .machine
        .iter()
        .any(|entry| entry.role.is_some());
    let service_id_deferred = defers("/functions/serviceId");
    for (index, entry) in function.callers.machine.iter().enumerate() {
        if service_id_deferred || defers(&format!("{base}/callers/machine/{index}/clientId")) {
            continue;
        }
        let default = config.is_default_machine_client(entry.client_id.as_str());
        let action = match (default, named_machine_roles, entry.role.is_some()) {
            (true, true, _) => "For a function with named roles, remove the default client.",
            (false, _, false) => "Use the default client or assign a role to this client.",
            _ => continue,
        };
        findings.push(Finding::new(
            "platform.session-runtime.function-machine-caller",
            &format!("{base}/callers/machine/{index}"),
            &format!(
                "function {} lists a machine client that cannot be admitted",
                function.id
            ),
            action,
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
            let module = config
                .modules
                .iter()
                .find(|module| module.id == pair.module);
            let valid = names.insert(pair.product.as_str())
                && module.is_some_and(|module| module.product.is_some());
            if !valid {
                findings.push(Finding::new(
                    "platform.session-runtime.function-service-product",
                    &format!("{base}/asService/products/{index}"),
                    "asService products must be distinct and resolve to declared product modules",
                    "Name each product once and choose its declared module.",
                ));
            } else if !function.is_public() {
                if let Some(product) = module
                    .and_then(|module| module.product)
                    .filter(|product| product.callable_product_kind().is_none())
                {
                    findings.push(function_product_not_callable(
                        &format!("{base}/asService/products/{index}/module"),
                        product,
                    ));
                }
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
        let Some(product) = module.product else {
            findings.push(Finding::new(
                "platform.session-runtime.function-module-without-product",
                &pointer,
                "the function names a module that declares no product",
                "Name a module that declares its product.",
            ));
            continue;
        };
        if !function.is_public() && product.callable_product_kind().is_none() {
            findings.push(function_product_not_callable(&pointer, product));
            continue;
        }
        if !product.takes_person_token() {
            findings.push(Finding::new(
                "platform.session-runtime.function-as-caller-product",
                &pointer,
                "Flow takes no token of a person, so a function cannot reach it as its caller",
                "Name the module in asService.products. Flow still learns which signed-in \
                 person called the function.",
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
        if (function.has_machine_caller()
            || function.is_public()
            || function.callers.webhook.is_some())
            && function.as_caller.is_empty()
        {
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
    let mut reachable = false;
    for (position, role) in page.roles.iter().enumerate() {
        let binding = config.person_roles.get(role);
        let external = page
            .sign_ins
            .iter()
            .filter_map(|kind| config.sign_in(kind.as_str()))
            .any(|kind| {
                kind.identity_provider.is_some()
                    && kind
                        .roles
                        .as_ref()
                        .is_some_and(|roles| roles.contains(role))
            });
        reachable |= external
            || binding.is_some_and(|proof| {
                page.sign_ins
                    .iter()
                    .filter_map(|kind| config.sign_in(kind.as_str()))
                    .any(|kind| {
                        kind.identity_provider.is_none()
                            && kind.scopes.as_slice().contains(&proof.scope)
                            && config
                                .audience_set(kind.id.as_str())
                                .contains(&proof.audience.as_str())
                    })
            });
        if !external && binding.is_none() {
            findings.push(Finding::new(
                "platform.session-runtime.function-role-without-scope",
                &format!("{base}/callers/page/roles/{position}"),
                &format!("No scope proves the role {role}."),
                "Generate the identity files again and use the generated Session file.",
            ));
        }
    }
    if !page.roles.is_empty() && !reachable && !page.sign_ins.is_empty() {
        findings.push(Finding::new(
            "platform.session-runtime.function-role-unreachable",
            &format!("{base}/callers/page/roles"),
            "Nobody can call this function: none of the listed sign-ins can give a person any of these roles.",
            "List a sign-in that can prove one of the roles. For a native sign-in request its permission, or for an external sign-in list the human role under signIns.<kind>.roles.",
        ));
    }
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

fn public_findings(
    config: &RuntimeConfig,
    function: &SessionFunction,
    base: &str,
    findings: &mut Vec<Finding>,
) {
    if function.callers.page.is_some()
        || function.has_machine_caller()
        || function.callers.webhook.is_some()
    {
        findings.push(Finding::new(
            "platform.session-runtime.function-public-caller",
            &format!("{base}/callers/public"),
            "a public function cannot declare another caller kind",
            "Keep only public under callers.",
        ));
    }
    if !function.as_caller.is_empty() {
        findings.push(Finding::new(
            "platform.session-runtime.function-public-caller",
            &format!("{base}/asCaller"),
            "a public function has no caller identity",
            "Remove asCaller and declare the dedicated service authority under asService.",
        ));
    }
    let Some(service) = &function.as_service else {
        findings.push(Finding::new(
            "platform.session-runtime.function-public-service-required",
            &format!("{base}/callers/public"),
            "a public function requires its own service authority",
            "Declare asService with a role used only by public functions.",
        ));
        return;
    };
    if service.products.is_empty() {
        findings.push(Finding::new(
            "platform.session-runtime.function-public-service-required",
            &format!("{base}/asService/products"),
            "a public function needs at least one product to read",
            "List the products the public role reaches.",
        ));
    }
    for (index, pair) in service.products.iter().enumerate() {
        if !config.modules.iter().any(|module| {
            module.id == pair.module
                && matches!(
                    module.product,
                    Some(ModuleProduct::Breg | ModuleProduct::Booking)
                )
        }) {
            findings.push(Finding::new(
                "platform.session-runtime.function-public-product",
                &format!("{base}/asService/products/{index}"),
                "only BReg and Booking support public reads",
                "Remove the product from the public function's authority.",
            ));
        }
    }
    let client = config.functions.as_ref().and_then(|block| {
        block
            .service_identities
            .iter()
            .find(|identity| identity.role == service.role)
            .map(|identity| &identity.client_id)
    });
    let shared = config
        .functions()
        .iter()
        .filter(|other| !other.is_public())
        .any(|other| {
            other
                .as_service
                .as_ref()
                .is_some_and(|authority| authority.role == service.role)
                || other
                    .callers
                    .machine
                    .iter()
                    .any(|entry| entry.role.as_ref() == Some(&service.role))
                || other.machine_clients().any(|id| Some(id) == client)
        })
        || config
            .sign_ins
            .iter()
            .any(|kind| Some(&kind.client_id) == client);
    if shared {
        findings.push(Finding::new(
            "platform.session-runtime.function-public-role-shared",
            &format!("{base}/asService/role"),
            "a public function's role and issuer client are reserved for public functions",
            "Use a dedicated role and issuer client for public functions.",
        ));
    }
}

fn service_identities_findings(
    config: &RuntimeConfig,
    block: &SessionFunctionsBlock,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    let mut roles = std::collections::HashSet::new();
    let service_id_deferred = defers("/functions/serviceId");
    for (index, identity) in block.service_identities.iter().enumerate() {
        let client_id_deferred = service_id_deferred
            || defers(&format!("/functions/serviceIdentities/{index}/clientId"));
        let client_id_matches = client_id_deferred
            || block.service_id.as_ref().is_some_and(|service| {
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
        let products: std::collections::BTreeSet<_> = block
            .entries
            .iter()
            .filter_map(|entry| entry.as_service.as_ref())
            .filter(|authority| authority.role == identity.role)
            .flat_map(|authority| authority.products.iter().map(|pair| &pair.product))
            .collect();
        let key_base = format!("/functions/serviceIdentities/{index}/productSigningKeys");
        let key_refs = &identity.product_signing_keys;
        if !key_refs.is_empty() && !config.preview_root() {
            findings.push(Finding::new(
                "config.invalid-value",
                &key_base,
                "product signing keys are reserved for supervised development previews",
                "Use the role's signingKeyRef for a deployed Session service.",
            ));
        } else if key_refs.len() > MAXIMUM_SERVICE_SCOPE_PRODUCTS {
            findings.push(Finding::new(
                "config.out-of-range",
                &key_base,
                "the service identity names too many product signing keys",
                "Use a signing key for each product the development role reaches.",
            ));
        } else if config.preview_root() && (!key_refs.is_empty() || products.len() > 1) {
            if key_refs.len() != products.len() {
                findings.push(Finding::new(
                    "config.invalid-value",
                    &key_base,
                    "the service identity needs one key for each of its authored products",
                    "Use the keys generated for this development preview.",
                ));
            }
            let mut used = std::collections::HashSet::new();
            for (product, key) in key_refs {
                let reference = &key.signing_key_ref;
                let at = format!("{key_base}/{product}");
                if !products.contains(product) || !used.insert(reference) {
                    findings.push(Finding::new(
                        "config.invalid-value",
                        &at,
                        "the signing key must be distinct and name a product reached by the role",
                        "Use the generated signing key for this exact asService product.",
                    ));
                }
                if let Err(error) = config.secret_providers.check_reference(
                    &format!("functions.serviceIdentities.{index}.productSigningKeys.{product}.signingKeyRef"),
                    reference.as_str(),
                ) {
                    findings.push(block_finding(&error));
                }
            }
        }
        let base = format!("/functions/serviceIdentities/{index}/requiredScopes");
        if identity.required_scopes.len() > MAXIMUM_SERVICE_SCOPE_PRODUCTS {
            findings.push(Finding::new(
                "config.out-of-range",
                &base,
                &format!("a service identity may configure scopes for at most {MAXIMUM_SERVICE_SCOPE_PRODUCTS} products"),
                "Keep one scope list per service product that requires scopes.",
            ));
            continue;
        }
        for (product, scopes) in &identity.required_scopes {
            let at = format!("{base}/{}", product.as_str());
            if !products.contains(product) {
                findings.push(Finding::new(
                    "config.invalid-value",
                    &at,
                    "the service identity's role has no service authority for this product",
                    "Use a product name that the role reaches under asService.products.",
                ));
            }
            if defers(&at) {
                continue;
            }
            if let Err(error) = validate_requested_scopes(scopes) {
                findings.push(Finding::new(
                    "config.invalid-value",
                    &at,
                    &error.to_string(),
                    "Write the product's required scope names once each, or omit the product if it needs no scopes.",
                ));
            }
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
            "platform.session-runtime.machine-audience-required",
            AUDIENCE,
            "machineAudience and a machine caller must be configured together",
            "Generate a dedicated machineAudience for functions with machine callers.",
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
                    let member = if position == 0 {
                        "audience"
                    } else {
                        "sourceReads/sourceAudience"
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
            "platform.session-runtime.machine-check-listener-required",
            CHECK,
            "machineCheckListener is required exactly when functions admit machine callers",
            "Configure the machine check listener only with machine callers.",
        ));
    }
    if let Some(check) = check.filter(|_| !defers(CHECK)) {
        let socket = check.socket_addr();
        let occupied = [
            (Some(config.listener.bind), "/listener/bind"),
            (Some(config.check_listener), "/checkListener"),
            (config.pass_check_listener, "/passCheckListener"),
            (config.review_check_listener, "/reviewCheckListener"),
        ]
        .iter()
        .any(|(other, pointer)| *other == Some(check) && !defers(pointer))
            || [
                (config.internal_door(), "/gateway/internalDoors/functions"),
                (config.review_door(), "/gateway/internalDoors/review"),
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
                    || [service.pass_check_port, service.review_check_port].contains(&Some(port))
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
        let paths = config
            .modules
            .iter()
            .enumerate()
            .map(|(index, item)| {
                (
                    format!("/modules/{index}/prefix"),
                    item.prefix.as_str(),
                    PageMatch::Prefix,
                )
            })
            .chain(config.pages.iter().enumerate().map(|(index, item)| {
                (
                    format!("/pages/{index}/prefix"),
                    item.prefix.as_str(),
                    item.match_mode,
                )
            }));
        for (pointer, route, mode) in paths {
            if !defers(&pointer) && mode.overlaps_namespace(route, MACHINE_FUNCTIONS_PREFIX) {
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

/// The webhook check listener and its gateway port go exactly with webhook
/// callers. The listener is loopback and its own, as the machine door's is:
/// the gateway hands it each delivery's whole body.
fn webhook_findings(
    config: &RuntimeConfig,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
    const CHECK: &str = "/webhookCheckListener";
    let enabled = config.has_webhook_door();
    let check = config.webhook_check_listener;
    if check.is_some() != enabled {
        findings.push(Finding::new(
            "platform.session-runtime.webhook-check-listener-required",
            CHECK,
            "webhookCheckListener is required exactly when functions admit webhook callers",
            "Configure the webhook check listener only with webhook callers.",
        ));
    }
    if let Some(check) = check.filter(|_| !defers(CHECK)) {
        let socket = check.socket_addr();
        let occupied = [
            (Some(config.listener.bind), "/listener/bind"),
            (Some(config.check_listener), "/checkListener"),
            (config.pass_check_listener, "/passCheckListener"),
            (config.machine_check_listener, "/machineCheckListener"),
            (config.review_check_listener, "/reviewCheckListener"),
        ]
        .iter()
        .any(|(other, pointer)| *other == Some(check) && !defers(pointer))
            || [
                (config.internal_door(), "/gateway/internalDoors/functions"),
                (config.review_door(), "/gateway/internalDoors/review"),
            ]
            .iter()
            .any(|(address, pointer)| {
                !defers(pointer) && address.and_then(GatewayAddress::socket_addr) == Some(socket)
            });
        if !check.ip().is_loopback() || occupied {
            findings.push(Finding::new(
                "platform.session-runtime.webhook-check-listener-private",
                CHECK,
                "the webhook check listener needs its own loopback address",
                "Bind a distinct loopback address in the gateway's shared network namespace.",
            ));
        }
    }
    if let Some(gateway) = &config.gateway {
        let service = &gateway.service;
        let port = service.webhook_check_port;
        if port.is_some() != enabled
            || port.is_some_and(|port| {
                port == service.public_port
                    || port == service.check_port
                    || [
                        service.pass_check_port,
                        service.machine_check_port,
                        service.review_check_port,
                    ]
                    .contains(&Some(port))
                    || check.is_some_and(|check| {
                        !defers(CHECK) && u32::from(check.socket_addr().port()) != port.get()
                    })
            })
        {
            findings.push(Finding::new(
                "platform.session-runtime.webhook-check-port",
                "/gateway/service/webhookCheckPort",
                "webhookCheckPort is required for webhook callers and must match the distinct webhookCheckListener port",
                "Use the webhook check listener's port.",
            ));
        }
    }
    if enabled {
        let paths = config
            .modules
            .iter()
            .enumerate()
            .map(|(index, item)| {
                (
                    format!("/modules/{index}/prefix"),
                    item.prefix.as_str(),
                    PageMatch::Prefix,
                )
            })
            .chain(config.pages.iter().enumerate().map(|(index, item)| {
                (
                    format!("/pages/{index}/prefix"),
                    item.prefix.as_str(),
                    item.match_mode,
                )
            }));
        for (pointer, route, mode) in paths {
            if !defers(&pointer)
                && !config.preview_fallback(&pointer, route)
                && mode.overlaps_namespace(route, WEBHOOK_FUNCTIONS_PREFIX)
            {
                findings.push(Finding::new(
                    "platform.session-runtime.webhook-function-prefix-overlap",
                    &pointer,
                    "the prefix overlaps the webhook function routes",
                    "Give the module or page a prefix outside the webhook function routes.",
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
    {
        findings.push(Finding::new(
            "platform.session-runtime.pass-check-listener-not-distinct",
            POINTER,
            "passCheckListener is the same address as listener.bind or checkListener",
            "Give the pass door its own loopback address.",
        ));
    }
}

/// With a gateway block, functions need the pass port, the internal door and
/// the function host; without functions, none of them is accepted.
fn gateway_findings(
    config: &RuntimeConfig,
    any: bool,
    defers: &dyn Fn(&str) -> bool,
    findings: &mut Vec<Finding>,
) {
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
                || port.get() == service.check_port.get() =>
        {
            findings.push(Finding::new(
                "platform.session-runtime.gateway-ports-equal",
                "/gateway/service/passCheckPort",
                "gateway.service.passCheckPort is the same port as publicPort or checkPort",
                "Give the pass door its own port, the one passCheckListener binds.",
            ));
        }
        (Some(port), true)
            if config.pass_check_listener.is_some_and(|bind| {
                !defers("/passCheckListener")
                    && !defers("/gateway/service/passCheckPort")
                    && u32::from(bind.socket_addr().port()) != port.get()
            }) =>
        {
            findings.push(Finding::new(
                "platform.session-runtime.gateway-pass-check-port-mismatch",
                "/gateway/service/passCheckPort",
                "gateway.service.passCheckPort does not match passCheckListener",
                "Use the pass check listener's port.",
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
    const HOST_ADDRESS: &str = "/gateway/functionHost/address";
    if let Some(host) = config
        .function_host()
        .and_then(GatewayAddress::socket_addr)
        .filter(|_| !defers(HOST_ADDRESS))
    {
        let listeners = [
            (Some(config.listener.bind), "/listener/bind"),
            (Some(config.check_listener), "/checkListener"),
            (config.pass_check_listener, "/passCheckListener"),
            (config.machine_check_listener, "/machineCheckListener"),
            (config.webhook_check_listener, "/webhookCheckListener"),
            (config.review_check_listener, "/reviewCheckListener"),
        ];
        if listeners.iter().any(|(bind, pointer)| {
            !defers(pointer)
                && bind.is_some_and(|bind| super::door_sockets_overlap(host, bind.socket_addr()))
        }) {
            findings.push(Finding::new(
                "platform.session-runtime.function-host-session-listener",
                HOST_ADDRESS,
                "gateway.functionHost.address overlaps a Session listener",
                "Give the function host its own address and port or Unix socket.",
            ));
        }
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

    fn with_generated_functions() -> serde_json::Value {
        let runtime = include_str!("../../tests/gateway/runtime-functions.yaml");
        let runtime = runtime.replace("citizen", "clerk");
        let mut runtime = registry_platform_yaml::Reader::new("runtime.yaml")
            .scan(runtime.as_bytes())
            .unwrap()
            .unwrap()
            .to_json_value();
        let golden: serde_json::Value = serde_json::from_str(include_str!(
            "../../../registry-rstack/tests/session-functions.golden.json"
        ))
        .unwrap();
        runtime["functions"] = golden["functions"].clone();
        runtime["personRoles"] = serde_json::json!({
            "clerk": {"audience":runtime["personAudience"], "scope":"registry:read"}
        });
        runtime["machineCheckListener"] = serde_json::json!("127.0.0.1:8125");
        runtime["gateway"]["service"]["machineCheckPort"] = serde_json::json!(8125);
        runtime
    }

    pub(crate) fn with_service_scope_map(map: &str) -> String {
        with_function()
            .replace(
                "  entries:\n",
                &format!(
                    "  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n      requiredScopes: {map}\n  entries:\n"
                ),
            )
            .replace(
                "      callers:\n",
                "      asService:\n        role: lookup\n        products: [{product: permits, module: breg}]\n      callers:\n",
            )
    }

    pub(crate) fn development_service_runtime() -> String {
        with_service_scope_map("{permits: [records:lookup]}")
            .replace("10.0.0.5:8120", "127.0.0.1:8120")
            .replace("10.0.0.5:8121", "127.0.0.1:8121")
            .replace("operator-controlled-upstream", "development-loopback")
            .replace("https://app.example", "http://127.0.0.1:8120")
            .replace("https://id.example", "http://127.0.0.1:9000")
            .replace(
                "audience: https://casework.example/api\n    signIns: [staff]",
                "audience: https://casework.example/api\n    signIns: []",
            )
            .replace(
                "products: [{product: permits, module: breg}]",
                "products: [{product: permits, module: breg}, {product: review, module: casework}]",
            )
            + "cookieNamespace: \"00000000000040008000000000000123\"\n"
    }

    #[test]
    fn service_only_module_admits_no_person() {
        let runtime = development_service_runtime();
        let without_keys = runtime
            .replace(
                "products: [{product: permits, module: breg}, {product: review, module: casework}]",
                "products: [{product: review, module: casework}]",
            )
            .replace("      requiredScopes: {permits: [records:lookup]}\n", "");
        let loaded = load(&without_keys).expect("a service-only module loads");
        let casework = loaded
            .modules
            .iter()
            .find(|module| module.id.as_str() == "casework")
            .unwrap();
        assert!(!casework.admits("citizen"));
        assert!(!casework.admits("staff"));
        assert!(!loaded
            .audience_set("staff")
            .contains(&"https://casework.example/api"));

        // The module is still refused when no function reaches it, and when a
        // function reaches it for its caller.
        for unreachable in [
            without_keys.replace("module: casework}]", "module: breg}]"),
            without_keys.replace(
                "{product: documents, module: documents}]",
                "{product: documents, module: documents}, {product: review, module: casework}]",
            ),
        ] {
            found(
                &unreachable,
                &code("empty-module-sign-ins"),
                "/modules/2/signIns",
            );
        }
    }

    /// A hosted Session whose page function starts a flow with its service role.
    pub(crate) fn hosted_flow_runtime() -> String {
        with_service_scope_map("{flow: [flow:start]}")
            .replace(
                "functions:\n",
                "  - id: flow\n    product: flow\n    prefix: /api/flow/\n    audience: urn:example:flow\n    signIns: []\nfunctions:\n",
            )
            .replace(
                "products: [{product: permits, module: breg}]",
                "products: [{product: flow, module: flow}]",
            )
    }

    #[test]
    fn a_hosted_page_function_reaches_flow_without_giving_a_person_its_audience() {
        let runtime = hosted_flow_runtime();
        assert!(!runtime.contains("cookieNamespace:"));
        let loaded = load(&runtime).expect("a hosted Session with a Flow module loads");
        assert!(!loaded.preview_root());
        assert!(loaded.functions()[0].admits_page("citizen"));
        for kind in ["citizen", "staff"] {
            assert!(!loaded.audience_set(kind).contains(&"urn:example:flow"));
        }

        // Flow takes no token of a person, so its module admits nobody and no
        // function reaches it for its caller.
        for admitted in ["", "    signIns: [citizen]\n"] {
            refused(
                &runtime.replace("    signIns: []\n", admitted),
                &code("module-takes-no-person"),
                "/modules/3/signIns",
            );
        }
        found(
            &runtime.replace(
                "{product: documents, module: documents}]",
                "{product: documents, module: documents}, {product: flow, module: flow}]",
            ),
            &code("function-as-caller-product"),
            "/functions/entries/renew/asCaller/2/module",
        );
    }

    pub(crate) fn development_service_keys() -> String {
        development_service_runtime().replace(
            "      signingKeyRef: secret:file/lookup-key\n",
            "      signingKeyRef: secret:file/lookup-key\n      productSigningKeys: {permits: {signingKeyRef: secret:file/lookup-key}, review: {signingKeyRef: secret:file/review-key}}\n",
        )
    }

    #[test]
    fn preview_service_keys_follow_the_exact_authored_products() {
        let runtime = development_service_keys();
        let loaded = load(&runtime).expect("exact preview keys load");
        let block = serde_json::to_value(loaded.functions.unwrap()).unwrap();
        assert_eq!(
            block["serviceIdentities"][0]["productSigningKeys"],
            serde_json::json!({
                "permits": {"signingKeyRef": "secret:file/lookup-key"},
                "review": {"signingKeyRef": "secret:file/review-key"}
            })
        );
        found(
            &runtime.replace(
                "review: {signingKeyRef: secret:file/review-key}",
                "casework: {signingKeyRef: secret:file/review-key}",
            ),
            "config.invalid-value",
            "/functions/serviceIdentities/0/productSigningKeys/casework",
        );
        found(
            &runtime.replace(
                "review: {signingKeyRef: secret:file/review-key}",
                "review: {signingKeyRef: secret:file/lookup-key}",
            ),
            "config.invalid-value",
            "/functions/serviceIdentities/0/productSigningKeys/review",
        );
    }

    #[test]
    fn required_service_scopes_use_only_admitted_authored_product_names() {
        use serde_json::json;

        let text = with_service_scope_map("{permits: [records:lookup, records:claim]}");
        let loaded = load(&text).expect("a scoped service identity loads");
        let block = serde_json::to_value(loaded.functions.unwrap()).unwrap();
        assert_eq!(
            block["serviceIdentities"][0]["requiredScopes"],
            json!({"permits": ["records:lookup", "records:claim"]})
        );
        let unscoped = text.replace(
            "      requiredScopes: {permits: [records:lookup, records:claim]}\n",
            "",
        );
        let loaded = load(&unscoped).expect("omission still loads");
        let block = serde_json::to_value(loaded.functions.unwrap()).unwrap();
        assert!(block["serviceIdentities"][0]
            .get("requiredScopes")
            .is_none());

        for product in ["breg", "documents", "unlisted"] {
            refused(
                &with_service_scope_map(&format!("{{{product}: [records:lookup]}}")),
                "config.invalid-value",
                &format!("/functions/serviceIdentities/0/requiredScopes/{product}"),
            );
        }
        let repeated =
            with_service_scope_map("{permits: [records:lookup], permits: [records:claim]}");
        refused(
            &repeated,
            "yaml.duplicate-key",
            "/functions/serviceIdentities/0/requiredScopes/permits",
        );
    }

    #[test]
    fn required_service_scope_lists_obey_the_token_request_bounds() {
        for list in [
            "[]".to_owned(),
            "[records:lookup, records:lookup]".to_owned(),
            "['records:lookup records:claim']".to_owned(),
            "['records:réad']".to_owned(),
            format!("[{}]", "s".repeat(257)),
            format!(
                "[{}]",
                (0..33)
                    .map(|i| format!("scope:{i}"))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
            format!(
                "[{}]",
                (0..16)
                    .map(|i| format!("{i:02}{}", "s".repeat(254)))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        ] {
            refused(
                &with_service_scope_map(&format!("{{permits: {list}}}")),
                "config.invalid-value",
                "/functions/serviceIdentities/0/requiredScopes/permits",
            );
        }
        let entries = (0..65)
            .map(|index| format!("product-{index}: [scope]"))
            .collect::<Vec<_>>()
            .join(", ");
        refused(
            &with_service_scope_map(&format!("{{{entries}}}")),
            "config.out-of-range",
            "/functions/serviceIdentities/0/requiredScopes",
        );
    }

    #[test]
    fn the_generator_golden_passes_the_session_runtime_check() {
        use registry_platform_config::session_functions::SessionFunctionsBlock;

        let runtime = with_generated_functions();
        let text = runtime.to_string();
        let findings = findings_of(&text);
        assert!(findings.is_empty(), "{findings:?}");
        let loaded = load(&text).unwrap();
        let shared: &SessionFunctionsBlock = loaded.functions.as_ref().unwrap();
        assert_eq!(serde_json::to_value(shared).unwrap(), runtime["functions"]);
    }

    #[test]
    fn the_runtime_check_keeps_the_shared_blocks_refusal_pointer() {
        use registry_platform_config::session_functions::{
            SessionFunctionsBlock, SESSION_RUNTIME_FORMAT,
        };
        use registry_platform_yaml::{Expect, Reader};

        let mut runtime = with_generated_functions();
        runtime["functions"]["entries"]["daily"]["timeoutSeconds"] = serde_json::json!(901);
        let text = runtime.to_string();
        let document = Reader::new("runtime.yaml")
            .read(text.as_bytes(), &Expect::one(&SESSION_RUNTIME_FORMAT))
            .unwrap();
        let shared = document
            .decode_at::<SessionFunctionsBlock>("/functions")
            .unwrap_err();
        let [diagnostic] = shared.diagnostics() else {
            panic!("expected one shared refusal");
        };
        assert_eq!(diagnostic.code, "config.out-of-range");
        assert_eq!(diagnostic.path, "/functions/entries/daily/timeoutSeconds");
        refused(&text, &diagnostic.code, &diagnostic.path);
    }

    #[test]
    fn retired_function_callers_cannot_enter_the_machine_door() {
        let mut runtime = with_generated_functions();
        runtime["functions"]["entries"]["daily"]["callers"]["coordinator"] =
            serde_json::json!([{"clientId": "retired-client"}]);
        refused(
            &runtime.to_string(),
            "config.unknown-key",
            "/functions/entries/daily/callers/coordinator",
        );
    }

    #[test]
    fn the_runtime_refuses_machine_clients_that_cannot_be_admitted() {
        let valid = include_str!("../../tests/gateway/runtime-machine.yaml");
        assert!(findings_of(valid).is_empty());
        let named = "          - {clientId: scheduler-client, role: scheduler}\n";
        for (entry, reason) in [
            (
                "{clientId: permits-functions-caller}",
                "remove the default client",
            ),
            ("{clientId: extra-client}", "assign a role"),
            (
                "{clientId: permits-functions-caller, role: scheduler}",
                "remove the default client",
            ),
        ] {
            let text = valid.replace(named, &format!("{named}          - {entry}\n"));
            let (_dir, path) = super::super::tests::written(&text);
            let diagnostics =
                super::super::check_runtime(&path, true, super::super::tests::TEST_DEVELOPMENT);
            let [diagnostic] = diagnostics.diagnostics.as_slice() else {
                panic!("expected one refusal for {entry}");
            };
            assert_eq!(diagnostic.code, code("function-machine-caller"));
            assert_eq!(
                diagnostic.path,
                "/functions/entries/renew/callers/machine/1"
            );
            assert!(diagnostic.message.contains("renew"));
            assert!(diagnostic.suggested_action.contains(reason));
        }
    }

    #[test]
    fn the_runtime_refuses_sign_in_clients_as_machine_callers() {
        let valid = include_str!("../../tests/gateway/runtime-machine.yaml");
        for (door, original, sign_in_client) in [
            ("machine", "scheduler-client", "citizen-app"),
            ("machine", "scheduler-client", "staff-app"),
        ] {
            let text = valid.replace(original, sign_in_client);
            let (_dir, path) = super::super::tests::written(&text);
            let report =
                super::super::check_runtime(&path, true, super::super::tests::TEST_DEVELOPMENT);
            let [diagnostic] = report.diagnostics.as_slice() else {
                panic!("expected one refusal for {door}");
            };
            assert_eq!(diagnostic.code, code("function-machine-caller"));
            assert_eq!(
                diagnostic.path,
                format!("/functions/entries/renew/callers/{door}/0/clientId")
            );
            assert!(diagnostic.message.contains("renew"));
            assert!(diagnostic.message.contains("sign-in client"));
            assert!(diagnostic.suggested_action.contains("dedicated"));
        }
    }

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
                "functions:\n  serviceId: permits\n  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd\n  entries:\n    renew:\n      prefix: /api/functions/renew\n      \
                 asCaller: [{product: permits, module: breg}, {product: documents, \
                 module: documents}]\n      callers:\n        page:\n          roles: []\n          signIns: [citizen]\npages:\n",
            )
            + crate::config::tests::CALL_CONTEXT_BLOCK
    }

    pub(crate) fn with_public_function() -> String {
        crate::config::tests::without_call_context(
            &with_service_scope_map("{permits: [records:lookup]}")
                .replace(
                    "      asCaller: [{product: permits, module: breg}, {product: documents, module: documents}]\n",
                    "",
                )
                .replace(
                    "      callers:\n        page:\n          roles: []\n          signIns: [citizen]\n",
                    "      callers: {public: {}}\n",
                ),
        )
    }

    /// Session refuses in its own file what `rstack` refuses in the
    /// declaration: a total
    /// below the first-byte wait, and a public stream over 60 seconds.
    #[test]
    fn session_runtime_stream_is_checked_like_the_declaration() {
        let machine = include_str!("../../tests/gateway/runtime-machine.yaml");
        let preview =
            "      callers:\n        machine:\n          - {clientId: permits-functions-caller}\n";
        assert!(machine.contains(preview));
        let streaming =
            |entry: &str, lines: &str| machine.replace(entry, &format!("{entry}{lines}"));
        for accepted in [
            "      stream: {}\n",
            "      timeoutSeconds: 900\n      stream: {maximumSeconds: 900, productCalls: true}\n",
            "      timeoutSeconds: 30\n      stream: {idleSeconds: 900, maximumSeconds: 30}\n",
        ] {
            assert_eq!(findings_of(&streaming(preview, accepted)), [], "{accepted}");
        }
        refused(
            &streaming(
                preview,
                "      timeoutSeconds: 30\n      stream: {maximumSeconds: 29}\n",
            ),
            &code("function-stream-range"),
            "/functions/entries/preview/stream/maximumSeconds",
        );
        // With defaults, a total of 60 is below a first-byte wait of 61.
        refused(
            &streaming(preview, "      timeoutSeconds: 61\n      stream: {}\n"),
            &code("function-stream-range"),
            "/functions/entries/preview/stream/maximumSeconds",
        );
        let public = with_public_function();
        let callers = "      callers: {public: {}}\n";
        assert!(public.contains(callers));
        let public_stream =
            |stream: &str| public.replace(callers, &format!("{callers}      stream: {stream}\n"));
        assert!(load(&public_stream("{maximumSeconds: 60}")).is_ok());
        refused(
            &public_stream("{maximumSeconds: 61}"),
            &code("function-stream-range"),
            "/functions/entries/renew/stream/maximumSeconds",
        );
        // A page caller keeps its 60 second first-byte wait, and may stream
        // for longer.
        let page = with_function();
        let page_callers = "          signIns: [citizen]\n";
        assert!(load(&page.replace(
            page_callers,
            &format!("{page_callers}      stream: {{maximumSeconds: 900}}\n")
        ))
        .is_ok());
    }

    #[test]
    fn public_mode_accepts_a_function_with_its_own_service_identity() {
        let config = load(&with_public_function()).expect("a dedicated public function loads");
        assert_eq!(config.functions().len(), 1);
        assert!(config.functions()[0].is_public());
        assert!(!config.functions()[0].admits_page("citizen"));
        assert!(config.functions()[0].as_caller.is_empty());
    }

    pub(crate) fn hosted_public_booking_runtime() -> String {
        with_public_function()
            .replace(
                "  - id: casework\n    product: casework\n    prefix: /api/casework/\n    audience: https://casework.example/api\n    signIns: [staff]",
                "  - id: slots\n    product: booking\n    prefix: /api/booking/\n    audience: https://booking.example/api\n    signIns: []",
            )
            .replace("{permits: [records:lookup]}", "{appointments: [booking:public-availability]}")
            .replace("[{product: permits, module: breg}]", "[{product: appointments, module: slots}]")
    }

    #[test]
    fn a_hosted_public_function_can_use_booking_without_giving_staff_its_audience() {
        let runtime = hosted_public_booking_runtime();
        let loaded = load(&runtime).expect("the hosted service-only module loads");
        assert_eq!(loaded.modules[2].id.as_str(), "slots");
        assert!(!loaded.modules[2].admits("citizen"));
        assert!(!loaded.modules[2].admits("staff"));
        assert_eq!(loaded.audience_set("staff"), ["https://api.example/person"]);
        let signed_caller = runtime.replace(
            "pages:\n",
            "    signed:\n      prefix: /api/functions/signed\n      asCaller: [{product: appointments, module: slots}]\n      callers: {page: {roles: [], signIns: [staff]}}\npages:\n",
        );
        found(
            &signed_caller,
            &code("empty-module-sign-ins"),
            "/modules/2/signIns",
        );
    }

    #[test]
    fn public_mode_rejects_mixed_authority_and_shared_roles() {
        let runtime = with_public_function();
        for (invalid, suffix, pointer) in [
            (
                runtime.replace("callers: {public: {}}", "callers: {public: {}, page: {roles: [], signIns: [citizen]}}"),
                "function-public-caller",
                "/functions/entries/renew/callers/public",
            ),
            (
                runtime.replace(
                    "      asService:\n        role: lookup\n        products: [{product: permits, module: breg}]\n",
                    "",
                ),
                "function-public-service-required",
                "/functions/entries/renew/callers/public",
            ),
            (
                runtime.replace(
                    "      callers:",
                    "      asCaller: [{product: permits, module: breg}]\n      callers:",
                ),
                "function-public-caller",
                "/functions/entries/renew/asCaller",
            ),
            (
                runtime.replace(
                    "pages:\n",
                    "    signed:\n      prefix: /api/functions/signed\n      asService:\n        role: lookup\n        products: [{product: permits, module: breg}]\n      callers: {page: {roles: [], signIns: [citizen]}}\npages:\n",
                ),
                "function-public-role-shared",
                "/functions/entries/renew/asService/role",
            ),
        ] {
            found(&invalid, &code(suffix), pointer);
        }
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
            "  passes:\n    perSession: 4\n    perFunction: 8\n    \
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
    fn only_a_declared_external_sign_in_can_give_a_person_a_human_role() {
        let external = |runtime: &str, role: &str| {
            crate::config::tests::external_sign_in(runtime, "citizen", "https://id.other.example")
                .replace(
                    "    identityProvider:\n",
                    &format!("    roles: [{role}]\n    identityProvider:\n"),
                )
        };
        let named = with_function().replace("roles: []", "roles: [claimant]");
        load(&external(&named, "claimant")).expect("this sign-in admits claimants");
        let unreachable = external(&named, "visitor");
        let error = load(&unreachable).unwrap_err();
        assert!(
            error
                .diagnostics
                .iter()
                .any(|d| d.message.starts_with("Nobody can call this function:")),
            "{error:?}"
        );
        for roles in ["[claimant]", "[]"] {
            let native = with_function().replace(
                "    clientSecretRef: secret:file/citizen-secret",
                &format!("    roles: {roles}\n    clientSecretRef: secret:file/citizen-secret"),
            );
            found(
                &native,
                &code("native-sign-in-roles"),
                "/signIns/citizen/roles",
            );
        }
        let service = external(
            &with_service_scope_map("{permits: [records:lookup]}"),
            "lookup",
        );
        found(
            &service,
            &code("service-role-on-sign-in"),
            "/signIns/citizen/roles/0",
        );
    }

    #[test]
    fn a_page_requires_explicit_roles_and_a_scope_for_each_named_role() {
        let runtime = with_function();
        let old = runtime.replace("          roles: []\n", "");
        let error = load(&old).unwrap_err();
        assert!(
            error.diagnostics.iter().any(|d| d.suggested_action
                == "Generate the functions block again with rstack service session-functions."),
            "{error:?}"
        );
        let named = runtime.replace("roles: []", "roles: [officer]");
        let error = load(&named).unwrap_err();
        assert!(error.diagnostics.iter().any(|d| d.suggested_action
            == "Generate the identity files again and use the generated Session file."));
        found(
            &named,
            &code("function-role-without-scope"),
            "/functions/entries/renew/callers/page/roles/0",
        );
    }

    #[test]
    fn function_rules_are_refused_with_their_codes() {
        let callers =
            "      callers:\n        page:\n          roles: []\n          signIns: [citizen]\n";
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
                     page:\n          roles: []\n          signIns: [citizen]\npages:\n",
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
             page:\n          roles: []\n          signIns: [citizen]\npages:\n",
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

    fn development_preview(text: &str) -> String {
        text.replace("bind: 10.0.0.5:8120", "bind: 127.0.0.1:8120")
            .replace("checkListener: 10.0.0.5:8121", "checkListener: 127.0.0.1:8121")
            .replace("operator-controlled-upstream", "development-loopback")
            .replace(
                "publicOrigin: https://app.example",
                "publicOrigin: http://127.0.0.1:8120\ncookieNamespace: \"00000000000040008000000000000123\"",
            )
            .replace("https://id.example", "http://127.0.0.1:9000")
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
    fn a_preview_run_may_reserve_a_numeric_loopback_function_door() {
        let loopback = GATEWAY_FUNCTIONS.replace(DOOR, "    functions: 127.0.0.1:8130\n");
        let preview = development_preview(&loopback);
        let findings = graded(&preview);
        assert!(
            !findings.iter().any(|(code, pointer, _)| {
                code.ends_with("internal-door-loopback")
                    && pointer == "/gateway/internalDoors/functions"
            }),
            "{findings:?}"
        );

        let without_namespace = preview.replace(
            "cookieNamespace: \"00000000000040008000000000000123\"\n",
            "",
        );
        let findings = graded(&without_namespace);
        assert!(
            findings.iter().any(|(code, pointer, _)| {
                code.ends_with("internal-door-loopback")
                    && pointer == "/gateway/internalDoors/functions"
            }),
            "{findings:?}"
        );

        let (_directory, path) = crate::config::tests::written(&preview);
        assert!(
            crate::config::RuntimeConfig::load(&path, crate::config::tests::TEST_PRODUCTION)
                .is_err()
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

    #[test]
    fn the_function_host_cannot_reach_a_session_listener() {
        let machine = include_str!("../../tests/gateway/runtime-machine.yaml");
        let review = include_str!("../../tests/gateway/runtime-review.yaml");
        for (runtime, address) in [
            (machine, "10.0.0.5:8120"),
            (machine, "10.0.0.5:8121"),
            (machine, "127.0.0.1:8123"),
            (machine, "127.0.0.1:8124"),
            (review, "127.0.0.1:8125"),
            (machine, "[::ffff:10.0.0.5]:8121"),
        ] {
            refused(
                &runtime.replace(
                    "unix:/run/registry/functions/host.sock",
                    &format!("\"{address}\""),
                ),
                &code("function-host-session-listener"),
                "/gateway/functionHost/address",
            );
        }
    }

    #[test]
    fn the_gateway_pass_port_matches_its_listener() {
        refused(
            &GATEWAY_FUNCTIONS.replace("passCheckPort: 8124", "passCheckPort: 8125"),
            &code("gateway-pass-check-port-mismatch"),
            "/gateway/service/passCheckPort",
        );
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
            "    renew:\n      prefix: /api/functions/renew\n      callers:\n        page:\n          roles: []\n          signIns: [citizen]\npages:\n",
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

    fn with_verifier_module(base: &str, module_id: &str, sign_ins: &str, upstream: bool) -> String {
        let extra = if upstream {
            "    upstream:\n      cluster: verifier\n      prefixRewrite: /\n"
        } else {
            ""
        };
        base.replace(
            "functions:\n",
            &format!(
                "  - id: {module_id}\n    product: evidence-oid4vp\n    prefix: /api/verifier/\n    audience: urn:example:verifier\n    signIns: {sign_ins}\n{extra}functions:\n"
            ),
        )
    }

    fn assert_single_not_callable(text: &str, expected_path: &str) {
        let (_dir, path) = super::super::tests::written(text);
        let report =
            super::super::check_runtime(&path, true, super::super::tests::TEST_DEVELOPMENT);
        let [diagnostic] = report.diagnostics.as_slice() else {
            panic!(
                "expected single refusal at {expected_path}, got {:?}",
                report.diagnostics
            );
        };
        assert_eq!(diagnostic.code, code("function-product-not-callable"));
        assert_eq!(diagnostic.path, expected_path);
        assert!(
            diagnostic.message.contains("evidence-oid4vp"),
            "{}",
            diagnostic.message
        );
        assert!(!diagnostic.suggested_action.is_empty());
        assert!(load(text).is_err());
    }

    #[test]
    fn session_refuses_function_reaching_evidence_oid4vp_module() {
        // A page-only evidence-oid4vp module on a dedicated audience still loads.
        let page_only = with_verifier_module(&with_function(), "wallet-check", "[citizen]", false);
        assert_eq!(findings_of(&page_only), Vec::<(String, String)>::new());
        assert!(load(&page_only).is_ok());

        let base_caller =
            "[{product: permits, module: breg}, {product: documents, module: documents}]";
        let cases = [
            // Direct module id under non-public asCaller.
            (
                with_verifier_module(&with_function(), "verifier", "[citizen]", false).replace(
                    base_caller,
                    "[{product: permits, module: breg}, {product: documents, module: documents}, {product: verifier, module: verifier}]",
                ),
                "/functions/entries/renew/asCaller/2/module",
            ),
            // Module alias under non-public asCaller.
            (
                page_only.replace(
                    base_caller,
                    "[{product: permits, module: breg}, {product: wallet, module: wallet-check}]",
                ),
                "/functions/entries/renew/asCaller/1/module",
            ),
            // Unadmitted page kind reports non-callable alone (no misleading admission error).
            (
                page_only
                    .replace(base_caller, "[{product: wallet, module: wallet-check}]")
                    .replace("signIns: [citizen]\npages:", "signIns: [staff]\npages:"),
                "/functions/entries/renew/asCaller/0/module",
            ),
            // Module alias under non-public asService.products.
            (
                with_verifier_module(
                    &with_service_scope_map("{permits: [records:lookup], wallet: [oid4vp:session]}"),
                    "wallet-check",
                    "[citizen]",
                    false,
                )
                .replace(
                    "products: [{product: permits, module: breg}]",
                    "products: [{product: permits, module: breg}, {product: wallet, module: wallet-check}]",
                ),
                "/functions/entries/renew/asService/products/1/module",
            ),
            // Machine-caller non-public function targeting an evidence-oid4vp alias under asService.
            (
                with_verifier_module(
                    include_str!("../../tests/gateway/runtime-machine.yaml"),
                    "wallet-check",
                    "[citizen]",
                    true,
                )
                .replace(
                    "  entries:\n",
                    "  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n  entries:\n",
                )
                .replace(
                    "    preview:\n      prefix: /api/functions/preview\n      callers:\n",
                    "    preview:\n      prefix: /api/functions/preview\n      asService:\n        role: lookup\n        products: [{product: wallet, module: wallet-check}]\n      callers:\n",
                ),
                "/functions/entries/preview/asService/products/0/module",
            ),
        ];
        for (text, expected_path) in cases {
            assert_single_not_callable(&text, expected_path);
        }

        // Public asService.products keeps its specialized function-public-product refusal alone.
        let public_service =
            with_verifier_module(&with_public_function(), "wallet-check", "[]", false)
                .replace("{permits: [records:lookup]}", "{wallet: [oid4vp:session]}")
                .replace(
                    "[{product: permits, module: breg}]",
                    "[{product: wallet, module: wallet-check}]",
                );
        assert_eq!(
            findings_of(&public_service),
            [(
                code("function-public-product"),
                "/functions/entries/renew/asService/products/0".to_owned(),
            )]
        );

        // Public asCaller keeps its specialized function-public-caller refusal (not non-callable).
        let public_caller =
            with_verifier_module(&with_public_function(), "wallet-check", "[citizen]", false)
                .replace(
                    "      callers:",
                    "      asCaller: [{product: wallet, module: wallet-check}]\n      callers:",
                );
        let public_caller_findings = findings_of(&public_caller);
        assert!(
            public_caller_findings.contains(&(
                code("function-public-caller"),
                "/functions/entries/renew/asCaller".to_owned(),
            )),
            "{public_caller_findings:?}"
        );
        assert!(
            !public_caller_findings
                .iter()
                .any(|(found_code, _)| found_code == &code("function-product-not-callable")),
            "{public_caller_findings:?}"
        );
    }

    #[test]
    fn service_compiler_and_session_agree_on_callable_products() {
        use std::collections::BTreeSet;
        use std::fs;

        use registry_platform_config::service_compiler::{plan, Options};

        use crate::config::ModuleProduct;

        // Compact case list: (product kind, project dir, manifest file, function reference).
        const CALLABLE: [(&str, &str, &str, &str); 9] = [
            ("adapter", "adapter", "project.yaml", "adapter"),
            ("breg", "registry", "registry.yaml", "permits"),
            ("casework", "casework", "casework.yaml", "casework"),
            ("documents", "documents", "documents.yaml", "documents"),
            ("evidence", "evidence", "evidence.yaml", "evidence"),
            (
                "notifications",
                "notifications",
                "notifications.yaml",
                "notifications",
            ),
            (
                "document-generation",
                "document-generation",
                "document-generation.yaml",
                "document-generation",
            ),
            ("booking", "booking", "booking.yaml", "booking"),
            ("flow", "flow", "flow.yaml", "flow"),
        ];

        // 1. Real service compiler validator accepts all callable products under
        //    asService.products and those that take a person's token under
        //    asCaller, and refuses evidence-oid4vp.
        let directory = tempfile::tempdir().expect("tempdir");
        let root = directory.path().canonicalize().expect("canonicalize");
        for (_, dir, manifest, _) in CALLABLE {
            fs::create_dir_all(root.join(dir)).expect("mkdir");
            fs::write(root.join(dir).join(manifest), "").expect("write");
        }
        for (dir, file) in [
            ("verifier", "runtime.yaml"),
            ("functions/call-all", "index.ts"),
            (".", "manifest.yaml"),
        ] {
            fs::create_dir_all(root.join(dir)).expect("mkdir");
            fs::write(root.join(dir).join(file), "").expect("write");
        }

        let access_profiles: String = CALLABLE
            .iter()
            .map(|(kind, ..)| format!("      {kind}: [caller]\n"))
            .collect();
        let service_base = format!(
            "\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service:
  manifest: manifest.yaml
  publicService: permits
products:
  adapter: {{path: adapter}}
  breg:
    projects:
      permits: {{path: registry}}
  casework: {{path: casework}}
  documents: {{path: documents}}
  evidence:
    projects:
      checks: {{path: evidence}}
  notifications: {{path: notifications}}
  documentGeneration: {{path: document-generation}}
  booking: {{path: booking}}
  flow:
    projects:
      permit-renewal: {{path: flow}}
roles:
  worker:
    actorKind: service
    accessProfiles:
{access_profiles}"
        );
        let refs = |without: &str| {
            CALLABLE
                .iter()
                .map(|(_, _, _, reference)| *reference)
                .filter(|reference| *reference != without)
                .collect::<Vec<_>>()
                .join(", ")
        };
        let all_refs = refs("");
        let caller_refs = refs("flow");
        let service_path = root.join("service.yaml");
        fs::write(
            &service_path,
            format!(
                "{service_base}functions:\n  call-all:\n    asCaller: [{caller_refs}]\n    asService: {{role: worker, products: [{all_refs}]}}\n    callers: {{page: {{}}}}\n"
            ),
        )
        .expect("write service.yaml");

        let compiled = plan(&service_path, Options::default())
            .expect("service compiler must accept all callable products");
        let function = &compiled.compiled_functions[0];
        let compiler_as_caller: BTreeSet<&str> = function
            .as_caller
            .iter()
            .map(|product| product.kind.as_str())
            .collect();
        let compiler_as_service: BTreeSet<&str> = function
            .as_service
            .as_ref()
            .expect("asService compiled")
            .products
            .iter()
            .map(|product| product.kind.as_str())
            .collect();
        assert_eq!(compiler_as_service.len(), CALLABLE.len());
        assert_eq!(
            compiler_as_service
                .difference(&compiler_as_caller)
                .collect::<Vec<_>>(),
            [&"flow"]
        );

        // Compiler refuses evidence-oid4vp both under products: and in function authority lists.
        let with_verifier_product = service_base
            .replace("roles:\n", "  evidence-oid4vp: {path: verifier}\nroles:\n")
            + "functions:\n  call-all:\n    asCaller: [permits]\n";
        fs::write(&service_path, with_verifier_product).expect("write verifier product");
        let product_err = plan(&service_path, Options::default())
            .err()
            .expect("compiler must refuse evidence-oid4vp under products");
        assert!(
            product_err
                .diagnostics()
                .iter()
                .any(|d| d.code == "config.unknown-key" && d.path == "/products/evidence-oid4vp"),
            "{:?}",
            product_err.diagnostics()
        );

        fs::write(
            &service_path,
            format!(
                "{service_base}functions:\n  call-all:\n    asCaller: [evidence-oid4vp]\n    asService: {{role: worker, products: [evidence-oid4vp]}}\n    callers: {{page: {{}}}}\n"
            ),
        )
        .expect("write verifier function");
        let fn_err = plan(&service_path, Options::default())
            .err()
            .expect("compiler must refuse evidence-oid4vp in function lists");
        for path in [
            "/functions/call-all/asCaller/0",
            "/functions/call-all/asService/products/0",
        ] {
            assert!(
                fn_err
                    .diagnostics()
                    .iter()
                    .any(|d| d.code == "rstack.service.function-unknown-product" && d.path == path),
                "missing refusal at {path}: {:?}",
                fn_err.diagnostics()
            );
        }

        // 2. Real Session validator agrees on all callable products and refuses evidence-oid4vp
        //    across both asCaller and asService.products, consistent with callable_product_kind().
        let mut session_as_caller = BTreeSet::new();
        let mut session_as_service = BTreeSet::new();
        let base_caller =
            "[{product: permits, module: breg}, {product: documents, module: documents}]";
        for name in CALLABLE
            .iter()
            .map(|(kind, ..)| *kind)
            .chain(["evidence-oid4vp"])
        {
            let module_id = format!("mod-{name}");
            let alias = format!("prod-{name}");
            let audience = match name {
                "breg" | "documents" => "person".to_owned(),
                _ => format!("urn:example:{name}"),
            };
            let module_yaml = |sign_ins: &str| {
                format!("  - id: {module_id}\n    product: {name}\n    prefix: /api/test-{name}/\n    audience: {audience}\n    signIns: [{sign_ins}]\n")
            };
            // Flow admits no person, so only a function's service role reaches it.
            let for_service = module_yaml(if name == "flow" { "" } else { "citizen" });
            let module_yaml = module_yaml("citizen");
            let caller_doc = with_function()
                .replace("functions:\n", &format!("{module_yaml}functions:\n"))
                .replace(
                    base_caller,
                    &format!("[{{product: {alias}, module: {module_id}}}]"),
                );
            let service_doc = with_service_scope_map(&format!("{{{alias}: [scope:read]}}"))
                .replace("functions:\n", &format!("{for_service}functions:\n"))
                .replace(
                    "products: [{product: permits, module: breg}]",
                    &format!("products: [{{product: {alias}, module: {module_id}}}]"),
                );

            if compiler_as_service.contains(name) {
                if compiler_as_caller.contains(name) {
                    assert_eq!(findings_of(&caller_doc), Vec::<(String, String)>::new());
                    assert!(load(&caller_doc).is_ok());
                    session_as_caller.insert(name);
                } else {
                    found(
                        &caller_doc,
                        &code("function-as-caller-product"),
                        "/functions/entries/renew/asCaller/0/module",
                    );
                }

                assert_eq!(findings_of(&service_doc), Vec::<(String, String)>::new());
                let loaded_service = load(&service_doc).expect("callable asService loads");
                let product = loaded_service
                    .modules
                    .iter()
                    .find(|module| module.id.as_str() == module_id)
                    .and_then(|module| module.product)
                    .expect("declared product");
                assert_eq!(
                    product.callable_product_kind().map(|kind| kind.as_str()),
                    Some(name)
                );
                session_as_service.insert(name);
            } else {
                assert_eq!(ModuleProduct::EvidenceOid4vp.callable_product_kind(), None);
                assert_single_not_callable(
                    &caller_doc,
                    "/functions/entries/renew/asCaller/0/module",
                );
                assert_single_not_callable(
                    &service_doc,
                    "/functions/entries/renew/asService/products/0/module",
                );
            }
        }

        assert_eq!(session_as_caller, compiler_as_caller);
        assert_eq!(session_as_service, compiler_as_service);
    }

    fn with_call_context_key(text: &str) -> String {
        format!("{text}{}", crate::config::tests::CALL_CONTEXT_BLOCK)
    }

    /// One function with only a standard-webhooks caller, and one with a
    /// page and a path-token caller.
    pub(crate) const WEBHOOK_ENTRIES: &str = "    receive:\n      prefix: /api/functions/receive\n      callers:\n        webhook: {scheme: standard-webhooks, secretRef: secret:file/webhook-payments, delivery: inline}\n      timeoutSeconds: 120\n    notify:\n      prefix: /api/functions/notify\n      callers:\n        page: {roles: [], signIns: [citizen]}\n        webhook: {scheme: path-token, secretRef: secret:file/webhook-notify, delivery: inline}\n";

    /// The machine fixture with the webhook functions and their check
    /// listener.
    pub(crate) fn with_webhooks() -> String {
        let machine = include_str!("../../tests/gateway/runtime-machine.yaml");
        let text = machine
            .replace(
                "machineCheckListener: 127.0.0.1:8123\n",
                "machineCheckListener: 127.0.0.1:8123\nwebhookCheckListener: 127.0.0.1:8126\n",
            )
            .replace(
                "    machineCheckPort: 8123\n",
                "    machineCheckPort: 8123\n    webhookCheckPort: 8126\n",
            )
            .replace("pages:\n", &format!("{WEBHOOK_ENTRIES}pages:\n"));
        assert!(
            text.contains("webhookCheckListener") && text.contains("webhookCheckPort"),
            "the webhook edits apply"
        );
        text
    }

    /// Webhook callers only: no machine door.
    fn with_webhook_only() -> String {
        with_machine_door_entries(WEBHOOK_ENTRIES)
            .replace(
                "machineCheckListener: 127.0.0.1:8123\n",
                "webhookCheckListener: 127.0.0.1:8126\n",
            )
            .replace(
                "    machineCheckPort: 8123\n",
                "    webhookCheckPort: 8126\n",
            )
            .replace(
                "  machineAudience: urn:registry:service:permits:functions\n",
                "",
            )
    }

    #[test]
    fn webhook_callers_load_with_their_own_check_listener() {
        for text in [with_webhooks(), with_webhook_only()] {
            assert_eq!(findings_of(&text), Vec::<(String, String)>::new());
            let config = load(&text).expect("webhook runtime loads");
            assert!(config.has_webhook_door());
        }
    }

    #[test]
    fn a_preview_root_page_leaves_the_webhook_routes_to_session() {
        let root = with_webhook_only().replace("prefix: /apply/", "prefix: /");
        let preview = development_preview(&root);
        let config = load(&preview).expect("a preview can serve both the root page and webhooks");
        assert!(matches!(
            config.route("/"),
            Some(crate::config::Route::Page(_))
        ));
        for path in ["/api/webhooks/functions", "/api/webhooks/functions/receive"] {
            assert!(config.route(path).is_none(), "{path}");
        }

        let overlap = code("webhook-function-prefix-overlap");
        found(&root, &overlap, "/pages/0/prefix");
        found(
            &preview.replace("prefix: /\n", "prefix: /api/webhooks/\n"),
            &overlap,
            "/pages/0/prefix",
        );
    }

    #[test]
    fn the_webhook_check_listener_and_port_go_with_webhook_callers() {
        let valid = with_webhooks();
        let listener = "webhookCheckListener: 127.0.0.1:8126\n";
        let port = "    webhookCheckPort: 8126\n";
        found(
            &valid.replace(listener, ""),
            &code("webhook-check-listener-required"),
            "/webhookCheckListener",
        );
        found(
            &valid.replace(port, ""),
            &code("webhook-check-port"),
            "/gateway/service/webhookCheckPort",
        );
        found(
            &valid.replace(port, "    webhookCheckPort: 8127\n"),
            &code("webhook-check-port"),
            "/gateway/service/webhookCheckPort",
        );
        for shared in [
            "webhookCheckListener: 127.0.0.1:8123\n",
            "webhookCheckListener: 127.0.0.1:8124\n",
            "webhookCheckListener: 10.0.0.5:8126\n",
        ] {
            found(
                &valid.replace(listener, shared),
                &code("webhook-check-listener-private"),
                "/webhookCheckListener",
            );
        }
        let without_webhooks = include_str!("../../tests/gateway/runtime-machine.yaml").replace(
            "machineCheckListener: 127.0.0.1:8123\n",
            &format!("machineCheckListener: 127.0.0.1:8123\n{listener}"),
        );
        found(
            &without_webhooks,
            &code("webhook-check-listener-required"),
            "/webhookCheckListener",
        );
    }

    #[test]
    fn a_webhook_function_keeps_the_caller_rules() {
        let valid = with_webhooks();
        let webhook_only = "      callers:\n        webhook: {scheme: standard-webhooks";
        for id in ["receive", "notify"] {
            let entry = format!("    {id}:\n");
            let streaming = format!("{entry}      stream: {{maximumSeconds: 120}}\n");
            refused(
                &valid.replace(&entry, &streaming),
                &code("function-stream-caller"),
                &format!("/functions/entries/{id}/stream"),
            );
        }
        // A webhook delivery has no person whose authority a product could
        // be reached with.
        refused(
            &valid.replace(
                webhook_only,
                &format!(
                    "      asCaller: [{{product: permits, module: registry}}]\n{webhook_only}"
                ),
            ),
            &code("function-without-caller"),
            "/functions/entries/receive/callers",
        );
        found(
            &valid.replace(
                webhook_only,
                "      callers:\n        public: {}\n        webhook: {scheme: standard-webhooks",
            ),
            &code("function-public-caller"),
            "/functions/entries/receive/callers/public",
        );
        // A page caller keeps the page cap; a webhook-only function the 900 s one.
        refused(
            &valid.replace(
                "        webhook: {scheme: path-token, secretRef: secret:file/webhook-notify, delivery: inline}\n",
                "        webhook: {scheme: path-token, secretRef: secret:file/webhook-notify, delivery: inline}\n      timeoutSeconds: 61\n",
            ),
            "config.out-of-range",
            "/functions/entries/notify/timeoutSeconds",
        );
        found(
            &valid.replace(
                "  - id: data\n    prefix: /api/data/\n",
                "  - id: data\n    prefix: /api/webhooks/\n",
            ),
            &code("webhook-function-prefix-overlap"),
            "/modules/5/prefix",
        );
    }

    fn with_machine_door_entries(entries_yaml: &str) -> String {
        let machine = include_str!("../../tests/gateway/runtime-machine.yaml");
        let entries_start = machine.find("  entries:\n").expect("entries");
        let pages_start = machine.find("pages:\n").expect("pages");
        format!(
            "{}  entries:\n{entries_yaml}{}",
            &machine[..entries_start],
            &machine[pages_start..]
        )
    }

    #[test]
    fn signing_key_required_when_a_function_admits_a_non_public_caller() {
        use crate::config::tests::{
            assert_production_accepted, assert_production_refused, without_call_context,
        };

        let public_only = with_public_function();
        assert_production_accepted("public-only", &public_only);
        assert_production_accepted(
            "public-only with callContext",
            &with_call_context_key(&public_only),
        );

        let page_only = without_call_context(&with_function());
        let machine_only = without_call_context(&with_machine_door_entries(
            "    preview:\n      prefix: /api/functions/preview\n      callers:\n        machine:\n          - {clientId: permits-functions-caller}\n",
        ));
        let mixed_public_and_page = public_only.replace(
            "pages:\n",
            "    signed:\n      prefix: /api/functions/signed\n      callers: {page: {roles: [], signIns: [citizen]}}\npages:\n",
        );
        let mixed_public_and_machine = without_call_context(
            &with_machine_door_entries(
                "    browse:\n      prefix: /api/functions/browse\n      asService:\n        role: lookup\n        products: [{product: permits, module: registry}]\n      callers: {public: {}}\n    preview:\n      prefix: /api/functions/preview\n      callers:\n        machine:\n          - {clientId: permits-functions-caller}\n",
            )
            .replace(
                "  entries:\n",
                "  serviceIdentities:\n    - role: lookup\n      clientId: permits-functions-lookup\n      signingKeyRef: secret:file/lookup-key\n  entries:\n",
            ),
        );
        let mixed_service_callers =
            without_call_context(include_str!("../../tests/gateway/runtime-machine.yaml"));
        let webhook_only = without_call_context(&with_webhook_only());

        let expected = code("call-context-key-missing");
        for (label, text) in [
            ("page", page_only.as_str()),
            ("machine", machine_only.as_str()),
            ("webhook", webhook_only.as_str()),
            ("mixed-public-and-page", mixed_public_and_page.as_str()),
            (
                "mixed-public-and-machine",
                mixed_public_and_machine.as_str(),
            ),
            ("mixed-service-callers", mixed_service_callers.as_str()),
        ] {
            assert_production_refused(label, text, &expected, "/callContext/signingKeyRef");
            assert_production_accepted(label, &with_call_context_key(text));
        }
    }

    #[test]
    fn service_id_required_with_a_functions_block() {
        use crate::config::{
            tests::{
                assert_production_accepted, assert_production_refused, offline_findings_of,
                written, TEST_PRODUCTION,
            },
            RuntimeConfig,
        };

        let public_with_id = with_public_function();
        assert_production_accepted("public with serviceId", &public_with_id);

        let expected = code("function-service-id-missing");

        // Removing serviceId from a public-only functions block must report function-service-id-missing.
        let public_without_id = public_with_id.replace("  serviceId: permits\n", "");
        assert_ne!(public_without_id, public_with_id);
        found(&public_without_id, &expected, "/functions/serviceId");
        assert!(
            offline_findings_of(&public_without_id)
                .contains(&(expected.clone(), "/functions/serviceId".to_owned())),
            "offline check must report function-service-id-missing for a public functions block"
        );
        let (_dir, public_missing_path) = written(&public_without_id);
        assert!(RuntimeConfig::load(&public_missing_path, TEST_PRODUCTION).is_err());

        // With callContext.signingKeyRef configured and no serviceIdentities, omitting
        // functions.serviceId isolates function-service-id-missing as the sole finding.
        let page_with_id = with_function();
        let page_without_id = page_with_id.replace("  serviceId: permits\n", "");
        assert_ne!(page_without_id, page_with_id);
        assert_production_refused(
            "page without serviceId",
            &page_without_id,
            &expected,
            "/functions/serviceId",
        );

        assert_production_accepted("page with serviceId", &page_with_id);

        // A deferred serviceId expression stays accepted offline and fails closed when loaded.
        for (label, text) in [
            (
                "deferred public serviceId",
                public_with_id.replace(
                    "  serviceId: permits\n",
                    "  serviceId: ${SESSION_TEST_UNSET_SERVICE_ID}\n",
                ),
            ),
            (
                "deferred page serviceId",
                page_with_id.replace(
                    "  serviceId: permits\n",
                    "  serviceId: ${SESSION_TEST_UNSET_SERVICE_ID}\n",
                ),
            ),
            (
                "deferred machine serviceId",
                include_str!("../../tests/gateway/runtime-machine.yaml").replace(
                    "  serviceId: permits\n",
                    "  serviceId: ${SESSION_TEST_UNSET_SERVICE_ID}\n",
                ),
            ),
        ] {
            assert_eq!(
                offline_findings_of(&text),
                Vec::<(String, String)>::new(),
                "{label}: offline findings"
            );
            let (_dir, path) = written(&text);
            assert!(
                RuntimeConfig::load_without_substitution(&path, TEST_PRODUCTION).is_ok(),
                "{label}: load without substitution"
            );
            assert!(
                RuntimeConfig::load(&path, TEST_PRODUCTION).is_err(),
                "{label}: startup load refuses unresolved env var"
            );
        }
    }
}
