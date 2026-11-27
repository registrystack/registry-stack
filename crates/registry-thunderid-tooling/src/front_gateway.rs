//! Static Envoy configuration for the identity provider's front gateway.
//!
//! Place the front gateway in front of the identity provider. Route nothing
//! to the provider directly.
//!
//! The gateway refuses requests that carry a method-override header. It
//! forwards requests on its allow-list and answers `404` for unmatched requests.

/// The generated file, relative to the output directory.
pub const FILE: &str = "front-gateway/envoy.yaml";
/// The port the gateway listens on, on every interface.
pub const LISTEN_PORT: u16 = 8080;
/// The provider's name on the private network the gateway shares with it.
pub const PROVIDER_HOST: &str = "thunderid";
/// The provider's plain HTTP port on that network (`http_only: true`).
pub const PROVIDER_PORT: u16 = 8090;
const PROVIDER_CLUSTER: &str = "thunderid";

/// The prefix of every problem `type` URI the gateway answers with.
const PROBLEM_TYPE_PREFIX: &str =
    "https://id.registrystack.org/problems/registry-platform/identity/";

/// The request headers the gateway refuses for method overrides.
const OVERRIDE_HEADERS: [&str; 3] = [
    "x-http-method-override",
    "x-method-override",
    "x-http-method",
];

/// Every problem the gateway answers with.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ProblemKind {
    MethodOverrideRefused,
}

impl ProblemKind {
    /// Every kind, for the identifier catalog and for tests.
    pub const ALL: [Self; 1] = [Self::MethodOverrideRefused];

    /// The suffix of the code and of the `type` URI.
    #[must_use]
    pub const fn suffix(self) -> &'static str {
        match self {
            Self::MethodOverrideRefused => "method-override-refused",
        }
    }

    /// The problem's `code` member.
    #[must_use]
    pub fn code(self) -> String {
        format!("identity.{}", self.suffix())
    }

    /// The problem's `type` URI.
    #[must_use]
    pub fn type_uri(self) -> String {
        format!("{PROBLEM_TYPE_PREFIX}{}", self.suffix())
    }

    /// The problem's `title` member.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::MethodOverrideRefused => "Method override not accepted",
        }
    }

    /// Value-free documentation of the refusal, for the identifier catalog.
    #[must_use]
    pub const fn description(self) -> &'static str {
        match self {
            Self::MethodOverrideRefused => "The identity provider's front gateway does not accept a request that carries a header asking to replace its HTTP method.",
        }
    }

    /// The HTTP status of the answer.
    #[must_use]
    pub const fn http_status(self) -> u16 {
        match self {
            Self::MethodOverrideRefused => 403,
        }
    }

    /// The fixed answer body. Nothing from the request is echoed.
    fn body(self) -> String {
        format!(
            r#"{{"type":"{}","title":"{}","status":{},"code":"{}"}}"#,
            self.type_uri(),
            self.title(),
            self.http_status(),
            self.code()
        )
    }
}

/// How a route matches the path.
enum PathMatch {
    Exact(&'static str),
    Prefix(&'static str),
    Regex(&'static str),
}

/// What a route does with a matching request.
enum Action {
    Refuse(ProblemKind),
    NotRouted,
    Forward,
}

struct Route {
    name: String,
    path: PathMatch,
    method: Option<&'static str>,
    header_present: Option<&'static str>,
    action: Action,
}

impl Route {
    fn forward(name: &str, path: PathMatch, method: Option<&'static str>) -> Self {
        Self {
            name: name.to_owned(),
            path,
            method,
            header_present: None,
            action: Action::Forward,
        }
    }
}

/// The routes, in the order the gateway tries them: the refusals first, then
/// the paths that are not routed under a forwarded prefix, then the paths
/// that pass. A request no route matches answers `404`.
fn routes() -> Vec<Route> {
    let mut routes = Vec::new();
    for header in OVERRIDE_HEADERS {
        routes.push(Route {
            name: format!("refuse-{header}"),
            path: PathMatch::Prefix("/"),
            method: None,
            header_present: Some(header),
            action: Action::Refuse(ProblemKind::MethodOverrideRefused),
        });
    }
    // Exclude dynamic client registration from the forwarded OAuth 2.0 prefix.
    routes.push(Route {
        name: "not-routed-client-registration".to_owned(),
        path: PathMatch::Prefix("/oauth2/dcr"),
        method: None,
        header_present: None,
        action: Action::NotRouted,
    });
    routes.push(Route::forward(
        "oauth2",
        PathMatch::Prefix("/oauth2/"),
        None,
    ));
    routes.push(Route::forward(
        "well-known",
        PathMatch::Prefix("/.well-known/"),
        None,
    ));
    routes.push(Route::forward("flow", PathMatch::Prefix("/flow/"), None));
    routes.push(Route::forward(
        "sign-in-page",
        PathMatch::Prefix("/gate/"),
        None,
    ));
    routes.push(Route::forward(
        "sign-in-design",
        PathMatch::Exact("/design/resolve"),
        None,
    ));
    routes.push(Route::forward(
        "sign-in-text",
        PathMatch::Regex("^/i18n/languages(/[^/]+/translations(/ns/[^/]+/keys/[^/]+)?/resolve)?$"),
        None,
    ));
    for (name, path, methods) in [
        ("self-service-record", "/users/me", ["GET", "OPTIONS"]),
        ("self-service-meta", "/users/me/meta", ["GET", "OPTIONS"]),
        (
            "self-service-password",
            "/users/me/update-credentials",
            ["POST", "OPTIONS"],
        ),
    ] {
        for method in methods {
            routes.push(Route::forward(
                &format!("{name}-{}", method.to_ascii_lowercase()),
                PathMatch::Exact(path),
                Some(method),
            ));
        }
    }
    routes
}

/// YAML for one route, as a sequence entry at the left margin; the caller
/// indents it under `routes:`.
fn route_yaml(route: &Route) -> String {
    let mut lines = vec![format!("- name: {}", route.name), "  match:".to_owned()];
    match route.path {
        PathMatch::Exact(path) => lines.push(format!("    path: \"{path}\"")),
        PathMatch::Prefix(prefix) => lines.push(format!("    prefix: \"{prefix}\"")),
        PathMatch::Regex(regex) => {
            lines.push("    safe_regex:".to_owned());
            lines.push(format!("      regex: '{regex}'"));
        }
    }
    if let Some(method) = route.method {
        lines.push("    headers:".to_owned());
        lines.push("    - name: \":method\"".to_owned());
        lines.push("      string_match:".to_owned());
        lines.push(format!("        exact: {method}"));
    }
    if let Some(header) = route.header_present {
        lines.push("    headers:".to_owned());
        lines.push(format!("    - name: {header}"));
        lines.push("      present_match: true".to_owned());
    }
    match route.action {
        Action::Forward => {
            lines.push("  route:".to_owned());
            lines.push(format!("    cluster: {PROVIDER_CLUSTER}"));
        }
        Action::NotRouted => {
            lines.push("  direct_response:".to_owned());
            lines.push("    status: 404".to_owned());
        }
        Action::Refuse(kind) => {
            lines.push("  direct_response:".to_owned());
            lines.push(format!("    status: {}", kind.http_status()));
            lines.push("    body:".to_owned());
            lines.push(format!("      inline_string: '{}'", kind.body()));
            lines.push("  response_headers_to_add:".to_owned());
            for (key, value) in [
                ("content-type", "application/problem+json"),
                ("cache-control", "no-store"),
            ] {
                lines.push("  - header:".to_owned());
                lines.push(format!("      key: {key}"));
                lines.push(format!("      value: {value}"));
                lines.push("    append_action: OVERWRITE_IF_EXISTS_OR_ADD".to_owned());
            }
        }
    }
    lines
        .into_iter()
        .map(|line| format!("{ROUTE_INDENT}{line}\n"))
        .collect()
}

/// The indentation of a route entry under `routes:`.
const ROUTE_INDENT: &str = "              ";

/// The front gateway file for the pinned release `version`.
#[must_use]
pub fn render(version: &str) -> String {
    let routes: String = routes().iter().map(route_yaml).collect();
    format!(
        "# Generated for ThunderID {version} by the Registry Stack identity generator.\n\
         #\n\
         # Place the front gateway in front of the identity provider. Route nothing\n\
         # to the provider directly. The provider must publish no host port.\n\
         # The gateway listens on port {LISTEN_PORT} and forwards to the provider at\n\
         # {PROVIDER_HOST}:{PROVIDER_PORT} on their private network.\n\
         #\n\
         # The gateway refuses method-override headers and forwards requests on\n\
         # its allow-list. Unmatched requests receive 404.\n\
         static_resources:\n\
         \x20 listeners:\n\
         \x20 - name: thunderid_front\n\
         \x20   address:\n\
         \x20     socket_address:\n\
         \x20       address: 0.0.0.0\n\
         \x20       port_value: {LISTEN_PORT}\n\
         \x20   filter_chains:\n\
         \x20   - filters:\n\
         \x20     - name: envoy.filters.network.http_connection_manager\n\
         \x20       typed_config:\n\
         \x20         \"@type\": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager\n\
         \x20         stat_prefix: thunderid_front\n\
         \x20         normalize_path: true\n\
         \x20         merge_slashes: true\n\
         \x20         path_with_escaped_slashes_action: REJECT_REQUEST\n\
         \x20         route_config:\n\
         \x20           name: thunderid_front\n\
         \x20           virtual_hosts:\n\
         \x20           - name: thunderid\n\
         \x20             domains: [\"*\"]\n\
         \x20             routes:\n\
         {routes}\
         \x20         http_filters:\n\
         \x20         - name: envoy.filters.http.router\n\
         \x20           typed_config:\n\
         \x20             \"@type\": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router\n\
         \x20 clusters:\n\
         \x20 - name: {PROVIDER_CLUSTER}\n\
         \x20   type: STRICT_DNS\n\
         \x20   connect_timeout: 5s\n\
         \x20   load_assignment:\n\
         \x20     cluster_name: {PROVIDER_CLUSTER}\n\
         \x20     endpoints:\n\
         \x20     - lb_endpoints:\n\
         \x20       - endpoint:\n\
         \x20           address:\n\
         \x20             socket_address:\n\
         \x20               address: {PROVIDER_HOST}\n\
         \x20               port_value: {PROVIDER_PORT}\n"
    )
}

#[cfg(test)]
mod tests {
    include!("front_gateway_tests.rs");
}
