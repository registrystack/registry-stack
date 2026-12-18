//! The validated internal description an owning CLI supplies.
//!
//! This is an internal Rust input type, not a provisioning DSL: the owning
//! CLI keeps every authority decision — which principals, purposes, row
//! constraints, requester tags, and role assignments exist — and hands this
//! crate the closed set of upstream resources that implements them. Nothing
//! here may name a product entity, an institution, a person, or a business
//! purpose; the neutral vocabulary below is the whole of what this crate
//! understands, and review must keep it that way.

use std::collections::{BTreeMap, BTreeSet};

pub(crate) const MAXIMUM_RESOURCE_SERVERS: usize = 8;
use std::path::PathBuf;

pub use crate::validate::ASSERTION_ISSUER_CLAIM;

use crate::ToolingError;

/// The pinned default agent schema's type name. Upstream v1.0.1 admits only
/// this agent type, so this crate neither invents others nor reaches for an
/// undocumented category workaround.
pub const DEFAULT_AGENT_TYPE: &str = "default";

/// Upstream's default organization unit, created by the bootstrap bundle. A
/// description may use it or state its own; it may not invent a third
/// spelling of either.
pub const DEFAULT_OU_HANDLE: &str = "default";

/// The bootstrap bundle's default organization unit id. A description using
/// this id and handle builds on the unit setup already created.
pub const DEFAULT_OU_ID: &str = "01900000-0000-7000-8000-000000000001";

/// The claim a token carries for the organization unit its principal is
/// placed in. The issuer computes it from the unit's handle, so a principal's
/// own attributes never state it.
pub const UNIT_CLAIM: &str = "ouHandle";

/// The most child organization units one description states.
pub const MAXIMUM_UNITS: usize = 256;

/// The whole closed description of one issuer deployment.
#[derive(Debug, Clone)]
pub struct IssuerDescription {
    /// Ownership identity for this development session. The label names the
    /// container and volume; the id is a random value fixed at creation so a
    /// stale label on an unrelated resource can never be mistaken for
    /// ownership.
    pub session: SessionIdentity,
    /// The numeric loopback port the issuer's single listener is published on.
    /// The issuer URL is always `http://127.0.0.1:<port>`, and it never
    /// switches between host spellings across restarts.
    pub port: u16,
    /// The private, caller-owned directory this session's retained state
    /// lives in. This crate creates owner-only subdirectories inside it and
    /// writes private files with owner-only modes; it never removes the root.
    pub state_root: PathBuf,
    pub organization_unit: OrganizationUnit,
    /// Child organization units of `organization_unit`. A principal placed in
    /// one carries its handle as the unit claim.
    pub units: Vec<ChildUnit>,
    pub resource_servers: Vec<ResourceServer>,
    pub roles: Vec<Role>,
    pub machine_clients: Vec<MachineClient>,
    pub compatibility_clients: Vec<CompatibilityClient>,
    /// Explicit synthetic browser sign-in resources for a local session.
    pub interactive_applications: Vec<InteractiveApplication>,
    pub synthetic_users: Vec<SyntheticUser>,
    /// External signed-assertion issuers. Every entry has the same protected issuer mapping.
    pub exchange_issuers: Vec<ExchangeIssuer>,
    /// Optional string attributes appended to the default agent schema so
    /// machine clients can carry static, issuer-governed attribute values.
    /// They are optional in the schema because non-Registry agents may use the
    /// same default schema.
    pub schema_attributes: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SessionIdentity {
    /// A stable, filesystem- and docker-safe label unique to this project
    /// session, e.g. `breg-dev-alpha`.
    pub label: String,
    /// A random value fixed when the session is first created.
    pub id: String,
}

#[derive(Debug, Clone)]
pub struct OrganizationUnit {
    pub id: String,
    pub handle: String,
    pub name: String,
    pub description: String,
}

/// A child of the description's organization unit.
#[derive(Debug, Clone)]
pub struct ChildUnit {
    pub id: String,
    /// Unique across the description: only this handle reaches a token.
    pub handle: String,
    pub name: String,
    pub description: String,
}

/// One resource server: the unit whose `identifier` is the exact access-token
/// audience its clients request with the RFC 8707 `resource` parameter.
#[derive(Debug, Clone)]
pub struct ResourceServer {
    pub id: String,
    pub name: String,
    pub identifier: String,
    pub description: String,
    pub resources: Vec<Resource>,
}

#[derive(Debug, Clone)]
pub struct Resource {
    pub name: String,
    pub handle: String,
    /// Upstream `parent` is a resource handle in this server. It constructs
    /// multi-segment permission names without rewriting the scope string.
    pub parent: Option<String>,
    pub description: String,
    pub actions: Vec<Action>,
}

#[derive(Debug, Clone)]
pub struct Action {
    pub name: String,
    pub handle: String,
    pub description: String,
}

/// One role: named permission strings from one resource server, assigned
/// directly to declared principals. There is deliberately no group or synchronization
/// layer; the owning CLI's authority declarations are the source.
#[derive(Debug, Clone)]
pub struct Role {
    pub id: String,
    pub name: String,
    pub description: String,
    /// (`resource server id`, permission strings) pairs.
    pub permissions: Vec<(String, Vec<String>)>,
    /// Agent ids this role is assigned to directly.
    pub assigned_agents: Vec<String>,
    /// Synthetic user ids this role is assigned to directly.
    pub assigned_users: Vec<String>,
    /// Browser application ids this role is assigned to directly.
    pub assigned_applications: Vec<String>,
}

/// One machine client: a `private_key_jwt` agent whose own registered public
/// JWKS authenticates it. Its private key stays with the workload; this crate
/// only ever sees the public half.
#[derive(Debug, Clone)]
pub struct MachineClient {
    pub agent_id: String,
    pub name: String,
    pub description: String,
    pub client_id: String,
    /// This client's own public JWKS, as JSON text. Never a pooled set.
    pub public_jwks: String,
    /// Static, issuer-governed attribute values emitted into tokens for this
    /// client. Names must appear in `schema_attributes`.
    pub attributes: BTreeMap<String, serde_json::Value>,
    /// Which of those attribute names are embedded in access tokens.
    pub token_attributes: Vec<String>,
    /// The handle of the child unit the client is placed in. A placed client
    /// opts in to the unit claim through `token_attributes` without stating
    /// it in `attributes`.
    pub unit: Option<String>,
    pub access_token_lifetime_seconds: u32,
    /// Enable native token exchange. Institutional mappings require the exact
    /// bootstrap grant; first-party mappings retain the client's authored
    /// permissions and project only their declared signed claims.
    pub token_exchange: Option<TokenExchangeClient>,
    /// A signed client limited to external ID token exchange.
    pub identity_exchange_only: bool,
}

/// The exact permission that bounds an institutional exchange client's
/// bootstrap token. For a first-party client it identifies one of the
/// client's authored permissions without narrowing its ordinary credentials.
#[derive(Debug, Clone)]
pub struct TokenExchangeClient {
    pub assertion_resource_server_id: String,
    pub assertion_scope: String,
    /// Explicit ordinary permissions on other registered resources. Empty
    /// retains institutional bootstrap-only role validation. These permissions
    /// add no signed grant attributes or exchange authority.
    pub ordinary_resource_permissions: Vec<(String, Vec<String>)>,
}

/// One external authority, rendered as a native exchange-only OIDC connection.
#[derive(Debug, Clone)]
pub struct ExchangeIssuer {
    pub id: String,
    pub name: String,
    pub issuer: String,
    pub jwks_endpoint: String,
    /// First-party assertions do not acquire institutional grant provenance.
    pub mapping: ExchangeMapping,
    /// Bootstrap clients that may project this first-party signer's reviewed claims.
    ///
    /// Claim projection only: the rendered issuer carries no per-connection
    /// client restriction, so this list never narrows which connection a
    /// client may exchange through. A resource server's own
    /// `registry_assertion_issuer` rule is what holds that pairing.
    pub clients: Vec<String>,
    /// Exact signed claim names and schema types for this first-party issuer.
    pub token_attributes: BTreeMap<String, ExchangeAttributeKind>,
}

/// The most signed claims one first-party exchange connection may project.
pub use registry_platform_config::identity_facts::MAX_FIRST_PARTY_TOKEN_ATTRIBUTES;

#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ExchangeMapping {
    InstitutionalGrant,
    FirstParty,
    IdentityToken { trusted_audience: String },
}

#[derive(Debug, Clone, Copy, Eq, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum ExchangeAttributeKind {
    String,
    StringArray,
}

pub(crate) use registry_platform_config::identity_facts::{protected_attribute, POSTURE_CLAIM};

/// Closed exchange-token profile. The issuer derives source issuer from verified
/// `iss` and copies the remaining signed values. Consumers bind that issuer and
/// the immutable client, resource, scope and deadline bounds.
pub const GRANT_ATTRIBUTES: &[&str] = &[
    "registry_actor_kind",
    "registry_grant_id",
    "registry_grant_source_issuer",
    "registry_grant_client",
    "registry_grant_resource",
    "registry_purpose",
    "registry_grant_exp",
    "registry_grant_bounds",
    "identity",
    "registry_approver",
];

/// A standard-authorization client that cannot sign: one explicitly
/// registered secret-based method. The secret itself never enters this crate;
/// `secret_file` names a caller-owned private file the renderer reads at
/// render time inside the private state directory.
#[derive(Debug, Clone)]
pub struct CompatibilityClient {
    pub agent_id: String,
    pub name: String,
    pub description: String,
    pub client_id: String,
    pub method: ClientSecretMethod,
    pub secret_file: PathBuf,
}

#[derive(Debug, Clone)]
pub struct InteractiveApplication {
    pub id: String,
    pub client_id: String,
    /// Relative owner-only file inside the issuer state root.
    pub client_secret_file: PathBuf,
    pub origin: String,
    pub redirect_uris: Vec<String>,
    /// The access token's default audience. A session application's is the
    /// first of its [`SessionSignIn::audiences`].
    pub audience: String,
    pub token_attributes: Vec<String>,
    /// Present for a session application: the confidential client a session
    /// service uses for one kind of sign-in. It reaches several audiences,
    /// renews with a refresh token and states its own sign-out return
    /// addresses. Absent for a browser application.
    pub session: Option<SessionSignIn>,
}

#[derive(Debug, Clone)]
pub struct SessionSignIn {
    pub post_logout_redirect_uris: Vec<String>,
    /// The distinct audiences of the products the application reaches, in
    /// the order listed. The first is the access token's default audience.
    pub audiences: Vec<String>,
}

#[derive(Debug, Clone)]
pub struct SyntheticUser {
    pub id: String,
    pub username: String,
    pub email: String,
    /// Relative owner-only file inside the issuer state root.
    pub password_file: PathBuf,
    /// Each a bounded string or a nonempty list of them, the same type for a
    /// name across users, as for machine client attributes.
    pub attributes: BTreeMap<String, serde_json::Value>,
    /// The handle of the child unit the user is placed in. A placed user
    /// states no unit claim among its `attributes`.
    pub unit: Option<String>,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum ClientSecretMethod {
    Basic,
    Post,
}

impl ClientSecretMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Basic => "client_secret_basic",
            Self::Post => "client_secret_post",
        }
    }
}

const MAXIMUM_IDENTIFIER_BYTES: usize = 256;

fn bounded(value: &str, bound: usize) -> bool {
    !value.is_empty() && value.len() <= bound
}

/// A static attribute value: a bounded string or a nonempty bounded list of
/// them.
fn static_attribute(value: &serde_json::Value) -> bool {
    value.as_str().is_some_and(|value| bounded(value, 512))
        || value.as_array().is_some_and(|values| {
            !values.is_empty()
                && values.len() <= 32
                && values
                    .iter()
                    .all(|value| value.as_str().is_some_and(|value| bounded(value, 512)))
        })
}

pub(crate) fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

/// A permission string is the scope a client will request and a resource
/// server will see: RFC 6749 scope-token bytes, which `:` belongs to.
fn valid_permission(value: &str) -> bool {
    crate::validate::valid_scope_token(value)
}

fn registered_permission(server: &ResourceServer, scope: &str) -> bool {
    server.resources.iter().any(|resource| {
        let mut path = vec![resource.handle.as_str()];
        let mut parent = resource.parent.as_deref();
        while let Some(handle) = parent {
            if path.len() >= server.resources.len() {
                return false;
            }
            let Some(ancestor) = server.resources.iter().find(|entry| entry.handle == handle)
            else {
                return false;
            };
            path.push(ancestor.handle.as_str());
            parent = ancestor.parent.as_deref();
        }
        path.reverse();
        let prefix = path.join(":");
        resource
            .actions
            .iter()
            .any(|action| scope == format!("{prefix}:{}", action.handle))
    })
}

/// A child unit handle: 1 to 64 bytes of ASCII letters, digits, `-`, `_` or
/// `.`. Case is kept.
pub(crate) fn valid_unit_handle(handle: &str) -> bool {
    bounded(handle, 64)
        && handle
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.'))
}

fn private_file_name(path: &std::path::Path) -> bool {
    !path.as_os_str().is_empty()
        && !path.is_absolute()
        && path
            .components()
            .all(|part| matches!(part, std::path::Component::Normal(_)))
}

/// A host a development profile may reach over plain HTTP: loopback, or the
/// name Docker gives the host machine.
fn development_host(host: &str) -> bool {
    registry_platform_loopback::loopback_host(host).is_some() || host == "host.docker.internal"
}

/// Whether an address names the development issuer's listener: a loopback
/// host in any spelling (a literal, its IPv4-mapped form or the name
/// `localhost`) on the listener's port, with no path or the root path.
fn names_development_listener(address: &str, port: u16) -> bool {
    url::Url::parse(address).is_ok_and(|url| {
        url.scheme() == "http"
            && url
                .host_str()
                .is_some_and(|host| registry_platform_loopback::loopback_host(host).is_some())
            && url.port() == Some(port)
            && matches!(url.path(), "" | "/")
    })
}

fn local_url(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "http"
            && url
                .host_str()
                .is_some_and(|host| registry_platform_loopback::loopback_literal(host).is_some())
            && url.port().is_some_and(|port| port != 0)
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}

/// Which kind of issuer a description is validated for.
#[derive(Debug, Clone, Copy)]
pub(crate) enum Profile<'a> {
    /// A local development session: loopback HTTP only, `.test` synthetic
    /// users, secrets in owner-only files.
    Development,
    /// A hosted deployment at this HTTPS issuer URL.
    Deployment { issuer: &'a str },
}

/// An `https` URL without user information or fragment.
fn https_origin(value: &str) -> bool {
    url::Url::parse(value).is_ok_and(|url| {
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.fragment().is_none()
    })
}

/// A synthetic user's email in a deployment: one `@` between a local part
/// and a dotted domain, no whitespace.
fn deployment_email(value: &str) -> bool {
    value.split_once('@').is_some_and(|(local, domain)| {
        !local.is_empty()
            && !domain.contains('@')
            && domain.contains('.')
            && !domain.starts_with('.')
            && !domain.ends_with('.')
    }) && !value.bytes().any(|byte| byte.is_ascii_whitespace())
}

/// The members of a private JWK. A public JWKS carries none of them.
pub(crate) const PRIVATE_JWK_MEMBERS: [&str; 9] =
    ["d", "p", "q", "dp", "dq", "qi", "k", "oth", "priv"];

impl IssuerDescription {
    /// Validate the closed description. Every refusal here is fixed text
    /// about the shape, so an owning CLI can report it before anything is
    /// rendered or run.
    pub fn validate(&self) -> Result<(), ToolingError> {
        self.validate_for(Profile::Development)
    }

    pub(crate) fn validate_for(&self, profile: Profile<'_>) -> Result<(), ToolingError> {
        let refuse = |reason: &'static str| Err(ToolingError::InvalidDescription { reason });
        let development = matches!(profile, Profile::Development);
        if development && self.port == 0 {
            return refuse("the listener port must be non-zero");
        }
        if !bounded(&self.session.label, 64)
            || !self
                .session
                .label
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return refuse(
                "the session label must be 1..=64 bytes of lowercase digits and hyphens",
            );
        }
        if !bounded(&self.session.id, 64) {
            return refuse("the session identity must be 1..=64 bytes");
        }
        if !valid_uuid(&self.organization_unit.id) || !bounded(&self.organization_unit.handle, 64) {
            return refuse("the organization unit must carry a UUID id and a bounded handle");
        }
        if self.organization_unit.handle == DEFAULT_OU_HANDLE
            && self.organization_unit.name.is_empty()
        {
            return refuse("the organization unit must carry a name");
        }
        let mut unit_handles = BTreeSet::new();
        let mut unit_names = BTreeSet::new();
        if self.units.len() > MAXIMUM_UNITS
            || self.units.iter().any(|unit| {
                !valid_uuid(&unit.id)
                    || !valid_unit_handle(&unit.handle)
                    || unit.handle == DEFAULT_OU_HANDLE
                    || unit.handle == self.organization_unit.handle
                    || !unit_handles.insert(unit.handle.as_str())
                    || !bounded(&unit.name, 100)
                    || !unit_names.insert(unit.name.as_str())
                    || !bounded(&unit.description, 256)
            })
        {
            return refuse("child units are at most 256, with distinct valid handles and names that differ from the deployment unit");
        }
        if self.resource_servers.is_empty()
            || self.resource_servers.len() > MAXIMUM_RESOURCE_SERVERS
        {
            return refuse("the description states 1..=8 resource servers");
        }
        let mut identifiers = BTreeSet::new();
        let mut server_ids = BTreeSet::new();
        for server in &self.resource_servers {
            if !valid_uuid(&server.id) || !server_ids.insert(server.id.clone()) {
                return refuse("each resource server carries a distinct UUID id");
            }
            let parsed = url::Url::parse(&server.identifier).map_err(|_| {
                ToolingError::InvalidDescription {
                    reason: "each resource server identifier is an absolute URI",
                }
            })?;
            if parsed.fragment().is_some()
                || !parsed.username().is_empty()
                || parsed.password().is_some()
                || parsed.scheme().is_empty()
                || !identifiers.insert(server.identifier.clone())
            {
                return refuse(
                    "each resource server identifier is a distinct absolute URI without a fragment or userinfo",
                );
            }
            // Deployed Session exchanges can name an audience with no permission scopes.
            if development && server.resources.is_empty() {
                return refuse("each resource server states at least one resource");
            }
            let mut handles = BTreeSet::new();
            for resource in &server.resources {
                if !bounded(&resource.handle, 64)
                    || !resource
                        .handle
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
                    || !handles.insert(resource.handle.clone())
                {
                    return refuse("resource handles are distinct, bounded, and URL-safe");
                }
                let mut action_handles = BTreeSet::new();
                for action in &resource.actions {
                    if !bounded(&action.handle, 64) || !action_handles.insert(action.handle.clone())
                    {
                        return refuse("action handles are distinct and bounded");
                    }
                }
            }
            if server.resources.iter().any(|resource| {
                resource
                    .parent
                    .as_ref()
                    .is_some_and(|parent| parent == &resource.handle || !handles.contains(parent))
            }) {
                return refuse(
                    "resource parents must name a distinct resource handle in the same server",
                );
            }
        }
        // A development session keeps its small bounds; a deployment allows
        // as many as its deployment file may state.
        let (most_applications, most_users) = if development {
            (8, 32)
        } else {
            let most = crate::identity_deployment::MAXIMUM_PRINCIPALS;
            (most, most)
        };
        if self.interactive_applications.len() > most_applications
            || self.synthetic_users.len() > most_users
        {
            return refuse("browser applications or synthetic users exceed their bounds");
        }
        if !self.synthetic_users.is_empty() && self.interactive_applications.is_empty() {
            return refuse("synthetic users require a local browser application");
        }
        let mut browser_ids = BTreeSet::new();
        let mut browser_clients = BTreeSet::new();
        for app in &self.interactive_applications {
            if !valid_uuid(&app.id)
                || !browser_ids.insert(&app.id)
                || !bounded(&app.client_id, 128)
                || !browser_clients.insert(&app.client_id)
                || !private_file_name(&app.client_secret_file)
                || !(if development {
                    local_url(&app.origin)
                } else {
                    https_origin(&app.origin)
                })
                || !identifiers.contains(&app.audience)
                || app.redirect_uris.is_empty()
                || app.redirect_uris.len() > 8
                || app.redirect_uris.iter().any(|uri| {
                    !(if development {
                        local_url(uri)
                    } else {
                        https_origin(uri)
                    })
                })
                || app.token_attributes.is_empty()
                || app.token_attributes.len() > 16
                || app.token_attributes.iter().any(|name| {
                    protected_attribute(name)
                        || !bounded(name, 128)
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                })
            {
                return refuse("local browser application identity, audience, redirect or attributes are invalid");
            }
            if let Some(session) = &app.session {
                if development {
                    return refuse("a development session has no session application");
                }
                if session.audiences.first() != Some(&app.audience)
                    || !all_distinct(&session.audiences)
                    || session
                        .audiences
                        .iter()
                        .any(|audience| !identifiers.contains(audience))
                    || session.post_logout_redirect_uris.is_empty()
                    || session.post_logout_redirect_uris.len() > 8
                    || session
                        .post_logout_redirect_uris
                        .iter()
                        .any(|uri| !https_origin(uri))
                {
                    return refuse(
                        "session application audiences or sign-out return addresses are invalid",
                    );
                }
            }
        }
        let mut usernames = BTreeSet::new();
        let mut emails = BTreeSet::new();
        let mut user_ids = BTreeSet::new();
        // A user type has one schema type per attribute name, whichever users
        // state it.
        let mut user_arrays = BTreeMap::new();
        for user in &self.synthetic_users {
            if !valid_uuid(&user.id)
                || !user_ids.insert(&user.id)
                || !bounded(&user.username, 64)
                || !user
                    .username
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
                || !usernames.insert(&user.username)
                || !bounded(&user.email, 128)
                || !(if development {
                    user.email.ends_with(".test")
                } else {
                    deployment_email(&user.email)
                })
                || !emails.insert(&user.email)
                || !private_file_name(&user.password_file)
                || user
                    .unit
                    .as_deref()
                    .is_some_and(|unit| !unit_handles.contains(unit))
                || user.attributes.len() > 16
                || user.attributes.iter().any(|(name, value)| {
                    // The renderer writes the declared username and email as
                    // the user's own unique login identity, so an attribute of
                    // either name would replace the identity validated and
                    // deduplicated here rather than add one.
                    protected_attribute(name)
                        || matches!(name.as_str(), "username" | "email")
                        || (user.unit.is_some() && name == UNIT_CLAIM)
                        || (name == UNIT_CLAIM && !value.is_string())
                        || !bounded(name, 128)
                        || !name
                            .bytes()
                            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                        || !static_attribute(value)
                        || user_arrays
                            .insert(name, value.is_array())
                            .is_some_and(|array| array != value.is_array())
                })
            {
                return refuse("synthetic user identity or attributes are invalid");
            }
        }
        if self.roles.is_empty() {
            return refuse("the description states at least one role");
        }
        let mut issuer_ids = BTreeSet::new();
        let mut issuer_names = BTreeSet::new();
        let mut issuer_urls = BTreeSet::new();
        let mut first_party_clients = BTreeSet::new();
        let mut identity_token_clients = BTreeSet::new();
        let mut first_party_attributes = BTreeMap::new();
        if self.exchange_issuers.len() > 8 {
            return refuse("at most eight external exchange issuers are supported");
        }
        for issuer in &self.exchange_issuers {
            if !valid_uuid(&issuer.id)
                || !issuer_ids.insert(&issuer.id)
                || !bounded(&issuer.name, 128)
                || !issuer_names.insert(&issuer.name)
                || !issuer_urls.insert(&issuer.issuer)
            {
                return refuse(
                    "exchange issuer IDs, names and issuer URLs must be distinct and bounded",
                );
            }
            if issuer.clients.len() > 32
                || issuer.token_attributes.len() > MAX_FIRST_PARTY_TOKEN_ATTRIBUTES
            {
                return refuse("first-party issuer clients and token attributes are bounded");
            }
            if issuer.mapping != ExchangeMapping::FirstParty && !issuer.token_attributes.is_empty()
            {
                return refuse(match issuer.mapping {
                    ExchangeMapping::InstitutionalGrant => {
                        "institutional grant mapping has no first-party claim projection"
                    }
                    _ => "ID token exchange has no first-party claim projection",
                });
            }
            if issuer.mapping == ExchangeMapping::InstitutionalGrant && !issuer.clients.is_empty() {
                return refuse("institutional grant mapping has no first-party claim projection");
            }
            if let ExchangeMapping::IdentityToken { trusted_audience } = &issuer.mapping {
                if !crate::identity_facts::valid_client_id(trusted_audience)
                    || matches!(profile, Profile::Deployment { issuer } if issuer == trusted_audience)
                {
                    return refuse("ID token exchange requires a distinct trusted client audience");
                }
                if issuer.clients.len() > 1 {
                    return refuse("ID token exchange binds at most one exchange client");
                }
            }
            for client_id in &issuer.clients {
                match &issuer.mapping {
                    ExchangeMapping::FirstParty => {
                        if !first_party_clients.insert(client_id) {
                            return refuse("each first-party client selects one signer");
                        }
                    }
                    ExchangeMapping::IdentityToken { .. } => {
                        if !identity_token_clients.insert(client_id) {
                            return refuse(
                                "each Session exchange client selects one identity provider",
                            );
                        }
                    }
                    ExchangeMapping::InstitutionalGrant => {
                        return refuse(
                            "institutional grant mapping has no first-party claim projection",
                        );
                    }
                }
            }
            for (name, kind) in &issuer.token_attributes {
                if issuer.mapping != ExchangeMapping::FirstParty
                    || protected_attribute(name)
                    || !bounded(name, 128)
                    || !name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                    || first_party_attributes
                        .insert(name.as_str(), kind)
                        .is_some_and(|prior| prior != kind)
                {
                    return refuse(
                        "first-party token attributes are distinct typed non-grant claims",
                    );
                }
            }
            for address in [&issuer.issuer, &issuer.jwks_endpoint] {
                let valid = url::Url::parse(address).is_ok_and(|url| {
                    url.host_str().is_some()
                        && url.username().is_empty()
                        && url.password().is_none()
                        && url.fragment().is_none()
                        && url.query().is_none()
                        && (url.scheme() == "https"
                            || (development
                                && url.scheme() == "http"
                                && url.host_str().is_some_and(development_host)))
                });
                if !valid {
                    return refuse("exchange issuer and JWKS URLs require HTTPS or an explicit development host");
                }
            }
            let names_this_issuer = match profile {
                Profile::Development => names_development_listener(&issuer.issuer, self.port),
                Profile::Deployment { issuer: own } => issuer.issuer == own,
            };
            if names_this_issuer {
                return refuse("an external exchange issuer cannot name this issuer");
            }
        }
        let mut agent_ids = BTreeSet::new();
        for client in &self.machine_clients {
            if !valid_uuid(&client.agent_id) || !agent_ids.insert(client.agent_id.clone()) {
                return refuse("each machine client carries a distinct UUID agent id");
            }
            if !bounded(&client.client_id, 128) {
                return refuse("each machine client carries a bounded client id");
            }
            if client
                .unit
                .as_deref()
                .is_some_and(|unit| !unit_handles.contains(unit))
            {
                return refuse("a principal is placed in a unit the description states");
            }
            let jwks: serde_json::Value =
                serde_json::from_str(&client.public_jwks).map_err(|_| {
                    ToolingError::InvalidDescription {
                        reason: "each machine client's public JWKS is JSON",
                    }
                })?;
            let keys = jwks.get("keys").and_then(|keys| keys.as_array()).ok_or(
                ToolingError::InvalidDescription {
                    reason: "each machine client's public JWKS carries a keys array",
                },
            )?;
            if keys.is_empty() || keys.len() > 8 {
                return refuse("each machine client registers 1..=8 public keys of its own");
            }
            if keys.iter().any(|key| {
                !key.is_object()
                    || PRIVATE_JWK_MEMBERS
                        .iter()
                        .any(|member| key.get(member).is_some())
            }) {
                return refuse("a machine client's JWKS carries private key material");
            }
            if !(60..=86_400).contains(&client.access_token_lifetime_seconds) {
                return refuse("the access token lifetime is 60..=86400 seconds");
            }
            if client
                .attributes
                .keys()
                .any(|name| protected_attribute(name))
                || client
                    .token_attributes
                    .iter()
                    .any(|name| protected_attribute(name))
            {
                return refuse("client credentials cannot emit the protected grant namespace");
            }
            if client.identity_exchange_only
                && (development
                    || client.token_exchange.is_some()
                    || !client.attributes.is_empty()
                    || !client.token_attributes.is_empty()
                    || client.access_token_lifetime_seconds > 3600
                    || !self.exchange_issuers.iter().any(|issuer| {
                        matches!(issuer.mapping, ExchangeMapping::IdentityToken { .. })
                    }))
            {
                return refuse("a Session exchange client requires an identity provider and the exchange-only client profile");
            }
            if let Some(exchange) = &client.token_exchange {
                if self.exchange_issuers.is_empty()
                    || !server_ids.contains(&exchange.assertion_resource_server_id)
                    || !valid_permission(&exchange.assertion_scope)
                {
                    return refuse("exchange clients require an issuer and an exact registered bootstrap permission");
                }
                let permissions: Vec<_> = self
                    .roles
                    .iter()
                    .filter(|role| role.assigned_agents.contains(&client.agent_id))
                    .flat_map(|role| &role.permissions)
                    .collect();
                let first_party = first_party_clients.contains(&client.client_id);
                let mut ordinary_servers = BTreeSet::new();
                if exchange.ordinary_resource_permissions.len() > 7
                    || exchange
                        .ordinary_resource_permissions
                        .iter()
                        .any(|(id, scopes)| {
                            id == &exchange.assertion_resource_server_id
                                || !ordinary_servers.insert(id)
                                || scopes.is_empty()
                                || scopes.len() > 32
                                || scopes.iter().collect::<BTreeSet<_>>().len() != scopes.len()
                                || self
                                    .resource_servers
                                    .iter()
                                    .find(|server| &server.id == id)
                                    .is_none_or(|server| {
                                        scopes.iter().any(|scope| {
                                            !valid_permission(scope)
                                                || scope.contains('*')
                                                || !registered_permission(server, scope)
                                        })
                                    })
                        })
                {
                    return refuse("ordinary exchange-client permissions require distinct non-bootstrap registered resources and exact bounded scopes");
                }
                let bootstrap_present = permissions.iter().any(|(server, scopes)| {
                    server == &exchange.assertion_resource_server_id
                        && scopes.contains(&exchange.assertion_scope)
                });
                let bounded_institutional_permissions = bootstrap_present
                    && permissions.iter().all(|(server, scopes)| {
                        !scopes.is_empty()
                            && scopes.iter().all(|scope| {
                                server == &exchange.assertion_resource_server_id
                                    && scope == &exchange.assertion_scope
                                    || exchange.ordinary_resource_permissions.iter().any(
                                        |(id, allowed)| id == server && allowed.contains(scope),
                                    )
                            })
                    });
                let authored_first_party_permission = first_party
                    && permissions.iter().any(|(server, scopes)| {
                        server == &exchange.assertion_resource_server_id
                            && scopes.contains(&exchange.assertion_scope)
                    });
                if !bounded_institutional_permissions && !authored_first_party_permission {
                    return refuse(
                        "exchange client permissions must contain the first-party bound or match the institutional bootstrap and explicit ordinary bounds",
                    );
                }
            }
            if client.token_attributes.len() > 16 {
                return refuse("at most 16 token attributes are stated");
            }
            for value in client.attributes.values() {
                if !static_attribute(value) {
                    return refuse(
                        "static client attributes are bounded strings or nonempty bounded string arrays",
                    );
                }
            }
        }
        if first_party_clients.iter().any(|id| {
            !self
                .machine_clients
                .iter()
                .any(|client| &client.client_id == *id && client.token_exchange.is_some())
        }) {
            return refuse("first-party clients must be registered exchange clients");
        }
        if identity_token_clients.iter().any(|id| {
            !self
                .machine_clients
                .iter()
                .any(|client| &client.client_id == *id && client.identity_exchange_only)
        }) {
            return refuse(
                "Session exchange connections must name registered exchange-only clients",
            );
        }
        for client in &self.compatibility_clients {
            if !valid_uuid(&client.agent_id) || !agent_ids.insert(client.agent_id.clone()) {
                return refuse("each compatibility client carries a distinct UUID agent id");
            }
            if !bounded(&client.client_id, 128) {
                return refuse("each compatibility client carries a bounded client id");
            }
        }
        let client_ids: BTreeSet<_> = self
            .machine_clients
            .iter()
            .map(|client| client.client_id.as_str())
            .chain(
                self.compatibility_clients
                    .iter()
                    .map(|client| client.client_id.as_str()),
            )
            .collect();
        if client_ids.len() != self.machine_clients.len() + self.compatibility_clients.len() {
            return refuse("client ids are distinct across every registration");
        }
        if browser_clients
            .iter()
            .any(|client| client_ids.contains(client.as_str()))
        {
            return refuse("browser and machine client ids must be distinct");
        }
        let mut role_ids = BTreeSet::new();
        for role in &self.roles {
            if !valid_uuid(&role.id) || !role_ids.insert(role.id.clone()) {
                return refuse("each role carries a distinct UUID id");
            }
            if role.permissions.is_empty() {
                return refuse("each role states at least one permission entry");
            }
            for (server_id, permissions) in &role.permissions {
                if !server_ids.contains(server_id) {
                    return refuse("each role permission names a stated resource server");
                }
                if permissions.is_empty()
                    || permissions.len() > 32
                    || permissions
                        .iter()
                        .any(|permission| !valid_permission(permission))
                {
                    return refuse("role permissions are 1..=32 RFC 6749 scope-tokens");
                }
            }
            for agent in &role.assigned_agents {
                if !agent_ids.contains(agent) {
                    return refuse("each role assignment names a stated agent");
                }
            }
            for user in &role.assigned_users {
                if !user_ids.contains(user) {
                    return refuse("each role assignment names a stated synthetic user");
                }
            }
            for application in &role.assigned_applications {
                if !self
                    .interactive_applications
                    .iter()
                    .any(|app| &app.id == application)
                {
                    return refuse("each role assignment names a stated browser application");
                }
            }
        }
        let mut attribute_names = BTreeSet::new();
        for name in &self.schema_attributes {
            if protected_attribute(name) {
                return refuse("static agent schemas cannot declare protected grant attributes");
            }
            if !bounded(name, 128)
                || !name
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
                || !attribute_names.insert(name.clone())
            {
                return refuse("schema attributes are distinct, bounded snake_case names");
            }
            let mut array = None;
            for value in self
                .machine_clients
                .iter()
                .filter_map(|client| client.attributes.get(name))
            {
                let current = value.is_array();
                if array.replace(current).is_some_and(|prior| prior != current) {
                    return refuse("each static attribute has one consistent schema type");
                }
            }
        }
        if self
            .exchange_issuers
            .iter()
            .any(|issuer| issuer.mapping == ExchangeMapping::InstitutionalGrant)
        {
            for (name, kind) in [
                ("evidence_audience", ExchangeAttributeKind::String),
                ("evidence_tags", ExchangeAttributeKind::StringArray),
            ] {
                if self
                    .machine_clients
                    .iter()
                    .filter_map(|client| client.attributes.get(name))
                    .any(|value| value.is_array() != (kind == ExchangeAttributeKind::StringArray))
                    || first_party_attributes
                        .get(name)
                        .is_some_and(|declared| **declared != kind)
                {
                    return refuse(
                        "institutional requester attributes must match their fixed schema types",
                    );
                }
            }
        }
        for (name, kind) in first_party_attributes {
            if self
                .machine_clients
                .iter()
                .filter_map(|client| client.attributes.get(name))
                .any(|value| value.is_array() != (*kind == ExchangeAttributeKind::StringArray))
            {
                return refuse("first-party claims must match the stated agent attribute type");
            }
        }
        for client in &self.machine_clients {
            for name in client.attributes.keys() {
                if !attribute_names.contains(name) {
                    return refuse("every client attribute is a stated schema attribute");
                }
            }
            if client.unit.is_some() && client.attributes.contains_key(UNIT_CLAIM) {
                return refuse("a placed client states no unit attribute: its unit is its claim");
            }
            for name in &client.token_attributes {
                let placed_unit_claim = name == UNIT_CLAIM && client.unit.is_some();
                if !placed_unit_claim && !client.attributes.contains_key(name) {
                    return refuse("every token attribute is a stated client attribute");
                }
            }
        }
        if self.session.label.len() > MAXIMUM_IDENTIFIER_BYTES {
            return refuse("unreachable bound");
        }
        if !all_distinct(self.derived_ids()) {
            return refuse("two derived identifiers are the same");
        }
        Ok(())
    }

    /// Every identifier the renderer derives for a native entity.
    pub(crate) fn derived_ids(&self) -> Vec<&str> {
        std::iter::once(self.organization_unit.id.as_str())
            .chain(self.units.iter().map(|unit| unit.id.as_str()))
            .chain(
                self.resource_servers
                    .iter()
                    .map(|server| server.id.as_str()),
            )
            .chain(self.roles.iter().map(|role| role.id.as_str()))
            .chain(
                self.machine_clients
                    .iter()
                    .map(|client| client.agent_id.as_str()),
            )
            .chain(
                self.compatibility_clients
                    .iter()
                    .map(|client| client.agent_id.as_str()),
            )
            .chain(
                self.exchange_issuers
                    .iter()
                    .map(|issuer| issuer.id.as_str()),
            )
            .chain(
                self.interactive_applications
                    .iter()
                    .map(|app| app.id.as_str()),
            )
            .chain(self.synthetic_users.iter().map(|user| user.id.as_str()))
            .collect()
    }
}

/// Whether no identifier repeats.
pub(crate) fn all_distinct(ids: impl IntoIterator<Item = impl Ord>) -> bool {
    let mut seen = BTreeSet::new();
    ids.into_iter().all(|id| seen.insert(id))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_urls_follow_the_shared_loopback_rule() {
        for (host, loopback) in [
            ("127.0.0.1", true),
            ("127.0.0.2", true),
            ("[::1]", true),
            ("[::ffff:127.0.0.1]", true),
            ("localhost", false),
            ("LOCALHOST", false),
            ("a.localhost", false),
            ("localhost.", false),
            ("10.0.0.1", false),
            ("example.com", false),
        ] {
            assert_eq!(
                local_url(&format!("http://{host}:3000")),
                loopback,
                "{host}"
            );
        }
        assert!(!local_url("http://127.0.0.1"), "a port is required");
    }

    #[test]
    fn an_exchange_issuer_cannot_name_the_listener_in_any_loopback_spelling() {
        let port = crate::testing::synthetic_description().port;
        for host in [
            "127.0.0.1",
            "127.0.0.2",
            "[::1]",
            "[::ffff:127.0.0.1]",
            "localhost",
            "LOCALHOST",
        ] {
            for path in ["", "/"] {
                let mut description = exchange_description();
                description.exchange_issuers[0].issuer = format!("http://{host}:{port}{path}");
                description.exchange_issuers[0].jwks_endpoint =
                    format!("http://{host}:{port}/jwks");
                assert!(
                    matches!(
                        description.validate(),
                        Err(ToolingError::InvalidDescription {
                            reason: "an external exchange issuer cannot name this issuer"
                        })
                    ),
                    "{host}{path}"
                );
            }
        }
        let mut description = exchange_description();
        description.exchange_issuers[0].issuer = format!("http://127.0.0.1:{}", port + 1);
        description.exchange_issuers[0].jwks_endpoint =
            format!("http://127.0.0.1:{}/jwks", port + 1);
        assert!(
            description.validate().is_ok(),
            "another loopback port is another issuer"
        );
    }

    #[test]
    fn development_hosts_are_loopback_or_the_docker_host_name() {
        for (host, loopback) in [
            ("127.0.0.1", true),
            ("127.0.0.2", true),
            ("[::1]", true),
            ("[::ffff:127.0.0.1]", true),
            ("localhost", true),
            ("LOCALHOST", true),
            ("a.localhost", false),
            ("localhost.", false),
            ("10.0.0.1", false),
            ("example.com", false),
        ] {
            assert_eq!(development_host(host), loopback, "{host}");
        }
        assert!(development_host("host.docker.internal"));
        assert!(!development_host("host.docker.internal."));
    }

    pub(super) fn exchange_description() -> IssuerDescription {
        let mut description = crate::testing::synthetic_description();
        description.exchange_issuers.push(ExchangeIssuer {
            id: "0197aaaa-0000-7000-8000-0000000000d1".into(),
            name: "Synthetic Authority".into(),
            issuer: "https://authority.example".into(),
            jwks_endpoint: "https://authority.example/jwks".into(),
            mapping: ExchangeMapping::InstitutionalGrant,
            clients: vec![],
            token_attributes: Default::default(),
        });
        description.machine_clients[0].token_exchange = Some(TokenExchangeClient {
            assertion_resource_server_id: description.resource_servers[0].id.clone(),
            assertion_scope: "evidence:invoke".into(),
            ordinary_resource_permissions: Vec::new(),
        });
        description
    }

    /// This crate keeps its own member list so the checks-only build links no
    /// signing library. It must stay the platform's list.
    #[test]
    fn the_private_member_list_is_the_platform_list() {
        assert_eq!(
            PRIVATE_JWK_MEMBERS
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>(),
            registry_platform_crypto::PRIVATE_JWK_MEMBERS
                .into_iter()
                .collect::<std::collections::BTreeSet<_>>()
        );
    }

    fn north() -> ChildUnit {
        ChildUnit {
            id: "0197aaaa-0000-7000-8000-0000000003a1".into(),
            handle: "north".into(),
            name: "North".into(),
            description: "Child organization unit".into(),
        }
    }

    #[test]
    fn a_placed_principal_names_a_stated_unit_and_the_unit_claim_is_its_token_attribute() {
        let mut description = crate::testing::synthetic_description();
        description.machine_clients[0].unit = Some("north".into());
        assert!(
            matches!(
                description.validate(),
                Err(ToolingError::InvalidDescription {
                    reason: "a principal is placed in a unit the description states"
                })
            ),
            "a unit the description does not state"
        );
        description.units.push(north());
        description.validate().expect("a stated unit");
        description.machine_clients[0]
            .token_attributes
            .push(UNIT_CLAIM.into());
        description
            .validate()
            .expect("a placed client projects the unit claim");
        description.machine_clients[0].unit = None;
        assert!(
            description.validate().is_err(),
            "an unplaced client states the claim as an attribute first"
        );
    }

    #[test]
    fn units_are_distinct_valid_and_never_the_deployment_unit() {
        let mut description = crate::testing::synthetic_description();
        description.units.push(north());
        description.validate().expect("a unit");
        let mut repeated = description.clone();
        let mut again = north();
        again.id = "0197aaaa-0000-7000-8000-0000000003a2".into();
        repeated.units.push(again);
        assert!(repeated.validate().is_err(), "a repeated handle");
        for handle in ["default", "", "a b"] {
            let mut bad = description.clone();
            bad.units[0].handle = handle.into();
            assert!(bad.validate().is_err(), "{handle:?}");
        }
        let mut same_id = description.clone();
        same_id.units[0].id = same_id.organization_unit.id.clone();
        assert!(
            same_id.validate().is_err(),
            "an id shared with the deployment unit"
        );
    }

    #[test]
    fn a_machine_clients_jwks_may_carry_no_private_key_material() {
        for member in PRIVATE_JWK_MEMBERS {
            let mut description = crate::testing::synthetic_description();
            let mut jwks: serde_json::Value =
                serde_json::from_str(&description.machine_clients[0].public_jwks).unwrap();
            jwks["keys"][0][member] = serde_json::json!("c2VjcmV0");
            description.machine_clients[0].public_jwks = jwks.to_string();
            assert!(
                matches!(
                    description.validate(),
                    Err(ToolingError::InvalidDescription {
                        reason: "a machine client's JWKS carries private key material"
                    })
                ),
                "{member} was accepted"
            );
        }
    }

    #[test]
    fn a_development_session_keeps_its_bounds_on_applications_and_users() {
        let mut description = crate::testing::synthetic_description();
        let application = |n: usize| InteractiveApplication {
            id: format!("0197aaaa-0000-7000-8000-0000000001{n:02x}"),
            client_id: format!("synthetic-browser-{n}"),
            client_secret_file: format!("secrets/app-{n}").into(),
            origin: "http://127.0.0.1:3000".into(),
            redirect_uris: vec!["http://127.0.0.1:3000/auth/callback".into()],
            audience: description.resource_servers[0].identifier.clone(),
            token_attributes: vec!["registry_role".into()],
            session: None,
        };
        let user = |n: usize| SyntheticUser {
            id: format!("0197aaaa-0000-7000-8000-0000000002{n:02x}"),
            username: format!("staff-{n}"),
            email: format!("staff.{n}@example.test"),
            password_file: format!("secrets/user-{n}").into(),
            attributes: BTreeMap::new(),
            unit: None,
        };
        description.interactive_applications = (0..8).map(application).collect();
        description.synthetic_users = (0..32).map(user).collect();
        assert!(description.validate().is_ok());
        let refused = |description: &IssuerDescription| {
            matches!(
                description.validate(),
                Err(ToolingError::InvalidDescription {
                    reason: "browser applications or synthetic users exceed their bounds"
                })
            )
        };
        let mut applications = description.clone();
        applications.interactive_applications.push(application(8));
        assert!(refused(&applications));
        let mut users = description;
        users.synthetic_users.push(user(32));
        assert!(refused(&users));
    }

    /// A deployment description with one session application over the
    /// synthetic resource server.
    fn with_session_application() -> IssuerDescription {
        let mut description = crate::testing::synthetic_description();
        let audience = description.resource_servers[0].identifier.clone();
        description
            .interactive_applications
            .push(InteractiveApplication {
                id: "0197aaaa-0000-7000-8000-0000000000e1".into(),
                client_id: "session-pages".into(),
                client_secret_file: "secrets/app".into(),
                origin: "https://pages.registry.example".into(),
                redirect_uris: vec!["https://pages.registry.example/cb".into()],
                audience: audience.clone(),
                token_attributes: vec!["registry_role".into()],
                session: Some(SessionSignIn {
                    post_logout_redirect_uris: vec!["https://pages.registry.example/out".into()],
                    audiences: vec![audience],
                }),
            });
        description
    }

    fn deployment_profile() -> Profile<'static> {
        Profile::Deployment {
            issuer: "https://id.registry.example",
        }
    }

    fn session_mut(description: &mut IssuerDescription) -> &mut SessionSignIn {
        description.interactive_applications[0]
            .session
            .as_mut()
            .expect("a session application")
    }

    #[test]
    fn a_session_application_is_valid_in_a_deployment_and_never_in_a_development_session() {
        let description = with_session_application();
        assert!(
            description.validate_for(deployment_profile()).is_ok(),
            "{:?}",
            description.validate_for(deployment_profile())
        );
        let mut development = description;
        for app in &mut development.interactive_applications {
            app.origin = "http://127.0.0.1:3000".into();
            app.redirect_uris = vec!["http://127.0.0.1:3000/cb".into()];
        }
        assert!(matches!(
            development.validate(),
            Err(ToolingError::InvalidDescription {
                reason: "a development session has no session application"
            })
        ));
    }

    #[test]
    fn a_session_applications_audiences_and_return_addresses_are_checked() {
        let refused = |change: &dyn Fn(&mut IssuerDescription)| {
            let mut description = with_session_application();
            change(&mut description);
            matches!(
                description.validate_for(deployment_profile()),
                Err(ToolingError::InvalidDescription {
                    reason:
                        "session application audiences or sign-out return addresses are invalid"
                })
            )
        };
        assert!(refused(
            &|d| session_mut(d).audiences = vec!["urn:other".into()]
        ));
        assert!(refused(&|d| {
            let first = d.interactive_applications[0].audience.clone();
            session_mut(d).audiences = vec![first.clone(), first];
        }));
        // A second audience that names no resource server.
        assert!(refused(&|d| {
            let first = d.interactive_applications[0].audience.clone();
            session_mut(d).audiences = vec![first, "urn:not-a-resource-server".into()];
        }));
        assert!(refused(&|d| session_mut(d).audiences.clear()));
        assert!(refused(&|d| session_mut(d)
            .post_logout_redirect_uris
            .clear()));
        assert!(refused(&|d| {
            session_mut(d).post_logout_redirect_uris = (0..9)
                .map(|n| format!("https://pages.registry.example/out{n}"))
                .collect();
        }));
        assert!(refused(&|d| {
            session_mut(d).post_logout_redirect_uris =
                vec!["http://pages.registry.example/out".into()];
        }));
    }

    #[test]
    fn synthetic_users_require_distinct_emails() {
        let mut description = crate::testing::synthetic_description();
        description
            .interactive_applications
            .push(InteractiveApplication {
                id: "0197aaaa-0000-7000-8000-0000000000e1".into(),
                client_id: "synthetic-browser".into(),
                client_secret_file: "secrets/app".into(),
                origin: "http://127.0.0.1:3000".into(),
                redirect_uris: vec!["http://127.0.0.1:3000/auth/callback".into()],
                audience: description.resource_servers[0].identifier.clone(),
                token_attributes: vec!["registry_role".into()],
                session: None,
            });
        description.synthetic_users = vec![
            SyntheticUser {
                id: "0197aaaa-0000-7000-8000-0000000000e2".into(),
                username: "staff-one".into(),
                email: "shared@example.test".into(),
                password_file: "secrets/first-user".into(),
                attributes: BTreeMap::new(),
                unit: None,
            },
            SyntheticUser {
                id: "0197aaaa-0000-7000-8000-0000000000e3".into(),
                username: "staff-two".into(),
                email: "other@example.test".into(),
                password_file: "secrets/second-user".into(),
                attributes: BTreeMap::new(),
                unit: None,
            },
        ];
        assert!(description.validate().is_ok());
        description.synthetic_users[1].email = "shared@example.test".into();
        assert!(matches!(
            description.validate(),
            Err(ToolingError::InvalidDescription {
                reason: "synthetic user identity or attributes are invalid"
            })
        ));
    }

    #[test]
    fn synthetic_user_attributes_cannot_replace_login_identity() {
        let mut description = crate::testing::synthetic_description();
        description
            .interactive_applications
            .push(InteractiveApplication {
                id: "0197aaaa-0000-7000-8000-0000000000e1".into(),
                client_id: "synthetic-browser".into(),
                client_secret_file: "secrets/app".into(),
                origin: "http://127.0.0.1:3000".into(),
                redirect_uris: vec!["http://127.0.0.1:3000/auth/callback".into()],
                audience: description.resource_servers[0].identifier.clone(),
                token_attributes: vec!["registry_role".into()],
                session: None,
            });
        description.synthetic_users = vec![SyntheticUser {
            id: "0197aaaa-0000-7000-8000-0000000000e2".into(),
            username: "staff-one".into(),
            email: "staff-one@example.test".into(),
            password_file: "secrets/first-user".into(),
            attributes: BTreeMap::new(),
            unit: None,
        }];
        assert!(description.validate().is_ok());
        for name in ["username", "email"] {
            description.synthetic_users[0].attributes =
                BTreeMap::from([(name.to_owned(), serde_json::json!("replacement"))]);
            assert!(
                matches!(
                    description.validate(),
                    Err(ToolingError::InvalidDescription {
                        reason: "synthetic user identity or attributes are invalid"
                    })
                ),
                "{name} is refused as a synthetic user attribute"
            );
        }
    }

    #[test]
    fn synthetic_user_attributes_are_bounded_strings_or_lists_of_one_type() {
        use serde_json::json;
        let mut description = crate::testing::synthetic_description();
        description
            .interactive_applications
            .push(InteractiveApplication {
                id: "0197aaaa-0000-7000-8000-0000000000e1".into(),
                client_id: "synthetic-browser".into(),
                client_secret_file: "secrets/app".into(),
                origin: "http://127.0.0.1:3000".into(),
                redirect_uris: vec!["http://127.0.0.1:3000/auth/callback".into()],
                audience: description.resource_servers[0].identifier.clone(),
                token_attributes: vec!["registry_role".into()],
                session: None,
            });
        let user = |id: &str, name: &str, districts: serde_json::Value| SyntheticUser {
            id: id.into(),
            username: name.into(),
            email: format!("{name}@example.test"),
            password_file: format!("secrets/{name}").into(),
            attributes: BTreeMap::from([
                ("registry_role".to_owned(), json!("officer")),
                ("review_districts".to_owned(), districts),
            ]),
            unit: None,
        };
        description.synthetic_users = vec![
            user(
                "0197aaaa-0000-7000-8000-0000000000e2",
                "staff-one",
                json!(["north", "south"]),
            ),
            user(
                "0197aaaa-0000-7000-8000-0000000000e3",
                "staff-two",
                json!(["east", "west"]),
            ),
        ];
        assert!(description.validate().is_ok());
        let many: Vec<_> = (0..33).map(|n| format!("d{n}")).collect();
        for (name, value) in [
            ("review_districts", json!("east")),
            ("review_districts", json!([])),
            ("review_districts", json!(["east", 3])),
            ("review_districts", json!(["east", ""])),
            ("review_districts", json!(["x".repeat(513)])),
            ("review_districts", json!(many)),
            ("review_districts", json!(3)),
            ("review_districts", json!({"district": "east"})),
            (UNIT_CLAIM, json!(["north"])),
        ] {
            let mut refused = description.clone();
            refused.synthetic_users[1]
                .attributes
                .insert(name.to_owned(), value.clone());
            assert!(
                matches!(
                    refused.validate(),
                    Err(ToolingError::InvalidDescription {
                        reason: "synthetic user identity or attributes are invalid"
                    })
                ),
                "{name}: {value} is refused"
            );
        }
    }

    /// `render` selects a client's exchanged-token claim set by looking for a
    /// first-party connection listing it, and falls back to the grant and
    /// institutional requester attributes when none does. That single-branch
    /// selection is sound only because a client cannot be both: an
    /// institutional grant connection lists no clients at all, and a
    /// first-party client selects exactly one signer.
    #[test]
    fn an_exchange_client_belongs_to_exactly_one_connection() {
        let mut description = exchange_description();
        let client = description.machine_clients[0].client_id.clone();
        description.exchange_issuers[0].clients = vec![client.clone()];
        assert!(matches!(
            description.validate(),
            Err(ToolingError::InvalidDescription {
                reason: "institutional grant mapping has no first-party claim projection"
            })
        ));

        let mut description = exchange_description();
        let client = description.machine_clients[0].client_id.clone();
        for (index, id) in [
            "0197aaaa-0000-7000-8000-0000000000d3",
            "0197aaaa-0000-7000-8000-0000000000d4",
        ]
        .into_iter()
        .enumerate()
        {
            let mut signer = description.exchange_issuers[0].clone();
            signer.id = id.into();
            signer.name = format!("First-party signer {index}");
            signer.issuer = format!("https://signer-{index}.example");
            signer.jwks_endpoint = format!("https://signer-{index}.example/jwks");
            signer.mapping = ExchangeMapping::FirstParty;
            signer.clients = vec![client.clone()];
            description.exchange_issuers.push(signer);
        }
        assert!(matches!(
            description.validate(),
            Err(ToolingError::InvalidDescription {
                reason: "each first-party client selects one signer"
            })
        ));
    }

    #[test]
    fn institutional_requester_attributes_keep_fixed_types() {
        for (name, valid, invalid) in [
            (
                "evidence_audience",
                serde_json::json!("https://relying.example"),
                serde_json::json!(["https://relying.example"]),
            ),
            (
                "evidence_tags",
                serde_json::json!(["reviewer"]),
                serde_json::json!("reviewer"),
            ),
        ] {
            let mut description = exchange_description();
            description.schema_attributes.push(name.into());
            description.machine_clients[0]
                .attributes
                .insert(name.into(), valid);
            assert!(description.validate().is_ok(), "valid {name} refused");
            description.machine_clients[0]
                .attributes
                .insert(name.into(), invalid);
            assert!(matches!(
                description.validate(),
                Err(ToolingError::InvalidDescription {
                    reason:
                        "institutional requester attributes must match their fixed schema types"
                })
            ));
        }

        for (name, kind) in [
            ("evidence_audience", ExchangeAttributeKind::StringArray),
            ("evidence_tags", ExchangeAttributeKind::String),
        ] {
            let mut description = exchange_description();
            let mut first_party = description.exchange_issuers[0].clone();
            first_party.id = "0197aaaa-0000-7000-8000-0000000000d2".into();
            first_party.name = "Another signer".into();
            first_party.issuer = "https://other.example".into();
            first_party.jwks_endpoint = "https://other.example/jwks".into();
            first_party.mapping = ExchangeMapping::FirstParty;
            first_party.token_attributes.insert(name.into(), kind);
            description.exchange_issuers.push(first_party);
            assert!(matches!(
                description.validate(),
                Err(ToolingError::InvalidDescription {
                    reason:
                        "institutional requester attributes must match their fixed schema types"
                })
            ));
        }
    }

    #[test]
    fn static_claim_paths_cannot_manufacture_grant_authority() {
        for name in GRANT_ATTRIBUTES
            .iter()
            .copied()
            .filter(|name| protected_attribute(name))
            .chain(["registry_grant_future_bound", POSTURE_CLAIM])
        {
            let mut description = exchange_description();
            description.schema_attributes.push(name.into());
            assert!(description.validate().is_err(), "protected schema accepted");
            let mut description = exchange_description();
            description.machine_clients[0]
                .attributes
                .insert(name.into(), "synthetic".into());
            assert!(
                description.validate().is_err(),
                "protected client attribute accepted"
            );
            let mut description = exchange_description();
            description.machine_clients[0]
                .token_attributes
                .push(name.into());
            assert!(
                description.validate().is_err(),
                "protected client token attribute accepted"
            );
        }
    }

    #[test]
    fn every_assigned_role_is_limited_to_the_exact_bootstrap_permission() {
        let mut description = exchange_description();
        assert!(description.validate().is_ok());
        description.roles[0].permissions[0]
            .1
            .push("evidence:write".into());
        assert!(description.validate().is_err());
        let mut description = exchange_description();
        let mut extra_role = description.roles[0].clone();
        extra_role.id = "0197aaaa-0000-7000-8000-0000000000c2".into();
        extra_role.permissions[0].1 = vec!["evidence:write".into()];
        description.roles.push(extra_role);
        assert!(description.validate().is_err());
        let mut description = exchange_description();
        description.roles[0].assigned_agents.clear();
        assert!(description.validate().is_err());
    }

    fn ordinary_permission_description() -> IssuerDescription {
        let mut description = exchange_description();
        crate::local::declare_resource(
            &mut description,
            "urn:synthetic:ordinary",
            &["records:read".into(), "records:write".into()],
        )
        .unwrap();
        let server = description.resource_servers.last().unwrap().id.clone();
        description.machine_clients[0]
            .token_exchange
            .as_mut()
            .unwrap()
            .ordinary_resource_permissions = vec![(server.clone(), vec!["records:read".into()])];
        description.roles[0]
            .permissions
            .push((server, vec!["records:read".into()]));
        description
    }

    #[test]
    fn institutional_exchange_allows_only_explicit_exact_ordinary_permissions() {
        let description = ordinary_permission_description();
        assert!(description.validate().is_ok());
        let mut without_opt_in = description.clone();
        without_opt_in.machine_clients[0]
            .token_exchange
            .as_mut()
            .unwrap()
            .ordinary_resource_permissions
            .clear();
        assert!(without_opt_in.validate().is_err());
        let mut extra = description.clone();
        extra.roles[0].permissions[1].1.push("records:write".into());
        assert!(extra.validate().is_err());
        let mut extra_role = description.roles[0].clone();
        extra_role.id = "0197aaaa-0000-7000-8000-0000000000c2".into();
        extra_role.permissions = vec![(
            description.resource_servers.last().unwrap().id.clone(),
            vec!["records:write".into()],
        )];
        let mut other_role = description.clone();
        other_role.roles.push(extra_role);
        assert!(other_role.validate().is_err());
        let mut expanded_bootstrap = description.clone();
        expanded_bootstrap.roles[0].permissions[0]
            .1
            .push("evidence:write".into());
        assert!(expanded_bootstrap.validate().is_err());
        let mut absent = description;
        absent.roles[0].permissions.remove(0);
        assert!(absent.validate().is_err());
    }

    #[test]
    fn ordinary_allowlists_refuse_unknown_bootstrap_wildcard_duplicate_and_unbounded_grants() {
        let base = ordinary_permission_description();
        let ordinary = base.resource_servers.last().unwrap().id.clone();
        let bootstrap = base.machine_clients[0]
            .token_exchange
            .as_ref()
            .unwrap()
            .assertion_resource_server_id
            .clone();
        for grants in [
            vec![(
                "0197aaaa-0000-7000-8000-0000000000ff".into(),
                vec!["records:read".into()],
            )],
            vec![(ordinary.clone(), vec!["records:undeclared".into()])],
            vec![(ordinary.clone(), vec!["records:*".into()])],
            vec![(bootstrap, vec!["evidence:invoke".into()])],
            vec![(ordinary.clone(), vec![])],
            vec![(ordinary.clone(), vec!["records:read".into(); 2])],
            vec![(ordinary.clone(), vec!["records:read".into()]); 8],
            vec![(ordinary.clone(), vec!["records:read".into(); 33])],
        ] {
            let mut description = base.clone();
            description.machine_clients[0]
                .token_exchange
                .as_mut()
                .unwrap()
                .ordinary_resource_permissions = grants;
            assert!(description.validate().is_err());
        }
    }

    #[test]
    fn first_party_exchange_preserves_authored_client_permissions() {
        let mut description = exchange_description();
        let client_id = description.machine_clients[0].client_id.clone();
        description.exchange_issuers[0].mapping = ExchangeMapping::FirstParty;
        description.exchange_issuers[0].clients = vec![client_id];
        description.exchange_issuers[0].token_attributes =
            [("registry_purpose".to_owned(), ExchangeAttributeKind::String)].into();
        description.roles[0].permissions[0]
            .1
            .push("evidence:write".into());
        assert!(description.validate().is_ok());

        description.roles[0].permissions[0].1 = vec!["evidence:write".into()];
        assert!(description.validate().is_err());
    }

    #[test]
    fn exchange_requires_distinct_external_issuers_and_explicit_jwks_trust() {
        let mut description = exchange_description();
        description.exchange_issuers.clear();
        assert!(description.validate().is_err());
        let mut description = exchange_description();
        let mut duplicate = description.exchange_issuers[0].clone();
        duplicate.id = "0197aaaa-0000-7000-8000-0000000000d2".into();
        duplicate.name = "Other name".into();
        description.exchange_issuers.push(duplicate);
        assert!(description.validate().is_err());
        for address in [
            "http://authority.example/jwks",
            "file:///tmp/jwks",
            "https://user:secret@authority.example/jwks",
            "https://authority.example/jwks#fragment",
        ] {
            let mut description = exchange_description();
            description.exchange_issuers[0].jwks_endpoint = address.into();
            assert!(description.validate().is_err());
        }
    }

    #[test]
    fn first_party_signer_binding_rejects_unknown_or_second_client_source() {
        let mut description = exchange_description();
        description.exchange_issuers[0].mapping = ExchangeMapping::FirstParty;
        description.exchange_issuers[0].clients = vec!["synthetic-machine-client".into()];
        description.exchange_issuers[0]
            .token_attributes
            .insert("evidence_tags".into(), ExchangeAttributeKind::StringArray);
        assert!(description.validate().is_ok());

        let mut unknown = description.clone();
        unknown.exchange_issuers[0].clients = vec!["unregistered-client".into()];
        assert!(unknown.validate().is_err());

        let mut another_signer = description.clone();
        let mut second = another_signer.exchange_issuers[0].clone();
        second.id = "0197aaaa-0000-7000-8000-0000000000d2".into();
        second.name = "Another signer".into();
        second.issuer = "https://other.example".into();
        second.jwks_endpoint = "https://other.example/jwks".into();
        another_signer.exchange_issuers.push(second);
        assert!(another_signer.validate().is_err());

        let mut grant = description;
        grant.exchange_issuers[0]
            .token_attributes
            .insert("registry_grant_id".into(), ExchangeAttributeKind::String);
        assert!(grant.validate().is_err());
    }

    #[test]
    fn two_entities_sharing_a_derived_id_are_refused() {
        let mut description = crate::testing::synthetic_description();
        description.organization_unit.id = description.roles[0].id.clone();
        assert!(matches!(
            description.validate(),
            Err(ToolingError::InvalidDescription {
                reason: "two derived identifiers are the same"
            })
        ));
    }
}
