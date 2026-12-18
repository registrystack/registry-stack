//! The identity deployment file (`PlatformIdentityDeployment`): the part of a
//! hosted issuer's configuration that no product knows.
//!
//! The operator writes the organization unit, each client's public key file
//! and role references, the browser and session applications, the users, and the environment
//! variable that holds each secret. Everything a product knows (issuer,
//! audience, admitted clients, claims, access profiles, assertion
//! authorities) comes from the products' identity facts instead, and the
//! generator checks this file against it.
//!
//! The file names no secret: a secret is a `secret:env/NAME` reference
//! (CFG-SEC-1), and the generator renders it as a `{{.NAME}}` placeholder
//! without reading the environment.

use std::collections::{BTreeMap, BTreeSet};

use registry_platform_yaml::{
    escape_pointer_segment, ApiVersion, Decoded, Diagnostic, Document, EnvelopeRule, Expect,
    FormatSpec, LocalId, Reader, RemovedKey, SecretProvider, SecretReference, Severity,
};
use serde::{Deserialize, Serialize};

use crate::description::{
    protected_attribute, valid_unit_handle, DEFAULT_OU_HANDLE, MAXIMUM_UNITS, UNIT_CLAIM,
};
use crate::identity_facts::{set, valid_claim_name, valid_client_id, ActorKind, ACTOR_KIND_CLAIM};
use crate::ToolingError;

pub const API_VERSION: &str = "id.registrystack.org/formats/platform/identity-deployment/v1";
pub const KIND: &str = "PlatformIdentityDeployment";

/// The most clients, browser applications or users one file states.
pub const MAXIMUM_PRINCIPALS: usize = 256;
/// The most roles one principal holds.
pub const MAXIMUM_ROLES: usize = 16;

const ROLE_REPLACEMENT: &str =
    "Assign role IDs with `roles` and define those roles in `service.yaml`.";
const PRODUCTS_ACTION: &str = "List 1 to 8 distinct references. Use the `product` name for a single instance and the name under `audiences` for each instance of a repeated product.";

pub const FORMAT: FormatSpec<'static> = FormatSpec {
    kind: KIND,
    envelope: EnvelopeRule::ApiVersionKind {
        api_versions: &[ApiVersion::current(API_VERSION)],
        retired_api_versions: &[],
    },
    removed_keys: &[
        RemovedKey {
            pointer: "/clients/*/grants",
            replacement: ROLE_REPLACEMENT,
        },
        RemovedKey {
            pointer: "/browserApps/*/grants",
            replacement: ROLE_REPLACEMENT,
        },
        RemovedKey {
            pointer: "/sessionApps/*/grants",
            replacement: ROLE_REPLACEMENT,
        },
        RemovedKey {
            pointer: "/users/*/grants",
            replacement: ROLE_REPLACEMENT,
        },
    ],
};

/// The organization unit every generated resource belongs to. The handle
/// `default` builds on the unit the bootstrap bundle creates.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct OrganizationUnit {
    pub handle: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Child units of this unit. A user or client whose `claims` state
    /// `ouHandle` is placed in the child unit with that handle, and its
    /// tokens carry the handle as the `ouHandle` claim.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub units: Vec<ChildUnit>,
}

/// A child of the deployment's organization unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct ChildUnit {
    /// 1 to 64 ASCII letters, digits, `-`, `_` or `.`. Unique across the
    /// file, because only this handle reaches a token.
    pub handle: String,
    /// At most 100 bytes. Omitted, the name is the handle.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
}

impl ChildUnit {
    /// The name the unit is rendered with.
    pub fn name_or_handle(&self) -> &str {
        self.name.as_deref().unwrap_or(&self.handle)
    }
}

/// A static claim value.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(untagged))]
#[serde(untagged)]
pub enum ClaimValue {
    One(String),
    Many(Vec<String>),
}

registry_platform_yaml::shape_union!(ClaimValue { scalar => One, list => Many });

/// Which side of the trust line a machine client sits on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "kebab-case")]
pub enum Side {
    /// A client of the Registry Stack itself: it may be granted an exchange
    /// profile.
    Registry,
    /// A client that belongs to the host application. Whoever holds the
    /// token-exchange grant can re-audience any live person token, so a host
    /// client never holds it.
    Host,
}

/// A machine client: authenticates with `private_key_jwt` against its own
/// public key set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct Client {
    /// The OAuth client id.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// A JWKS file holding public keys only, relative to this file.
    pub public_jwks_file: String,
    /// Coordinator project whose machine-door calls use this client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub coordinator_project: Option<LocalId>,
    /// The side of the trust line the client sits on. Only a `registry`
    /// client may be granted an exchange profile; omitted counts as `host`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub side: Option<Side>,
    /// Job IDs defined under `roles` in the sibling `service.yaml`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "set"
    )]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<LocalId>"))]
    pub roles: Vec<String>,
    /// Static claims the issuer puts in the client's tokens; each name and
    /// type must be one a product declares.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claims: BTreeMap<String, ClaimValue>,
}

/// A browser application: an authorization-code client with PKCE.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct BrowserApp {
    /// The OAuth client id.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub client_secret_ref: SecretReference,
    pub origin: String,
    #[serde(deserialize_with = "set")]
    pub redirect_uris: Vec<String>,
    /// The product instance whose audience the application's tokens carry.
    /// Use the `product` name for a single instance. For several instances
    /// of one product, use the instance's name under `audiences`. In that
    /// case, the product name works only if you explicitly assign it to
    /// that instance.
    pub product: String,
    /// Claims the application's tokens carry from the signed-in user.
    #[serde(deserialize_with = "set")]
    pub token_attributes: Vec<String>,
    /// Job IDs defined under `roles` in the sibling `service.yaml`.
    #[serde(deserialize_with = "set")]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<LocalId>"))]
    pub roles: Vec<String>,
    /// Extension user types (ids of `userTypes`) to list beside `RegistryPerson`
    /// in the generated application's `allowedUserTypes`. Sign-in is independent
    /// of this list.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "set"
    )]
    pub user_types: Vec<String>,
    /// A public logo URL, shown on the sign-in page; omitted shows none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::Url>")
    )]
    pub logo_url: Option<String>,
}

/// A session application: the confidential client a session service uses for
/// one kind of sign-in. It reaches several products, renews with a refresh
/// token and states its own sign-out return addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SessionApp {
    /// The OAuth client id.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub client_secret_ref: SecretReference,
    pub origin: String,
    #[serde(deserialize_with = "set")]
    pub redirect_uris: Vec<String>,
    /// Where the issuer may send the browser after sign-out.
    #[serde(deserialize_with = "set")]
    pub post_logout_redirect_uris: Vec<String>,
    /// The 1 to 8 distinct product instances the application's tokens may reach.
    /// Use the `product` name for a single instance. For several instances
    /// of one product, use each instance's name under `audiences`.
    #[serde(deserialize_with = "set")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Vec<registry_platform_yaml::LocalId>")
    )]
    pub products: Vec<String>,
    /// Claims the application's tokens carry from the signed-in user.
    #[serde(deserialize_with = "set")]
    pub token_attributes: Vec<String>,
    /// Job IDs defined under `roles` in the sibling `service.yaml`.
    #[serde(deserialize_with = "set")]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<LocalId>"))]
    pub roles: Vec<String>,
    /// Extension user types (ids of `userTypes`) to list beside `RegistryPerson`
    /// in the generated application's `allowedUserTypes`. Sign-in is independent
    /// of this list.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "set"
    )]
    pub user_types: Vec<String>,
    /// A public logo URL, shown on the sign-in page; omitted shows none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Option<registry_platform_yaml::Url>")
    )]
    pub logo_url: Option<String>,
}

/// The most products one session application reaches.
pub const MAXIMUM_SESSION_PRODUCTS: usize = 8;

/// A Session exchange client: the confidential client a session service uses
/// to exchange an external identity provider's ID token for product tokens.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct SessionExchangeClient {
    /// The OAuth client id at the Registry Stack issuer.
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The external identity provider's exact HTTPS issuer identifier.
    pub identity_provider: String,
    /// The 1 to 8 distinct product instances this sign-in kind reaches.
    /// Use the `product` name for a single instance. For several instances
    /// of one product, use each instance's name under `audiences`.
    #[serde(deserialize_with = "set")]
    #[cfg_attr(
        feature = "schema",
        schemars(with = "Vec<registry_platform_yaml::LocalId>")
    )]
    pub products: Vec<String>,
    /// Job IDs defined under `roles` in the sibling `service.yaml`. Write `[]`
    /// to grant no product scopes.
    #[serde(deserialize_with = "set")]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<LocalId>"))]
    pub roles: Vec<String>,
}

/// A user, with the claims their tokens carry stated explicitly.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct User {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    pub username: String,
    pub email: String,
    pub password_ref: SecretReference,
    /// An extension user type (id of `userTypes`); omitted is `RegistryPerson`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_type: Option<String>,
    /// Claims the user's tokens carry: a string, or a list of strings for a
    /// claim a product declares as a list. Each name and type must be one a
    /// product declares.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub claims: BTreeMap<String, ClaimValue>,
    /// Job IDs defined under `roles` in the sibling `service.yaml`.
    #[serde(deserialize_with = "set")]
    #[cfg_attr(feature = "schema", schemars(with = "Vec<LocalId>"))]
    pub roles: Vec<String>,
}

/// An extension user type: an additional ThunderID user schema.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct UserType {
    #[cfg_attr(feature = "schema", schemars(with = "registry_platform_yaml::LocalId"))]
    pub id: String,
    /// The ThunderID type name users of this type carry.
    pub name: String,
    /// Optional attributes beyond username, email and password. Each is a
    /// string unless a product's identity facts declare it `string-array`.
    #[serde(
        default,
        skip_serializing_if = "Vec::is_empty",
        deserialize_with = "set"
    )]
    pub attributes: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub struct IdentityDeployment {
    pub api_version: String,
    pub kind: String,
    pub organization_unit: OrganizationUnit,
    /// Public service origin for the functions machine door and all Session apps.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_origin: Option<registry_platform_yaml::Url>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub clients: Vec<Client>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub browser_apps: Vec<BrowserApp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_apps: Vec<SessionApp>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub session_exchange_clients: Vec<SessionExchangeClient>,
    /// The audience that the products a person calls from a page may share
    /// (an absolute URI). Omitted: every product keeps its own audience.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub person_audience: Option<String>,
    /// Map local names to absolute audience URIs from product identity facts.
    /// Name each instance of a repeated product and list each URI only once.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub audiences: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub users: Vec<User>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub user_types: Vec<UserType>,
}

impl IdentityDeployment {
    /// The public key files this deployment names, in client order. These
    /// are the only files the generator reads besides the deployment itself
    /// and the facts documents.
    pub fn jwks_files(&self) -> Vec<&str> {
        self.clients
            .iter()
            .map(|client| client.public_jwks_file.as_str())
            .collect()
    }

    /// The environment variables the rendered placeholders name, sorted.
    pub fn required_environment(&self) -> Vec<String> {
        self.secret_references()
            .into_iter()
            .map(|reference| reference.name().to_owned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    }

    fn secret_references(&self) -> Vec<&SecretReference> {
        self.browser_apps
            .iter()
            .map(|app| &app.client_secret_ref)
            .chain(self.session_apps.iter().map(|app| &app.client_secret_ref))
            .chain(self.users.iter().map(|user| &user.password_ref))
            .collect()
    }
}

/// A path relative to the deployment file: `/` separators, no empty,
/// `.` or `..` segment, and not absolute.
pub(crate) fn relative_path(path: &str) -> bool {
    !path.is_empty()
        && path.len() <= 256
        && !path.contains('\\')
        && !path.contains('\0')
        && path
            .split('/')
            .all(|segment| !segment.is_empty() && segment != "." && segment != "..")
}

fn refused(report: registry_platform_yaml::Report) -> ToolingError {
    ToolingError::FileRefused {
        what: "the identity deployment file",
        fix: "Correct the reported members; see the identity deployment format.",
        report: Box::new(report),
    }
}

/// Decode one deployment file through the shared reader without checking it.
/// The generator reads the declared `personAudience` from the result before
/// the checks run, so a refusal of another member never hides it.
pub fn decode(file: &str, bytes: &[u8]) -> Result<Decoded<IdentityDeployment>, ToolingError> {
    let mut hook = registry_platform_config::AuthoredExpressions;
    Reader::new(file)
        .with_hook(&mut hook)
        .decode::<IdentityDeployment>(bytes, &Expect::one(&FORMAT))
        .map_err(refused)
}

/// Check a decoded deployment file for what its types do not enforce.
pub fn check_decoded(
    decoded: Decoded<IdentityDeployment>,
) -> Result<(IdentityDeployment, Document), ToolingError> {
    let Decoded { value, document } = decoded;
    let mut found = check(&document, &value);
    found.extend(crate::identity_facts::template_findings(&document));
    if found.is_empty() {
        return Ok((value, document));
    }
    let mut report = document.warnings();
    for diagnostic in found {
        report.push(diagnostic);
    }
    Err(refused(report))
}

/// Read one deployment file through the shared reader and check what its
/// types do not. Resolves no secret and opens no file it names.
pub fn read(file: &str, bytes: &[u8]) -> Result<(IdentityDeployment, Document), ToolingError> {
    check_decoded(decode(file, bytes)?)
}

/// Refuse an explicit `registry_actor_kind` the products' runtimes do not
/// parse: each refuses a token whose kind is not `human`, `agent` or
/// `service`, whatever profile it is granted.
fn unknown_actor_kind(pointer: &str, error: &mut dyn FnMut(&str, &str, &str, &str)) {
    error(
        &format!("{pointer}/claims/{ACTOR_KIND_CLAIM}"),
        "identity.deployment.unknown-actor-kind",
        "registry_actor_kind is not human, agent or service, so every product would refuse the principal's tokens",
        "State human, agent or service, or remove the claim so the generator derives it.",
    );
}

/// Refuse a unit claim that names no unit of the deployment.
fn unknown_unit(pointer: &str, error: &mut dyn FnMut(&str, &str, &str, &str)) {
    error(
        pointer,
        "identity.deployment.unknown-unit",
        "the ouHandle claim does not name one of the organization unit's units",
        "State the handle of an entry of organizationUnit.units, or remove the claim.",
    );
}

/// The most claims one principal states.
const MAXIMUM_CLAIMS: usize = 16;
/// The most values one list claim holds.
const MAXIMUM_CLAIM_VALUES: usize = 32;
/// The most bytes one claim value holds.
const MAXIMUM_CLAIM_VALUE_BYTES: usize = 512;

/// Check the static claims a user or machine client states, each at its own
/// path: the name, the bounds on the value, each list value stated once, and
/// the single-valued unit and actor kind. Every offending claim is reported;
/// no message repeats a value.
fn check_claims(
    pointer: &str,
    claims: &BTreeMap<String, ClaimValue>,
    error: &mut dyn FnMut(&str, &str, &str, &str),
) {
    const INVALID: &str = "identity.deployment.invalid-claim";
    let bounded = |value: &String| !value.is_empty() && value.len() <= MAXIMUM_CLAIM_VALUE_BYTES;
    if claims.len() > MAXIMUM_CLAIMS {
        error(
            &format!("{pointer}/claims"),
            INVALID,
            "more than 16 claims are stated",
            "State at most 16 claims.",
        );
    }
    for (name, value) in claims {
        let at = format!("{pointer}/claims/{}", escape_pointer_segment(name));
        if !valid_claim_name(name) || protected_attribute(name) {
            error(
                &at,
                INVALID,
                "the claim name is not letters, digits and `_`, or names a protected claim",
                "Use letters, digits and `_`, and not a registry_grant_ name.",
            );
            continue;
        }
        match value {
            ClaimValue::One(one) => {
                if !bounded(one) {
                    error(
                        &at,
                        INVALID,
                        "the claim value is empty or longer than 512 bytes",
                        "State a string of 1 to 512 bytes.",
                    );
                }
            }
            ClaimValue::Many(_) if name == UNIT_CLAIM || name == ACTOR_KIND_CLAIM => error(
                &at,
                "identity.deployment.claim-type",
                "the claim holds one value, so a list is the wrong type",
                "State a single string.",
            ),
            ClaimValue::Many(many) => {
                if many.is_empty() || many.len() > MAXIMUM_CLAIM_VALUES {
                    error(
                        &at,
                        INVALID,
                        "the claim list is empty or holds more than 32 values",
                        "State a list of 1 to 32 strings.",
                    );
                }
                // A product reads a list claim's values as a set, so a
                // repeat adds nothing: refuse it, as a set list is refused.
                let mut seen = BTreeSet::new();
                for (index, member) in many.iter().enumerate() {
                    if !bounded(member) {
                        error(
                            &format!("{at}/{index}"),
                            INVALID,
                            "a list value is empty or longer than 512 bytes",
                            "State each value as a string of 1 to 512 bytes.",
                        );
                    } else if !seen.insert(member) {
                        error(
                            &format!("{at}/{index}"),
                            "identity.deployment.duplicate-claim-value",
                            "the list value repeats an earlier value of the same claim",
                            "List each value once.",
                        );
                    }
                }
            }
        }
    }
}

/// What the browser and session applications share and the checks on it.
struct Application<'a> {
    id: &'a str,
    client_secret_ref: &'a SecretReference,
    origin: &'a str,
    redirect_uris: &'a [String],
    /// Present for a session application, which states its sign-out
    /// return addresses.
    post_logout_redirect_uris: Option<&'a [String]>,
    token_attributes: &'a [String],
    logo_url: Option<&'a str>,
}

fn check_application<'a>(
    pointer: &str,
    app: &Application<'a>,
    client_ids: &mut BTreeSet<&'a str>,
    secret_names: &mut BTreeSet<String>,
    error: &mut dyn FnMut(&str, &str, &str, &str),
) {
    if LocalId::new(app.id.to_owned()).is_err()
        || !valid_client_id(app.id)
        || !client_ids.insert(app.id)
    {
        error(
            &format!("{pointer}/id"),
            "identity.deployment.duplicate-client",
            "a client id is not a client id, or repeats an earlier client, browser application or session application",
            "Give each client, browser application and session application its own id.",
        );
    }
    if app.client_secret_ref.provider() != SecretProvider::Environment
        || !secret_names.insert(app.client_secret_ref.name().to_owned())
    {
        let (code, message) = if app.client_secret_ref.provider() != SecretProvider::Environment {
            (
                "identity.deployment.environment-secret-only",
                "the secret reference does not name an environment variable",
            )
        } else {
            (
                "identity.deployment.duplicate-secret",
                "the secret reference repeats another secret's environment variable",
            )
        };
        error(
            &format!("{pointer}/clientSecretRef"),
            code,
            message,
            "Write secret:env/NAME with a variable no other secret uses.",
        );
    }
    let https = |value: &str| {
        url::Url::parse(value).is_ok_and(|url| {
            url.scheme() == "https"
                && url.host_str().is_some()
                && url.username().is_empty()
                && url.password().is_none()
                && url.fragment().is_none()
        })
    };
    let addresses =
        |list: &[String]| !list.is_empty() && list.len() <= 8 && list.iter().all(|uri| https(uri));
    if !https(app.origin)
        || !addresses(app.redirect_uris)
        || app
            .post_logout_redirect_uris
            .is_some_and(|list| !addresses(list))
        || app.logo_url.is_some_and(|logo| !https(logo))
    {
        error(
            pointer,
            "identity.deployment.invalid-origin",
            "the origin, a redirect URI, a sign-out return address or the logo is not https, or 1 to 8 redirect URIs (and sign-out return addresses for a session application) are not stated",
            "Use https URLs without user information or a fragment.",
        );
    }
    if app.token_attributes.is_empty()
        || app.token_attributes.len() > 16
        || app
            .token_attributes
            .iter()
            .any(|name| !valid_claim_name(name) || protected_attribute(name))
        || app.token_attributes.iter().collect::<BTreeSet<_>>().len() != app.token_attributes.len()
    {
        error(
            &format!("{pointer}/tokenAttributes"),
            "identity.deployment.invalid-claim",
            "the token attributes are empty, more than 16, repeated, invalid, or protected",
            "List 1 to 16 distinct claim names.",
        );
    }
}

fn check(document: &Document, deployment: &IdentityDeployment) -> Vec<Diagnostic> {
    let mut found = Vec::new();
    let mut names_by_audience = BTreeMap::new();
    for (name, audience) in &deployment.audiences {
        let other = names_by_audience.insert(audience, name);
        let at = if LocalId::new(name).is_err() {
            Document::diagnostic_at_key
        } else if !crate::validate::valid_resource_uri(audience) || other.is_some() {
            Document::diagnostic_at_value
        } else {
            continue;
        };
        let mut diagnostic = at(
            document,
            Severity::Error,
            "identity.deployment.invalid-audiences",
            &format!("/audiences/{}", escape_pointer_segment(name)),
            "an audiences entry is not a local identifier naming an absolute URI, or two names give one audience",
            "Write each entry as name: audience, with the audience the product's identity facts state, and each audience once.",
        );
        if let Some(other) = other {
            document.add_related_value(
                &mut diagnostic,
                &format!("/audiences/{}", escape_pointer_segment(other)),
                "the same audience is named here",
            );
        }
        found.push(diagnostic);
    }
    let mut error = |pointer: &str, code: &str, message: &str, action: &str| {
        found.push(document.diagnostic_at_value(Severity::Error, code, pointer, message, action));
    };
    let unit = &deployment.organization_unit;
    if let Some(origin) = &deployment.public_origin {
        if !crate::function_caller::is_origin(origin.as_str())
            || !crate::identity_facts::https_url(origin.as_str())
        {
            error(
                "/publicOrigin",
                "identity.deployment.invalid-public-origin",
                "publicOrigin must be an HTTPS origin",
                "Write the service's HTTPS scheme, host and optional port.",
            );
        }
        for (index, app) in deployment.session_apps.iter().enumerate() {
            if url::Url::parse(origin.as_str()).ok() != url::Url::parse(&app.origin).ok() {
                error(
                    &format!("/sessionApps/{index}/origin"),
                    "identity.deployment.public-origin-mismatch",
                    "the session app origin differs from publicOrigin",
                    "Use the same service origin for this app and publicOrigin.",
                );
            }
        }
    }
    if LocalId::new(unit.handle.clone()).is_err() || unit.name.is_empty() || unit.name.len() > 128 {
        error(
            "/organizationUnit",
            "identity.deployment.invalid-organization-unit",
            "the organization unit handle is not a local identifier, or its name is empty or too long",
            "Write a handle of lowercase letters, digits, `-` and `_`, and a name of at most 128 bytes.",
        );
    }
    if deployment
        .person_audience
        .as_deref()
        .is_some_and(|audience| !crate::validate::valid_resource_uri(audience))
    {
        error(
            "/personAudience",
            "identity.person-audience.invalid",
            "personAudience is not an absolute URI",
            "Write an absolute URI such as urn:registry:person.",
        );
    }
    if deployment.public_origin.is_none()
        && deployment.clients.is_empty()
        && deployment.browser_apps.is_empty()
        && deployment.session_apps.is_empty()
        && deployment.session_exchange_clients.is_empty()
    {
        error(
            "/clients",
            "identity.deployment.no-principals",
            "the file states no client, browser application, session application or session exchange client",
            "State at least one client, browser application, session application or session exchange client.",
        );
    }
    if deployment.clients.len() > MAXIMUM_PRINCIPALS
        || deployment.browser_apps.len() > MAXIMUM_PRINCIPALS
        || deployment.session_apps.len() > MAXIMUM_PRINCIPALS
        || deployment.session_exchange_clients.len() > MAXIMUM_PRINCIPALS
        || deployment.users.len() > MAXIMUM_PRINCIPALS
    {
        error(
            "/clients",
            "identity.deployment.too-many",
            "more than 256 clients, browser applications, session applications, session exchange clients or users are stated",
            "State at most 256 of each.",
        );
    }
    if !deployment.users.is_empty()
        && deployment.browser_apps.is_empty()
        && deployment.session_apps.is_empty()
    {
        error(
            "/users",
            "identity.deployment.users-need-an-app",
            "users are stated but no browser or session application lets them sign in",
            "State a browser or session application, or remove the users.",
        );
    }

    let mut unit_handles = BTreeSet::new();
    let mut unit_names = BTreeSet::new();
    if unit.units.len() > MAXIMUM_UNITS {
        error(
            "/organizationUnit/units",
            "identity.deployment.invalid-unit",
            "more than 256 child units are stated",
            "State at most 256 units.",
        );
    }
    for (index, child) in unit.units.iter().enumerate() {
        let pointer = format!("/organizationUnit/units/{index}");
        if !valid_unit_handle(&child.handle)
            || child.handle == DEFAULT_OU_HANDLE
            || child.handle == unit.handle
            || !unit_handles.insert(child.handle.as_str())
        {
            error(
                &pointer,
                "identity.deployment.invalid-unit",
                "a unit handle is not 1 to 64 ASCII letters, digits, `-`, `_` or `.`, repeats another unit's, or equals the deployment unit's handle or `default`",
                "Give each unit its own handle, different from the deployment unit's handle and from `default`.",
            );
        } else if child
            .name
            .as_deref()
            .is_some_and(|name| name.is_empty() || name.len() > 100)
            || !unit_names.insert(child.name_or_handle())
        {
            error(
                &pointer,
                "identity.deployment.invalid-unit",
                "a unit name is empty, longer than 100 bytes, or repeats another unit's name",
                "Give each unit its own name of 1 to 100 bytes, or omit it to use the handle.",
            );
        }
    }
    // A list unit is refused as the wrong type by `check_claims`.
    let places = |claim: Option<&ClaimValue>| match claim {
        Some(ClaimValue::One(value)) => !unit_handles.contains(value.as_str()),
        Some(ClaimValue::Many(_)) | None => false,
    };

    let mut client_ids = BTreeSet::new();
    let check_roles =
        |pointer: &str, roles: &[String], found: &mut dyn FnMut(&str, &str, &str, &str)| {
            if roles.is_empty() || roles.len() > MAXIMUM_ROLES {
                found(
                    &format!("{pointer}/roles"),
                    "identity.deployment.no-roles",
                    "a principal must hold between 1 and 16 roles",
                    "Assign roles defined in service.yaml.",
                );
            }
            for (index, role) in roles.iter().enumerate() {
                if LocalId::new(role.clone()).is_err() {
                    found(
                        &format!("{pointer}/roles/{index}"),
                        "identity.deployment.invalid-role",
                        "the role is not a local identifier",
                        "List each role defined in service.yaml once.",
                    );
                }
            }
        };
    for (index, client) in deployment.clients.iter().enumerate() {
        let pointer = format!("/clients/{index}");
        if LocalId::new(client.id.clone()).is_err()
            || !valid_client_id(&client.id)
            || !client_ids.insert(client.id.as_str())
        {
            error(
                &format!("{pointer}/id"),
                "identity.deployment.duplicate-client",
                "a client id is not a client id, or repeats an earlier client or browser application",
                "Give each client and browser application its own id.",
            );
        }
        if !relative_path(&client.public_jwks_file) {
            error(
                &format!("{pointer}/publicJwksFile"),
                "identity.deployment.invalid-path",
                "the key file path is not a relative path inside the deployment directory",
                "Write a path relative to this file, with `/` separators and no `..`.",
            );
        }
        if client.coordinator_project.is_none() || !client.roles.is_empty() {
            check_roles(&pointer, &client.roles, &mut error);
        }
        check_claims(&pointer, &client.claims, &mut error);
        if let Some(ClaimValue::One(kind)) = client.claims.get(ACTOR_KIND_CLAIM) {
            if ActorKind::parse(kind).is_none() {
                unknown_actor_kind(&pointer, &mut error);
            }
        }
        if places(client.claims.get(UNIT_CLAIM)) {
            unknown_unit(&format!("{pointer}/claims/{UNIT_CLAIM}"), &mut error);
        }
    }
    let mut secret_names = BTreeSet::new();
    for (index, app) in deployment.browser_apps.iter().enumerate() {
        let pointer = format!("/browserApps/{index}");
        check_application(
            &pointer,
            &Application {
                id: &app.id,
                client_secret_ref: &app.client_secret_ref,
                origin: &app.origin,
                redirect_uris: &app.redirect_uris,
                post_logout_redirect_uris: None,
                token_attributes: &app.token_attributes,
                logo_url: app.logo_url.as_deref(),
            },
            &mut client_ids,
            &mut secret_names,
            &mut error,
        );
        check_roles(&pointer, &app.roles, &mut error);
    }
    for (index, app) in deployment.session_apps.iter().enumerate() {
        let pointer = format!("/sessionApps/{index}");
        check_application(
            &pointer,
            &Application {
                id: &app.id,
                client_secret_ref: &app.client_secret_ref,
                origin: &app.origin,
                redirect_uris: &app.redirect_uris,
                post_logout_redirect_uris: Some(&app.post_logout_redirect_uris),
                token_attributes: &app.token_attributes,
                logo_url: app.logo_url.as_deref(),
            },
            &mut client_ids,
            &mut secret_names,
            &mut error,
        );
        if app.products.is_empty()
            || app.products.len() > MAXIMUM_SESSION_PRODUCTS
            || app
                .products
                .iter()
                .any(|product| LocalId::new(product.clone()).is_err())
        {
            error(
                &format!("{pointer}/products"),
                "identity.deployment.invalid-products",
                "a session application lists no product, more than 8, or a name that is not a local identifier",
                PRODUCTS_ACTION,
            );
        }
        check_roles(&pointer, &app.roles, &mut error);
    }
    for (index, client) in deployment.session_exchange_clients.iter().enumerate() {
        let pointer = format!("/sessionExchangeClients/{index}");
        if LocalId::new(client.id.clone()).is_err()
            || !valid_client_id(&client.id)
            || !client_ids.insert(client.id.as_str())
        {
            error(
                &format!("{pointer}/id"),
                "identity.deployment.duplicate-client",
                "a client id is not a client id, or repeats an earlier client, browser application, session application or session exchange client",
                "Give each client, browser application, session application and session exchange client its own id.",
            );
        }
        if !crate::identity_facts::https_url(&client.identity_provider) {
            error(
                &format!("{pointer}/identityProvider"),
                "identity.deployment.invalid-identity-provider",
                "the identity provider is not an HTTPS issuer identifier",
                "Write the provider's exact HTTPS issuer URL without user information, a query or a fragment.",
            );
        }
        if client.products.is_empty()
            || client.products.len() > MAXIMUM_SESSION_PRODUCTS
            || client
                .products
                .iter()
                .any(|product| LocalId::new(product.clone()).is_err())
        {
            error(
                &format!("{pointer}/products"),
                "identity.deployment.invalid-products",
                "a session exchange client lists no product, more than 8, or a name that is not a local identifier",
                PRODUCTS_ACTION,
            );
        }
        if client.roles.len() > MAXIMUM_ROLES {
            error(
                &format!("{pointer}/roles"),
                "identity.deployment.no-roles",
                "a session exchange client must hold between 0 and 16 roles",
                "List at most 16 roles defined in service.yaml, or write [] to grant no product scopes.",
            );
        }
        for (role_index, role) in client.roles.iter().enumerate() {
            if LocalId::new(role.clone()).is_err() {
                error(
                    &format!("{pointer}/roles/{role_index}"),
                    "identity.deployment.invalid-role",
                    "the role is not a local identifier",
                    "List each role defined in service.yaml once.",
                );
            }
        }
    }
    let mut usernames = BTreeSet::new();
    let mut emails = BTreeSet::new();
    let mut user_ids = BTreeSet::new();
    for (index, user) in deployment.users.iter().enumerate() {
        let pointer = format!("/users/{index}");
        if LocalId::new(user.id.clone()).is_err() || !user_ids.insert(user.id.as_str()) {
            error(
                &format!("{pointer}/id"),
                "identity.deployment.invalid-user",
                "the user id is not a local identifier, or repeats an earlier user",
                "Give each user its own id of lowercase letters, digits, `-` and `_`.",
            );
        }
        if user.username.is_empty()
            || user.username.len() > 64
            || !user
                .username
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
            || !usernames.insert(user.username.as_str())
        {
            error(
                &format!("{pointer}/username"),
                "identity.deployment.invalid-user",
                "the username is not 1 to 64 lowercase letters, digits or `-`, or repeats an earlier user",
                "Give each user its own username.",
            );
        }
        let valid_email = user.email.len() <= 128
            && user.email.split_once('@').is_some_and(|(local, domain)| {
                !local.is_empty()
                    && !domain.contains('@')
                    && domain.contains('.')
                    && !domain.starts_with('.')
                    && !domain.ends_with('.')
            })
            && !user.email.bytes().any(|byte| byte.is_ascii_whitespace());
        if !valid_email || !emails.insert(user.email.as_str()) {
            error(
                &format!("{pointer}/email"),
                "identity.deployment.invalid-email",
                "the email is not an address, or repeats an earlier user's",
                "Give each user their own address.",
            );
        }
        if user.password_ref.provider() != SecretProvider::Environment
            || !secret_names.insert(user.password_ref.name().to_owned())
        {
            let (code, message) = if user.password_ref.provider() != SecretProvider::Environment {
                (
                    "identity.deployment.environment-secret-only",
                    "the secret reference does not name an environment variable",
                )
            } else {
                (
                    "identity.deployment.duplicate-secret",
                    "the secret reference repeats another secret's environment variable",
                )
            };
            error(
                &format!("{pointer}/passwordRef"),
                code,
                message,
                "Write secret:env/NAME with a variable no other secret uses.",
            );
        }
        check_claims(&pointer, &user.claims, &mut error);
        if let Some(ClaimValue::One(kind)) = user.claims.get(ACTOR_KIND_CLAIM) {
            if ActorKind::parse(kind).is_none() {
                unknown_actor_kind(&pointer, &mut error);
            }
        }
        if places(user.claims.get(UNIT_CLAIM)) {
            unknown_unit(&format!("{pointer}/claims/{UNIT_CLAIM}"), &mut error);
        }
        check_roles(&pointer, &user.roles, &mut error);
    }
    let mut type_ids = BTreeSet::new();
    let mut type_names = BTreeSet::from(["RegistryPerson"]);
    for (index, user_type) in deployment.user_types.iter().enumerate() {
        let pointer = format!("/userTypes/{index}");
        if LocalId::new(user_type.id.clone()).is_err()
            || !type_ids.insert(user_type.id.as_str())
            || user_type.name.is_empty()
            || user_type.name.len() > 64
            || !user_type
                .name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric())
            || !type_names.insert(user_type.name.as_str())
            || user_type.attributes.len() > 16
            || user_type.attributes.iter().any(|name| {
                !valid_claim_name(name) || protected_attribute(name) || name == UNIT_CLAIM
            })
        {
            error(
                &pointer,
                "identity.deployment.invalid-user-type",
                "a user type id or name is invalid or repeated, or its attributes are invalid or name the unit claim",
                "Give each type a local id and a distinct alphanumeric name, with at most 16 attributes that do not include ouHandle.",
            );
        }
    }
    for (index, app) in deployment.browser_apps.iter().enumerate() {
        if app
            .user_types
            .iter()
            .any(|id| !type_ids.contains(id.as_str()))
        {
            error(
                &format!("/browserApps/{index}/userTypes"),
                "identity.deployment.unknown-user-type",
                "an application admits a user type that userTypes does not state",
                "Name the id of an entry of userTypes.",
            );
        }
    }
    for (index, app) in deployment.session_apps.iter().enumerate() {
        if app
            .user_types
            .iter()
            .any(|id| !type_ids.contains(id.as_str()))
        {
            error(
                &format!("/sessionApps/{index}/userTypes"),
                "identity.deployment.unknown-user-type",
                "an application admits a user type that userTypes does not state",
                "Name the id of an entry of userTypes.",
            );
        }
    }
    for (index, user) in deployment.users.iter().enumerate() {
        if user
            .user_type
            .as_deref()
            .is_some_and(|id| !type_ids.contains(id))
        {
            error(
                &format!("/users/{index}/userType"),
                "identity.deployment.unknown-user-type",
                "a user has a type that userTypes does not state",
                "Name the id of an entry of userTypes.",
            );
        }
    }
    found
}

#[cfg(test)]
pub(crate) mod tests {
    include!("identity_deployment_tests.rs");
}
