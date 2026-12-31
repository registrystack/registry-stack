// SPDX-License-Identifier: Apache-2.0
//! The rules a decoded runtime file must keep, which startup and the offline
//! check both apply. `problems` needs no secret, package or service file.

use super::RuntimeConfig;
use crate::{db::Refusal, Error, Permission};
use registry_platform_config::{
    describe_secret_reason,
    identity_facts::ActorKind,
    service_roles::{assign_roles, ServiceRoles},
    ConfigBlockError, ConfigBlockErrorKind, DatabaseTransport, DeclaredActorKind,
    DevelopmentWitness, JwksSource, RuntimeFileCheck, SecretError, TlsTermination,
};
use registry_platform_yaml::Diagnostic;

/// One broken rule. The message names the member and never repeats its value.
pub(super) struct Problem {
    /// What startup answers.
    error: Error,
    pointer: String,
    code: &'static str,
    message: String,
    action: &'static str,
}

impl Problem {
    fn new(
        error: Error,
        pointer: impl Into<String>,
        code: &'static str,
        message: &str,
        action: &'static str,
    ) -> Self {
        Self {
            error,
            pointer: pointer.into(),
            code,
            message: message.to_owned(),
            action,
        }
    }

    /// What startup answers, and the reason it prints to the operator.
    pub(super) fn refusal(self) -> (Error, Diagnostic) {
        let mut reason = Diagnostic::error(self.code, self.pointer, self.message, self.action);
        reason.artifact = Some(super::ENVELOPE.kind.to_owned());
        (self.error, reason)
    }

    /// The setting `field` names a secret or a document that cannot be read.
    /// The words repeat neither the reference nor a value.
    pub(super) fn secret(field: &str, error: &SecretError) -> Self {
        let reason = describe_secret_reason(field, error);
        Self::content(field, &reason, error.suggested_action())
    }

    /// Flow can read what the setting `field` names, and cannot use it.
    /// `message` must not repeat a value, not even in part.
    pub(super) fn content(field: &str, message: &str, action: &'static str) -> Self {
        let pointer = format!("/{}", field.replace('.', "/"));
        let code = "flow.runtime.secret-unusable";
        Self::new(Error::Invalid, pointer, code, message, action)
    }

    /// The two database addresses lead to different places.
    pub(super) fn other_database() -> Self {
        Self::new(
            Error::Incompatible,
            "/database/migrationUrlRef",
            "flow.runtime.other-database",
            "database.migrationUrlRef leads to another server or database than database.runtimeUrlRef",
            "Store the same host, port and database name in both addresses. Only the login differs.",
        )
    }

    /// The address is complete, and a start still cannot use its database.
    pub(super) fn database(migration: bool, found: Refusal) -> Self {
        let name = if migration {
            "migrationUrlRef"
        } else {
            "runtimeUrlRef"
        };
        let (reason, action) = match found {
            Refusal::Unreachable => (
                "the database server cannot be reached",
                "Check that the server runs, that the address has the right host and port, and that this machine may connect to it.",
            ),
            Refusal::Login => (
                "the database refuses the login",
                "Check the user and the password. The server must also permit this user to connect from this machine.",
            ),
            Refusal::NoDatabase => (
                "the server has no database of this name",
                "Create the database, or correct its name in the address.",
            ),
            Refusal::Certificate => (
                "the certificate of the database server does not fit",
                "The server must offer TLS with a certificate for the host in the address. If a private authority signed it, name that authority in database.caBundleRef.",
            ),
            Refusal::NoTables => (
                "the database has no tables of Flow yet",
                "Run migrate with the same files, then start again.",
            ),
        };
        let error = if found == Refusal::NoTables {
            Error::Incompatible
        } else {
            Error::Unavailable
        };
        Self::new(
            error,
            format!("/database/{name}"),
            "flow.runtime.database-unusable",
            &format!("database.{name}: {reason}"),
            action,
        )
    }

    fn block(error: &ConfigBlockError) -> Self {
        let (code, action) = match error.kind() {
            ConfigBlockErrorKind::RelativePath => (
                "flow.runtime.relative-path",
                "Write the path as an absolute path without `.` or `..` segments.",
            ),
            ConfigBlockErrorKind::NoSecretProvider => (
                "flow.runtime.no-secret-provider",
                "Enable secretProviders.file, secretProviders.environment, or both.",
            ),
            ConfigBlockErrorKind::InvalidSecretReference => (
                "flow.runtime.invalid-secret-reference",
                "Write the reference as secret:env/NAME or secret:file/name.",
            ),
            ConfigBlockErrorKind::SecretProviderDisabled => (
                "flow.runtime.secret-provider-disabled",
                "Enable the provider the reference names under secretProviders, or reference an enabled one.",
            ),
            ConfigBlockErrorKind::InvalidDigest => (
                "flow.runtime.invalid-digest",
                "Write the approved sha256: digest of the package.",
            ),
            _ => (
                "flow.runtime.invalid-value",
                "Correct the member as the message describes.",
            ),
        };
        Self {
            error: Error::Invalid,
            pointer: format!("/{}", error.field().replace('.', "/")),
            code,
            message: error.to_string(),
            action,
        }
    }
}

fn key(name: &str) -> String {
    name.replace('~', "~0").replace('/', "~1")
}

/// Every rule `config` breaks, in the order startup meets them.
pub(super) fn problems(
    config: &RuntimeConfig,
    development: Option<&DevelopmentWitness>,
) -> Vec<Problem> {
    let secrets = &config.secret_providers;
    let mut found: Vec<Problem> = [
        secrets.check(),
        config.audit.check(secrets),
        config.package.check(),
        config.authentication.oidc.check("authentication"),
    ]
    .into_iter()
    .chain(
        config
            .database
            .references()
            .into_iter()
            .map(|(field, reference)| secrets.check_reference(field, reference)),
    )
    .filter_map(Result::err)
    .map(|error| Problem::block(&error))
    .collect();

    if config.package.expected_digest.is_none() {
        found.push(Problem::new(
            Error::Invalid,
            "/package",
            "flow.runtime.package-not-pinned",
            "package.expectedDigest is required",
            "Write the approved sha256: digest of the package.",
        ));
    }
    if let Some(context) = &config.authentication.call_context {
        let field = "authentication.callContext.jwksSource.documentRef";
        if let Err(error) = secrets.check_reference(field, context.document_ref().as_str()) {
            found.push(Problem::block(&error));
        }
    }
    match &config.authentication.oidc.jwks_source {
        JwksSource::Static { document_ref } => {
            let field = "authentication.jwksSource.documentRef";
            if let Err(error) = secrets.check_reference(field, document_ref) {
                found.push(Problem::block(&error));
            }
        }
        _ => found.push(Problem::new(
            Error::Incompatible,
            "/authentication/jwksSource/type",
            "flow.runtime.key-source-not-static",
            "authentication.jwksSource must be static",
            "Write type: static, and name the key set with documentRef.",
        )),
    }
    if development.is_none() && config.database.runtime_url_ref == config.database.migration_url_ref
    {
        found.push(Problem::new(
            Error::Denied,
            "/database/migrationUrlRef",
            "flow.runtime.separate-database-roles",
            "production requires separate runtime and migration roles",
            "Reference a different login for migration and apply. Give the service only its runtime credential.",
        ));
    }
    // Without a witness the loader has already answered for a transport that
    // only development permits.
    match config.database.declared_transport(development) {
        Ok(DatabaseTransport::PrivateNetworkPlaintext) => found.push(Problem::new(
            Error::Incompatible,
            "/database/transport",
            "flow.runtime.database-transport",
            "database.transport must be loopback-plaintext or verified-tls",
            "Write loopback-plaintext for a database on this machine, or verified-tls.",
        )),
        Ok(DatabaseTransport::LoopbackPlaintext) if config.database.ca_bundle_ref.is_some() => {
            found.push(Problem::new(
                Error::Incompatible,
                "/database/caBundleRef",
                "flow.runtime.unused-ca-bundle",
                "database.caBundleRef has no effect under loopback-plaintext",
                "Remove caBundleRef, or write transport: verified-tls.",
            ));
        }
        _ => {}
    }
    for (pointer, path) in [
        ("/service", &config.service),
        ("/auditFile", &config.audit_file),
    ] {
        if !path.is_absolute()
            || path
                .components()
                .any(|part| matches!(part, std::path::Component::ParentDir))
        {
            found.push(Problem::new(
                Error::Invalid,
                pointer,
                "flow.runtime.relative-path",
                &format!("{} must be an absolute path", &pointer[1..]),
                "Write the absolute path without parent directory segments.",
            ));
        }
    }
    if development.is_none()
        && config.listener.tls_termination == TlsTermination::DevelopmentLoopback
    {
        found.push(Problem::new(
            Error::Incompatible,
            "/listener/tlsTermination",
            "flow.posture.development-loopback",
            "development-loopback requires development posture",
            "Use operator-controlled-upstream behind a TLS terminator or loopback-plaintext behind a local proxy.",
        ));
    }
    if !config.listener.is_valid()
        || (development.is_some() && !config.listener.bind.ip().is_loopback())
    {
        found.push(Problem::new(
            Error::Invalid,
            "/listener/bind",
            if development.is_some() { "flow.runtime.listener-not-loopback" } else { "flow.runtime.invalid-listener" },
            "listener.bind is incompatible with the posture, TLS termination or network exposure",
            "Use loopback in development. In production, bind to loopback or use a private listener behind operator-controlled upstream TLS.",
        ));
    }
    if config.maximum_delay_seconds.get() <= config.sweep_seconds.get() {
        found.push(Problem::new(
            Error::Invalid,
            "/maximumDelaySeconds",
            "flow.runtime.delay-within-sweep",
            "maximumDelaySeconds must be more than sweepSeconds",
            "Raise maximumDelaySeconds, or lower sweepSeconds.",
        ));
    }
    let kinds = &config.authentication;
    if kinds.actor_kind.is_some() && kinds.client_actor_kinds.is_some() {
        found.push(Problem::new(
            Error::Invalid,
            "/authentication/clientActorKinds",
            "platform.oidc.actor-kind-twice",
            "actorKind and clientActorKinds are both written",
            "Declare one kind for the whole issuer with actorKind, or one per client with clientActorKinds.",
        ));
    }
    let clients = kinds.client_actor_kinds.iter().flat_map(|k| &k.get().0);
    let declared = kinds
        .actor_kind
        .iter()
        .map(|kind| ("/authentication/actorKind".to_owned(), kind.get().0))
        .chain(clients.clone().map(|(client, kind)| {
            let client = key(client.as_str());
            (format!("/authentication/clientActorKinds/{client}"), *kind)
        }));
    for (pointer, kind) in declared {
        if kind != DeclaredActorKind::Service {
            found.push(Problem::new(
                Error::Denied,
                pointer,
                "flow.runtime.caller-not-service",
                "only a service may call Flow",
                "Write service, or remove the declaration.",
            ));
        }
    }
    for (client, _) in clients.filter(|(client, _)| !config.clients.contains_key(*client)) {
        found.push(Problem::new(
            Error::Denied,
            format!("/authentication/clientActorKinds/{}", key(client.as_str())),
            "platform.oidc.actor-kind-for-unadmitted-client",
            "clientActorKinds names a client this entry does not admit",
            "Name only clients listed under clients, or add the client there.",
        ));
    }
    if config.clients.is_empty() {
        found.push(Problem::new(
            Error::Invalid,
            "/clients",
            "flow.runtime.no-client",
            "clients must name at least one client",
            "Name each client that may call this runtime.",
        ));
    }
    for (client, grant) in &config.clients {
        if !registry_platform_config::identity_facts::valid_client_id(client.as_str()) {
            found.push(Problem::new(
                Error::Denied,
                "/clients",
                "flow.runtime.invalid-client",
                "a client identifier is invalid or unrestricted",
                "Name the exact client identifier accepted from the issuer.",
            ));
        }
        if grant.may_name_person && config.authentication.call_context.is_none() {
            found.push(Problem::new(
                Error::Invalid,
                format!("/clients/{}/mayNamePerson", key(client.as_str())),
                "flow.runtime.person-without-call-context",
                "a client can name a person only in a verified call context",
                "Add authentication.callContext with Session's origin and public keys, or remove mayNamePerson.",
            ));
        }
        if grant.page_calls && config.authentication.call_context.is_none() {
            found.push(Problem::new(
                Error::Invalid,
                format!("/clients/{}/pageCalls", key(client.as_str())),
                "flow.runtime.page-without-call-context",
                "a page call proves its person only in a verified call context",
                "Add authentication.callContext with Session's origin and public keys, or remove pageCalls.",
            ));
        }
        let page = [
            Permission::Start,
            Permission::ReadOwn,
            Permission::ReadResult,
        ];
        if grant.page_calls && !grant.scopes.values().all(|p| page.contains(p)) {
            found.push(Problem::new(
                Error::Denied,
                format!("/clients/{}/scopes", key(client.as_str())),
                "flow.runtime.page-permission",
                "a client with pageCalls has a permission that no page may use",
                "Leave only start, read-own and read-result. Give other permissions to a client of their own.",
            ));
        }
        if grant.page_calls && grant.role.is_some() {
            found.push(Problem::new(
                Error::Denied,
                format!("/clients/{}/role", key(client.as_str())),
                "flow.runtime.page-role",
                "This role has no effect",
                "Remove it. For a client with pageCalls only the roles of the person count.",
            ));
        }
        if !grant.page_calls && grant.role.is_none() {
            found.push(Problem::new(
                Error::Denied,
                format!("/clients/{}", key(client.as_str())),
                "flow.runtime.no-role",
                "a client has no role",
                "Name a role of the service file, or write pageCalls: true for the client of Session.",
            ));
        }
        if grant.scopes.is_empty() {
            found.push(Problem::new(
                Error::Denied,
                format!("/clients/{}/scopes", key(client.as_str())),
                "flow.runtime.no-scope",
                "a client's scopes must hold at least one scope",
                "Give the client a scope and the permission it carries, or remove the client.",
            ));
        } else if grant
            .scopes
            .keys()
            .any(|scope| !registry_platform_config::identity_facts::valid_scope(scope.as_str()))
        {
            found.push(Problem::new(
                Error::Denied,
                format!("/clients/{}/scopes", key(client.as_str())),
                "flow.runtime.invalid-scope",
                "a permission requires one exact OAuth scope",
                "Write each scope separately without whitespace or wildcards.",
            ));
        }
    }
    found
}

/// The first client whose role in the service file does not let it call Flow.
pub(super) fn role_problem(config: &RuntimeConfig, roles: &ServiceRoles) -> Option<Problem> {
    config.clients.iter().find_map(|(client, grant)| {
        let role = grant.role.as_ref()?.to_string();
        let (message, action) = match assign_roles(roles, std::slice::from_ref(&role)) {
            Err(_not_in_the_file) => (
                format!("the service file has no role {role}"),
                "Write a role of the service file, or add the role there.",
            ),
            Ok(assigned) if assigned.actor_kind != ActorKind::Service => (
                format!("this client is a program, and the role {role} is not for programs"),
                "Write a role with actorKind: service. For the client of Session write pageCalls: true, and no role.",
            ),
            Ok(assigned) if assigned.profiles.get("flow").is_none_or(|p| p.is_empty()) => (
                format!("the role {role} has no access profile for Flow"),
                "Give the role a profile for flow under accessProfiles in the service file, or write a role that has one.",
            ),
            Ok(_) => return None,
        };
        Some(Problem::new(
            Error::Denied,
            format!("/clients/{}/role", key(client.as_str())),
            "flow.runtime.client-role",
            &message,
            action,
        ))
    })
}

/// [`role_problem`] for a file read offline.
pub fn check_roles(
    file: &RuntimeFileCheck<RuntimeConfig>,
    roles: &ServiceRoles,
) -> Option<Diagnostic> {
    let problem = role_problem(&file.loaded.as_ref()?.config, roles)?;
    (!file.defers(&problem.pointer)).then(|| located(file, problem))
}

/// The same rules over a file read offline, each finding at its member. A
/// member whose value the deployment still has to fill is left out.
pub fn check(file: &RuntimeFileCheck<RuntimeConfig>) -> Vec<Diagnostic> {
    let Some(loaded) = &file.loaded else {
        return Vec::new();
    };
    problems(&loaded.config, loaded.development.as_ref())
        .into_iter()
        .filter(|problem| !file.defers(&problem.pointer))
        .map(|problem| located(file, problem))
        .collect()
}

fn located(file: &RuntimeFileCheck<RuntimeConfig>, problem: Problem) -> Diagnostic {
    file.error_at(
        super::ENVELOPE.kind,
        problem.code,
        &problem.pointer,
        problem.message,
        problem.action,
    )
}
