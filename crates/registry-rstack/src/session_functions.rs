// SPDX-License-Identifier: Apache-2.0

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::io::Read;
use std::net::SocketAddr;
use std::path::Path;

use registry_platform_config::identity_facts::{valid_resource_uri, valid_scope, ActorKind};
use registry_platform_config::service_authoring::{ReviewToolFailure, ReviewToolOutput};
use registry_platform_config::service_compiler::{
    self, CompiledCallers, CompiledFunction, CompiledServiceIdentity, PageCallers, ProductRef,
    ServicePlan, WebhookCaller,
};
use registry_platform_config::service_roles::{roles_from_document, ServiceRoles};
use registry_platform_config::session_functions::{
    clean_prefix, page_gateway_route_name, prefix_holds, FunctionCallers, FunctionStream,
    FunctionWebhook, MachineCaller, PageCaller, PageMatch, PassCaps, ProductModule, PublicCaller,
    ResourceUri, ServiceAuthority, ServiceCallsPerPerson, ServiceIdentity, SessionFunction,
    SessionFunctionsBlock, SessionModule, SessionView, WebhookDelivery, FUNCTIONS_PREFIX,
    MACHINE_FUNCTIONS_PREFIX, RELEASE_PATH, SESSION_PREFIX, SESSION_RUNTIME_FORMAT,
    WEBHOOK_FUNCTIONS_PREFIX,
};
use registry_platform_config::{AuthoredExpressions, SecretProvider, SecretReference};
use registry_platform_yaml::{
    escape_pointer_segment, BoundedU32, Diagnostic, Digest, Document, Expect, ExternalId,
    FormatSpec, LocalId, Reader, Related, RemovedKey, Report, Severity, UniqueList,
};
use registry_thunderid_tooling::identity_generate::session_receipt::{
    self, ClientKind, FunctionBindings, SessionIdentityReceipt,
};
use serde_json::Value;

use crate::cli::public_functions::{self, PublicFunction};
use crate::cli::{refuse_service, write_stdout, CliFailure, ReportFormat};

pub(super) const MAXIMUM_INPUT_BYTES: u64 = 1024 * 1024;

// The generator reads only a projection of the runtime file. Apply Session's
// retired-key rules before that projection so removed members are refused.
const SESSION_INPUT_FORMAT: FormatSpec<'static> = FormatSpec {
    removed_keys: &[
        RemovedKey {
            pointer: "/functions/entries/*/callers/coordinator",
            replacement:
                "Coordinator is retired. Keep existing cases on their original installation.",
        },
        RemovedKey {
            pointer: "/modules/*/sourcePair",
            replacement: "Configure sourceReads on the Casework module.",
        },
        RemovedKey {
            pointer: "/senderListener",
            replacement:
                "Remove this listener and configure sourceReads with a reviewCheckListener.",
        },
        RemovedKey {
            pointer: "/gateway/service/senderPort",
            replacement:
                "Remove this port and configure sourceReads with gateway.service.reviewCheckPort.",
        },
    ],
    ..SESSION_RUNTIME_FORMAT
};

pub(super) fn run(
    service: &Path,
    session: &Path,
    identity: &Path,
    booking_facts: Option<&Path>,
    check: bool,
    format: ReportFormat,
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<(), CliFailure> {
    let result = prepare(service, session, identity, booking_facts, check, run);
    let (block, public) = match result {
        Ok(value) => value,
        Err(report) => return refuse_service(report, format),
    };
    if check && !public.is_empty() && matches!(format, ReportFormat::Json) {
        return write_stdout(format_args!(
            "{}",
            public_functions::check_report(&Report::new(Vec::new()), &public, None)
        ));
    }
    if !check {
        let text =
            serde_norway::to_string(&BTreeMap::from([("functions", block)])).map_err(|_| {
                CliFailure::operational("cannot serialize the Session functions block".to_owned())
            })?;
        write_stdout(format_args!("{}", text.trim_end()))?;
    } else {
        public_functions::print_functions(&public)?;
    }
    Ok(())
}

fn prepare(
    service: &Path,
    session: &Path,
    identity: &Path,
    booking_facts: Option<&Path>,
    check: bool,
    run: impl Fn(&str, &[&OsStr]) -> Result<ReviewToolOutput, ReviewToolFailure>,
) -> Result<(SessionFunctionsBlock, Vec<PublicFunction>), Report> {
    let compiled = service_compiler::plan(service, Default::default())?;
    let (session, view) = read_session_view(session)?;
    let caps = override_at(&session, "/functions/passes")?;
    let rate = override_at(&session, "/functions/serviceCallsPerPerson")?;
    let identity_bytes = read(identity)?;
    let receipt = session_receipt::read(&identity.display().to_string(), &identity_bytes)?;
    let mut block = session_functions_block(
        &compiled,
        &view,
        &session,
        &receipt.value,
        &receipt.document,
        caps,
    )?;
    let public = public_functions::check(
        &compiled,
        booking_facts,
        Some((&receipt.value, &receipt.document)),
        run,
    )?;
    block.service_calls_per_person = rate;
    if check {
        check_person_roles(&view, &session, &receipt.value)?;
        let actual = session.to_json_value();
        let expected = serde_json::to_value(&block).expect("the generated block serializes");
        let difference = actual.get("functions").map_or_else(
            || Some("/functions".to_owned()),
            |actual| first_difference("/functions", actual, &expected),
        );
        if let Some(at) = difference {
            return Err(problem(
                &session,
                "function-block-differs",
                &at,
                "the Session functions block differs from the generated block",
                "Run without --check and replace the functions block with the output.",
            ));
        }
    }
    Ok((block, public))
}

// Compare the receipt with the deployed file only in check mode. Generating
// the functions block also works from an input awaiting its identity settings.
fn check_person_roles(
    session: &SessionView,
    document: &Document,
    identity: &SessionIdentityReceipt,
) -> Result<(), Report> {
    for (role, binding) in &identity.person_roles {
        if session.person_roles.get(role) != Some(binding) {
            return Err(problem(
                document,
                "role-binding-differs",
                &format!("/personRoles/{role}"),
                &format!("The Session binding for {role} differs from the identity receipt."),
                "Use the personRoles map generated with the identity files.",
            ));
        }
        let scope = binding.scope.as_str();
        for (kind, sign_in) in &session.sign_ins {
            if sign_in.identity_provider.is_some() {
                continue;
            }
            let Some(app) = sign_in
                .client_id
                .as_ref()
                .and_then(|id| identity.session_apps.get(id))
            else {
                continue;
            };
            if app.roles.as_ref().is_some_and(|roles| roles.contains(role))
                && app.audiences.iter().any(|a| a == binding.audience.as_str())
                && !sign_in
                    .scopes
                    .as_ref()
                    .is_some_and(|scopes| scopes.as_slice().contains(&binding.scope))
            {
                return Err(problem(document, "role-scope-not-requested", &format!("/signIns/{kind}/scopes"),
                    &format!("The sign-in {kind} does not request {scope}, so nobody there can hold {role}."),
                    &format!("Add it under signIns.{kind}.scopes.")));
            }
        }
    }
    Ok(())
}

fn override_at<T: Default + serde::de::DeserializeOwned>(
    document: &Document,
    pointer: &str,
) -> Result<T, Report> {
    if document.root().pointer(pointer).is_some() {
        document.decode_at(pointer)
    } else {
        Ok(T::default())
    }
}

pub(super) fn read_session_view(session: &Path) -> Result<(Document, SessionView), Report> {
    let session_bytes = read(session)?;
    read_session_view_bytes(session, &session_bytes)
}

pub(super) fn read_session_view_bytes(
    session: &Path,
    bytes: &[u8],
) -> Result<(Document, SessionView), Report> {
    let document = Reader::new(session.display().to_string())
        .with_hook(&mut AuthoredExpressions)
        .read(bytes, &Expect::one(&SESSION_INPUT_FORMAT))?;
    let view = document.decode::<SessionView>()?;
    for (index, module) in view.modules.iter().enumerate() {
        if module
            .product
            .as_ref()
            .is_some_and(|product| product.as_str() == "coordinator")
        {
            return Err(Report::new(vec![document.diagnostic_at_value(
                Severity::Error,
                "config.invalid-value",
                &format!("/modules/{index}/product"),
                "Coordinator is retired.",
                "Keep existing cases on their original installation. Remove the retired module from new configurations.",
            )]));
        }
    }
    Ok((document, view))
}

pub(super) fn read_bounded(path: &Path) -> Option<Vec<u8>> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|file| file.take(MAXIMUM_INPUT_BYTES + 1).read_to_end(&mut bytes))
        .ok()
        .filter(|length| *length as u64 <= MAXIMUM_INPUT_BYTES)
        .map(|_| bytes)
}

fn read(path: &Path) -> Result<Vec<u8>, Report> {
    read_bounded(path).ok_or_else(|| {
        Report::new(vec![Diagnostic::error(
            "rstack.service.function-input",
            "",
            format!(
                "Cannot read a configuration file of at most 1 MiB at {}",
                path.display()
            ),
            "Name a readable Session runtime file or identity receipt.",
        )])
    })
}

fn first_difference(at: &str, actual: &Value, expected: &Value) -> Option<String> {
    match (actual, expected) {
        (Value::Object(actual), Value::Object(expected)) => actual
            .keys()
            .chain(expected.keys())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .find_map(|key| {
                let at = format!("{at}/{}", escape_pointer_segment(key));
                match (actual.get(key), expected.get(key)) {
                    (Some(actual), Some(expected)) => first_difference(&at, actual, expected),
                    _ => Some(at),
                }
            }),
        (Value::Array(actual), Value::Array(expected)) => {
            let length = actual.len().min(expected.len());
            actual
                .iter()
                .zip(expected)
                .enumerate()
                .find_map(|(index, (actual, expected))| {
                    first_difference(&format!("{at}/{index}"), actual, expected)
                })
                .or_else(|| (actual.len() != expected.len()).then(|| format!("{at}/{length}")))
        }
        _ => (actual != expected).then(|| at.to_owned()),
    }
}

fn problem(document: &Document, code: &str, at: &str, message: &str, action: &str) -> Report {
    Report::new(vec![document.diagnostic_at_value(
        Severity::Error,
        &format!("rstack.service.{code}"),
        at,
        message,
        action,
    )])
}

/// Resolve the checked declaration against a single deployment without opening
/// files, resolving secrets, or contacting the issuer.
pub(crate) fn session_functions_block(
    compiled: &ServicePlan,
    session: &SessionView,
    session_doc: &Document,
    identity: &SessionIdentityReceipt,
    identity_doc: &Document,
    caps: PassCaps,
) -> Result<SessionFunctionsBlock, Report> {
    let service = compiled.document();
    let Some(service_id) = compiled
        .service_id()
        .filter(|_| !compiled.compiled_functions.is_empty())
    else {
        return Err(problem(
            service,
            "function-none",
            "/functions",
            "the service declares no functions",
            "Use the declaration of the service whose functions Session serves.",
        ));
    };
    let digest = compiled.declaration_digest();
    if identity.inputs.service.digest.hex() != digest {
        return Err(problem(
            identity_doc,
            "function-identity-digest",
            "/inputs/service/digest",
            "the identity output was generated from a different service declaration",
            "Regenerate the deployment identity using this exact service file.",
        ));
    }
    let bindings = identity.function_bindings.as_ref().ok_or_else(|| {
        problem(
            identity_doc,
            "function-identity-bindings",
            "/functionBindings",
            "the identity receipt has no function bindings",
            "Regenerate the deployment identity with the current tooling.",
        )
    })?;
    let has_machine = compiled
        .compiled_functions
        .iter()
        .any(|function| function.callers.machine.is_some());
    let machine_audience =
        has_machine.then(|| format!("urn:registry:service:{service_id}:functions"));
    if bindings.machine_audience != machine_audience {
        return Err(problem(
            identity_doc,
            "function-machine-audience",
            "/functionBindings/machineAudience",
            "the functions audience does not match the declaration",
            "Regenerate the deployment identity using this exact service file.",
        ));
    }
    let has_webhook = compiled
        .compiled_functions
        .iter()
        .any(|function| function.callers.webhook.is_some());
    check_door_wiring(session_doc, has_machine, &MACHINE_DOOR, None)?;
    check_door_wiring(session_doc, has_webhook, &WEBHOOK_DOOR, Some(&MACHINE_DOOR))?;
    let requires_call_context = compiled.compiled_functions.iter().any(|function| {
        let CompiledCallers {
            page,
            public: _,
            public_browse: _,
            machine,
            webhook,
        } = &function.callers;
        page.is_some() || machine.is_some() || webhook.is_some()
    });
    let call_context_key = call_context_wiring(session_doc, requires_call_context)?;
    let preview_root = session_doc
        .to_json_value()
        .get("cookieNamespace")
        .is_some_and(|value| !value.is_null());
    check_route_prefixes(
        session,
        session_doc,
        true,
        has_machine || preview_root,
        has_webhook || preview_root,
        preview_root,
    )?;
    if let Some(audience) = &machine_audience {
        check_machine_audience(session, session_doc, audience)?;
    }
    let service_roles = if compiled
        .compiled_functions
        .iter()
        .any(|function| function.as_service.is_some())
        || session
            .sign_ins
            .values()
            .any(|sign_in| sign_in.roles.is_some())
    {
        roles_from_document(service)?
    } else {
        ServiceRoles::new()
    };
    let sign_ins = validated_sign_ins(
        session,
        session_doc,
        identity,
        &service_roles,
        machine_audience.as_deref(),
    )?;
    let mut generation = Generation {
        compiled,
        session,
        session_doc,
        identity,
        identity_doc,
        bindings,
        service_roles,
        sign_ins,
        identities: BTreeMap::new(),
    };
    let entries = compiled
        .compiled_functions
        .iter()
        .map(|function| generation.entry(function, service_id, caps))
        .collect::<Result<_, _>>()?;
    generation.check_service_binding_coverage()?;
    let service_identities: Vec<_> = generation
        .identities
        .into_values()
        .map(|mut identity| {
            identity
                .required_scopes
                .retain(|_, scopes| !scopes.is_empty());
            identity
        })
        .collect();
    if let Some(call_context_key) = call_context_key {
        check_call_context_key(session, session_doc, &call_context_key, &service_identities)?;
    }
    Ok(SessionFunctionsBlock {
        service_id: Some(service_id.clone()),
        declaration_digest: Digest::new(format!(
            "sha256:{}",
            compiled.deployment_declaration_digest()
        ))
        .expect("a computed SHA-256 digest"),
        machine_audience: machine_audience
            .map(|audience| ResourceUri::new(audience).expect("generated resource URI")),
        passes: caps,
        service_calls_per_person: ServiceCallsPerPerson::default(),
        service_identities,
        entries,
    })
}

/// A gateway check listener that Session opens only for one kind of caller.
struct CheckDoor {
    listener: &'static str,
    port: &'static str,
    listener_problem: [&'static str; 3],
    port_problem: [&'static str; 3],
}

const MACHINE_DOOR: CheckDoor = CheckDoor {
    listener: "machineCheckListener",
    port: "machineCheckPort",
    listener_problem: [
        "function-machine-check-listener",
        "a distinct loopback machineCheckListener is required exactly when machine callers are configured",
        "Set machineCheckListener to a separate loopback socket when the service admits those callers.",
    ],
    port_problem: [
        "function-machine-check-port",
        "machineCheckPort must match the distinct machineCheckListener port",
        "Configure the same separate port under gateway.service, or omit it when the listener is absent.",
    ],
};

const WEBHOOK_DOOR: CheckDoor = CheckDoor {
    listener: "webhookCheckListener",
    port: "webhookCheckPort",
    listener_problem: [
        "function-webhook-check-listener",
        "a distinct loopback webhookCheckListener is required exactly when webhook callers are configured",
        "Set webhookCheckListener to a separate loopback socket when the service admits webhook callers.",
    ],
    port_problem: [
        "function-webhook-check-port",
        "webhookCheckPort must match the distinct webhookCheckListener port",
        "Configure the same separate port under gateway.service, or omit it when the listener is absent.",
    ],
};

/// Session opens `door` exactly when `enabled`, on a loopback socket and port
/// that no other listener, including an `earlier` door, already uses.
fn check_door_wiring(
    document: &Document,
    enabled: bool,
    door: &CheckDoor,
    earlier: Option<&CheckDoor>,
) -> Result<(), Report> {
    let listener_at = format!("/{}", door.listener);
    let port_at = format!("/gateway/service/{}", door.port);
    let listener = document.root().pointer(&listener_at);
    let port = document.root().pointer(&port_at);
    let socket = listener
        .map(|_| document.decode_at::<String>(&listener_at))
        .transpose()?
        .and_then(|address| address.parse::<SocketAddr>().ok());
    let earlier_listener = earlier.map(|earlier| format!("/{}", earlier.listener));
    let occupied = [
        "/listener/bind",
        "/checkListener",
        "/passCheckListener",
        "/reviewCheckListener",
        "/gateway/internalDoors/functions",
        "/gateway/internalDoors/review",
        "/gateway/functionHost/address",
    ];
    let valid_socket = socket.is_some_and(|address| {
        address.ip().is_loopback()
            && address.port() != 0
            && !occupied
                .into_iter()
                .chain(earlier_listener.as_deref())
                .any(|pointer| {
                    document.root().pointer(pointer).is_some()
                        && document
                            .decode_at::<String>(pointer)
                            .is_ok_and(|other| other.parse::<SocketAddr>() == Ok(address))
                })
    });
    if (enabled && !valid_socket) || (!enabled && listener.is_some()) {
        let [code, message, action] = door.listener_problem;
        return Err(problem(document, code, &listener_at, message, action));
    }
    let port_value = port
        .map(|_| document.decode_at::<u16>(&port_at))
        .transpose()?;
    let occupied_ports = [
        "publicPort",
        "checkPort",
        "passCheckPort",
        "reviewCheckPort",
    ];
    if port_value != socket.map(|address| address.port())
        || port_value.is_some_and(|port| {
            occupied_ports
                .into_iter()
                .chain(earlier.map(|earlier| earlier.port))
                .any(|member| {
                    document
                        .decode_at::<u16>(&format!("/gateway/service/{member}"))
                        .is_ok_and(|other| other == port)
                })
        })
    {
        let [code, message, action] = door.port_problem;
        return Err(problem(document, code, &port_at, message, action));
    }
    Ok(())
}

#[derive(Debug, serde::Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CallContextConfig {
    signing_key_ref: SecretReference,
}

fn call_context_wiring(
    document: &Document,
    required: bool,
) -> Result<Option<SecretReference>, Report> {
    const BLOCK: &str = "/callContext";
    const KEY: &str = "/callContext/signingKeyRef";
    if document.root().pointer(BLOCK).is_none() {
        if required {
            return Err(problem(
                document,
                "function-call-context-key-missing",
                KEY,
                "functions admitting non-public callers require callContext.signingKeyRef",
                "Configure callContext.signingKeyRef with a secret:file/ reference to a dedicated private signing JWK.",
            ));
        }
        return Ok(None);
    }
    let config = document.decode_at::<CallContextConfig>(BLOCK)?;
    if config.signing_key_ref.provider() != SecretProvider::File {
        return Err(problem(
            document,
            "function-call-context-key-file-required",
            KEY,
            "the call context signing key must be a file secret",
            "Use a secret:file/ reference to a dedicated private signing JWK.",
        ));
    }
    Ok(Some(config.signing_key_ref))
}

fn check_call_context_key(
    session: &SessionView,
    document: &Document,
    call_context_key: &SecretReference,
    service_identities: &[ServiceIdentity],
) -> Result<(), Report> {
    const KEY: &str = "/callContext/signingKeyRef";
    if session.secret_providers.file.is_none() {
        return Err(problem(
            document,
            "function-call-context-key-provider",
            KEY,
            "callContext.signingKeyRef requires Session's file secret provider",
            "Declare secretProviders.file in the Session runtime file.",
        ));
    }
    if service_identities
        .iter()
        .any(|identity| &identity.signing_key_ref == call_context_key)
    {
        return Err(problem(
            document,
            "function-call-context-key-reused",
            KEY,
            "another signer uses this signing key reference",
            "Use a dedicated private signing JWK for call context signing.",
        ));
    }
    Ok(())
}

struct ValidatedSignIn<'a> {
    client_id: &'a ExternalId,
    roles: Option<&'a UniqueList<LocalId>>,
    audiences: &'a UniqueList<String>,
}

fn validated_sign_ins<'a>(
    session: &'a SessionView,
    document: &Document,
    identity: &'a SessionIdentityReceipt,
    service_roles: &ServiceRoles,
    machine_audience: Option<&str>,
) -> Result<BTreeMap<&'a LocalId, ValidatedSignIn<'a>>, Report> {
    let mut sign_ins = BTreeMap::new();
    for (kind, sign_in) in &session.sign_ins {
        let validated = match (&sign_in.identity_provider, &sign_in.product_tokens) {
            (Some(_), Some(product_tokens)) => {
                let at = format!("/signIns/{kind}/productTokens/clientId");
                let exchange = identity
                    .session_exchange_clients
                    .get(&product_tokens.client_id)
                    .ok_or_else(|| {
                        problem(
                            document,
                            "function-sign-in-client",
                            &at,
                            "the external sign-in kind has no client in the generated Session exchange clients",
                            "Declare a matching sessionExchangeClients entry and regenerate the identity receipt.",
                        )
                    })?;
                let assigned: BTreeSet<_> = sign_in.roles.iter().flatten().collect();
                if assigned != exchange.roles.iter().collect() {
                    return Err(problem(
                        document,
                        "exchange-roles-mismatch",
                        &format!("/signIns/{kind}/roles"),
                        "The sign-in roles differ from the roles of the exchange client.",
                        "Use the external sign-in roles generated with the identity receipt.",
                    ));
                }
                for (index, role) in sign_in.roles.iter().flatten().enumerate() {
                    if !service_roles
                        .get(role.as_str())
                        .is_some_and(|r| r.actor_kind == ActorKind::Human && r.claims.is_empty())
                    {
                        return Err(problem(
                            document,
                            "exchange-role",
                            &format!("/signIns/{kind}/roles/{index}"),
                            "An external sign-in needs a human role without issuer-set claims.",
                            "Name a human role from service.yaml that requires no issuer-set claims.",
                        ));
                    }
                }
                if machine_audience
                    .is_some_and(|audience| exchange.audiences.iter().any(|a| a == audience))
                {
                    return Err(problem(
                        document,
                        "function-sign-in-audience",
                        &at,
                        "the sign-in client requests the functions audience",
                        "Give the sign-in client only the audiences of products it can reach.",
                    ));
                }
                ValidatedSignIn {
                    client_id: &product_tokens.client_id,
                    roles: Some(&exchange.roles),
                    audiences: &exchange.audiences,
                }
            }
            (Some(_), None) | (None, Some(_)) => {
                return Err(problem(
                    document,
                    "function-sign-in-client",
                    &format!("/signIns/{kind}"),
                    "an external sign-in kind must declare identityProvider and productTokens together",
                    "Configure both identityProvider and productTokens, or remove both for a native Session app.",
                ));
            }
            (None, None) => {
                if sign_in.roles.is_some() {
                    return Err(problem(
                        document,
                        "native-sign-in-roles",
                        &format!("/signIns/{kind}/roles"),
                        "Only an external sign-in can give the same roles to everyone.",
                        "Remove roles here. A native sign-in proves each person's roles by permission.",
                    ));
                }
                let at = format!("/signIns/{kind}/clientId");
                let (id, app) = sign_in
                    .client_id
                    .as_ref()
                    .and_then(|id| identity.session_apps.get(id).map(|app| (id, app)))
                    .ok_or_else(|| {
                        problem(
                            document,
                            "function-sign-in-client",
                            &at,
                            "the sign-in kind has no client in the generated Session applications",
                            "Set clientId to the matching Session app in the identity receipt.",
                        )
                    })?;
                if machine_audience
                    .is_some_and(|audience| app.audiences.iter().any(|a| a == audience))
                {
                    return Err(problem(
                        document,
                        "function-sign-in-audience",
                        &at,
                        "the sign-in client requests the functions audience",
                        "Give the sign-in client only the audiences of products it can reach.",
                    ));
                }
                ValidatedSignIn {
                    client_id: id,
                    roles: app.roles.as_ref(),
                    audiences: &app.audiences,
                }
            }
        };
        sign_ins.insert(kind, validated);
    }
    Ok(sign_ins)
}

struct Generation<'a> {
    compiled: &'a ServicePlan,
    session: &'a SessionView,
    session_doc: &'a Document,
    identity: &'a SessionIdentityReceipt,
    identity_doc: &'a Document,
    bindings: &'a FunctionBindings,
    service_roles: ServiceRoles,
    sign_ins: BTreeMap<&'a LocalId, ValidatedSignIn<'a>>,
    identities: BTreeMap<LocalId, ServiceIdentity>,
}

impl Generation<'_> {
    fn entry(
        &mut self,
        function: &CompiledFunction,
        service_id: &LocalId,
        caps: PassCaps,
    ) -> Result<SessionFunction, Report> {
        let document = self.compiled.document();
        let at = format!("/functions/{}", function.id);
        if function.limits.total > caps.per_function.get() {
            return Err(problem(
                document,
                "function-concurrency-above-pass-cap",
                &format!("{at}/limits/concurrency/total"),
                "the function's concurrency exceeds Session's per-function pass cap",
                "Lower limits.concurrency.total or raise functions.passes.perFunction.",
            ));
        }
        let prefix = format!("{FUNCTIONS_PREFIX}{}", function.id);
        let page = function
            .callers
            .page
            .as_ref()
            .map(|page| self.page(page, &at))
            .transpose()?;
        let machine = self.machine(function, service_id, &at)?;
        let webhook = function
            .callers
            .webhook
            .as_ref()
            .map(|webhook| self.webhook(webhook))
            .transpose()?;
        let mut clients: BTreeSet<_> = self
            .sign_ins
            .values()
            .map(|sign_in| sign_in.client_id)
            .collect();
        if !machine
            .iter()
            .map(|caller| &caller.client_id)
            .all(|client| clients.insert(client))
        {
            return Err(problem(
                document, "function-caller-overlap", &format!("{at}/callers"),
                "a client appears more than once among the function's callers or is a sign-in client",
                "Give each function caller one role with a client separate from the sign-in clients.",
            ));
        }
        let as_caller = self.products(
            &function.as_caller,
            &format!("{at}/asCaller"),
            page.as_ref(),
        )?;
        let as_service = function
            .as_service
            .as_ref()
            .map(|authority| self.service_authority(service_id, authority, &at))
            .transpose()?;
        Ok(SessionFunction {
            id: function.id.clone(),
            prefix,
            timeout_seconds: BoundedU32::new(function.limits.timeout_seconds)
                .expect("checked by the compiler"),
            stream: function
                .limits
                .stream
                .as_ref()
                .map(|stream| FunctionStream {
                    idle_seconds: BoundedU32::new(stream.idle_seconds)
                        .expect("checked by the compiler"),
                    maximum_seconds: BoundedU32::new(stream.maximum_seconds)
                        .expect("checked by the compiler"),
                    product_calls: stream.product_calls,
                }),
            callers: FunctionCallers {
                page,
                public: function.callers.public.then_some(PublicCaller {}),
                machine,
                webhook,
            },
            as_caller,
            as_service,
        })
    }

    /// Only Session receives the webhook secret, from its file provider.
    fn webhook(&self, webhook: &WebhookCaller) -> Result<FunctionWebhook, Report> {
        let file = format!("webhook-{}", webhook.secret);
        if self.session.secret_providers.file.is_none() {
            return Err(problem(
                self.session_doc,
                "function-webhook-secret",
                "/secretProviders",
                &format!("Session reads the webhook secret from the file {file} and declares no file provider"),
                &format!("Declare secretProviders.file in Session and place the webhook secret in the file {file} under its root."),
            ));
        }
        Ok(FunctionWebhook {
            scheme: webhook.scheme,
            secret_ref: SecretReference::parse(format!("secret:file/{file}"))
                .expect("a webhook secret name forms a file reference"),
            delivery: WebhookDelivery::Inline,
        })
    }

    fn page(&self, page: &PageCallers, at: &str) -> Result<PageCaller, Report> {
        let doc = self.compiled.document();
        let mut kinds = BTreeSet::new();
        if page.roles.is_empty() {
            kinds.extend(self.sign_ins.keys().copied());
        }
        for (index, role) in page.roles.iter().enumerate() {
            let at = format!("{at}/callers/page/roles/{index}");
            let binding = self.identity.person_roles.get(role);
            let mut matches = false;
            let mut missing_permission = false;
            for (&kind, sign_in) in &self.sign_ins {
                if !sign_in.roles.is_some_and(|roles| roles.contains(role)) {
                    continue;
                }
                if self.session.sign_ins[kind].identity_provider.is_none() {
                    let Some(proof) = binding else {
                        missing_permission = true;
                        continue;
                    };
                    if !sign_in
                        .audiences
                        .iter()
                        .any(|audience| audience == proof.audience.as_str())
                    {
                        continue;
                    }
                }
                matches = true;
                kinds.insert(kind);
            }
            if missing_permission {
                return Err(problem(
                    doc,
                    "function-role-without-scope",
                    &at,
                    &format!("No scope proves the role {role}."),
                    "Regenerate the identity files with this service and its Session sign-ins.",
                ));
            }
            if !matches {
                return Err(problem(
                    doc,
                    "function-role-no-sign-in",
                    &at,
                    &format!("Nobody can call this function: no sign-in supplies the role {role}."),
                    "Assign this human role to a Session application or external exchange client used by a declared sign-in.",
                ));
            }
        }
        if kinds.is_empty() {
            return Err(problem(
                doc,
                "function-empty-sign-ins",
                &format!("{at}/callers/page"),
                "the page caller has no sign-in kinds",
                "Declare a sign-in kind or remove the page caller.",
            ));
        }
        Ok(
            PageCaller::from_service(&page.roles, kinds.into_iter().cloned().collect())
                .expect("compiled roles and reachable sign-ins are unique"),
        )
    }

    fn machine(
        &self,
        function: &CompiledFunction,
        service_id: &LocalId,
        at: &str,
    ) -> Result<Vec<MachineCaller>, Report> {
        let Some(machine) = &function.callers.machine else {
            return Ok(Vec::new());
        };
        let at = format!("{at}/callers/machine");
        let default_id =
            ExternalId::new(format!("{service_id}-functions-caller")).expect("generated id");
        if machine.roles.is_empty() {
            if !self
                .identity
                .clients
                .get(&default_id)
                .is_some_and(|client| client.kind == ClientKind::Machine)
            {
                return Err(problem(
                    self.compiled.document(),
                    "function-default-client",
                    &at,
                    "the identity receipt has no generated default machine caller",
                    "Regenerate the identity deployment for this service.",
                ));
            }
            return Ok(vec![MachineCaller {
                client_id: default_id,
                role: None,
            }]);
        }
        let mut callers = Vec::new();
        for (index, role) in machine.roles.iter().enumerate() {
            let start = callers.len();
            for (id, client) in &self.identity.clients {
                let holds_role = client.kind == ClientKind::Machine
                    && client
                        .roles
                        .as_ref()
                        .is_some_and(|roles| roles.iter().any(|candidate| candidate == role));
                if !holds_role {
                    continue;
                }
                if id == &default_id {
                    return Err(problem(
                        self.compiled.document(),
                        "function-default-client-role",
                        &format!("{at}/roles/{index}"),
                        "the default machine caller cannot be admitted by a named role",
                        "Assign the role only to clients with a different ID and regenerate the identity deployment.",
                    ));
                }
                callers.push(MachineCaller {
                    client_id: id.clone(),
                    role: Some(role.clone()),
                });
            }
            if callers.len() == start {
                return Err(problem(
                    self.compiled.document(),
                    "function-role-no-machine-client",
                    &format!("{at}/roles/{index}"),
                    "no machine client in the identity receipt holds this role",
                    "Assign the role to a machine client or remove it from callers.machine.roles.",
                ));
            }
        }
        callers.sort_by(|left, right| left.client_id.cmp(&right.client_id));
        Ok(callers)
    }

    fn service_identity(
        &mut self,
        service_id: &LocalId,
        role: &LocalId,
        at: &str,
    ) -> Result<(), Report> {
        if self.identities.contains_key(role) {
            return Ok(());
        }
        let id = ExternalId::new(format!("{service_id}-functions-{role}")).expect("generated id");
        let client = self
            .identity
            .clients
            .get(&id)
            .filter(|client| client.kind == ClientKind::Machine)
            .ok_or_else(|| {
                problem(
                    self.compiled.document(),
                    "function-service-identity",
                    &format!("{at}/asService/role"),
                    "the identity receipt has no generated service client for this role",
                    "Regenerate the identity deployment including the function's service role.",
                )
            })?;
        let signing_key_ref = client.signing_key_ref.as_ref()
            .filter(|key| key.provider() == SecretProvider::File && self.session.secret_providers.file.is_some())
            .ok_or_else(|| problem(
                self.session_doc, "function-signing-key", "/functions/serviceIdentities",
                "the service identity needs a generated file key reference and Session's file provider",
                "Regenerate identity with its service keys and declare the file provider in Session.",
            ))?;
        self.identities.insert(
            role.clone(),
            ServiceIdentity {
                role: role.clone(),
                client_id: id,
                signing_key_ref: signing_key_ref.clone(),
                product_signing_keys: BTreeMap::new(),
                required_scopes: BTreeMap::new(),
            },
        );
        Ok(())
    }

    fn service_authority(
        &mut self,
        service_id: &LocalId,
        authority: &CompiledServiceIdentity,
        at: &str,
    ) -> Result<ServiceAuthority, Report> {
        let role = &authority.role;
        self.service_identity(service_id, role, at)?;
        let role_at = format!("/functionBindings/serviceRoles/{role}");
        let binding = self.bindings.service_roles.get(role).ok_or_else(|| {
            self.binding_problem(
                &role_at,
                "the identity receipt has no binding for this service role",
            )
        })?;
        if binding.client_id != self.identities[role].client_id {
            return Err(self.binding_problem(
                &format!("{role_at}/clientId"),
                "the binding does not name the role's generated machine client",
            ));
        }

        let role_profiles = &self.service_roles[role.as_str()].access_profiles;
        let mut products = Vec::new();
        for (index, product) in authority.products.iter().enumerate() {
            let module =
                self.product_module(product, &format!("{at}/asService/products/{index}"), None)?;
            let pair = ProductModule {
                product: product.name.clone(),
                module: module.id.clone(),
            };
            let product_at = format!("{role_at}/products/{}", product.name);
            let grant = binding.products.get(&product.name).ok_or_else(|| {
                self.binding_problem(
                    &product_at,
                    "the service role has no binding for this product",
                )
            })?;
            let kind = product.kind.as_str();
            let declared_profiles = role_profiles[product.role_key()].iter().map(String::as_str);
            let granted_profiles = grant.access_profiles.iter().map(LocalId::as_str);
            let same_profiles =
                declared_profiles.collect::<BTreeSet<_>>() == granted_profiles.collect();
            let audience = self.session.module_audience(module);
            for (field, matches, message) in [
                (
                    "kind",
                    grant.kind.as_str() == kind,
                    "the binding names a different product kind",
                ),
                (
                    "project",
                    grant.project == product.project,
                    "the binding names a different product project",
                ),
                (
                    "accessProfiles",
                    same_profiles,
                    "the binding does not match the role's access profiles for this product",
                ),
                (
                    "audience",
                    audience == Some(grant.audience.as_str())
                        && valid_resource_uri(&grant.audience),
                    "the binding does not match the product module's effective audience",
                ),
                (
                    "scopes",
                    grant.scopes.iter().all(|scope| valid_scope(scope)),
                    "the binding contains an invalid product scope",
                ),
            ] {
                if !matches {
                    return Err(self.binding_problem(&format!("{product_at}/{field}"), message));
                }
            }
            if !self.identity.inputs.facts.contains_key(&grant.kind) {
                return Err(self.binding_problem(
                    &format!("/inputs/facts/{kind}"),
                    "the identity receipt has no product facts input for this service binding",
                ));
            }
            let scopes = grant.scopes.to_vec();
            // Keep affirmatively empty lists until coverage has been checked.
            self.identities
                .get_mut(role)
                .expect("generated service identity")
                .required_scopes
                .entry(product.name.clone())
                .or_insert(scopes);
            products.push(pair);
        }
        Ok(ServiceAuthority {
            role: role.clone(),
            products: UniqueList::new(products).expect("checked by the service compiler"),
        })
    }

    fn check_service_binding_coverage(&self) -> Result<(), Report> {
        for (role, binding) in &self.bindings.service_roles {
            let role_at = format!("/functionBindings/serviceRoles/{role}");
            let identity = self.identities.get(role).ok_or_else(|| {
                self.binding_problem(&role_at, "no function uses the bound service role")
            })?;
            for name in binding.products.keys() {
                if !identity.required_scopes.contains_key(name) {
                    return Err(self.binding_problem(
                        &format!("{role_at}/products/{name}"),
                        "no function uses this product under the bound service role",
                    ));
                }
            }
        }
        Ok(())
    }

    fn binding_problem(&self, at: &str, message: &str) -> Report {
        problem(
            self.identity_doc,
            "function-service-binding",
            at,
            message,
            "Regenerate the deployment identity for this service and use its matching Session product modules.",
        )
    }

    fn products(
        &self,
        products: &[ProductRef],
        at: &str,
        page: Option<&PageCaller>,
    ) -> Result<UniqueList<ProductModule>, Report> {
        let mut used = BTreeSet::new();
        let pairs = products
            .iter()
            .enumerate()
            .map(|(index, product)| {
                let at = format!("{at}/{index}");
                if !used.insert(&product.name) {
                    return Err(problem(
                        self.compiled.document(),
                        "function-product-repeated",
                        &at,
                        "a product appears twice under one authority",
                        "List the product only once.",
                    ));
                }
                let module = self.product_module(product, &at, page)?;
                Ok(ProductModule {
                    product: product.name.clone(),
                    module: module.id.clone(),
                })
            })
            .collect::<Result<_, _>>()?;
        Ok(UniqueList::new(pairs).expect("each product name is unique"))
    }

    fn product_module(
        &self,
        product: &ProductRef,
        at: &str,
        page: Option<&PageCaller>,
    ) -> Result<&SessionModule, Report> {
        let document = self.compiled.document();
        let kind = product.kind.as_str();
        let mut candidates = self.session.modules.iter().filter(|module| {
            module
                .product
                .as_ref()
                .is_some_and(|value| value.as_str() == kind)
        });
        let Some(first) = candidates.next() else {
            return Err(problem(
                document,
                "function-no-module",
                at,
                &format!("No Session module reaches {} ({kind}).", product.name),
                "Declare a Session module of this product kind.",
            ));
        };
        let module = if let Some(second) = candidates.next() {
            let expected = product.project.as_ref().unwrap_or(&product.name);
            let mut matching = [first, second]
                .into_iter()
                .chain(candidates)
                .filter(|module| &module.id == expected);
            if let (Some(module), None) = (matching.next(), matching.next()) {
                module
            } else {
                return Err(problem(
                    document,
                    "function-ambiguous-module",
                    at,
                    &format!(
                        "Project {expected} ({kind}) requires a Session module with id {expected}."
                    ),
                    "Name the Session module after the project.",
                ));
            }
        } else {
            first
        };
        if let Some(page) = page {
            let admitted = page.sign_ins.iter().any(|kind| {
                module
                    .sign_ins
                    .as_ref()
                    .is_none_or(|kinds| kinds.iter().any(|admitted| admitted == kind))
                    && self
                        .session
                        .module_audience(module)
                        .is_some_and(|audience| {
                            self.sign_ins[kind]
                                .audiences
                                .iter()
                                .any(|granted| granted == audience)
                        })
            });
            if !admitted {
                return Err(problem(
                    document, "function-sign-in-module", at,
                    "the module grants its audience to none of the function's sign-in kinds",
                    "Give a permitted sign-in client the module audience and admit its kind on the module.",
                ));
            }
        }
        Ok(module)
    }
}

pub(super) fn check_route_prefixes(
    session: &SessionView,
    document: &Document,
    has_functions: bool,
    machine_enabled: bool,
    webhook_enabled: bool,
    preview_root: bool,
) -> Result<(), Report> {
    let routes = session
        .modules
        .iter()
        .enumerate()
        .map(|(index, module)| {
            (
                format!("/modules/{index}"),
                module.prefix.as_str(),
                PageMatch::Prefix,
            )
        })
        .chain(session.pages.iter().enumerate().map(|(index, page)| {
            (
                format!("/pages/{index}"),
                page.prefix.as_str(),
                page.match_mode,
            )
        }));
    let mut diagnostics = Vec::new();
    let mut seen: BTreeMap<&str, String> = BTreeMap::new();
    let functions_bare = FUNCTIONS_PREFIX.trim_end_matches('/');
    for (base, route, mode) in routes {
        let pointer = format!("{base}/prefix");
        if !clean_prefix(route) {
            diagnostics.push(document.diagnostic_at_value(
                Severity::Error,
                "rstack.service.invalid-prefix",
                &pointer,
                "the prefix is not a path of at most 256 visible ASCII bytes starting with / and holding no empty or dot segment, percent sign, backslash, query, or fragment",
                "Write the prefix as an exact path such as /public/ or /api/registry/.",
            ));
            continue;
        }
        if !mode.valid_for_prefix(route) {
            diagnostics.push(document.diagnostic_at_value(
                Severity::Error,
                "rstack.service.exact-page-requires-root",
                &format!("{base}/match"),
                "an exact page match requires the root path /",
                "Set prefix to / for this page, or omit match to use prefix matching.",
            ));
        } else {
            let overlaps = |namespace| mode.overlaps_namespace(route, namespace);
            let under_functions = prefix_holds(functions_bare, route.trim_end_matches('/'));
            let overlaps_functions = under_functions
                || (has_functions && overlaps(FUNCTIONS_PREFIX))
                || (machine_enabled && overlaps(MACHINE_FUNCTIONS_PREFIX))
                || (webhook_enabled && overlaps(WEBHOOK_FUNCTIONS_PREFIX));
            let overlaps_session = overlaps(SESSION_PREFIX);
            if overlaps_functions {
                let remedy = if route == "/" && base.starts_with("/pages/") {
                    "Set match: exact to serve only /, or move the page outside the function paths."
                } else {
                    "Move the route outside the function paths."
                };
                diagnostics.push(document.diagnostic_at_value(
                    Severity::Error,
                    "rstack.service.function-prefix-overlap",
                    &pointer,
                    "the route overlaps a reserved function path",
                    remedy,
                ));
            }
            if overlaps_session {
                let remedy = if route == "/" && base.starts_with("/pages/") {
                    "Set match: exact to serve only /, or choose a prefix outside /session/."
                } else {
                    "Choose a prefix outside /session/ that does not contain it."
                };
                diagnostics.push(document.diagnostic_at_value(
                    Severity::Error,
                    "rstack.service.session-prefix-overlap",
                    &pointer,
                    "the route overlaps the paths reserved for Session",
                    remedy,
                ));
            }
            let hits_release = if preview_root {
                overlaps(RELEASE_PATH)
            } else {
                mode.holds(route, RELEASE_PATH)
            };
            if !overlaps_session && hits_release {
                let (message, remedy) = if preview_root {
                    (
                        "the route overlaps /registry-call-pass, the path at which a function host gives back a call pass",
                        "Choose a prefix outside /registry-call-pass that does not contain it.",
                    )
                } else {
                    (
                        "the route holds /registry-call-pass, the path at which a function host gives back a call pass",
                        "Choose a prefix that does not hold /registry-call-pass.",
                    )
                };
                diagnostics.push(document.diagnostic_at_value(
                    Severity::Error,
                    "rstack.service.release-path-overlap",
                    &pointer,
                    message,
                    remedy,
                ));
            }
        }
        let canonical = route.trim_end_matches('/');
        if let Some(earlier) = seen.get(canonical) {
            let mut diagnostic = document.diagnostic_at_value(
                Severity::Error,
                "rstack.service.duplicate-prefix",
                &pointer,
                "another module or page has the same prefix, with or without the closing /",
                "Give each module and page its own prefix.",
            );
            let position = document.span_of(earlier).map(|span| span.start);
            diagnostic.related.push(Related {
                file: document.file().to_owned(),
                line: position.map(|position| position.line),
                column: position.map(|position| position.column),
                path: earlier.clone(),
                message: "The first route with this prefix is here.".to_owned(),
            });
            diagnostics.push(diagnostic);
        } else {
            seen.insert(canonical, pointer);
        }
    }
    let mut page_names: BTreeMap<String, (&str, String)> = BTreeMap::new();
    for (index, page) in session.pages.iter().enumerate() {
        let pointer = format!("/pages/{index}/prefix");
        if clean_prefix(&page.prefix) {
            let name = page_gateway_route_name(&page.prefix);
            if let Some((earlier_prefix, earlier_pointer)) = page_names.get(&name) {
                if earlier_prefix.trim_end_matches('/') != page.prefix.trim_end_matches('/') {
                    let mut diagnostic = document.diagnostic_at_value(
                        Severity::Error,
                        "rstack.service.route-name-collision",
                        &pointer,
                        "another page produces the same generated gateway route name",
                        "Change one prefix so the generated gateway route names differ.",
                    );
                    let position = document.span_of(earlier_pointer).map(|span| span.start);
                    diagnostic.related.push(Related {
                        file: document.file().to_owned(),
                        line: position.map(|position| position.line),
                        column: position.map(|position| position.column),
                        path: earlier_pointer.clone(),
                        message: "The earlier page with this route name is here.".to_owned(),
                    });
                    diagnostics.push(diagnostic);
                }
            } else {
                page_names.insert(name, (&page.prefix, pointer));
            }
        }
        if page.public == page.sign_in.is_some() {
            diagnostics.push(document.diagnostic_at_value(
                Severity::Error,
                "rstack.service.page-mode",
                &format!("/pages/{index}"),
                "a page requires exactly one mode",
                "Declare signIn or set public to true.",
            ));
        }
    }
    if diagnostics.is_empty() {
        Ok(())
    } else {
        Err(document.report_with(diagnostics))
    }
}

fn check_machine_audience(
    session: &SessionView,
    document: &Document,
    audience: &str,
) -> Result<(), Report> {
    let refusal = |pointer: &str| {
        problem(
            document,
            "function-machine-audience-shared",
            pointer,
            "the functions audience is also a person or product audience",
            "Keep the functions resource separate from all person and product resources.",
        )
    };
    if session.person_audience.as_deref() == Some(audience) {
        return Err(refusal("/personAudience"));
    }
    for (index, module) in session.modules.iter().enumerate() {
        if session.module_audience(module) == Some(audience) {
            return Err(refusal(&format!("/modules/{index}/audience")));
        }
        let pointer = format!("/modules/{index}/sourceReads/sourceAudience");
        if document.root().pointer(&pointer).is_some()
            && document.decode_at::<String>(&pointer)? == audience
        {
            return Err(refusal(&pointer));
        }
    }
    Ok(())
}
