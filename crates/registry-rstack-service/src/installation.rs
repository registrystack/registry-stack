// SPDX-License-Identifier: Apache-2.0
//! The shape of the runtime files of an installation.
//!
//! These functions turn values into documents. They read no file, hold no
//! secret and know no environment: a secret is only ever a reference, and
//! every value that depends on a place is an argument. The commands that write
//! an installation and the development runner share them, so that a product
//! has one writer for its runtime file.

use std::collections::{BTreeMap, BTreeSet};
use std::net::SocketAddr;
use std::path::Path;

use serde_json::{json, Map, Value};

/// The reference to the secret file `name` in the directory of a product.
pub fn secret_ref(name: &str) -> String {
    format!("secret:file/{name}")
}

/// A listener that serves plain HTTP behind a proxy that ends TLS. On a
/// loopback address the proxy runs on the same host. Any other address is
/// private, and the operator controls the proxy in front of it.
pub fn listener(bind: SocketAddr) -> Value {
    if bind.ip().is_loopback() {
        return json!({"bind": bind.to_string(), "tlsTermination": "loopback-plaintext"});
    }
    let mut listener = json!({
        "bind": bind.to_string(),
        "tlsTermination": "operator-controlled-upstream",
    });
    if bind.ip().is_unspecified() {
        listener["networkExposure"] = json!("container-private");
    }
    listener
}

/// The database of a product over verified TLS, with one login that serves
/// and one that migrates.
pub fn verified_database(runtime: &str, migration: &str, ca: Option<&str>) -> Value {
    let mut database = json!({
        "runtimeUrlRef": secret_ref(runtime),
        "migrationUrlRef": secret_ref(migration),
    });
    if let Some(ca) = ca {
        database["caBundleRef"] = json!(secret_ref(ca));
    }
    database
}

/// What the runtime file of every product with an issuer set holds.
pub struct ProductRuntime<'a> {
    /// The directory of the secret files that the file references.
    pub secrets: &'a Path,
    pub package: &'a Path,
    pub database: Value,
    pub audit_key: &'a str,
    pub audit_file: &'a Path,
    pub audit_days: u32,
    pub issuer: &'a str,
    pub audience: &'a str,
    pub clients: BTreeSet<&'a str>,
    /// Where the issuer's keys come from. `None` reads the issuer's discovery
    /// document.
    pub keys: Option<Value>,
}

impl ProductRuntime<'_> {
    /// The members that these products share, and the issuer entry that each
    /// product completes.
    pub fn parts(self) -> (Value, Value) {
        let mut issuer = json!({
            "issuer": self.issuer,
            "audience": self.audience,
            "allowedClients": self.clients,
            "scopeClaim": "scope",
        });
        if let Some(keys) = self.keys {
            issuer["jwksSource"] = keys;
        }
        let config = json!({
            "package": {"root": self.package},
            "secretProviders": {"file": {"root": self.secrets}},
            "database": self.database,
            "audit": {
                "hashKeyRef": secret_ref(self.audit_key),
                "path": self.audit_file,
                "retentionDays": self.audit_days,
            },
        });
        (config, issuer)
    }
}

/// The issuer set of a product that trusts one issuer.
pub fn issuer_set(issuer: Value) -> Value {
    json!({"issuers": {"main": issuer}})
}

/// The members that only a register's runtime file holds.
pub struct BregRuntime<'a> {
    pub listener: Value,
    pub environment: &'a str,
    pub instance: &'a str,
    pub database_id: &'a str,
    pub runtime_role: &'a str,
    pub migration_role: &'a str,
    pub connections: u32,
    pub algorithm: &'a str,
    pub token_lifetime_seconds: u32,
    pub leeway_milliseconds: u32,
    /// The token claim that names the caller.
    pub principal_claim: &'a str,
    /// The register's access profiles require a purpose.
    pub requires_purpose: bool,
    pub cursor_key: &'a str,
    /// The data key of a register with encrypted fields.
    pub field_key: Option<&'a str>,
}

/// The runtime file of a register, from the shared members in `parts`.
pub fn breg_runtime((mut config, mut issuer): (Value, Value), register: &BregRuntime) -> Value {
    issuer["allowedAlgorithm"] = json!(register.algorithm);
    issuer["scopeSeparator"] = json!(" ");
    issuer["maximumTokenLifetimeSeconds"] = json!(register.token_lifetime_seconds);
    issuer["leewayMilliseconds"] = json!(register.leeway_milliseconds);
    config["apiVersion"] = json!("id.registrystack.org/formats/breg/runtime/v1");
    config["kind"] = json!("BRegRuntimeConfig");
    config["listener"] = register.listener.clone();
    config["identity"] = json!({
        "environment": register.environment,
        "instanceId": register.instance,
        "databaseId": register.database_id,
    });
    config["database"]["pool"] = json!({"maximumConnections": register.connections});
    config["database"]["roles"] = json!({
        "runtime": register.runtime_role,
        "migration": register.migration_role,
    });
    config["audit"]["destination"] = json!("file");
    let mut claims = json!({"principal": register.principal_claim});
    if register.requires_purpose {
        claims["purpose"] = json!("registry_purpose");
    }
    config["authentication"] = json!({"oidc": issuer_set(issuer), "authorityClaims": claims});
    config["cursor"] = json!({"secretRef": secret_ref(register.cursor_key)});
    if let Some(key) = register.field_key {
        config["fieldEncryption"] = json!({
            "provider": {"type": "local-file", "dekRef": secret_ref(key)}
        });
    }
    config
}

/// A machine that may call a Flow service, with one permission for each scope.
pub struct FlowClient<'a> {
    pub role: &'a str,
    pub scopes: BTreeMap<&'a str, &'a str>,
    /// The client may start a run for a signed-in person.
    pub may_name_person: bool,
}

/// Who vouches for the person that a client names.
pub struct FlowCallContext<'a> {
    pub trust_domain: &'a str,
    /// The secret file with the public keys of that party.
    pub keys: &'a str,
}

/// How long Flow keeps what it holds of a finished run.
pub struct FlowRetention {
    pub payload_seconds: u32,
    pub history_seconds: u32,
    pub audit_seconds: u32,
    pub backup_seconds: u32,
}

pub struct FlowRuntime<'a> {
    pub institution: &'a str,
    pub database_id: &'a str,
    pub secrets: &'a Path,
    pub database: Value,
    pub package: &'a Path,
    pub package_digest: &'a str,
    pub service: &'a Path,
    pub listener: Value,
    pub issuer: &'a str,
    pub audience: &'a str,
    /// The secret file with the issuer's public keys.
    pub issuer_keys: &'a str,
    pub call_context: Option<FlowCallContext<'a>>,
    pub clients: BTreeMap<&'a str, FlowClient<'a>>,
    /// The secret file with the key that recognises a repeated request after
    /// its content is deleted.
    pub recognition_key: Option<&'a str>,
    pub audit_key: &'a str,
    pub audit_file: &'a Path,
    pub sweep_seconds: u32,
    pub maximum_delay_seconds: u32,
    pub retention: FlowRetention,
}

/// The runtime file of a Flow service.
pub fn flow_runtime(flow: &FlowRuntime) -> Value {
    let clients: Map<_, _> = flow
        .clients
        .iter()
        .map(|(client, access)| {
            let mut entry = json!({"role": access.role, "scopes": access.scopes});
            if access.may_name_person {
                entry["mayNamePerson"] = json!(true);
            }
            ((*client).to_owned(), entry)
        })
        .collect();
    let mut config = json!({
        "apiVersion": "id.registrystack.org/formats/flow/runtime/v1alpha1",
        "kind": "FlowRuntimeConfig",
        "institution": flow.institution,
        "databaseId": flow.database_id,
        "secretProviders": {"file": {"root": flow.secrets}},
        "database": flow.database,
        "package": {"root": flow.package, "expectedDigest": flow.package_digest},
        "service": flow.service,
        "listener": flow.listener,
        "authentication": {
            "issuer": flow.issuer,
            "audience": flow.audience,
            "jwksSource": {"type": "static", "documentRef": secret_ref(flow.issuer_keys)},
        },
        "clients": clients,
        "audit": {"hashKeyRef": secret_ref(flow.audit_key)},
        "auditFile": flow.audit_file,
        "sweepSeconds": flow.sweep_seconds,
        "maximumDelaySeconds": flow.maximum_delay_seconds,
        "retention": {
            "payloadSeconds": flow.retention.payload_seconds,
            "historySeconds": flow.retention.history_seconds,
            "auditSeconds": flow.retention.audit_seconds,
            "backupSeconds": flow.retention.backup_seconds,
        },
    });
    if let Some(context) = &flow.call_context {
        config["authentication"]["callContext"] = json!({
            "trustDomain": context.trust_domain,
            "jwksSource": {"type": "static", "documentRef": secret_ref(context.keys)},
        });
    }
    if let Some(key) = flow.recognition_key {
        config["recognitionKeyRef"] = json!(secret_ref(key));
    }
    config
}

/// One connection of a Flow project. A connection that only starts runs has
/// no destination.
pub struct FlowConnection<'a> {
    pub provider: &'a str,
    pub contract: &'a str,
    pub contract_digest: &'a str,
    pub destination: Option<FlowDestination<'a>>,
}

pub struct FlowDestination<'a> {
    pub endpoint: &'a str,
    pub audience: &'a str,
    /// The operations by their name in the contract, from [`flow_operation`].
    pub operations: Map<String, Value>,
}

/// The installation file of a Flow service.
pub fn flow_installation(secrets: &Path, connections: &BTreeMap<&str, FlowConnection>) -> Value {
    let providers: Map<_, _> = connections
        .iter()
        .map(|(alias, connection)| {
            let mut provider = json!({
                "provider": connection.provider,
                "contractRef": secret_ref(connection.contract),
                "expectedDigest": connection.contract_digest,
            });
            if let Some(destination) = &connection.destination {
                provider["endpoint"] = json!(destination.endpoint);
                provider["audience"] = json!(destination.audience);
                provider["operations"] = json!(destination.operations);
            }
            ((*alias).to_owned(), provider)
        })
        .collect();
    json!({
        "apiVersion": "id.registrystack.org/formats/flow/installation/v1alpha2",
        "kind": "FlowInstallation",
        "capabilityVersion": 2,
        "workLimits": {"rows": 100, "predicates": 1000, "tables": 4, "bytes": 1_048_576},
        "secretProviders": {"file": {"root": secrets}},
        "providers": providers,
        "hooks": {},
    })
}

/// One operation of a connection: who asks, with which token, and the choices
/// that the contract offers.
pub fn flow_operation(
    role: &str,
    profile: &str,
    token: Option<&str>,
    variants: Vec<Value>,
) -> Value {
    let mut operation = json!({
        "role": role,
        "profile": profile,
        "attemptTimeoutMilliseconds": 5000,
        "variants": variants,
    });
    if let Some(token) = token {
        operation["tokenRef"] = json!(secret_ref(token));
    }
    operation
}

/// What a binding needs beside the contract. Each fact belongs to the system
/// that the connection reaches, and is absent when that system is another one.
#[derive(Default)]
pub struct StepFacts<'a> {
    /// The register, as `bregctl explain model` describes it.
    pub register: Option<&'a Value>,
    /// The digest of the document package that is installed.
    pub package_digest: Option<&'a str>,
    /// The channel of the sender that the step names.
    pub channel: Option<&'a str>,
    /// The private address ranges of a system outside the service.
    pub networks: &'a [&'a str],
}

/// The choice `offer` of `contract`, bound to the system that carries it out.
/// The error is a sentence for the operator: a binding is never guessed.
pub fn flow_variant(
    offer: &Value,
    contract: &Value,
    facts: &StepFacts,
) -> Result<Value, &'static str> {
    let register = || {
        facts
            .register
            .ok_or("The register of the step is not known.")
    };
    match offer["activity"].as_str().unwrap_or_default() {
        "read-record" | "run-registry-action" => register_variant(offer, contract, register()?),
        "proposal-operation" | "await-proposal" => proposal_variant(offer, register()?),
        "render-document" => render_variant(
            offer,
            facts
                .package_digest
                .ok_or("The document package of the step is not known.")?,
        ),
        "send-message" => message_variant(
            offer,
            facts
                .channel
                .ok_or("The sender of the step is not known.")?,
        ),
        "call-external" => Ok(external_variant(offer, facts.networks)),
        "store-document" | "grant-document-access" => {
            Err("Storing a document and giving access to it cannot be installed yet.")
        }
        "ask-an-office" | "request-decision" => {
            Err("A question to an office cannot be installed yet.")
        }
        _ => Err("This kind of step cannot be installed yet."),
    }
}

/// A step that makes a document with the installed package.
pub fn render_variant(offer: &Value, package_digest: &str) -> Result<Value, &'static str> {
    Ok(json!({
        "settings": offer["settings"],
        "delivery": {"type": "render", "packageDigest": package_digest},
    }))
}

/// A step that sends a message on `channel`, `email` or `sms`.
pub fn message_variant(offer: &Value, channel: &str) -> Result<Value, &'static str> {
    let transport = match channel {
        "email" => "smtp",
        "sms" => "sms",
        _ => return Err("The sender of the step uses a channel that Flow does not know."),
    };
    if !offer["settings"]["selector"].is_null() {
        return Err("The step takes the address from a list that the operator keeps.");
    }
    // The author may leave the evidence open. The installation states it.
    let mut settings = offer["settings"].clone();
    if settings["evidence"].is_null() {
        settings["evidence"] = json!("accepted");
    }
    Ok(json!({
        "settings": settings,
        "delivery": {"type": "message", "transport": transport},
    }))
}

/// A step that opens, moves or awaits a proposal of the register.
pub fn proposal_variant(offer: &Value, model: &Value) -> Result<Value, &'static str> {
    let native = pinned(offer, model)?;
    let settings = &offer["settings"];
    let action = pinned_action(offer, model)?;
    if action["execution"]["mode"] != "proposal" {
        return Err(
            "The step expects a proposal, and the action of the register does not open one.",
        );
    }
    if !settings["version"].is_string() {
        return Err("The contract does not say which version of the action the step uses.");
    }
    let operation = match offer["activity"].as_str() {
        Some("await-proposal") => json!("wait"),
        _ if offer["proposal"]["command"].is_string() => offer["proposal"]["command"].clone(),
        _ => return Err("The contract does not say what the step does with the proposal."),
    };
    Ok(json!({
        "settings": settings,
        "commands": {
            "source": native["project"],
            "registryRevision": native["revision"],
            "action": action["id"],
            "definitionRevision": action["revision"],
            "version": settings["version"],
            "operation": operation,
            "maximumBytes": 65_536,
        },
    }))
}

/// A choice that calls a system outside the service. `networks` names the
/// private address ranges that the system may resolve to.
pub fn external_variant(offer: &Value, networks: &[&str]) -> Value {
    let mut external = json!({"maximumResponseBytes": 65_536});
    if !networks.is_empty() {
        external["allowedPrivateCidrs"] = json!(networks);
    }
    json!({"settings": offer["settings"], "external": external})
}

/// The choice `offer` of the contract of a register, bound to the register
/// that `model` explains (`bregctl explain model`). The error says what the
/// contract leaves open, because a binding is never guessed.
pub fn register_variant(
    offer: &Value,
    contract: &Value,
    model: &Value,
) -> Result<Value, &'static str> {
    let native = pinned(offer, model)?;
    let mut register = json!({
        "source": native["project"],
        "registryRevision": native["revision"],
    });
    match offer["activity"].as_str() {
        Some("run-registry-action") => {
            register["action"] = action_binding(offer, contract, model)?;
        }
        Some("read-record") => register["read"] = read_binding(offer, model)?,
        _ => return Err("This kind of step cannot be connected to a register."),
    }
    Ok(json!({"settings": offer["settings"], "register": register}))
}

/// What the contract says of the register that it was written for.
fn pinned<'a>(offer: &'a Value, model: &Value) -> Result<&'a Value, &'static str> {
    let native = &offer["native"];
    if !native.is_object() {
        return Err("The contract does not name the register that it was written for.");
    }
    if native["project"] != model["registryId"] || native["revision"] != model["revision"] {
        return Err("The contract was written for another version of the register.");
    }
    Ok(native)
}

/// The action of the register that the step names, in the version of the
/// contract.
fn pinned_action<'a>(offer: &Value, model: &'a Value) -> Result<&'a Value, &'static str> {
    by_id(&model["actions"], &offer["settings"]["action"])
        .filter(|action| action["revision"] == offer["native"]["actionRevision"])
        .ok_or("The contract was written for another version of the action.")
}

const MORE_THAN_THE_CONTRACT: &str =
    "The step carries a review, a filing or another proof that the contract does not describe completely.";

/// The fields of `kind`, by name, that a contract declares in `fields`.
fn of_kind<'a>(fields: &'a Value, kind: &'a str) -> impl Iterator<Item = (&'a str, &'a Value)> {
    fields
        .as_object()
        .into_iter()
        .flatten()
        .filter(move |(_, field)| field["type"] == kind)
        .map(|(name, field)| (name.as_str(), field))
}

/// The only name in `names`, or `None` when there are none. Several would
/// need a choice that nothing here can make.
fn only<'a>(mut names: impl Iterator<Item = &'a str>) -> Result<Option<&'a str>, &'static str> {
    let first = names.next();
    if names.next().is_some() {
        return Err("Several fields of the contract could hold the same part of a record.");
    }
    Ok(first)
}

fn names(fields: &Value) -> BTreeSet<&str> {
    fields
        .as_object()
        .into_iter()
        .flatten()
        .map(|(name, _)| name.as_str())
        .collect()
}

fn by_id<'a>(items: &'a Value, id: &Value) -> Option<&'a Value> {
    items.as_array()?.iter().find(|item| item["id"] == *id)
}

fn action_binding(offer: &Value, contract: &Value, model: &Value) -> Result<Value, &'static str> {
    let native = &offer["native"];
    let action = pinned_action(offer, model)?;
    if action["execution"]["mode"] != "immediate" {
        return Err("The action opens a proposal. The flow needs the steps of a proposal for it.");
    }
    // The contract maps the names of the flow to those of the register. The
    // installation states the opposite direction.
    let inputs: BTreeMap<&str, &str> = native["inputs"]
        .as_object()
        .into_iter()
        .flatten()
        .filter_map(|(flow, register)| Some((register.as_str()?, flow.as_str())))
        .collect();
    if inputs.values().copied().collect::<BTreeSet<_>>() != names(&offer["inputs"]) {
        return Err(MORE_THAN_THE_CONTRACT);
    }
    let mut targets = Map::new();
    let mut effects = Map::new();
    let mut used = BTreeSet::from(["status"]);
    let planned = &action["plan"]["effects"];
    let count = native["effects"].as_array().map_or(0, Vec::len);
    for id in native["effects"].as_array().into_iter().flatten() {
        let effect = by_id(planned, id)
            .ok_or("The contract names an effect that the action does not have.")?;
        let record_type = &effect["target"]["recordType"];
        let mut binding = json!({"recordType": record_type});
        if effect["target"]["binding"]["kind"] == "existing" {
            let input = by_id(&action["inputs"], &effect["target"]["binding"]["input"])
                .and_then(|input| input["apiName"].as_str())
                .filter(|input| inputs.contains_key(input))
                .ok_or(MORE_THAN_THE_CONTRACT)?;
            binding["target"] = json!(input);
            targets.insert(input.to_owned(), target(contract, model, record_type)?);
        }
        if let Some(name) = effect_output(offer, "reference", id, record_type, count)? {
            used.insert(name);
            binding["recordId"] = json!(name);
        }
        if let Some(name) = effect_output(offer, "integer", id, record_type, count)? {
            used.insert(name);
            binding["revision"] = json!(name);
        }
        effects.insert(id.as_str().unwrap_or_default().to_owned(), binding);
    }
    if used != names(&offer["outputs"]) {
        return Err(MORE_THAN_THE_CONTRACT);
    }
    Ok(json!({
        "name": action["id"],
        "definitionRevision": action["revision"],
        "inputs": inputs,
        "targets": targets,
        "effects": effects,
    }))
}

/// The output of `offer` that holds the identifier or the revision of what
/// `effect` wrote. An output says so by the record type that it refers to or
/// by the name of the effect. Of a single effect, it is the only output of
/// its kind.
fn effect_output<'a>(
    offer: &'a Value,
    kind: &'a str,
    effect: &Value,
    record_type: &Value,
    effects: usize,
) -> Result<Option<&'a str>, &'static str> {
    let outputs = || of_kind(&offer["outputs"], kind);
    if let Some((name, _)) = outputs().find(|(name, _)| *effect == *name) {
        return Ok(Some(name));
    }
    if effects == 1 {
        return only(outputs().map(|(name, _)| name));
    }
    only(
        outputs()
            .filter(|(_, field)| field["resource"]["name"] == *record_type)
            .map(|(name, _)| name),
    )
}

/// How the current state of a record is proved before an action changes it:
/// with one field of a read of the same record type in the same contract.
fn target(contract: &Value, model: &Value, record_type: &Value) -> Result<Value, &'static str> {
    let field = contract["operations"]
        .as_object()
        .into_iter()
        .flatten()
        .flat_map(|(_, offers)| offers.as_array().into_iter().flatten())
        .filter(|offer| {
            offer["activity"] == "read-record" && offer["native"]["recordType"] == *record_type
        })
        .find_map(|offer| offer["native"]["outputs"].as_object()?.values().next())
        .ok_or("The action changes a record, and the contract offers no read of it first.")?;
    let mut target = place(model, record_type)?;
    target["field"] = field.clone();
    Ok(target)
}

/// Where the register serves the records of a type.
fn place(model: &Value, record_type: &Value) -> Result<Value, &'static str> {
    let found = by_id(&model["recordTypes"], record_type)
        .filter(|found| found["route"].is_string() && found["primaryDataset"].is_string())
        .ok_or("The contract names a record type that the register does not serve.")?;
    Ok(json!({
        "route": found["route"],
        "dataset": found["primaryDataset"],
        "recordType": record_type,
    }))
}

fn read_binding(offer: &Value, model: &Value) -> Result<Value, &'static str> {
    let native = &offer["native"];
    let fields = native["outputs"]
        .as_object()
        .filter(|fields| !fields.is_empty())
        .ok_or("The step reads a list, and the contract does not describe its limits.")?;
    let identity = |field: &(&str, &Value)| !fields.contains_key(field.0);
    let mut read = place(model, &native["recordType"])?;
    let record = only(of_kind(&offer["inputs"], "reference").map(|(name, _)| name))?
        .ok_or("The step names no record to read.")?;
    let revision = only(of_kind(&offer["inputs"], "integer").map(|(name, _)| name))?;
    read["recordId"] = json!(record);
    read["fields"] = json!(fields);
    let mut inputs = BTreeSet::from([record]);
    if let Some(revision) = revision {
        inputs.insert(revision);
        read["revision"] = json!(revision);
    }
    let mut outputs: BTreeSet<&str> = fields.keys().map(String::as_str).collect();
    for (member, kind) in [("identity", "reference"), ("version", "integer")] {
        let name = only(
            of_kind(&offer["outputs"], kind)
                .filter(identity)
                .map(|(name, _)| name),
        )
        .map_err(|_several| MORE_THAN_THE_CONTRACT)?;
        if let Some(name) = name {
            outputs.insert(name);
            read[member] = json!(name);
        }
    }
    if let Some([status]) = offer["outputs"]["status"]["codes"]
        .as_array()
        .map(Vec::as_slice)
    {
        outputs.insert("status");
        read["status"] = status.clone();
    }
    if inputs != names(&offer["inputs"]) || outputs != names(&offer["outputs"]) {
        return Err(MORE_THAN_THE_CONTRACT);
    }
    Ok(read)
}

#[cfg(test)]
mod tests;
