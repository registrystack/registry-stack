// SPDX-License-Identifier: Apache-2.0
//! Development-only composition. Flow checks the package, plans, approves
//! bindings and owns execution. No provider URL comes from a Flow project.

use super::*;
use crate::{component_binary, read_generated_yaml, run_dir, status_at};
use registry_platform_config::{
    service_compiler::DevelopmentFlows,
    service_projects::{FlowCheck, UnstartedFlow},
    sha256_uri,
};
use uuid::Uuid;

pub(crate) fn label(project: &str) -> String {
    format!("f{}", &sha256_uri(project.as_bytes())[7..19])
}

fn machine_role(manifest: &Value) -> Option<&str> {
    let mut processes = manifest["processes"]
        .as_object()?
        .values()
        .filter_map(|p| p.pointer("/callers/machine/roles")?.as_array());
    let first = processes.next()?;
    first.iter().filter_map(Value::as_str).find(|role| {
        processes
            .clone()
            .all(|roles| roles.iter().any(|candidate| candidate == *role))
    })
}

pub(crate) fn eligible(id: &LocalId, path: &Path, plan: &Plan) -> Result<()> {
    component_binary("flow", "RSTACK_FLOW_HOST_BIN")
        .context("Install flow-host with rstack install flow.")?;
    ensure!(
        plan.jwks_uri().is_none(),
        "Flow needs the development issuer."
    );
    let manifest = read_generated_yaml(&path.join("flow.yaml"), 1024 * 1024)
        .context("Cannot inspect flow.yaml.")?;
    compatible(id, &manifest, path, plan)?;
    if let Some(binding) = plan.bindings.flow.get(id) {
        binding.validate(plan)?;
    }
    Ok(())
}

/// The offline check asks BReg for the same inventory that activation captures.
pub(crate) fn check_hook(
    id: &LocalId,
    root: &Path,
    plan: &Plan,
    terminate: &AtomicBool,
) -> Result<()> {
    if let Some(hook) = plan.bindings.flow.get(id).and_then(|b| b.hook.as_ref()) {
        let project = root.join(&plan.product(Product::Breg).project);
        let deliveries = ProductRunner::breg_event_inventory(
            &crate::product_tool(Product::Breg)?,
            &project,
            terminate,
        )?;
        hook.check_delivery(&deliveries)?;
    }
    Ok(())
}

// Request-only contracts describe input. They need no endpoint or credentials.
// Inspect the checked source for eligibility and repeat on the actual package.
fn compatible(
    id: &LocalId,
    manifest: &Value,
    path: &Path,
    plan: &Plan,
) -> Result<BTreeMap<String, Vec<u8>>> {
    let binding = plan.bindings.flow.get(id);
    let mut inputs = BTreeMap::new();
    let connections = manifest["connections"].as_object();
    if let Some(binding) = binding {
        ensure!(
            !binding.providers.is_empty()
                && binding.providers.iter().all(|(alias, provider)| connections
                    .and_then(|c| c.get(alias.as_str()))
                    .and_then(Value::as_str)
                    == Some(provider.provider.as_str())),
            "Unexpected owner binding for {id}."
        );
    }
    for (alias, provider) in connections.into_iter().flatten() {
        if binding.is_some_and(|b| b.providers.keys().any(|key| key.as_str() == alias)) {
            continue;
        }
        let name = provider.as_str().context("Invalid provider name.")?;
        ensure!(
            plan::identifier(alias) && name.split('.').all(plan::identifier),
            "Invalid provider name."
        );
        let bytes = plan::read(
            &path
                .join("contracts/providers")
                .join(format!("{name}.json")),
            1024 * 1024,
        )?;
        let contract: Value = serde_json::from_slice(&bytes)?;
        ensure!(
            contract["provider"] == name
                && contract["requests"]
                    .as_object()
                    .is_some_and(|r| !r.is_empty())
                && ["operations", "events"].iter().all(|key| contract
                    .get(key)
                    .is_none_or(|v| v.as_object().is_some_and(|map| map.is_empty()))),
            "No development owner binding for {name}. Check bindings.flow.{id}."
        );
        inputs.insert(alias.to_owned(), bytes);
    }
    ensure!(
        machine_role(manifest).is_some() || binding.is_some_and(|b| b.hook.is_some()),
        "A common machine caller role is missing."
    );
    Ok(inputs)
}

pub(crate) fn select(
    inventory: Option<&DevelopmentFlows>,
    checks: &mut Vec<UnstartedFlow>,
    plan: &Plan,
) -> Result<BTreeMap<String, PathBuf>> {
    let mut selected = BTreeMap::new();
    let Some(inventory) = inventory else {
        return Ok(selected);
    };
    let mut labels = BTreeSet::new();
    for check in checks
        .iter_mut()
        .filter(|check| check.check == FlowCheck::Passed)
    {
        let project = inventory
            .projects
            .iter()
            .find(|p| p.id == check.project)
            .context("missing Flow project")?;
        let id = project.id.as_str();
        if let Err(reason) = eligible(&project.id, &project.project, plan) {
            check.message.push_str(&format!(" {reason}"));
        } else {
            ensure!(labels.insert(label(id)), "Flow database labels collide");
            selected.insert(id.to_owned(), project.project.clone());
        }
    }
    checks.retain(|check| !selected.contains_key(check.project.as_str()));
    Ok(selected)
}

fn host_args(dir: &Path) -> Vec<OsString> {
    vec![
        "--posture".into(),
        "development".into(),
        "--installation".into(),
        dir.join("installation.yaml").into(),
        "--runtime".into(),
        dir.join("runtime.yaml").into(),
    ]
}

fn host_report(command: &mut Command, action: &str, terminate: &AtomicBool) -> Result<Value> {
    command.stderr(Stdio::inherit());
    let (status, report) = collect_tool_report(command, "flow-host", action, terminate, false)
        .with_context(|| format!("flow-host {action} failed. Check the host diagnostics."))?;
    ensure!(status.success(), "flow-host {action} failed");
    Ok(report)
}

pub(crate) fn call(
    run: &str,
    project: &str,
    start: Option<(String, String)>,
    status: Option<Uuid>,
) -> Result<Value> {
    crate::require_development(crate::declared(None))
        .map_err(|(_, message, _)| anyhow::anyhow!("{message}"))?;
    ensure!(plan::identifier(project), "invalid Flow project ID");
    let root = run_dir(run)?;
    let report = status_at(&root, run)?;
    ensure!(report["status"] == "ready", "development run is not ready");
    let host = &report["flows"][project];
    ensure!(
        host["role"].is_string(),
        "no running Flow project with a machine caller by that name"
    );
    let dir = root.join(format!("flow.{project}"));
    let token = Issuer::load(&root)?.functions_token(
        host["issuer"].as_str().context("missing Flow issuer")?,
        host["audience"].as_str().context("missing Flow audience")?,
        "dev-caller",
        &BTreeSet::from([if start.is_some() {
            "flow:start"
        } else {
            "flow:status"
        }
        .to_owned()]),
        report["expires_at"]
            .as_u64()
            .context("missing run expiry")?,
    )?;
    let mut command = child_command(&component_binary("flow", "RSTACK_FLOW_HOST_BIN")?);
    command
        .args(host_args(&dir))
        .args(["call", "--token-ref", "secret:env/RSTACK_FLOW_CALL"])
        .env("RSTACK_FLOW_CALL", token.as_str());
    if let Some((process, key)) = start {
        command
            .arg("start")
            .arg(process)
            .arg(format!("--key={key}"))
            .stdin(Stdio::inherit());
    } else {
        command
            .arg("status")
            .arg(status.context("missing run ID")?.to_string());
    }
    let mut response = host_report(&mut command, "call", &AtomicBool::new(false))?;
    response["schema_version"] = json!(crate::SCHEMA);
    Ok(response)
}

pub(super) struct WorkerToken {
    file: String,
    identity: String,
    owner: String,
}

impl ProductRunner<'_> {
    pub(crate) fn refresh_flow_tokens(&self, expires: u64) -> Result<()> {
        for token in &self.flow_tokens {
            let entry = self
                .input
                .plan
                .products
                .iter()
                .find(|p| p.key() == token.owner)
                .context("missing Flow owner")?;
            let issuer = self.issuer.as_ref().context("missing run issuer")?;
            let bearer = issuer.token_for_project(
                &self.input,
                &self.input.plan.people[&token.identity],
                entry,
                expires,
            )?;
            self.secret(&token.file, bearer.as_bytes())?;
        }
        Ok(())
    }

    pub(crate) fn start_flows(
        &mut self,
        mut database: Option<&mut Database>,
        issuer: &Issuer,
        urls: &BTreeMap<String, String>,
        skipped: &mut Vec<UnstartedFlow>,
    ) -> Result<BTreeMap<String, Value>> {
        let mut hosts = BTreeMap::new();
        let input = self.input.clone();
        for (id, project) in &input.flows {
            self.ensure_active()?;
            let before = self.children.len();
            let tokens = self.flow_tokens.len();
            let host = self.start_flow(
                id,
                project,
                database.as_deref_mut().context(NEEDS_DATABASE)?,
                issuer,
                urls,
            );
            match host {
                Ok(host) => {
                    hosts.insert(id.clone(), host);
                }
                Err(error) if self.children.len() == before => {
                    self.ensure_active()?;
                    self.flow_tokens.truncate(tokens);
                    skipped.push(UnstartedFlow {
                        project: LocalId::new(id).context("invalid Flow ID")?,
                        check: FlowCheck::Passed,
                        message: format!("Flow project {id} is checked, not started. {error}"),
                    });
                }
                Err(error) => return Err(error),
            }
        }
        Ok(hosts)
    }

    fn start_flow(
        &mut self,
        id: &str,
        project: &Path,
        database: &mut Database,
        issuer: &Issuer,
        urls: &BTreeMap<String, String>,
    ) -> Result<Value> {
        ensure!(
            database.product_transport() != DatabaseTransport::PrivateNetworkPlaintext,
            "Flow requires verified-tls or loopback-plaintext for PostgreSQL. Remove transport=private-network-plaintext and configure verified TLS."
        );
        let name = format!("flow-{id}");
        // Keep directories distinct from secrets even for IDs like quote-jwks.
        let dir = self.root.join(format!("flow.{id}"));
        private_directory(&dir)?;
        let package = dir.join("package");
        let flow = component_binary("flow", "RSTACK_FLOW_BIN")?;
        let binary = component_binary("flow", "RSTACK_FLOW_HOST_BIN")?;
        let (status, build) = collect_tool_report(
            child_command(&flow)
                .arg("build")
                .arg(project)
                .arg("--output")
                .arg(&package)
                .args(["--format", "json"]),
            "flow",
            "build",
            self.terminate,
            true,
        )?;
        ensure!(
            status.success() && build["ok"] == true,
            "cannot build Flow project {id}"
        );
        let digest = build["digest"].as_str().context("missing Flow digest")?;
        let manifest = read_generated_yaml(&package.join("flow.yaml"), 1024 * 1024)?;
        let secrets = json!({"file":{"root":self.root},"environment":{}});
        let mut installation = json!({
            "apiVersion":"id.registrystack.org/formats/flow/installation/v1alpha2",
            "kind":"FlowInstallation","secretProviders":secrets,"providers":{},"hooks":{},
            "workLimits":{"rows":100,"predicates":1000,"tables":4,"bytes":1048576}
        });
        let mut roles = json!({});
        let role = machine_role(&manifest);
        let project_id = LocalId::new(id).context("invalid Flow project")?;
        let input = self.input.clone();
        for (alias, bytes) in compatible(&project_id, &manifest, &package, &input.plan)? {
            let file = format!("binding-{}-contract-{alias}", label(id));
            installation["providers"][&alias] = json!({
                "provider":manifest["connections"][&alias],
                "contractRef": self.secret(&file, &bytes)?,
                "expectedDigest":sha256_uri(&bytes)
            });
        }
        if let Some(role) = role {
            roles[role] = json!({"actorKind":"service","accessProfiles":{"flow":["intake"]}});
        } else {
            roles["dev-observer"] =
                json!({"actorKind":"service","accessProfiles":{"flow":["inspect"]}});
        }
        let reservation = if let Some(binding) = input.plan.bindings.flow.get(&project_id) {
            ensure!(
                digest == binding.expected_digest.as_str(),
                "No reviewed owner bindings for this package revision."
            );
            binding.validate(&input.plan)?;
            binding.bind(
                self,
                &format!("binding-{}", label(id)),
                &package,
                urls,
                &mut installation,
                &mut roles,
            )?
        } else {
            ReservedListener::bind(([127, 0, 0, 1], 0))?
        };
        let address = reservation.local_addr()?;
        let db = database.provision(&label(id), false, false)?;
        // Flow development requires one login for migration and serving.
        // Only this run's disposable database gives it CREATE SCHEMA.
        let mut connection = database_config(self.root, &name, db.transport);
        connection["migrationUrlRef"] = connection["runtimeUrlRef"].clone();
        self.secret(&format!("{name}-runtime-url"), db.migration.as_bytes())?;
        self.secret(
            &format!("{name}-jwks"),
            &serde_json::to_vec(&issuer.public_jwks())?,
        )?;
        self.secret(&format!("{name}-audit"), random_secret()?.as_bytes())?;
        let audience = format!("urn:rstack:dev:{}:{id}", self.input.run_id);
        let authority = format!("https://{}.dev.invalid", self.input.run_id);
        let service = json!({"apiVersion":"id.registrystack.org/formats/rstack/service/v1alpha1","kind":"RStackService","roles":roles});
        let clients = match role {
            Some(role) => {
                json!({"dev-caller":{"role":role,"scopes":{"flow:start":"start","flow:status":"read-own"}}})
            }
            None => {
                json!({"dev-observer":{"role":"dev-observer","scopes":{"flow:status":"read-own"}}})
            }
        };
        let runtime = json!({
            "apiVersion":"id.registrystack.org/formats/flow/runtime/v1alpha1","kind":"FlowRuntimeConfig",
            "institution":"development","databaseId":label(id),"secretProviders":secrets,
            "database":connection,
            "package":{"root":package,"expectedDigest":digest},"service":dir.join("service.yaml"),
            "listener":{"bind":address.to_string(),"tlsTermination":"development-loopback"},
            "authentication":{"issuer":authority,"audience":audience,
                "jwksSource":{"type":"static","documentRef":secret_ref(&format!("{name}-jwks"))}},
            "clients":clients,"audit":{"hashKeyRef":secret_ref(&format!("{name}-audit"))},
            "auditFile":dir.join("audit.jsonl"),"sweepSeconds":1,"maximumDelaySeconds":15,
            "retention":{"payloadSeconds":86400,"historySeconds":86400,"auditSeconds":2592000,"backupSeconds":604800}
        });
        for (file, value) in [
            ("runtime", runtime),
            ("installation", installation),
            ("service", service),
        ] {
            write_private(&dir.join(format!("{file}.yaml")), &generated_yaml(&value)?)?;
        }
        let args = host_args(&dir);
        let invoke = |action: &str, options: &[&str]| {
            host_report(
                child_command(&binary).args(&args).arg(action).args(options),
                action,
                self.terminate,
            )
        };
        invoke("migrate", &[])?;
        let plan = invoke("plan", &[])?;
        invoke(
            "apply",
            &[
                "--approved-plan",
                plan["planDigest"]
                    .as_str()
                    .context("missing activation plan")?,
                "--operator",
                "rstack-dev",
            ],
        )?;
        let mut command = guard::Command::new(self.root, &name, &binary)?;
        command.args(args).arg("serve");
        self.start_runtime(
            RuntimeKind::Project {
                id: id.to_owned(),
                name,
            },
            command,
            reservation,
            "/ready",
        )?;
        let mut report =
            json!({"origin":format!("http://{address}"),"issuer":authority,"audience":audience});
        if let Some(role) = role {
            report["role"] = json!(role);
        }
        Ok(report)
    }
}

// Only the development plan may select worker identities. Flow owns the
// component-specific projections and validates them during planning.
use registry_platform_yaml::{Digest, ExternalId, UniqueList};

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
pub(crate) struct FlowBinding {
    expected_digest: Digest,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "plan::keyed_schema::<LocalId, FlowProvider>")
    )]
    providers: BTreeMap<LocalId, FlowProvider>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    hook: Option<FlowHook>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct FlowProvider {
    owner: LocalId,
    provider: ExternalId,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "plan::keyed_schema::<LocalId, FlowOperation>")
    )]
    operations: BTreeMap<LocalId, FlowOperation>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct FlowOperation {
    identity: LocalId,
    role: LocalId,
    profile: LocalId,
    scopes: UniqueList<ExternalId>,
    variants: Vec<FlowVariant>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
struct FlowVariant {
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "plan::keyed_schema::<ExternalId, String>")
    )]
    settings: BTreeMap<ExternalId, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    register: Option<serde_json::Map<String, Value>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    human: Option<serde_json::Map<String, Value>>,
}

#[derive(Deserialize, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct FlowHook {
    process: LocalId,
    destination: LocalId,
    registry: LocalId,
    provider: LocalId,
    event_type: ExternalId,
    schema: ExternalId,
    object_type: LocalId,
    #[cfg_attr(
        feature = "schema",
        schemars(schema_with = "plan::keyed_schema::<ExternalId, ExternalId>")
    )]
    projection: BTreeMap<ExternalId, ExternalId>,
    replay_seconds: registry_platform_yaml::BoundedU32<1, 31536000>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    predecessor_field: Option<ExternalId>,
}

// Use Flow's published, type-derived projection contracts without linking its
// runtime. The development issuer is never an authored projection member.
fn projection_definitions() -> Value {
    let mut schema: Value = serde_json::from_str(include_str!(
        "../../../products/flow/generated/installation/installation.v1alpha2.schema.json"
    ))
    .expect("committed Flow installation schema");
    let mut defs = schema["$defs"].take();
    for (name, field) in [
        ("RegisterFiling", "issuer"),
        ("HumanConfig", "initiatorIssuer"),
    ] {
        defs[name]["properties"]
            .as_object_mut()
            .unwrap()
            .remove(field)
            .expect("run issuer member");
        defs[name]["required"]
            .as_array_mut()
            .unwrap()
            .retain(|key| key != field);
    }
    defs
}

#[cfg(feature = "schema")]
pub(crate) fn projection_schemas(defs: &mut serde_json::Map<String, Value>) {
    // Only carry definitions reachable from the two supported operations.
    fn import(value: &Value, source: &Value, defs: &mut serde_json::Map<String, Value>) {
        match value {
            Value::Object(map) => {
                if let Some(name) = map
                    .get("$ref")
                    .and_then(Value::as_str)
                    .and_then(|r| r.strip_prefix("#/$defs/"))
                {
                    if let Some(existing) = defs.get(name) {
                        assert_eq!(
                            existing, &source[name],
                            "conflicting schema definition {name}"
                        );
                    } else {
                        defs.insert(name.to_owned(), source[name].clone());
                        import(&source[name], source, defs);
                    }
                }
                for child in map.values() {
                    import(child, source, defs);
                }
            }
            Value::Array(list) => {
                for child in list {
                    import(child, source, defs);
                }
            }
            _ => {}
        }
    }
    let source = projection_definitions();
    for (field, name) in [("human", "HumanConfig"), ("register", "RegisterConfig")] {
        let reference = json!({"$ref":format!("#/$defs/{name}")});
        import(&reference, &source, defs);
        defs.get_mut("FlowVariant").unwrap()["properties"][field] = reference;
    }
}

impl FlowVariant {
    fn matches_owner(&self, product: Product) -> bool {
        use std::sync::LazyLock;
        static PROJECTION: LazyLock<jsonschema::JSONSchema> = LazyLock::new(|| {
            jsonschema::JSONSchema::options()
                .with_draft(jsonschema::Draft::Draft202012)
                .compile(&json!({"$defs":projection_definitions(),"properties":{
                    "human":{"$ref":"#/$defs/HumanConfig"},
                    "register":{"$ref":"#/$defs/RegisterConfig"}
                }}))
                .expect("valid Flow projection schemas")
        });
        matches!(
            (product, &self.register, &self.human),
            (Product::Breg, Some(_), None) | (Product::Casework, None, Some(_))
        ) && PROJECTION.is_valid(&json!(self))
    }
}

impl FlowHook {
    fn check_delivery(&self, deliveries: &[Value]) -> Result<()> {
        // The native schema URN includes BReg's registry ID. Require the
        // entire schema digest and the destination of this exact event.
        let prefix = format!("urn:breg:event-schema:{}:", self.registry);
        ensure!(self.schema.as_str().starts_with(&prefix) && deliveries.iter().any(|delivery| {
            delivery["destinationId"] == self.destination.as_str()
                && delivery["dataSchema"] == self.schema.as_str()
                && delivery["eventId"] == self.event_type.as_str()
                && delivery["owner"]["recordType"] == self.object_type.as_str()
        }), "The signed hook does not match the BReg delivery for {}. Check registry, schema, event type and object type.", self.destination);
        Ok(())
    }
}

impl FlowBinding {
    fn destination<'a>(&self, plan: &'a Plan) -> Result<Option<&'a crate::external_breg::Hook>> {
        let Some(hook) = &self.hook else {
            return Ok(None);
        };
        let source = self
            .providers
            .get(&hook.provider)
            .context("Missing hook provider.")?;
        ensure!(
            source.owner.as_str() == "breg",
            "A signed hook requires the local BReg owner."
        );
        let destination = plan
            .external_breg
            .as_ref()
            .and_then(|breg| breg.hooks.get(hook.destination.as_str()))
            .with_context(|| format!("Missing signed BReg hook {}.", hook.destination))?;
        ensure!(
            destination.path == format!("/v1/triggers/{}/hooks", hook.process),
            "The BReg hook does not target the declared process."
        );
        Ok(Some(destination))
    }

    fn validate(&self, plan: &Plan) -> Result<()> {
        for provider in self.providers.values() {
            let owner = provider.owner.as_str();
            let entry = plan
                .products
                .iter()
                .find(|p| p.key() == owner)
                .with_context(|| format!("Missing owner {owner}."))?;
            ensure!(
                matches!(entry.product, Product::Breg | Product::Casework)
                    && provider.provider.as_str().split('.').all(plan::identifier)
                    && !provider.operations.is_empty(),
                "Unsupported development provider for {owner}."
            );
            for grant in provider.operations.values() {
                let identity = grant.identity.as_str();
                let person = plan
                    .people
                    .get(identity)
                    .with_context(|| format!("Missing owner identity {identity}."))?;
                let access = person.grant_for(entry).context("Missing owner grant.")?;
                ensure!(
                    grant.role.as_str() == person.client
                        && grant.role.as_str() == person.subject
                        && grant.profile.as_str() == access.profile
                        && access.additional_profiles.is_empty()
                        && access.claims.get(ACTOR_KIND_CLAIM).and_then(Value::as_str)
                            == Some(ActorKind::Service.as_str())
                        && grant.scopes.len() == access.scopes.len()
                        && grant
                            .scopes
                            .iter()
                            .all(|scope| access.scopes.iter().any(|s| s == scope.as_str())),
                    "Owner identity {identity} needs the exact service role, profile and scopes."
                );
                ensure!(
                    !grant.variants.is_empty()
                        && grant
                            .variants
                            .iter()
                            .all(|v| v.matches_owner(entry.product)),
                    "Flow operation does not match owner {owner}."
                );
            }
        }
        self.destination(plan)?;
        Ok(())
    }

    fn bind(
        &self,
        runner: &mut ProductRunner<'_>,
        name: &str,
        package: &Path,
        urls: &BTreeMap<String, String>,
        installation: &mut Value,
        roles: &mut Value,
    ) -> Result<ReservedListener> {
        let input = &runner.input;
        let listener = if let (Some(hook), Some(destination)) =
            (&self.hook, self.destination(&input.plan)?)
        {
            hook.check_delivery(&runner.flow_deliveries)?;
            let address = url::Url::parse(destination.origin.as_str())?;
            let port = address
                .port_or_known_default()
                .context("missing hook port")?;
            let ip: IpAddr = address
                .host_str()
                .context("missing hook address")?
                .parse()?;
            ensure!(ip.is_loopback(), "expected a loopback hook");
            let listener = ReservedListener::bind((ip, port))?;
            let key = crate::external_breg::ExternalBreg::hook_key(&input.project, destination)?;
            let mut value = serde_json::to_value(hook)?;
            for field in ["process", "destination", "registry"] {
                value.as_object_mut().unwrap().remove(field);
            }
            value["hmacSha256KeyRef"] = json!(runner.secret(&format!("{name}-hook"), &key)?);
            value["source"] = json!(format!(
                "urn:registrystack:registry:{}:instance:{}",
                hook.registry,
                runner.database_identity("breg")
            ));
            installation["hooks"][hook.process.as_str()] = value;
            listener
        } else {
            ReservedListener::bind(([127, 0, 0, 1], 0))?
        };
        let mut profiles: BTreeMap<&str, BTreeMap<&str, BTreeSet<&str>>> = BTreeMap::new();
        for (alias, provider) in &self.providers {
            let owner = provider.owner.as_str();
            let entry = input
                .plan
                .products
                .iter()
                .find(|p| p.key() == owner)
                .context("missing owner project")?;
            let path = package
                .join("contracts/providers")
                .join(format!("{}.json", provider.provider));
            let bytes = plan::read(&path, 1024 * 1024)?;
            let mut target = json!({"provider":provider.provider,
                "endpoint":urls.get(owner).context("Missing running owner endpoint.")?,
                "audience":entry.audience,"contractRef":runner.secret(&format!("{name}-contract-{alias}"),&bytes)?,
                "expectedDigest":sha256_uri(&bytes),"operations":{}});
            for (operation, grant) in &provider.operations {
                let identity = grant.identity.as_str();
                crate::check_person_issuance(input, identity)?;
                let file = format!("{name}-token-{}", runner.flow_tokens.len());
                let mut variants = serde_json::to_value(&grant.variants)?;
                for variant in variants.as_array_mut().unwrap() {
                    if let Some(filing) = variant.pointer_mut("/register/read/filing") {
                        ensure!(
                            filing.is_object() && filing.get("issuer").is_none(),
                            "The run supplies the filing issuer."
                        );
                        filing["issuer"] = json!(input.plan.issuer);
                    }
                    if let Some(human) = variant.get_mut("human") {
                        ensure!(
                            human.get("initiatorIssuer").is_none(),
                            "The run supplies the initiator issuer."
                        );
                        if human.get("initiatorClaim").is_some() {
                            human["initiatorIssuer"] = json!(input.plan.issuer);
                        }
                    }
                }
                target["operations"][operation.as_str()] = json!({"role":grant.role,"profile":grant.profile,
                    "variants":variants,"attemptTimeoutMilliseconds":5000,"tokenRef":secret_ref(&file)});
                profiles
                    .entry(grant.role.as_str())
                    .or_default()
                    .entry(entry.product.name())
                    .or_default()
                    .insert(grant.profile.as_str());
                runner.flow_tokens.push(WorkerToken {
                    file,
                    identity: identity.to_owned(),
                    owner: owner.to_owned(),
                });
            }
            installation["providers"][alias.as_str()] = target;
        }
        for (role, products) in profiles {
            ensure!(
                roles.get(role).is_none(),
                "Worker and caller roles must be separate."
            );
            roles[role] = json!({"actorKind":"service","accessProfiles":products});
        }
        runner.refresh_flow_tokens(clock()? + input.ttl_seconds)?;
        Ok(listener)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flow_requires_the_same_machine_role_for_each_callable_process() {
        let mut project = json!({"processes":{
            "first":{"callers":{"machine":{"roles":["supervisor","clerk"]}}},
            "second":{"callers":{"machine":{"roles":["clerk"]}}},
            "event":{}
        }});
        assert_eq!(machine_role(&project), Some("clerk"));
        project["processes"]["second"]["callers"]["machine"]["roles"] = json!(["counter"]);
        assert_eq!(machine_role(&project), None);
    }

    fn fixture() -> Value {
        json!({"expectedDigest":format!("sha256:{}", "a".repeat(64)), "providers":{
            "records":{"owner":"breg","provider":"breg.directory","operations":{
                "lookup":{"identity":"reader","role":"worker","profile":"lookup","scopes":["read"],
                  "variants":[{"settings":{},"register":{"source":"directory",
                    "registryRevision":format!("sha256:{}", "a".repeat(64)),
                    "read":{"recordType":"entry","route":"entries","dataset":"directory",
                            "recordId":"id","fields":{"name":"name"}}}}]}
            }}
        }})
    }

    fn plan() -> Plan {
        serde_json::from_value(json!({
            "issuer":"https://identity.example.test",
            "products":[{"product":"breg","project":".","audience":"registry"}],
            "people":{"reader":{"subject":"worker","client":"worker","grants":{"breg":{
                "profile":"lookup","scopes":["read"],"claims":{"registry_actor_kind":"service"}
            }}}},
            "journeyFile":"dev-journeys.yaml"
        }))
        .unwrap()
    }

    #[test]
    fn flow_binding_requires_exact_identity_profile_role_scopes_and_owner() {
        let valid: FlowBinding = serde_json::from_value(fixture()).unwrap();
        let mut plan = plan();
        valid.validate(&plan).unwrap();
        for (field, value) in [
            ("role", json!("clerk")),
            ("profile", json!("admin")),
            ("identity", json!("missing")),
            ("scopes", json!(["read", "write"])),
            ("scopes", json!([])),
        ] {
            let mut mapping = fixture();
            mapping["providers"]["records"]["operations"]["lookup"][field] = value;
            let binding: FlowBinding = serde_json::from_value(mapping).unwrap();
            assert!(binding.validate(&plan).is_err(), "{field}");
        }
        plan.people
            .get_mut("reader")
            .unwrap()
            .grants
            .get_mut(&Product::Breg)
            .unwrap()
            .claims
            .insert(ACTOR_KIND_CLAIM.into(), json!("human"));
        assert!(valid.validate(&plan).is_err());
        plan.products.clear();
        assert_eq!(
            valid.validate(&plan).unwrap_err().to_string(),
            "Missing owner breg."
        );
    }

    #[test]
    fn duplicate_worker_scopes_are_refused() {
        let mut mapping = fixture();
        mapping["providers"]["records"]["operations"]["lookup"]["scopes"] = json!(["read", "read"]);
        assert!(serde_json::from_value::<FlowBinding>(mapping).is_err());
    }

    #[test]
    fn flow_bindings_reject_credentials_endpoints_and_external_operations() {
        for (path, field) in [
            ("/providers/records", "endpoint"),
            ("/providers/records", "contractRef"),
            ("/providers/records/operations/lookup", "privateKeyJwt"),
            ("/providers/records/operations/lookup", "tokenRef"),
            (
                "/providers/records/operations/lookup/variants/0",
                "directHttp",
            ),
            ("", "issuer"),
        ] {
            let mut mapping = fixture();
            mapping.pointer_mut(path).unwrap()[field] = json!("forbidden");
            assert!(
                serde_json::from_value::<FlowBinding>(mapping).is_err(),
                "{field}"
            );
        }
    }
}
