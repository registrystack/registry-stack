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

pub(crate) fn eligible(path: &Path, plan: &Plan) -> Result<()> {
    component_binary("flow", "RSTACK_FLOW_HOST_BIN")
        .context("Install flow-host with rstack install flow.")?;
    ensure!(
        plan.jwks_uri().is_none(),
        "Flow needs the development issuer."
    );
    let manifest = read_generated_yaml(&path.join("flow.yaml"), 1024 * 1024)
        .map_err(|_| anyhow::anyhow!("Cannot inspect flow.yaml."))?;
    if let Some(connections) = manifest["connections"]
        .as_object()
        .filter(|c| !c.is_empty())
    {
        let mapping = Mapping::bundled()?;
        ensure!(
            connections.len() == mapping.providers.len()
                && mapping
                    .providers
                    .iter()
                    .all(|(alias, p)| connections.get(alias) == Some(&p["provider"])),
            "No development owner binding for {}.",
            connections
                .values()
                .filter_map(Value::as_str)
                .collect::<Vec<_>>()
                .join(", ")
        );
        mapping.validate(plan)?;
    } else {
        ensure!(
            machine_role(&manifest).is_some(),
            "A common machine caller role is missing."
        );
    }
    Ok(())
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
        if let Err(reason) = eligible(&project.project, plan) {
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
                        project: LocalId::new(id)
                            .map_err(|_| anyhow::anyhow!("invalid Flow ID"))?,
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
        let reservation = if let Some(role) = role {
            ensure!(
                manifest["connections"]
                    .as_object()
                    .is_none_or(|v| v.is_empty()),
                "Flow owner bindings changed"
            );
            roles[role] = json!({"actorKind":"service","accessProfiles":{"flow":["intake"]}});
            ReservedListener::bind(([127, 0, 0, 1], 0))?
        } else {
            let mapping = Mapping::bundled()?;
            ensure!(
                digest == mapping.digest,
                "No reviewed owner bindings for this package revision."
            );
            mapping.validate(&self.input.plan)?;
            roles = mapping.roles.clone();
            roles["dev-observer"] =
                json!({"actorKind":"service","accessProfiles":{"flow":["inspect"]}});
            mapping.bind(self, &name, &package, urls, &mut installation)?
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

// Only a reviewed, bundled owner mapping can select worker identities.
// A provider export alone supplies neither field projections nor authority.
#[derive(Deserialize)]
struct Mapping {
    digest: String,
    issuer: String,
    process: String,
    destination: String,
    hook: Value,
    providers: BTreeMap<String, Value>,
    roles: Value,
}

impl Mapping {
    fn bundled() -> Result<Self> {
        Ok(serde_json::from_str(include_str!(
            "../../../products/flow/integration/dev-permit.json"
        ))?)
    }

    fn destination<'a>(&self, plan: &'a Plan) -> Result<&'a crate::external_breg::Hook> {
        let hook = plan
            .external_breg
            .as_ref()
            .and_then(|breg| breg.hooks.get(&self.destination))
            .with_context(|| format!("Missing signed BReg hook {}.", self.destination))?;
        ensure!(
            hook.path == format!("/v1/triggers/{}/hooks", self.process),
            "The BReg hook does not target the declared process."
        );
        Ok(hook)
    }

    fn validate(&self, plan: &Plan) -> Result<()> {
        for provider in self.providers.values() {
            let owner = provider["owner"].as_str().context("missing owner")?;
            let entry = plan
                .products
                .iter()
                .find(|p| p.key() == owner && p.product.name() == owner)
                .with_context(|| format!("Missing owner {owner}."))?;
            for grant in provider["operations"]
                .as_object()
                .context("missing operations")?
                .values()
            {
                let identity = grant["identity"].as_str().context("missing identity")?;
                let person = plan
                    .people
                    .get(identity)
                    .with_context(|| format!("Missing owner identity {identity}."))?;
                let access = person.grant_for(entry).context("Missing owner grant.")?;
                ensure!(
                    grant["role"] == person.client
                        && grant["role"] == person.subject
                        && grant["profile"] == access.profile
                        && access.additional_profiles.is_empty(),
                    "Owner identity {identity} needs the exact reviewed profile."
                );
            }
        }
        ensure!(
            plan.issuer == self.issuer,
            "The owner issuer does not match the reviewed binding."
        );
        self.destination(plan)?;
        Ok(())
    }

    fn bind(
        mut self,
        runner: &mut ProductRunner<'_>,
        name: &str,
        package: &Path,
        urls: &BTreeMap<String, String>,
        installation: &mut Value,
    ) -> Result<ReservedListener> {
        let input = &runner.input;
        let destination = self.destination(&input.plan)?;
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
        self.hook["hmacSha256KeyRef"] = json!(runner.secret(&format!("{name}-hook"), &key)?);
        self.hook["source"] = json!(self.hook["source"]
            .as_str()
            .context("missing hook source")?
            .replace("{run}", &input.run_id));
        installation["hooks"][&self.process] = self.hook;

        for (alias, mut provider) in self.providers {
            let owner = provider
                .as_object_mut()
                .and_then(|p| p.remove("owner"))
                .context("missing owner")?;
            let owner = owner.as_str().context("invalid owner")?;
            let entry = input
                .plan
                .products
                .iter()
                .find(|p| p.key() == owner)
                .context("missing owner project")?;
            provider["endpoint"] =
                json!(urls.get(owner).context("Missing running owner endpoint.")?);
            provider["audience"] = json!(entry.audience);
            let path = package.join("contracts/providers").join(format!(
                "{}.json",
                provider["provider"].as_str().context("missing provider")?
            ));
            let bytes = plan::read(&path, 1024 * 1024)?;
            provider["contractRef"] = json!(runner.secret(&format!("{name}-{alias}"), &bytes)?);
            provider["expectedDigest"] = json!(sha256_uri(&bytes));
            for grant in provider["operations"]
                .as_object_mut()
                .context("missing grants")?
                .values_mut()
            {
                let identity = grant
                    .as_object_mut()
                    .and_then(|g| g.remove("identity"))
                    .context("missing identity")?;
                let identity = identity.as_str().context("invalid identity")?;
                crate::check_person_issuance(input, identity)?;
                let file = format!("{name}-{identity}");
                grant["tokenRef"] = json!(secret_ref(&file));
                runner.flow_tokens.push(WorkerToken {
                    file,
                    identity: identity.to_owned(),
                    owner: owner.to_owned(),
                });
            }
            installation["providers"][alias] = provider;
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

    #[test]
    fn flow_permit_binding_requires_the_casework_owner() {
        let plan: Plan = serde_json::from_value(json!({
            "issuer": "https://identity.municipal.example.test",
            "products": [{"product": "breg", "project": ".", "audience": "registry"}],
            "people": {},
            "journeyFile": "dev-journeys.yaml"
        }))
        .unwrap();
        let err = Mapping::bundled().unwrap().validate(&plan).unwrap_err();
        assert_eq!(err.to_string(), "Missing owner casework.");
    }
}
