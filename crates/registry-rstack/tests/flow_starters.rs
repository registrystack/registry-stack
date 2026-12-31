// SPDX-License-Identifier: Apache-2.0
//! A starter is ready to copy only if the installed host can use its package.
//! The Flow host suite builds the two Flow binaries in their respective workspaces.
use registry_rstack_service::installation::{
    flow_installation, flow_operation, flow_runtime, flow_variant, FlowCallContext, FlowClient,
    FlowConnection, FlowDestination, FlowRetention, FlowRuntime, StepFacts,
};
use serde_json::{json, Value};
use std::{collections::BTreeMap, env, fs, path::Path, process::Command};

fn report(cmd: &mut Command) -> Result<Value, String> {
    let output = cmd.args(["--format", "json"]).output().unwrap();
    let result: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{cmd:?}: {}", String::from_utf8_lossy(&output.stderr)));
    if !output.status.success() {
        let problems: Vec<_> = result["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| format!("{} {}", d["code"], d["message"]))
            .collect();
        return Err(format!(
            "{}: {}",
            Path::new(cmd.get_program())
                .file_name()
                .unwrap()
                .to_string_lossy(),
            problems.join(", ")
        ));
    }
    Ok(result)
}

fn destination<'a>(
    alias: &'a str,
    contract: &Value,
    workers: &BTreeMap<&str, &str>,
    components: &Value,
) -> Result<Option<FlowDestination<'a>>, String> {
    let operations_offered = contract["operations"].as_object().unwrap();
    if contract["capabilityVersion"] != 2 || operations_offered.is_empty() {
        return Ok(None);
    }
    let provider = contract["provider"].as_str().unwrap();
    let digest = format!("sha256:{}", "e".repeat(64));
    let facts = StepFacts {
        package_digest: Some(&digest),
        channel: Some("email"),
        ..StepFacts::default()
    };
    let mut operations = serde_json::Map::new();
    for (name, offers) in operations_offered {
        let variants = offers
            .as_array()
            .unwrap()
            .iter()
            .map(|offer| {
                let mut selection = components[provider][name].clone();
                if selection.is_null() {
                    flow_variant(offer, contract, &facts)
                } else {
                    selection["settings"] = offer["settings"].clone();
                    Ok(selection)
                }
            })
            .collect::<Result<_, _>>()?;
        operations.insert(
            name.clone(),
            flow_operation(workers[alias], "work", Some("token"), variants),
        );
    }
    Ok(Some(FlowDestination {
        endpoint: "https://service.example",
        audience: alias,
        operations,
    }))
}

fn write_settings(root: &Path, plan: &Value, digest: &str) -> Result<(), String> {
    let mut roles =
        json!({"operator":{"actorKind":"service","accessProfiles":{"flow":["inspect"]}}});
    let mut clients = BTreeMap::from([(
        "operator",
        FlowClient {
            role: "operator",
            scopes: BTreeMap::from([("inspect", "read-all")]),
            may_name_person: false,
        },
    )]);
    let mut workers = BTreeMap::new();
    for process in plan["processes"].as_object().unwrap().values() {
        let definition = &process["definition"];
        for role in definition["callers"]["machine"]["roles"]
            .as_array()
            .into_iter()
            .flatten()
        {
            let name = role.as_str().unwrap();
            roles[name] = json!({"actorKind":"service","accessProfiles":{"flow":["intake"]}});
            clients.insert(
                name,
                FlowClient {
                    role: name,
                    scopes: BTreeMap::from([("submit", "start")]),
                    may_name_person: process["steps"]
                        .as_object()
                        .unwrap()
                        .values()
                        .any(|step| step["settings"]["selector"] == "initiator"),
                },
            );
        }
        let worker = &definition["asService"];
        if let Some(role) = worker["role"].as_str() {
            roles[role] = json!({"actorKind":"service","accessProfiles":{}});
            for alias in worker["products"].as_array().unwrap() {
                let alias = alias.as_str().unwrap();
                roles[role]["accessProfiles"][alias] = json!(["work"]);
                workers.insert(alias, role);
            }
        }
    }
    let service = root.join("service.yaml");
    fs::write(&service, json!({
        "apiVersion":"id.registrystack.org/formats/rstack/service/v1alpha1","kind":"RStackService",
        "roles":roles,"products":{"flow":{"projects":{"starter":{"path":"project"}}}}
    }).to_string()).unwrap();
    report(
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .current_dir(root)
            .args([
                "--install-root",
                "install",
                "--bin-dir",
                "bin",
                "service",
                "check",
                "service.yaml",
            ]),
    )?;
    let runtime = flow_runtime(&FlowRuntime {
        institution: "town",
        database_id: "starter",
        secrets: root,
        database: json!({"runtimeUrlRef":"secret:file/database","migrationUrlRef":"secret:file/migration","transport":"loopback-plaintext"}),
        package: &root.join("package"),
        package_digest: digest,
        service: &service,
        listener: json!({"bind":"127.0.0.1:8129","tlsTermination":"development-loopback"}),
        issuer: "https://issuer.example",
        audience: "flow",
        issuer_keys: "issuer.json",
        call_context: clients
            .values()
            .any(|c| c.may_name_person)
            .then_some(FlowCallContext {
                trust_domain: "https://session.example",
                keys: "session-keys.json",
            }),
        clients,
        recognition_key: None,
        audit_key: "audit",
        audit_file: &root.join("journal"),
        sweep_seconds: 5,
        maximum_delay_seconds: 60,
        retention: FlowRetention {
            payload_seconds: 86400,
            history_seconds: 86400,
            audit_seconds: 2592000,
            backup_seconds: 604800,
        },
    });
    // The operator supplies policies, filing fields and the guarded action.
    // The service writer cannot infer these from the project alone.
    let components: Value =
        serde_json::from_str(include_str!("fixtures/flow-components.json")).unwrap();
    let mut connections = BTreeMap::new();
    for (alias, contract) in plan["contracts"].as_object().unwrap() {
        let provider = contract["provider"].as_str().unwrap();
        fs::copy(
            root.join(format!("project/contracts/providers/{provider}.json")),
            root.join(provider),
        )
        .unwrap();
        connections.insert(
            alias.as_str(),
            FlowConnection {
                provider,
                contract: provider,
                contract_digest: plan["providerDigests"][alias].as_str().unwrap(),
                destination: destination(alias, contract, &workers, &components)?,
            },
        );
    }
    let mut installation = flow_installation(root, &connections);
    // Signed event sources are operator settings. The writer emits no hooks.
    // Supply them independently so an accidental request start also fails.
    let hooks: Value = serde_json::from_str(include_str!("fixtures/flow-hooks.json")).unwrap();
    if let Some(source) = hooks.get(plan["project"]["id"].as_str().unwrap()) {
        assert_eq!(installation["hooks"], json!({}));
        installation["hooks"] = source.clone();
    }
    fs::write(root.join("runtime.yaml"), runtime.to_string()).unwrap();
    fs::write(root.join("installation.yaml"), installation.to_string()).unwrap();
    Ok(())
}

fn install(flow: &Path, host: &Path, name: &str) -> Result<(), String> {
    let scratch = tempfile::tempdir().unwrap();
    let root = scratch.path().canonicalize().unwrap();
    report(
        Command::new(flow)
            .current_dir(&root)
            .args(["init", "project", "--template", name]),
    )?;
    let checked = report(
        Command::new(flow)
            .current_dir(&root)
            .args(["check", "project"]),
    )?;
    report(
        Command::new(flow)
            .current_dir(&root)
            .args(["test", "project"]),
    )?;
    let built = report(
        Command::new(flow)
            .current_dir(&root)
            .args(["build", "project", "--output", "package"]),
    )?;
    write_settings(&root, &checked["plan"], built["digest"].as_str().unwrap())?;
    let checked = report(
        Command::new(host)
            .current_dir(&root)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--posture", "development", "--installation"])
            .arg(root.join("installation.yaml"))
            .arg("--runtime")
            .arg(root.join("runtime.yaml"))
            .arg("check"),
    )?;
    assert_eq!(checked["packageCompared"], true, "{name}");
    Ok(())
}

#[test]
#[ignore = "run by products/flow/scripts/test-host-carry.sh with the built flow and flow-host"]
fn every_starter_can_be_installed() {
    let flow = env::var_os("RSTACK_FLOW_BIN").expect("build flow and set RSTACK_FLOW_BIN");
    let host =
        env::var_os("RSTACK_FLOW_HOST_BIN").expect("build flow-host and set RSTACK_FLOW_HOST_BIN");
    let help = Command::new(&flow)
        .args(["init", "--help"])
        .output()
        .unwrap();
    assert!(help.status.success());
    let help = String::from_utf8(help.stdout).unwrap();
    let names = help
        .split_once("--template")
        .unwrap()
        .1
        .split_once("[possible values: ")
        .unwrap()
        .1
        .split_once(']')
        .unwrap()
        .0;
    let mut failed = Vec::new();
    for name in names.split(',').map(str::trim) {
        if let Err(error) = install(flow.as_ref(), host.as_ref(), name) {
            eprintln!("{name}: {error}");
            failed.push(name);
        } else {
            println!("{name}: installed");
        }
    }
    assert!(failed.is_empty(), "Cannot install {failed:?}");
}
