// SPDX-License-Identifier: Apache-2.0
//! A starter is ready to copy only if the installed host can use its package.
//! The Flow host suite builds the checker, host, Session and the identity key host.
use registry_rstack_service::installation::{
    flow_installation, flow_operation, flow_runtime, flow_variant, FlowClient, FlowConnection,
    FlowDestination, FlowRetention, FlowRuntime, StepFacts,
};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    path::{Path, PathBuf},
    process::Command,
};

fn report(cmd: &mut Command) -> Result<Value, String> {
    let output = cmd.args(["--format", "json"]).output().unwrap();
    let result: Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|_| panic!("{cmd:?}: {}", String::from_utf8_lossy(&output.stderr)));
    if !output.status.success() {
        if let Some(message) = result["error"]["message"].as_str() {
            return Err(format!("rstack: {message}"));
        }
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
    if operations_offered.is_empty() {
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

#[test]
fn only_a_contract_that_offers_operations_needs_a_destination() {
    let workers = BTreeMap::from([("mail", "messenger")]);
    let contract: Value = serde_json::from_str(include_str!(
        "../../../products/flow/starters/notify/contracts/providers/notifications.email.json"
    ))
    .unwrap();
    let mail = destination("mail", &contract, &workers, &json!({}))
        .unwrap()
        .expect("the starter sends a message");
    assert_eq!(mail.operations["send"]["role"], "messenger");
    assert_eq!(
        mail.operations["send"]["variants"][0]["delivery"]["transport"],
        "smtp"
    );
    let source = json!({"provider":"breg.residents", "operations":{}});
    assert!(destination("source", &source, &workers, &json!({}))
        .unwrap()
        .is_none());
}

const AUDIENCE: &str = "urn:example:flow";

// Try blank and quote with a town's own accounts, documents and office
// with an outside sign-in. Only office asks for a role.
fn page_runtime(root: &Path, roles: &BTreeSet<&str>, native: bool) -> Result<PathBuf, String> {
    use registry_platform_config::session_functions::SESSION_RUNTIME_FORMAT;
    use registry_platform_yaml::{Expect, Reader};
    let mut session = Reader::new("session.yaml")
        .read(
            include_bytes!("../../../products/platform/examples/session/runtime.yaml"),
            &Expect::one(&SESSION_RUNTIME_FORMAT),
        )
        .unwrap()
        .to_json_value();
    session.as_object_mut().unwrap().remove("personAudience");
    session["secretProviders"]["file"]["root"] = json!(root.join("generated/secrets/session"));
    session["callContext"] = json!({"signingKeyRef":"secret:file/context.jwk"});
    session["modules"] = json!([{
        "id":"flow","product":"flow","prefix":"/api/flow/","audience":AUDIENCE
    }]);
    let kind = if roles.is_empty() {
        "applicant"
    } else {
        "staff"
    };
    session["pages"] = json!([{"prefix":"/forms/","signIn":kind}]);
    let mut deployment = json!({
        "apiVersion":"id.registrystack.org/formats/platform/identity-deployment/v1",
        "kind":"PlatformIdentityDeployment","organizationUnit":{"handle":"town","name":"Town"}
    });
    if native {
        assert!(roles.is_empty());
        session["signIns"] = json!({(kind):{
            "clientId":"person-app","clientSecretRef":"secret:file/person-secret","scopes":[]
        }});
        deployment["sessionApps"] = json!([{
            "id":"person-app","clientSecretRef":"secret:env/PERSON_SECRET","origin":session["publicOrigin"],
            "redirectUris":["https://app.example/auth/callback"],"postLogoutRedirectUris":["https://app.example/signed-out"],
            "products":["flow"],"tokenAttributes":["registry_actor_kind"],"roles":[]
        }]);
        deployment["users"] = json!([{
            "id":"first","username":"first","email":"first@example.test",
            "passwordRef":"secret:env/FIRST_PASSWORD","roles":[]
        }]);
    } else {
        session["signIns"] = json!({(kind):{
            "clientId":"outside","clientSecretRef":"secret:file/outside-secret","scopes":[],
            "identityProvider":{
                "id":"https://outside.example","jwks":"https://outside.example/keys",
                "authorization":"https://outside.example/authorize","token":"https://outside.example/token"
            },
            "productTokens":{"clientId":"outside-exchange","signingKeyRef":"secret:file/outside.jwk","scopes":[]}
        }});
        deployment["sessionExchangeClients"] = json!([{
            "id":"outside-exchange","identityProvider":"https://outside.example","products":["flow"],"roles":roles
        }]);
    }
    fs::write(root.join("session.yaml"), session.to_string()).unwrap();
    fs::write(root.join("deployment.yaml"), deployment.to_string()).unwrap();
    report(
        Command::new(env!("CARGO_BIN_EXE_rstack"))
            .current_dir(root)
            .args([
                "--install-root",
                "install",
                "--bin-dir",
                "bin",
                "identity",
                "generate",
                "thunderid",
                "--deployment",
                "deployment.yaml",
                "--session-runtime-config",
                "session.yaml",
                "--flow-runtime-config",
                "runtime.yaml",
                "--output",
                "generated",
            ]),
    )?;
    let generated = root.join("generated");
    if !generated
        .join("secrets/flow/session-call-context.jwks.json")
        .is_file()
    {
        return Err("Missing Session verification key for page calls".into());
    }
    let receipt: Value =
        serde_json::from_slice(&fs::read(generated.join("identity-receipt.json")).unwrap())
            .unwrap();
    let clients = receipt["clients"].as_object().unwrap();
    if native {
        assert_eq!(clients["person-app"]["kind"], "session");
    }
    let expected_clients = if native { 2 } else { 1 };
    if clients.len() != expected_clients || !clients.contains_key("flow-pages") {
        return Err("Only Session should get a client for the Flow pages".into());
    }
    let settings = Reader::new("generated/session.yaml")
        .read(
            &fs::read(generated.join("session.yaml")).unwrap(),
            &Expect::one(&SESSION_RUNTIME_FORMAT),
        )
        .unwrap()
        .to_json_value();
    assert_eq!(
        settings["modules"][0]["pageCalls"]["clientId"],
        "flow-pages"
    );
    let given = settings["signIns"][kind].get("roles");
    assert_eq!(given.unwrap_or(&json!([])), &json!(roles));
    if native {
        assert!(given.is_none());
        assert_eq!(settings["signIns"][kind]["scopes"], json!([]));
        assert_eq!(receipt["sessionApps"]["person-app"]["audiences"], json!([]));
    }
    let session = env::var_os("RSTACK_SESSION_BIN").expect("build registry-session");
    report(
        Command::new(session)
            .current_dir(root)
            .arg("--runtime-config")
            .arg(generated.join("session.yaml"))
            .args(["check", "--identity-receipt"])
            .arg(generated.join("identity-receipt.json")),
    )?;
    Ok(generated.join("flow-runtime.yaml"))
}

fn write_settings(
    root: &Path,
    plan: &Value,
    digest: &str,
    native: bool,
) -> Result<PathBuf, String> {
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
    let mut pages = None;
    let mut workers = BTreeMap::new();
    for process in plan["processes"].as_object().unwrap().values() {
        let definition = &process["definition"];
        let page = &definition["callers"]["page"];
        if page.is_object() {
            let callers = pages.get_or_insert_with(BTreeSet::new);
            for role in page["roles"].as_array().into_iter().flatten() {
                let name = role.as_str().unwrap();
                roles[name] = json!({"actorKind":"human"});
                callers.insert(name);
            }
        }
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
                    may_name_person: false,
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
    let mut inventory = json!({
        "apiVersion":"id.registrystack.org/formats/rstack/service/v1alpha1","kind":"RStackService",
        "products":{"flow":{"projects":{"starter":{"path":"project"}}}}
    });
    // A page needs only the Session client the generator adds to the runtime.
    if pages.is_some() {
        clients.remove("operator");
        roles.as_object_mut().unwrap().remove("operator");
    }
    if native {
        assert_eq!(roles, json!({}));
        assert!(pages.is_some());
    }
    if roles != json!({}) {
        inventory["roles"] = roles;
    }
    fs::write(&service, inventory.to_string()).unwrap();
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
    let flow_keys = root.join("generated/secrets/flow");
    let runtime = flow_runtime(&FlowRuntime {
        institution: "town",
        database_id: "starter",
        secrets: if pages.is_some() { &flow_keys } else { root },
        database: json!({"runtimeUrlRef":"secret:file/database","migrationUrlRef":"secret:file/migration","transport":"loopback-plaintext"}),
        package: &root.join("package"),
        package_digest: digest,
        service: &service,
        listener: json!({"bind":"127.0.0.1:8129","tlsTermination":"development-loopback"}),
        issuer: "https://id.example",
        audience: AUDIENCE,
        issuer_keys: "issuer.json",
        call_context: None,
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
    match pages {
        Some(roles) => page_runtime(root, &roles, native),
        None => Ok(root.join("runtime.yaml")),
    }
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
    let runtime = write_settings(
        &root,
        &checked["plan"],
        built["digest"].as_str().unwrap(),
        matches!(name, "blank" | "quote"),
    )?;
    let checked = report(
        Command::new(host)
            .current_dir(&root)
            .env_remove("REGISTRY_STACK_POSTURE")
            .args(["--posture", "development", "--installation"])
            .arg(root.join("installation.yaml"))
            .arg("--runtime")
            .arg(runtime)
            .args(["check", "--deny-warnings"]),
    )?;
    assert_eq!(checked["packageCompared"], true, "{name}");
    Ok(())
}

#[test]
#[ignore = "run by products/flow/scripts/test-host-carry.sh with Flow, Session and the key host"]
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
