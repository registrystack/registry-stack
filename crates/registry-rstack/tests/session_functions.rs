// SPDX-License-Identifier: Apache-2.0

use registry_platform_config::session_functions::{SessionFunctionsBlock, SESSION_RUNTIME_FORMAT};
use registry_platform_config::{service_compiler::declaration_digest, sha256_uri};
use registry_platform_yaml::{Expect, Reader};
use serde_json::{json, Value};
use std::fs;
use std::process::{Command, Output};

#[path = "fixtures/executable.rs"]
mod executable;

#[path = "fixtures/owner_tools.rs"]
mod owner_tools;

#[path = "fixtures/public_functions.rs"]
mod public_functions;

const SERVICE: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
  evidence:
    projects:
      checks: {path: checks}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
  reader:
    actorKind: service
    accessProfiles: {breg: [read, renew], evidence: [run]}
  scheduler:
    actorKind: service
    accessProfiles: {breg: [read]}
functions:
  daily:
    callers: {machine: {}}
  renewal:
    callers:
      page: {roles: [clerk]}
      machine: {roles: [scheduler]}
    asCaller: [permits]
    asService: {role: reader, products: [permits]}
  visit: {}
";

fn session() -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
        "kind": "PlatformSessionRuntimeConfig",
        "personAudience": "urn:breg:permits",
        "checkListener": "127.0.0.1:8121",
        "machineCheckListener": "127.0.0.1:8125",
        "gateway": {"service": {"machineCheckPort": 8125, "checkPort": 8121}},
        "secretProviders": {"file": {"root": "/run/secrets/session"}},
        "callContext": {"signingKeyRef": "secret:file/call-context-key"},
        "modules": [{"id": "registry", "product": "breg", "prefix": "/api/registry",
                     "audience": "person", "signIns": ["clerk"]}],
        "personRoles": {"clerk":{"audience":"urn:breg:permits","scope":"permits:read"}},
        "signIns": {"clerk": {"clientId": "clerk-web", "scopes": ["permits:read"]}, "staff": {"clientId": "staff-web"}}
    })
}

/// The Session fixture with the dedicated check listener a webhook caller needs.
fn webhook_session() -> Value {
    let mut session = session();
    session["webhookCheckListener"] = json!("127.0.0.1:8126");
    session["gateway"]["service"]["webhookCheckPort"] = json!(8126);
    session
}

fn webhook_service() -> String {
    SERVICE.replace(
        "  visit: {}",
        "  visit:\n    callers:\n      webhook: {scheme: standard-webhooks, secret: payment-events, delivery: inline}",
    )
}

fn receipt(service: &str) -> Value {
    json!({
        "apiVersion": "id.registrystack.org/formats/platform/identity-receipt/v1",
        "kind": "PlatformIdentityReceipt",
        "issuer": "https://identity.example.test",
        "thunderid": {"version": "1.0.1", "image": "thunderid"},
        "requiredEnvironment": [],
        "users": {},
        "inputs": {
            "service": {"digest": format!("sha256:{}", declaration_digest(service.as_bytes()))},
            "deployment": {"digest": format!("sha256:{}", "0".repeat(64))},
            "facts": {"breg": {"digest": format!("sha256:{}", "0".repeat(64))}}, "publicJwks": {}
        },
        "personRoles": {"clerk":{"audience":"urn:breg:permits","scope":"permits:read"}},
        "functionBindings": {
            "machineAudience": "urn:registry:service:permits:functions",
            "serviceRoles": {
                "reader": {
                    "clientId": "permits-functions-reader",
                    "products": {
                        "permits": {
                            "kind": "breg",
                            "project": "permits",
                            "accessProfiles": ["renew", "read"],
                            "audience": "urn:breg:permits",
                            "scopes": ["permits:read", "permits:renew"]
                        }
                    }
                }
            }
        },
        "sessionApps": {
            "clerk-web": {"roles": ["clerk"], "audiences": ["urn:breg:permits"], "products": ["breg"]},
            "staff-web": {"roles": [], "audiences": ["urn:breg:permits"], "products": ["breg"]}
        },
        "clients": {
            "permits-functions-caller": {"kind": "machine", "sub": "test-machine"},
            "permits-functions-reader": {"kind": "machine", "sub": "test-machine", "signingKeyRef": "secret:file/reader-key"},
            "scheduled-a": {"kind": "machine", "sub": "test-machine", "roles": ["scheduler"]},
            "scheduled-b": {"kind": "machine", "sub": "test-machine", "roles": ["scheduler"]},
        }
    })
}

fn run(service: &str, session: &Value, receipt: &Value, check: bool) -> Output {
    run_with_inputs(service, session, receipt, check, None, &[])
}

fn run_with_inputs(
    service: &str,
    session: &Value,
    receipt: &Value,
    check: bool,
    booking_facts: Option<&str>,
    args: &[&str],
) -> Output {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    for file in [
        "manifest.yaml",
        "register/registry.yaml",
        "checks/evidence.yaml",
        "calendar/booking.yaml",
        "functions/daily/index.ts",
        "functions/renewal/index.ts",
        "functions/visit/index.ts",
        "web/.keep",
    ] {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }
    fs::write(root.join("service.yaml"), service).unwrap();
    fs::write(
        root.join("session.yaml"),
        serde_norway::to_string(session).unwrap(),
    )
    .unwrap();
    fs::write(root.join("identity-receipt.json"), receipt.to_string()).unwrap();
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    command
        .args(["service", "session-functions", "--service"])
        .arg(root.join("service.yaml"))
        .arg("--session")
        .arg(root.join("session.yaml"))
        .arg("--identity")
        .arg(root.join("identity-receipt.json"));
    let breg_access = public_functions::breg_access("permits-functions-reader");
    public_functions::write_breg_tool(root, &breg_access);
    command.env("RSTACK_BREGCTL_BIN", root.join("bregctl"));
    if let Some(facts) = booking_facts {
        let path = root.join("booking-facts.yaml");
        fs::write(&path, facts).unwrap();
        command.arg("--facts").arg(path);
    }
    if check {
        command.arg("--check");
    }
    command.args(args).output().unwrap()
}

const ROLE_BINDING: &str = "/functionBindings/serviceRoles/reader";
const PRODUCT_BINDING: &str = "/functionBindings/serviceRoles/reader/products/permits";

fn generated_functions(service: &str, session: &Value, receipt: &Value) -> Value {
    let output = run(service, session, receipt, false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    Reader::new("functions.yaml")
        .scan(&output.stdout)
        .unwrap()
        .unwrap()
        .to_json_value()["functions"]
        .clone()
}

#[test]
fn projects_a_public_function_without_signed_caller_authority() {
    let service = SERVICE
        .replace("breg: [read, renew], evidence: [run]", "breg: [read]")
        .replace(
            "    callers:\n      page: {roles: [clerk]}\n      machine: {roles: [scheduler]}\n    asCaller: [permits]\n",
            "    callers: {public: {}}\n",
        );
    let mut identity = receipt(&service);
    identity.pointer_mut(PRODUCT_BINDING).unwrap()["accessProfiles"] = json!(["read"]);
    identity.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] = json!(["permits:read"]);
    let functions = generated_functions(&service, &session(), &identity);
    let function = &functions["entries"]["renewal"];
    assert!(function.get("stream").is_none());
    assert_eq!(function["callers"], json!({"public": {}}));
    assert_eq!(function["asCaller"], json!([]));
    assert_eq!(
        function["asService"],
        json!({"role": "reader", "products": [{"product": "permits", "module": "registry"}]}),
    );

    let mut runtime = session();
    runtime["functions"] = functions;
    let checked = run_with_inputs(
        &service,
        &runtime,
        &identity,
        true,
        None,
        &["--format", "json"],
    );
    assert!(checked.status.success(), "{checked:?}");
    let report: Value = serde_json::from_slice(&checked.stdout).unwrap();
    assert_eq!(
        report["publicFunctions"],
        json!([{
            "function": "renewal",
            "role": "reader",
            "products": [{
                "product": "permits",
                "profiles": ["read"],
                "lists": [{
                    "profile": "read",
                    "recordType": "contact",
                    "mode": "search",
                    "requiredFilters": [
                        {"fields": ["code"], "minimumLength": 4},
                        {"fields": ["registration-number"]}
                    ]
                }]
            }]
        }])
    );
    // Session's runtime PublicCaller stays empty even when service.yaml carries browse: owner-approved.
    let browse_service = service.replace(
        "callers: {public: {}}",
        "callers: {public: {browse: owner-approved}}",
    );
    let mut browse_identity = receipt(&browse_service);
    browse_identity.pointer_mut(PRODUCT_BINDING).unwrap()["accessProfiles"] = json!(["read"]);
    browse_identity.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] = json!(["permits:read"]);
    let browse_dir = tempfile::tempdir().unwrap();
    let browse_root = browse_dir.path();
    for file in [
        "manifest.yaml",
        "register/registry.yaml",
        "checks/evidence.yaml",
        "calendar/booking.yaml",
        "functions/daily/index.ts",
        "functions/renewal/index.ts",
        "functions/visit/index.ts",
        "web/.keep",
    ] {
        let path = browse_root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }
    fs::write(browse_root.join("service.yaml"), &browse_service).unwrap();
    fs::write(
        browse_root.join("session.yaml"),
        serde_norway::to_string(&session()).unwrap(),
    )
    .unwrap();
    fs::write(
        browse_root.join("identity-receipt.json"),
        browse_identity.to_string(),
    )
    .unwrap();
    let mut browse_breg = public_functions::breg_access("permits-functions-reader");
    browse_breg["recordTypes"][0]["profiles"][0]
        .as_object_mut()
        .unwrap()
        .remove("requiredFilters");
    public_functions::write_breg_tool(browse_root, &browse_breg);
    let browse_output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["service", "session-functions", "--service"])
        .arg(browse_root.join("service.yaml"))
        .arg("--session")
        .arg(browse_root.join("session.yaml"))
        .arg("--identity")
        .arg(browse_root.join("identity-receipt.json"))
        .env("RSTACK_BREGCTL_BIN", browse_root.join("bregctl"))
        .output()
        .unwrap();
    assert!(
        browse_output.status.success(),
        "{}",
        String::from_utf8_lossy(&browse_output.stderr)
    );
    let browse_functions = Reader::new("functions.yaml")
        .scan(&browse_output.stdout)
        .unwrap()
        .unwrap()
        .to_json_value()["functions"]
        .clone();
    assert_eq!(
        browse_functions["entries"]["renewal"]["callers"],
        json!({"public": {}})
    );
    identity.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] =
        json!(["permits:read", "permits:write"]);
    assert_refusal(
        run(&service, &runtime, &identity, true),
        "rstack.service.function-public-scopes",
        &format!("{PRODUCT_BINDING}/scopes"),
    );

    // Two public functions sharing one role deduplicate receipt scope diagnostics.
    let shared_role_service = service.replace(
        "  visit: {}",
        "  visit:
    callers: {public: {}}
    asService: {role: reader, products: [permits]}
    limits: {stream: {maximumSeconds: 45}}",
    );
    let mut shared_identity = receipt(&shared_role_service);
    shared_identity.pointer_mut(PRODUCT_BINDING).unwrap()["accessProfiles"] = json!(["read"]);
    shared_identity.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] = json!(["permits:read"]);
    let mut shared_runtime = session();
    shared_runtime["functions"] =
        generated_functions(&shared_role_service, &session(), &shared_identity);
    assert_eq!(
        shared_runtime["functions"]["entries"]["visit"]["stream"],
        json!({"idleSeconds": 30, "maximumSeconds": 45, "productCalls": false})
    );
    shared_identity.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] =
        json!(["permits:read", "permits:write"]);
    let shared_out = run_with_inputs(
        &shared_role_service,
        &shared_runtime,
        &shared_identity,
        true,
        None,
        &["--format", "json"],
    );
    assert_eq!(shared_out.status.code(), Some(1), "{shared_out:?}");
    let shared_report: Value = serde_json::from_slice(&shared_out.stdout).unwrap();
    let scope_errors: Vec<&Value> = shared_report["diagnostics"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|d| d["code"] == "rstack.service.function-public-scopes")
        .collect();
    assert_eq!(scope_errors.len(), 1, "{shared_report}");
}

#[test]
fn public_session_functions_check_rebinds_exact_booking_facts_and_scopes() {
    let service = SERVICE
        .replace("  evidence:\n", "  booking: {path: calendar}\n  evidence:\n")
        .replace("breg: [read, renew], evidence: [run]", "booking: [availability]")
        .replace(
            "    callers:\n      page: {roles: [clerk]}\n      machine: {roles: [scheduler]}\n    asCaller: [permits]\n    asService: {role: reader, products: [permits]}",
            "    callers: {public: {}}\n    asService: {role: reader, products: [booking]}",
        );
    let facts = "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: booking
issuer: https://identity.example.test
audience: urn:booking:permits
allowedClients: [permits-functions-reader]
accessProfiles:
  - id: availability
    scopes: [schedule:availability]
  - id: reads
    scopes: [schedule:read]
";
    let mut identity = receipt(&service);
    identity["inputs"]["facts"]["booking"] = json!({"digest": sha256_uri(facts.as_bytes())});
    identity.pointer_mut(ROLE_BINDING).unwrap()["products"] = json!({"booking": {
        "kind": "booking", "accessProfiles": ["availability"],
        "audience": "urn:booking:permits", "scopes": ["schedule:availability"]
    }});
    let mut runtime = session();
    runtime["modules"].as_array_mut().unwrap().push(json!({
        "id": "calendar", "product": "booking", "prefix": "/api/schedule", "audience": "urn:booking:permits"
    }));
    let output = run_with_inputs(&service, &runtime, &identity, false, Some(facts), &[]);
    assert!(output.status.success(), "{output:?}");
    runtime["functions"] = Reader::new("functions.yaml")
        .scan(&output.stdout)
        .unwrap()
        .unwrap()
        .to_json_value()["functions"]
        .clone();
    let checked = run_with_inputs(&service, &runtime, &identity, true, Some(facts), &[]);
    assert!(checked.status.success(), "{checked:?}");
    let listing = String::from_utf8(checked.stdout).unwrap();
    assert!(listing.lines().any(|line| line.contains("renewal")
        && line.contains("reader")
        && line.contains("booking")
        && line.contains("availability")));

    assert_refusal(
        run(&service, &runtime, &identity, true),
        "rstack.service.function-public-facts",
        "/functions/renewal/asService/role",
    );

    let stale = format!("{facts}\n# Replaced facts after identity generation.\n");
    assert_refusal(
        run_with_inputs(&service, &runtime, &identity, true, Some(&stale), &[]),
        "rstack.service.function-public-facts-digest",
        "/inputs/facts/booking/digest",
    );
    identity.pointer_mut(ROLE_BINDING).unwrap()["products"]["booking"]["scopes"] =
        json!(["schedule:availability", "schedule:read"]);
    assert_refusal(
        run_with_inputs(&service, &runtime, &identity, true, Some(facts), &[]),
        "rstack.service.function-public-scopes",
        "/functionBindings/serviceRoles/reader/products/booking/scopes",
    );
}

fn assert_refusal(output: Output, code: &str, pointer: &str) {
    let error = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(1), "{code}: {error}");
    assert!(output.stdout.is_empty());
    assert!(
        error.contains(code) && error.contains(pointer),
        "{code}: {error}"
    );
}

#[test]
fn a_page_role_requires_a_scope_at_an_audience_the_sign_in_can_reach() {
    let mut identity = receipt(SERVICE);
    identity.as_object_mut().unwrap().remove("personRoles");
    let refused = run(SERVICE, &session(), &identity, false);
    assert_refusal(
        refused,
        "rstack.service.function-role-without-scope",
        "/functions/renewal/callers/page/roles/0",
    );
    let mut identity = receipt(SERVICE);
    identity["sessionApps"]["staff-web"]["roles"] = json!(["clerk"]);
    identity["sessionApps"]["staff-web"]["audiences"] = json!(["urn:other"]);
    let functions = generated_functions(SERVICE, &session(), &identity);
    assert_eq!(
        functions["entries"]["renewal"]["callers"]["page"],
        json!({"roles":["clerk"],"signIns":["clerk"]})
    );
    assert_eq!(
        functions["entries"]["visit"]["callers"]["page"]["roles"],
        json!([])
    );
}

#[test]
fn checking_a_handwritten_session_names_the_scope_to_request() {
    let mut runtime = session();
    let identity = receipt(SERVICE);
    runtime["functions"] = generated_functions(SERVICE, &runtime, &identity);
    runtime["signIns"]["clerk"]["scopes"] = json!([]);
    let output = run(SERVICE, &runtime, &identity, true);
    let error = String::from_utf8_lossy(&output.stderr);
    assert!(
        error.contains(
            "The sign-in clerk does not request permits:read, so nobody there can hold clerk."
        ),
        "{error}"
    );
    assert!(
        error.contains("Add it under signIns.clerk.scopes."),
        "{error}"
    );
    assert_refusal(
        output,
        "rstack.service.role-scope-not-requested",
        "/signIns/clerk/scopes",
    );
}

#[test]
fn omits_only_affirmatively_unscoped_products() {
    let mut receipt = receipt(SERVICE);
    receipt.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] = json!([]);
    let functions = generated_functions(SERVICE, &session(), &receipt);
    assert!(functions["serviceIdentities"][0]
        .get("requiredScopes")
        .is_none());
    assert_eq!(
        functions["entries"]["renewal"]["asService"]["products"],
        json!([{"product": "permits", "module": "registry"}])
    );
}

#[test]
fn preserves_older_receipts_for_functions_without_service_authority() {
    let service = SERVICE.replace("    asService: {role: reader, products: [permits]}\n", "");
    let mut receipt = receipt(&service);
    receipt["functionBindings"]
        .as_object_mut()
        .unwrap()
        .remove("serviceRoles");
    let mut session = session();
    let functions = generated_functions(&service, &session, &receipt);
    assert_eq!(functions["serviceIdentities"], json!([]));
    assert_eq!(
        functions["entries"]["renewal"]["asCaller"],
        json!([{"product": "permits", "module": "registry"}])
    );
    session["functions"] = functions;
    assert!(run(&service, &session, &receipt, true).status.success());
}

#[test]
fn refuses_missing_or_stale_service_role_bindings() {
    for (pointer, replacement) in [
        ("/functionBindings/serviceRoles", None),
        (ROLE_BINDING, None),
        (
            &format!("{ROLE_BINDING}/clientId"),
            Some(json!("scheduled-a")),
        ),
        (PRODUCT_BINDING, None),
        (&format!("{PRODUCT_BINDING}/kind"), Some(json!("evidence"))),
        (&format!("{PRODUCT_BINDING}/project"), Some(json!("other"))),
        (&format!("{PRODUCT_BINDING}/project"), None),
        (
            &format!("{PRODUCT_BINDING}/accessProfiles"),
            Some(json!(["read"])),
        ),
        (
            &format!("{PRODUCT_BINDING}/accessProfiles"),
            Some(json!(["read", "other"])),
        ),
        (
            &format!("{PRODUCT_BINDING}/audience"),
            Some(json!("urn:breg:other")),
        ),
        (
            &format!("{PRODUCT_BINDING}/scopes"),
            Some(json!(["permits:read permits:renew"])),
        ),
        ("/inputs/facts/breg", None),
    ] {
        let mut receipt = receipt(SERVICE);
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let parent = receipt.pointer_mut(parent).unwrap();
        match replacement {
            Some(value) => parent[key] = value,
            None => {
                parent.as_object_mut().unwrap().remove(key).unwrap();
            }
        }
        for check in [false, true] {
            let expected = if pointer == "/functionBindings/serviceRoles" {
                ROLE_BINDING
            } else {
                pointer
            };
            assert_refusal(
                run(SERVICE, &session(), &receipt, check),
                "function-service-binding",
                expected,
            );
        }
    }

    let mut receipt = receipt(SERVICE);
    receipt
        .pointer_mut(PRODUCT_BINDING)
        .unwrap()
        .as_object_mut()
        .unwrap()
        .remove("scopes");
    assert_refusal(
        run(SERVICE, &session(), &receipt, false),
        "config.missing-key",
        PRODUCT_BINDING,
    );
}

#[test]
fn checks_each_product_on_a_shared_role_and_keeps_its_scopes_separate() {
    let service = SERVICE.replace(
        "  visit: {}\n",
        "  visit:\n    callers: {page: {}}\n    asService: {role: reader, products: [evidence]}\n",
    );
    let mut receipt = receipt(&service);
    let mut session = session();
    session["modules"].as_array_mut().unwrap().push(json!({
        "id": "checks", "product": "evidence", "prefix": "/api/checks",
        "audience": "urn:breg:permits"
    }));
    let evidence = "/functionBindings/serviceRoles/reader/products/evidence";
    assert_refusal(
        run(&service, &session, &receipt, false),
        "function-service-binding",
        evidence,
    );

    receipt["inputs"]["facts"]["evidence"] = receipt["inputs"]["facts"]["breg"].clone();
    receipt.pointer_mut(ROLE_BINDING).unwrap()["products"]["evidence"] = json!({
        "kind": "evidence", "project": "checks", "accessProfiles": ["run"],
        "audience": "urn:breg:permits", "scopes": ["assertions:run"]
    });
    let functions = generated_functions(&service, &session, &receipt);
    assert_eq!(
        functions["serviceIdentities"][0]["requiredScopes"],
        json!({"permits": ["permits:read", "permits:renew"], "evidence": ["assertions:run"]})
    );
    assert_eq!(functions["serviceIdentities"].as_array().unwrap().len(), 1);
    assert_eq!(
        functions["entries"]["visit"]["asService"]["products"],
        json!([{"product": "evidence", "module": "checks"}])
    );

    let mut unscoped = receipt.clone();
    unscoped.pointer_mut(evidence).unwrap()["scopes"] = json!([]);
    assert_eq!(
        generated_functions(&service, &session, &unscoped)["serviceIdentities"][0]
            ["requiredScopes"],
        json!({"permits": ["permits:read", "permits:renew"]})
    );

    let mut stale = receipt.clone();
    stale["inputs"]["service"]["digest"] =
        json!(format!("sha256:{}", declaration_digest(SERVICE.as_bytes())));
    assert_refusal(
        run(SERVICE, &session, &stale, false),
        "function-service-binding",
        evidence,
    );

    session["modules"][1]["audience"] = json!("urn:checks:other");
    assert_refusal(
        run(&service, &session, &receipt, false),
        "function-service-binding",
        &format!("{evidence}/audience"),
    );
}

#[test]
fn pins_the_deployment_declaration_but_checks_the_receipt_against_the_authored_file() {
    let deployed = format!("{SERVICE}ui:\n  project: web\n  output: dist\n");
    let mut session = session();
    let mut emitted = Vec::new();
    for service in [
        deployed.clone(),
        format!("{deployed}  dev: {{command: [node, vite], url: 'http://localhost:5173/'}}\n"),
        format!(
            "{deployed}  dev:\n    url: 'http://127.0.0.1:5174/'\n    command: [node, local.cjs]\n"
        ),
    ] {
        let output = run(&service, &session, &receipt(&service), false);
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        emitted.push(String::from_utf8(output.stdout).unwrap());
    }
    assert_eq!(emitted[1], emitted[0]);
    assert_eq!(emitted[2], emitted[0]);
    let block = Reader::new("functions.yaml")
        .scan(emitted[0].as_bytes())
        .unwrap()
        .unwrap()
        .to_json_value();
    assert_eq!(
        block["functions"]["declarationDigest"],
        receipt(&deployed)["inputs"]["service"]["digest"]
    );
    session["functions"] = block["functions"].clone();
    let authored =
        format!("{deployed}  dev: {{command: [node, vite], url: 'http://localhost:5173/'}}\n");
    assert!(run(&authored, &session, &receipt(&authored), true)
        .status
        .success());
    let stale = run(&authored, &session, &receipt(&deployed), true);
    assert_eq!(stale.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&stale.stderr).contains("function-identity-digest"));
}

#[test]
fn prints_and_checks_the_complete_k3_block() {
    let mut session = session();
    let identity = receipt(SERVICE);
    let output = run(SERVICE, &session, &identity, false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let block = Reader::new("functions.yaml")
        .scan(&output.stdout)
        .unwrap()
        .unwrap()
        .to_json_value();
    let golden: Value =
        serde_json::from_str(include_str!("session-functions.golden.json")).unwrap();
    assert_eq!(block, golden);
    session["functions"] = block["functions"].clone();
    let text = serde_norway::to_string(&session).unwrap();
    let document = Reader::new("session.yaml")
        .read(text.as_bytes(), &Expect::one(&SESSION_RUNTIME_FORMAT))
        .unwrap();
    let parsed = document
        .decode_at::<SessionFunctionsBlock>("/functions")
        .unwrap();
    assert_eq!(serde_json::to_value(parsed).unwrap(), block["functions"]);
    let mut unknown = block["functions"].clone();
    unknown["entries"]["daily"]["callers"]["webhook"] = json!({});
    assert!(serde_json::from_value::<SessionFunctionsBlock>(unknown).is_err());
    let output = run(SERVICE, &session, &identity, true);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stdout.is_empty());
    session["functions"]["serviceIdentities"][0]["requiredScopes"]["permits"] =
        json!(["permits:read"]);
    assert_refusal(
        run(SERVICE, &session, &identity, true),
        "function-block-differs",
        "/functions/serviceIdentities/0/requiredScopes/permits/1",
    );
    session["functions"] = block["functions"].clone();
    session["functions"]["entries"]["renewal"]["timeoutSeconds"] = json!(11);
    let output = run(SERVICE, &session, &identity, true);
    assert_eq!(output.status.code(), Some(1));
    assert!(String::from_utf8_lossy(&output.stderr)
        .contains("/functions/entries/renewal/timeoutSeconds"));

    let service = SERVICE
        .replace(
            "  daily:",
            "  daily:\n    limits: {stream: {idleSeconds: 12, maximumSeconds: 300, productCalls: false}}",
        )
        .replace("  visit: {}", "  visit:\n    limits: {stream: {}}");
    let identity = receipt(&service);
    session["functions"] = generated_functions(&service, &session, &identity);
    let entries = &session["functions"]["entries"];
    assert_eq!(
        entries["visit"]["stream"],
        json!({"idleSeconds": 30, "maximumSeconds": 60, "productCalls": false})
    );
    assert_eq!(
        entries["daily"]["stream"],
        json!({"idleSeconds": 12, "maximumSeconds": 300, "productCalls": false})
    );
    assert_eq!(
        entries["renewal"],
        golden["functions"]["entries"]["renewal"]
    );
    let checked = run(&service, &session, &identity, true);
    assert!(checked.status.success(), "{checked:?}");
    session["functions"]["entries"]["daily"]["stream"]["maximumSeconds"] = json!(301);
    assert_refusal(
        run(&service, &session, &identity, true),
        "function-block-differs",
        "/functions/entries/daily/stream/maximumSeconds",
    );
}

#[test]
fn projects_stream_product_calls_and_detects_drift() {
    let service = SERVICE.replace(
        "  visit: {}",
        "  visit:
    asCaller: [permits]
    limits: {timeoutSeconds: 7, stream: {maximumSeconds: 900, productCalls: true}}",
    );
    let identity = receipt(&service);
    let mut runtime = session();
    runtime["functions"] = generated_functions(&service, &runtime, &identity);
    let visit = &runtime["functions"]["entries"]["visit"];
    assert_eq!(visit["timeoutSeconds"], 7);
    assert_eq!(
        visit["stream"],
        json!({"idleSeconds": 30, "maximumSeconds": 900, "productCalls": true})
    );
    let checked = run(&service, &runtime, &identity, true);
    assert!(checked.status.success(), "{checked:?}");

    runtime["functions"]["entries"]["visit"]["stream"]["productCalls"] = json!(false);
    assert_refusal(
        run(&service, &runtime, &identity, true),
        "function-block-differs",
        "/functions/entries/visit/stream/productCalls",
    );
}

#[test]
fn projects_an_inline_webhook_caller_with_its_session_secret_and_detects_drift() {
    let golden: Value =
        serde_json::from_str(include_str!("session-functions.golden.json")).unwrap();
    for (scheme, secret) in [
        ("standard-webhooks", "payment-events"),
        ("path-token", "relay-token"),
    ] {
        let service = SERVICE.replace(
            "  visit: {}",
            &format!(
                "  visit:\n    callers:\n      webhook: {{scheme: {scheme}, secret: {secret}, delivery: inline}}"
            ),
        );
        let identity = receipt(&service);
        let mut runtime = webhook_session();
        runtime["functions"] = generated_functions(&service, &runtime, &identity);
        let entries = &runtime["functions"]["entries"];
        assert_eq!(
            entries["visit"]["callers"],
            json!({"webhook": {
                "scheme": scheme,
                "secretRef": format!("secret:file/webhook-{secret}"),
                "delivery": "inline"
            }})
        );
        assert!(entries["visit"]
            .get("asCaller")
            .is_none_or(|value| value == &json!([])));
        for unchanged in ["daily", "renewal"] {
            assert_eq!(
                entries[unchanged],
                golden["functions"]["entries"][unchanged]
            );
        }
        assert_eq!(
            runtime["functions"]["serviceIdentities"],
            golden["functions"]["serviceIdentities"]
        );
        let checked = run(&service, &runtime, &identity, true);
        assert!(checked.status.success(), "{checked:?}");

        let mut drifted = runtime.clone();
        drifted["functions"]["entries"]["visit"]["callers"]["webhook"]["secretRef"] =
            json!(format!("secret:file/{secret}"));
        assert_refusal(
            run(&service, &drifted, &identity, true),
            "function-block-differs",
            "/functions/entries/visit/callers/webhook/secretRef",
        );
        let mut removed = runtime.clone();
        removed["functions"]["entries"]["visit"]["callers"]
            .as_object_mut()
            .unwrap()
            .remove("webhook");
        assert_refusal(
            run(&service, &removed, &identity, true),
            "function-block-differs",
            "/functions/entries/visit/callers/webhook",
        );

        let service = service.replace("    asService: {role: reader, products: [permits]}\n", "");
        let identity = receipt(&service);
        let mut no_file_provider = webhook_session();
        no_file_provider
            .as_object_mut()
            .unwrap()
            .remove("secretProviders");
        let output = run(&service, &no_file_provider, &identity, false);
        let error = String::from_utf8_lossy(&output.stderr).into_owned();
        assert_refusal(
            output,
            "rstack.service.function-webhook-secret",
            "/secretProviders",
        );
        assert!(error.contains(&format!("webhook-{secret}")), "{error}");
    }
}

type Refusal = (fn(&mut Value, &mut Value), &'static str, &'static str);

#[test]
fn hosted_functions_accept_an_exact_root_page_and_refuse_conflicts() {
    let receipt = receipt(SERVICE);
    let mut runtime = session();
    runtime["functions"] = generated_functions(SERVICE, &runtime, &receipt);
    runtime["pages"] = json!([{"prefix":"/", "match":"exact", "signIn":"clerk"}]);
    let checked = run(SERVICE, &runtime, &receipt, true);
    assert!(
        checked.status.success(),
        "{}",
        String::from_utf8_lossy(&checked.stderr)
    );

    let mut broad = runtime.clone();
    broad["pages"][0].as_object_mut().unwrap().remove("match");
    let refused = run(SERVICE, &broad, &receipt, true);
    assert!(String::from_utf8_lossy(&refused.stderr).contains("match: exact"));
    assert_refusal(refused, "function-prefix-overlap", "/pages/0/prefix");

    let mut repeated = runtime.clone();
    let duplicate = runtime["pages"][0].clone();
    repeated["pages"].as_array_mut().unwrap().push(duplicate);
    let duplicate = run(SERVICE, &repeated, &receipt, true);
    let error = String::from_utf8_lossy(&duplicate.stderr);
    assert!(
        error
            .lines()
            .any(|line| line.trim_start().starts_with("note: ") && line.contains("/pages/0/prefix")),
        "{error}"
    );
    assert_refusal(duplicate, "duplicate-prefix", "/pages/1/prefix");

    for (prefix, code) in [
        ("/session/me", "session-prefix-overlap"),
        ("/api/functions/renewal", "function-prefix-overlap"),
        ("/api/machine/functions/renewal", "function-prefix-overlap"),
        ("/api/registry", "duplicate-prefix"),
    ] {
        let mut conflicting = runtime.clone();
        conflicting["pages"]
            .as_array_mut()
            .unwrap()
            .push(json!({"prefix":prefix, "signIn":"staff"}));
        assert_refusal(
            run(SERVICE, &conflicting, &receipt, true),
            code,
            "/pages/1/prefix",
        );
    }
    let mut wrong_match = runtime;
    wrong_match["pages"][0]["prefix"] = json!("/elsewhere/");
    assert_refusal(
        run(SERVICE, &wrong_match, &receipt, true),
        "exact-page-requires-root",
        "/pages/0/match",
    );
}

#[test]
fn rejects_a_retired_product_even_in_an_unused_session_module() {
    let mut runtime = session();
    runtime["modules"].as_array_mut().unwrap().push(json!({
        "id": "other", "product": "coordinator", "prefix": "/api/other", "audience": "urn:other"
    }));
    let receipt = receipt(SERVICE);
    for check in [false, true] {
        assert_refusal(
            run(SERVICE, &runtime, &receipt, check),
            "config.invalid-value",
            "/modules/1/product",
        );
    }
}

#[test]
fn refuses_retired_session_callers_before_projecting_the_runtime() {
    let mut session = session();
    session["functions"]["entries"]["renewal"]["callers"]["coordinator"] = json!([]);
    let receipt = receipt(SERVICE);
    for check in [false, true] {
        assert_refusal(
            run(SERVICE, &session, &receipt, check),
            "config.removed-key",
            "/functions/entries/renewal/callers/coordinator",
        );
    }
}

#[test]
fn refuses_retired_sender_keys_with_the_session_remedies() {
    let receipt = receipt(SERVICE);
    let cases = [
        (
            "/modules/0/sourcePair",
            json!({"sourceAudience": "urn:registry:service:permits:functions"}),
            "Configure sourceReads on the Casework module.",
        ),
        (
            "/senderListener",
            json!("127.0.0.1:8125"),
            "Remove this listener and configure sourceReads with a reviewCheckListener.",
        ),
        (
            "/gateway/service/senderPort",
            json!(8125),
            "Remove this port and configure sourceReads with gateway.service.reviewCheckPort.",
        ),
    ];
    for (pointer, value, remedy) in cases {
        let (parent, key) = pointer.rsplit_once('/').unwrap();
        let mut session = session();
        session.pointer_mut(parent).unwrap()[key] = value;
        for check in [false, true] {
            let output = run(SERVICE, &session, &receipt, check);
            let error = String::from_utf8(output.stderr).unwrap();
            assert_eq!(output.status.code(), Some(1), "{error}");
            assert!(output.stdout.is_empty());
            assert!(
                error
                    .lines()
                    .any(|line| line.starts_with("error[config.removed-key]")
                        && line.ends_with(&format!(" {pointer}"))),
                "{error}"
            );
            assert!(
                error.contains(&format!("`{key}` is no longer accepted")),
                "{error}"
            );
            assert!(error.contains(remedy), "{error}");
        }
    }
}

#[test]
fn refuses_unresolved_or_overlapping_bindings() {
    let cases: &[Refusal] = &[
        (
            |session, _| {
                session["modules"][0]["prefix"] = json!("/api/machine/functions/unknown");
            },
            "function-prefix-overlap",
            "/modules/0/prefix",
        ),
        (
            |session, _| {
                session["modules"][0]["sourceReads"] = json!({
                    "sourceAudience": "urn:registry:service:permits:functions"
                });
            },
            "function-machine-audience-shared",
            "/modules/0/sourceReads/sourceAudience",
        ),
        (
            |session, _| {
                session["machineCheckListener"] = json!("127.0.0.1:8121");
            },
            "function-machine-check-listener",
            "/machineCheckListener",
        ),
        (
            |session, _| {
                session["gateway"]["service"]["machineCheckPort"] = json!(8126);
            },
            "function-machine-check-port",
            "/gateway/service/machineCheckPort",
        ),
        (
            |session, _| {
                session
                    .as_object_mut()
                    .unwrap()
                    .remove("machineCheckListener");
            },
            "function-machine-check-listener",
            "/machineCheckListener",
        ),
        (
            |session, _| {
                session["modules"] = json!([]);
            },
            "function-no-module",
            "/functions/renewal/asCaller/0",
        ),
        (
            |session, _| {
                session["modules"][0]["signIns"] = json!(["staff"]);
            },
            "function-sign-in-module",
            "/functions/renewal/asCaller/0",
        ),
        (
            |session, _| {
                session["signIns"]["clerk"] = json!({});
            },
            "function-sign-in-client",
            "/signIns/clerk/clientId",
        ),
        (
            |_, receipt| {
                receipt["sessionApps"]["clerk-web"]["roles"] = json!([]);
            },
            "function-role-no-sign-in",
            "/functions/renewal/callers/page/roles/0",
        ),
        (
            |_, receipt| {
                receipt["clients"]
                    .as_object_mut()
                    .unwrap()
                    .remove("permits-functions-reader");
            },
            "function-service-identity",
            "/functions/renewal/asService/role",
        ),
        (
            |session, _| {
                session.as_object_mut().unwrap().remove("secretProviders");
            },
            "function-signing-key",
            "/functions/serviceIdentities",
        ),
        (
            |session, _| {
                session["modules"][0]["prefix"] = json!("/api");
            },
            "function-prefix-overlap",
            "/modules/0/prefix",
        ),
        (
            |session, _| {
                session["functions"]["passes"] =
                    json!({"perSession":16,"perFunction":1,"total":1024});
            },
            "function-concurrency-above-pass-cap",
            "/functions/daily/limits/concurrency/total",
        ),
        (
            |_, receipt| {
                receipt["sessionApps"]["clerk-web"]["audiences"] =
                    json!(["urn:registry:service:permits:functions"]);
            },
            "function-sign-in-audience",
            "/signIns/clerk/clientId",
        ),
        (
            |session, receipt| {
                session["signIns"]["staff"]["clientId"] = json!("scheduled-a");
                receipt["sessionApps"]["scheduled-a"] = receipt["sessionApps"]["staff-web"].clone();
            },
            "function-caller-overlap",
            "/functions/renewal/callers",
        ),
        (
            |_, receipt| {
                receipt["inputs"]["service"]["digest"] =
                    json!(format!("sha256:{}", "0".repeat(64)));
            },
            "function-identity-digest",
            "/inputs/service/digest",
        ),
    ];
    for (mutate, code, pointer) in cases {
        let mut session = session();
        let mut receipt = receipt(SERVICE);
        mutate(&mut session, &mut receipt);
        let output = run(SERVICE, &session, &receipt, false);
        assert_eq!(output.status.code(), Some(1), "{code}");
        let error = String::from_utf8(output.stderr).unwrap();
        assert!(
            error.contains(code) && error.contains(pointer),
            "{code}: {error}"
        );
    }
}

#[test]
fn selects_the_project_module_by_id_when_the_kind_has_multiple_modules() {
    let mut session = session();
    let receipt = receipt(SERVICE);
    session["modules"].as_array_mut().unwrap().push(
        json!({"id":"permits", "product":"breg", "prefix":"/api/permits", "audience":"person"}),
    );
    let output = run(SERVICE, &session, &receipt, false);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let block = Reader::new("functions.yaml")
        .scan(&output.stdout)
        .unwrap()
        .unwrap()
        .to_json_value();
    let renewal = &block["functions"]["entries"]["renewal"];
    assert_eq!(renewal["asCaller"][0]["module"], "permits");
    assert_eq!(renewal["asService"]["products"][0]["module"], "permits");

    session["modules"][1]["id"] = json!("other");
    let output = run(SERVICE, &session, &receipt, false);
    assert_eq!(output.status.code(), Some(1));
    let error = String::from_utf8(output.stderr).unwrap();
    assert!(
        error.contains("function-ambiguous-module")
            && error.contains("permits")
            && error.contains("breg")
    );
}

#[test]
fn checks_the_identity_receipt_offline_without_other_files() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../registry-thunderid-tooling/fixtures/identity/expected/identity-receipt.json"
    );
    let output = Command::new(env!("CARGO_BIN_EXE_rstack"))
        .args(["identity", "check", path, "--format", "json"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
}

#[test]
fn refuses_the_default_machine_client_as_a_named_role_caller() {
    let service = SERVICE.replace("callers: {machine: {}}", "callers: {page: {}}");
    let mut receipt = receipt(&service);
    receipt["clients"]["permits-functions-caller"]["roles"] = json!(["scheduler"]);
    let output = run(&service, &session(), &receipt, false);
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(
        error.contains("rstack.service.function-default-client-role"),
        "{error}"
    );
    assert!(
        error.contains("/functions/renewal/callers/machine/roles/0"),
        "{error}"
    );
}

#[test]
fn a_roleless_machine_client_cannot_replace_the_default_client() {
    let mut receipt = receipt(SERVICE);
    let clients = receipt["clients"].as_object_mut().unwrap();
    let roleless = clients.remove("permits-functions-caller").unwrap();
    clients.insert("other-machine-client".into(), roleless);
    let output = run(SERVICE, &session(), &receipt, false);
    assert!(output.stdout.is_empty());
    let error = String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(1), "{error}");
    assert!(
        error.contains("rstack.service.function-default-client"),
        "{error}"
    );
    assert!(
        error.contains("/functions/daily/callers/machine"),
        "{error}"
    );
}

#[test]
fn external_sign_in_kinds_validate_against_session_exchange_clients_and_map_page_roles() {
    let service = SERVICE
        .replace(
            "  clerk:\n",
            "  resident-applicant:\n    actorKind: human\n    accessProfiles: {breg: [read]}\n  clerk:\n",
        )
        .replace(
            "  visit: {}\n",
            "  visit:\n    callers:\n      page: {roles: [resident-applicant]}\n    asCaller: [permits]\n",
        );

    let mut runtime = session();
    runtime["modules"][0]["signIns"] = json!(["clerk", "citizen"]);
    runtime["signIns"]["citizen"] = json!({
        "clientId": "citizen-external",
        "identityProvider": {
            "id": "https://esignet.example.org"
        },
        "productTokens": {
            "clientId": "citizen-product-exchange"
        }
    });

    let mut identity = receipt(&service);
    runtime["signIns"]["citizen"]["roles"] = json!(["resident-applicant"]);
    identity["sessionExchangeClients"] = json!({
        "citizen-product-exchange": {
            "roles": ["resident-applicant"],
            "products": {
                "breg": {
                    "kind": "breg",
                    "accessProfiles": ["read"],
                    "audience": "urn:breg:permits",
                    "scopes": ["permits:read"]
                }
            },
            "audiences": ["urn:breg:permits"],
            "scopes": {
                "urn:breg:permits": ["permits:read"]
            }
        }
    });

    // Happy path: both the native clerk function and the external resident-applicant function succeed.
    let functions = generated_functions(&service, &runtime, &identity);
    assert_eq!(
        functions["entries"]["visit"]["callers"]["page"]["signIns"],
        json!(["citizen"])
    );
    assert_eq!(
        functions["entries"]["renewal"]["callers"]["page"]["signIns"],
        json!(["clerk"])
    );

    assert_eq!(
        functions["entries"]["visit"]["callers"]["page"]["roles"],
        json!(["resident-applicant"])
    );
    let mut different = runtime.clone();
    different["signIns"]["citizen"]["roles"] = json!(["clerk"]);
    assert_refusal(
        run(&service, &different, &identity, false),
        "rstack.service.exchange-roles-mismatch",
        "/signIns/citizen/roles",
    );

    let mut machine = runtime.clone();
    machine["signIns"]["citizen"]["roles"] = json!(["scheduler"]);
    let mut machine_receipt = identity.clone();
    machine_receipt["sessionExchangeClients"]["citizen-product-exchange"]["roles"] =
        json!(["scheduler"]);
    assert_refusal(
        run(&service, &machine, &machine_receipt, false),
        "rstack.service.exchange-role",
        "/signIns/citizen/roles/0",
    );

    // Refusal: external sign-in kind with no sessionExchangeClients entry in the receipt.
    let mut missing_entry = identity.clone();
    missing_entry
        .as_object_mut()
        .unwrap()
        .remove("sessionExchangeClients");
    assert_refusal(
        run(&service, &runtime, &missing_entry, false),
        "rstack.service.function-sign-in-client",
        "/signIns/citizen/productTokens/clientId",
    );

    // Refusal: external sign-in kind with empty roles cannot satisfy callers.page.roles.
    let mut empty_roles = identity.clone();
    empty_roles["sessionExchangeClients"]["citizen-product-exchange"]["roles"] = json!([]);
    let mut no_roles = runtime.clone();
    no_roles["signIns"]["citizen"]
        .as_object_mut()
        .unwrap()
        .remove("roles");
    assert_refusal(
        run(&service, &no_roles, &empty_roles, false),
        "rstack.service.function-role-no-sign-in",
        "/functions/visit/callers/page/roles/0",
    );

    // Refusal: external sign-in kind whose exchange client requests the functions audience.
    let mut wrong_audience = identity.clone();
    wrong_audience["sessionExchangeClients"]["citizen-product-exchange"]["audiences"] =
        json!(["urn:breg:permits", "urn:registry:service:permits:functions"]);
    assert_refusal(
        run(&service, &runtime, &wrong_audience, false),
        "rstack.service.function-sign-in-audience",
        "/signIns/citizen/productTokens/clientId",
    );

    // Even a Session file with a scope-free external kind (roles: []) passes for functions
    // that admit only native kinds or unroled page callers.
    let mut runtime_native_only = session();
    runtime_native_only["signIns"]["citizen"] = no_roles["signIns"]["citizen"].clone();
    let mut scope_free_identity = receipt(SERVICE);
    scope_free_identity["sessionExchangeClients"] = json!({
        "citizen-product-exchange": {
            "roles": [],
            "products": {
                "breg": {
                    "kind": "breg",
                    "accessProfiles": [],
                    "audience": "urn:breg:permits",
                    "scopes": []
                }
            },
            "audiences": ["urn:breg:permits"],
            "scopes": {
                "urn:breg:permits": []
            }
        }
    });
    let functions = generated_functions(SERVICE, &runtime_native_only, &scope_free_identity);
    assert_eq!(
        functions["entries"]["renewal"]["callers"]["page"]["signIns"],
        json!(["clerk"])
    );
}

#[test]
fn unroled_page_functions_admit_an_external_sign_in_with_no_exchange_roles() {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    for file in [
        "manifest.yaml",
        "register/registry.yaml",
        "functions/issue-invitation/index.ts",
        "functions/redeem-invitation/index.ts",
    ] {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }
    fs::write(
        root.join("service.yaml"),
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products: {breg: {projects: {permits: {path: register}}}}
roles:
  redeemer: {actorKind: service, accessProfiles: {breg: [redeem]}}
functions:
  issue-invitation:
    callers: {page: {}}
    asCaller: [permits]
  redeem-invitation:
    callers: {page: {}}
    asService: {role: redeemer, products: [permits]}
",
    )
    .unwrap();
    fs::write(
        root.join("deployment.yaml"),
        "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit: {handle: registry, name: Registry}
sessionExchangeClients:
  - id: citizen-exchange
    identityProvider: https://external.example
    products: [breg]
    roles: []
",
    )
    .unwrap();
    fs::write(
        root.join("facts.yaml"),
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: breg
issuer: https://id.example
audience: urn:breg:permits
allowedClients: [citizen-exchange, permits-functions-redeemer]
claims: {registry_actor_kind: string}
accessProfiles:
  - {id: redeem, scopes: [permits:redeem], actorKind: service}
",
    )
    .unwrap();
    let mut runtime = without_machine_wiring(session());
    runtime["issuer"] = json!({"id": "https://id.example"});
    runtime["modules"][0]["signIns"] = json!(["citizen"]);
    runtime["signIns"] = json!({"citizen": {
        "clientId": "citizen-external",
        "identityProvider": {"id": "https://external.example", "jwks": "https://external.example/keys"},
        "productTokens": {
            "clientId": "citizen-exchange",
            "signingKeyRef": "secret:file/exchange.jwk",
            "scopes": []
        }
    }});
    fs::write(
        root.join("session.yaml"),
        serde_norway::to_string(&runtime).unwrap(),
    )
    .unwrap();

    // The developer-tools CI shard builds the identity key host beside rstack.
    let rstack = std::path::Path::new(env!("CARGO_BIN_EXE_rstack"));
    let generated = Command::new(rstack.with_file_name("bregctl"))
        .current_dir(root)
        .args(["rstack-dev", "hosted-function-identity"])
        .args(["--deployment", "deployment.yaml"])
        .args(["--facts", "facts.yaml"])
        .args(["--session-runtime-config", "session.yaml"])
        .args(["--output", "identity"])
        .output()
        .expect("build bregctl beside rstack");
    assert!(
        generated.status.success(),
        "{}",
        String::from_utf8_lossy(&generated.stderr)
    );
    let path = root.join("identity/identity-receipt.json");
    let original = fs::read(&path).unwrap();
    let identity: Value = serde_json::from_slice(&original).unwrap();
    let exchange = &identity["sessionExchangeClients"]["citizen-exchange"];
    assert_eq!(exchange["roles"], json!([]));
    assert_eq!(exchange["products"]["breg"]["scopes"], json!([]));

    let output = Command::new(rstack)
        .current_dir(root)
        .args(["service", "session-functions"])
        .args(["--service", "service.yaml"])
        .args(["--session", "session.yaml"])
        .arg("--identity")
        .arg(&path)
        .output()
        .unwrap();
    assert!(
        fs::read(path).unwrap() == original,
        "identity receipt changed"
    );
    let functions = assert_emits_only_functions(&output);
    let issue = &functions["entries"]["issue-invitation"];
    let redeem = &functions["entries"]["redeem-invitation"];
    let products = json!([{"product": "permits", "module": "registry"}]);
    assert_eq!(issue["callers"]["page"]["signIns"], json!(["citizen"]));
    assert_eq!(issue["asCaller"], products);
    assert!(issue.get("asService").is_none());
    assert_eq!(redeem["callers"]["page"]["signIns"], json!(["citizen"]));
    assert_eq!(redeem["asCaller"], json!([]));
    assert_eq!(
        redeem["asService"],
        json!({"role": "redeemer", "products": products})
    );
    let service = &functions["serviceIdentities"][0];
    assert_eq!(service["role"], "redeemer");
    assert_eq!(service["clientId"], "permits-functions-redeemer");
    assert!(
        service["signingKeyRef"]
            == identity["clients"]["permits-functions-redeemer"]["signingKeyRef"]
    );
}

#[test]
fn session_functions_refuses_unclean_prefixes_release_path_page_modes_and_route_name_collisions() {
    let identity = receipt(SERVICE);
    let mut base = session();
    base["functions"] = generated_functions(SERVICE, &base, &identity);

    let mut invalid_prefix = base.clone();
    invalid_prefix["pages"] = json!([{"prefix": "/bad/../path/", "public": true}]);
    assert_refusal(
        run(SERVICE, &invalid_prefix, &identity, true),
        "invalid-prefix",
        "/pages/0/prefix",
    );

    let mut release_path = base.clone();
    release_path["pages"] = json!([{"prefix": "/registry-call-pass", "public": true}]);
    assert_refusal(
        run(SERVICE, &release_path, &identity, true),
        "release-path-overlap",
        "/pages/0/prefix",
    );

    let mut missing_mode = base.clone();
    missing_mode["pages"] = json!([{"prefix": "/public/"}]);
    assert_refusal(
        run(SERVICE, &missing_mode, &identity, true),
        "page-mode",
        "/pages/0",
    );

    let mut collision = base;
    collision["pages"] = json!([
        {"prefix": "/public/docs/", "public": true},
        {"prefix": "/public-docs/", "public": true}
    ]);
    assert_refusal(
        run(SERVICE, &collision, &identity, true),
        "route-name-collision",
        "/pages/1/prefix",
    );
}

fn without_machine_wiring(mut runtime: Value) -> Value {
    runtime
        .as_object_mut()
        .unwrap()
        .remove("machineCheckListener");
    runtime["gateway"]["service"]
        .as_object_mut()
        .unwrap()
        .remove("machineCheckPort");
    runtime
}

fn without_call_context(mut runtime: Value) -> Value {
    runtime.as_object_mut().unwrap().remove("callContext");
    runtime
}

fn receipt_without_service_roles(service: &str, machine: bool) -> Value {
    let mut value = receipt(service);
    let bindings = value["functionBindings"].as_object_mut().unwrap();
    bindings.remove("serviceRoles");
    if !machine {
        bindings.remove("machineAudience");
    }
    value
}

fn public_receipt(service: &str, machine: bool) -> Value {
    let mut value = receipt(service);
    if !machine {
        value["functionBindings"]
            .as_object_mut()
            .unwrap()
            .remove("machineAudience");
    }
    value.pointer_mut(PRODUCT_BINDING).unwrap()["accessProfiles"] = json!(["read"]);
    value.pointer_mut(PRODUCT_BINDING).unwrap()["scopes"] = json!(["permits:read"]);
    value
}

fn assert_emits_only_functions(output: &Output) -> Value {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let document = Reader::new("functions.yaml")
        .scan(&output.stdout)
        .unwrap()
        .unwrap()
        .to_json_value();
    let keys: Vec<&str> = document
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(keys, vec!["functions"]);
    assert_eq!(document["functions"]["serviceId"], json!("permits"));
    document["functions"].clone()
}

#[test]
fn call_context_signing_key_is_required_for_non_public_callers_and_optional_for_public_only() {
    let page_only = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
functions:
  visit:
    callers:
      page: {roles: [clerk]}
    asCaller: [permits]
";
    let machine_only = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
functions:
  daily:
    callers: {machine: {}}
";
    let public_only = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
  reader:
    actorKind: service
    accessProfiles: {breg: [read]}
functions:
  renewal:
    callers: {public: {}}
    asService: {role: reader, products: [permits]}
";
    let mixed_public_and_page = format!(
        "{public_only}  visit:\n    callers:\n      page: {{roles: [clerk]}}\n    asCaller: [permits]\n"
    );
    let mixed_public_and_machine =
        format!("{public_only}  daily:\n    callers: {{machine: {{}}}}\n");

    let non_public_cases = [
        (
            "page-only",
            page_only,
            without_machine_wiring(session()),
            receipt_without_service_roles(page_only, false),
        ),
        (
            "machine-only",
            machine_only,
            session(),
            receipt_without_service_roles(machine_only, true),
        ),
        (
            "mixed-public-and-page",
            mixed_public_and_page.as_str(),
            without_machine_wiring(session()),
            public_receipt(&mixed_public_and_page, false),
        ),
        (
            "mixed-public-and-machine",
            mixed_public_and_machine.as_str(),
            session(),
            public_receipt(&mixed_public_and_machine, true),
        ),
        ("mixed-all", SERVICE, session(), receipt(SERVICE)),
    ];

    for (label, service, runtime_with_key, identity) in non_public_cases {
        let generated = run(service, &runtime_with_key, &identity, false);
        let functions = assert_emits_only_functions(&generated);

        let mut checked_with_key = runtime_with_key.clone();
        checked_with_key["functions"] = functions.clone();
        let checked = run(service, &checked_with_key, &identity, true);
        assert!(
            checked.status.success(),
            "{label} check with key: {}",
            String::from_utf8_lossy(&checked.stderr)
        );

        let missing = without_call_context(runtime_with_key);
        let mut missing_for_check = missing.clone();
        missing_for_check["functions"] = functions;
        for (mode, input, check) in [
            ("generate", &missing, false),
            ("check", &missing_for_check, true),
        ] {
            let refused = run(service, input, &identity, check);
            let error = String::from_utf8(refused.stderr.clone()).unwrap();
            assert_refusal(
                refused,
                "rstack.service.function-call-context-key-missing",
                "/callContext/signingKeyRef",
            );
            assert!(
                error.contains("callContext.signingKeyRef") && error.contains("secret:file/"),
                "{label} {mode} remedy: {error}"
            );
        }

        let missing_json = run_with_inputs(
            service,
            &missing,
            &identity,
            false,
            None,
            &["--format", "json"],
        );
        assert_eq!(missing_json.status.code(), Some(1), "{label} missing json");
        let report: Value = serde_json::from_slice(&missing_json.stdout).unwrap();
        assert_eq!(
            report["diagnostics"][0]["code"],
            json!("rstack.service.function-call-context-key-missing")
        );
        assert_eq!(
            report["diagnostics"][0]["path"],
            json!("/callContext/signingKeyRef")
        );
    }

    // Public-only functions make callContext.signingKeyRef optional, accepting both omitted and valid.
    let public_identity = public_receipt(public_only, false);
    let public_without_key = without_call_context(without_machine_wiring(session()));
    let public_with_key = without_machine_wiring(session());
    let emitted_without = assert_emits_only_functions(&run(
        public_only,
        &public_without_key,
        &public_identity,
        false,
    ));
    let emitted_with =
        assert_emits_only_functions(&run(public_only, &public_with_key, &public_identity, false));
    assert_eq!(emitted_without, emitted_with);

    for (label, mut runtime) in [
        ("public-without-key", public_without_key),
        ("public-with-key", public_with_key),
    ] {
        runtime["functions"] = emitted_without.clone();
        let checked = run(public_only, &runtime, &public_identity, true);
        assert!(
            checked.status.success(),
            "{label}: {}",
            String::from_utf8_lossy(&checked.stderr)
        );
    }
}

#[test]
fn call_context_validation_is_value_free_and_aligned_with_session_contract() {
    let identity = receipt(SERVICE);
    let mut base = session();
    base["functions"] = generated_functions(SERVICE, &base, &identity);

    let structural_cases = [
        (
            "null object",
            json!(null),
            "config.null-value",
            "/callContext",
            None,
        ),
        (
            "non-object",
            json!("not-a-map-canary"),
            "config.invalid-type",
            "/callContext",
            Some("not-a-map-canary"),
        ),
        (
            "empty object",
            json!({}),
            "config.missing-key",
            "/callContext",
            None,
        ),
        (
            "unknown member",
            json!({"signingKeyRef": "secret:file/call-context-key", "extraMember": true}),
            "config.unknown-key",
            "/callContext/extraMember",
            None,
        ),
        (
            "null signingKeyRef",
            json!({"signingKeyRef": null}),
            "config.null-value",
            "/callContext/signingKeyRef",
            None,
        ),
        (
            "env substitution",
            json!({"signingKeyRef": "${CALL_CONTEXT_SUBSTITUTION_CANARY}"}),
            "config.substitution-not-allowed",
            "/callContext/signingKeyRef",
            Some("CALL_CONTEXT_SUBSTITUTION_CANARY"),
        ),
        (
            "inline secret",
            json!({"signingKeyRef": "inline-call-context-canary"}),
            "config.invalid-value",
            "/callContext/signingKeyRef",
            Some("inline-call-context-canary"),
        ),
        (
            "env secret ref",
            json!({"signingKeyRef": "secret:env/CALL_CONTEXT_ENV_CANARY"}),
            "rstack.service.function-call-context-key-file-required",
            "/callContext/signingKeyRef",
            Some("CALL_CONTEXT_ENV_CANARY"),
        ),
        (
            "reused service identity key",
            json!({"signingKeyRef": "secret:file/reader-key"}),
            "rstack.service.function-call-context-key-reused",
            "/callContext/signingKeyRef",
            Some("reader-key"),
        ),
    ];

    for (label, call_context, code, pointer, canary) in structural_cases {
        let mut runtime = base.clone();
        runtime["callContext"] = call_context;
        for check in [false, true] {
            let output = run(SERVICE, &runtime, &identity, check);
            let error = String::from_utf8(output.stderr.clone()).unwrap();
            assert_refusal(output, code, pointer);
            if let Some(secret) = canary {
                assert!(
                    !error.contains(secret),
                    "{label} (check={check}) leaked value: {error}"
                );
            }

            let json_output = run_with_inputs(
                SERVICE,
                &runtime,
                &identity,
                check,
                None,
                &["--format", "json"],
            );
            assert_eq!(json_output.status.code(), Some(1), "{label} json");
            let stdout = String::from_utf8(json_output.stdout).unwrap();
            let stderr = String::from_utf8(json_output.stderr).unwrap();
            if let Some(secret) = canary {
                assert!(
                    !stdout.contains(secret) && !stderr.contains(secret),
                    "{label} json leaked value: stdout={stdout} stderr={stderr}"
                );
            }
        }
    }

    // Without asService, omitting secretProviders.file still refuses callContext.signingKeyRef value-free.
    let page_only = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
functions:
  visit:
    callers:
      page: {roles: [clerk]}
    asCaller: [permits]
";
    let page_identity = receipt_without_service_roles(page_only, false);
    let mut no_provider = without_machine_wiring(session());
    no_provider
        .as_object_mut()
        .unwrap()
        .remove("secretProviders");
    no_provider["callContext"] = json!({"signingKeyRef": "secret:file/provider-canary-key"});
    for check in [false, true] {
        let output = run(page_only, &no_provider, &page_identity, check);
        let error = String::from_utf8(output.stderr.clone()).unwrap();
        assert_refusal(
            output,
            "rstack.service.function-call-context-key-provider",
            "/callContext/signingKeyRef",
        );
        assert!(error.contains("secretProviders.file"), "{error}");
        assert!(
            !error.contains("provider-canary-key"),
            "leaked secret reference: {error}"
        );
    }

    // Even for public-only functions, an invalid optional callContext block is refused value-free.
    let public_only = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
roles:
  clerk:
    actorKind: human
    accessProfiles: {breg: [read]}
  reader:
    actorKind: service
    accessProfiles: {breg: [read]}
functions:
  renewal:
    callers: {public: {}}
    asService: {role: reader, products: [permits]}
";
    let public_identity = public_receipt(public_only, false);
    let mut public_bad = without_machine_wiring(session());
    public_bad["callContext"] = json!({"signingKeyRef": "secret:env/PUBLIC_OPT_CANARY"});
    let output = run(public_only, &public_bad, &public_identity, false);
    let error = String::from_utf8(output.stderr.clone()).unwrap();
    assert_refusal(
        output,
        "rstack.service.function-call-context-key-file-required",
        "/callContext/signingKeyRef",
    );
    assert!(
        !error.contains("PUBLIC_OPT_CANARY"),
        "leaked secret reference: {error}"
    );
}

type WiringChange = (fn(&mut Value), &'static str, &'static str);

#[test]
fn webhook_callers_require_exactly_the_distinct_webhook_check_listener_and_port() {
    let service = webhook_service();
    let identity = receipt(&service);
    let mut wired = webhook_session();
    wired["functions"] = generated_functions(&service, &wired, &identity);
    let checked = run(&service, &wired, &identity, true);
    assert!(checked.status.success(), "{checked:?}");

    const LISTENER: &str = "/webhookCheckListener";
    const PORT: &str = "/gateway/service/webhookCheckPort";
    let listener = "function-webhook-check-listener";
    let port = "function-webhook-check-port";
    let cases: &[WiringChange] = &[
        (
            |session| {
                session
                    .as_object_mut()
                    .unwrap()
                    .remove("webhookCheckListener");
                session["gateway"]["service"]
                    .as_object_mut()
                    .unwrap()
                    .remove("webhookCheckPort");
            },
            listener,
            LISTENER,
        ),
        (
            |session| {
                session
                    .as_object_mut()
                    .unwrap()
                    .remove("webhookCheckListener");
            },
            listener,
            LISTENER,
        ),
        (
            |session| {
                session["gateway"]["service"]
                    .as_object_mut()
                    .unwrap()
                    .remove("webhookCheckPort");
            },
            port,
            PORT,
        ),
        (
            |session| session["webhookCheckListener"] = json!("not a socket"),
            listener,
            LISTENER,
        ),
        (
            |session| session["webhookCheckListener"] = json!("192.0.2.1:8126"),
            listener,
            LISTENER,
        ),
        (
            |session| session["webhookCheckListener"] = json!("127.0.0.1:0"),
            listener,
            LISTENER,
        ),
        (
            |session| session["webhookCheckListener"] = json!("127.0.0.1:8121"),
            listener,
            LISTENER,
        ),
        (
            |session| session["webhookCheckListener"] = json!("127.0.0.1:8125"),
            listener,
            LISTENER,
        ),
        (
            |session| session["gateway"]["service"]["webhookCheckPort"] = json!(8127),
            port,
            PORT,
        ),
        (
            |session| {
                session["webhookCheckListener"] = json!("127.0.0.2:8125");
                session["gateway"]["service"]["webhookCheckPort"] = json!(8125);
            },
            port,
            PORT,
        ),
        (
            |session| {
                session["webhookCheckListener"] = json!("127.0.0.2:8121");
                session["gateway"]["service"]["webhookCheckPort"] = json!(8121);
            },
            port,
            PORT,
        ),
        (
            |session| {
                session["machineCheckListener"] = json!("127.0.0.1:8126");
                session["gateway"]["service"]["machineCheckPort"] = json!(8126);
            },
            listener,
            LISTENER,
        ),
        (
            |session| {
                session["machineCheckListener"] = json!("127.0.0.2:8126");
                session["gateway"]["service"]["machineCheckPort"] = json!(8126);
            },
            port,
            PORT,
        ),
    ];
    for (change, code, pointer) in cases {
        for check in [false, true] {
            let mut session = wired.clone();
            change(&mut session);
            if !check {
                session.as_object_mut().unwrap().remove("functions");
            }
            assert_refusal(run(&service, &session, &identity, check), code, pointer);
        }
    }

    // A service without webhook callers refuses the listener and the port.
    let identity = receipt(SERVICE);
    let mut spurious = webhook_session();
    assert_refusal(
        run(SERVICE, &spurious, &identity, false),
        listener,
        LISTENER,
    );
    spurious
        .as_object_mut()
        .unwrap()
        .remove("webhookCheckListener");
    assert_refusal(run(SERVICE, &spurious, &identity, false), port, PORT);
}

#[test]
fn webhook_callers_reserve_the_webhook_function_paths() {
    let service = webhook_service();
    let identity = receipt(&service);
    let mut runtime = webhook_session();
    runtime["functions"] = generated_functions(&service, &runtime, &identity);
    for (prefix, page) in [
        ("/api/webhooks/functions/visit", true),
        ("/api/webhooks/", true),
        ("/api/webhooks", false),
    ] {
        let mut conflicting = runtime.clone();
        let pointer = if page {
            conflicting["pages"] = json!([{"prefix": prefix, "signIn": "staff"}]);
            "/pages/0/prefix"
        } else {
            conflicting["modules"][0]["prefix"] = json!(prefix);
            "/modules/0/prefix"
        };
        assert_refusal(
            run(&service, &conflicting, &identity, true),
            "function-prefix-overlap",
            pointer,
        );
    }
    for prefix in [
        "/api/webhooks-archive/",
        "/api/webhook/",
        "/api/webhooks/other",
    ] {
        let mut neighbour = runtime.clone();
        neighbour["pages"] = json!([{"prefix": prefix, "signIn": "staff"}]);
        let checked = run(&service, &neighbour, &identity, true);
        assert!(checked.status.success(), "{prefix}: {checked:?}");
    }

    // Without webhook callers the path stays free, except under the preview root.
    let identity = receipt(SERVICE);
    let mut runtime = session();
    runtime["functions"] = generated_functions(SERVICE, &runtime, &identity);
    runtime["pages"] = json!([{"prefix": "/api/webhooks/functions/", "signIn": "staff"}]);
    let checked = run(SERVICE, &runtime, &identity, true);
    assert!(checked.status.success(), "{checked:?}");
    runtime["cookieNamespace"] = json!("0123456789abcdef0123456789abcdef");
    runtime.as_object_mut().unwrap().remove("functions");
    assert_refusal(
        run(SERVICE, &runtime, &identity, false),
        "function-prefix-overlap",
        "/pages/0/prefix",
    );
}

const CHECKED_SERVICE: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  breg:
    projects:
      permits: {path: register}
functions:
  visit:
    callers:
      webhook: {scheme: standard-webhooks, secret: payment-events, delivery: inline}
session: session.yaml
";

fn service_check(service: &str, session: &str) -> Output {
    let directory = tempfile::tempdir().unwrap();
    let root = directory.path();
    for file in [
        "manifest.yaml",
        "register/registry.yaml",
        "functions/visit/index.ts",
    ] {
        let path = root.join(file);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, "").unwrap();
    }
    fs::write(root.join("service.yaml"), service).unwrap();
    fs::write(
        root.join("session.yaml"),
        format!(
            "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1\nkind: PlatformSessionRuntimeConfig\n{session}"
        ),
    )
    .unwrap();
    // The empty register tests route reservations independently of its schema.
    let tools = owner_tools::OwnerTools::write(&root.join("owner-tools"));
    owner_tools::write_register(&root.join("register"), "permits", &[]);
    let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
    tools.select(&mut command);
    let output = command
        .current_dir(root)
        .args(["service", "check", "service.yaml", "--format", "json"])
        .output()
        .unwrap();
    if output.status.success() {
        let calls = tools.calls();
        let prefix = "RSTACK_BREGCTL_BIN --format json check ";
        assert!(
            calls.iter().any(|call| call.starts_with(prefix)),
            "{calls:?}"
        );
    }
    output
}

fn assert_check_refusal(output: Output, code: &str, pointer: &str) {
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let report: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert!(
        report["diagnostics"]
            .as_array()
            .unwrap()
            .iter()
            .any(|diagnostic| {
                diagnostic["code"] == format!("rstack.service.{code}")
                    && diagnostic["path"] == pointer
            }),
        "{report}"
    );
}

#[test]
fn service_check_reserves_the_webhook_function_paths() {
    let page = |prefix: &str| format!("pages:\n  - prefix: {prefix}\n    public: true\n");
    for prefix in ["/api/webhooks/", "/api/webhooks/functions/visit"] {
        assert_check_refusal(
            service_check(CHECKED_SERVICE, &page(prefix)),
            "function-prefix-overlap",
            "/pages/0/prefix",
        );
    }
    let neighbour = service_check(CHECKED_SERVICE, &page("/api/webhooks-archive/"));
    assert!(neighbour.status.success(), "{neighbour:?}");

    let without = CHECKED_SERVICE.replace(
        "functions:\n  visit:\n    callers:\n      webhook: {scheme: standard-webhooks, secret: payment-events, delivery: inline}\n",
        "",
    );
    let free = service_check(&without, &page("/api/webhooks/"));
    assert!(free.status.success(), "{free:?}");
    let stale = format!(
        "{}functions:\n  entries:\n    visit:\n      prefix: /api/functions/visit\n      callers:\n        webhook: {{scheme: standard-webhooks, secretRef: secret:file/webhook-payment-events, delivery: inline}}\n",
        page("/api/webhooks/")
    );
    assert_check_refusal(
        service_check(&without, &stale),
        "function-prefix-overlap",
        "/pages/0/prefix",
    );
    let preview = format!(
        "cookieNamespace: \"0123456789abcdef0123456789abcdef\"\nlistener:\n  bind: 127.0.0.1:8120\n  tlsTermination: development-loopback\n{}",
        page("/api/webhooks/functions/")
    );
    assert_check_refusal(
        service_check(&without, &preview),
        "function-prefix-overlap",
        "/pages/0/prefix",
    );
}
