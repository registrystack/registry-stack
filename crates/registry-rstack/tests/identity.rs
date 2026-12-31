// SPDX-License-Identifier: Apache-2.0
#![cfg(unix)]

//! `rstack identity generate thunderid` and `rstack identity check`, driven
//! through the built launcher with stub product CLIs.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

#[path = "fixtures/executable.rs"]
mod executable;
use executable::write_executable;

const SECRET: &str = "stub-secret-value-7f3a9c";
const VERSION: &str = registry_platform_buildinfo::DISPLAY_VERSION;

fn examples() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../products/platform/examples/identity")
}

fn generated_setting(w: &Workspace, file: &str) -> serde_json::Value {
    use registry_platform_yaml::{ApiVersion, EnvelopeRule, Expect, FormatSpec, Reader};
    let bytes = fs::read(w.path("generated").join(file)).unwrap();
    if file.ends_with(".json") {
        return serde_json::from_slice(&bytes).unwrap();
    }
    let versions = [ApiVersion::current(
        "id.registrystack.org/formats/platform/session-runtime/v1alpha1",
    )];
    let spec = if file == "session.yaml" {
        FormatSpec {
            kind: "PlatformSessionRuntimeConfig",
            envelope: EnvelopeRule::ApiVersionKind {
                api_versions: &versions,
                retired_api_versions: &[],
            },
            removed_keys: &[],
        }
    } else {
        FormatSpec {
            kind: "FlowPageClients",
            envelope: EnvelopeRule::Exempt {
                reason: "a fragment of the Flow runtime",
            },
            removed_keys: &[],
        }
    };
    Reader::new(file)
        .read(&bytes, &Expect::one(&spec))
        .unwrap()
        .to_json_value()
}

#[allow(
    clippy::disallowed_methods,
    reason = "ThunderID owns the external resources format"
)]
fn issuer_resource(text: &str) -> serde_json::Value {
    serde_norway::from_str(text).unwrap()
}

fn flow_office() -> Workspace {
    let workspace = Workspace::new();
    fs::create_dir(workspace.path("deployment/requests")).unwrap();
    fs::write(workspace.path("deployment/requests/flow.yaml"), "").unwrap();
    for (name, contents) in [
        ("service.yaml", "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: permits}
products:
  flow:
    projects: {requests: {path: requests}}
roles:
  officer: {actorKind: human, accessProfiles: {breg: [read]}}
  resident: {actorKind: human, accessProfiles: {breg: [read]}}
"),
        ("identity-deployment.yaml", "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
organizationUnit: {handle: town, name: Town}
sessionApps:
  - id: staff-pages
    clientSecretRef: secret:env/STAFF_SECRET
    origin: https://pages.example
    redirectUris: [https://pages.example/auth/callback]
    postLogoutRedirectUris: [https://pages.example/signed-out]
    products: [breg]
    tokenAttributes: [registry_actor_kind]
    roles: [officer]
users:
  - {id: first, username: first, email: first@town.example, passwordRef: secret:env/FIRST_PASSWORD, roles: [officer]}
  - {id: second, username: second, email: second@town.example, passwordRef: secret:env/SECOND_PASSWORD, roles: [resident]}
"),
        ("facts.yaml", "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
issuer: https://id.example
product: breg
audience: urn:example:breg
allowedClients: [staff-pages]
claims: {registry_actor_kind: string}
accessProfiles: [{id: read, scopes: [records:get]}]
"),
        ("session.yaml", "apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
publicOrigin: https://pages.example
issuer: {id: https://id.example}
callContext: {signingKeyRef: secret:file/context.jwk}
modules:
  - {id: permits, product: breg, prefix: /api/permits, audience: urn:example:breg}
  - {id: steps, product: flow, prefix: /api/flow, audience: urn:example:flow}
signIns:
  staff: {clientId: staff-pages, scopes: [records:get]}
"),
    ] {
        fs::write(workspace.path("deployment").join(name), contents).unwrap();
    }
    workspace
}

fn generate_flow(workspace: &Workspace, report: serde_json::Value, code: i32) -> Output {
    let flow = workspace.path("flow");
    write_executable(
        &flow,
        format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
[[ "$1 $2 $3 $4" == "--format json check --service" && "$5" == */service.yaml && "$6" == */requests && -z "${{RSTACK_TEST_SECRET:-}}" ]]
printf '%s\n' "$*" >> "{}"
printf '%s\n' '{}'
exit {code}
"#,
            workspace.path("flow.log").display(),
            report
        ),
        0o755,
    );
    let host = if workspace.path("legacy-host").is_file() {
        workspace.path("legacy-host")
    } else {
        Path::new(env!("CARGO_BIN_EXE_rstack")).with_file_name("bregctl")
    };
    let mut args = vec![
        "identity",
        "generate",
        "thunderid",
        "--deployment",
        "deployment/identity-deployment.yaml",
        "--facts",
        "deployment/facts.yaml",
        "--output",
        "generated",
    ];
    if !fs::read_to_string(workspace.path("deployment/service.yaml"))
        .unwrap()
        .contains("session: session.yaml")
    {
        args.extend(["--session-runtime-config", "deployment/session.yaml"]);
    }
    let output = workspace.rstack_with(
        &args,
        Some(&host),
        &[("RSTACK_FLOW_BIN", flow.to_str().unwrap())],
    );
    assert_eq!(
        workspace.log("flow").unwrap_or_default().lines().count(),
        1,
        "{}",
        text(&output.stderr)
    );
    output
}

#[test]
fn an_office_can_name_clerk_even_when_managers_read_the_same_records() {
    use serde_json::json;
    for full in [false, true] {
        let w = flow_office();
        let change = |file: &str, from: &str, to: &str| {
            let path = w.path("deployment").join(file);
            let input = fs::read_to_string(&path).unwrap();
            assert!(input.contains(from));
            fs::write(path, input.replace(from, to)).unwrap();
        };
        change(
            "service.yaml",
            "products:\n  flow:\n    projects: {requests: {path: requests}}",
            "functions:\n  permits: {callers: {page: {roles: [clerk, manager]}}}",
        );
        change("service.yaml", "officer:", "clerk:");
        change(
            "service.yaml",
            "resident: {actorKind: human, accessProfiles: {breg: [read]}}",
            "manager: {actorKind: human, accessProfiles: {breg: [read, approve]}}",
        );
        change(
            "identity-deployment.yaml",
            "roles: [officer]\nusers:",
            "roles: [clerk, manager]\nusers:",
        );
        change(
            "identity-deployment.yaml",
            "roles: [officer]",
            "roles: [clerk]",
        );
        change(
            "identity-deployment.yaml",
            "roles: [resident]",
            "roles: [manager]",
        );
        change(
            "facts.yaml",
            "scopes: [records:get]}]",
            "scopes: [records:get]}, {id: approve, scopes: [records:approve]}]",
        );
        change(
            "session.yaml",
            "  - {id: steps, product: flow, prefix: /api/flow, audience: urn:example:flow}\n",
            "",
        );
        if full {
            let scopes = (0..15)
                .map(|i| format!("records:s{i}"))
                .collect::<Vec<_>>()
                .join(", ");
            change(
                "session.yaml",
                "[records:get]",
                &format!("[records:get, {scopes}]"),
            );
        }
        let output = w.rstack_with(
            &[
                "identity",
                "generate",
                "thunderid",
                "--deployment",
                "deployment/identity-deployment.yaml",
                "--session-runtime-config",
                "deployment/session.yaml",
                "--facts",
                "deployment/facts.yaml",
                "--output",
                "generated",
            ],
            None,
            &[],
        );
        if full {
            assert_eq!(output.status.code(), Some(1));
            let message = text(&output.stderr);
            assert!(
                message.contains("16 scopes") && message.contains("staff"),
                "{message}"
            );
            assert!(!w.path("generated").exists());
            continue;
        }
        assert!(output.status.success(), "{}", text(&output.stderr));
        let read = |file: &str| generated_setting(&w, file);
        let session = read("session.yaml");
        let receipt = read("identity-receipt.json");
        assert_eq!(
            receipt["personRoles"],
            json!({
                "clerk":{"audience":"urn:example:breg","scope":"flow:role:clerk"},
                "manager":{"audience":"urn:example:breg","scope":"records:approve"}
            })
        );
        assert_eq!(session["personRoles"], receipt["personRoles"]);
        assert_eq!(
            session["signIns"]["staff"]["scopes"],
            json!(["records:get", "flow:role:clerk", "records:approve"])
        );
        assert_eq!(
            receipt["sessionApps"]["staff-pages"]["audiences"],
            json!(["urn:example:breg"])
        );
        assert!(!w.path("generated/flow-page-calls.yaml").exists());
        let resources = fs::read_to_string(w.path("generated/resources/resources.yaml")).unwrap();
        let roles = resources
            .split("---\n")
            .filter(|s| !s.trim().is_empty())
            .map(issuer_resource)
            .filter(|v| v["resource_type"] == "role")
            .collect::<Vec<_>>();
        let permissions = |name: &str| {
            roles.iter().find(|r| r["name"] == name).unwrap()["permissions"][0]["permissions"]
                .clone()
        };
        assert_eq!(
            permissions("User first"),
            json!(["flow:role:clerk", "records:get"])
        );
        assert_eq!(
            permissions("User second"),
            json!(["records:approve", "records:get"])
        );
        assert_eq!(
            permissions("Session staff-pages"),
            json!(["records:approve", "records:get"])
        );
    }
}

#[test]
fn only_an_omitted_flow_sign_in_list_defaults_to_every_sign_in() {
    use serde_json::json;
    for list in ["", ", signIns: []", ", signIns: [staff]"] {
        let w = flow_office();
        let config = w.path("deployment/session.yaml");
        let text_in = fs::read_to_string(&config)
            .unwrap()
            .replace("urn:example:flow}", &format!("urn:example:flow{list}}}"));
        fs::write(config, text_in).unwrap();
        let reply = generate_flow(
            &w,
            json!({
                "apiVersion":"id.registrystack.org/formats/flow/report/v1alpha2","kind":"FlowReport","command":"check","version":"1.0.0",
                "ok":true,"status":"complete","diagnostics":[],
                "plan":{"processes":{"apply":{"definition":{"callers":{"page":{}}}}}}
            }),
            0,
        );
        if list == ", signIns: []" {
            assert_eq!(reply.status.code(), Some(1), "{}", text(&reply.stderr));
            assert!(text(&reply.stderr).contains("This Flow module admits no sign-in, but a flow has page callers. List the sign-ins that can use the page, or leave signIns out for all."), "{}", text(&reply.stderr));
            assert!(!w.path("generated").exists());
        } else {
            assert!(reply.status.success(), "{}", text(&reply.stderr));
            let session = generated_setting(&w, "session.yaml");
            assert_eq!(session["modules"][1]["signIns"], json!(["staff"]));
        }
    }
}

#[test]
fn the_office_generates_session_and_flow_from_the_checked_page_callers() {
    use serde_json::json;
    for page in [json!({"roles":["officer"]}), json!({})] {
        let w = flow_office();
        let reply = generate_flow(
            &w,
            json!({
                "apiVersion":"id.registrystack.org/formats/flow/report/v1alpha2","kind":"FlowReport","command":"check","version":"1.0.0",
                "ok":true,"status":"complete","diagnostics":[],
                "plan":{"processes":{"apply":{"definition":{"callers":{"page":page}}}}}
            }),
            0,
        );
        assert!(reply.status.success(), "{}", text(&reply.stderr));
        let read = |file: &str| generated_setting(&w, file);
        let receipt = read("identity-receipt.json");
        let session = read("session.yaml");
        let client = &session["modules"][1]["pageCalls"];
        assert_eq!(session["modules"][1]["signIns"], json!(["staff"]));
        let id = client["clientId"].as_str().unwrap();
        assert_eq!(
            client["signingKeyRef"],
            receipt["clients"][id]["signingKeyRef"]
        );
        let key = client["signingKeyRef"]
            .as_str()
            .unwrap()
            .strip_prefix("secret:file/")
            .unwrap();
        assert!(w.path("generated/secrets/session").join(key).is_file());
        let subject = receipt["clients"][id]["sub"].as_str().unwrap();
        let agent = read(&format!("registry-schema/agents/{subject}.yaml"));
        let oauth = &agent["inboundAuthConfig"][0]["config"];
        assert_eq!(oauth["clientId"], id);
        assert_eq!(oauth["grantTypes"], json!(["client_credentials"]));
        assert_eq!(agent["attributes"]["registry_actor_kind"], "service");
        assert!(oauth["token"]["accessToken"]["clientConfig"]["attributes"]
            .as_array()
            .unwrap()
            .contains(&json!("registry_actor_kind")));
        let flow = read("flow-page-calls.yaml");
        let context = &flow["authentication"]["callContext"];
        assert_eq!(context["trustDomain"], session["publicOrigin"]);
        assert_eq!(
            context["jwksSource"],
            json!({
                "type":"static", "documentRef":"secret:file/session-call-context.jwks.json"
            })
        );
        let _: registry_platform_config::CallContextVerifierConfig =
            serde_json::from_value(context.clone()).unwrap();
        let access = &flow["clients"][id];
        assert_eq!(access["pageCalls"], true);
        assert_eq!(
            access["scopes"],
            json!({"flow:start":"start","flow:read-own":"read-own","flow:read-result":"read-result"})
        );
        assert_eq!(
            client["scopes"],
            json!(["flow:start", "flow:read-own", "flow:read-result"])
        );
        let app = &receipt["sessionApps"]["staff-pages"];
        assert_eq!(
            receipt["inputs"]["sessionRuntime"]["digest"],
            registry_platform_config::sha256_uri(
                &fs::read(w.path("generated/session.yaml")).unwrap()
            )
        );
        if page.get("roles").is_some() {
            assert_eq!(app["products"], json!(["breg", "flow"]));
            assert_eq!(
                receipt["personRoles"],
                json!({"officer":{"audience":"urn:example:flow","scope":"flow:role:officer"}})
            );
            assert_eq!(session["personRoles"], receipt["personRoles"]);
            assert_eq!(
                session["signIns"]["staff"]["scopes"],
                json!(["records:get", "flow:role:officer"])
            );
            assert_eq!(
                app["audiences"],
                json!(["urn:example:breg", "urn:example:flow"])
            );
        } else {
            assert!(receipt.get("personRoles").is_none());
            assert_eq!(app["products"], json!(["breg"]));
            assert_eq!(
                session["signIns"]["staff"]["scopes"],
                json!(["records:get"])
            );
            assert_eq!(app["audiences"], json!(["urn:example:breg"]));
        }
    }
}

#[test]
fn the_identity_host_must_return_the_page_settings() {
    let w = flow_office();
    write_executable(
        w.path("legacy-host"),
        r#"#!/usr/bin/env bash
set -euo pipefail
[[ "$1 $2" == "rstack-dev hosted-function-identity" ]]
echo '{"issuer":"https://id.example","files":["identity-receipt.json"],"resource_servers":1,"machine_clients":0,"browser_apps":0,"session_apps":1,"users":2,"required_environment":[]}'
"#,
        0o755,
    );
    let output = generate_flow(
        &w,
        serde_json::json!({
            "apiVersion":"id.registrystack.org/formats/flow/report/v1alpha2","kind":"FlowReport","command":"check","version":"1.0.0",
            "ok":true,"status":"complete","diagnostics":[],
            "plan":{"processes":{"issue":{"definition":{"callers":{"page":{}}}}}}
        }),
        0,
    );
    assert_eq!(output.status.code(), Some(3), "{}", text(&output.stderr));
    assert!(text(&output.stderr).contains("matching identity host"));
}

#[test]
fn the_service_can_name_the_session_file_for_both_flow_and_function_callers() {
    use serde_json::json;
    let w = flow_office();
    let service = w.path("deployment/service.yaml");
    let mut input = fs::read_to_string(&service).unwrap();
    input.push_str(
        "session: session.yaml\nfunctions:\n  issue: {callers: {page: {roles: [officer]}}}\n",
    );
    fs::write(&service, input).unwrap();
    let answer = generate_flow(
        &w,
        json!({
            "apiVersion":"id.registrystack.org/formats/flow/report/v1alpha2","kind":"FlowReport","command":"check","version":"1.0.0",
            "ok":true,"status":"complete","diagnostics":[],
            "plan":{"processes":{"issue":{"definition":{"callers":{"page":{"roles":["officer"]}}}}}}
        }),
        0,
    );
    assert!(answer.status.success(), "{}", text(&answer.stderr));
    let runtime = generated_setting(&w, "session.yaml");
    assert_eq!(
        runtime["personRoles"],
        json!({
            "officer":{"audience":"urn:example:flow","scope":"flow:role:officer"}
        })
    );
    assert_eq!(
        runtime["signIns"]["staff"]["scopes"],
        json!(["records:get", "flow:role:officer"])
    );
    let receipt = generated_setting(&w, "identity-receipt.json");
    assert_eq!(runtime["personRoles"], receipt["personRoles"]);
    assert!(receipt.get("functionBindings").is_some());
}

#[test]
fn identity_generation_names_each_incorrect_caller_role_before_writing_files() {
    let w = flow_office();
    let output = generate_flow(
        &w,
        serde_json::json!({
            "apiVersion":"id.registrystack.org/formats/flow/report/v1alpha2","kind":"FlowReport","command":"check","version":"1.0.0",
            "ok":false,"status":"domain-refusal","diagnostics":[
                {"severity":"error","code":"callers.role-unknown","path":"/callers/page/roles/0","message":"service.yaml has no role oficer.","suggestedAction":"Add it there or correct the name."},
                {"severity":"error","code":"callers.role-kind","path":"/callers/page/roles/1","message":"The role robot has the wrong kind.","suggestedAction":"Use a human role under page and a service role under machine."}
            ]
        }),
        1,
    );
    assert_eq!(output.status.code(), Some(1));
    let message = text(&output.stderr);
    assert!(
        message.contains("oficer") && message.contains("robot"),
        "{message}"
    );
    assert!(!w.path("generated").exists());
}

#[test]
fn identity_generation_for_machine_functions_uses_the_selected_product_host() {
    let workspace = Workspace::new();
    let host = workspace.stub("bregctl", VERSION);
    let service = workspace.path("deployment/service.yaml");
    let mut text = fs::read_to_string(&service).unwrap();
    text.push_str("\nservice: {publicService: permits, manifest: manifest.yaml}\nfunctions:\n  nightly: {callers: {machine: {}}}\n");
    fs::write(service, text).unwrap();
    let deployment = workspace.deployment();
    let mut text = fs::read_to_string(&deployment).unwrap();
    text.push_str("\npublicOrigin: https://service.example.test\n");
    fs::write(deployment, text).unwrap();
    let mut script = fs::read_to_string(&host).unwrap();
    script.insert_str(
        script.find("set -euo pipefail\n").unwrap() + "set -euo pipefail\n".len(),
        r#"
if [[ "$1" == rstack-dev ]]; then
    [[ -z "${RSTACK_TEST_SECRET:-}" ]]
    [[ "$2" == hosted-function-identity && "$3" == --deployment && -f "$4" ]]
    [[ "$5" == --output && "$7" == --facts && -s "$8" ]]
    printf '%s\n' 'function identity host refused the fixture' >&2
    exit 1
fi
"#,
    );
    fs::write(&host, script).unwrap();
    let output = workspace.generate("generated", Some(&host));
    assert_eq!(output.status.code(), Some(1));
    assert_eq!(
        output.stderr,
        b"function identity host refused the fixture\n"
    );
    assert!(!workspace.path("generated").exists());
}

#[test]
fn identity_generation_reports_a_host_refusal_as_one_json_error() {
    let workspace = Workspace::new();
    let host = workspace.stub("bregctl", VERSION);
    let service = workspace.path("deployment/service.yaml");
    let mut declared = fs::read_to_string(&service).unwrap();
    declared.push_str("\nservice: {publicService: permits, manifest: manifest.yaml}\nfunctions:\n  nightly: {callers: {machine: {}}}\n");
    fs::write(service, declared).unwrap();
    let deployment = workspace.deployment();
    let mut declared = fs::read_to_string(&deployment).unwrap();
    declared.push_str("\npublicOrigin: https://service.example.test\n");
    fs::write(&deployment, declared).unwrap();
    let stub = fs::read_to_string(&host).unwrap();
    for (exit, class) in [(1, "domain"), (2, "usage"), (3, "operational")] {
        let mut script = stub.clone();
        script.insert_str(
            script.find("set -euo pipefail\n").unwrap() + "set -euo pipefail\n".len(),
            &format!(
                r#"
if [[ "$1" == rstack-dev ]]; then
    printf '%s\n' 'function identity host refused the fixture' >&2
    exit {exit}
fi
"#
            ),
        );
        fs::write(&host, script).unwrap();
        let output = workspace.path("generated");
        let run = workspace.rstack(
            &[
                "--format",
                "json",
                "identity",
                "generate",
                "thunderid",
                "--deployment",
                deployment.to_str().unwrap(),
                "--output",
                output.to_str().unwrap(),
                "--breg-project",
                "project-dir",
                "--breg-runtime-config",
                workspace.path("breg-runtime.yaml").to_str().unwrap(),
            ],
            Some(&host),
        );
        assert_eq!(run.status.code(), Some(exit), "{}", text(&run.stderr));
        assert_eq!(run.stderr, b"function identity host refused the fixture\n");
        let report: serde_json::Value = serde_json::from_slice(&run.stdout)
            .unwrap_or_else(|error| panic!("{error}: {:?}", text(&run.stdout)));
        assert_eq!(
            report,
            serde_json::json!({
                "schema_version": "registry.rstack.error.v1",
                "status": "refused",
                "error": {
                    "class": class,
                    "message": "the function identity host refused; its message is on stderr",
                },
            })
        );
        assert!(!output.exists());
    }
}

#[test]
fn identity_generation_passes_the_breg_facts_revision_to_the_key_host() {
    let workspace = Workspace::new();
    let host = workspace.stub("bregctl", VERSION);
    let service = workspace.path("deployment/service.yaml");
    let mut text = fs::read_to_string(&service).unwrap();
    text.push_str(
        "  reader: {actorKind: service, accessProfiles: {breg: [case-read]}}\n\
         service: {publicService: permits, manifest: manifest.yaml}\n\
         products: {breg: {projects: {permits: {path: ../project-dir}}}}\n\
         functions: {directory: {callers: {public: {}}, asService: {role: reader, products: [permits]}}}\n",
    );
    fs::write(service, text).unwrap();
    let mut script = fs::read_to_string(&host).unwrap();
    script.insert_str(
        script.find("set -euo pipefail\n").unwrap() + "set -euo pipefail\n".len(),
        r#"
if [[ "$1" == rstack-dev ]]; then
    [[ "$2" == hosted-function-identity && "$7" == --facts && -s "$8" ]]
    [[ "$9" == --bregctl && "${10}" == "$0" ]]
    [[ "${11}" == --breg-project && "${12}" == /*/project-dir ]]
    [[ "${13}" == --breg-revision && "${14}" == fixture-revision && "${15}" == --breg-production ]]
    printf '%s\n' 'host received the BReg facts revision' >&2
    exit 1
fi
"#,
    );
    script.push_str(&format!(
        "printf '%s\\n' '{}'\n",
        serde_json::json!({
            "apiVersion": "id.registrystack.org/formats/breg/ctl-report/v1alpha1",
            "kind": "BRegCtlReport",
            "version": VERSION,
            "command": "generate",
            "ok": true,
            "status": "complete",
            "revision": "fixture-revision",
            "explanation": {"identityFacts": {"accessProfiles": 1}},
        })
    ));
    fs::write(&host, script).unwrap();
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            workspace.deployment().to_str().unwrap(),
            "--output",
            "generated",
            "--breg-project",
            "project-dir",
            "--breg-runtime-config",
            "breg-runtime.yaml",
            "--breg-production",
        ],
        Some(&host),
    );
    assert_eq!(run.status.code(), Some(1));
    assert_eq!(run.stderr, b"host received the BReg facts revision\n");
    let logged = workspace.log("bregctl").unwrap();
    assert!(logged.contains("--production --format json"), "{logged}");
    assert!(!workspace.path("generated").exists());
}

#[test]
fn identity_generation_passes_the_session_config_to_the_key_host() {
    let workspace = Workspace::new();
    let host = workspace.stub("bregctl", VERSION);
    let mut script = fs::read_to_string(&host).unwrap();
    script.insert_str(
        script.find("set -euo pipefail\n").unwrap() + "set -euo pipefail\n".len(),
        r#"
if [[ "$1" == rstack-dev ]]; then
    [[ "$2" == hosted-function-identity && "$7" == --facts && -s "$8" ]]
    [[ "$9" == --session-runtime-config && "${10}" == session.yaml ]]
    printf '%s\n' 'host received Session runtime' >&2
    exit 1
fi
"#,
    );
    fs::write(&host, script).unwrap();
    fs::write(
        workspace.path("session.yaml"),
        r#"
apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
issuer: {id: https://id.example}
signIns:
  citizen:
    clientId: citizen-external
    identityProvider: {id: https://external.example, jwks: https://external.example/keys}
    productTokens:
      clientId: citizen-exchange
      signingKeyRef: secret:file/citizen-exchange.jwk
      scopes: []
modules: [{"audience": "urn:citizen"}]
"#,
    )
    .unwrap();
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            workspace.deployment().to_str().unwrap(),
            "--output",
            "generated",
            "--breg-runtime-config",
            "runtime.yaml",
            "--breg-project",
            "project",
            "--session-runtime-config",
            "session.yaml",
        ],
        Some(&host),
    );
    assert_eq!(run.status.code(), Some(1), "{}", text(&run.stderr));
    assert_eq!(run.stderr, b"host received Session runtime\n");
    assert!(!workspace.path("generated").exists());
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            workspace.deployment().to_str().unwrap(),
            "--output",
            "generated",
            "--breg-runtime-config",
            "runtime.yaml",
            "--breg-project",
            "project",
            "--session-runtime-config",
            "missing-session.yaml",
        ],
        Some(&host),
    );
    assert!(!run.status.success());
    assert!(text(&run.stderr).contains("the Session runtime file must be readable and bounded"));
    assert!(!workspace.path("generated").exists());
}

#[test]
fn identity_generation_passes_all_three_registers_and_the_session_runtime_to_the_key_host() {
    let workspace = Workspace::new();
    let fixture = registers_fixture();
    let farmers = fixture.join("facts-farmers.yaml");
    let host = workspace.stub_writing("bregctl", VERSION, &farmers);
    let mut script = fs::read_to_string(&host).unwrap();
    script.insert_str(
        script.find("set -euo pipefail\n").unwrap() + "set -euo pipefail\n".len(),
        r#"
if [[ "$1" == rstack-dev ]]; then
    [[ "$2" == hosted-function-identity && "$3" == --deployment ]]
    fixture=${4%/*}
    shift 6
    while (($#)); do
        case "$1:$2" in
        --facts:"$fixture/facts-farmers.yaml") printf '%s\n' farmers >&2 ;;
        --facts:"$fixture/facts-land.yaml") printf '%s\n' land >&2 ;;
        --facts:"$fixture/facts-vehicles.yaml") printf '%s\n' vehicles >&2 ;;
        --facts:*/breg-identity-facts.yaml)
            cmp -s "$2" "$fixture/facts-farmers.yaml"
            printf '%s\n' breg >&2
            ;;
        --session-runtime-config:"$fixture/session-runtime.yaml") printf '%s\n' runtime >&2 ;;
        *) exit 2 ;;
        esac
        shift 2
    done
    exit 1
fi
"#,
    );
    fs::write(&host, script).unwrap();
    let deployment = fixture.join("deployment.yaml");
    let runtime = fixture.join("session-runtime.yaml");
    let land = fixture.join("facts-land.yaml");
    let vehicles = fixture.join("facts-vehicles.yaml");
    let check = |inputs: &[&str], expected: &str| {
        let mut args = vec!["identity", "generate", "thunderid", "--output", "generated"];
        args.extend(["--deployment", deployment.to_str().unwrap()]);
        args.extend(["--session-runtime-config", runtime.to_str().unwrap()]);
        args.extend(["--facts", land.to_str().unwrap()]);
        args.extend(["--facts", vehicles.to_str().unwrap()]);
        args.extend_from_slice(inputs);
        let run = workspace.rstack(&args, Some(&host));
        assert_eq!(run.status.code(), Some(1));
        let stderr = text(&run.stderr);
        let mut received: Vec<_> = stderr.lines().collect();
        received.sort_unstable();
        assert_eq!(received, [expected, "land", "runtime", "vehicles"]);
        assert!(!workspace.path("generated").exists());
    };
    check(&["--facts", farmers.to_str().unwrap()], "farmers");
    check(
        &[
            "--breg-project",
            "project",
            "--breg-runtime-config",
            "runtime.yaml",
        ],
        "breg",
    );
}

/// A scratch directory with a private temp area, the example deployment and
/// its key file, and room for stubs and output.
struct Workspace {
    root: tempfile::TempDir,
}

impl Workspace {
    fn new() -> Self {
        let root = tempfile::tempdir().unwrap();
        let workspace = Self { root };
        fs::create_dir(workspace.tmp()).unwrap();
        fs::create_dir_all(workspace.path("deployment/keys")).unwrap();
        for file in [
            "identity-deployment.yaml",
            "service.yaml",
            "keys/case-portal.jwks.json",
        ] {
            fs::copy(
                examples().join(file),
                workspace.path("deployment").join(file),
            )
            .unwrap();
        }
        workspace
    }

    fn path(&self, relative: &str) -> PathBuf {
        self.root.path().join(relative)
    }

    fn tmp(&self) -> PathBuf {
        self.path("tmp")
    }

    fn deployment(&self) -> PathBuf {
        self.path("deployment/identity-deployment.yaml")
    }

    /// A stub `bregctl` that reports `version`, records its arguments and the
    /// issuer variable it received, refuses to run when the secret-looking
    /// variable reaches it, and writes the example facts to `--output`.
    fn stub(&self, name: &str, version: &str) -> PathBuf {
        self.stub_writing(name, version, &examples().join("identity-facts.yaml"))
    }

    /// [`Self::stub`], writing the facts in `facts` to `--output`.
    fn stub_writing(&self, name: &str, version: &str, facts: &Path) -> PathBuf {
        let version_suffix = if name == "registry-document-generation" {
            " (typst 0.15.1)"
        } else {
            ""
        };
        let script = format!(
            "#!/usr/bin/env bash\n\
             set -euo pipefail\n\
             if [[ -n \"${{RSTACK_TEST_SECRET:-}}\" ]]; then echo 'secret reached the driven tool' >&2; exit 9; fi\n\
             if [[ \"${{1:-}}\" == --version ]]; then printf '{name} %s\\n' '{version}{version_suffix}'; exit 0; fi\n\
             printf '%s\\n' \"$*\" >> '{log}'\n\
             printf '%s\\n' \"${{RSTACK_TEST_ISSUER:-unset}}\" > '{env}'\n\
             out=''\n\
             while [[ $# -gt 0 ]]; do if [[ \"$1\" == --output ]]; then out=\"$2\"; fi; shift; done\n\
             cp '{facts}' \"$out\"\n",
            log = self.path(&format!("{name}.log")).display(),
            env = self.path(&format!("{name}.env")).display(),
            facts = facts.display(),
        );
        let path = self.path(name);
        write_executable(&path, script, 0o755);
        path
    }

    fn log(&self, name: &str) -> Option<String> {
        fs::read_to_string(self.path(&format!("{name}.log"))).ok()
    }

    fn rstack(&self, arguments: &[&str], bregctl: Option<&Path>) -> Output {
        self.rstack_with(arguments, bregctl, &[])
    }

    /// `rstack` with `extra` variables set in the launcher's environment.
    fn rstack_with(
        &self,
        arguments: &[&str],
        bregctl: Option<&Path>,
        extra: &[(&str, &str)],
    ) -> Output {
        let mut command = Command::new(env!("CARGO_BIN_EXE_rstack"));
        command
            .env_clear()
            .env("PATH", std::env::var_os("PATH").unwrap())
            .env("HOME", self.path("home"))
            .env("TMPDIR", self.tmp())
            .env("RSTACK_TEST_SECRET", SECRET)
            .current_dir(self.root.path())
            .args(arguments);
        // A build that unifies rstack with the product tools links the AWS-LC
        // FIPS library, which Cargo-built binaries find through the directory
        // Cargo supplies to the test process.
        for name in ["DYLD_FALLBACK_LIBRARY_PATH", "LD_LIBRARY_PATH"] {
            if let Some(value) = std::env::var_os(name) {
                command.env(name, value);
            }
        }
        if let Some(bregctl) = bregctl {
            command.env("RSTACK_BREGCTL_BIN", bregctl);
        }
        command.envs(extra.iter().copied());
        command.output().unwrap()
    }

    fn generate(&self, output: &str, bregctl: Option<&Path>) -> Output {
        self.generate_with(output, bregctl, &[])
    }

    fn generate_with(
        &self,
        output: &str,
        bregctl: Option<&Path>,
        extra: &[(&str, &str)],
    ) -> Output {
        let deployment = self.deployment();
        let output = self.path(output);
        let runtime = self.path("breg-runtime.yaml");
        self.rstack_with(
            &[
                "identity",
                "generate",
                "thunderid",
                "--deployment",
                deployment.to_str().unwrap(),
                "--output",
                output.to_str().unwrap(),
                "--breg-project",
                "project-dir",
                "--breg-runtime-config",
                runtime.to_str().unwrap(),
            ],
            bregctl,
            extra,
        )
    }
}

fn tree(root: &Path) -> BTreeMap<String, Vec<u8>> {
    fn walk(root: &Path, directory: &Path, found: &mut BTreeMap<String, Vec<u8>>) {
        for entry in fs::read_dir(directory).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(root, &path, found);
            } else {
                let relative = path.strip_prefix(root).unwrap().to_string_lossy();
                found.insert(relative.into_owned(), fs::read(&path).unwrap());
            }
        }
    }
    let mut found = BTreeMap::new();
    walk(root, root, &mut found);
    found
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn empty(directory: &Path) -> bool {
    fs::read_dir(directory).unwrap().next().is_none()
}

#[test]
fn generate_writes_the_tree_and_drives_the_product_cli_publicly() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let run = workspace.generate("out", Some(&stub));
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));

    let files = tree(&workspace.path("out"));
    for expected in [
        "deployment.yaml",
        "front-gateway/envoy.yaml",
        "identity-receipt.json",
        "registry-schema/agent-type.yaml",
    ] {
        assert!(
            files.contains_key(expected),
            "{expected} in {:?}",
            files.keys()
        );
    }
    assert!(files.keys().any(|name| name.starts_with("resources/")));
    // The tool is driven through its public command, with the operator's
    // arguments and a private output file, and nothing else.
    let log = workspace.log("bregctl").unwrap();
    assert!(
        log.starts_with("generate identity-facts /")
            && log.contains("/project-dir --runtime-config /"),
        "{log}"
    );
    assert!(!log.contains("--production"), "{log}");
}

#[test]
fn relative_operator_paths_reach_the_driven_tool_as_absolute_paths() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--breg-project",
            "project-dir",
            "--breg-runtime-config",
            "./runtime.yaml",
        ],
        Some(&stub),
    );
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    let log = workspace.log("bregctl").unwrap();
    let words: Vec<&str> = log.split_whitespace().collect();
    let project = words[2];
    let runtime = words[words
        .iter()
        .position(|word| *word == "--runtime-config")
        .unwrap()
        + 1];
    assert!(
        Path::new(project).is_absolute() && project.ends_with("/project-dir"),
        "{log}"
    );
    assert!(
        Path::new(runtime).is_absolute() && runtime.ends_with("/runtime.yaml"),
        "{log}"
    );
    assert!(!runtime.contains("/./"), "{log}");
}

#[test]
fn production_is_forwarded_only_when_asked() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--breg-project",
            "project-dir",
            "--breg-runtime-config",
            "runtime.yaml",
            "--breg-production",
        ],
        Some(&stub),
    );
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    assert!(workspace.log("bregctl").unwrap().contains(" --production"));
}

#[test]
fn no_secret_reaches_the_driven_tool_the_streams_or_the_tree() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let run = workspace.generate("out", Some(&stub));
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    assert!(!text(&run.stdout).contains(SECRET));
    assert!(!text(&run.stderr).contains(SECRET));
    for (name, bytes) in tree(&workspace.path("out")) {
        assert!(!text(&bytes).contains(SECRET), "{name}");
    }
    assert!(!workspace.log("bregctl").unwrap().contains(SECRET));
}

#[test]
fn variables_the_runtime_config_substitutes_reach_the_driven_tool_and_no_others() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let issuer = [("RSTACK_TEST_ISSUER", "https://id.example")];
    // A runtime config that names the issuer variable gets it, and a secret
    // it references only as `secret:env/` stays with the launcher: the stub
    // exits 9 if the secret variable reaches it.
    fs::write(
        workspace.path("breg-runtime.yaml"),
        "issuer: ${RSTACK_TEST_ISSUER}\nsigningKey: secret:env/RSTACK_TEST_SECRET\n",
    )
    .unwrap();
    let run = workspace.generate_with("named", Some(&stub), &issuer);
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    assert_eq!(
        fs::read_to_string(workspace.path("bregctl.env")).unwrap(),
        "https://id.example\n"
    );
    // A runtime config that does not name it does not get it.
    fs::write(
        workspace.path("breg-runtime.yaml"),
        "issuer: https://id.example\n",
    )
    .unwrap();
    let run = workspace.generate_with("unnamed", Some(&stub), &issuer);
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    assert_eq!(
        fs::read_to_string(workspace.path("bregctl.env")).unwrap(),
        "unset\n"
    );
}

#[test]
fn the_runtime_configs_values_decide_which_variables_are_forwarded() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let issuer = [("RSTACK_TEST_ISSUER", "https://id.example")];
    let forwarded = |name: &str, config: &str| {
        fs::write(workspace.path("breg-runtime.yaml"), config).unwrap();
        let run = workspace.generate_with(name, Some(&stub), &issuer);
        assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
        fs::read_to_string(workspace.path("bregctl.env")).unwrap()
    };
    // A name in a comment is not substituted by the loader.
    assert_eq!(
        forwarded(
            "comment",
            "# issuer: ${RSTACK_TEST_ISSUER}\nissuer: x # ${RSTACK_TEST_ISSUER}\n"
        ),
        "unset\n"
    );
    // A YAML-escaped spelling is the same value to the loader.
    assert_eq!(
        forwarded("escaped", "issuer: \"\\u0024{RSTACK_TEST_ISSUER}\"\n"),
        "https://id.example\n"
    );
    // A member the loader refuses to substitute does not forward its name.
    assert_eq!(
        forwarded("reference", "signingKeyRef: ${RSTACK_TEST_ISSUER}\n"),
        "unset\n"
    );
}

#[test]
fn a_runtime_config_that_is_not_a_regular_file_is_not_opened() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::{Duration, Instant};
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let fifo = workspace.path("breg-runtime.yaml");
    let made = Command::new("mkfifo").arg(&fifo).status().unwrap();
    assert!(made.success());
    // Opening a FIFO for reading waits for a writer. A writer that does not
    // wait gets in only while something reads, and it then ends that wait.
    let done = AtomicBool::new(false);
    let (run, opened) = std::thread::scope(|scope| {
        let writer = scope.spawn(|| {
            // The bound only ends the thread when starting rstack panics.
            let limit = Instant::now() + Duration::from_secs(60);
            while !done.load(Ordering::Acquire) && Instant::now() < limit {
                let writer = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
                    .open(&fifo);
                if writer.is_ok() {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            false
        });
        let run = workspace.generate("fifo", Some(&stub));
        done.store(true, Ordering::Release);
        (run, writer.join().unwrap())
    });
    assert!(!opened, "rstack opened the FIFO");
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
}

#[test]
fn a_symlinked_runtime_config_is_not_read_for_variables() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let issuer = [("RSTACK_TEST_ISSUER", "https://id.example")];
    // The loader refuses a symlinked runtime config, so rstack does not follow
    // it to find names to forward.
    fs::write(
        workspace.path("real-runtime.yaml"),
        "issuer: ${RSTACK_TEST_ISSUER}\n",
    )
    .unwrap();
    std::os::unix::fs::symlink(
        workspace.path("real-runtime.yaml"),
        workspace.path("breg-runtime.yaml"),
    )
    .unwrap();
    let run = workspace.generate_with("linked", Some(&stub), &issuer);
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    assert_eq!(
        fs::read_to_string(workspace.path("bregctl.env")).unwrap(),
        "unset\n"
    );
}

#[test]
fn stdout_carries_paths_and_counts_only() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let run = workspace.generate("out", Some(&stub));
    let stdout = text(&run.stdout);
    assert!(
        stdout.contains(workspace.path("out").to_str().unwrap()),
        "{stdout}"
    );
    assert!(stdout.contains("deployment.yaml"), "{stdout}");
    // Environment variable names are listed in the receipt, not on stdout.
    for name in ["STAFF_PORTAL_CLIENT_SECRET", "OFFICER_ONE_PASSWORD"] {
        assert!(!stdout.contains(name), "{stdout}");
    }
    assert!(stdout.contains("identity-receipt.json"), "{stdout}");
    assert!(stdout.contains("front-gateway/envoy.yaml"), "{stdout}");
}

#[test]
fn json_report_names_files_and_counts() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack(
        &[
            "--format",
            "json",
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--breg-project",
            "project-dir",
            "--breg-runtime-config",
            "runtime.yaml",
        ],
        Some(&stub),
    );
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(report["ok"], true);
    assert_eq!(report["command"], "identity generate thunderid");
    assert_eq!(report["status"], "complete");
    assert!(report["files"].as_array().unwrap().len() >= 3);
    assert!(report["machineClients"].is_number());
    assert!(report["requiredEnvironmentCount"].as_u64().unwrap() >= 2);
}

#[test]
fn two_runs_produce_a_byte_identical_tree() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    assert_eq!(
        workspace.generate("first", Some(&stub)).status.code(),
        Some(0)
    );
    assert_eq!(
        workspace.generate("second", Some(&stub)).status.code(),
        Some(0)
    );
    let first = tree(&workspace.path("first"));
    assert!(!first.is_empty());
    assert_eq!(first, tree(&workspace.path("second")));
}

#[test]
fn a_driven_tool_of_another_version_is_refused() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", "0.0.1-other");
    let run = workspace.generate("out", Some(&stub));
    assert_eq!(run.status.code(), Some(1));
    let stderr = text(&run.stderr);
    assert!(stderr.contains("0.0.1-other"), "{stderr}");
    assert!(stderr.contains(VERSION), "{stderr}");
    assert!(workspace.log("bregctl").is_none(), "facts were requested");
    assert!(!workspace.path("out").exists());
    assert!(empty(&workspace.tmp()), "scratch left behind");
}

#[test]
fn an_existing_output_directory_is_refused_before_any_tool_runs() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    fs::create_dir(workspace.path("out")).unwrap();
    fs::write(workspace.path("out/keep.txt"), "mine").unwrap();
    let run = workspace.generate("out", Some(&stub));
    assert_eq!(run.status.code(), Some(1));
    assert!(
        text(&run.stderr).contains("already exists"),
        "{}",
        text(&run.stderr)
    );
    assert!(workspace.log("bregctl").is_none());
    assert_eq!(
        fs::read_to_string(workspace.path("out/keep.txt")).unwrap(),
        "mine"
    );
}

#[test]
fn a_refused_input_leaves_no_output_and_no_scratch() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    fs::remove_file(workspace.path("deployment/keys/case-portal.jwks.json")).unwrap();
    let run = workspace.generate("out", Some(&stub));
    assert_eq!(run.status.code(), Some(1), "{}", text(&run.stderr));
    assert!(text(&run.stderr).contains("missing-key-file"));
    assert!(!workspace.path("out").exists());
    assert!(empty(&workspace.tmp()), "scratch left behind");
}

#[test]
fn a_successful_run_leaves_no_scratch() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    assert_eq!(
        workspace.generate("out", Some(&stub)).status.code(),
        Some(0)
    );
    assert!(empty(&workspace.tmp()), "scratch left behind");
}

#[test]
fn a_driven_tool_that_fails_is_reported_with_its_status() {
    let workspace = Workspace::new();
    let stub = workspace.path("bregctl");
    write_executable(
        &stub,
        format!(
            "#!/usr/bin/env bash\nif [[ \"${{1:-}}\" == --version ]]; then echo 'bregctl {VERSION}'; exit 0; fi\necho 'runtime refused' >&2\nexit 1\n"
        ),
        0o755,
    );
    let run = workspace.generate("out", Some(&stub));
    assert_eq!(run.status.code(), Some(1));
    let stderr = text(&run.stderr);
    assert!(
        stderr.contains("bregctl") && stderr.contains("runtime refused"),
        "{stderr}"
    );
    assert!(!workspace.path("out").exists());
    assert!(empty(&workspace.tmp()));
}

#[test]
fn a_missing_component_is_refused_with_the_install_command() {
    let workspace = Workspace::new();
    let run = workspace.generate("out", None);
    assert_eq!(run.status.code(), Some(1));
    assert!(
        text(&run.stderr).contains("rstack install breg"),
        "{}",
        text(&run.stderr)
    );
}

#[test]
fn at_least_one_product_input_is_required() {
    let workspace = Workspace::new();
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(run.status.code(), Some(2));
    assert!(
        text(&run.stderr).trim_end()
            == "rstack: select at least one product with its project and configuration flags, for example --breg-project and --breg-runtime-config, or pass a product's identity facts with --facts"
    );
}

#[test]
fn a_product_runtime_config_needs_its_project() {
    let workspace = Workspace::new();
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--casework-runtime-config",
            "runtime.yaml",
        ],
        None,
    );
    assert_eq!(run.status.code(), Some(2));
}

#[test]
fn check_help_explains_how_to_repeat_facts_per_product_instance() {
    let run = Workspace::new().rstack(&["identity", "check", "--help"], None);
    assert!(run.status.success());
    let help = text(&run.stdout);
    assert!(help.contains("--facts <FILE>"));
    assert!(help.contains("per product instance"));
}

#[test]
fn check_accepts_the_committed_examples() {
    let workspace = Workspace::new();
    for name in ["identity-facts.yaml", "identity-deployment.yaml"] {
        let file = examples().join(name);
        let run = workspace.rstack(&["identity", "check", file.to_str().unwrap()], None);
        assert_eq!(run.status.code(), Some(0), "{name}: {}", text(&run.stdout));
    }
}

#[test]
fn check_refuses_a_bad_file_with_positioned_diagnostics() {
    let workspace = Workspace::new();
    let text_in = fs::read_to_string(examples().join("identity-facts.yaml")).unwrap();
    let file = workspace.path("facts.yaml");
    fs::write(
        &file,
        text_in.replace("issuer: https://id.registry.example", "issuer: nope"),
    )
    .unwrap();
    let run = workspace.rstack(&["identity", "check", file.to_str().unwrap()], None);
    assert_eq!(run.status.code(), Some(1));
    let out = text(&run.stdout);
    assert!(out.contains("error[identity.facts."), "{out}");
    assert!(out.contains("facts.yaml:"), "{out}");
}

#[test]
fn check_reports_json_with_the_shared_envelope() {
    let workspace = Workspace::new();
    let file = workspace.path("facts.yaml");
    fs::write(
        &file,
        "apiVersion: id.registrystack.org/formats/platform/identity-facts/v1\nkind: Wrong\n",
    )
    .unwrap();
    let run = workspace.rstack(
        &[
            "--format",
            "json",
            "identity",
            "check",
            file.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(run.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(report["ok"], false);
    assert_eq!(report["status"], "domain-refusal");
    assert!(!report["diagnostics"].as_array().unwrap().is_empty());
    // `serde_json::Value` sorts members, so the order is read from the text.
    let raw = text(&run.stdout);
    let opening =
        r#"{"ok":false,"command":"identity check","status":"domain-refusal","apiVersion":"#;
    assert!(raw.starts_with(opening), "{raw}");
    assert!(raw.contains(r#","kind":"PlatformIdentityReport""#), "{raw}");
}

#[test]
fn check_exits_three_for_an_unreadable_file() {
    let workspace = Workspace::new();
    let file = workspace.path("absent.yaml");
    let run = workspace.rstack(&["identity", "check", file.to_str().unwrap()], None);
    assert_eq!(run.status.code(), Some(3));
}

#[test]
fn check_applies_the_cross_file_rules_given_facts() {
    let workspace = Workspace::new();
    let deployment = workspace.deployment();
    let facts = examples().join("identity-facts.yaml");
    let ok = workspace.rstack(
        &[
            "identity",
            "check",
            deployment.to_str().unwrap(),
            "--facts",
            facts.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(ok.status.code(), Some(0), "{}", text(&ok.stdout));
    let edited = fs::read_to_string(&deployment)
        .unwrap()
        .replace("id: case-portal", "id: other-portal");
    fs::write(&deployment, edited).unwrap();
    let refused = workspace.rstack(
        &[
            "identity",
            "check",
            deployment.to_str().unwrap(),
            "--facts",
            facts.to_str().unwrap(),
        ],
        None,
    );
    assert_eq!(refused.status.code(), Some(1));
}

fn two_registers() -> Workspace {
    let workspace = Workspace::new();
    let fixture = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../registry-thunderid-tooling/fixtures/identity");
    fs::copy(fixture.join("deployment.yaml"), workspace.deployment()).unwrap();
    for file in [
        "service.yaml",
        "keys/case-portal.jwks.json",
        "keys/field-agent.jwks.json",
        "keys/task-agent.jwks.json",
    ] {
        fs::copy(fixture.join(file), workspace.path("deployment").join(file)).unwrap();
    }
    for file in ["facts-breg.yaml", "facts-evidence.yaml"] {
        fs::copy(fixture.join(file), workspace.path(file)).unwrap();
    }
    let facts = fs::read_to_string(workspace.path("facts-breg.yaml")).unwrap();
    fs::write(
        workspace.path("facts-land.yaml"),
        facts.replace("urn:breg:example", "urn:breg:land"),
    )
    .unwrap();
    workspace
}

fn named_registers() -> Workspace {
    let workspace = two_registers();
    let deployment = workspace.deployment();
    let mut contents = fs::read_to_string(&deployment)
        .unwrap()
        .replace("product: breg", "product: farmers");
    contents.push_str("\naudiences:\n  farmers: urn:breg:example\n  land: urn:breg:land\n");
    fs::write(deployment, contents).unwrap();

    // The service role reads land. The human roles use the browser app's register.
    let service = workspace.path("deployment/service.yaml");
    let roles = fs::read_to_string(&service)
        .unwrap()
        .replacen("breg:", "land:", 1)
        .replace("breg:", "farmers:");
    fs::write(service, roles).unwrap();
    workspace
}

fn generate_registers(workspace: &Workspace, bregctl: Option<&Path>) {
    // A local sign-in needs no exchange key host.
    fs::write(
        workspace.path("session.yaml"),
        "\
apiVersion: id.registrystack.org/formats/platform/session-runtime/v1alpha1
kind: PlatformSessionRuntimeConfig
issuer: {id: https://id.registry.example}
signIns:
  staff: {clientId: staff-portal}
modules:
  - audience: urn:breg:example
  - audience: urn:breg:land
  - audience: urn:evidence:example
",
    )
    .unwrap();
    let deployment = workspace.deployment();
    let mut args = vec![
        "identity",
        "generate",
        "thunderid",
        "--deployment",
        deployment.to_str().unwrap(),
        "--output",
        "out",
        "--session-runtime-config",
        "session.yaml",
        "--facts",
        "facts-land.yaml",
        "--facts",
        "facts-evidence.yaml",
    ];
    if bregctl.is_some() {
        args.extend([
            "--breg-project",
            "project-dir",
            "--breg-runtime-config",
            "runtime.yaml",
        ]);
    } else {
        args.extend(["--facts", "facts-breg.yaml"]);
    }
    let run = workspace.rstack(&args, bregctl);
    assert_eq!(run.status.code(), Some(0));
    let files = tree(&workspace.path("out"));
    assert!(files.contains_key("deployment.yaml"));
    assert!(files.contains_key("resources/resources.yaml"));
    let receipt: serde_json::Value =
        serde_json::from_slice(&files["identity-receipt.json"]).unwrap();
    assert!(receipt["inputs"]["sessionRuntime"]["digest"].is_string());
    let facts = &receipt["inputs"]["facts"];
    assert_eq!(facts.as_object().unwrap().len(), 3);
    for name in ["farmers", "land", "evidence"] {
        assert!(
            facts[name]["digest"].is_string(),
            "missing facts for {name}"
        );
    }
}

#[test]
fn generate_accepts_product_facts_files() {
    let workspace = named_registers();
    generate_registers(&workspace, None);
}

#[test]
fn generate_accepts_product_facts_files_with_a_driven_register() {
    let workspace = named_registers();
    let stub = workspace.stub_writing("bregctl", VERSION, &workspace.path("facts-breg.yaml"));
    generate_registers(&workspace, Some(&stub));
    let log = workspace.log("bregctl").unwrap();
    assert_eq!(log.lines().count(), 1);
    assert!(log.starts_with("generate identity-facts "));
}

fn check_registers(workspace: &Workspace, second: &str) -> Output {
    workspace.rstack(
        &[
            "--format",
            "json",
            "identity",
            "check",
            workspace.deployment().to_str().unwrap(),
            "--facts",
            "facts-breg.yaml",
            "--facts",
            second,
            "--facts",
            "facts-evidence.yaml",
        ],
        None,
    )
}

#[test]
fn check_accepts_two_registers_named_in_the_deployment() {
    let workspace = named_registers();
    let run = check_registers(&workspace, "facts-land.yaml");
    assert_eq!(run.status.code(), Some(0));
}

#[test]
fn check_refuses_two_unnamed_registers_and_a_repeated_file() {
    let workspace = two_registers();
    for (second, code, path) in [
        (
            "facts-breg.yaml",
            "identity.facts.duplicate-product",
            "facts[1]/product",
        ),
        (
            "facts-land.yaml",
            "identity.facts.instance-unnamed",
            "facts[0]/audience",
        ),
    ] {
        let run = check_registers(&workspace, second);
        assert_eq!(run.status.code(), Some(1), "{second}");
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        let diagnostic = &report["diagnostics"][0];
        assert!(diagnostic["code"] == code, "expected {code}");
        assert!(diagnostic["path"] == path, "expected {path}");
    }
}

#[test]
fn check_without_facts_accepts_roles_that_use_audience_names() {
    let workspace = named_registers();
    let deployment = workspace.deployment();
    let run = workspace.rstack(&["identity", "check", deployment.to_str().unwrap()], None);
    assert_eq!(run.status.code(), Some(0));
}

fn exchange_workspace(extra_client: &str) -> Workspace {
    let workspace = Workspace::new();
    let deployment = workspace.deployment();
    let mut contents = fs::read_to_string(&deployment).unwrap();
    contents.push_str(
        "
sessionExchangeClients:
  - id: portal-exchange
    identityProvider: https://upstream.example/issuer
    products: [breg]
    roles: []
",
    );
    contents.push_str(extra_client);
    fs::write(&deployment, contents).unwrap();
    let facts = workspace.path("facts.yaml");
    let admitted = fs::read_to_string(examples().join("identity-facts.yaml"))
        .unwrap()
        .replace(
            "allowedClients:\n",
            "allowedClients:\n  - portal-exchange\n",
        );
    fs::write(&facts, admitted).unwrap();
    workspace
}

fn check_exchange(workspace: &Workspace, options: &[&str]) -> Output {
    let deployment = workspace.deployment();
    let mut args = vec![
        "--format",
        "json",
        "identity",
        "check",
        deployment.to_str().unwrap(),
    ];
    args.extend_from_slice(options);
    workspace.rstack(&args, None)
}

fn assert_runtime_warning(run: &Output, exit: i32) {
    assert_eq!(run.status.code(), Some(exit));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(report["errors"], 0);
    assert_eq!(report["warnings"], 1);
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    let warning = &diagnostics[0];
    assert_eq!(warning["code"], "identity.session.runtime-not-checked");
    assert_eq!(warning["severity"], "warning");
    assert_eq!(warning["path"], "/sessionExchangeClients");
    assert!(
        warning["message"]
            == "the Session exchange clients were not checked against a Session runtime file"
    );
    assert!(warning["suggestedAction"] == "Pass --session-runtime-config FILE to check them.");
}

#[test]
fn check_of_a_deployment_with_an_exchange_client_needs_the_session_runtime_file() {
    let workspace = exchange_workspace("");
    let run = check_exchange(&workspace, &["--facts", "facts.yaml"]);
    assert_runtime_warning(&run, 0);
    let denied = check_exchange(&workspace, &["--facts", "facts.yaml", "--deny-warnings"]);
    assert_runtime_warning(&denied, 1);
}

#[test]
fn check_without_facts_or_a_runtime_does_not_warn_about_exchange_clients() {
    let workspace = exchange_workspace(
        "
  - id: second-exchange
    identityProvider: https://other.example/issuer
    products: [breg]
    roles: []
",
    );
    for options in [&[][..], &["--deny-warnings"]] {
        let run = check_exchange(&workspace, options);
        assert_eq!(run.status.code(), Some(0), "{options:?}");
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        assert_eq!(report["warnings"], 0);
        assert!(report["diagnostics"].as_array().unwrap().is_empty());
    }
}

#[test]
fn check_without_a_session_runtime_still_refuses_an_invalid_client_role() {
    let workspace = exchange_workspace("");
    let deployment = workspace.deployment();
    let contents = fs::read_to_string(&deployment)
        .unwrap()
        .replace("case-reader-service", "missing-role");
    fs::write(deployment, contents).unwrap();

    for options in [&[][..], &["--facts", "facts.yaml"]] {
        let run = check_exchange(&workspace, options);
        assert_eq!(run.status.code(), Some(1), "{options:?}");
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert!(diagnostics.iter().any(|d| {
            d["severity"] == "error"
                && d["code"] == "identity.deployment.invalid-role-assignment"
                && d["path"] == "/clients/0/roles"
        }));
        assert!(!diagnostics
            .iter()
            .any(|d| d["code"] == "identity.session.exchange-grant-unused"));
    }
}

#[test]
fn check_with_a_session_runtime_requires_a_deployment_before_reading_the_runtime() {
    let workspace = Workspace::new();
    let facts = examples().join("identity-facts.yaml");
    let facts = facts.to_str().unwrap();
    let run = workspace.rstack(
        &[
            "--format",
            "json",
            "identity",
            "check",
            facts,
            "--facts",
            facts,
            "--session-runtime-config",
            "absent.yaml",
        ],
        None,
    );
    assert_eq!(run.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["severity"], "error");
    assert_eq!(diagnostics[0]["code"], "config.wrong-kind");
    assert_eq!(diagnostics[0]["path"], "/kind");
    assert_eq!(diagnostics[0]["source"]["file"], facts);
}

#[test]
fn check_refuses_an_explicit_unreadable_session_runtime_with_facts() {
    let workspace = exchange_workspace("");
    let run = check_exchange(
        &workspace,
        &[
            "--session-runtime-config",
            "absent.yaml",
            "--facts",
            "facts.yaml",
        ],
    );
    assert_eq!(run.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    assert_eq!(diagnostics[0]["severity"], "error");
    assert_eq!(diagnostics[0]["code"], "platform.check.unreadable");
    assert_eq!(diagnostics[0]["source"]["file"], "absent.yaml");
}

fn registers_fixture() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../registry-thunderid-tooling/fixtures/identity/registers")
}

#[test]
fn check_with_a_session_runtime_and_no_facts_is_refused() {
    let workspace = exchange_workspace("");
    let runtime = "session-runtime.yaml";
    fs::copy(registers_fixture().join(runtime), workspace.path(runtime)).unwrap();
    for file in ["absent.yaml", runtime] {
        let run = check_exchange(&workspace, &["--session-runtime-config", file]);
        assert_eq!(run.status.code(), Some(1), "{file}");
        let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
        let diagnostics = report["diagnostics"].as_array().unwrap();
        assert_eq!(diagnostics.len(), 1);
        let error = &diagnostics[0];
        assert_eq!(error["severity"], "error");
        assert_eq!(error["code"], "identity.facts.none");
        assert_eq!(error["path"], "facts");
        assert!(
            error["message"]
                == "the Session runtime checks need the identity facts. Add --facts FILE for each product."
        );
    }
}

fn check_with_session_runtime(extra_client: &str) -> Output {
    check_with_session_runtime_text(extra_client, "")
}

/// The check with the registers' runtime, `extra_runtime` appended to it.
fn check_with_session_runtime_text(extra_client: &str, extra_runtime: &str) -> Output {
    let workspace = Workspace::new();
    let fixture = registers_fixture();
    let deployment = fs::read_to_string(fixture.join("deployment.yaml")).unwrap();
    fs::write(workspace.deployment(), deployment + extra_client).unwrap();
    for file in ["service.yaml", "keys/farm-office.jwks.json"] {
        fs::copy(fixture.join(file), workspace.path("deployment").join(file)).unwrap();
    }
    let runtime = workspace.path("session-runtime.yaml");
    let text = fs::read_to_string(fixture.join("session-runtime.yaml")).unwrap();
    fs::write(&runtime, text + extra_runtime).unwrap();
    workspace.rstack(
        &[
            "--format",
            "json",
            "identity",
            "check",
            workspace.deployment().to_str().unwrap(),
            "--facts",
            fixture.join("facts-farmers.yaml").to_str().unwrap(),
            "--facts",
            fixture.join("facts-land.yaml").to_str().unwrap(),
            "--facts",
            fixture.join("facts-vehicles.yaml").to_str().unwrap(),
            "--session-runtime-config",
            runtime.to_str().unwrap(),
        ],
        None,
    )
}

#[test]
fn check_with_the_session_runtime_file_accepts_three_registers_and_one_exchange_client() {
    let run = check_with_session_runtime("");
    assert_eq!(run.status.code(), Some(0));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert!(report["diagnostics"].as_array().unwrap().is_empty());
}

#[test]
fn check_with_the_session_runtime_file_still_refuses_an_unused_exchange_client() {
    let run = check_with_session_runtime(
        "
  - id: orphan-exchange
    identityProvider: https://other.example/issuer
    products: [farmers]
    roles: []
",
    );
    assert_eq!(run.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1);
    let error = &diagnostics[0];
    assert_eq!(error["code"], "identity.session.exchange-grant-unused");
    assert_eq!(error["path"], "/sessionExchangeClients/1/id");
}

#[test]
fn check_with_the_session_runtime_file_judges_its_functions_by_id() {
    // Session's own shape: functions keyed by id. The public function is
    // exempt, the signed one reaches farmers, whose facts state no verifier.
    let functions = "
functions:
  declarationDigest: sha256:dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd
  entries:
    apply:
      prefix: /api/functions/apply
      asCaller:
        - {product: farmers, module: farmers}
      callers:
        page:
          signIns: [citizen]
    lookup:
      prefix: /api/functions/lookup
      asService:
        role: lookup
        products:
          - {product: vehicles, module: vehicles}
      callers:
        public: {}
";
    let run = check_with_session_runtime_text("", functions);
    assert_eq!(run.status.code(), Some(1));
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    let diagnostics = report["diagnostics"].as_array().unwrap();
    assert_eq!(diagnostics.len(), 1, "{report}");
    let error = &diagnostics[0];
    assert_eq!(
        error["code"],
        "identity.session.call-context-verifier-missing"
    );
    assert_eq!(error["path"], "/functions/entries/apply/asCaller/0");
    let runtime = fs::read_to_string(registers_fixture().join("session-runtime.yaml")).unwrap();
    // The appended text starts on the line after the runtime's last.
    let line = runtime.lines().count()
        + 1
        + functions
            .lines()
            .position(|line| line.contains("module: farmers}"))
            .unwrap();
    assert_eq!(error["source"]["line"], line);
}

#[test]
fn check_reads_no_secret() {
    let workspace = Workspace::new();
    let deployment = workspace.deployment();
    let run = workspace.rstack(&["identity", "check", deployment.to_str().unwrap()], None);
    assert!(!text(&run.stdout).contains(SECRET));
    assert!(!text(&run.stderr).contains(SECRET));
}

const PERSON_AUDIENCE: &str = "urn:registry:person";

const PERSON_DEPLOYMENT: &str = "\
apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1
kind: PlatformIdentityDeployment
personAudience: urn:registry:person
organizationUnit:
  handle: registry
  name: Registry
browserApps:
- id: staff-portal
  clientSecretRef: secret:env/STAFF_PORTAL_CLIENT_SECRET
  origin: https://staff.registry.example
  redirectUris: [https://staff.registry.example/auth/callback]
  product: breg
  tokenAttributes: [registry_actor_kind]
  roles: [staff]
";

const PERSON_BREG_FACTS: &str = "\
apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: breg
issuer: https://id.registry.example
audience: urn:registry:person
allowedClients:
- staff-portal
claims:
  registry_actor_kind: string
accessProfiles:
- id: case-read
  scopes:
  - records:get
  requesterClients:
  - staff-portal
  actorKind: human
";

const PERSON_DOCUMENTS_FACTS: &str = "\
apiVersion: id.registrystack.org/formats/platform/identity-facts/v1
kind: PlatformIdentityFacts
product: documents
issuer: https://id.registry.example
audience: urn:registry:person
allowedClients:
- staff-portal
claims:
  registry_actor_kind: string
accessProfiles:
- id: staff
  scopes:
  - documents:staff
  requesterClients:
  - staff-portal
  actorKind: human
";

#[test]
fn a_person_audience_deployment_generates_through_the_documents_tool() {
    let workspace = Workspace::new();
    let breg_facts = workspace.path("breg-facts.yaml");
    let documents_facts = workspace.path("documents-facts.yaml");
    fs::write(&breg_facts, PERSON_BREG_FACTS).unwrap();
    fs::write(&documents_facts, PERSON_DOCUMENTS_FACTS).unwrap();
    let bregctl = workspace.stub_writing("bregctl", VERSION, &breg_facts);
    let documentsctl = workspace.stub_writing("documentsctl", VERSION, &documents_facts);

    let deployment = workspace.deployment();
    fs::write(&deployment, PERSON_DEPLOYMENT).unwrap();
    fs::write(
        deployment.with_file_name("service.yaml"),
        b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  staff:
    actorKind: human
    accessProfiles:
      breg: [case-read]
      documents: [staff]
",
    )
    .unwrap();

    let output = workspace.path("out");
    let runtime = workspace.path("breg-runtime.yaml");
    let documents_runtime = workspace.path("documents-runtime.yaml");
    let run = workspace.rstack_with(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--breg-project",
            "project-dir",
            "--breg-runtime-config",
            runtime.to_str().unwrap(),
            "--documents-runtime-config",
            documents_runtime.to_str().unwrap(),
        ],
        Some(&bregctl),
        &[("RSTACK_DOCUMENTSCTL_BIN", documentsctl.to_str().unwrap())],
    );
    assert_eq!(run.status.code(), Some(0), "{}", text(&run.stderr));

    // The documents tool is driven through its public command with the
    // runtime configuration and an output file, and takes no project.
    let log = workspace.log("documentsctl").unwrap();
    assert!(
        log.starts_with("generate identity-facts --runtime-config /")
            && log.contains("/documents-runtime.yaml --output /")
            && !log.contains("project")
            && !log.contains("--production"),
        "{log}"
    );
    let receipt: serde_json::Value =
        serde_json::from_slice(&fs::read(output.join("identity-receipt.json")).unwrap()).unwrap();
    assert_eq!(receipt["personAudience"]["audience"], PERSON_AUDIENCE);
    assert_eq!(
        receipt["personAudience"]["products"],
        serde_json::json!(["breg", "documents"])
    );
}

#[test]
fn a_documents_runtime_config_selects_the_documents_tool_alone() {
    let workspace = Workspace::new();
    let facts = workspace.path("documents-facts.yaml");
    fs::write(&facts, PERSON_DOCUMENTS_FACTS).unwrap();
    let documentsctl = workspace.stub_writing("documentsctl", VERSION, &facts);
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack_with(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--documents-runtime-config",
            "documents-runtime.yaml",
        ],
        None,
        &[("RSTACK_DOCUMENTSCTL_BIN", documentsctl.to_str().unwrap())],
    );
    // The documents tool ran; the example deployment grants only breg, so
    // the run is refused by the generator, not by the launcher's arguments.
    assert!(
        workspace.log("documentsctl").is_some(),
        "{}",
        text(&run.stderr)
    );
    assert_ne!(run.status.code(), Some(2), "{}", text(&run.stderr));
}

#[test]
fn an_installable_component_is_missing_with_the_install_command_unchanged() {
    let workspace = Workspace::new();
    let run = workspace.generate("out", None);
    assert_eq!(run.status.code(), Some(1));
    assert!(
        text(&run.stderr).contains("breg (bregctl) is missing. Run rstack install breg."),
        "{}",
        text(&run.stderr)
    );
}

#[test]
fn a_missing_document_store_tool_names_its_install_and_the_variable() {
    let workspace = Workspace::new();
    let deployment = workspace.deployment();
    let output = workspace.path("out");
    let run = workspace.rstack(
        &[
            "identity",
            "generate",
            "thunderid",
            "--deployment",
            deployment.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--documents-runtime-config",
            "documents-runtime.yaml",
        ],
        None,
    );
    assert_eq!(run.status.code(), Some(1));
    let stderr = text(&run.stderr);
    assert!(
        stderr.contains("Run rstack install documents.")
            && stderr.contains("RSTACK_DOCUMENTSCTL_BIN")
            && !stderr.contains("not installable through rstack yet"),
        "{stderr}"
    );
}

fn identity_arguments() -> Vec<&'static str> {
    vec![
        "identity",
        "generate",
        "thunderid",
        "--deployment",
        "deployment/identity-deployment.yaml",
        "--output",
        "out",
    ]
}

#[test]
fn every_facts_command_is_called_with_the_selected_issuer() {
    let workspace = Workspace::new();
    let entries = [
        (
            "breg",
            "bregctl",
            "RSTACK_BREGCTL_BIN",
            "--breg-runtime-config",
            Some("--breg-project"),
        ),
        (
            "casework",
            "caseworkctl",
            "RSTACK_CASEWORKCTL_BIN",
            "--casework-runtime-config",
            Some("--casework-project"),
        ),
        (
            "evidence",
            "evidencectl",
            "RSTACK_EVIDENCECTL_BIN",
            "--evidence-target",
            Some("--evidence-project"),
        ),
        (
            "notifications",
            "notificationsctl",
            "RSTACK_NOTIFICATIONSCTL_BIN",
            "--notifications-runtime-config",
            None,
        ),
        (
            "booking",
            "bookingctl",
            "RSTACK_BOOKINGCTL_BIN",
            "--booking-runtime-config",
            None,
        ),
        (
            "documents",
            "documentsctl",
            "RSTACK_DOCUMENTSCTL_BIN",
            "--documents-runtime-config",
            Some("--documents-project"),
        ),
        (
            "document-generation",
            "registry-document-generation",
            "RSTACK_DOCUMENT_GENERATION_BIN",
            "--document-generation-runtime-config",
            Some("--document-generation-package"),
        ),
        (
            "adapter",
            "adapterctl",
            "RSTACK_ADAPTERCTL_BIN",
            "--adapter-runtime-config",
            Some("--adapter-project"),
        ),
        (
            "oid4vci",
            "evidence-oid4vci",
            "RSTACK_EVIDENCE_OID4VCI_BIN",
            "--oid4vci-runtime-config",
            None,
        ),
        (
            "oid4vp-applicant",
            "evidence-oid4vp",
            "RSTACK_EVIDENCE_OID4VP_BIN",
            "--oid4vp-applicant-runtime-config",
            None,
        ),
        (
            "oid4vp-evidence",
            "evidence-oid4vp",
            "RSTACK_EVIDENCE_OID4VP_BIN",
            "--oid4vp-evidence-runtime-config",
            None,
        ),
        (
            "breg-mcp",
            "breg-mcp",
            "RSTACK_BREG_MCP_BIN",
            "--breg-mcp-runtime-config",
            None,
        ),
        (
            "mcp",
            "registry-mcp",
            "RSTACK_MCP_BIN",
            "--mcp-runtime-config",
            None,
        ),
    ];
    let stubs: Vec<_> = entries
        .iter()
        .map(|(_, binary, _, _, _)| workspace.stub(binary, VERSION))
        .collect();
    let environment: Vec<_> = entries
        .iter()
        .zip(&stubs)
        .map(|((_, _, variable, _, _), stub)| (*variable, stub.to_str().unwrap()))
        .collect();
    let override_flags: Vec<_> = entries
        .iter()
        .map(|(name, ..)| format!("--{name}-issuer"))
        .collect();
    let mut arguments = identity_arguments();
    arguments.extend([
        "--issuer",
        "global",
        "--adapter-payments-config",
        "./payments.yaml",
    ]);
    for ((name, _, _, flag, project), issuer_flag) in entries.iter().zip(&override_flags) {
        arguments.extend([*flag, "runtime.yaml"]);
        if let Some(project) = project {
            arguments.extend([*project, "project"]);
        }
        if *name != "breg" {
            arguments.extend([issuer_flag.as_str(), *name]);
        }
    }
    let run = workspace.rstack_with(&arguments, None, &environment);
    // The stubs intentionally all write the same facts, so composition refuses.
    assert_eq!(run.status.code(), Some(1), "{}", text(&run.stderr));
    let adapter_log = workspace.log("adapterctl").unwrap();
    let payment_path = adapter_log
        .split_whitespace()
        .skip_while(|word| *word != "--payments-config")
        .nth(1)
        .unwrap();
    assert!(
        Path::new(payment_path).is_absolute() && payment_path.ends_with("/payments.yaml"),
        "{adapter_log}"
    );
    let document_generation_log = workspace.log("registry-document-generation").unwrap();
    assert!(
        document_generation_log
            .split_whitespace()
            .nth(2)
            .unwrap()
            .ends_with("/project"),
        "{document_generation_log}"
    );
    let verifier_log = workspace.log("evidence-oid4vp").unwrap();
    for role in ["applicant", "evidence"] {
        assert!(
            verifier_log
                .lines()
                .any(|line| line.contains(&format!("--role {role} --issuer oid4vp-{role}"))),
            "{verifier_log}"
        );
    }
    for (name, binary, ..) in entries {
        let log = workspace
            .log(binary)
            .unwrap_or_else(|| panic!("{binary} did not run"));
        let expected = if name == "breg" { "global" } else { name };
        assert!(
            log.lines().any(|line| line
                .split_whitespace()
                .collect::<Vec<_>>()
                .windows(2)
                .any(|args| args == ["--issuer", expected])),
            "{log}"
        );
    }
}

#[test]
fn a_runtime_file_without_the_selected_issuer_is_refused_with_its_product_named() {
    let workspace = Workspace::new();
    let stub = workspace.path("notificationsctl");
    write_executable(
        &stub,
        format!(
            "#!/usr/bin/env bash\nset -euo pipefail\nif [[ \"$1\" == --version ]]; then printf 'notificationsctl {VERSION}\\n'; exit 0; fi\nprintf 'identity.facts.unknown-issuer\\n' >&2\nexit 1\n"
        ),
        0o755,
    );
    let mut arguments = identity_arguments();
    arguments.extend([
        "--notifications-runtime-config",
        "runtime.yaml",
        "--issuer",
        "absent",
    ]);
    let run = workspace.rstack_with(
        &arguments,
        None,
        &[("RSTACK_NOTIFICATIONSCTL_BIN", stub.to_str().unwrap())],
    );
    let stderr = text(&run.stderr);
    assert_eq!(run.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("notifications (notificationsctl)")
            && stderr.contains("identity.facts.unknown-issuer"),
        "{stderr}"
    );
    assert!(!workspace.path("out").exists());
}

#[test]
fn a_missing_product_binary_is_reported() {
    let workspace = Workspace::new();
    let mut arguments = identity_arguments();
    arguments.extend([
        "--documents-runtime-config",
        "docs.yaml",
        "--documents-project",
        "project",
        "--mcp-runtime-config",
        "mcp.yaml",
    ]);
    let absent = workspace.path("no-registry-mcp");
    let run = workspace.rstack_with(
        &arguments,
        None,
        &[("RSTACK_MCP_BIN", absent.to_str().unwrap())],
    );
    let stderr = text(&run.stderr);
    assert_eq!(run.status.code(), Some(1), "{stderr}");
    assert!(
        stderr.contains("documentsctl") && stderr.contains("RSTACK_DOCUMENTSCTL_BIN"),
        "{stderr}"
    );
    assert!(
        stderr.contains("registry-mcp") && stderr.contains("RSTACK_MCP_BIN"),
        "{stderr}"
    );
    // The Document Store tool installs through rstack; registry-mcp does not.
    assert!(stderr.contains("Run rstack install documents."), "{stderr}");
    assert!(!stderr.contains("rstack install mcp"), "{stderr}");
    assert!(
        stderr.contains(
            "mcp (registry-mcp) is missing. The tool is not installable through rstack yet."
        ),
        "{stderr}"
    );
}

#[test]
fn unexpected_issuer_is_refused_before_output_is_published() {
    let workspace = Workspace::new();
    let stub = workspace.stub("bregctl", VERSION);
    let mut arguments = identity_arguments();
    arguments.extend([
        "--breg-runtime-config",
        "runtime.yaml",
        "--breg-project",
        "project",
        "--expected-issuer",
        "https://partner.example",
    ]);
    let run = workspace.rstack(&arguments, Some(&stub));
    let stderr = text(&run.stderr);
    assert_eq!(run.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("--expected-issuer"), "{stderr}");
    assert!(!stderr.contains("https://id.registry.example"), "{stderr}");
    assert!(!workspace.path("out").exists());
}

#[test]
#[ignore = "requires explicit paths to the matching OID4VCI, OID4VP and MCP binaries"]
fn real_writers_generate_one_setup_from_distinct_issuer_entry_ids() {
    let workspace = Workspace::new();
    let environment: Vec<_> = [
        "RSTACK_EVIDENCE_OID4VCI_BIN",
        "RSTACK_EVIDENCE_OID4VP_BIN",
        "RSTACK_MCP_BIN",
    ]
    .into_iter()
    .map(|name| {
        (
            name,
            std::env::var(name).unwrap_or_else(|_| panic!("set {name}")),
        )
    })
    .collect();
    let environment: Vec<_> = environment
        .iter()
        .map(|(name, value)| (*name, value.as_str()))
        .collect();

    let delivery = include_str!("../../../products/evidence/examples/oid4vci-runtime/runtime.yaml");
    fs::write(workspace.path("delivery.yaml"), delivery.replace(
        "    primary:\n",
        "    partner:\n      issuer: https://partner.example\n      jwksSource: {type: uri, uri: https://partner.example/jwks}\n      audience: https://wallet.example.org\n      allowedClients: [partner-client]\n    delivery:\n",
    ))
    .unwrap();
    let verifier = include_str!("../../../products/evidence/examples/oid4vp-runtime/runtime.yaml");
    let (applicant, evidence) = verifier.split_once("evidenceCredentials:").unwrap();
    let evidence = evidence.replace("    primary:", "    result-reader:");
    let shared_audience = format!("{applicant}evidenceCredentials:{evidence}");
    let applicant = applicant.replace("    primary:", "    portal:");
    let evidence = evidence.replace(
        "audience: https://verifier.example.org",
        "audience: urn:example:read-result",
    );
    fs::write(
        workspace.path("verifier.yaml"),
        format!("{applicant}evidenceCredentials:{evidence}"),
    )
    .unwrap();

    let mcp = include_str!("../../../products/platform/examples/mcp-runtime/runtime.example.yaml");
    fs::write(
        workspace.path("mcp.yaml"),
        mcp.replacen(
            "https://login.example.invalid",
            "https://mint.example.org",
            1,
        ),
    )
    .unwrap();
    fs::write(
        workspace.deployment(),
        concat!(
            "apiVersion: id.registrystack.org/formats/platform/identity-deployment/v1\n",
            "kind: PlatformIdentityDeployment\n",
            "organizationUnit: {handle: registry, name: Registry}\n",
            "clients:\n",
            "  - id: evidence\n",
            "    publicJwksFile: keys/case-portal.jwks.json\n",
            "    roles: [evidence-reader]\n",
        ),
    )
    .unwrap();

    fs::write(
        workspace.deployment().with_file_name("service.yaml"),
        b"\
apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
roles:
  evidence-reader:
    actorKind: service
    accessProfiles:
      oid4vp-evidence: [evidence]
",
    )
    .unwrap();

    let mut args = identity_arguments();
    args.extend([
        "--oid4vci-runtime-config",
        "delivery.yaml",
        "--oid4vci-issuer",
        "delivery",
        "--oid4vp-applicant-runtime-config",
        "verifier.yaml",
        "--oid4vp-applicant-issuer",
        "portal",
        "--oid4vp-evidence-runtime-config",
        "verifier.yaml",
        "--oid4vp-evidence-issuer",
        "result-reader",
        "--mcp-runtime-config",
        "mcp.yaml",
        "--expected-issuer",
        "https://mint.example.org",
        "--format",
        "json",
    ]);
    let run = workspace.rstack_with(&args, None, &environment);
    assert_eq!(
        run.status.code(),
        Some(0),
        "{}{}",
        text(&run.stdout),
        text(&run.stderr)
    );
    let report: serde_json::Value = serde_json::from_slice(&run.stdout).unwrap();
    assert_eq!(report["resourceServers"], 4);
    assert_eq!(report["machineClients"], 1);
    assert_eq!(
        report["issuerEntries"],
        serde_json::json!({
            "oid4vci": "delivery",
            "oid4vp-applicant": "portal",
            "oid4vp-evidence": "result-reader"
        })
    );
    let generated = tree(&workspace.path("out"));
    assert!(generated.contains_key("identity-receipt.json"));
    let deployment = text(&generated["deployment.yaml"]);
    assert!(
        deployment.contains("https://mint.example.org"),
        "{deployment}"
    );
    assert!(!deployment.contains("partner.example"), "{deployment}");

    let output = args.iter().position(|arg| *arg == "--output").unwrap() + 1;
    args[output] = "mismatched";
    let expected = args
        .iter()
        .position(|arg| *arg == "--expected-issuer")
        .unwrap()
        + 1;
    args[expected] = "https://partner.example";
    let run = workspace.rstack_with(&args, None, &environment);
    assert_eq!(
        run.status.code(),
        Some(1),
        "{}{}",
        text(&run.stdout),
        text(&run.stderr)
    );
    let refused = text(&run.stdout);
    assert!(refused.contains("--expected-issuer"), "{refused}");
    assert!(!workspace.path("mismatched").exists());

    args[output] = "duplicate-audience";
    args[expected] = "https://mint.example.org";
    fs::write(
        workspace.path("verifier.yaml"),
        shared_audience.replace("    primary:", "    portal:"),
    )
    .unwrap();
    let run = workspace.rstack_with(&args, None, &environment);
    assert_eq!(
        run.status.code(),
        Some(1),
        "{}{}",
        text(&run.stdout),
        text(&run.stderr)
    );
    assert!(
        text(&run.stdout).contains("identity.facts.duplicate-audience"),
        "{}",
        text(&run.stdout)
    );
    assert!(!workspace.path("duplicate-audience").exists());
}
