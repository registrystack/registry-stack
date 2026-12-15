// SPDX-License-Identifier: Apache-2.0

use serde_json::{json, Value};
use std::{fs, path::Path, process::Command};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_registry-manifest"))
}

#[test]
fn independent_catalogs_select_only_named_literal_rest_operations() {
    let dir = tempfile::tempdir().unwrap();
    let mut service = json!({
        "@id":"urn:example:status","@type":"dcat:DataService","dct:title":"Status",
        "dcat:endpointURL":{"@id":"https://example.org/api"},
        "dcat:endpointDescription":{"@id":"https://example.org/openapi.json"}
    });
    let mut api = json!({
        "openapi":"3.1.0","info":{"title":"Example","version":"1"},
        "servers":[{"url":"/api"}],
        "paths":{
            "/status":{"get":{"operationId":"lookup","responses":{"200":{"description":"OK"}}}},
            "/private/{id}":{"post":{"operationId":"other","responses":{"200":{"description":"OK"}}}}
        }
    });
    let plan = |service: &Value, api: &Value, op: &str| {
        let dcat = json!({
            "@context":{"dcat":"http://www.w3.org/ns/dcat#","dct":"http://purl.org/dc/terms/"},
            "@type":"dcat:Catalog","dcat:service":[service]
        });
        fs::write(dir.path().join("catalog.json"), dcat.to_string()).unwrap();
        fs::write(dir.path().join("api.json"), api.to_string()).unwrap();
        cli()
            .current_dir(dir.path())
            .args([
                "xroad",
                "plan",
                "catalog.json",
                "--document-url",
                "https://example.org/catalog.json",
                "--openapi",
                "api.json",
                "--service-id",
                "urn:example:status",
                "--subsystem",
                "DEV:GOV:123:Registry",
                "--service-code",
                "status",
                "--operation",
                op,
            ])
            .output()
            .unwrap()
    };
    let ok = plan(&service, &api, "lookup");
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert!(!String::from_utf8_lossy(&ok.stdout).contains("private"));
    assert!(!plan(&service, &api, "other").status.success());
    for url in ["https://not_valid.example.org/api", "https://[::1]/api"] {
        let mut invalid = service.clone();
        invalid["dcat:endpointURL"]["@id"] = json!(url);
        let mut matching = api.clone();
        matching["servers"][0]["url"] = json!(url);
        assert!(!plan(&invalid, &matching, "lookup").status.success());
    }
    let mut inaccessible = api.clone();
    inaccessible["paths"] = json!({"/history..current":api["paths"]["/status"]});
    assert!(!plan(&service, &inaccessible, "lookup").status.success());
    api["servers"][0]["url"] = json!("https://wrong.example.org/api");
    assert!(!plan(&service, &api, "lookup").status.success());
    api["servers"][0]["url"] = json!("/api");
    service["dct:conformsTo"] = json!({"@id":"https://w3id.org/dspace/2025/1"});
    assert!(!plan(&service, &api, "lookup").status.success());
}

#[test]
fn plan_uses_the_published_openspp_contract_and_only_selected_routes() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/adapter/examples/openspp-consultation");
    let dcat = cli()
        .arg("render")
        .arg(root.join("manifest.json"))
        .args(["--artifact-format", "dcat"])
        .output()
        .unwrap();
    assert!(dcat.status.success());
    let tmp = tempfile::tempdir().unwrap();
    let file = tmp.path().join("dcat.jsonld");
    fs::write(&file, dcat.stdout).unwrap();
    let plan = |code: &str, ops: &[&str]| {
        let mut cmd = cli();
        cmd.args(["xroad", "plan"])
            .arg(&file)
            .args([
                "--document-url",
                "https://adapter.example.org/dcat.jsonld",
                "--service-id",
                "https://social.example.org/services/openspp",
                "--openapi",
            ])
            .arg(root.join("generated/status.openapi.json"))
            .args([
                "--service-code",
                code,
                "--subsystem",
                "DEV:GOV:123:Registry",
            ]);
        for op in ops {
            cmd.args(["--operation", op]);
        }
        cmd.output().unwrap()
    };
    let output = plan("openspp", &["lookupIndividuals"]);
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    assert_eq!(
        output.stdout,
        plan("openspp", &["lookupIndividuals"]).stdout
    );
    let result: Value = serde_json::from_slice(&output.stdout).unwrap();
    assert_eq!(result["changes"].as_array().unwrap().len(), 2);
    assert_eq!(
        result["changes"][0]["path"],
        "/api/v1/clients/DEV:GOV:123:Registry/service-descriptions"
    );
    assert_eq!(
        result["changes"][0]["body"],
        json!({"type":"REST","rest_service_code":"openspp","url":"https://adapter.example.org/govstack/registries","ignore_warnings":false})
    );
    assert_eq!(
        result["changes"][1]["body"],
        json!({"service_code":"openspp","method":"POST","path":"/v1/collections/individuals/lookup"})
    );
    assert!(result.get("approvalDigest").is_none());
    for (code, ops) in [
        ("openspp", vec!["unlisted"]),
        ("openspp", vec!["lookupIndividuals"; 2]),
        ("listMethods", vec!["lookupIndividuals"]),
        ("a:b", vec!["lookupIndividuals"]),
    ] {
        let out = plan(code, &ops);
        assert!(!out.status.success());
        assert!(out.stdout.is_empty());
    }
}
