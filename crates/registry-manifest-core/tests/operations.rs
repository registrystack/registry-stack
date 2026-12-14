// SPDX-License-Identifier: Apache-2.0

mod support;

use registry_manifest_core::{
    compile_manifest, render_catalog, render_catalog_with_operations, sha256_uri, OpenApiSelection,
};
use serde_json::{json, Value};

fn render(document: &[u8], ids: &[&str]) -> Result<Value, String> {
    let manifest = support::from_yaml(include_str!(
        "../../../products/manifest/profiles/example-multi-dataset/fixtures/metadata.yaml"
    ))
    .unwrap();
    let compiled = compile_manifest(&manifest).unwrap();
    let selection = OpenApiSelection {
        service_id: "registry-api",
        openapi: document,
        operation_ids: ids,
    };
    render_catalog_with_operations(&compiled, [selection])
        .map(|catalog| catalog["data_services"][0].clone())
        .map_err(|error| error.to_string())
}

#[test]
fn selected_operations_are_inert_and_preserve_exact_source_identity() {
    let source = br#"{
        "openapi":"3.0.3",
        "servers":[{"url":"https://other.example.test"}],
        "paths":{
            "/records/{recordId}":{"get":{"operationId":"read","summary":"Read record",
                "parameters":[{"$ref":"./never-read.json"}],
                "responses":{"200":{"description":"private description"}}}},
            "/":{"head":{"operationId":"check"}},
            "/admin":{"post":{"operationId":"admin"}}
        }
    }"#;
    let service = render(source, &["read", "check"]).unwrap();
    assert_eq!(service["endpoint_url"], "https://api.example.test/v1");
    assert_eq!(service["openapi_digest"], sha256_uri(source));
    assert_eq!(
        service["operations"],
        json!([
            {"operation_id":"check","method":"HEAD","path":"/"},
            {"operation_id":"read","method":"GET","path":"/records/{recordId}","summary":"Read record"}
        ])
    );
    let changed = render(&[&source[..], b"\n"].concat(), &["check", "read"]).unwrap();
    assert_ne!(service["openapi_digest"], changed["openapi_digest"]);
    assert_eq!(service["operations"], changed["operations"]);
}

#[test]
fn no_selection_keeps_the_catalog_unchanged_and_each_service_is_selected_once() {
    let manifest = support::from_yaml(include_str!(
        "../../../products/manifest/profiles/example-multi-dataset/fixtures/metadata.yaml"
    ))
    .unwrap();
    let compiled = compile_manifest(&manifest).unwrap();
    assert_eq!(
        render_catalog_with_operations(&compiled, []).unwrap(),
        render_catalog(&compiled)
    );
    let selection = OpenApiSelection {
        service_id: "registry-api",
        openapi: br#"{"openapi":"3.1.0","paths":{"/":{"get":{"operationId":"read"}}}}"#,
        operation_ids: &["read"],
    };
    assert!(render_catalog_with_operations(&compiled, [selection, selection]).is_err());
}

#[test]
fn selected_endpoints_require_https_or_explicit_http_loopback() {
    let mut manifest = support::from_yaml(include_str!(
        "../../../products/manifest/profiles/example-multi-dataset/fixtures/metadata.yaml"
    ))
    .unwrap();
    let mut selected = |url: &str| {
        manifest.data_services[0].endpoint_url = Some(url.into());
        let compiled = compile_manifest(&manifest).unwrap();
        assert_eq!(
            render_catalog_with_operations(&compiled, []).unwrap(),
            render_catalog(&compiled)
        );
        render_catalog_with_operations(
            &compiled,
            [OpenApiSelection {
                service_id: "registry-api",
                openapi: br#"{"openapi":"3.1.0","paths":{"/":{"get":{"operationId":"read"}}}}"#,
                operation_ids: &["read"],
            }],
        )
    };
    for url in [
        "https://api.example.test",
        "https://api.example.test:8443/v1/",
        "http://localhost",
        "http://127.0.0.1:8080/api",
        "http://[::1]:8080/",
    ] {
        assert!(selected(url).is_ok(), "{url}");
    }
    let base = "https://api.example.test/";
    let longest = format!("{base}{}", "a".repeat(4096 - base.len()));
    assert!(selected(&longest).is_ok());
    assert!(selected(&format!("{longest}a")).is_err());
    for url in [
        "http://api.example.test",
        "http://localhost.example.test",
        "http://localhost.",
        "http://LOCALHOST",
        "http://127.1",
        "http://127.0.0.2:8080",
        "http://[0:0:0:0:0:0:0:1]",
        "http://[::1]:65536",
        "https://api.example.test//",
        "https://api.example.test/a//b",
        "https://api.example.test/a?x=1",
        "https://api.example.test/a#v1",
        "https://user@api.example.test",
        "https://:8080",
    ] {
        assert!(selected(url).is_err(), "{url}");
    }
}

#[test]
fn rejects_ambiguous_or_unresolvable_selections() {
    for paths in [
        r#"{"/":{"get":{"operationId":"read","operationId":"read"}}}"#,
        r#"{"/":{"get":{"operationId":"read"},"post":{"operationId":"read"}}}"#,
        r##"{"/":{"get":{"operationId":"read"}},"/other":{"$ref":"#/components/pathItems/other"}}"##,
        r#"{"/":{"get":{"operationId":"read","$ref":"file:///ignored"}}}"#,
        r#"{"/":{"get":{"operationId":"read","summary":null}}}"#,
        r#"{"/":{"get":{"operationId":"read","summary":"\n"}}}"#,
        r#"{"/":{"get":{"operationId":"read","summary":" "}}}"#,
        r#"{"/":{"get":{"operationId":"read","summary":"a\u2028b"}}}"#,
        r#"{"/":{"connect":{"operationId":"read"}}}"#,
        r#"{"/":{"GET":{"operationId":"read"}}}"#,
        r#"{"/":{"get":{"operationId":"read"},"GET":{"operationId":"read"}}}"#,
        r#"{"/":{"get":{"operationId":"reader"}}}"#,
        r#"{"/a/{id}":{"get":{"operationId":"read"}},"/a/{key}":{"get":{"operationId":"other"}}}"#,
    ] {
        let source = format!(r#"{{"openapi":"3.1.0","paths":{paths}}}"#);
        assert!(render(source.as_bytes(), &["read"]).is_err(), "{paths}");
    }
    for version in ["2.0", "3.0", "3.1.x", "3.10.0", "3.2.0", "3.1.0.1"] {
        let source = json!({"openapi":version,"paths":{"/":{"get":{"operationId":"read"}}}});
        assert!(render(source.to_string().as_bytes(), &["read"]).is_err());
    }
    let valid = br#"{"openapi":"3.1.0","paths":{"/":{"get":{"operationId":"read"}}}}"#;
    assert!(render(valid, &[]).is_err());
    assert!(render(valid, &["read", "read"]).is_err());
}

#[test]
fn accepts_all_supported_methods_and_ignores_path_item_metadata() {
    let methods = [
        "get", "head", "post", "put", "patch", "delete", "options", "trace",
    ];
    let mut source = json!({"openapi":"3.1.0","paths":{"/":{
        "parameters":[], "summary":"Service", "x-other":{"operationId":"get"}
    }}});
    for method in methods {
        source["paths"]["/"][method] = json!({"operationId":method});
    }
    let bytes = serde_json::to_vec(&source).unwrap();
    let service = render(&bytes, &methods).unwrap();
    for operation in service["operations"].as_array().unwrap() {
        assert_eq!(
            operation["method"],
            operation["operation_id"]
                .as_str()
                .unwrap()
                .to_ascii_uppercase()
        );
    }
}

#[test]
fn bounds_public_paths_ids_summaries_and_operation_counts() {
    let selected = |path: &str, id: &str, summary: &str| {
        let source = json!({"openapi":"3.1.0","paths":{path:{"patch":{"operationId":id,"summary":summary}}}});
        render(source.to_string().as_bytes(), &[id])
    };
    for path in [
        "//example.test",
        "x",
        "/a/",
        "/a//b",
        "/a/./b",
        "/a/../b",
        "/b?x",
        "/b#x",
        "/%2F",
        "/{id}.txt",
        "/{}",
        "/{..}",
        "/{key}/{key}",
        "/{bad name}",
        "/é",
        &format!("/{{{}}}", "a".repeat(129)),
    ] {
        assert!(selected(path, "read", "Read").is_err(), "{path}");
    }
    for id in ["", "*", "a/b", "x:y", "é", &"a".repeat(129)] {
        assert!(selected("/a", id, "Read").is_err(), "{id}");
    }
    assert!(selected("/~a/{k._~-}", "R_1.a-b", "Read").is_ok());
    assert!(selected(
        &format!("/{}", "a".repeat(2047)),
        &"a".repeat(128),
        &"é".repeat(512)
    )
    .is_ok());
    assert!(selected(&format!("/{}", "a".repeat(2048)), "read", "Read").is_err());
    assert!(selected("/a", "read", &"é".repeat(513)).is_err());
    let mut source = json!({"openapi":"3.1.0","paths":{}});
    let ids: Vec<_> = (0..257).map(|i| format!("read{i}")).collect();
    for id in &ids {
        source["paths"][format!("/{id}")] = json!({"get":{"operationId":id}});
    }
    let ids: Vec<_> = ids.iter().map(String::as_str).collect();
    let bytes = serde_json::to_vec(&source).unwrap();
    assert!(render(&bytes, &ids[..256]).is_ok());
    assert!(render(&bytes, &ids).is_err());
}
