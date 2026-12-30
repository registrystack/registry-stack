// SPDX-License-Identifier: Apache-2.0

//! Follow declared service access through the same offline query used by an editor.
#[path = "support/authoring.rs"]
mod authoring;

use base64::{engine::general_purpose::STANDARD, Engine};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::io::Write;
use std::process::Stdio;

const SERVICE: &str = "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {manifest: manifest.yaml, publicService: search-licences}
products:
  breg:
    projects:
      licences: {path: ../licences}
      archive: {path: ../archive}
roles:
  public-searcher:
    actorKind: service
    accessProfiles: {licences: [public-search]}
functions:
  search-licences:
    callers: {public: {}}
    asService: {role: public-searcher, products: [licences]}
";

const REGISTER: &str = "apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: directory
  canonicalBaseIri: https://directory.example
  version: 0.1.0
  defaultLanguage: en
package: {sourceRevision: directory-1}
datasets:
  directory: {label: Directory}
recordTypes:
  licence:
    label: Licence
    route: licences
    primaryDataset: directory
    mutationMode: mutable
    fields:
      - {id: licence-number, type: string, maximumLength: 80, required: true, classification: public}
      - {id: holder-name, type: string, maximumLength: 80, required: true, classification: public}
      - {id: status, type: string, maximumLength: 80, required: true, classification: public}
accessProfiles:
  public-search:
    label: Public search
    default: true
    actorKind: service
    principalClaim: registry_principal
    requiredScopes: ['registry:directory:read']
    requiredPurposes: [search]
    permissions:
      records:
        - recordType: licence
          operations: [list]
          readableFields: [licence-number, holder-name]
          filterableFields: [licence-number]
          requiredFilters: [{fields: [licence-number], minimumLength: 4}]
          rowBoundaries: [{field: status, operator: equals, value: active}]
";

fn query(selection: &str, files: &[(&str, &str)], operation: &str, selector: Value) -> Value {
    let files = files.iter().map(|(path, source)| json!({
        "path": path, "role": "source", "version": 1,
        "sha256": Sha256::digest(source.as_bytes()).iter().map(|byte| format!("{byte:02x}")).collect::<String>(),
        "contentBase64": STANDARD.encode(source.as_bytes())
    })).collect::<Vec<_>>();
    let mut request =
        json!({"protocol":"registry-authoring/v1", "scope":"local", "operation":operation});
    request
        .as_object_mut()
        .unwrap()
        .extend(selector.as_object().unwrap().clone());
    let input = json!({"request":request,"snapshot":{"selection":selection,"basis":"editing","files":files}});
    let mut process = authoring::isolated_server()
        .arg("--authoring-snapshot")
        .stderr(Stdio::piped())
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    process
        .stdin
        .take()
        .unwrap()
        .write_all(input.to_string().as_bytes())
        .unwrap();
    let output = process.wait_with_output().unwrap();
    assert!(output.stderr.is_empty(), "unexpected service query stderr");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn position(source: &str, needle: &str) -> Value {
    let (line, row) = source
        .lines()
        .enumerate()
        .find(|(_, row)| row.contains(needle))
        .unwrap();
    let character = row.split_once(needle).unwrap().0.encode_utf16().count() + 1;
    json!({"position":{"file":"app/service.yaml","line":line,"character":character,"version":1}})
}

fn service_query(service: &str, operation: &str, selector: Value) -> Value {
    query(
        "app/service.yaml",
        &[
            ("app/service.yaml", service),
            ("licences/registry.yaml", REGISTER),
            ("archive/registry.yaml", REGISTER),
            ("app/functions/search-licences/index.ts", "  \n"),
        ],
        operation,
        selector,
    )
}

#[test]
fn access_distinguishes_returning_filtering_and_required_search_criteria() {
    let result = service_query(SERVICE, "access", position(SERVICE, "search-licences:"));
    let facts = result["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1, "{result}");
    let fact = &facts[0];
    assert_eq!(fact["kind"], "accessDeclaration");
    assert_eq!(fact["checked"], false);
    assert_eq!(fact["function"], "search-licences");
    assert_eq!(fact["handler"], "empty");
    assert_eq!(fact["callers"], json!(["public"]));
    assert_eq!(fact["role"], "public-searcher");
    assert_eq!(fact["profile"], "public-search");
    assert_eq!(fact["instance"], "licences");
    assert_eq!(fact["recordType"], "licence");
    assert_eq!(
        fact["readableFields"],
        json!(["licence-number", "holder-name"])
    );
    assert_eq!(fact["filterableFields"], json!(["licence-number"]));
    assert_eq!(
        fact["requiredFilters"],
        json!([{"fields":["licence-number"],"minimumLength":4}])
    );
    assert_eq!(fact["rowBoundaries"][0]["value"], "active");
    assert!(!result.to_string().contains("archive/registry.yaml"));
    assert!(!result.to_string().contains("registry_principal"));
}

#[test]
fn service_role_and_profile_references_navigate_to_their_exact_declarations() {
    let service = SERVICE.replace('\n', "\r\n");
    let role = service_query(
        &service,
        "definition",
        position(&service, "public-searcher,"),
    );
    let target = &role["locations"][0];
    assert_eq!(target["file"], "app/service.yaml", "{role}");
    assert_eq!(
        target["range"],
        json!({"start":{"line":9,"character":2},"end":{"line":9,"character":17}})
    );
    let profile = service_query(&service, "definition", position(&service, "public-search]"));
    assert_eq!(
        profile["locations"][0]["file"], "licences/registry.yaml",
        "{profile}"
    );
    assert_eq!(profile["locations"][0]["target"]["key"], "public-search");
}

#[test]
fn profile_uses_include_service_and_native_sites_from_every_selector() {
    let register = format!(
        "{REGISTER}manifestProjection:
  accessProfile: public-search
  classificationCeiling: public
  catalog:
    baseUrl: https://directory.example
    title: Directory
    publisher: {{id: directory, name: Directory}}
  authorities: []
  publicServices: []
  datasets: []
  dataServices: []
"
    );
    let files = [
        ("app/service.yaml", SERVICE),
        ("licences/registry.yaml", register.as_str()),
    ];
    let from_role = position(SERVICE, "public-search]");
    let mut from_registry = position(&register, "public-search:");
    from_registry["position"]["file"] = json!("licences/registry.yaml");
    let request = |selector| query("app/service.yaml", &files, "references", selector);
    let by_role = request(from_role);
    let by_target = request(json!({"target":by_role["target"]}));
    let by_position = request(from_registry);
    let locations = &by_role["locations"];
    assert_eq!(locations.as_array().unwrap().len(), 2, "{by_role}");
    assert_eq!(locations, &by_target["locations"]);
    assert_eq!(locations, &by_position["locations"]);
    assert_eq!(locations[0]["file"], "licences/registry.yaml");
    assert_eq!(locations[1]["file"], "app/service.yaml");
}

#[test]
fn action_references_report_unanalysed_function_code() {
    macro_rules! renewal {
        ($path:literal) => {
            (
                $path,
                include_str!(concat!(
                    "../../../products/platform/examples/service-previews/medical-renewal/",
                    $path
                )),
            )
        };
    }
    let files = [
        renewal!("service.yaml"),
        renewal!("project/registry.yaml"),
        renewal!("project/plans/issue.rhai"),
        renewal!("project/plans/renew.rhai"),
        renewal!("functions/renew/index.ts"),
    ];
    let selector = json!({"target":{"product":"breg","project":"project/registry.yaml",
        "instance":"licences","service":"service.yaml","kind":"action","key":"renew"}});
    let result = query("service.yaml", &files, "references", selector);
    assert_eq!(result["coverage"]["status"], "partial", "{result}");
    assert!(result["coverage"]["reasons"]
        .as_array()
        .unwrap()
        .contains(&json!("code-not-analysed")));
    let uses = result["locations"].as_array().unwrap();
    assert!(!uses.is_empty());
    assert!(uses.iter().all(|l| l["file"] == "project/registry.yaml"));
}

#[test]
fn standalone_field_evidence_has_no_service_or_handler() {
    let selector = json!({"target":{"product":"breg","project":"registry.yaml","instance":null,
        "service":null,"module":null,"container":"licence","kind":"field","key":"holder-name"}});
    let standalone = query(
        "registry.yaml",
        &[("registry.yaml", REGISTER)],
        "access",
        selector,
    );
    let fact = &standalone["facts"][0];
    assert_eq!(fact["profile"], "public-search", "{standalone}");
    assert_eq!(fact["role"], Value::Null);
    assert_eq!(fact["handler"], Value::Null);
}

#[test]
fn implicit_row_id_uses_the_record_owner_for_access_and_impact() {
    macro_rules! business {
        ($path:literal) => {
            (
                $path,
                include_str!(concat!(
                    "../../../products/breg/acceptance/business-establishments/",
                    $path
                )),
            )
        };
    }
    let files = [
        business!("registry.yaml"),
        business!("modules/business-establishments-core/module.yaml"),
        business!("modules/business-establishment-summary/module.yaml"),
        business!("modules/business-establishment-summary/sql/establishment-summary.sql"),
    ];
    let profile = json!({"product":"breg","project":"registry.yaml",
        "kind":"access-profile","key":"business-viewer"});
    let access_for = |sources: &[(&str, &str)]| {
        let result = query(
            "registry.yaml",
            sources,
            "access",
            json!({"target":profile}),
        );
        let text = result.to_string();
        assert!(!text.contains("registry_source"));
        assert!(!text.contains("private-sql-marker"));
        result
    };
    let mut changed = files;
    let edited = format!("{}\n-- private-sql-marker\n", files[3].1);
    changed[3].1 = &edited;
    for incomplete in [&files[..3], &changed[..]] {
        let result = access_for(incomplete);
        assert_eq!(result["coverage"]["status"], "partial", "{result}");
        assert_eq!(result["facts"], json!([]), "{result}");
        assert!(
            result["coverage"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("register-unavailable")),
            "{result}"
        );
    }
    let access = access_for(&files);
    let fact = &access["facts"][0];
    assert_eq!(fact["recordType"], "business", "{access}");
    assert_eq!(fact["operations"], json!(["get", "lookup"]));
    assert_eq!(
        fact["readableFields"],
        json!([
            "business-code",
            "local-registration-number",
            "registered-name",
            "administrative-area",
            "business-type"
        ])
    );
    assert_eq!(
        fact["rowBoundaries"],
        json!([{"field":"id","operator":"equals","condition":"claim"}])
    );
    assert!(!access.to_string().contains("business_id"));
    let locations = access["locations"].as_array().unwrap();
    let boundary = locations
        .iter()
        .find(|l| l["relationship"] == "row-boundary")
        .unwrap();
    assert_eq!(boundary["file"], "registry.yaml");
    let field = &boundary["target"];
    assert_eq!(field["module"], "business-establishments-core");
    assert_eq!(field["container"], "business");
    assert_eq!(field["key"], "id");
    let declaration = locations
        .iter()
        .find(|l| l["relationship"] == "field" && l["target"] == *field)
        .unwrap();
    assert_eq!(declaration["file"], files[1].0);
    let start = &boundary["range"]["start"];
    let native = query(
        "registry.yaml",
        &files,
        "definition",
        json!({
            "position":{"file":"registry.yaml","line":start["line"],"character":start["character"],"version":1}
        }),
    );
    assert_eq!(native["target"], *field, "{native}");
    assert_eq!(
        declaration["range"], native["locations"][0]["range"],
        "{native}"
    );
    let impact = query("registry.yaml", &files, "impact", json!({"target":field}));
    assert!(!impact.to_string().contains("registry_source"));
    assert_eq!(impact["facts"][0]["impactPath"][0], *field, "{impact}");
    assert_eq!(impact["facts"][0]["profile"], "business-viewer");
}

#[test]
fn only_row_boundaries_can_use_the_implicit_record_id() {
    let input = |source: &str| {
        query(
            "app/service.yaml",
            &[
                ("app/service.yaml", SERVICE),
                ("licences/registry.yaml", source),
                ("app/functions/search-licences/index.ts", ""),
            ],
            "access",
            position(SERVICE, "search-licences:"),
        )
    };
    let source = REGISTER.replace(
        "field: status, operator: equals, value: active",
        "field: id, operator: equals, claim: licence_id",
    );
    let result = input(&source);
    assert_eq!(result["facts"][0]["profile"], "public-search", "{result}");
    for unsupported in [
        source.replace("field: id", "field: missing"),
        source.replace("holder-name]", "id]"),
        source.replace(
            "filterableFields: [licence-number]",
            "filterableFields: [id]",
        ),
        source.replace("fields: [licence-number]", "fields: [id]"),
    ] {
        let result = input(&unsupported);
        assert_eq!(result["facts"], json!([]), "{result}");
        assert!(
            result["coverage"]["reasons"]
                .as_array()
                .unwrap()
                .contains(&json!("field-unavailable")),
            "{result}"
        );
    }
}

/// The public search of both registers through one role, which names the
/// profile of each register under its project ID.
fn both_registers() -> String {
    SERVICE
        .replace("products: [licences]", "products: [licences, archive]")
        .replace(
            "{licences: [public-search]}",
            "{licences: [public-search], archive: [public-search]}",
        )
}

#[test]
fn a_profile_reference_leads_to_the_register_it_is_listed_under() {
    let service = both_registers();
    for (reference, register) in [
        ("public-search], ", "licences/registry.yaml"),
        ("public-search]}", "archive/registry.yaml"),
    ] {
        let answer = service_query(&service, "definition", position(&service, reference));
        let locations = answer["locations"].as_array().unwrap();
        assert_eq!(locations.len(), 1, "{answer}");
        assert_eq!(locations[0]["file"], register, "{answer}");
        assert_eq!(locations[0]["target"]["key"], "public-search");
    }
}

#[test]
fn declaration_impact_marks_gaps_and_never_echoes_unreviewed_values() {
    let source = REGISTER.replace("value: active", "value: withheld-value");
    let selector = position(SERVICE, "search-licences:");
    let result = query(
        "app/service.yaml",
        &[
            ("app/service.yaml", SERVICE),
            ("licences/registry.yaml", &source),
            (
                "app/functions/search-licences/index.ts",
                "throw new Error('private body');",
            ),
        ],
        "impact",
        selector,
    );
    assert_eq!(result["coverage"]["status"], "partial", "{result}");
    assert_eq!(result["facts"][0]["handler"], "unanalysed");
    assert!(!result.to_string().contains("withheld-value"));
    assert!(!result.to_string().contains("private body"));
    assert!(result["facts"][0].get("direction").is_none());
}

#[test]
fn a_boolean_row_condition_states_its_value_and_keeps_its_type() {
    let boolean = REGISTER.replace(
        "{id: status, type: string, maximumLength: 80,",
        "{id: status, type: boolean,",
    );
    let access = |register: &str| {
        query(
            "app/service.yaml",
            &[
                ("app/service.yaml", SERVICE),
                ("licences/registry.yaml", register),
                ("app/functions/search-licences/index.ts", ""),
            ],
            "access",
            position(SERVICE, "search-licences:"),
        )
    };
    for value in [true, false] {
        let result = access(&boolean.replace("value: active", &format!("value: {value}")));
        assert_eq!(
            result["facts"][0]["rowBoundaries"],
            json!([{"field":"status","operator":"equals","value":value}]),
            "{result}"
        );
        let reasons = result["coverage"]["reasons"].as_array().unwrap();
        assert!(!reasons.contains(&json!("row-condition-withheld")));
    }
    // Text and numbers stay private, even when they are spelled like a boolean.
    for value in ["'true'", "\"false\"", "1"] {
        let result = access(&REGISTER.replace("value: active", &format!("value: {value}")));
        assert_eq!(
            result["facts"][0]["rowBoundaries"],
            json!([{"field":"status","operator":"equals","condition":"fixed"}]),
            "{result}"
        );
        let reasons = result["coverage"]["reasons"].as_array().unwrap();
        assert!(reasons.contains(&json!("row-condition-withheld")));
    }
}

#[test]
fn a_public_list_without_a_required_filter_shows_the_service_browse_decision() {
    let register = REGISTER.replace(
        "          requiredFilters: [{fields: [licence-number], minimumLength: 4}]\n",
        "",
    );
    for (public, approved) in [
        ("public: {}", false),
        ("public: {browse: owner-approved}", true),
    ] {
        let service = SERVICE.replace("public: {}", public);
        let result = query(
            "app/service.yaml",
            &[
                ("app/service.yaml", &service),
                ("licences/registry.yaml", &register),
                ("app/functions/search-licences/index.ts", ""),
            ],
            "access",
            position(&service, "search-licences:"),
        );
        let fact = &result["facts"][0];
        assert_eq!(fact["publicBrowse"], approved, "{result}");
        assert_eq!(fact["requiredFilters"], json!([]));
        assert_eq!(fact["checked"], false);
    }
}

#[test]
fn an_undeclared_role_supplies_no_access_facts() {
    let service = SERVICE.replace("role: public-searcher", "role: other-reader");
    let result = service_query(&service, "access", position(&service, "search-licences:"));
    assert_eq!(result["facts"], json!([]), "{result}");
    assert_ne!(result["coverage"]["status"], "complete");
    assert!(!result.to_string().contains("other-reader"));
}

#[test]
fn only_a_blank_entry_or_an_empty_export_list_is_an_empty_handler() {
    let access = |handler: &str| {
        query(
            "app/service.yaml",
            &[
                ("app/service.yaml", SERVICE),
                ("licences/registry.yaml", REGISTER),
                ("app/functions/search-licences/index.ts", handler),
            ],
            "access",
            position(SERVICE, "search-licences:"),
        )
    };
    for source in ["", " \n", "export {};\n", "export {}", "export\n{ }\n;"] {
        let result = access(source);
        assert_eq!(result["facts"][0]["handler"], "empty", "{source:?}");
        let reasons = result["coverage"]["reasons"].as_array().unwrap();
        assert!(!reasons.contains(&json!("code-not-analysed")), "{source:?}");
    }
    for source in [
        "export { read };",
        "export {}; read();",
        "// private note\nexport {};",
        "export {} from './private-note.ts';",
    ] {
        let result = access(source);
        assert_eq!(result["facts"][0]["handler"], "unanalysed", "{source:?}");
        let reasons = result["coverage"]["reasons"].as_array().unwrap();
        assert!(reasons.contains(&json!("code-not-analysed")), "{source:?}");
        assert!(!result.to_string().contains("private"), "{source:?}");
    }
}

#[test]
fn missing_entry_is_distinct_from_empty_and_missing_project_never_substitutes_a_peer() {
    let selected = position(SERVICE, "search-licences:");
    let result = query(
        "app/service.yaml",
        &[
            ("app/service.yaml", SERVICE),
            ("licences/registry.yaml", REGISTER),
        ],
        "access",
        selected.clone(),
    );
    assert_eq!(result["facts"][0]["handler"], "unavailable", "{result}");
    assert_eq!(result["coverage"]["status"], "partial");
    let missing = query(
        "app/service.yaml",
        &[
            ("app/service.yaml", SERVICE),
            ("archive/registry.yaml", REGISTER),
        ],
        "access",
        selected,
    );
    assert_eq!(missing["facts"], json!([]));
    assert_ne!(missing["coverage"]["status"], "complete");
    assert!(!missing.to_string().contains("archive/registry.yaml"));
}

#[test]
fn module_fields_carry_their_owner_and_an_unexecuted_boundary_test() {
    let (project, records) = REGISTER.split_once("recordTypes:").unwrap();
    let (records, profiles) = records.split_once("accessProfiles:").unwrap();
    let project =
        format!("{project}modules:\n  core: {{version: 0.1.0}}\naccessProfiles:{profiles}");
    let module = format!("apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\nid: core\nversion: 0.1.0\nrecordTypes:{records}");
    let input = |module: &str| {
        query(
            "app/service.yaml",
            &[
                ("app/service.yaml", SERVICE),
                ("licences/registry.yaml", &project),
                ("licences/modules/core/module.yaml", module),
                ("app/functions/search-licences/index.ts", ""),
            ],
            "impact",
            position(SERVICE, "search-licences:"),
        )
    };
    let result = input(&module);
    let locations = result["locations"].as_array().unwrap();
    assert!(
        locations.iter().any(|l| l["target"]["module"] == "core"
            && l["target"]["key"] == "holder-name"
            && l["file"] == "licences/modules/core/module.yaml"),
        "{result}"
    );
    let fact = &result["facts"][0];
    assert_eq!(
        fact["suggestedTests"][0],
        json!({"fields":["licence-number"],"lengths":[3,4,5],"executed":false})
    );
    let stale = input(&module.replace("version: 0.1.0", "version: 0.2.0"));
    assert_eq!(stale["facts"], json!([]));
    assert_ne!(stale["coverage"]["status"], "complete");
}

#[test]
fn only_related_grants_contribute_field_impact() {
    let other = REGISTER
        .split_once("  public-search:")
        .unwrap()
        .1
        .replace("default: true", "default: false")
        .replace("[licence-number, holder-name]", "[licence-number]");
    let register = format!("{REGISTER}  unrelated:{other}");
    let selector = json!({"target":{"product":"breg","project":"licences/registry.yaml","instance":"licences",
        "service":"app/service.yaml","module":null,"container":"licence","kind":"field","key":"holder-name"}});
    let service = SERVICE.replace("[public-search]", "[public-search, unrelated]");
    let result = query(
        "app/service.yaml",
        &[
            ("app/service.yaml", &service),
            ("licences/registry.yaml", &register),
            ("app/functions/search-licences/index.ts", ""),
        ],
        "impact",
        selector,
    );
    let facts = result["facts"].as_array().unwrap();
    assert_eq!(facts.len(), 1, "{result}");
    let path: Vec<_> = facts[0]["impactPath"]
        .as_array()
        .unwrap()
        .iter()
        .map(|id| id["kind"].as_str().unwrap())
        .collect();
    assert_eq!(path, ["field", "access-profile", "role", "function"]);
    assert!(
        !result["locations"]
            .as_array()
            .unwrap()
            .iter()
            .any(|l| l["target"]["key"] == "unrelated"),
        "{result}"
    );
}

#[test]
fn profile_navigation_cannot_enumerate_a_missing_project() {
    let service = both_registers();
    let result = query(
        "app/service.yaml",
        &[
            ("app/service.yaml", &service),
            ("licences/registry.yaml", REGISTER),
        ],
        "definition",
        position(&service, "public-search]}"),
    );
    assert_ne!(result["coverage"]["status"], "ambiguous");
    assert!(!result["locations"]
        .as_array()
        .unwrap()
        .iter()
        .any(|l| l["file"] == "archive/registry.yaml"));
    assert!(!result.to_string().contains("archive/registry.yaml"));
}

#[test]
fn a_signed_in_person_is_the_only_caller_in_a_caller_identity_route() {
    let service = SERVICE
        .replace("actorKind: service", "actorKind: human")
        .replace(
            "callers: {public: {}}",
            "callers: {page: {roles: [public-searcher]}, machine: {}}",
        )
        .replace(
            "asService: {role: public-searcher, products: [licences]}",
            "asCaller: [licences]",
        );
    let register = REGISTER.replace("actorKind: service", "actorKind: human");
    let result = query(
        "app/service.yaml",
        &[
            ("app/service.yaml", &service),
            ("licences/registry.yaml", &register),
            ("app/functions/search-licences/index.ts", ""),
        ],
        "access",
        position(&service, "search-licences:"),
    );
    let fact = &result["facts"][0];
    assert_eq!(fact["identity"], "asCaller", "{result}");
    assert_eq!(fact["callers"], json!(["page"]));
    assert_eq!(fact["conditions"]["actorKind"], "human");
    assert_eq!(fact["conditions"]["requiresScopes"], true);
    assert_eq!(fact["conditions"]["requiresPurpose"], true);
    assert!(!result.to_string().contains("registry:directory:read"));
    let mismatch = service_query(&service, "access", position(&service, "search-licences:"));
    assert_ne!(mismatch["coverage"]["status"], "complete");
    assert_eq!(mismatch["facts"], json!([]));
}

#[test]
fn a_function_impact_query_starts_at_the_selected_function() {
    let result = service_query(SERVICE, "impact", position(SERVICE, "search-licences:"));
    let fact = &result["facts"][0];
    assert_eq!(fact["impactPath"][0], result["target"]);
    assert_eq!(fact["impactPath"][1]["kind"], "role");
    assert_eq!(fact["impactPath"][2]["kind"], "access-profile");
    assert_eq!(fact["publicBrowse"], false);
    let caller = result["locations"]
        .as_array()
        .unwrap()
        .iter()
        .find(|l| l["relationship"] == "caller")
        .unwrap();
    assert_eq!(caller["file"], "app/service.yaml");
    assert_eq!(
        caller["range"],
        json!({"start":{"line":14,"character":14},"end":{"line":14,"character":20}})
    );
}

#[test]
fn adding_a_filterable_field_alone_does_not_satisfy_the_required_search() {
    let candidate = REGISTER.replace(
        "filterableFields: [licence-number]",
        "filterableFields: [licence-number, holder-name]",
    );
    let search = |register: &str| {
        query(
            "app/service.yaml",
            &[
                ("app/service.yaml", SERVICE),
                ("licences/registry.yaml", register),
                ("app/functions/search-licences/index.ts", ""),
            ],
            "access",
            position(SERVICE, "search-licences:"),
        )
    };
    let before = search(REGISTER);
    let after = search(&candidate);
    let original = &before["facts"][0];
    let change = &after["facts"][0];
    assert_eq!(change["readableFields"], original["readableFields"]);
    assert_eq!(
        change["filterableFields"],
        json!(["licence-number", "holder-name"])
    );
    assert_eq!(change["requiredFilters"], original["requiredFilters"]);
    assert_eq!(
        change["requiredFilters"][0]["fields"],
        json!(["licence-number"])
    );
    assert_eq!(change["suggestedTests"][0]["lengths"], json!([3, 4, 5]));
    assert_eq!(change["suggestedTests"][0]["executed"], false);
    assert!(change.get("direction").is_none());
    assert_eq!(search(REGISTER), before);
}

#[test]
fn service_declaration_references_exclude_the_declaration_and_other_instances() {
    let binding = service_query(SERVICE, "definition", position(SERVICE, "licences]"));
    assert_eq!(binding["target"]["key"], "licences", "{binding}");
    assert_eq!(
        binding["locations"][0]["range"]["start"],
        json!({"line":6,"character":6})
    );
    let role = service_query(SERVICE, "references", position(SERVICE, "public-searcher:"));
    assert_eq!(role["locations"].as_array().unwrap().len(), 1);
    assert_eq!(
        role["locations"][0]["range"]["start"],
        json!({"line":15,"character":22})
    );
}

#[test]
fn a_truncated_standalone_answer_is_always_partial() {
    let mut source = REGISTER.to_owned();
    let profile = REGISTER
        .split_once("  public-search:")
        .unwrap()
        .1
        .replace("default: true", "default: false");
    for i in 0..65 {
        source.push_str(&format!("  other-{i}:{profile}"));
    }
    let result = query(
        "registry.yaml",
        &[("registry.yaml", &source)],
        "access",
        json!({"target":{"product":"breg","project":"registry.yaml",
            "container":"licence","kind":"field","key":"holder-name"}}),
    );
    assert_eq!(result["coverage"]["status"], "partial");
    assert!(result["coverage"]["reasons"]
        .as_array()
        .unwrap()
        .iter()
        .any(|reason| reason == "result-limit"));
    let facts = result["facts"].as_array().unwrap();
    assert!(!facts.is_empty() && facts.len() <= 64);
}

/// A role, an access profile and a public function for each number, all over
/// one register.
fn generated(numbers: impl Iterator<Item = usize> + Clone) -> (String, String) {
    let (head, functions) = SERVICE.split_once("functions:\n").unwrap();
    let mut service = head.to_owned();
    for n in numbers.clone() {
        service.push_str(&format!(
            "  role-{n:04}:\n    actorKind: service\n    accessProfiles: {{licences: [profile-{n:04}]}}\n"
        ));
    }
    service.push_str("functions:\n");
    service.push_str(functions);
    let mut register = REGISTER.to_owned();
    let profile = REGISTER
        .split_once("  public-search:")
        .unwrap()
        .1
        .replace("    default: true\n", "")
        // One registry.yaml holds at most 1 MiB, in BReg as well as here.
        .replace("    requiredPurposes: [search]\n", "");
    for n in numbers {
        service.push_str(&format!(
            "  answer-{n:04}:\n    callers: {{public: {{}}}}\n    asService: {{role: role-{n:04}, products: [licences]}}\n"
        ));
        register.push_str(&format!("  profile-{n:04}:{profile}"));
    }
    (service, register)
}

fn large_query(service: &str, register: &str, operation: &str, selector: Value) -> Value {
    query(
        "app/service.yaml",
        &[
            ("app/service.yaml", service),
            ("licences/registry.yaml", register),
        ],
        operation,
        selector,
    )
}

fn service_target(kind: &str, key: &str) -> Value {
    json!({"target":{"product":"service","service":"app/service.yaml",
        "project":"app/service.yaml","kind":kind,"key":key}})
}

fn native_target(kind: &str, key: &str) -> Value {
    json!({"target":{"product":"breg","service":"app/service.yaml","instance":"licences",
        "project":"licences/registry.yaml","kind":kind,"key":key}})
}

fn count(result: &Value, list: &str) -> usize {
    result[list].as_array().unwrap().len()
}

#[test]
fn one_function_has_the_same_answer_in_a_service_of_any_size() {
    let (service, register) = generated([100].into_iter());
    let questions = [
        ("access", service_target("function", "answer-0100"), 1),
        ("impact", service_target("function", "answer-0100"), 1),
        ("definition", service_target("function", "answer-0100"), 0),
        ("references", service_target("role", "role-0100"), 0),
        (
            "references",
            native_target("access-profile", "profile-0100"),
            0,
        ),
        ("access", native_target("access-profile", "profile-0100"), 1),
    ];
    let alone = questions
        .iter()
        .map(|(operation, target, facts)| {
            let result = large_query(&service, &register, operation, target.clone());
            assert_eq!(count(&result, "facts"), *facts, "{result}");
            assert!(count(&result, "locations") > 0, "{result}");
            result
        })
        .collect::<Vec<_>>();
    for size in [127, 500, 2_000] {
        let (service, register) = generated(0..size);
        for ((operation, target, _), alone) in questions.iter().zip(&alone) {
            let result = large_query(&service, &register, operation, target.clone());
            let label = format!("{operation} among {size}: {}", result["coverage"]);
            assert_eq!(result["coverage"], alone["coverage"], "{label}");
            assert_eq!(result["facts"], alone["facts"], "{label}");
            assert_eq!(
                count(&result, "locations"),
                count(alone, "locations"),
                "{label}"
            );
        }
        let cursor = position(&service, "answer-0100:");
        let result = large_query(&service, &register, "access", cursor);
        assert_eq!(result["facts"], alone[0]["facts"], "at a cursor, {size}");
    }
}

#[test]
fn a_question_about_everything_is_cut_at_the_stated_size_and_says_so() {
    let (service, register) = generated(0..2_000);
    for (operation, selector) in [
        ("symbols", json!({})),
        ("references", service_target("binding", "licences")),
    ] {
        let result = large_query(&service, &register, operation, selector);
        assert_eq!(count(&result, "locations"), 2_000, "{operation}");
        assert_eq!(result["coverage"]["status"], "partial");
        assert!(result["coverage"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("result-limit")));
    }
}

#[test]
fn a_role_shared_by_many_functions_and_profiles_does_not_multiply_the_work() {
    let names = |stem: &str| {
        (0..2_000)
            .map(|n| format!("{stem}-{n:04}"))
            .collect::<Vec<_>>()
    };
    let profiles = names("profile").join(", ");
    let mut service = SERVICE.replace("[public-search]", &format!("[{profiles}]"));
    for name in names("answer") {
        service.push_str(&format!(
            "  {name}:\n    callers: {{public: {{}}}}\n    asService: {{role: public-searcher, products: [licences]}}\n"
        ));
    }
    let (_, register) = generated(0..2_000);
    for target in [
        service_target("function", "answer-1999"),
        service_target("role", "public-searcher"),
        native_target("access-profile", "profile-1999"),
    ] {
        let result = large_query(&service, &register, "access", target);
        assert_eq!(result["coverage"]["status"], "partial");
        assert_eq!(count(&result, "facts"), 64, "{}", result["coverage"]);
        assert!(result["coverage"]["reasons"]
            .as_array()
            .unwrap()
            .contains(&json!("result-limit")));
    }
}

#[test]
fn a_function_is_answered_beside_many_other_projects() {
    let mut projects = String::new();
    for n in 0..100 {
        projects.push_str(&format!("      other-{n:03}: {{path: ../other-{n:03}}}\n"));
    }
    let service = SERVICE.replace(
        "      licences: {path: ../licences}\n",
        &format!("{projects}      licences: {{path: ../licences}}\n"),
    );
    let result = service_query(&service, "access", position(&service, "search-licences:"));
    let alone = service_query(SERVICE, "access", position(SERVICE, "search-licences:"));
    assert_eq!(result["facts"], alone["facts"], "{}", result["coverage"]);
    assert_eq!(result["coverage"], alone["coverage"]);
    let target = json!({"target":{"product":"breg","service":"app/service.yaml",
        "instance":"licences","project":"licences/registry.yaml","container":"licence",
        "kind":"field","key":"holder-name"}});
    let result = service_query(&service, "definition", target);
    assert_eq!(count(&result, "locations"), 1, "{}", result["coverage"]);
}

#[test]
fn a_register_with_more_lines_than_the_grammar_counts_names_the_limit() {
    let split = REGISTER.replace(
        "accessProfiles:\n",
        &format!("{}accessProfiles:\n", "\n".repeat(33_000)),
    );
    let result = query(
        "registry.yaml",
        &[("registry.yaml", &split)],
        "access",
        json!({"target":{"product":"breg","project":"registry.yaml",
            "kind":"access-profile","key":"public-search"}}),
    );
    assert_eq!(result["coverage"]["reasons"], json!(["limit"]));
}

const OFFICE: &str = "apiVersion: id.registrystack.org/formats/casework/project/v1
kind: CaseworkProject
project: {id: intake, version: '1'}
queues: {triage: {label: Triage}}
accessProfiles: {staff: {principalClaim: sub, requiredScopes: [casework:staff], actsAs: staff}}
reviewPolicies: {}
";

/// A register beside named Casework projects. The only one is reached by the
/// product name, each of several by its project ID.
fn offices(names: &[&str]) -> String {
    let projects = names
        .iter()
        .map(|name| format!("{name}: {{path: ../{name}}}"))
        .collect::<Vec<_>>()
        .join(", ");
    let product = if names.len() == 1 {
        "casework"
    } else {
        names[0]
    };
    format!(
        "apiVersion: id.registrystack.org/formats/rstack/service/v1alpha1
kind: RStackService
service: {{manifest: manifest.yaml, publicService: search-licences}}
products:
  breg: {{projects: {{licences: {{path: ../licences}}}}}}
  casework: {{projects: {{{projects}}}}}
roles:
  public-searcher:
    actorKind: service
    accessProfiles: {{breg: [public-search]}}
  clerk:
    actorKind: human
    accessProfiles: {{{product}: [staff]}}
functions:
  inbox:
    callers: {{page: {{roles: [clerk]}}}}
    asCaller: [{product}]
  search-licences:
    callers: {{public: {{}}}}
    asService: {{role: public-searcher, products: [licences]}}
"
    )
}

fn office_query(service: &str, operation: &str, selector: Value) -> Value {
    query(
        "app/service.yaml",
        &[
            ("app/service.yaml", service),
            ("licences/registry.yaml", REGISTER),
            ("north-office/casework.yaml", OFFICE),
            ("south-office/casework.yaml", OFFICE),
            ("app/functions/inbox/index.ts", "read();\n"),
            ("app/functions/search-licences/index.ts", ""),
        ],
        operation,
        selector,
    )
}

const OFFICES: [&[&str]; 2] = [&["north-office"], &["north-office", "south-office"]];

#[test]
fn named_casework_projects_leave_the_rest_of_the_service_answerable() {
    for names in OFFICES {
        let service = offices(names);
        for selector in [
            position(&service, "search-licences:"),
            native_target("access-profile", "public-search"),
        ] {
            let result = office_query(&service, "access", selector);
            assert_eq!(count(&result, "facts"), 1, "{names:?} {result}");
            assert_eq!(result["facts"][0]["function"], "search-licences");
        }
        let symbols = office_query(&service, "symbols", json!({}));
        let declared = symbols["locations"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|l| l["target"]["product"] == "service")
            .map(|l| l["target"]["key"].as_str().unwrap())
            .collect::<Vec<_>>();
        for name in ["inbox", "search-licences"].iter().chain(names) {
            assert!(declared.contains(name), "{name} {symbols}");
        }
    }
}

#[test]
fn access_names_each_reached_product_that_is_not_analysed() {
    for names in OFFICES {
        let service = offices(names);
        for operation in ["access", "impact"] {
            for (target, unread) in [
                (service_target("function", "inbox"), true),
                (service_target("role", "clerk"), true),
                (service_target("binding", "north-office"), true),
                (service_target("function", "search-licences"), false),
                (service_target("role", "public-searcher"), false),
            ] {
                let result = office_query(&service, operation, target.clone());
                let reasons = result["coverage"]["reasons"].as_array().unwrap();
                assert_eq!(
                    reasons.contains(&json!("casework-access-not-analysed")),
                    unread,
                    "{operation} {target} {result}"
                );
                if unread {
                    assert_eq!(result["coverage"]["status"], "partial", "{result}");
                    assert_eq!(count(&result, "facts"), 0, "{result}");
                }
            }
        }
    }
}

#[test]
fn a_role_leads_to_the_casework_profile_it_carries() {
    for names in OFFICES {
        let service = offices(names);
        let profile = json!({"target":{"product":"casework","service":"app/service.yaml",
            "instance":"north-office","project":"north-office/casework.yaml",
            "kind":"access-profile","key":"staff"}});
        let row = service.lines().position(|l| l.contains("[staff]")).unwrap();
        for selector in [position(&service, "staff]"), profile.clone()] {
            let definition = office_query(&service, "definition", selector.clone());
            assert_eq!(definition["target"], profile["target"], "{definition}");
            assert_eq!(count(&definition, "locations"), 1, "{definition}");
            assert_eq!(
                definition["locations"][0]["file"],
                "north-office/casework.yaml"
            );

            let uses = office_query(&service, "references", selector.clone());
            assert_eq!(count(&uses, "locations"), 1, "{names:?} {uses}");
            assert_eq!(uses["locations"][0]["file"], "app/service.yaml");
            assert_eq!(uses["locations"][0]["range"]["start"]["line"], row);
        }
        for operation in ["access", "impact"] {
            let result = office_query(&service, operation, position(&service, "staff]"));
            assert_eq!(result["coverage"]["status"], "unavailable", "{result}");
            assert_eq!(
                result["coverage"]["reasons"],
                json!(["casework-access-not-analysed"])
            );
        }
    }
}

#[test]
fn a_function_names_the_casework_project_it_reaches() {
    for names in OFFICES {
        let service = offices(names);
        let office = office_query(
            &service,
            "references",
            service_target("binding", "north-office"),
        );
        let uses = office["locations"].as_array().unwrap();
        // The path of the project and the product the Function lists.
        assert_eq!(uses.len(), 2, "{names:?} {office}");
        let line = service
            .lines()
            .position(|l| l.contains("asCaller"))
            .unwrap();
        assert!(uses.iter().any(|l| l["range"]["start"]["line"] == line));

        let queue = |name: &str| {
            office_query(
                &service,
                "references",
                json!({"target":{"product":"casework","service":"app/service.yaml",
                    "instance":name,"project":format!("{name}/casework.yaml"),
                    "kind":"queue","key":"triage"}}),
            )
        };
        for name in names {
            let result = queue(name);
            assert_eq!(result["target"]["key"], "triage", "{result}");
            let reached = *name == "north-office";
            assert_eq!(
                result["coverage"]["reasons"]
                    .as_array()
                    .unwrap()
                    .contains(&json!("code-not-analysed")),
                reached,
                "{name} {result}"
            );
        }
    }
}
