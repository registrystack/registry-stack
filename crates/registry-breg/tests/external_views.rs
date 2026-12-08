// SPDX-License-Identifier: Apache-2.0

use registry_breg::contract::parse_project_yaml;
use registry_breg::{compile_project, CompileProfile};

const PROJECT: &str = r#"
apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project:
  id: linked-example
  version: "1"
  defaultLanguage: en
  canonicalBaseIri: https://registry.example.test
datasets: {local-records: {}}
recordTypes:
  local-record:
    primaryDataset: local-records
    route: local-records
    mutationMode: mutable
    classification: internal
    fields:
      - {id: subject-key, type: string, maximumLength: 32, classification: internal}
      - {id: local-title, type: string, maximumLength: 120, classification: internal}
externalRecordTypes:
  external-subject:
    authority: urn:example:source
    identifierScheme: urn:example:subject-key
    label: External subject
    description: Source records linked by subject key.
    titleField: label
    fields:
      - {id: label, type: string, classification: internal}
      - {id: code, type: integer, classification: restricted}
externalProjections:
  approved-subjects:
    recordType: external-subject
    sourceRoute: subjects-by-key
    sourceRouteVersion: "1"
    purpose: local-consultation
    scope: approved-subjects
    mode: indexed
    cardinality: one
    cacheTtlSeconds: 600
    fields: [label, code]
externalViews:
  local-with-subject:
    recordType: local-record
    links:
      - id: subject
        projection: approved-subjects
        fromField: subject-key
accessProfiles:
  reader:
    principalClaim: registry_principal
    requiredScopes: [registry.read]
    requiredPurposes: [local-consultation]
    permissions:
      records:
        - recordType: local-record
          operations: [get, list]
          readableFields: [local-title]
          rowBoundaries: unrestricted
      externalViews:
        - view: local-with-subject
          links:
            - link: subject
              readableFields: [label]
              filterableFields: [label]
"#;

fn compile(source: &str) -> Result<registry_breg::CompiledRegistry, registry_breg::CompileFailure> {
    let project = parse_project_yaml(source.as_bytes()).expect("external views parse");
    compile_project(&project, &[], CompileProfile::Authoring)
}

fn live_project() -> String {
    PROJECT
        .replace("mode: indexed", "mode: live")
        .replace("    cacheTtlSeconds: 600\n", "")
        .replace("              filterableFields: [label]\n", "")
}

fn rejects(source: &str, expected: &str) {
    let refusal = compile(source).expect_err("invalid external authoring is refused");
    assert!(
        refusal.diagnostics().iter().any(|d| d.code == expected),
        "expected {expected}: {refusal:?}"
    );
}

#[test]
fn external_views_are_compiled_separately_from_owned_fields_and_permissions() {
    let registry = compile(PROJECT).expect("an explicitly granted external view compiles");
    let external = registry.external_views();
    let view = &external.views["local-with-subject"];
    let grant = &external.grants["reader"]["local-with-subject"].links[0];
    assert_eq!(view.links[0].from_field.as_str(), "subject-key");
    assert_eq!(
        grant
            .readable_fields
            .iter()
            .map(|id| id.as_str())
            .collect::<Vec<_>>(),
        ["label"]
    );
    assert!(!registry.entities()["local-record"]
        .fields
        .contains_key("label"));
    let artifact = registry
        .artifacts()
        .get("compiled/external-views.json")
        .expect("external view artifact");
    let compiled: serde_json::Value = serde_json::from_slice(&artifact.bytes).unwrap();
    assert_eq!(
        compiled["recordTypes"]["external-subject"]["display"],
        serde_json::json!({"label":"External subject",
            "description":"Source records linked by subject key.","titleField":"label"})
    );
    let decoded: registry_breg::external_views::CompiledExternalViews =
        serde_json::from_value(compiled).expect("the released external views shape decodes");
    assert_eq!(&decoded, external);
    let inspection = registry_breg::artifacts::inspect_external_views(external);
    let record = &inspection["recordTypes"]["external-subject"];
    assert_eq!(record["label"], "External subject");
    assert_eq!(record["titleField"], "label");
    assert!(record.get("display").is_none());
}

#[cfg(feature = "runtime")]
#[test]
fn external_record_presentation_is_ignored_by_behavior_comparison() {
    let initial = compile(PROJECT).unwrap();
    let relabeled = compile(
        &PROJECT
            .replace("label: External subject", "label: Linked subject")
            .replace(
                "description: Source records linked by subject key.",
                "description: Read-only subject records.",
            )
            .replace("titleField: label", "titleField: code"),
    )
    .unwrap();
    assert_eq!(initial.routes(), relabeled.routes());
    assert_eq!(initial.access(), relabeled.access());
    assert!(
        registry_breg::package::compiled_registry_change_set(&initial, &relabeled, "previous")
            .changes
            .is_empty()
    );
}

#[test]
fn both_external_projection_modes_require_explicit_readable_fields() {
    let indexed = PROJECT.to_owned();
    for source in [indexed, live_project()] {
        compile(&source).expect("an explicit external field list compiles");
        let ceiling = source.replace(
            "readableFields: [label]",
            "readableFields: {upToClassification: internal}",
        );
        let error =
            parse_project_yaml(ceiling.as_bytes()).expect_err("external ceiling is refused");
        assert!(
            error.diagnostics().iter().any(|diagnostic| {
                diagnostic.code == "config.invalid-type"
                    && diagnostic.path
                        == "project.accessProfiles.reader.permissions.externalViews[0].links[0].readableFields"
            }),
            "{error:?}"
        );
    }
}

#[cfg(all(feature = "runtime", feature = "tooling"))]
#[test]
fn predecessor_catalog_excludes_a_successor_only_projection_store() {
    use registry_breg::package::CompiledRegistryMigrationBaseline;
    use registry_breg::postgres::ExpectedManagedCatalog;

    let predecessor = compile(&live_project()).expect("the live projection compiles");
    let successor = compile(PROJECT).expect("the indexed projection compiles");
    let baseline = CompiledRegistryMigrationBaseline::from_compiled("fixture", &predecessor);
    let predecessor_catalog = ExpectedManagedCatalog::compiled(&predecessor);
    assert_ne!(
        ExpectedManagedCatalog::compiled(&successor),
        predecessor_catalog
    );

    let reconstructed = successor.with_migration_baseline_schema(&baseline);
    assert_eq!(
        ExpectedManagedCatalog::compiled(&reconstructed),
        predecessor_catalog
    );
}

#[test]
fn query_grant_cannot_use_a_hidden_external_field() {
    rejects(
        &PROJECT.replace("filterableFields: [label]", "filterableFields: [code]"),
        "breg.external-view.processing-wider-than-read",
    );
}

#[test]
fn live_projection_cannot_have_a_cache_or_query_grant() {
    let live = PROJECT.replace("mode: indexed", "mode: live");
    rejects(&live, "breg.external-view.live-cache");
    rejects(
        &live.replace("    cacheTtlSeconds: 600\n", ""),
        "breg.external-view.live-query",
    );
}

#[test]
fn refresh_requires_a_separate_scoped_service_profile() {
    let source = PROJECT.replace(
        "    permissions:\n      records:",
        "    permissions:\n      refreshExternalProjections: [approved-subjects]\n      records:",
    );
    rejects(&source, "breg.external-view.refresh-service-profile");
}

#[test]
fn a_refresh_grant_outside_the_rule_names_the_rule_and_its_fix() {
    // A scoped service profile that may Get the root but not List it.
    let source = PROJECT.replace(
        "accessProfiles:\n",
        "accessProfiles:
  refresher:
    actorKind: service
    requesterClients: [refresh-worker]
    principalClaim: registry_principal
    requiredScopes: [registry.refresh]
    requiredPurposes: [local-consultation]
    permissions:
      records:
        - {recordType: local-record, operations: [get], readableFields: [local-title], rowBoundaries: unrestricted}
      refreshExternalProjections: [approved-subjects]
",
    );
    let refusal = compile(&source).expect_err("a refresh grant without root List is refused");
    let diagnostic = refusal
        .diagnostics()
        .iter()
        .find(|d| d.code == "breg.external-view.invalid-refresh-grant")
        .unwrap_or_else(|| panic!("{refusal:?}"));
    for rule in ["indexed", "requiredPurposes", "List", "link's projection"] {
        assert!(
            diagnostic.message.contains(rule),
            "{rule}: {}",
            diagnostic.message
        );
    }
    assert!(!diagnostic.message.contains("related collection"));
}

#[test]
fn external_view_cannot_bypass_a_local_record_permission() {
    let source = PROJECT.replace("operations: [get, list]", "operations: [list]");
    rejects(&source, "breg.external-view.root-read-missing");
}

#[test]
fn external_openapi_uses_named_view_and_field_grants() {
    let registry = compile(PROJECT).expect("authorised view fixture compiles");
    let document: serde_json::Value = serde_json::from_slice(
        &registry
            .artifacts()
            .get("generated/openapi.json")
            .unwrap()
            .bytes,
    )
    .unwrap();
    let operation =
        &document["paths"]["/v1/external-views/local-with-subject/subject/records"]["get"];
    let schema = &operation["responses"]["200"]["content"]["application/json"]["schema"];
    let fields = &schema["properties"]["records"]["items"]["properties"]["fields"]["properties"];
    assert_eq!(fields["label"]["type"], "string");
    assert!(fields.get("code").is_none());
    assert!(schema["properties"].get("count").is_none());
}

#[test]
fn the_field_a_view_links_from_is_marked_on_its_root_entity() {
    let registry = compile(PROJECT).expect("an explicitly granted external view compiles");
    let entity = &registry.entities()["local-record"];
    assert_eq!(
        entity
            .external_link_fields
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>(),
        ["subject-key"],
        "only the linked field carries the link-key rule"
    );
}

#[test]
fn refresh_link_gets_a_managed_index_matching_its_row_policy() {
    let source = format!(
        "{PROJECT}\n{}",
        r#"  refresh:
    principalClaim: registry_principal
    actorKind: service
    requesterClients: [refresh-worker]
    requiredScopes: [registry.refresh]
    requiredPurposes: [local-consultation]
    permissions:
      records:
        - recordType: local-record
          operations: [list]
          rowBoundaries:
            - {field: local-title, claim: zone, operator: equals}
      refreshExternalProjections: [approved-subjects]"#
    );
    let registry = compile(&source).expect("a scoped refresh profile compiles");
    let entity = &registry.entities()["local-record"];
    let managed = entity
        .indexes
        .iter()
        .find(|(id, _)| id.starts_with("external-link:"))
        .expect("refresh link has a compiler-owned index");
    assert_eq!(
        managed.1.iter().map(String::as_str).collect::<Vec<_>>(),
        ["subject-key", "local-title"]
    );
    let statement = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == format!("entity.local-record.index.{}", managed.0))
        .expect("managed index is emitted in reviewed DDL");
    assert!(statement.sql.contains("record_id"));
}

#[test]
fn refresh_link_row_policy_on_canonical_id_uses_the_physical_record_id() {
    let source = format!(
        "{PROJECT}\n{}",
        r#"  refresh:
    principalClaim: registry_principal
    actorKind: service
    requesterClients: [refresh-worker]
    requiredScopes: [registry.refresh]
    requiredPurposes: [local-consultation]
    permissions:
      records:
        - recordType: local-record
          operations: [list]
          rowBoundaries:
            - {field: id, claim: record_ids, operator: in}
      refreshExternalProjections: [approved-subjects]"#
    );
    let registry = compile(&source).expect("a refresh policy bounded by canonical id compiles");
    let entity = &registry.entities()["local-record"];
    let managed = entity
        .indexes
        .iter()
        .find(|(id, _)| id.starts_with("external-link:"))
        .expect("refresh link has a compiler-owned index");
    assert_eq!(
        managed.1.iter().map(String::as_str).collect::<Vec<_>>(),
        ["subject-key"],
        "canonical id is supplied by the physical index suffix"
    );
    let statement = registry
        .ddl()
        .statements
        .iter()
        .find(|statement| statement.id == format!("entity.local-record.index.{}", managed.0))
        .expect("managed index is emitted in reviewed DDL");
    assert_eq!(statement.sql.matches("record_id").count(), 1);
}

fn rejects_at(source: &str, code: &str, path: &str) {
    let refusal = compile(source).expect_err("invalid external authoring is refused");
    assert!(
        refusal
            .diagnostics()
            .iter()
            .any(|d| d.code == code && d.path == path),
        "expected {code} at {path}: {refusal:?}"
    );
}

#[test]
fn selector_scheme_is_refused_on_a_cardinality_one_projection() {
    rejects_at(
        &PROJECT.replace(
            "    cardinality: one\n",
            "    cardinality: one\n    selectorScheme: urn:example:other-key\n",
        ),
        "breg.external-view.selector-scheme",
        "/externalProjections/approved-subjects/selectorScheme",
    );
}

#[test]
fn selector_scheme_is_required_on_a_cardinality_many_projection() {
    rejects_at(
        &PROJECT.replace("cardinality: one", "cardinality: many"),
        "breg.external-view.selector-scheme",
        "/externalProjections/approved-subjects/selectorScheme",
    );
}

#[test]
fn one_local_field_cannot_link_projections_with_different_selector_schemes() {
    let second_projection = r#"  other-subjects:
    recordType: external-subject
    sourceRoute: subjects-by-other-key
    sourceRouteVersion: "1"
    purpose: local-consultation
    scope: other-subjects
    selectorScheme: urn:example:other-key
    mode: live
    cardinality: many
    fields: [label]
externalViews:
"#;
    let source = PROJECT
        .replace("\nexternalViews:\n", &format!("\n{second_projection}"))
        .replace(
            "        fromField: subject-key\n",
            "        fromField: subject-key\n      - id: other\n        projection: other-subjects\n        fromField: subject-key\n",
        );
    rejects_at(
        &source,
        "breg.external-view.selector-scheme-conflict",
        "/externalViews/local-with-subject/links/1/fromField",
    );
}

#[test]
fn a_projection_names_its_source_operation_with_source_route_and_version() {
    let registry =
        compile(&PROJECT.replace("sourceRouteVersion: \"1\"", "sourceRouteVersion: \"7\""))
            .expect("the project compiles");
    let projection = &registry.external_views().projections["approved-subjects"];
    assert_eq!(projection.operation.as_str(), "subjects-by-key");
    assert_eq!(projection.operation_version.as_str(), "7");
}

#[test]
fn links_and_labels_take_their_scheme_and_fields_from_the_projection() {
    let project = parse_project_yaml(include_bytes!(
        "../../../products/breg/examples/external-views/registry.yaml"
    ))
    .expect("the example parses");
    let registry =
        compile_project(&project, &[], CompileProfile::Authoring).expect("the example compiles");
    let external = registry.external_views();
    let link = &external.views["business-holdings-indexed"].links[0];
    let holdings = &external.projections[link.projection.as_str()];
    assert_eq!(link.identifier_scheme, holdings.selector_scheme);
    assert_eq!(
        link.identifier_scheme.as_str(),
        "urn:example:business-number"
    );
    assert_eq!(link.fields, holdings.fields);
    let label = link.label.as_ref().expect("the link carries a label");
    let person = &external.projections[label.projection.as_str()];
    assert_eq!(label.identifier_scheme, person.selector_scheme);
    assert_eq!(
        label.identifier_scheme.as_str(),
        "urn:example:person-number"
    );
    assert_eq!(label.fields, person.fields);
}
