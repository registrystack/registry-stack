// SPDX-License-Identifier: Apache-2.0
//! Native BReg authoring navigation against the maintained compiler fixtures.
mod support;

use registry_language_server::{ProductKind, ProjectIndex};
use serde_json::json;
use std::{fs, path::PathBuf};
use support::{
    file,
    lsp::{uri, LspSession},
    EvidenceProject as Project,
};

fn fixture(name: &str) -> String {
    fs::read_to_string(
        PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../products/breg/examples")
            .join(name),
    )
    .unwrap()
}

fn facility() -> Project {
    let mut source = fixture("facility/registry.yaml");
    for (before, after) in [
        (
            "source: plans/correct-address.rhai",
            "source: <|source|>plans/correct-address.rhai",
        ),
        (
            "actionPlan: correct-address-plan",
            "actionPlan: <|function|>correct-address-plan",
        ),
        (
            "typeRef: address-line",
            "typeRef: <|value-type|>address-line",
        ),
        (
            "            facility:\n              fromEffect: facility",
            "            facility:\n              fromEffect: <|effect|>facility",
        ),
        (
            "            facility-code:\n              fromInput: facility-code",
            "            <|set-field|>facility-code:\n              fromInput: <|input|>facility-code",
        ),
        (
            "              - field: status\n                equals: active",
            "              - field: <|guard-field|>status\n                equals: active",
        ),
        (
            "              field: address-line",
            "              field: <|context-field|>address-line",
        ),
        ("authority: casework", "authority: <|authority|>casework"),
        (
            "fields: [address-line, city, postal-code]",
            "fields: [<|write-field|>address-line, city, postal-code]",
        ),
        (
            "results: [facility, assignment]",
            "results: [<|result|>facility, assignment]",
        ),
        (
            "readableInputs: [facility, address-line, city, postal-code]",
            "readableInputs: [<|read-input|>facility, address-line, city, postal-code]",
        ),
        (
            "readableAttachments: [supporting-document]",
            "readableAttachments: [<|attachment|>supporting-document]",
        ),
        (
            "readableContextFields: [facilityId,",
            "readableContextFields: [<|context|>facilityId,",
        ),
    ] {
        assert!(
            source.contains(before),
            "canonical fixture changed: {before}"
        );
        source = source.replacen(before, after, 1);
    }
    Project::new(&[
        file("registry.yaml", &source),
        file(
            "plans/correct-address.rhai",
            &fixture("facility/plans/correct-address.rhai"),
        ),
    ])
}

#[test]
fn minimal_and_facility_have_coherent_native_symbols_and_no_missing_edges() {
    for project in [
        Project::new(&[file("registry.yaml", &fixture("minimal/registry.yaml"))]),
        facility(),
    ] {
        let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
        assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
        assert!(index.symbols().iter().any(|symbol| symbol.name == "name"));
        assert!(index.symbols().iter().any(|symbol| symbol.name == "id"));
    }
}

#[test]
fn facility_plans_proposal_grants_and_guards_navigate_and_complete_in_scope() {
    let project = facility();
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    let path = project.path("registry.yaml");
    for (cursor, expected) in [
        ("function", "correct-address-plan"),
        ("value-type", "address-line"),
        ("effect", "facility"),
        ("set-field", "facility-code"),
        ("input", "facility-code"),
        ("guard-field", "status"),
        ("context-field", "address-line"),
        ("write-field", "address-line"),
        ("authority", "casework"),
        ("result", "facility"),
        ("read-input", "facility"),
        ("attachment", "supporting-document"),
        ("context", "facilityId"),
    ] {
        let position = project.cursor("registry.yaml", cursor);
        let definitions = index.definitions_at(&path, position);
        assert_eq!(definitions.len(), 1, "{cursor}: {definitions:?}");
        assert_eq!(definitions[0].path, path);
        assert!(index.hover_at(&path, position).is_some(), "{cursor}");
        let candidates = index.completions_at(&path, position);
        assert!(
            candidates.iter().any(|item| item.label == expected),
            "{cursor}: {candidates:?}"
        );
        if ["set-field", "guard-field", "context-field", "write-field"].contains(&cursor) {
            assert!(
                !candidates.iter().any(|item| item.label == "email"),
                "other record field leaked into {cursor}"
            );
        }
        if cursor == "read-input" {
            assert!(
                !candidates.iter().any(|item| item.label == "operator"),
                "other Action input leaked"
            );
        }
    }
    assert_eq!(
        index.definitions_at(&path, project.cursor("registry.yaml", "source"))[0].path,
        project.path("plans/correct-address.rhai")
    );
}

#[test]
fn record_title_field_navigates_within_its_record_type() {
    let project = Project::new(&[file(
        "registry.yaml",
        r#"apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: title-fields}
recordTypes:
  person:
    titleField: <|title|>name
    fields: [{id: <|field|>name, type: string}]
  unrelated:
    fields: [{id: other-name, type: string}]
"#,
    )]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let path = project.path("registry.yaml");
    let position = project.cursor("registry.yaml", "title");
    let field = project.cursor("registry.yaml", "field");
    let definitions = index.definitions_at(&path, position);
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(definitions[0].range.start, field);
    let references = index.references_at(&path, field, false);
    assert_eq!(references.len(), 1, "{references:?}");
    assert_eq!(references[0].range.start, position);
    let candidates = index.completions_at(&path, position);
    assert!(candidates.iter().any(|item| item.label == "name"));
    assert!(!candidates.iter().any(|item| item.label == "other-name"));
}

#[test]
fn generated_identifier_scopes_navigate_and_complete_within_the_record_type() {
    let project = Project::new(&[file(
        "registry.yaml",
        "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nproject: {id: generated-identifiers}\nrecordTypes:\n  application:\n    fields:\n      - {id: <|field|>jurisdiction, type: string}\n      - id: number\n        type: string\n        generate: {type: sequence, minimumDigits: 4, scope: [<|scope|>jurisdiction]}\n  unrelated:\n    fields: [{id: other-scope, type: string}]\n",
    )]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let path = project.path("registry.yaml");
    let position = project.cursor("registry.yaml", "scope");
    let definitions = index.definitions_at(&path, position);
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(
        definitions[0].range.start,
        project.cursor("registry.yaml", "field")
    );
    assert!(index.hover_at(&path, position).is_some());
    let candidates = index.completions_at(&path, position);
    assert!(candidates.iter().any(|item| item.label == "jurisdiction"));
    assert!(!candidates.iter().any(|item| item.label == "other-scope"));
}

#[test]
fn manifest_competent_authority_navigates_and_completes_to_declared_authorities() {
    let project = Project::new(&[file(
        "registry.yaml",
        "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nproject: {id: authorities}\nmanifestProjection:\n  authorities:\n    - {id: registry-authority, name: Registry Authority}\n    - {id: <|authority|>service-agency, name: Service Agency}\n  publicServices:\n    - {id: registry-service, title: Registry service, competentAuthority: <|competent|>service-agency}\n",
    )]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let path = project.path("registry.yaml");
    let position = project.cursor("registry.yaml", "competent");
    let definitions = index.definitions_at(&path, position);
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(
        definitions[0].range.start,
        project.cursor("registry.yaml", "authority")
    );
    assert!(index.hover_at(&path, position).is_some());
    let candidates = index.completions_at(&path, position);
    for expected in ["registry-authority", "service-agency"] {
        assert!(
            candidates.iter().any(|item| item.label == expected),
            "{expected}: {candidates:?}"
        );
    }
}

#[test]
fn module_extension_generated_identifier_scopes_use_the_extended_record_type() {
    let project = Project::new(&[
        file(
            "registry.yaml",
            "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nproject: {id: generated-identifiers}\nmodules: {core: {}, identifiers: {}}\n",
        ),
        file(
            "modules/core/module.yaml",
            "kind: BRegModule\nid: core\nrecordTypes:\n  application:\n    fields: [{id: <|field|>jurisdiction, type: string}]\n  unrelated:\n    fields: [{id: other-scope, type: string}]\n",
        ),
        file(
            "modules/identifiers/module.yaml",
            "kind: BRegModule\nid: identifiers\ndependencies: [core]\nextendRecordTypes:\n  application:\n    fields:\n      - id: number\n        type: string\n        generate: {type: sequence, minimumDigits: 4, scope: [<|scope|>jurisdiction]}\n      - id: broken-number\n        type: string\n        generate: {type: sequence, minimumDigits: 4, scope: [<|missing|>missing-scope]}\n",
        ),
    ]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    let extension = project.path("modules/identifiers/module.yaml");
    let position = project.cursor("modules/identifiers/module.yaml", "scope");
    let definitions = index.definitions_at(&extension, position);
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(
        definitions[0].range.start,
        project.cursor("modules/core/module.yaml", "field")
    );
    assert!(index.hover_at(&extension, position).is_some());
    let candidates = index.completions_at(&extension, position);
    assert!(candidates.iter().any(|item| item.label == "jurisdiction"));
    assert!(!candidates.iter().any(|item| item.label == "other-scope"));
    assert!(index.diagnostics().iter().any(|diagnostic| {
        diagnostic.path == extension
            && diagnostic.range.start
                == project.cursor("modules/identifiers/module.yaml", "missing")
            && diagnostic.message.contains("missing-scope")
    }));
}

#[test]
fn lookup_fields_and_permission_selectors_resolve_within_their_record_type() {
    let registry = "registry.yaml";
    let module = "modules/extra/module.yaml";
    let project = Project::new(&[
        file(
            registry,
            "apiVersion: id.registrystack.org/formats/breg/project/v1
kind: BRegProject
project: {id: lookup-index}
modules: {extra: {}}
recordTypes:
  item:
    fields: [{id: <|field|>code, type: string}]
    lookups: [{id: <|base|>by-code, fields: [code]}]
    accessProfiles:
      inline:
        lookups: [{selector: <|inline|>by-code}]
  other:
    lookups: [{id: by-other-code, fields: []}]
accessProfiles:
  reader:
    permissions:
      records:
        - recordType: item
          lookups:
            - {selector: <|project-permission|>by-extra}
            - {selector: <|wrong-scope|>by-other-code}
",
        ),
        file(
            module,
            "apiVersion: id.registrystack.org/formats/breg/module/v1
kind: BRegModule
id: extra
extendRecordTypes:
  item:
    lookups: [{id: <|extension|>by-extra, fields: [<|extension-field|>code]}]
    accessProfiles:
      reader:
        lookups: [{selector: <|extension-permission|>by-code}]
",
        ),
    ]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    for (source, usage, target, declaration) in [
        (registry, "inline", registry, "base"),
        (registry, "project-permission", module, "extension"),
        (module, "extension-field", registry, "field"),
        (module, "extension-permission", registry, "base"),
    ] {
        let definitions =
            index.definitions_at(&project.path(source), project.cursor(source, usage));
        assert_eq!(definitions.len(), 1, "{usage}: {definitions:?}");
        assert_eq!(definitions[0].path, project.path(target));
        assert_eq!(
            definitions[0].range.start,
            project.cursor(target, declaration)
        );
    }

    let position = project.cursor(registry, "project-permission");
    let candidates = index.completions_at(&project.path(registry), position);
    assert!(candidates.iter().any(|item| item.label == "by-code"));
    assert!(candidates.iter().any(|item| item.label == "by-extra"));
    assert!(!candidates.iter().any(|item| item.label == "by-other-code"));
    assert!(index.diagnostics().iter().any(|diagnostic| {
        diagnostic.path == project.path(registry)
            && diagnostic.range.start == project.cursor(registry, "wrong-scope")
            && diagnostic.message.contains("BReg lookup")
    }));
}

#[test]
fn manifest_competent_authority_reports_an_unresolved_reference() {
    let project = Project::new(&[file(
        "registry.yaml",
        "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nproject: {id: authorities}\nmanifestProjection:\n  authorities:\n    - {id: registry-authority, name: Registry Authority}\n  publicServices:\n    - {id: registry-service, title: Registry service, competentAuthority: <|missing|>service-agency}\n",
    )]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    let path = project.path("registry.yaml");
    assert!(
        index.diagnostics().iter().any(|diagnostic| {
            diagnostic.path == path
                && diagnostic.range.start == project.cursor("registry.yaml", "missing")
                && diagnostic.message.contains("service-agency")
        }),
        "{:?}",
        index.diagnostics()
    );
}

#[test]
fn public_services_report_duplicate_ids_at_both_declarations() {
    let project = Project::new(&[file(
        "registry.yaml",
        "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nproject: {id: services}\nmanifestProjection:\n  publicServices:\n    - {id: <|first|>registry-service, title: First service}\n    - {id: <|second|>registry-service, title: Second service}\n",
    )]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    let path = project.path("registry.yaml");
    for declaration in ["first", "second"] {
        assert!(
            index.diagnostics().iter().any(|diagnostic| {
                diagnostic.path == path
                    && diagnostic.range.start == project.cursor("registry.yaml", declaration)
                    && diagnostic.code.as_deref() == Some("breg/duplicate")
                    && diagnostic
                        .message
                        .contains("Duplicate BReg public service definition 'registry-service'")
            }),
            "{:?}",
            index.diagnostics()
        );
    }
}

#[tokio::test]
async fn canonical_function_reference_changes_are_visible_through_lsp() {
    let project = facility();
    let path = project.path("registry.yaml");
    let source = fs::read_to_string(&path).unwrap();
    let mut session = LspSession::start();
    session.initialize(project.root()).await;
    session.open(&path, &source, 1).await;
    let params = json!({"textDocument":{"uri":uri(&path)},"position":project.cursor("registry.yaml", "function")});
    assert_eq!(
        session
            .request("textDocument/definition", params.clone())
            .await
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert!(
        session.request("textDocument/completion", params).await["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|item| item["label"] == "correct-address-plan")
    );
    let edited = source.replace(
        "actionPlan: correct-address-plan",
        "actionPlan: missing-plan",
    );
    session.notify("textDocument/didChange", json!({"textDocument":{"uri":uri(&path),"version":2},"contentChanges":[{"text":edited}]})).await;
    assert!(session
        .published_diagnostics(&path)
        .unwrap()
        .iter()
        .any(|item| item["message"].as_str().unwrap().contains("missing-plan")));
    session.notify("textDocument/didChange", json!({"textDocument":{"uri":uri(&path),"version":3},"contentChanges":[{"text":source}]})).await;
    assert!(session.published_diagnostics(&path).unwrap().is_empty());
}

#[test]
fn retired_entities_handlers_and_change_request_paths_have_no_editor_fallback() {
    let project = Project::new(&[file("registry.yaml", "kind: BRegProject\nentities: [{id: retired, fields: [{id: old-field}], changeRequest: {planner: {script: old.rhai}}}}\nactions: [{id: old-action, effects: [{id: old-effect}], handler: {script: <|script|>old.rhai}}]\naccessProfiles: {staff: {permissions: {entities: [{entity: <|entity|>retired}]}}}\n"), file("old.rhai", "// retired\n")]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(!index
        .symbols()
        .iter()
        .any(|symbol| ["retired", "old-field", "old-effect"].contains(&symbol.name.as_str())));
    for cursor in ["script", "entity"] {
        let position = project.cursor("registry.yaml", cursor);
        assert!(index
            .definitions_at(&project.path("registry.yaml"), position)
            .is_empty());
        assert!(index
            .completions_at(&project.path("registry.yaml"), position)
            .is_empty());
    }
}

#[test]
fn module_value_types_extensions_functions_and_empty_input_plans_resolve() {
    let project = Project::new(&[
        file("registry.yaml", "kind: BRegProject\nmodules: {core: {}, extra: {}}\naccessProfiles: {staff: {permissions: {actions: [{action: create, results: [<|result|>created]}]}}}\n"),
        file("modules/core/module.yaml", "kind: BRegModule\nid: core\nvalueTypes: {bounded-name: {type: string, maximumLength: 64}}\nrecordTypes: {person: {fields: [{id: name, typeRef: bounded-name}]}}\nactionPlans: {make-person: {source: <|asset|>plans/create.rhai}}\nactions: {create: {execution: {mode: immediate}, plan: {type: scripted, actionPlan: make-person, inputs: [], writes: [{id: <|effect|>created, target: {recordType: person}, fields: [name]}]}}}\n"),
        file("modules/extra/module.yaml", "kind: BRegModule\nid: extra\ndependencies: [core]\nextendRecordTypes: {<|record|>person: {fields: [{id: alias, typeRef: <|type|>bounded-name}]}}\nactions: {update: {execution: {mode: immediate}, inputs: [{id: person, type: reference, target: person}], plan: {type: scripted, actionPlan: <|function|>make-person, inputs: [person], writes: [{id: changed, target: {fromInput: person}, fields: [<|field|>alias]}]}}}\n"),
        file("modules/core/plans/create.rhai", "fn plan(ctx) { #{} }\n"),
    ]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    for cursor in ["record", "type", "function", "field"] {
        let path = project.path("modules/extra/module.yaml");
        assert_eq!(
            index
                .definitions_at(&path, project.cursor("modules/extra/module.yaml", cursor))
                .len(),
            1,
            "{cursor}"
        );
    }
    assert_eq!(
        index.definitions_at(
            &project.path("registry.yaml"),
            project.cursor("registry.yaml", "result")
        )[0]
        .range
        .start,
        project.cursor("modules/core/module.yaml", "effect")
    );
    assert_eq!(
        index.definitions_at(
            &project.path("modules/core/module.yaml"),
            project.cursor("modules/core/module.yaml", "asset")
        )[0]
        .path,
        project.path("modules/core/plans/create.rhai")
    );
}

#[test]
fn access_profile_ids_are_declared_by_their_map_keys() {
    let project = Project::new(&[
        file(
            "registry.yaml",
            "apiVersion: id.registrystack.org/formats/breg/project/v1\nkind: BRegProject\nproject: {id: example}\nmodules: {core: {}}\nmanifestProjection:\n  accessProfile: <|use|>staff\naccessProfiles:\n  <|definition|>staff:\n    permissions:\n      records:\n        - {recordType: person, readableFields: [name]}\n",
        ),
        file(
            "modules/core/module.yaml",
            "apiVersion: id.registrystack.org/formats/breg/module/v1\nkind: BRegModule\nid: core\nrecordTypes:\n  person:\n    fields: [{id: name, type: string}]\n    accessProfiles:\n      <|nested|>reader: {operations: [get]}\n",
        ),
    ]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let path = project.path("registry.yaml");
    let definitions = index.definitions_at(&path, project.cursor("registry.yaml", "use"));
    assert_eq!(definitions.len(), 1, "{definitions:?}");
    assert_eq!(
        definitions[0].range.start,
        project.cursor("registry.yaml", "definition")
    );
    let references =
        index.references_at(&path, project.cursor("registry.yaml", "definition"), false);
    assert!(
        references.iter().any(|reference| reference.path == path
            && reference.range.start == project.cursor("registry.yaml", "use")),
        "{references:?}"
    );
    let module = project.path("modules/core/module.yaml");
    assert!(
        index
            .document_symbols(&module)
            .iter()
            .any(|symbol| symbol.name == "reader"
                && symbol.location.range.start
                    == project.cursor("modules/core/module.yaml", "nested")),
        "{:?}",
        index.document_symbols(&module)
    );
}

#[test]
fn lookup_declarations_extensions_and_permissions_resolve_within_record_type_scope() {
    let project = Project::new(&[
        file(
            "registry.yaml",
            concat!(
                "apiVersion: id.registrystack.org/formats/breg/project/v1\n",
                "kind: BRegProject\n",
                "project: {id: lookups-scope}\n",
                "modules: {extra: {}}\n",
                "recordTypes:\n",
                "  person:\n",
                "    fields: [{id: <|person-field|>code, type: string}]\n",
                "    lookups:\n",
                "      - {id: <|person-lookup|>by-code, fields: [code]}\n",
                "    accessProfiles:\n",
                "      inline-reader:\n",
                "        lookups:\n",
                "          - {selector: <|inline-perm|>by-code, valueOrigin: request}\n",
                "  facility:\n",
                "    fields: [{id: facility-code, type: string}]\n",
                "    lookups:\n",
                "      - {id: <|facility-lookup|>by-code, fields: [facility-code]}\n",
                "      - {id: by-facility-only, fields: [facility-code]}\n",
                "accessProfiles:\n",
                "  person-reader:\n",
                "    permissions:\n",
                "      records:\n",
                "        - recordType: person\n",
                "          lookups:\n",
                "            - {selector: <|person-perm|>by-code, valueOrigin: request}\n",
                "            - {selector: <|person-ext-perm|>by-ext-code, valueOrigin: request}\n",
                "  facility-reader:\n",
                "    permissions:\n",
                "      records:\n",
                "        - recordType: facility\n",
                "          lookups:\n",
                "            - {selector: <|facility-perm|>by-code, valueOrigin: request}\n",
            ),
        ),
        file(
            "modules/extra/module.yaml",
            concat!(
                "apiVersion: id.registrystack.org/formats/breg/module/v1\n",
                "kind: BRegModule\n",
                "id: extra\n",
                "extendRecordTypes:\n",
                "  person:\n",
                "    fields: [{id: <|ext-field|>ext-code, type: string}]\n",
                "    lookups:\n",
                "      - {id: <|ext-lookup|>by-ext-code, fields: [<|ext-lookup-field|>ext-code, <|base-lookup-field|>code]}\n",
                "    accessProfiles:\n",
                "      ext-reader:\n",
                "        lookups:\n",
                "          - {selector: <|ext-ap-lookup|>by-ext-code, valueOrigin: request}\n",
                "          - {selector: <|ext-ap-base-lookup|>by-code, valueOrigin: request}\n",
            ),
        ),
    ]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());

    let registry = project.path("registry.yaml");
    let module = project.path("modules/extra/module.yaml");

    // Project record permissions resolve only within the named recordType.
    let person_perm_defs =
        index.definitions_at(&registry, project.cursor("registry.yaml", "person-perm"));
    assert_eq!(person_perm_defs.len(), 1, "{person_perm_defs:?}");
    assert_eq!(person_perm_defs[0].path, registry);
    assert_eq!(
        person_perm_defs[0].range.start,
        project.cursor("registry.yaml", "person-lookup")
    );

    let facility_perm_defs =
        index.definitions_at(&registry, project.cursor("registry.yaml", "facility-perm"));
    assert_eq!(facility_perm_defs.len(), 1, "{facility_perm_defs:?}");
    assert_eq!(facility_perm_defs[0].path, registry);
    assert_eq!(
        facility_perm_defs[0].range.start,
        project.cursor("registry.yaml", "facility-lookup")
    );

    // Project record permissions resolve module-contributed lookups for the same recordType.
    let ext_perm_defs = index.definitions_at(
        &registry,
        project.cursor("registry.yaml", "person-ext-perm"),
    );
    assert_eq!(ext_perm_defs.len(), 1, "{ext_perm_defs:?}");
    assert_eq!(ext_perm_defs[0].path, module);
    assert_eq!(
        ext_perm_defs[0].range.start,
        project.cursor("modules/extra/module.yaml", "ext-lookup")
    );

    // Inline recordType and extendRecordTypes access profiles stay scoped to their recordType.
    let inline_defs =
        index.definitions_at(&registry, project.cursor("registry.yaml", "inline-perm"));
    assert_eq!(inline_defs.len(), 1, "{inline_defs:?}");
    assert_eq!(
        inline_defs[0].range.start,
        project.cursor("registry.yaml", "person-lookup")
    );
    let ext_ap_defs = index.definitions_at(
        &module,
        project.cursor("modules/extra/module.yaml", "ext-ap-lookup"),
    );
    assert_eq!(ext_ap_defs.len(), 1, "{ext_ap_defs:?}");
    assert_eq!(
        ext_ap_defs[0].range.start,
        project.cursor("modules/extra/module.yaml", "ext-lookup")
    );
    let ext_ap_base_defs = index.definitions_at(
        &module,
        project.cursor("modules/extra/module.yaml", "ext-ap-base-lookup"),
    );
    assert_eq!(ext_ap_base_defs.len(), 1, "{ext_ap_base_defs:?}");
    assert_eq!(ext_ap_base_defs[0].path, registry);
    assert_eq!(
        ext_ap_base_defs[0].range.start,
        project.cursor("registry.yaml", "person-lookup")
    );

    // Extension lookup fields resolve both extension and base fields without leaking other record types.
    let ext_field_defs = index.definitions_at(
        &module,
        project.cursor("modules/extra/module.yaml", "ext-lookup-field"),
    );
    assert_eq!(ext_field_defs.len(), 1, "{ext_field_defs:?}");
    assert_eq!(
        ext_field_defs[0].range.start,
        project.cursor("modules/extra/module.yaml", "ext-field")
    );
    let base_field_defs = index.definitions_at(
        &module,
        project.cursor("modules/extra/module.yaml", "base-lookup-field"),
    );
    assert_eq!(base_field_defs.len(), 1, "{base_field_defs:?}");
    assert_eq!(base_field_defs[0].path, registry);
    assert_eq!(
        base_field_defs[0].range.start,
        project.cursor("registry.yaml", "person-field")
    );
    let ext_field_completions = index.completions_at(
        &module,
        project.cursor("modules/extra/module.yaml", "ext-lookup-field"),
    );
    assert!(ext_field_completions.iter().any(|c| c.label == "ext-code"));
    assert!(ext_field_completions.iter().any(|c| c.label == "code"));
    assert!(!ext_field_completions
        .iter()
        .any(|c| c.label == "facility-code"));

    // References to person's by-code include all three person scopes and exclude facility-reader.
    let person_refs = index.references_at(
        &registry,
        project.cursor("registry.yaml", "person-lookup"),
        false,
    );
    assert_eq!(person_refs.len(), 3, "{person_refs:?}");
    assert!(person_refs.iter().any(|loc| loc.path == registry
        && loc.range.start == project.cursor("registry.yaml", "inline-perm")));
    assert!(person_refs.iter().any(|loc| loc.path == registry
        && loc.range.start == project.cursor("registry.yaml", "person-perm")));
    assert!(person_refs.iter().any(|loc| loc.path == module
        && loc.range.start == project.cursor("modules/extra/module.yaml", "ext-ap-base-lookup")));
    assert!(!person_refs.iter().any(|loc| loc.path == registry
        && loc.range.start == project.cursor("registry.yaml", "facility-perm")));

    // Completions and hover stay scoped to person and use the BReg lookup label.
    let lookup_completions =
        index.completions_at(&registry, project.cursor("registry.yaml", "person-perm"));
    assert!(lookup_completions.iter().any(|c| c.label == "by-code"));
    assert!(lookup_completions.iter().any(|c| c.label == "by-ext-code"));
    assert!(!lookup_completions
        .iter()
        .any(|c| c.label == "by-facility-only"));
    let hover = index
        .hover_at(&registry, project.cursor("registry.yaml", "person-perm"))
        .expect("hover on lookup selector");
    assert!(
        hover.markdown.starts_with("**BReg lookup** `by-code`"),
        "{}",
        hover.markdown
    );
}

#[test]
fn lookup_permission_and_extension_field_references_report_cross_scope_and_unknown_targets() {
    let project = Project::new(&[
        file(
            "registry.yaml",
            concat!(
                "apiVersion: id.registrystack.org/formats/breg/project/v1\n",
                "kind: BRegProject\n",
                "project: {id: lookups-errors}\n",
                "modules: {extra: {}}\n",
                "recordTypes:\n",
                "  person:\n",
                "    fields: [{id: code, type: string}]\n",
                "    lookups: [{id: by-code, fields: [code]}]\n",
                "  facility:\n",
                "    fields: [{id: facility-code, type: string}]\n",
                "    lookups: [{id: by-facility-only, fields: [facility-code]}]\n",
                "accessProfiles:\n",
                "  person-reader:\n",
                "    permissions:\n",
                "      records:\n",
                "        - recordType: person\n",
                "          lookups:\n",
                "            - {selector: <|wrong-scope|>by-facility-only, valueOrigin: request}\n",
                "        - lookups:\n",
                "            - {selector: <|unscoped|>by-code, valueOrigin: request}\n",
            ),
        ),
        file(
            "modules/extra/module.yaml",
            concat!(
                "apiVersion: id.registrystack.org/formats/breg/module/v1\n",
                "kind: BRegModule\n",
                "id: extra\n",
                "extendRecordTypes:\n",
                "  person:\n",
                "    lookups:\n",
                "      - {id: by-bad, fields: [<|wrong-field|>facility-code]}\n",
            ),
        ),
    ]);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    let registry = project.path("registry.yaml");
    let module = project.path("modules/extra/module.yaml");

    assert!(
        index.diagnostics().iter().any(|diagnostic| {
            diagnostic.path == registry
                && diagnostic.range.start == project.cursor("registry.yaml", "wrong-scope")
                && diagnostic.message.contains("BReg lookup")
                && diagnostic.message.contains("by-facility-only")
        }),
        "{:?}",
        index.diagnostics()
    );
    assert!(
        index.diagnostics().iter().any(|diagnostic| {
            diagnostic.path == module
                && diagnostic.range.start
                    == project.cursor("modules/extra/module.yaml", "wrong-field")
                && diagnostic.message.contains("BReg field")
                && diagnostic.message.contains("facility-code")
        }),
        "{:?}",
        index.diagnostics()
    );
    // Without recordType on the permission item, lookup selectors do not fall back to global resolution.
    assert!(index
        .definitions_at(&registry, project.cursor("registry.yaml", "unscoped"))
        .is_empty());
}

#[tokio::test]
async fn empty_reference_slots_offer_scoped_edits_without_inventing_uses() {
    let project = Project::new(&[file(
        "registry.yaml",
        concat!(
            "kind: BRegProject\n",
            "datasets: {index-data: {}}\n",
            "recordTypes:\n",
            "  other: {fields: [{id: unrelated}]}\n",
            "  licence:\n",
            "    fields: [{id: licence-number}, {id: holder-name}]\n",
            "    primaryDataset: <|dataset|>  # empty value\n",
            "    titleField: <|title|>\n",
            "    accessProfiles:\n",
            "      public-search:\n",
            "        filterableFields:\n",
            "          - <|list|>\n",
            "        readableFields: [<|flow|>]\n",
            "        requiredFilters: [{fields: [licence-number]}]\n",
            "        description: <|ordinary|>\n",
        ),
    )]);
    let name = "registry.yaml";
    let path = project.path(name);
    let index = ProjectIndex::load_product(project.root(), ProductKind::Breg).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    let mut session = LspSession::start();
    session.initialize(project.root()).await;
    session
        .open(&path, &fs::read_to_string(&path).unwrap(), 1)
        .await;
    for (mark, expected) in [
        ("dataset", "index-data"),
        ("title", "licence-number"),
        ("list", "holder-name"),
        ("flow", "licence-number"),
    ] {
        let cursor = project.cursor(name, mark);
        let candidates = index.completions_at(&path, cursor);
        assert!(
            candidates.iter().any(|item| item.new_text == expected
                && item.range.start == cursor
                && item.range.end == cursor),
            "{mark}: {candidates:?}"
        );
        assert!(!candidates.iter().any(|item| item.new_text == "unrelated"));
        assert!(index.definitions_at(&path, cursor).is_empty());
        assert!(index.references_at(&path, cursor, false).is_empty());
        let response = session
            .request(
                "textDocument/completion",
                json!({
                    "textDocument": {"uri":uri(&path)}, "position":cursor
                }),
            )
            .await;
        assert!(
            response["items"]
                .as_array()
                .unwrap()
                .iter()
                .any(|item| item["textEdit"]
                    == json!({"newText":expected, "range":{"start":cursor,"end":cursor}})),
            "{response}"
        );
    }
    assert!(index
        .completions_at(&path, project.cursor(name, "ordinary"))
        .is_empty());
}
