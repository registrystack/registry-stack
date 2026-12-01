// SPDX-License-Identifier: Apache-2.0
#[path = "support/normalized.rs"]
mod normalized;
use normalized::*;

use registry_language_server::{EvidenceKind, SymbolKind};
#[test]
fn normalized_project_is_accepted_by_the_shared_reader_and_editor() {
    registry_evidence_authoring::project::read_project(PROJECT, SOURCE.as_bytes()).unwrap();
    let p = Project::new(SOURCE);
    assert!(
        p.index().diagnostics().is_empty(),
        "{:?}",
        p.index().diagnostics()
    );
}
#[test]
fn named_sources_navigate_in_both_directions() {
    let p = Project::new(SOURCE);
    let index = p.index();
    let at = p.at(PROJECT, "person:\n");
    let reference = after(SOURCE, "acquisition: {source: ");
    assert_eq!(
        index.definitions_at(&p.path(PROJECT), reference)[0]
            .range
            .start,
        at
    );
    assert!(index
        .references_at(&p.path(PROJECT), at, false)
        .iter()
        .any(|x| x.range.start == reference));
}
#[test]
fn named_derivations_and_their_assets_navigate() {
    let p = Project::new(SOURCE);
    let index = p.index();
    let derivation = after(SOURCE, "derive: {derivation: ");
    assert_eq!(
        index.definitions_at(&p.path(PROJECT), derivation)[0]
            .range
            .start,
        at(SOURCE, "derive-status: {interface")
    );
    let asset = p.at(PROJECT, DERIVE);
    assert_eq!(
        index.definitions_at(&p.path(PROJECT), asset)[0].path,
        p.path(DERIVE)
    );
    assert_eq!(EvidenceKind::Function.label(), "derivation");
    assert_eq!(EvidenceKind::FunctionFile.label(), "derivation file");
}
#[test]
fn selector_profiles_resolve_subjects_and_source_inputs() {
    let p = Project::new(SOURCE);
    let index = p.index();
    let declared = p.at(PROJECT, "person-by-id:");
    assert_eq!(
        index.references_at(&p.path(PROJECT), declared, false).len(),
        2
    );
}
#[test]
fn release_output_references_resolve_to_definition_owned_outputs() {
    let p = Project::new(SOURCE);
    let index = p.index();
    let release = p.at(DERIVE, "active\"");
    let declared = at(SOURCE, "active: {concept:");
    assert_eq!(
        index.definitions_at(&p.path(DERIVE), release)[0]
            .range
            .start,
        declared
    );
    assert!(index
        .references_at(&p.path(PROJECT), declared, false)
        .iter()
        .any(|x| x.path == p.path(DERIVE)));
}
#[test]
fn authority_grants_use_normalized_definitions_and_selectors() {
    let p = Project::new(SOURCE);
    let file = "targets/local/authority.yaml";
    p.write(file, AUTHORITY);
    let index = p.index();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert_eq!(
        index.definitions_at(&p.path(file), p.at(file, "active-status"))[0]
            .range
            .start,
        p.at(PROJECT, "active-status:")
    );
    assert_eq!(
        index.definitions_at(&p.path(file), p.at(file, "person-by-id"))[0]
            .range
            .start,
        p.at(PROJECT, "person-by-id:")
    );
}
#[test]
fn output_schema_and_fixture_assets_navigate() {
    let source=SOURCE.replace("type: boolean}\n    validitySeconds", "type: boolean, schema: schemas/output.json}\n    fixtures: fixtures/cases.yaml\n    validitySeconds");
    let p = Project::new(&source);
    p.write("fixtures/cases.yaml", "cases: []\n");
    p.write("schemas/output.json", "{}\n");
    let index = p.index();
    assert_eq!(
        index.definitions_at(&p.path(PROJECT), p.at(PROJECT, "schemas/output.json"))[0].path,
        p.path("schemas/output.json")
    );
    assert_eq!(
        index.definitions_at(&p.path(PROJECT), p.at(PROJECT, "fixtures/cases.yaml"))[0].path,
        p.path("fixtures/cases.yaml")
    );
}
#[test]
fn assertion_definitions_and_outputs_are_distinct_symbol_kinds() {
    let p = Project::new(SOURCE);
    let index = p.index();
    assert!(index
        .symbols()
        .iter()
        .any(|x| x.kind == SymbolKind::Evidence(EvidenceKind::AssertionDefinition)));
    assert!(index
        .symbols()
        .iter()
        .any(|x| x.kind == SymbolKind::Evidence(EvidenceKind::Output)
            && x.container_name.as_deref() == Some("active-status")));
}
#[test]
fn canonical_standalone_project_uses_the_same_editor_model() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/standalone");
    let index = registry_language_server::ProjectIndex::load_evidence(&root).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert!(index
        .workspace_symbols("adult-status")
        .iter()
        .any(|x| x.kind == SymbolKind::Evidence(EvidenceKind::AssertionDefinition)));
}
#[test]
fn missing_function_schema_and_fixture_files_report_at_their_paths() {
    let source=SOURCE.replace("type: boolean}\n    validitySeconds", "type: boolean, schema: schemas/missing.yaml}\n    fixtures: fixtures/missing.yaml\n    validitySeconds");
    let p = Project::new(&source);
    std::fs::remove_file(p.path(DERIVE)).unwrap();
    let index = p.index();
    for name in [DERIVE, "schemas/missing.yaml", "fixtures/missing.yaml"] {
        assert!(
            index
                .diagnostics()
                .iter()
                .any(|x| x.path == p.path(PROJECT) && x.range.start == at(&source, name)),
            "missing {name}: {:?}",
            index.diagnostics()
        );
    }
}
#[test]
fn symlink_and_hard_link_function_assets_never_navigate() {
    let p = Project::new(SOURCE);
    std::fs::remove_file(p.path(DERIVE)).unwrap();
    p.write("private/function.rhai", "fn derive(a,b,c) {}\n");
    std::fs::hard_link(p.path("private/function.rhai"), p.path(DERIVE)).unwrap();
    assert!(p
        .index()
        .definitions_at(&p.path(PROJECT), at(SOURCE, DERIVE))
        .is_empty());
    #[cfg(unix)]
    {
        std::fs::remove_file(p.path(DERIVE)).unwrap();
        std::os::unix::fs::symlink(p.path("private/function.rhai"), p.path(DERIVE)).unwrap();
        assert!(p
            .index()
            .definitions_at(&p.path(PROJECT), at(SOURCE, DERIVE))
            .is_empty());
    }
}

#[test]
fn a_shared_named_derivation_resolves_each_calling_definition_output() {
    let project = registry_evidence_authoring::project::read_project(PROJECT, SOURCE.as_bytes())
        .unwrap()
        .value;
    let mut value = serde_json::to_value(project).unwrap();
    let mut other = value["assertionDefinitions"]["active-status"].clone();
    other["question"] = serde_json::json!("Does the person meet the other status requirement?");
    other["semantics"]["requirement"] = serde_json::json!("urn:example:requirement:other");
    value["assertionDefinitions"]["other-status"] = other;
    value["apiVersion"] =
        serde_json::json!(registry_evidence_authoring::project::PROJECT_API_VERSION);
    value["kind"] = serde_json::json!(registry_evidence_authoring::project::PROJECT_KIND);
    let source = serde_norway::to_string(&value).unwrap();
    let p = Project::new(&source);
    let index = p.index();
    let release = p.at(DERIVE, "active\"");
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
    assert_eq!(index.definitions_at(&p.path(DERIVE), release).len(), 2);
    assert_eq!(labels(&index, &p.path(DERIVE), release), vec!["active"]);
}

#[test]
fn canonical_and_flat_targets_navigate_to_their_own_authority_and_project() {
    for (file, authority) in [
        ("targets/local/target.yaml", "targets/local/authority.yaml"),
        ("local-target.yaml", "local-authority.yaml"),
        ("target.yaml", "authority.yaml"),
    ] {
        let p = Project::new(SOURCE);
        let authority_name = std::path::Path::new(authority)
            .file_name()
            .unwrap()
            .to_str()
            .unwrap();
        let source =
            include_str!("../../../products/evidence/examples/standalone/local-target.yaml")
                .replace("project: standalone-evidence", "project: synthetic")
                .replace(
                    "authority: dev-authority.yaml",
                    &format!("authority: {authority_name}"),
                );
        p.write(file, &source);
        p.write(authority, AUTHORITY);
        let index = p.index();
        assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());
        assert_eq!(
            index.definitions_at(&p.path(file), after(&source, "authority: "))[0].path,
            p.path(authority)
        );
        assert_eq!(
            index.definitions_at(&p.path(file), after(&source, "project: "))[0].path,
            p.path(PROJECT)
        );
        assert_eq!(
            index.definitions_at(&p.path(authority), after(AUTHORITY, "target: "))[0].path,
            p.path(file)
        );
    }
}

#[test]
fn target_authority_paths_never_navigate_through_links_or_traversal() {
    for authority in ["../authority.yaml", "/authority.yaml"] {
        let p = Project::new(SOURCE);
        let source =
            include_str!("../../../products/evidence/examples/standalone/local-target.yaml")
                .replace(
                    "authority: dev-authority.yaml",
                    &format!("authority: {authority}"),
                );
        p.write("targets/local/target.yaml", &source);
        assert!(p
            .index()
            .definitions_at(
                &p.path("targets/local/target.yaml"),
                after(&source, "authority: ")
            )
            .is_empty());
    }
    #[cfg(unix)]
    {
        let p = Project::new(SOURCE);
        p.write(
            "target.yaml",
            include_str!("../../../products/evidence/examples/standalone/local-target.yaml"),
        );
        p.write("private/authority.yaml", AUTHORITY);
        std::os::unix::fs::symlink(
            p.path("private/authority.yaml"),
            p.path("dev-authority.yaml"),
        )
        .unwrap();
        let index = p.index();
        assert!(index
            .definitions_at(
                &p.path("target.yaml"),
                p.at("target.yaml", "dev-authority.yaml")
            )
            .is_empty());
        assert!(index
            .diagnostics()
            .iter()
            .any(|x| x.code.as_deref() == Some("evidence.project.missing-authority-file")));
    }
}

#[test]
fn holder_presented_acquisition_resolves_sources_and_lookups() {
    let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../products/evidence/examples/wallet-presentation");
    let index = registry_language_server::ProjectIndex::load_evidence(&root).unwrap();
    assert!(index.diagnostics().is_empty(), "{:?}", index.diagnostics());

    let project_path = root.canonicalize().unwrap().join(PROJECT);
    let source = std::fs::read_to_string(&project_path).unwrap();

    let source_decl = at(&source, "presented-possession:");
    let holder_source = after(&source, "holderPresented:\n        source: ");
    assert_eq!(
        index.definitions_at(&project_path, holder_source)[0]
            .range
            .start,
        source_decl
    );
    assert!(index
        .references_at(&project_path, source_decl, false)
        .iter()
        .any(|location| location.range.start == holder_source));
    assert!(index
        .completions_at(&project_path, holder_source)
        .iter()
        .any(|candidate| candidate.label == "presented-possession"));

    let lookup_decl = at(&source, "wallet-session:");
    let holder_lookup = after(&source, "lookups:\n        - ");
    assert_eq!(
        index.definitions_at(&project_path, holder_lookup)[0]
            .range
            .start,
        lookup_decl
    );
    assert!(index
        .references_at(&project_path, lookup_decl, false)
        .iter()
        .any(|location| location.range.start == holder_lookup));
    assert!(index
        .completions_at(&project_path, holder_lookup)
        .iter()
        .any(|candidate| candidate.label == "wallet-session"));
    let hover = index
        .hover_at(&project_path, holder_lookup)
        .expect("hover on holderPresented lookup");
    assert!(
        hover.markdown.starts_with("**lookup** `wallet-session`"),
        "{}",
        hover.markdown
    );
}
